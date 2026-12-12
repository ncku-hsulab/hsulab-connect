package relay

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func openMeshTestStream(t *testing.T, sess transport.Session, h *controlv1.StreamHeader) transport.Stream {
	t.Helper()
	ctx, cancel := timeoutCtx(5 * time.Second)
	defer cancel()
	s, err := sess.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(s, h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func requireMeshClosed(t *testing.T, s transport.Stream) {
	t.Helper()
	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	if n, err := s.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected prompt stream closure, read %d, error %v", n, err)
	}
}

func TestMeshCarrierIdentityQuotaAndRevocation(t *testing.T) {
	r := startRelay(t, func(cfg *Config) { cfg.MaxStreamsPerDevicePerMachine = 1 })
	source := newClientIdentity(t, 0x61, r.pki.roots)
	// A shared machine has no human owner. Only its authenticated key identifies it.
	a := setupMachine(t, r, source, uuidOf(1), "", []byte("mesh-source"))
	b := setupMachine(t, r, newClientIdentity(t, 0x62, r.pki.roots), uuidOf(2), ownerB, []byte("mesh-target"))
	headers := make(chan *controlv1.StreamHeader, 4)
	acceptTargetStreams(t, b.sess, func(h *controlv1.StreamHeader, s transport.Stream) {
		headers <- h
		echo(h, s)
	})
	h := newStreamHeader(controlv1.StreamHeader_KIND_MESH, b.machineID, "", grantOne, 0)
	h.Requester = &controlv1.Requester{UserId: ownerA, DeviceKeyId: "untrusted"}
	s := openMeshTestStream(t, a.sess, h)
	const data = "\x00\x03\xff\x00\x01"
	if _, err := s.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if string(readFull(t, s, len(data), 5*time.Second)) != data {
		t.Fatal("opaque mesh data changed")
	}
	got := <-headers
	if got.GetKind() != h.GetKind() || got.GetTargetMachineId() != "" || got.GetGrantId() != grantOne ||
		got.GetRequester().GetDeviceKeyId() != source.keyID || got.GetRequester().GetUserId() != "" {
		t.Fatal("incorrect forwarded mesh identity or header")
	}
	requireMeshClosed(t, openMeshTestStream(t, a.sess, h))
	r.feed.addChange(b.machineID, map[string]any{"changeKind": "grant_revoked", "grantId": grantOne})
	requireMeshClosed(t, s)
	waitFor(t, 2*time.Second, "mesh quota released", func() bool { _, n := r.hub.streamCounts(); return n == 0 })
	requireMeshClosed(t, openMeshTestStream(t, a.sess, h))
	if len(headers) != 0 {
		t.Fatal("refused mesh stream reached the target")
	}
}

func TestMeshRejectsCLIAndMixedHeaders(t *testing.T) {
	r := startRelay(t, nil)
	a := setupMachine(t, r, newClientIdentity(t, 0x63, r.pki.roots), uuidOf(1), ownerA, []byte("mesh-a"))
	b := setupMachine(t, r, newClientIdentity(t, 0x64, r.pki.roots), uuidOf(2), ownerB, []byte("mesh-b"))
	cli, _ := setupCLI(t, r, newClientIdentity(t, 0x65, r.pki.roots), ownerA)
	acceptTargetStreams(t, b.sess, func(_ *controlv1.StreamHeader, s transport.Stream) {
		t.Error("invalid mesh request reached target")
		_ = s.Close()
	})
	const mesh = controlv1.StreamHeader_KIND_MESH
	requireMeshClosed(t, openMeshTestStream(t, cli, newStreamHeader(mesh, b.machineID, "", "", 0)))
	for _, h := range []*controlv1.StreamHeader{
		{Kind: mesh, TargetMachineId: b.machineID, Service: "web"},
		{Kind: mesh, TargetMachineId: b.machineID, Port: 443},
		{Kind: mesh, TargetMachineId: b.machineID, RouteId: "web"},
		{Kind: mesh, TargetMachineId: b.machineID, SshAccount: "test"},
		{Kind: mesh, TargetMachineId: a.machineID},
		{Kind: mesh, TargetMachineId: uuidOf(3)},
		{Kind: 99, TargetMachineId: b.machineID},
	} {
		requireMeshClosed(t, openMeshTestStream(t, a.sess, h))
	}
}

func TestMeshRequesterFINReleasesSilentTarget(t *testing.T) {
	r := startRelay(t, nil)
	a := setupMachine(t, r, newClientIdentity(t, 0x66, r.pki.roots), uuidOf(1), ownerA, []byte("mesh-a"))
	b := setupMachine(t, r, newClientIdentity(t, 0x67, r.pki.roots), uuidOf(2), ownerA, []byte("mesh-b"))
	incoming := make(chan transport.Stream, 1)
	acceptTargetStreams(t, b.sess, func(_ *controlv1.StreamHeader, s transport.Stream) { incoming <- s })
	s := openMeshTestStream(t, a.sess, newStreamHeader(controlv1.StreamHeader_KIND_MESH, b.machineID, "", "", 0))
	select {
	case target := <-incoming:
		defer target.Close()
		if err := s.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		// The target never responds or closes its write half.
		requireMeshClosed(t, target)
		requireMeshClosed(t, s)
		waitFor(t, 2*time.Second, "mesh closed", func() bool { _, n := r.hub.streamCounts(); return n == 0 })
	case <-time.After(5 * time.Second):
		t.Fatal("mesh stream did not reach target")
	}
}
