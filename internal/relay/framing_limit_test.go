package relay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"testing"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// portalKeysFrame is a control message whose serialized size is the bytes it carries plus a few bytes of framing.
func portalKeysFrame(n int) *controlv1.Envelope {
	return &controlv1.Envelope{Body: &controlv1.Envelope_PortalKeys{PortalKeys: &controlv1.PortalKeys{Jwks: make([]byte, n)}}}
}

// TestFrameLimitIsSixteenMiB: a policy or revocation frame may carry up to maxFrameBytes (16 MiB). A frame above
// the bound is refused on write and, before its body is read, on read.
func TestFrameLimitIsSixteenMiB(t *testing.T) {
	if maxFrameBytes != 16<<20 {
		t.Fatalf("maxFrameBytes = %d, want 16 MiB", maxFrameBytes)
	}

	var buf bytes.Buffer
	if err := writeFrame(&buf, portalKeysFrame(maxFrameBytes-1024)); err != nil {
		t.Fatalf("frame under the limit refused: %v", err)
	}
	var back controlv1.Envelope
	if err := readFrame(&buf, &back, maxFrameBytes); err != nil {
		t.Fatalf("frame under the limit not read back: %v", err)
	}

	var big bytes.Buffer
	if err := writeFrame(&big, portalKeysFrame(maxFrameBytes)); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("write above the limit: %v, want errFrameTooLarge", err)
	}
	if big.Len() != 0 {
		t.Fatalf("an oversized frame was partly written (%d bytes)", big.Len())
	}

	// A header announcing one byte above the bound: refused without reading a body (the stream holds none).
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], maxFrameBytes+1)
	var in controlv1.Envelope
	if err := readFrame(bytes.NewReader(hdr[:]), &in, maxFrameBytes); !errors.Is(err, errFrameTooLarge) {
		t.Fatalf("read of an oversized header: %v, want errFrameTooLarge", err)
	}
}

// stallReader returns a frame header, then blocks until released. It signals stalled once, when the
// reader asks for the body.
type stallReader struct {
	hdr     []byte
	block   chan struct{}
	stalled chan<- struct{}
}

func (s *stallReader) Read(p []byte) (int, error) {
	if len(s.hdr) > 0 {
		n := copy(p, s.hdr)
		s.hdr = s.hdr[n:]
		return n, nil
	}
	if s.stalled != nil {
		s.stalled <- struct{}{}
		s.stalled = nil
	}
	<-s.block
	return 0, io.EOF
}

// TestStalledFramesHoldNoMemory: a peer that announces a 16 MiB frame and sends nothing more holds no body buffer
// (audit F1; 32 such readers held 512 MiB before).
func TestStalledFramesHoldNoMemory(t *testing.T) {
	const readers = 32
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	block := make(chan struct{})
	stalled := make(chan struct{}, readers)
	done := make(chan error, readers)
	for range readers {
		var h [4]byte
		binary.BigEndian.PutUint32(h[:], maxFrameBytes)
		go func() {
			var env controlv1.Envelope
			done <- readFrame(&stallReader{hdr: h[:], block: block, stalled: stalled}, &env, maxFrameBytes)
		}()
	}
	// Measure once every reader is waiting for its body, not after a guessed delay.
	for range readers {
		<-stalled
	}
	runtime.ReadMemStats(&after)
	close(block)
	for range readers {
		if err := <-done; !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("stalled read ended with %v", err)
		}
	}
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 16<<20 {
		t.Fatalf("%d stalled readers grew the heap by %d MiB", readers, grew>>20)
	}
}

// TestHelloAndHeaderLimits: frames read before admission have small limits (audit F1).
func TestHelloAndHeaderLimits(t *testing.T) {
	for _, limit := range []int{maxHelloBytes, maxHeaderBytes} {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(limit+1))
		var env controlv1.Envelope
		if err := readFrame(bytes.NewReader(hdr[:]), &env, limit); !errors.Is(err, errFrameTooLarge) {
			t.Fatalf("limit %d: %v, want errFrameTooLarge", limit, err)
		}
	}
	if maxHelloBytes > 64<<10 || maxHeaderBytes > 16<<10 {
		t.Fatalf("pre-admission limits too large: hello %d, header %d", maxHelloBytes, maxHeaderBytes)
	}
}

// TestSampleIsBounded: a metrics report with huge GPU and disk lists and long mount strings is stored bounded
// (audit F3).
func TestSampleIsBounded(t *testing.T) {
	m := &controlv1.Metrics{}
	for range 1000 {
		m.Gpus = append(m.Gpus, &controlv1.GpuUsage{})
		m.Disks = append(m.Disks, &controlv1.DiskUsage{Mount: "/data"})
	}
	m.Disks = append([]*controlv1.DiskUsage{{Mount: string(make([]byte, 4096))}}, m.Disks...)
	s := sampleFromProto(m)
	if len(s.GPUs) != maxSampleGPUs || len(s.Disks) != maxSampleDisks {
		t.Fatalf("stored %d GPUs and %d disks, want %d and %d", len(s.GPUs), len(s.Disks), maxSampleGPUs, maxSampleDisks)
	}
	for _, d := range s.Disks {
		if len(d.Mount) > maxDiskMount {
			t.Fatalf("stored a %d-byte mount", len(d.Mount))
		}
	}
}
