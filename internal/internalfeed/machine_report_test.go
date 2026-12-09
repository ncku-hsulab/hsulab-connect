package internalfeed_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/internalfeed"
	"github.com/ncku-hsulab/hsulab-connect/internal/machinereport"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/storetest"
)

// machineWithKey seeds a machine whose pinned key is a real Ed25519 key, and returns the key.
func machineWithKey(t *testing.T, st *store.Store, name string) (uuid.UUID, ed25519.PrivateKey) {
	t.Helper()
	id := storetest.SeedMachine(t, st, name)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(t.Context(), "UPDATE machines SET public_key = $2, key_fingerprint = encode(sha256($2), 'hex') WHERE id = $1", id, []byte(pub)); err != nil {
		t.Fatal(err)
	}
	return id, priv
}

// protoBody is the protocol v0.11.3 body of a kind: the legacy control message, built from the JSON fields the tests write
// (protojson names), and carried as {"protobuf": base64 std}.
func protoBody(t *testing.T, kind string, fields map[string]any) json.RawMessage {
	t.Helper()
	msg, err := machinereport.Message(kind)
	if err != nil {
		t.Fatal(err)
	}
	fieldsJSON, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(fieldsJSON, msg); err != nil {
		t.Fatalf("%s fields: %v", kind, err)
	}
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"protobuf": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// signedFrame is one relay item carrying a signed hsulab.machine-report/1 document (the relay forwards its bytes).
func signedFrame(t *testing.T, machine uuid.UUID, priv ed25519.PrivateKey, kind string, seq uint64, fields map[string]any) map[string]any {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	key := policy.PinnedKey{ID: policy.KeyIDFor(pub), Type: policy.KeyTypeEd25519, Public: pub}
	// A fixture's "at" is the time of the report (its signed issuedAt).
	issued := time.Now()
	if at, ok := fields["at"].(string); ok {
		parsed, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		issued = parsed
	}
	env, err := policy.SignMachineReport(policy.MachineReport{
		MachineID: machine.String(), Kind: kind, Seq: seq, IssuedAt: policy.NewTimestamp(issued), Body: protoBody(t, kind, fields),
	}, key, priv)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"type": "machine_report", "machineId": machine.String(), "reportBase64": base64.StdEncoding.EncodeToString(canonical)}
}

func postItems(t *testing.T, srv *httptest.Server, items ...map[string]any) {
	t.Helper()
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/reports", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("reports status %d", resp.StatusCode)
	}
}

func inventoryHash(t *testing.T, st *store.Store, machine uuid.UUID) string {
	t.Helper()
	var hash *string
	if err := st.Pool().QueryRow(t.Context(), "SELECT inventory_hash FROM machines WHERE id = $1", machine).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if hash == nil {
		return ""
	}
	return *hash
}

// TestMachineReportsNeedAMachineSignature (M-5): a signed report is applied once, in sequence; a replay, an unsigned frame,
// a frame signed by another key, and a frame for another machine are each refused.
func TestMachineReportsNeedAMachineSignature(t *testing.T) {
	st := storetest.Open(t)
	machine, priv := machineWithKey(t, st, "gpu1")
	other, otherPriv := machineWithKey(t, st, "gpu2")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()
	hash := func(c byte) map[string]any {
		h := make([]byte, 64)
		for i := range h {
			h[i] = c
		}
		return map[string]any{"hash": string(h), "cpuModel": "x", "cpuCores": 1, "memoryTotalBytes": 1, "gpus": []any{}, "disks": []any{}}
	}
	ha, hb := strings.Repeat("a", 64), strings.Repeat("b", 64)

	postItems(t, srv, signedFrame(t, machine, priv, "inventory", 1, hash('a')))
	if got := inventoryHash(t, st, machine); got != ha {
		t.Fatalf("signed inventory not applied: hash %q", got)
	}
	// Replay of sequence 1 with other content: refused.
	postItems(t, srv, signedFrame(t, machine, priv, "inventory", 1, hash('b')))
	if got := inventoryHash(t, st, machine); got != ha {
		t.Fatalf("replayed report applied: hash %q", got)
	}
	// An unsigned legacy frame (the deprecated inventory frame carries no signature): refused.
	legacy := hash('b')
	legacy["type"], legacy["machineId"] = "inventory", machine.String()
	postItems(t, srv, legacy)
	if got := inventoryHash(t, st, machine); got != ha {
		t.Fatalf("unsigned frame applied: hash %q", got)
	}
	// Signed with another machine's key: refused.
	postItems(t, srv, signedFrame(t, machine, otherPriv, "inventory", 2, hash('b')))
	if got := inventoryHash(t, st, machine); got != ha {
		t.Fatalf("frame signed by another key applied: hash %q", got)
	}
	// A frame for another machine (signed by its own key, but its item names this machine): refused.
	frame := signedFrame(t, other, otherPriv, "inventory", 1, hash('b'))
	frame["machineId"] = machine.String()
	postItems(t, srv, frame)
	if got := inventoryHash(t, st, machine); got != ha {
		t.Fatalf("frame for another machine applied: hash %q", got)
	}
	// The next signed sequence is accepted.
	postItems(t, srv, signedFrame(t, machine, priv, "inventory", 2, hash('b')))
	if got := inventoryHash(t, st, machine); got != hb {
		t.Fatalf("sequence 2 not applied: hash %q", got)
	}
}

// reportCounter spreads the sequences of one millisecond (JCS keeps numbers below 2^53, so a nanosecond clock does not fit).
var reportCounter atomic.Uint64

// nextSeq returns a sequence above every earlier call: the millisecond clock times 1000, plus a counter below 1000.
func nextSeq() uint64 {
	return uint64(time.Now().UnixMilli())*1000 + reportCounter.Add(1)%1000
}

// signedBody converts a legacy JSON array of report items (type, machineId, and the body fields) into the signed
// machine_report frames the relay now forwards. Each machine named in the body gets a fresh pinned key for the call, and
// the sequence is the current time in nanoseconds, so later calls always sort above earlier ones.
func signedBody(t *testing.T, st *store.Store, body string) string {
	t.Helper()
	var items []map[string]any
	if err := json.Unmarshal([]byte(body), &items); err != nil {
		t.Fatalf("legacy body: %v", err)
	}
	keys := map[string]ed25519.PrivateKey{}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		id, err := uuid.Parse(fmt.Sprint(it["machineId"]))
		if err != nil {
			t.Fatalf("machineId: %v", err)
		}
		priv, ok := keys[id.String()]
		if !ok {
			pub, p, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Pool().Exec(t.Context(), "UPDATE machines SET public_key = $2, key_fingerprint = encode(sha256($2), 'hex') WHERE id = $1", id, []byte(pub)); err != nil {
				t.Fatal(err)
			}
			priv, keys[id.String()] = p, p
		}
		kind := fmt.Sprint(it["type"])
		fields := map[string]any{}
		for k, v := range it {
			if k != "type" && k != "machineId" {
				fields[k] = v
			}
		}
		frame := signedFrame(t, id, priv, kind, nextSeq(), fields)
		out = append(out, frame)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestMachineReportEffectFailureDoesNotConsumeSeq (M-G): the sequence advance and the report's effect are one transaction.
// A failing effect answers 500 (the relay retries the batch) and leaves the sequence unconsumed, so the retry of the same
// signed report is applied, not refused as a replay.
func TestMachineReportEffectFailureDoesNotConsumeSeq(t *testing.T) {
	st := storetest.Open(t)
	machine, priv := machineWithKey(t, st, "gpu1")
	srv := httptest.NewServer(internalfeed.Handler(st, slog.Default()))
	defer srv.Close()

	// A trigger on machines fails the daemon_version write while the switch is on. The switch lives outside the
	// transaction under test (a plain pool write), so the test can turn it off between the two attempts.
	for _, stmt := range []string{
		"CREATE TABLE fail_switch (on_ boolean NOT NULL)",
		"INSERT INTO fail_switch VALUES (true)",
		`CREATE FUNCTION fail_daemon_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.daemon_version IS DISTINCT FROM OLD.daemon_version AND (SELECT on_ FROM fail_switch) THEN
    RAISE EXCEPTION 'injected effect failure';
  END IF;
  RETURN NEW;
END;
$$`,
		"CREATE TRIGGER fail_daemon_version BEFORE UPDATE ON machines FOR EACH ROW EXECUTE FUNCTION fail_daemon_version()",
	} {
		if _, err := st.Pool().Exec(t.Context(), stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	frame := signedFrame(t, machine, priv, "daemon_hello", nextSeq(), map[string]any{
		"daemonVersion": "v0.1.19", "os": "linux", "policyVersion": 1, "at": "2026-12-09T10:00:00Z",
	})
	raw, err := json.Marshal([]map[string]any{frame})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := postOrGet(t, http.MethodPost, srv.URL+"/internal/reports", string(raw))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("failing effect: status %d, want 500", resp.StatusCode)
	}
	var seq int64
	if err := st.Pool().QueryRow(t.Context(), "SELECT report_seq FROM machines WHERE id = $1", machine).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	if seq != 0 {
		t.Fatalf("failed effect consumed the sequence: report_seq %d", seq)
	}

	if _, err := st.Pool().Exec(t.Context(), "UPDATE fail_switch SET on_ = false"); err != nil {
		t.Fatal(err)
	}
	// The relay retries the same batch with the same signed bytes.
	postItems(t, srv, frame)
	var version *string
	if err := st.Pool().QueryRow(t.Context(), "SELECT daemon_version FROM machines WHERE id = $1", machine).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version == nil || *version != "v0.1.19" {
		t.Fatalf("retry not applied: daemon_version %v", version)
	}
}
