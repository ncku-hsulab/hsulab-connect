package meshsigner

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
)

func TestMeshLabProofBoundToOriginalDecision(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	key := make([]byte, 32)
	ref := versionRef{uuid.NewString(), 2, policy.HashBase64URL([]byte("approved"))}
	body, err := jcs.Marshal(map[string]any{
		"type": "hsulab.mesh-approval/1", "machineId": ref.MachineID, "version": ref.Version, "policyHash": ref.PolicyHash,
		"userId": uuid.NewString(), "rootKeyId": policy.KeyIDFor([]byte("root")), "keyId": policy.KeyIDFor(key), "publicKey": policy.EncodeBase64URL(key),
		"issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		if r.URL.Path != ApprovalPath || r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&in) != nil || len(in) != 3 || in["approval"] != nil {
			t.Error("history request disclosed more than a version reference")
		}
		_ = json.NewEncoder(w).Encode(Proof{Kid: "stream", Body: string(body), Signature: policy.EncodeBase64URL(make([]byte, 64))})
	}))
	defer srv.Close()
	c := New(notifybridge.NewBridge(srv.URL, "test"))
	c.now = func() time.Time { return now }
	if _, err := c.LabProof(t.Context(), ref.MachineID, ref.Version, ref.PolicyHash); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []versionRef{{uuid.NewString(), 2, ref.PolicyHash}, {ref.MachineID, 1, ref.PolicyHash}, {ref.MachineID, 2, policy.HashBase64URL([]byte("changed"))}} {
		if _, err := c.LabProof(t.Context(), bad.MachineID, bad.Version, bad.PolicyHash); err == nil {
			t.Fatal("accepted another decision")
		}
	}
}

func TestMeshApprovalLostReply(t *testing.T) {
	var original []byte
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		switch calls.Add(1) {
		case 1:
			original = raw
			_, _ = w.Write([]byte("{"))
		case 2:
			if !bytes.Equal(raw, original) {
				t.Error("regenerated signed approval")
			}
			w.WriteHeader(http.StatusForbidden)
		default:
			t.Error("retried denial")
		}
	}))
	defer srv.Close()
	c := New(notifybridge.NewBridge(srv.URL, "test"))
	p, _ := c.fetch(t.Context(), approvalRequest{versionRef: versionRef{uuid.NewString(), 1, "hash"}, Approval: &approval{}})
	if p.Kid != "" || calls.Load() != 2 {
		t.Fatal("expected one bounded retry and refusal")
	}
}
