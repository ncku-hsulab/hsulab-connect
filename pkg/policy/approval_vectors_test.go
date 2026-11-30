package policy_test

import (
	"encoding/json"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
)

// TestEnrollmentApprovalVectors runs testdata/vectors/enrollment-approval.json (PROTOCOL.md 12.1a, "Design: enrollment
// approval bundle"). Accepted bundles are also replayed as a MACHINE entry of their chain, and VerifyGenesisBundle
// must agree with AcceptApproval when the genesis pins the same signers.
func TestEnrollmentApprovalVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string               `json:"name"`
			Now      string               `json:"now"`
			Verifier vectorVerifier       `json:"verifier"`
			Pins     []policy.SignerChain `json:"pins"`
			Revoked  []struct {
				KeyID             string `json:"keyId"`
				RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
			} `json:"revokedDeviceKeys"`
			Envelope policy.Envelope `json:"envelope"`
			Expect   struct {
				Accept   bool   `json:"accept"`
				Reject   string `json:"reject"`
				HeadHash string `json:"headHash"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "enrollment-approval.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			revoked := map[string]uint64{}
			for _, r := range c.Revoked {
				revoked[r.KeyID] = r.RevokedAtChainSeq
			}
			now := parseNow(t, c.Now)
			ap, err := v.AcceptApproval(c.Envelope, c.Pins, revoked, now)
			if !c.Expect.Accept {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if ap.HeadHash != c.Expect.HeadHash {
				t.Fatalf("head hash %s, want %s", ap.HeadHash, c.Expect.HeadHash)
			}
			payload, err := policy.DecodeBase64URL(c.Envelope.Payload)
			if err != nil {
				t.Fatal(err)
			}
			var embedded struct {
				MachineLink json.RawMessage `json:"machineLink"`
			}
			if err := json.Unmarshal(payload, &embedded); err != nil {
				t.Fatal(err)
			}
			// As a chain entry: the proof replays to the signer, then the bundle is the MACHINE link at its position.
			links := append(append([]policy.Envelope(nil), c.Envelope.Chains[0].Links...), c.Envelope)
			chain, err := policy.VerifyChain("", links, v)
			if err != nil {
				t.Fatalf("chain replay: %v", err)
			}
			if chain.Length != ap.MachineLink.ChainSeq+1 {
				t.Fatalf("chain length %d, want %d", chain.Length, ap.MachineLink.ChainSeq+1)
			}
			if chain.HeadHash != policy.HashBase64URL(embedded.MachineLink) {
				t.Fatalf("chain head %s is not the MACHINE link hash", chain.HeadHash)
			}
			if !hasKey(chain.Machines, ap.MachineLink.NewKey) {
				t.Fatal("machine key not recorded in the chain")
			}
			// Self-pinned genesis: the same bundle verifies against the signer set it embeds.
			self, err := v.VerifyGenesisBundle(c.Envelope, revoked)
			if err != nil {
				t.Fatalf("self-pinned: %v", err)
			}
			if self.HeadHash != ap.HeadHash {
				t.Fatal("self-pinned verification disagrees with AcceptApproval")
			}
		})
	}
}

// hasKey reports whether keys contains the key named by ref.
func hasKey(keys []policy.PinnedKey, ref policy.SignerRef) bool {
	for _, k := range keys {
		if k.ID == ref.KeyID {
			return true
		}
	}
	return false
}
