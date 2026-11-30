package policy_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
)

// The vectors are shared with the TypeScript dashboard. See testdata/vectors/README.md for the format.
const vectorDir = "../../testdata/vectors"

type vectorExpect struct {
	Accept   bool   `json:"accept"`
	Reject   string `json:"reject"`
	Version  uint64 `json:"version"`
	HeadHash string `json:"headHash"`
}

type revokedKeyVector struct {
	KeyID             string `json:"keyId"`
	RevokedAtChainSeq uint64 `json:"revokedAtChainSeq"`
}

type vectorVerifier struct {
	RPID    string   `json:"rpId"`
	Origins []string `json:"origins"`
}

func loadVectors(t *testing.T, name string, out any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func parseNow(t *testing.T, s string) time.Time {
	t.Helper()
	now, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("now %q: %v", s, err)
	}
	return now
}

func TestJCSVectors(t *testing.T) {
	var file struct {
		Format  string                                    `json:"format"`
		Cases   []struct{ Name, Input, Canonical string } `json:"cases"`
		Rejects []struct{ Name, Input string }            `json:"rejects"`
	}
	loadVectors(t, "jcs.json", &file)
	if file.Format != "hsulab-vectors/1" {
		t.Fatalf("format %q", file.Format)
	}
	for _, c := range file.Cases {
		got, err := jcs.Canonicalize([]byte(c.Input))
		if err != nil || string(got) != c.Canonical {
			t.Errorf("%s: got %q (%v), want %q", c.Name, got, err, c.Canonical)
		}
	}
	for _, r := range file.Rejects {
		if _, err := jcs.Canonicalize([]byte(r.Input)); err == nil {
			t.Errorf("%s: accepted, want rejection", r.Name)
		}
	}
}

func TestPolicyChainVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string         `json:"name"`
			Now      string         `json:"now"`
			Verifier vectorVerifier `json:"verifier"`
			Initial  struct {
				MachineID         string               `json:"machineId"`
				MachineKeyID      string               `json:"machineKeyId"`
				OwnerUserID       string               `json:"ownerUserId"`
				Version           uint64               `json:"version"`
				HeadHash          string               `json:"headHash"`
				Signers           []policy.SignerChain `json:"signers"`
				RevokedGrantIDs   []string             `json:"revokedGrantIds"`
				RevokedDeviceKeys []revokedKeyVector   `json:"revokedDeviceKeys"`
				MachinePublicKey  string               `json:"machinePublicKey"`
			} `json:"initial"`
			Steps []struct {
				Name     string          `json:"name"`
				Envelope policy.Envelope `json:"envelope"`
				Expect   vectorExpect    `json:"expect"`
			} `json:"steps"`
		} `json:"cases"`
	}
	loadVectors(t, "policy-chain.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			state := policy.NewMachineState(c.Initial.MachineID, c.Initial.MachineKeyID, c.Initial.Signers)
			state.Version = c.Initial.Version
			state.HeadHash = c.Initial.HeadHash
			state.OwnerUserID = c.Initial.OwnerUserID
			if c.Initial.MachinePublicKey != "" {
				pub, err := policy.DecodeBase64URL(c.Initial.MachinePublicKey)
				if err != nil {
					t.Fatal(err)
				}
				if state, err = state.WithMachineKey(pub); err != nil {
					t.Fatal(err)
				}
			}
			for _, id := range c.Initial.RevokedGrantIDs {
				state = state.WithRevocation(id)
			}
			for _, rk := range c.Initial.RevokedDeviceKeys {
				state = state.WithDeviceKeyRevocation(rk.KeyID, rk.RevokedAtChainSeq)
			}
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			now := parseNow(t, c.Now)
			for _, step := range c.Steps {
				doc, next, err := state.AcceptPolicy(step.Envelope, v, now)
				if step.Expect.Reject != "" {
					if got := policy.CodeOf(err); got != step.Expect.Reject {
						t.Fatalf("%s: code %q (%v), want %q", step.Name, got, err, step.Expect.Reject)
					}
					return
				}
				if err != nil {
					t.Fatalf("%s: %v", step.Name, err)
				}
				if doc.Version != step.Expect.Version || next.HeadHash != step.Expect.HeadHash {
					t.Fatalf("%s: version %d head %s, want %d %s", step.Name, doc.Version, next.HeadHash, step.Expect.Version, step.Expect.HeadHash)
				}
				state = next
			}
		})
	}
}

func TestDeviceChainVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string         `json:"name"`
			Now      string         `json:"now"`
			Verifier vectorVerifier `json:"verifier"`
			Initial  struct {
				UserID   string             `json:"userId"`
				Length   uint64             `json:"length"`
				HeadHash string             `json:"headHash"`
				Keys     []policy.SignerRef `json:"keys"`
			} `json:"initial"`
			Steps []struct {
				Name     string          `json:"name"`
				Envelope policy.Envelope `json:"envelope"`
				Expect   vectorExpect    `json:"expect"`
			} `json:"steps"`
		} `json:"cases"`
	}
	loadVectors(t, "device-chain.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			keys := make([]policy.PinnedKey, 0, len(c.Initial.Keys))
			for _, ref := range c.Initial.Keys {
				key, err := policy.PinnedKeyFromRef(ref)
				if err != nil {
					t.Fatal(err)
				}
				keys = append(keys, key)
			}
			chain := policy.NewDeviceChainState(c.Initial.UserID, c.Initial.Length, c.Initial.HeadHash, keys)
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			for _, step := range c.Steps {
				_, next, err := chain.AcceptLink(step.Envelope, v)
				if step.Expect.Reject != "" {
					if got := policy.CodeOf(err); got != step.Expect.Reject {
						t.Fatalf("%s: code %q (%v), want %q", step.Name, got, err, step.Expect.Reject)
					}
					return
				}
				if err != nil {
					t.Fatalf("%s: %v", step.Name, err)
				}
				if next.Length != step.Expect.Version || next.HeadHash != step.Expect.HeadHash {
					t.Fatalf("%s: length %d head %s", step.Name, next.Length, next.HeadHash)
				}
				chain = next
			}
		})
	}
}

func TestSingleSignerVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string           `json:"name"`
			Type     string           `json:"type"`
			Now      string           `json:"now"`
			Verifier vectorVerifier   `json:"verifier"`
			Signer   policy.SignerRef `json:"signer"`
			Envelope policy.Envelope  `json:"envelope"`
			Expect   vectorExpect     `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "single-signer.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			key, err := policy.PinnedKeyFromRef(c.Signer)
			if err != nil {
				t.Fatal(err)
			}
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			now := parseNow(t, c.Now)
			switch c.Type {
			case "join-token":
				_, err = policy.AcceptJoinToken(c.Envelope, key, v, now)
			case "grant-notice":
				_, err = policy.AcceptGrantNotice(c.Envelope, key, v)
			case "host-keys":
				_, err = policy.AcceptHostKeys(c.Envelope, key, v)
			default:
				t.Fatalf("unknown type %q", c.Type)
			}
			if c.Expect.Accept {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if got := policy.CodeOf(err); got != c.Expect.Reject {
				t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
			}
		})
	}
}

func TestAccountRemovalVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string         `json:"name"`
			Now      string         `json:"now"`
			Verifier vectorVerifier `json:"verifier"`
			Initial  struct {
				MachineID    string               `json:"machineId"`
				MachineKeyID string               `json:"machineKeyId"`
				OwnerUserID  string               `json:"ownerUserId"`
				Version      uint64               `json:"version"`
				HeadHash     string               `json:"headHash"`
				Signers      []policy.SignerChain `json:"signers"`
			} `json:"initial"`
			Envelope policy.Envelope `json:"envelope"`
			Expect   vectorExpect    `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "account-removal.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			state := policy.NewMachineState(c.Initial.MachineID, c.Initial.MachineKeyID, c.Initial.Signers)
			state.Version = c.Initial.Version
			state.HeadHash = c.Initial.HeadHash
			state.OwnerUserID = c.Initial.OwnerUserID
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			doc, err := policy.AcceptAccountRemoval(c.Envelope, state, v, parseNow(t, c.Now))
			if c.Expect.Reject != "" {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if doc.MachineID != c.Initial.MachineID {
				t.Fatalf("machine %s", doc.MachineID)
			}
		})
	}
}

// TestPortalKeyPinVectors checks hsulab.portal-key-pin/1 documents against the machine's signer set.
func TestPortalKeyPinVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string         `json:"name"`
			Now      string         `json:"now"`
			Verifier vectorVerifier `json:"verifier"`
			Initial  struct {
				MachineID    string               `json:"machineId"`
				MachineKeyID string               `json:"machineKeyId"`
				OwnerUserID  string               `json:"ownerUserId"`
				Version      uint64               `json:"version"`
				HeadHash     string               `json:"headHash"`
				Signers      []policy.SignerChain `json:"signers"`
			} `json:"initial"`
			Envelope policy.Envelope `json:"envelope"`
			Expect   vectorExpect    `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "portal-key-pin.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			state := policy.NewMachineState(c.Initial.MachineID, c.Initial.MachineKeyID, c.Initial.Signers)
			state.Version = c.Initial.Version
			state.HeadHash = c.Initial.HeadHash
			state.OwnerUserID = c.Initial.OwnerUserID
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			_, err := policy.AcceptPortalKeyPin(c.Envelope, state, v, parseNow(t, c.Now))
			if c.Expect.Reject != "" {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestPasskeyRootVectors replays passkey-rooted chains (testdata/vectors/passkey-root.json). A case
// is accepted with the verified length, head and member keys, or rejected with an exact code.
func TestPasskeyRootVectors(t *testing.T) {
	var file struct {
		Cases []struct {
			Name     string            `json:"name"`
			Now      string            `json:"now"`
			Verifier vectorVerifier    `json:"verifier"`
			UserID   string            `json:"userId"`
			Links    []policy.Envelope `json:"links"`
			Expect   struct {
				Accept   bool               `json:"accept"`
				Reject   string             `json:"reject"`
				Length   uint64             `json:"length"`
				HeadHash string             `json:"headHash"`
				Keys     []policy.SignerRef `json:"keys"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVectors(t, "passkey-root.json", &file)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := policy.Verifier{RPID: c.Verifier.RPID, Origins: c.Verifier.Origins}
			chain, err := policy.VerifyChain(c.UserID, c.Links, v)
			if c.Expect.Reject != "" {
				if got := policy.CodeOf(err); got != c.Expect.Reject {
					t.Fatalf("code %q (%v), want %q", got, err, c.Expect.Reject)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if chain.UserID != c.UserID || chain.Length != c.Expect.Length || chain.HeadHash != c.Expect.HeadHash {
				t.Fatalf("user %s length %d head %s", chain.UserID, chain.Length, chain.HeadHash)
			}
			if len(chain.Keys) != len(c.Expect.Keys) {
				t.Fatalf("keys %d, want %d", len(chain.Keys), len(c.Expect.Keys))
			}
			for i, ref := range c.Expect.Keys {
				key, err := policy.PinnedKeyFromRef(ref)
				if err != nil {
					t.Fatal(err)
				}
				if chain.Keys[i].ID != key.ID {
					t.Fatalf("key %d is %s, want %s", i, chain.Keys[i].ID, key.ID)
				}
			}
		})
	}
}
