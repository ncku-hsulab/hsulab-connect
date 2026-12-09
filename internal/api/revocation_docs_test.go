package api_test

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// revocationRequest builds the body of POST /device-keys/{id}/revoke: the options plus one signed hsulab.key-revocation/1
// document per key the revocation revokes. The plan (the keys, their position and the chain proof to attach) is read from
// GET revoke-preview, as a client reads it. sign signs the canonical payload with a key of the chain other than the revoked
// one (a key cannot revoke itself).
func revocationRequest(t *testing.T, preview []byte, options map[string]any, sign func(payload []byte) policy.Signature) map[string]any {
	t.Helper()
	var pre struct {
		Documents []struct {
			Document policy.KeyRevocation `json:"document"`
		} `json:"documents"`
		Chains []policy.ChainProof `json:"chains"`
	}
	mustJSON(t, preview, &pre)
	docs := make([]json.RawMessage, 0, len(pre.Documents))
	for _, d := range pre.Documents {
		doc := d.Document
		doc.IssuedAt = policy.NewTimestamp(time.Now())
		payload, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sign(payload)}, Chains: pre.Chains}
		raw, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, raw)
	}
	body := map[string]any{"documents": docs}
	for k, v := range options {
		body[k] = v
	}
	return body
}

// revokeUnsigned records a revocation the way the system records one that no client signs (reason directory or reset). The
// tests use it for downstream checks on a key that the request path cannot sign: a chain's only signer cannot revoke itself,
// and a root is revoked on the administrator path, which needs a trusted administrator (protocol v0.14.0).
func revokeUnsigned(t *testing.T, st *store.Store, userID uuid.UUID, keyID, reason string) {
	t.Helper()
	ctx := t.Context()
	if err := st.InTx(ctx, func(q *db.Queries) error {
		rows, err := q.ListDeviceKeysForUser(ctx, userID)
		if err != nil {
			return err
		}
		for _, k := range rows {
			if k.RevokedAt.Valid || policy.KeyIDFor(k.PublicKey) != keyID {
				continue
			}
			_, _, err := devicechain.RevokeKey(ctx, q, userID, k, rows, devicechain.RevokeOptions{UnsignedReason: reason})
			return err
		}
		return fmt.Errorf("no live key %s", keyID)
	}); err != nil {
		t.Fatal(err)
	}
}
