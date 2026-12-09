package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/adminroster"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// unsignedRevocationsView lists the revocations that have no signed document (legacy, directory, reset rows). Each entry
// carries what an administrator needs to sign one: the document template at the row's own position, and the chain
// proofs (the revoked key's generation, and the viewer's own chain when the viewer is a roster administrator). Such a
// revocation is not delivered to daemons or Portal until a signed document is attached (POST
// /admin-roster/unsigned-revocations/{keyId}).
func (s *Server) unsignedRevocationsView(ctx context.Context, records []adminroster.KeyRecord, st policy.RosterState, viewer *principal) ([]map[string]any, error) {
	out := []map[string]any{}
	for _, rec := range records {
		// Only the legacy rows (before signed documents) are listed for a document: the reset and directory rows are not
		// emitted at all. A reset is enforced by the chain-root filter, a disabled user by Portal's signed directory status.
		if rec.Envelope != nil || rec.Unsigned != "legacy" {
			continue
		}
		chains := []policy.ChainProof{{Links: rec.Links}}
		if viewer != nil {
			for _, a := range st.Admins {
				if a.UserID != viewer.UserID.String() {
					continue
				}
				proof, ok, err := s.signerChainProof(ctx, *viewer, st.Admins)
				if err != nil {
					return nil, err
				}
				if ok {
					chains = append(chains, proof)
				}
				break
			}
		}
		out = append(out, map[string]any{
			"userId": rec.UserID.String(), "keyId": rec.KeyID, "revokedAtChainSeq": rec.ChainSeq,
			"revokedAtHeadHash": rec.HeadHash, "reason": rec.Unsigned,
			"document": policy.KeyRevocation{
				Type: policy.TypeKeyRevocation, UserID: rec.UserID.String(), KeyID: rec.KeyID,
				RevokedAtChainSeq: rec.ChainSeq, RevokedAtHeadHash: rec.HeadHash, RosterVersion: st.Version,
				IssuedAt: policy.NewTimestamp(s.now()),
			},
			"chains": chains,
		})
	}
	return out, nil
}

// submitUnsignedRevocation handles POST /admin-roster/unsigned-revocations/{keyId}: an administrator attaches a signed
// hsulab.key-revocation/1 document to a revoked key that has none. The body is {"document": envelope}. The document is
// verified like any revocation document (VerifyKeyRevocation against the current roster, and the revoked user's
// generation pin), must name the key's own user and position, and then replaces the unsigned reason of the row.
func (s *Server) submitUnsignedRevocation(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	keyID := r.PathValue("keyId")
	if err := s.requireRosterAdmin(ctx, q, p); err != nil {
		s.fail(w, err)
		return
	}
	if err := s.checkRosterTrust(ctx, q); err != nil {
		s.fail(w, s.trustErr(err))
		return
	}
	raw, err := readRaw(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		Document json.RawMessage `json:"document"`
	}
	if err := decodeStrictJSON(raw, &body); err != nil || len(body.Document) == 0 {
		s.fail(w, badRequest("bad_request", "body must be {\"document\": ...}"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Document)
	if err != nil {
		s.fail(w, unprocessable("revocation_document_invalid", "document: "+err.Error()))
		return
	}
	canonical, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	err = s.st.InTx(ctx, func(tx *db.Queries) error {
		if err := tx.LockAdminRoster(ctx); err != nil {
			return internalErr(err)
		}
		records, err := adminroster.LoadRevokedKeys(ctx, tx)
		if err != nil {
			return internalErr(err)
		}
		var rec *adminroster.KeyRecord
		for i := range records {
			if records[i].KeyID == keyID && records[i].Envelope == nil {
				rec = &records[i]
				break
			}
		}
		if rec == nil {
			return notFound()
		}
		roster, err := s.currentRosterState(ctx, tx)
		if err != nil {
			return err
		}
		history, err := s.rosterHistoryForRevocation(ctx, tx)
		if err != nil {
			return err
		}
		pins := []policy.SignerChain{{UserID: rec.UserID.String(), RootKeyID: rec.RootKeyID}}
		doc, err := s.policyVerifier().VerifyKeyRevocation(env, roster, history, pins)
		if err != nil {
			return unprocessable("revocation_document_invalid", err.Error())
		}
		if doc.UserID != rec.UserID.String() || doc.KeyID != keyID {
			return unprocessable("revocation_document_invalid", "the document is for another key")
		}
		if doc.RevokedAtChainSeq != rec.ChainSeq || doc.RevokedAtHeadHash != rec.HeadHash {
			return unprocessable("revocation_position_mismatch", "the document's chain position is not the revoked key's position")
		}
		if err := s.checkIssuedAtRecent(doc.IssuedAt.Time); err != nil {
			return err
		}
		n, err := tx.AttachRevocationDocument(ctx, db.AttachRevocationDocumentParams{ID: rec.RowID, RevocationEnvelope: canonical})
		if err != nil {
			return internalErr(err)
		}
		if n != 1 {
			return conflict("revocation_already_signed", "the revocation already has a signed document")
		}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"keyId": keyID, "signed": true})
}
