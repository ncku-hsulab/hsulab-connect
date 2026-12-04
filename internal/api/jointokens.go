package api

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

func joinTokenJSON(t db.JoinToken) map[string]any {
	return map[string]any{
		"id":        t.ID.String(),
		"kind":      t.Kind,
		"maxUses":   t.MaxUses,
		"uses":      t.Uses,
		"expiresAt": t.ExpiresAt.Time,
		"revokedAt": timeOrNil(t.RevokedAt),
		"createdAt": t.CreatedAt.Time,
	}
}

// listJoinTokens handles GET /join-tokens. Hashes are never returned.
func (s *Server) listJoinTokens(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.st.Queries().ListJoinTokensForIssuer(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		items = append(items, joinTokenJSON(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// createJoinToken handles POST /join-tokens. The document is signed by an admin's CLI device key;
// the server stores its hash and signature and never mints a token.
func (s *Server) createJoinToken(w http.ResponseWriter, r *http.Request, p principal) {
	if !p.Admin {
		s.fail(w, forbidden("admin_required"))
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
	if err := json.Unmarshal(raw, &body); err != nil || len(body.Document) == 0 {
		s.fail(w, badRequest("body_json", "document is required"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Document)
	if err != nil || len(env.Signatures) != 1 {
		s.fail(w, unprocessable("document_invalid", "a join token needs exactly one signature"))
		return
	}
	ctx := r.Context()
	var out db.JoinToken
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		keys, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		var signerRow *db.UserDeviceKey
		for i := range keys {
			k := keys[i]
			if !k.RevokedAt.Valid && k.Kind == "CLI" && policy.KeyIDFor(k.PublicKey) == env.Signatures[0].KeyID {
				signerRow = &k
			}
		}
		if signerRow == nil {
			return forbidden("signer_not_cli_key")
		}
		signer, err := policy.NewEd25519Key(signerRow.PublicKey)
		if err != nil {
			return internalErr(err)
		}
		tok, err := policy.AcceptJoinToken(env, signer, s.policyVerifier(), s.now())
		if err != nil {
			return rejectPolicy(err)
		}
		if tok.IssuedBy != p.UserID.String() {
			return forbidden("issuer_mismatch")
		}
		if err := validateAdminSigners(ctx, q, tok.Signers); err != nil {
			return err
		}
		sig, err := policy.DecodeBase64URL(env.Signatures[0].Signature)
		if err != nil {
			return unprocessable("signature_encoding", "signature is not base64url")
		}
		canonical, err := env.Canonical()
		if err != nil {
			return internalErr(err)
		}
		t, err := q.InsertJoinToken(ctx, db.InsertJoinTokenParams{
			IssuedByUserID:      p.UserID,
			SignedByDeviceKeyID: signerRow.ID,
			TokenHash:           tok.TokenHash,
			Kind:                "LAB",
			MaxUses:             int32(tok.MaxUses), //nolint:gosec // values bounded by validation or by the database type
			Document:            canonical,
			Signature:           sig,
			ExpiresAt:           pgtype.Timestamptz{Time: tok.ExpiresAt.Time, Valid: true},
		})
		if err != nil {
			if isUniqueViolation(err) {
				return conflict("join_token_exists", "this token is already registered")
			}
			return internalErr(err)
		}
		out = t
		if err := s.audit(ctx, q, p.UserID, nil, "join_token.created", t.ID.String(), map[string]any{"maxUses": t.MaxUses}); err != nil {
			return err
		}
		return s.recordAutomationSigned(ctx, q, env, nil)
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	_ = uuid.Nil
	writeJSON(w, http.StatusCreated, joinTokenJSON(out))
}

// validateAdminSigners checks that every signer of a join token is a current administrator whose
// pinned chain root is that user's chain root and is not revoked (PROTOCOL.md 12.1, "Lab genesis").
func validateAdminSigners(ctx context.Context, q *db.Queries, signers []policy.SignerChain) error {
	for _, sg := range signers {
		uid, err := uuid.Parse(sg.UserID)
		if err != nil {
			return unprocessable("signer_invalid", "signer userId")
		}
		du, err := q.GetDirectoryUser(ctx, uid)
		if err != nil {
			if noRows(err) {
				return unprocessable("signer_not_admin", "a signer is not a known directory user")
			}
			return internalErr(err)
		}
		if !du.Admin || du.Status != "ACTIVE" {
			return unprocessable("signer_not_admin", "every join token signer must be an active administrator")
		}
		rows, err := q.ListDeviceKeysForUser(ctx, uid)
		if err != nil {
			return internalErr(err)
		}
		root, ok := chainRootKeyID(rows)
		if !ok || root != sg.RootKeyID {
			return unprocessable("signer_root_mismatch", "a signer's chainRootKeyId is not its chain root")
		}
		if rows[0].RevokedAt.Valid {
			return unprocessable("signer_root_revoked", "a signer's chain root is revoked")
		}
	}
	return nil
}

// redeemJoinToken counts one use of the token with the given secret and returns its ID. The signers
// must still be current administrators. Expired, revoked and used-up tokens are unusable.
func (s *Server) redeemJoinToken(ctx context.Context, q *db.Queries, secret string) (uuid.UUID, error) {
	tok, err := q.GetJoinTokenByHash(ctx, hexSHA256([]byte(secret)))
	if err != nil {
		if noRows(err) {
			return uuid.Nil, unprocessable("join_token_invalid", "no join token matches this secret")
		}
		return uuid.Nil, internalErr(err)
	}
	signers, err := storedJoinSigners(tok)
	if err != nil {
		return uuid.Nil, err
	}
	if err := validateAdminSigners(ctx, q, signers); err != nil {
		return uuid.Nil, err
	}
	n, err := q.IncrementJoinTokenUses(ctx, tok.ID)
	if err != nil {
		return uuid.Nil, internalErr(err)
	}
	if n == 0 {
		return uuid.Nil, unprocessable("join_token_unusable", "the join token is expired, revoked or used up")
	}
	return tok.ID, nil
}

// joinTokenSigners returns the signer set a stored join token pins, after checking that its signers
// are still current administrators. Approval uses it, so an administrator who left is not trusted.
func (s *Server) joinTokenSigners(ctx context.Context, q *db.Queries, tokenID uuid.UUID) ([]policy.SignerChain, error) {
	tok, err := q.GetJoinToken(ctx, tokenID)
	if err != nil {
		if noRows(err) {
			return nil, unprocessable("join_token_invalid", "the join token no longer exists")
		}
		return nil, internalErr(err)
	}
	signers, err := storedJoinSigners(tok)
	if err != nil {
		return nil, err
	}
	if err := validateAdminSigners(ctx, q, signers); err != nil {
		return nil, err
	}
	return signers, nil
}

// storedJoinSigners reads the signer set from the stored, already verified join-token document.
func storedJoinSigners(tok db.JoinToken) ([]policy.SignerChain, error) {
	env, err := policy.DecodeEnvelope(tok.Document)
	if err != nil {
		return nil, internalErr(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return nil, internalErr(err)
	}
	var doc policy.JoinToken
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, internalErr(err)
	}
	return doc.Signers, nil
}
