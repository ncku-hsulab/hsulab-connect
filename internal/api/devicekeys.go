package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/sessionkeys"
	"github.com/ncku-hsulab/hsulab-connect/internal/store"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// deviceKeyJSON is the wire shape of a DeviceKey.
func deviceKeyJSON(k db.UserDeviceKey) map[string]any {
	out := map[string]any{
		"id":         k.ID.String(),
		"kind":       k.Kind,
		"label":      k.Label,
		"chainSeq":   k.ChainSeq,
		"publicKey":  policy.EncodeBase64URL(k.PublicKey),
		"createdAt":  k.CreatedAt.Time,
		"signedById": nil,
		"revokedAt":  timeOrNil(k.RevokedAt),
	}
	if k.SignedByID.Valid {
		out["signedById"] = k.SignedByID.UUID.String()
	}
	// The WebAuthn credential ID of a passkey (base64url), so the dashboard can pick the signing key.
	out["credentialId"] = nil
	if len(k.CredentialID) > 0 {
		out["credentialId"] = policy.EncodeBase64URL(k.CredentialID)
	}
	return out
}

// listDeviceKeys handles GET /device-keys. It returns the caller's chain root and, for every key, the
// link envelopes from the root to that key (its chain proof). A CLI uses them to sign genesis.
func (s *Server) listDeviceKeys(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.st.Queries().ListDeviceKeysForUser(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	root, _ := chainRootKeyID(rows)
	items := make([]map[string]any, 0, len(rows))
	for i, k := range rows {
		item := deviceKeyJSON(k)
		links := make([]json.RawMessage, 0, i+1)
		for _, l := range rows[:i+1] {
			links = append(links, json.RawMessage(l.LinkEnvelope))
		}
		item["links"] = links
		items = append(items, item)
	}
	// Browser session keys are listed apart from the chain: they are not members of it (PROTOCOL.md 12.3.9).
	sessions, err := s.listSessionKeys(r.Context(), p)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"userId": p.UserID.String(), "chainRootKeyId": root, "items": items, "sessionKeys": sessions})
}

// passkeyRootBody names the passkey that roots a chain: its WebAuthn credential ID and COSE_Key, both
// base64url, as Portal lists them on GET /api/v1/me/passkeys.
type passkeyRootBody struct {
	CredentialID string `json:"credentialId"`
	PublicKey    string `json:"publicKey"`
}

// passkeyRootLabel is the label of a passkey chain root, which has no label of its own.
const passkeyRootLabel = "Passkey"

// createDeviceKey handles POST /device-keys. Four bodies share the route (openapi CreateDeviceKeyRequest,
// PasskeyRootLinkRequest and ChainRootRequest):
//   - {passkeyRoot, link}: the first CLI key of a passkey account, linked by the passkey itself (D6).
//   - {chainRoot}: a signed passkey root document from the dashboard's 簽名裝置 page.
//   - {kind, label, publicKey, link}: any later link, or a first-use root for an account without a passkey.
//
// The link documents are verified by pkg/policy against the caller's chain; the server only stores what
// the chain key signed.
func (s *Server) createDeviceKey(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Kind         string           `json:"kind"`
		Label        string           `json:"label"`
		PublicKey    string           `json:"publicKey"`
		CredentialID string           `json:"credentialId"`
		Link         json.RawMessage  `json:"link"`
		PasskeyRoot  *passkeyRootBody `json:"passkeyRoot"`
		ChainRoot    json.RawMessage  `json:"chainRoot"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if present(body.ChainRoot) {
		s.createChainRoot(w, r, p, body.ChainRoot)
		return
	}
	if body.PasskeyRoot != nil {
		s.createPasskeyRootLink(w, r, p, *body.PasskeyRoot, body.Link)
		return
	}
	if body.Kind != "CLI" && body.Kind != "PASSKEY" {
		s.fail(w, unprocessable("device_key_kind", "kind must be CLI or PASSKEY"))
		return
	}
	if len(body.Label) < 1 || len(body.Label) > 80 || hasControlRune(body.Label) {
		s.fail(w, unprocessable("device_key_label", "label must be 1..80 characters with no control characters"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Link)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	pub, err := policy.DecodeBase64URL(body.PublicKey)
	if err != nil || len(pub) == 0 {
		s.fail(w, unprocessable("key_invalid", "publicKey must be base64url"))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		// The chain position and the signers come from replaying the stored link list (chain.go).
		chain, err := s.chainOf(ctx, rows, p.UserID.String())
		if err != nil {
			return err
		}
		root := len(rows) == 0
		if root {
			// Chain root on first sign-in (PROTOCOL.md 12.1, 2026-11-30): with a passkey the chain must be rooted
			// by the passkey (the {passkeyRoot, link} or {chainRoot} bodies). A first-use root here is refused.
			// Without a passkey, the first-use root needs a sign-in within the last five minutes, from any mode.
			if p.HasPasskey {
				return &problemError{
					status: http.StatusForbidden, code: "passkey_root_required",
					title: "This account has a passkey, so its chain must be rooted by the passkey",
				}
			}
			if p.AuthTime.IsZero() || s.now().Sub(p.AuthTime) > recentVerification || p.AuthTime.After(s.now().Add(5*time.Minute)) {
				return &problemError{
					status: http.StatusForbidden, code: "recent_verification_required",
					title: "Sign in again to start your device chain",
				}
			}
		}
		link, _, err := chain.AcceptLink(env, s.policyVerifier())
		if err != nil {
			return rejectPolicy(err)
		}
		if link.NewKey.PublicKey != body.PublicKey && policy.EncodeBase64URL(pub) != link.NewKey.PublicKey {
			return unprocessable("key_mismatch", "publicKey differs from the signed link")
		}
		if link.Label != body.Label {
			return unprocessable("label_mismatch", "label differs from the signed link")
		}
		var signedBy uuid.NullUUID
		var signature []byte
		if len(rows) > 0 {
			signerKeyID := env.Signatures[0].KeyID
			found := false
			for _, k := range rows {
				if !k.RevokedAt.Valid && policy.KeyIDFor(k.PublicKey) == signerKeyID {
					signedBy = uuid.NullUUID{UUID: k.ID, Valid: true}
					found = true
					break
				}
			}
			if !found {
				return unprocessable("signer_not_in_chain", "the signing key is not an active chain key")
			}
			signature, err = policy.DecodeBase64URL(env.Signatures[0].Signature)
			if err != nil {
				signature, err = policy.DecodeBase64URL(env.Signatures[0].Signature)
				if err != nil {
					return unprocessable("signature_encoding", "signature is not base64url")
				}
			}
		}
		linkRaw, err := env.Canonical()
		if err != nil {
			return internalErr(err)
		}
		arg := db.InsertDeviceKeyParams{
			UserID:       p.UserID,
			Kind:         body.Kind,
			PublicKey:    pub,
			Label:        body.Label,
			SignedByID:   signedBy,
			Signature:    signature,
			ChainSeq:     int32(link.ChainSeq), //nolint:gosec // values bounded by validation or by the database type
			LinkEnvelope: linkRaw,
		}
		if body.CredentialID != "" {
			cid, err := policy.DecodeBase64URL(body.CredentialID)
			if err != nil {
				return unprocessable("credential_id", "credentialId must be base64url")
			}
			arg.CredentialID = cid
		}
		key, err := q.InsertDeviceKey(ctx, arg)
		if err != nil {
			if isUniqueViolation(err) {
				return conflict("device_key_duplicate", "this key is already in the chain")
			}
			return internalErr(err)
		}
		if _, err := store.AppendFeed(ctx, q, "user_chain", nil, map[string]any{
			"userId": p.UserID.String(), "deviceKeyId": key.ID.String(), "keyId": policy.KeyIDFor(key.PublicKey),
			"kind": key.Kind, "publicKey": policy.EncodeBase64URL(key.PublicKey), "chainSeq": key.ChainSeq, "revoked": false,
		}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, nil, "device_key.added", key.Kind, map[string]any{"chainSeq": key.ChainSeq}); err != nil {
			return err
		}
		if root {
			if err := s.recordChainCreated(ctx, q, p.UserID, key, "first_use", key.Label); err != nil {
				return err
			}
		}
		out = deviceKeyJSON(key)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// requirePasskeyRegistered refuses a passkey that Portal does not list as a signing-capable passkey of the
// caller (P1 users[].passkeyKeyIds, PROTOCOL.md 12.1a). A key ID is sha256: plus the hex SHA-256 of the COSE_Key
// bytes, as stored. A missing list is empty, so nothing is accepted until Portal sends it.
func requirePasskeyRegistered(p principal, cose []byte) error {
	if slices.Contains(p.PasskeyKeyIDs, policy.KeyIDFor(cose)) {
		return nil
	}
	return unprocessable("passkey_not_registered", "this passkey is not registered to the account for signing")
}

// present reports whether a raw JSON member is set (absent and null both count as not set).
func present(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && string(trimmed) != "null"
}

// validDeviceLabel reports whether label is 1 to 80 characters with no control characters.
func validDeviceLabel(label string) bool {
	return len(label) >= 1 && len(label) <= 80 && !hasControlRune(label)
}

// createPasskeyRootLink starts a passkey-rooted chain (PROTOCOL.md 12.1, "Passkey-rooted chain creation").
// The link is the CLI key's device link at chainSeq 1, signed by the passkey in the body (WebAuthn with UV).
// The chain root is stored at chainSeq 0 as that passkey, and both rows are written in one transaction.
func (s *Server) createPasskeyRootLink(w http.ResponseWriter, r *http.Request, p principal, root passkeyRootBody, linkRaw json.RawMessage) {
	if !p.HasPasskey {
		s.fail(w, unprocessable("passkey_not_registered", "this account has no passkey, so its chain starts with this computer's key on first use"))
		return
	}
	cid, err := policy.DecodeBase64URL(root.CredentialID)
	if err != nil || len(cid) == 0 {
		s.fail(w, unprocessable("credential_id", "passkeyRoot.credentialId must be base64url"))
		return
	}
	pub, err := policy.DecodeBase64URL(root.PublicKey)
	if err != nil {
		s.fail(w, unprocessable("key_invalid", "passkeyRoot.publicKey must be base64url"))
		return
	}
	if err := requirePasskeyRegistered(p, pub); err != nil {
		s.fail(w, err)
		return
	}
	rootEnv, err := policy.PasskeyRootDescriptor(p.UserID.String(), cid, pub)
	if err != nil {
		s.fail(w, rejectPolicy(err))
		return
	}
	if !present(linkRaw) {
		s.fail(w, unprocessable("document_invalid", "link is required with passkeyRoot"))
		return
	}
	env, err := policy.DecodeEnvelope(linkRaw)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		if len(rows) > 0 {
			return conflict("chain_exists", "the chain already has a root; post the link without passkeyRoot")
		}
		linkRow, err := s.storePasskeyRootLink(ctx, q, p, rootEnv, cid, pub, env)
		if err != nil {
			return err
		}
		out = deviceKeyJSON(linkRow)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// createChainRoot handles the root-only document from the dashboard's 簽名裝置 page: a signed
// hsulab.chain-root/1 document that the passkey made with WebAuthn (UP and UV). It is accepted only for an
// empty chain, and only when its issuedAt is recent, like the first-use root.
func (s *Server) createChainRoot(w http.ResponseWriter, r *http.Request, p principal, raw json.RawMessage) {
	if !p.HasPasskey {
		s.fail(w, unprocessable("passkey_not_registered", "this account has no passkey to root its chain"))
		return
	}
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	canonical, err := env.Canonical()
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		if len(rows) > 0 {
			return conflict("chain_exists", "the chain already has a root")
		}
		doc, _, err := policy.NewDeviceChain(p.UserID.String()).AcceptRoot(env, s.policyVerifier())
		if err != nil {
			return rejectPolicy(err)
		}
		cose, err := policy.DecodeBase64URL(doc.PublicKey)
		if err != nil {
			return unprocessable("key_invalid", "chain root publicKey must be base64url")
		}
		if err := requirePasskeyRegistered(p, cose); err != nil {
			return err
		}
		issued := doc.IssuedAt.Time
		if s.now().Sub(issued) > recentVerification || issued.After(s.now().Add(5*time.Minute)) {
			return &problemError{
				status: http.StatusForbidden, code: "recent_verification_required",
				title: "Sign the chain root again: its issuedAt is not recent",
			}
		}
		key, cid, err := policy.PasskeyRootKey(doc)
		if err != nil {
			return rejectPolicy(err)
		}
		row, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
			UserID: p.UserID, Kind: "PASSKEY", PublicKey: key.Public, CredentialID: cid, Label: passkeyRootLabel,
			ChainSeq: 0, LinkEnvelope: canonical,
		})
		if err != nil {
			if isUniqueViolation(err) {
				return conflict("device_key_duplicate", "this passkey is already in the chain")
			}
			return internalErr(err)
		}
		if err := s.recordKeyAdded(ctx, q, p.UserID, row); err != nil {
			return err
		}
		if err := s.recordChainCreated(ctx, q, p.UserID, row, "passkey", passkeyRootLabel); err != nil {
			return err
		}
		out = deviceKeyJSON(row)
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// recordKeyAdded feeds and audits one new chain entry, inside the caller's transaction.
func (s *Server) recordKeyAdded(ctx context.Context, q *db.Queries, userID uuid.UUID, key db.UserDeviceKey) error {
	if _, err := store.AppendFeed(ctx, q, "user_chain", nil, map[string]any{
		"userId": userID.String(), "deviceKeyId": key.ID.String(), "keyId": policy.KeyIDFor(key.PublicKey),
		"kind": key.Kind, "publicKey": policy.EncodeBase64URL(key.PublicKey), "chainSeq": key.ChainSeq, "revoked": false,
	}); err != nil {
		return internalErr(err)
	}
	return s.audit(ctx, q, userID, nil, "device_key.added", key.Kind, map[string]any{"chainSeq": key.ChainSeq})
}

// recordChainCreated queues connect.chain_created for a new chain root (PROTOCOL.md 12.1, 2026-11-30).
// method is "passkey" or "first_use"; label is the device label shown in the notice.
func (s *Server) recordChainCreated(ctx context.Context, q *db.Queries, userID uuid.UUID, root db.UserDeviceKey, method, label string) error {
	if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicChainCreated + ":" + root.ID.String(),
		Topic:     notifybridge.TopicChainCreated,
		Recipient: userID.String(),
		Data: map[string]any{
			"chainRootKeyId": policy.KeyIDFor(root.PublicKey), "deviceLabel": label, "method": method,
		},
	}); err != nil {
		return internalErr(err)
	}
	return nil
}

// recordChainReset queues connect.chain_reset when a chain is reset (CONNECT_CHAIN_RESET_NOTIFY; off until Portal
// allows the topic). Its data is exactly {chainRootKeyId, reason}: chainRootKeyId is the root the reset replaced
// (null when there was none) and reason is "reset". It is keyed by the new root row, so a retried reset queues it
// once. It is queued before the new root's chain_created, and the outbox keeps the two in that order.
func (s *Server) recordChainReset(ctx context.Context, q *db.Queries, userID uuid.UUID, newRoot db.UserDeviceKey, previousRoot *db.UserDeviceKey) error {
	if !s.cfg.ChainResetNotify {
		return nil
	}
	var replaced any
	if previousRoot != nil {
		replaced = policy.KeyIDFor(previousRoot.PublicKey)
	}
	return notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicChainReset + ":" + newRoot.ID.String(),
		Topic:     notifybridge.TopicChainReset,
		Recipient: userID.String(),
		Data:      map[string]any{"chainRootKeyId": replaced, "reason": "reset"},
	})
}

// revokeOptions are the choices of a revocation (PROTOCOL.md 12.1, Q15 follow-ups).
type revokeOptions struct {
	// Lost is recorded on the audit and feed items. It changes no access by itself.
	Lost bool `json:"lost"`
	// AlsoRemoveApproved revokes the devices this key approved, transitively.
	AlsoRemoveApproved bool `json:"alsoRemoveApproved"`
	// AlsoRevokeGrants revokes the still-valid grants that these keys introduced into policies.
	AlsoRevokeGrants bool `json:"alsoRevokeGrants"`
}

// revokeDeviceKey handles POST /device-keys/{id}/revoke with optional {lost, alsoRemoveApproved,
// alsoRevokeGrants}. Revocation reduces access, so no signature is needed. The key stops signing and
// stops adding chain links at its revokedAtChainSeq. Earlier links and policies stay valid.
func (s *Server) revokeDeviceKey(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var opts revokeOptions
	// The body is optional: an empty body is the plain revocation.
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if err != nil {
		s.fail(w, badRequest("body_read", "the body could not be read"))
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &opts); err != nil {
			s.fail(w, badRequest("body_json", "invalid JSON"))
			return
		}
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		key, err := q.GetDeviceKey(ctx, id)
		if err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		if key.UserID != p.UserID {
			return notFound()
		}
		if key.RevokedAt.Valid {
			return conflict("device_key_revoked", "the key is already revoked")
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		revokedIDs, grantCount, err := s.revokeKeyTx(ctx, q, p.UserID, key, rows, opts)
		if err != nil {
			return err
		}
		if err := s.audit(ctx, q, p.UserID, nil, "device_key.revoked", id.String(), map[string]any{
			"revoked": len(revokedIDs), "grants": grantCount, "lost": opts.Lost,
			"alsoRemoveApproved": opts.AlsoRemoveApproved, "alsoRevokeGrants": opts.AlsoRevokeGrants,
		}); err != nil {
			return err
		}
		out = map[string]any{"revokedDeviceKeyIds": revokedIDs, "revokedGrants": grantCount}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// revokeKeyTx revokes one chain key, its bound grants, and (per options) the devices it approved and
// the grants it introduced. rows is the user's chain as read in the same transaction.
func (s *Server) revokeKeyTx(ctx context.Context, q *db.Queries, actor uuid.UUID, key db.UserDeviceKey, rows []db.UserDeviceKey, opts revokeOptions) ([]string, int, error) {
	seq := len(rows)
	revoked, err := q.RevokeDeviceKey(ctx, db.RevokeDeviceKeyParams{
		ID: key.ID, UserID: key.UserID, RevokedAtChainSeq: pgtype.Int4{Int32: int32(seq), Valid: true}, //nolint:gosec // chain lengths are small
	})
	if err != nil {
		return nil, 0, internalErr(err)
	}
	keyID := policy.KeyIDFor(revoked.PublicKey)
	head, err := headAtChainSeq(rows, int32(seq)) //nolint:gosec // chain lengths are small
	if err != nil {
		return nil, 0, err
	}
	// Q15: the key is inactive everywhere, so it goes on the global feed once. The head is the canonical chain
	// head at revokedAtChainSeq, so a relay or daemon can refuse links by the key that sit on a fork (PROTOCOL.md 12.1a).
	if _, err := store.AppendFeed(ctx, q, "revocation", nil, map[string]any{
		"revocationKind": "device_key", "keyId": keyID, "revokedAtChainSeq": seq, "revokedAtHeadHash": head, "lost": opts.Lost,
	}); err != nil {
		return nil, 0, internalErr(err)
	}
	if _, err := store.AppendFeed(ctx, q, "user_chain", nil, map[string]any{
		"userId": key.UserID.String(), "deviceKeyId": key.ID.String(), "keyId": keyID, "revoked": true,
	}); err != nil {
		return nil, 0, internalErr(err)
	}
	// A Passkey that leaves the chain takes the browser keys it delegated with it, at the same position.
	if revoked.Kind == "PASSKEY" {
		if err := s.revokeSessionKeysOfPasskey(ctx, q, key.UserID, keyID, sessionkeys.Position{ChainSeq: seq, HeadHash: head}); err != nil {
			return nil, 0, err
		}
	}
	ids := []string{key.ID.String()}
	grantCount := 0
	// Grants bound to the device are always revoked with it.
	bound, err := q.RevokeGrantsByDeviceKey(ctx, db.RevokeGrantsByDeviceKeyParams{
		DeviceKeyID: uuid.NullUUID{UUID: key.ID, Valid: true}, RevokedByID: uuid.NullUUID{UUID: actor, Valid: true},
	})
	if err != nil {
		return nil, 0, internalErr(err)
	}
	grantCount += len(bound)
	for _, g := range bound {
		if err := s.appendGrantRevocation(ctx, q, g.MachineID, g.ID); err != nil {
			return nil, 0, err
		}
	}
	if opts.AlsoRevokeGrants {
		introduced, err := q.ListActiveGrantsIntroducedBy(ctx, pgtype.Text{String: keyID, Valid: true})
		if err != nil {
			return nil, 0, internalErr(err)
		}
		for _, g := range introduced {
			if _, err := q.RevokeGrant(ctx, db.RevokeGrantParams{ID: g.ID, MachineID: g.MachineID, RevokedByID: uuid.NullUUID{UUID: actor, Valid: true}}); err != nil {
				if noRows(err) {
					continue
				}
				return nil, 0, internalErr(err)
			}
			grantCount++
			if err := s.appendGrantRevocation(ctx, q, g.MachineID, g.ID); err != nil {
				return nil, 0, err
			}
		}
	}
	if opts.AlsoRemoveApproved {
		for _, child := range approvedBy(rows, key.ID) {
			sub, n, err := s.revokeKeyTx(ctx, q, actor, child, rows, opts)
			if err != nil {
				return nil, 0, err
			}
			ids = append(ids, sub...)
			grantCount += n
		}
	}
	return ids, grantCount, nil
}

func (s *Server) appendGrantRevocation(ctx context.Context, q *db.Queries, machineID uuid.UUID, grantID uuid.UUID) error {
	mid := machineID
	if _, err := store.AppendFeed(ctx, q, "revocation", &mid, map[string]any{"revocationKind": "grant", "grantId": grantID.String()}); err != nil {
		return internalErr(err)
	}
	return s.refreshAccessViews(ctx, q, machineID)
}

// approvedBy returns the active keys that were signed directly by keyID.
func approvedBy(rows []db.UserDeviceKey, keyID uuid.UUID) []db.UserDeviceKey {
	var out []db.UserDeviceKey
	for _, k := range rows {
		if !k.RevokedAt.Valid && k.SignedByID.Valid && k.SignedByID.UUID == keyID {
			out = append(out, k)
		}
	}
	return out
}

// revocationPreview handles GET /device-keys/{id}/revoke-preview. It lists the devices the key
// approved (transitively, with depth) and the still-valid grants the key and those devices
// introduced, so the owner sees what the options would remove before confirming.
func (s *Server) revocationPreview(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	q := s.st.Queries()
	key, err := q.GetDeviceKey(ctx, id)
	if err != nil {
		if noRows(err) {
			s.fail(w, notFound())
			return
		}
		s.fail(w, internalErr(err))
		return
	}
	if key.UserID != p.UserID {
		s.fail(w, notFound())
		return
	}
	rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	type node struct {
		key   db.UserDeviceKey
		depth int
	}
	var approved []map[string]any
	all := []uuid.UUID{key.ID}
	frontier := []node{{key: key, depth: 0}}
	for len(frontier) > 0 {
		cur := frontier[0]
		frontier = frontier[1:]
		for _, child := range approvedBy(rows, cur.key.ID) {
			item := deviceKeyJSON(child)
			item["depth"] = cur.depth + 1
			approved = append(approved, item)
			all = append(all, child.ID)
			frontier = append(frontier, node{key: child, depth: cur.depth + 1})
		}
	}
	var grants []map[string]any
	for _, kid := range all {
		gs, err := q.ListActiveGrantsIntroducedBy(ctx, pgtype.Text{String: policy.KeyIDFor(keyPublic(rows, kid)), Valid: true})
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		for _, g := range gs {
			grants = append(grants, map[string]any{
				"id": g.ID.String(), "machineId": g.MachineID.String(), "expiresAt": timeOrNil(g.ExpiresAt),
				"introducedByKeyId": policy.KeyIDFor(keyPublic(rows, kid)),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keyId": policy.KeyIDFor(key.PublicKey), "approvedDevices": approved, "grants": grants,
	})
}

// keyPublic returns the public key of the chain row with the given ID.
func keyPublic(rows []db.UserDeviceKey, id uuid.UUID) []byte {
	for _, k := range rows {
		if k.ID == id {
			return k.PublicKey
		}
	}
	return nil
}

var _ = pgtype.Text{}

// hasControlRune reports whether s has a control character. Labels reach Portal's notifications
// (deviceLabel, PROTOCOL.md 12.1, 2026-11-30), so they must be plain text.
func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
