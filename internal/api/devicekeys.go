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

	"github.com/ncku-hsulab/hsulab-connect/internal/adminnotify"
	"github.com/ncku-hsulab/hsulab-connect/internal/auth"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/chainentry"
	"github.com/ncku-hsulab/hsulab-connect/internal/devicechain"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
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

// listDeviceKeys handles GET /device-keys. It returns the caller's chain once (links, root first) and its keys. Each
// key's proofLength is how many links from the root prove it as a signer (devicechain.ProofLengths): a client signs
// with links[:proofLength] of its key, and an enrollment approval, which extends the head, with every link.
func (s *Server) listDeviceKeys(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.st.Queries().ListDeviceKeysForUser(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	root, _ := chainRootKeyID(rows)
	lengths, err := devicechain.ProofLengths(rows)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	links := make([]json.RawMessage, 0, len(rows))
	for i, k := range rows {
		item := deviceKeyJSON(k)
		item["proofLength"] = lengths[i]
		items = append(items, item)
		links = append(links, json.RawMessage(k.LinkEnvelope))
	}
	// Browser session keys are listed apart from the chain: they are not members of it (PROTOCOL.md 12.3.9).
	sessions, err := s.listSessionKeys(r.Context(), p)
	if err != nil {
		s.fail(w, err)
		return
	}
	retired, err := s.st.Queries().ListRetiredDeviceKeys(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	retiredIDs := make([]string, 0, len(retired))
	for _, pub := range retired {
		retiredIDs = append(retiredIDs, policy.KeyIDFor(pub))
	}
	slices.Sort(retiredIDs)
	writeJSON(w, http.StatusOK, map[string]any{
		"userId": p.UserID.String(), "chainRootKeyId": root, "links": links, "items": items, "sessionKeys": sessions,
		"retiredKeyIds": retiredIDs,
	})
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
//   - {kind, label, publicKey, link}: any later link, signed by a key of the chain or, for a Passkey, by Portal
//     (PROTOCOL.md 12.36).
//
// The link documents are verified by pkg/policy against the caller's chain; the server only stores what
// that key signed.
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
		if err := lockOwnChain(ctx, q, p); err != nil {
			return err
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
		if len(rows) == 0 {
			// Every chain root is a Passkey (PROTOCOL.md 12.1c, M3, user decision 2026-12-09). A CLI key never roots
			// a chain, with or without a Passkey on the account: the passkey roots the chain (the {passkeyRoot, link}
			// or {chainRoot} bodies), and an account without one must register a Passkey first.
			return &problemError{
				status: http.StatusForbidden, code: "passkey_root_required",
				title: "A chain must be rooted by a Passkey: add a Passkey to this account first",
			}
		}
		link, _, err := chain.AcceptLink(env, s.policyVerifier())
		if err != nil {
			return rejectPolicy(err)
		}
		if link.NewKey.PublicKey != body.PublicKey && policy.EncodeBase64URL(pub) != link.NewKey.PublicKey {
			return unprocessable("key_mismatch", "publicKey differs from the signed link")
		}
		if linkKind(link) != body.Kind {
			return unprocessable("device_key_kind", "the signed link adds a different kind of key")
		}
		if link.Label != body.Label {
			return unprocessable("label_mismatch", "label differs from the signed link")
		}
		var credentialID []byte
		if body.CredentialID != "" {
			if credentialID, err = policy.DecodeBase64URL(body.CredentialID); err != nil {
				return unprocessable("credential_id", "credentialId must be base64url")
			}
		}
		key, err := s.insertLink(ctx, q, p, rows, env, link, credentialID)
		if err != nil {
			return err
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

// linkKind is the stored kind of the key that a link adds.
func linkKind(link policy.DeviceLink) string {
	switch {
	case link.Kind == policy.KindMachine:
		return "MACHINE"
	case link.NewKey.Type == policy.KeyTypeWebAuthn:
		return "PASSKEY"
	}
	return "CLI"
}

// insertLink stores a link that the caller's chain accepted, and feeds and audits the key it adds. rows is that chain.
// Every link except a MACHINE link is stored here, so no route can skip these checks.
func (s *Server) insertLink(ctx context.Context, q *db.Queries, p principal, rows []db.UserDeviceKey, env policy.Envelope, link policy.DeviceLink, credentialID []byte) (db.UserDeviceKey, error) {
	pub, err := policy.DecodeBase64URL(link.NewKey.PublicKey)
	if err != nil {
		return db.UserDeviceKey{}, unprocessable("key_invalid", "the signed link names a key that is not base64url")
	}
	kind := linkKind(link)
	if kind == "PASSKEY" {
		// A signature has no end date, a registration has: a signed link may be older than the removal of its Passkey.
		if err := requirePasskeyRegistered(ctx, q, p.UserID, pub); err != nil {
			return db.UserDeviceKey{}, err
		}
	}
	signedBy, signature, err := linkSigner(rows, env)
	if err != nil {
		return db.UserDeviceKey{}, err
	}
	if err := refuseRevokedKey(ctx, q, p.UserID, pub, "device_key_revoked"); err != nil {
		return db.UserDeviceKey{}, err
	}
	entry, err := chainentry.Entry(env)
	if err != nil {
		return db.UserDeviceKey{}, internalErr(err)
	}
	key, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: p.UserID, Kind: kind, PublicKey: pub, CredentialID: credentialID, Label: link.Label,
		SignedByID: signedBy, Signature: signature,
		ChainSeq:     int32(link.ChainSeq), //nolint:gosec // chain positions are small
		LinkEnvelope: entry,
	})
	if err != nil {
		if isUniqueViolation(err) {
			return db.UserDeviceKey{}, conflict("device_key_duplicate", "this key is already in the chain")
		}
		return db.UserDeviceKey{}, internalErr(err)
	}
	if err := s.recordKeyAdded(ctx, q, p.UserID, key); err != nil {
		return db.UserDeviceKey{}, err
	}
	if err := s.recordAutomationSigned(ctx, q, env, nil); err != nil {
		return db.UserDeviceKey{}, err
	}
	return key, nil
}

// linkSigner returns the row of the key that signed a link the chain accepted, and its signature. A link that Portal
// signed has no such row: Portal's key is not in the chain (PROTOCOL.md 12.36).
func linkSigner(rows []db.UserDeviceKey, env policy.Envelope) (uuid.NullUUID, []byte, error) {
	sig := env.Signatures[0]
	signature, err := policy.DecodeBase64URL(sig.Signature)
	if err != nil {
		return uuid.NullUUID{}, nil, unprocessable("signature_encoding", "signature is not base64url")
	}
	if sig.Type == policy.SignaturePortal {
		return uuid.NullUUID{}, signature, nil
	}
	key, live := devicechain.LiveSignerOf(rows, env)
	if !live {
		return uuid.NullUUID{}, nil, unprocessable("signer_not_in_chain", "the signing key is not an active chain key")
	}
	return uuid.NullUUID{UUID: key.ID, Valid: true}, signature, nil
}

// requirePasskeyRegistered refuses a passkey that Portal does not list as a signing-capable passkey of userID now
// (P1 users[].passkeyKeyIds, PROTOCOL.md 12.1a). A key ID is sha256: plus the hex SHA-256 of the COSE_Key bytes, as
// stored. A missing list is empty, so nothing is accepted until Portal sends it. Whoever stores the key calls this in
// the transaction that stores it, after lockOwnChain.
func requirePasskeyRegistered(ctx context.Context, q *db.Queries, userID uuid.UUID, cose []byte) error {
	user, err := q.GetDirectoryUser(ctx, userID)
	if err != nil {
		return internalErr(err)
	}
	if slices.Contains(user.PasskeyKeyIds, policy.KeyIDFor(cose)) {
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
		if err := lockOwnChain(ctx, q, p); err != nil {
			return err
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
	canonical, err := chainentry.Entry(env)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := lockOwnChain(ctx, q, p); err != nil {
			return err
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
		if err := requirePasskeyRegistered(ctx, q, p.UserID, cose); err != nil {
			return err
		}
		issued := doc.IssuedAt.Time
		if !auth.RecentSignIn(issued, s.now()) {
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
		if err := s.recordAutomationSigned(ctx, q, env, nil); err != nil {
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
type revokeOptions = devicechain.RevokeOptions

// revokeDeviceKey handles POST /device-keys/{id}/revoke. The body holds the options and documents: one signed
// hsulab.key-revocation/1 envelope for each key the revocation revokes, at the position GET revoke-preview names. A
// revocation without its documents is refused (protocol v0.9). Revocation reduces access, but the key's record must be
// provable on its own: the relay and the daemons take the document as the evidence.
func (s *Server) revokeDeviceKey(w http.ResponseWriter, r *http.Request, p principal) {
	id, err := pathUUID(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	var body struct {
		revokeOptions
		Documents []json.RawMessage `json:"documents"`
	}
	// The body is optional for the options, but documents are required for any revocation.
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		s.fail(w, badRequest("body_read", "the body could not be read"))
		return
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			s.fail(w, badRequest("body_json", "invalid JSON"))
			return
		}
	}
	opts := body.revokeOptions
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		// The lock comes first: a link that the key signs at the same time is either in the plan or refused.
		if err := lockOwnChain(ctx, q, p); err != nil {
			return err
		}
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
		plan, seq, head, err := devicechain.Plan(rows, key, opts)
		if err != nil {
			return internalErr(err)
		}
		docs, err := s.checkRevocationDocuments(ctx, q, p.UserID, rows, plan, seq, head, body.Documents)
		if err != nil {
			return err
		}
		opts.Documents = docs
		revokedIDs, grantCount, err := s.revokeKeyTx(ctx, q, p.UserID, key, rows, opts)
		if err != nil {
			return err
		}
		planIDs := make([]string, 0, len(plan))
		for _, k := range plan {
			planIDs = append(planIDs, policy.KeyIDFor(k.PublicKey))
		}
		if err := adminnotify.KeysRevoked(ctx, q, p.UserID, planIDs); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, nil, "device_key.revoked", id.String(), map[string]any{
			"revoked": len(revokedIDs), "grants": grantCount, "lost": opts.Lost,
			"alsoRemoveApproved": opts.AlsoRemoveApproved, "alsoRevokeGrants": opts.AlsoRevokeGrants,
			"documents": len(docs),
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

// checkRevocationDocuments verifies the documents of a revocation: one hsulab.key-revocation/1 per key of plan, each signed
// (self path or administrator Passkey, VerifyKeyRevocation), for this user, at the plan's position, and issued recently.
// It returns the canonical envelope of each key, which RevokeKey stores and the feed carries.
func (s *Server) checkRevocationDocuments(ctx context.Context, q *db.Queries, userID uuid.UUID, rows []db.UserDeviceKey, plan []db.UserDeviceKey, seq uint64, head string, raw []json.RawMessage) (map[string][]byte, error) {
	if len(raw) == 0 {
		return nil, unprocessable("revocation_documents_required", "every revoked key needs a signed hsulab.key-revocation/1 document (GET revoke-preview lists them)")
	}
	admins, err := s.trustedAdmins(ctx, q)
	if err != nil {
		return nil, err
	}
	own, others, err := s.revocationPins(ctx, q, userID, rows)
	if err != nil {
		return nil, err
	}
	revoked, err := revokedSignerKeys(ctx, q, slices.Concat(own, others))
	if err != nil {
		return nil, err
	}
	verifier, adminIDs := s.policyVerifier(), adminUserIDs(admins)
	want := map[string]bool{}
	for _, k := range plan {
		want[policy.KeyIDFor(k.PublicKey)] = true
	}
	out := map[string][]byte{}
	for _, item := range raw {
		env, err := policy.DecodeEnvelope(item)
		if err != nil {
			return nil, unprocessable("revocation_document_invalid", "document: "+err.Error())
		}
		// The self path first, then the administrator path, as VerifyKeyRevocation orders them. One key may be in the
		// chains of both, so the pins of the path that took the signature also decide whether its signer is revoked.
		pins := own
		doc, err := verifier.VerifyKeyRevocation(env, nil, own)
		if err != nil {
			pins = others
			doc, err = verifier.VerifyKeyRevocation(env, adminIDs, others)
		}
		if err != nil {
			return nil, unprocessable("revocation_document_invalid", err.Error())
		}
		if _, err := verifier.VerifySigners(env, pins, revoked); err != nil {
			return nil, unprocessable(policy.CodeSignerRevoked, "the key that signed the document is revoked: "+err.Error())
		}
		if doc.UserID != userID.String() {
			return nil, unprocessable("revocation_document_invalid", "the document is for another user")
		}
		if !want[doc.KeyID] {
			return nil, unprocessable("revocation_document_unexpected", "the document revokes a key this revocation does not revoke: "+doc.KeyID)
		}
		if _, dup := out[doc.KeyID]; dup {
			return nil, unprocessable("revocation_document_duplicate", "two documents revoke "+doc.KeyID)
		}
		if doc.RevokedAtChainSeq != seq || doc.RevokedAtHeadHash != head {
			return nil, unprocessable("revocation_position_mismatch", "the document's chain position is not the chain's current position")
		}
		if err := s.checkIssuedAtRecent(doc.IssuedAt.Time); err != nil {
			return nil, err
		}
		canonical, err := chainentry.FlattenProofs(env).Canonical()
		if err != nil {
			return nil, internalErr(err)
		}
		out[doc.KeyID] = canonical
	}
	for keyID := range want {
		if _, ok := out[keyID]; !ok {
			return nil, unprocessable("revocation_documents_incomplete", "a revoked key has no document: "+keyID)
		}
	}
	return out, nil
}

// revocationPins are the chains a revocation document may be signed by: own is the user's chain root (the self path), and
// others are the Passkey chains of the other trusted administrators (the administrator path).
func (s *Server) revocationPins(ctx context.Context, q *db.Queries, userID uuid.UUID, rows []db.UserDeviceKey) (own, others []policy.SignerChain, err error) {
	if root, ok := chainRootKeyID(rows); ok {
		own = append(own, policy.SignerChain{UserID: userID.String(), RootKeyID: root})
	}
	admins, err := s.trustedPins(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range admins {
		if p.UserID != userID.String() {
			others = append(others, p)
		}
	}
	return own, others, nil
}

// revocationDocuments is what a client signs to revoke the keys of plan (devicechain.Plan): one hsulab.key-revocation/1
// document per key, all at the plan's position, which is seq and head. rows is the user's whole chain: each envelope
// carries it as its one chain proof, which the position is checked against (protocol v0.9).
func (s *Server) revocationDocuments(userID uuid.UUID, rows, plan []db.UserDeviceKey, seq uint64, head string) (map[string]any, error) {
	issued := policy.NewTimestamp(s.now())
	docs := make([]map[string]any, 0, len(plan))
	for _, k := range plan {
		docs = append(docs, map[string]any{"keyId": policy.KeyIDFor(k.PublicKey), "document": policy.KeyRevocation{
			Type: policy.TypeKeyRevocation, UserID: userID.String(), KeyID: policy.KeyIDFor(k.PublicKey),
			RevokedAtChainSeq: seq, RevokedAtHeadHash: head, IssuedAt: issued,
		}})
	}
	links, err := devicechain.Links(rows)
	if err != nil {
		return nil, internalErr(err)
	}
	return map[string]any{
		"revokedAtChainSeq": seq, "revokedAtHeadHash": head,
		"documents": docs, "chains": []policy.ChainProof{{Links: links}},
	}, nil
}

// revokeKeyTx revokes one chain key, its bound grants, and (per options) the devices it approved and
// the grants it introduced. rows is the user's chain as read in the same transaction.
func (s *Server) revokeKeyTx(ctx context.Context, q *db.Queries, actor uuid.UUID, key db.UserDeviceKey, rows []db.UserDeviceKey, opts revokeOptions) ([]string, int, error) {
	ids, n, err := devicechain.RevokeKey(ctx, q, actor, key, rows, opts)
	if err != nil {
		return nil, 0, internalErr(err)
	}
	return ids, n, nil
}

// approvedBy returns the active keys that were signed directly by keyID.
func approvedBy(rows []db.UserDeviceKey, keyID uuid.UUID) []db.UserDeviceKey {
	return devicechain.ApprovedBy(rows, keyID)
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
		gs, err := q.ListActiveGrantsIntroducedBy(ctx, db.ListActiveGrantsIntroducedByParams{
			IntroducedByUserID: uuid.NullUUID{UUID: p.UserID, Valid: true},
			IntroducedByKeyID:  pgtype.Text{String: policy.KeyIDFor(keyPublic(rows, kid)), Valid: true},
		})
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
	// The documents and the closing connections come from one plan, so the person signs for what they were shown.
	plan, seq, head, err := devicechain.Plan(rows, key, revokeOptions{AlsoRemoveApproved: r.URL.Query().Get("alsoRemoveApproved") == "true"})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	docs, err := s.revocationDocuments(p.UserID, rows, plan, seq, head)
	if err != nil {
		s.fail(w, err)
		return
	}
	connections, err := meshConnections(ctx, q, p.UserID, plan)
	if err != nil {
		s.fail(w, err)
		return
	}
	out := map[string]any{
		"keyId": policy.KeyIDFor(key.PublicKey), "approvedDevices": approved, "grants": grants,
		"connections": connections,
	}
	for k, v := range docs {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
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

// revocationIssuedMaxAge bounds a revocation document's issuedAt: at most this old at acceptance (and at most
// issuedAtFutureSkew ahead of Connect's clock).
const revocationIssuedMaxAge = 2 * time.Minute

// checkIssuedAtRecent requires a revocation document's issuedAt to be recent (see revocationIssuedMaxAge).
func (s *Server) checkIssuedAtRecent(issued time.Time) error {
	d := s.now().Sub(issued)
	if d > revocationIssuedMaxAge || d < -issuedAtFutureSkew {
		return unprocessable("issued_at_not_recent", "the document's issuedAt must be at most 2 minutes old and at most 30 seconds ahead of Connect's clock")
	}
	return nil
}

// adminUserIDs returns the trusted administrator set as the user IDs VerifyKeyRevocation takes.
func adminUserIDs(admins map[uuid.UUID]bool) map[string]bool {
	out := make(map[string]bool, len(admins))
	for id := range admins {
		out[id.String()] = true
	}
	return out
}
