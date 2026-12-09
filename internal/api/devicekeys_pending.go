package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
	"github.com/ncku-hsulab/hsulab-connect/internal/pending"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Pending device-link requests (PROTOCOL.md 12.1, "PK-1 follow-ups"). A CLI that cannot link itself at sign-in
// asks for a code, shows the words of its key, and a signed-in person links it: from the dashboard with a passkey,
// or from another signing device. The server computes the link the signer must sign (the draft); a signature over
// any other bytes is refused. A code lives pendingLinkTTL and is single-use.

const pendingLinkTTL = 10 * time.Minute

// pendingAlphabet has 32 characters with no 0, O, 1 or I, so 8 characters are read aloud without confusion.
const pendingAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

const (
	pendingKindCLI     = "CLI"
	pendingKindPasskey = "PASSKEY"
)

const (
	pendingStatusPending = "PENDING"
	pendingStatusLinked  = "LINKED"
	pendingStatusExpired = "EXPIRED"
)

// newPendingCode returns a random 8-character code (32 divides 256, so every character is uniform).
func newPendingCode() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, len(buf))
	for i, b := range buf {
		out[i] = pendingAlphabet[int(b)%len(pendingAlphabet)]
	}
	return string(out), nil
}

// displayPendingCode formats a code as XXXX-XXXX.
func displayPendingCode(code string) string { return code[:4] + "-" + code[4:] }

// normalizePendingCode accepts a code with or without the dash, in any case.
func normalizePendingCode(raw string) (string, bool) {
	code := strings.ToUpper(strings.ReplaceAll(raw, "-", ""))
	if len(code) != 8 {
		return "", false
	}
	for _, c := range code {
		if !strings.ContainsRune(pendingAlphabet, c) {
			return "", false
		}
	}
	return code, true
}

func pendingStatus(req pending.DeviceLink, now time.Time) string {
	switch {
	case req.LinkedAt.Valid:
		return pendingStatusLinked
	case req.Status != pending.StatusPending || !req.ExpiresAt.Time.After(now):
		return pendingStatusExpired
	}
	return pendingStatusPending
}

// expectedLinkPayload is the canonical device link that the signer must sign for req under the current chain: the
// chain head and chainSeq come from rows, and the new key, label and Noise key come from the request. An empty
// chain is linked at chainSeq 1 with an empty prevHash, after the passkey root.
func expectedLinkPayload(userID string, rows []db.UserDeviceKey, req pending.DeviceLink) ([]byte, error) {
	seq := uint64(len(rows))
	prev := ""
	if len(rows) == 0 {
		seq = 1
	} else {
		last, err := policy.DecodeEnvelope(rows[len(rows)-1].LinkEnvelope)
		if err != nil {
			return nil, internalErr(err)
		}
		raw, err := policy.DecodeBase64URL(last.Payload)
		if err != nil {
			return nil, internalErr(err)
		}
		// A MACHINE row is an approval bundle: its head is the hash of the MACHINE link it embeds (PROTOCOL.md 12.1a).
		if prev, err = policy.ChainEntryHash(raw); err != nil {
			return nil, internalErr(err)
		}
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: seq, PrevHash: prev,
		NewKey: policy.SignerRef{
			KeyID: policy.KeyIDFor(req.PublicKey), Type: policy.KeyTypeEd25519,
			PublicKey: policy.EncodeBase64URL(req.PublicKey), Label: req.Label,
		},
		NoiseKey: policy.EncodeBase64URL(req.NoiseKey), Label: req.Label,
	}
	// A passkey joins without a Noise key: passkeys never take part in Noise (Q4).
	if req.Kind == pendingKindPasskey {
		link.NewKey.Type = policy.KeyTypeWebAuthn
		link.NoiseKey = ""
	}
	out, err := jcs.Marshal(link)
	if err != nil {
		return nil, internalErr(err)
	}
	return out, nil
}

// createPendingLink handles POST /device-keys/pending {publicKey, noiseKey, label} for a CLI key, or
// {kind: "PASSKEY", publicKey, credentialId, label} for a passkey of the caller that another signing device approves
// (a chain started by the CLI gains a passkey with `hsulab device approve`, signing UX 2026-12-03).
func (s *Server) createPendingLink(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Kind         string `json:"kind"`
		PublicKey    string `json:"publicKey"`
		NoiseKey     string `json:"noiseKey"`
		CredentialID string `json:"credentialId"`
		Label        string `json:"label"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	switch body.Kind {
	case "", pendingKindCLI:
	case pendingKindPasskey:
		s.createPendingPasskeyLink(w, r, p, body.PublicKey, body.CredentialID, body.Label)
		return
	default:
		s.fail(w, unprocessable("device_key_kind", "kind must be CLI or PASSKEY"))
		return
	}
	pub, err := policy.DecodeBase64URL(body.PublicKey)
	if err != nil || len(pub) != 32 {
		s.fail(w, unprocessable("key_invalid", "publicKey must be a base64url Ed25519 key (32 bytes)"))
		return
	}
	noise, err := policy.DecodeBase64URL(body.NoiseKey)
	if err != nil || len(noise) != 32 {
		s.fail(w, unprocessable("noise_key_invalid", "noiseKey must be a base64url X25519 key (32 bytes)"))
		return
	}
	if !validDeviceLabel(body.Label) {
		s.fail(w, unprocessable("device_key_label", "label must be 1..80 characters with no control characters"))
		return
	}
	ctx := r.Context()
	rows, err := s.st.Queries().ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	for _, k := range rows {
		if bytes.Equal(k.PublicKey, pub) {
			s.fail(w, conflict("device_key_duplicate", "this key is already in the chain"))
			return
		}
	}
	if len(rows) == 0 && !p.HasPasskey {
		// Without a passkey the first CLI key is the chain root, trusted on first use at sign-in.
		s.fail(w, conflict("first_use_root", "this account has no passkey: run `hsulab auth login` to start the chain with this computer"))
		return
	}
	s.insertPendingLink(w, r, p, pending.DeviceLinkBody{LinkKind: pendingKindCLI, PublicKey: pub, NoiseKey: noise, Label: body.Label})
}

// createPendingPasskeyLink creates a pending link that adds one of the caller's registered passkeys to a chain that
// exists. An empty chain is rooted by the passkey itself (POST /device-keys {chainRoot}), so it is refused here.
func (s *Server) createPendingPasskeyLink(w http.ResponseWriter, r *http.Request, p principal, publicKey, credentialID, label string) {
	cose, err := policy.DecodeBase64URL(publicKey)
	if err != nil || len(cose) == 0 || len(cose) > 1024 {
		s.fail(w, unprocessable("key_invalid", "publicKey must be the passkey's COSE key"))
		return
	}
	if _, err := policy.NewWebAuthnKey(cose); err != nil {
		s.fail(w, unprocessable("key_invalid", "this passkey cannot sign (ES256 or EdDSA only)"))
		return
	}
	cid, err := policy.DecodeBase64URL(credentialID)
	if err != nil || len(cid) == 0 || len(cid) > 1024 {
		s.fail(w, unprocessable("credential_id", "credentialId must be base64url"))
		return
	}
	if !validDeviceLabel(label) {
		s.fail(w, unprocessable("device_key_label", "label must be 1..80 characters with no control characters"))
		return
	}
	if err := requirePasskeyRegistered(p, cose); err != nil {
		s.fail(w, err)
		return
	}
	rows, err := s.st.Queries().ListDeviceKeysForUser(r.Context(), p.UserID)
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	if len(rows) == 0 {
		s.fail(w, conflict("chain_empty", "this account has no chain yet: the passkey starts it (POST /device-keys {chainRoot})"))
		return
	}
	for _, k := range rows {
		if !k.RevokedAt.Valid && bytes.Equal(k.PublicKey, cose) {
			s.fail(w, conflict("device_key_duplicate", "this passkey is already in the chain"))
			return
		}
	}
	s.insertPendingLink(w, r, p, pending.DeviceLinkBody{LinkKind: pendingKindPasskey, PublicKey: cose, Label: label, CredentialID: cid})
}

// insertPendingLink stores a new device link under a fresh code and answers 201.
func (s *Server) insertPendingLink(w http.ResponseWriter, r *http.Request, p principal, body pending.DeviceLinkBody) {
	now := s.now()
	expires := now.Add(pendingLinkTTL)
	var code string
	for attempt := 0; ; attempt++ {
		var err error
		code, err = newPendingCode()
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		_, err = pending.Create(r.Context(), s.st.Queries(), pending.New{
			Kind: pending.KindDeviceLink, UserID: p.UserID, Code: code, Body: body, Now: now, ExpiresAt: expires,
		})
		if err == nil {
			break
		}
		if !isUniqueViolation(err) || attempt >= 4 {
			s.fail(w, internalErr(err))
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"code":      displayPendingCode(code),
		"words":     wordlist.Fingerprint(body.PublicKey),
		"expiresAt": expires,
	})
}

// listPendingLinks handles GET /device-link-requests: the caller's open requests, newest first. The dashboard uses it to
// continue a CLI sign-in on the same page: the CLI asks for a code right after its tokens arrive, and the page that
// approved the sign-in picks up the request for the key the CLI sent (signing UX, 2026-12-03).
func (s *Server) listPendingLinks(w http.ResponseWriter, r *http.Request, p principal) {
	rows, err := s.st.Queries().ListOpenPendingDecisions(r.Context(), db.ListOpenPendingDecisionsParams{
		Kind: pending.KindDeviceLink, UserID: p.UserID, Now: pgTimestamp(s.now()), MaxRows: 20,
	})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		req, err := pending.DeviceLinkOf(row)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		items = append(items, map[string]any{
			"code":      displayPendingCode(req.Code),
			"kind":      req.Kind,
			"label":     req.Label,
			"keyId":     policy.KeyIDFor(req.PublicKey),
			"words":     wordlist.Fingerprint(req.PublicKey),
			"expiresAt": req.ExpiresAt.Time,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// loadPendingLink returns the request for code when the caller owns it. Other people's codes look absent.
func (s *Server) loadPendingLink(ctx context.Context, p principal, rawCode string) (pending.DeviceLink, error) {
	code, ok := normalizePendingCode(rawCode)
	if !ok {
		return pending.DeviceLink{}, notFound()
	}
	req, err := pending.GetDeviceLink(ctx, s.st.Queries(), code)
	if err != nil {
		if noRows(err) {
			return pending.DeviceLink{}, notFound()
		}
		return pending.DeviceLink{}, internalErr(err)
	}
	if req.UserID != p.UserID {
		return pending.DeviceLink{}, notFound()
	}
	return req, nil
}

// getPendingLink handles GET /device-keys/pending/{code}. The CLI polls status; the dashboard reads the draft
// it signs (pending requests only).
func (s *Server) getPendingLink(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	req, err := s.loadPendingLink(ctx, p, r.PathValue("code"))
	if err != nil {
		s.fail(w, err)
		return
	}
	status := pendingStatus(req, s.now())
	out := map[string]any{
		"code":      displayPendingCode(req.Code),
		"kind":      req.Kind,
		"keyId":     policy.KeyIDFor(req.PublicKey),
		"label":     req.Label,
		"words":     wordlist.Fingerprint(req.PublicKey),
		"publicKey": policy.EncodeBase64URL(req.PublicKey),
		"status":    status,
		"expiresAt": req.ExpiresAt.Time,
	}
	if req.LinkedAt.Valid {
		out["linkedAt"] = req.LinkedAt.Time
	}
	if status == pendingStatusPending {
		rows, err := s.st.Queries().ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			s.fail(w, internalErr(err))
			return
		}
		payload, err := expectedLinkPayload(p.UserID.String(), rows, req)
		if err != nil {
			s.fail(w, err)
			return
		}
		out["draft"] = map[string]any{
			"userId":     p.UserID.String(),
			"chainSeq":   uint64(max(len(rows), 1)),
			"prevHash":   prevHashOf(payload, rows),
			"emptyChain": len(rows) == 0,
			"payload":    policy.EncodeBase64URL(payload),
			"challenge":  policy.HashBase64URL(payload),
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// prevHashOf returns the prevHash of an expected link: empty for an empty chain, else the hash of the chain head.
func prevHashOf(payload []byte, rows []db.UserDeviceKey) string {
	if len(rows) == 0 {
		return ""
	}
	var link struct {
		PrevHash string `json:"prevHash"`
	}
	_ = json.Unmarshal(payload, &link)
	return link.PrevHash
}

// linkPendingDevice handles POST /device-keys/pending/{code}/link {link, passkeyRoot?}. The link must be the
// expected link byte for byte. An empty chain needs passkeyRoot; a chain that exists needs a signature by one of
// its active keys.
func (s *Server) linkPendingDevice(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Link        json.RawMessage  `json:"link"`
		PasskeyRoot *passkeyRootBody `json:"passkeyRoot"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if !present(body.Link) {
		s.fail(w, unprocessable("document_invalid", "link is required"))
		return
	}
	env, err := policy.DecodeEnvelope(body.Link)
	if err != nil {
		s.fail(w, unprocessable("document_invalid", err.Error()))
		return
	}
	if len(env.Signatures) != 1 {
		s.fail(w, unprocessable("signature_count", "the link needs exactly one signature"))
		return
	}
	ctx := r.Context()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockDeviceChain(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		code, ok := normalizePendingCode(r.PathValue("code"))
		if !ok {
			return notFound()
		}
		req, err := pending.GetDeviceLink(ctx, q, code)
		if err != nil {
			if noRows(err) {
				return notFound()
			}
			return internalErr(err)
		}
		if req.UserID != p.UserID {
			return notFound()
		}
		switch pendingStatus(req, s.now()) {
		case pendingStatusLinked:
			return conflict("request_used", "this code was already used")
		case pendingStatusExpired:
			return &problemError{status: http.StatusGone, code: "request_expired", title: "This code expired; start a new request"}
		}
		rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
		if err != nil {
			return internalErr(err)
		}
		expected, err := expectedLinkPayload(p.UserID.String(), rows, req)
		if err != nil {
			return err
		}
		if !bytes.Equal(expected, mustDecodeB64(env.Payload)) {
			return unprocessable("link_mismatch", "the signed link is not the link for this request; sign the draft that the server returned")
		}
		var key db.UserDeviceKey
		if len(rows) == 0 && req.Kind == pendingKindPasskey {
			return conflict("chain_empty", "the chain was reset: start it with the passkey instead")
		}
		if len(rows) == 0 {
			if body.PasskeyRoot == nil {
				return unprocessable("passkey_root_missing", "an empty chain needs passkeyRoot: the passkey that signed the link")
			}
			if !p.HasPasskey {
				return unprocessable("passkey_not_registered", "this account has no passkey to root its chain")
			}
			cid, pub, err := decodePasskeyRoot(*body.PasskeyRoot)
			if err != nil {
				return err
			}
			rootEnv, err := policy.PasskeyRootDescriptor(p.UserID.String(), cid, pub)
			if err != nil {
				return rejectPolicy(err)
			}
			key, err = s.storePasskeyRootLink(ctx, q, p, rootEnv, cid, pub, env)
			if err != nil {
				return err
			}
		} else {
			if body.PasskeyRoot != nil {
				return conflict("chain_exists", "the chain already has a root; post the link without passkeyRoot")
			}
			key, err = s.storeChainLink(ctx, q, p, rows, env, req)
			if err != nil {
				return err
			}
		}
		// Single use: only a pending, unexpired request is linked, and only once.
		if _, err := pending.Decide(ctx, q, pending.KindDeviceLink, req.ID, pending.StatusApproved, p.UserID,
			pending.DeviceLinkOutcome{LinkedKeyID: key.ID}, s.now()); err != nil {
			if errors.Is(err, pending.ErrNotPending) {
				return conflict("request_used", "this code was already used")
			}
			return internalErr(err)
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

// mustDecodeB64 decodes base64url, returning nil on failure (an empty payload never equals an expected link).
func mustDecodeB64(s string) []byte {
	raw, err := policy.DecodeBase64URL(s)
	if err != nil {
		return nil
	}
	return raw
}

// decodePasskeyRoot reads a passkey root's credential ID and COSE_Key.
func decodePasskeyRoot(root passkeyRootBody) (cid, pub []byte, err error) {
	cid, err = policy.DecodeBase64URL(root.CredentialID)
	if err != nil || len(cid) == 0 {
		return nil, nil, unprocessable("credential_id", "passkeyRoot.credentialId must be base64url")
	}
	pub, err = policy.DecodeBase64URL(root.PublicKey)
	if err != nil {
		return nil, nil, unprocessable("key_invalid", "passkeyRoot.publicKey must be base64url")
	}
	return cid, pub, nil
}

// storeChainLink verifies env as the next link of a chain that exists and stores its CLI key. It runs inside
// the caller's transaction, with the chain locked.
func (s *Server) storeChainLink(ctx context.Context, q *db.Queries, p principal, rows []db.UserDeviceKey, env policy.Envelope, req pending.DeviceLink) (db.UserDeviceKey, error) {
	chain, err := s.chainOf(ctx, rows, p.UserID.String())
	if err != nil {
		return db.UserDeviceKey{}, err
	}
	link, _, err := chain.AcceptLink(env, s.policyVerifier())
	if err != nil {
		return db.UserDeviceKey{}, rejectPolicy(err)
	}
	kind, wantType := "CLI", policy.KeyTypeEd25519
	if req.Kind == pendingKindPasskey {
		kind, wantType = "PASSKEY", policy.KeyTypeWebAuthn
		// The passkey must still be registered to the account when the link is signed, not only when it was asked for.
		if err := requirePasskeyRegistered(p, req.PublicKey); err != nil {
			return db.UserDeviceKey{}, err
		}
	}
	if link.NewKey.Type != wantType {
		return db.UserDeviceKey{}, unprocessable("device_key_kind", "the signed link adds a different kind of key than the request")
	}
	if !validDeviceLabel(link.Label) {
		return db.UserDeviceKey{}, unprocessable("device_key_label", "label must be 1..80 characters with no control characters")
	}
	newKey, err := policy.DecodeBase64URL(link.NewKey.PublicKey)
	if err != nil {
		return db.UserDeviceKey{}, unprocessable("key_invalid", "the signed link names a key that is not base64url")
	}
	signerKeyID := env.Signatures[0].KeyID
	var signedBy uuid.NullUUID
	for _, k := range rows {
		if !k.RevokedAt.Valid && policy.KeyIDFor(k.PublicKey) == signerKeyID {
			signedBy = uuid.NullUUID{UUID: k.ID, Valid: true}
			break
		}
	}
	if !signedBy.Valid {
		return db.UserDeviceKey{}, unprocessable("signer_not_in_chain", "the signing key is not an active chain key")
	}
	sig, err := policy.DecodeBase64URL(env.Signatures[0].Signature)
	if err != nil {
		return db.UserDeviceKey{}, unprocessable("signature_encoding", "signature is not base64url")
	}
	canonical, err := env.Canonical()
	if err != nil {
		return db.UserDeviceKey{}, internalErr(err)
	}
	if err := refuseRevokedKey(ctx, q, p.UserID, newKey, "device_key_revoked"); err != nil {
		return db.UserDeviceKey{}, err
	}
	key, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: p.UserID, Kind: kind, PublicKey: newKey, CredentialID: req.CredentialID, Label: link.Label,
		SignedByID: signedBy, Signature: sig,
		ChainSeq:     int32(link.ChainSeq), //nolint:gosec // chain positions are small
		LinkEnvelope: canonical,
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

// storePasskeyRootLink verifies env as the first CLI link of an empty chain, signed by the passkey (cid, pub) whose
// implicit root is rootEnv. It stores the root at chainSeq 0 and the CLI key at chainSeq 1 and queues the chain
// notice. The caller's transaction holds the chain lock.
func (s *Server) storePasskeyRootLink(ctx context.Context, q *db.Queries, p principal, rootEnv policy.Envelope, cid, pub []byte, env policy.Envelope) (db.UserDeviceKey, error) {
	if err := requirePasskeyRegistered(p, pub); err != nil {
		return db.UserDeviceKey{}, err
	}
	rootRaw, err := rootEnv.Canonical()
	if err != nil {
		return db.UserDeviceKey{}, internalErr(err)
	}
	linkCanonical, err := env.Canonical()
	if err != nil {
		return db.UserDeviceKey{}, internalErr(err)
	}
	// The implicit root is pending until the link that the same passkey signs is verified.
	_, pending, err := policy.NewDeviceChain(p.UserID.String()).AcceptLink(rootEnv, s.policyVerifier())
	if err != nil {
		return db.UserDeviceKey{}, rejectPolicy(err)
	}
	link, _, err := pending.AcceptLink(env, s.policyVerifier())
	if err != nil {
		return db.UserDeviceKey{}, rejectPolicy(err)
	}
	if link.NewKey.Type != policy.KeyTypeEd25519 {
		return db.UserDeviceKey{}, unprocessable("device_key_kind", "a passkey root starts the chain with a CLI key, not another passkey")
	}
	if !validDeviceLabel(link.Label) {
		return db.UserDeviceKey{}, unprocessable("device_key_label", "label must be 1..80 characters with no control characters")
	}
	newKey, err := policy.DecodeBase64URL(link.NewKey.PublicKey)
	if err != nil {
		return db.UserDeviceKey{}, unprocessable("key_invalid", "the signed link names a key that is not base64url")
	}
	sig, err := policy.DecodeBase64URL(env.Signatures[0].Signature)
	if err != nil {
		return db.UserDeviceKey{}, unprocessable("signature_encoding", "signature is not base64url")
	}
	rootRow, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: p.UserID, Kind: "PASSKEY", PublicKey: pub, CredentialID: cid, Label: passkeyRootLabel,
		ChainSeq: 0, LinkEnvelope: rootRaw,
	})
	if err != nil {
		if isUniqueViolation(err) {
			return db.UserDeviceKey{}, conflict("device_key_duplicate", "this passkey is already in the chain")
		}
		return db.UserDeviceKey{}, internalErr(err)
	}
	linkRow, err := q.InsertDeviceKey(ctx, db.InsertDeviceKeyParams{
		UserID: p.UserID, Kind: "CLI", PublicKey: newKey, Label: link.Label,
		SignedByID: uuid.NullUUID{UUID: rootRow.ID, Valid: true}, Signature: sig,
		ChainSeq:     int32(link.ChainSeq), //nolint:gosec // chain positions are small
		LinkEnvelope: linkCanonical,
	})
	if err != nil {
		if isUniqueViolation(err) {
			return db.UserDeviceKey{}, conflict("device_key_duplicate", "this key is already in the chain")
		}
		return db.UserDeviceKey{}, internalErr(err)
	}
	if err := s.recordKeyAdded(ctx, q, p.UserID, rootRow); err != nil {
		return db.UserDeviceKey{}, err
	}
	if err := s.recordKeyAdded(ctx, q, p.UserID, linkRow); err != nil {
		return db.UserDeviceKey{}, err
	}
	if err := s.recordChainCreated(ctx, q, p.UserID, rootRow, "passkey", link.Label); err != nil {
		return db.UserDeviceKey{}, err
	}
	if err := s.recordAutomationSigned(ctx, q, env, nil); err != nil {
		return db.UserDeviceKey{}, err
	}
	return linkRow, nil
}

// pgTimestamp is a set timestamptz.
func pgTimestamp(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: true} }
