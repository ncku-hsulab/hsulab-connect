package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Approval on another device (PROTOCOL.md 12.3.6, 12.3.9). A browser that cannot sign stores the canonical payload
// here; another signed-in session of the same person signs it with its own signer and posts the signature; the
// requesting page reads it back, builds the envelope and uploads it as for any signature. Connect never signs, and it
// verifies the posted signature against the approver's own chain before it keeps it.

const (
	signingRequestTTL      = 5 * time.Minute
	maxOpenSigningRequests = 3
	maxSigningPayloadBytes = 64 << 10
	// unknownRequesterLabel names a requesting browser that registered no session key.
	unknownRequesterLabel = "另一個瀏覽器"
)

// signingRequestStatus is the stored status, or EXPIRED for a pending request past its expiry.
func signingRequestStatus(req db.SigningRequest, now time.Time) string {
	if req.Status == "PENDING" && !now.Before(req.ExpiresAt.Time) {
		return "EXPIRED"
	}
	return req.Status
}

// signingRequestJSON is the wire shape of a SigningRequest.
func signingRequestJSON(ctx context.Context, q *db.Queries, req db.SigningRequest, p principal, now time.Time) map[string]any {
	out := map[string]any{
		"id": req.ID.String(), "payload": policy.EncodeBase64URL(req.Payload), "documentKind": req.DocumentKind,
		"deviceLabel": req.DeviceLabel, "createdAt": req.CreatedAt.Time.UTC(), "expiresAt": req.ExpiresAt.Time.UTC(),
		"status": signingRequestStatus(req, now), "current": req.RequesterSid == p.SID,
	}
	if req.MachineID.Valid {
		out["machineId"] = req.MachineID.UUID.String()
		if name := notifybridge.MachineName(ctx, q, req.MachineID.UUID); name != "" {
			out["machineName"] = name
		}
	}
	if req.Status == "SIGNED" {
		out["signature"] = json.RawMessage(req.Signature)
		if len(req.Chains) > 0 {
			out["chains"] = json.RawMessage(req.Chains)
		}
	}
	return out
}

// createSigningRequest handles POST /signing-requests {payload, documentKind, machineId?}.
func (s *Server) createSigningRequest(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Payload      string  `json:"payload"`
		DocumentKind string  `json:"documentKind"`
		MachineID    *string `json:"machineId"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if p.SID == "" {
		s.fail(w, unprocessable("session_required", "the access token has no sign-in session (sid)"))
		return
	}
	if err := s.rateLimited("signing-requests:"+p.UserID.String(), 20, time.Minute); err != nil {
		s.fail(w, err)
		return
	}
	payload, err := policy.DecodeBase64URL(body.Payload)
	if err != nil || len(payload) == 0 {
		s.fail(w, unprocessable("payload_encoding", "payload must be base64url"))
		return
	}
	if len(payload) > maxSigningPayloadBytes {
		s.fail(w, unprocessable("payload_too_large", "a payload is at most 64 KiB"))
		return
	}
	canonical, err := jcs.Canonicalize(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		s.fail(w, unprocessable(policy.CodePayloadNotCanonical, "payload must be canonical JSON (JCS)"))
		return
	}
	kind := documentKindOf(payload)
	if kind == "" || kind != body.DocumentKind {
		s.fail(w, unprocessable("document_kind_mismatch", "documentKind must be the payload's type"))
		return
	}
	ctx := r.Context()
	var machineID uuid.NullUUID
	if body.MachineID != nil {
		mid, err := uuid.Parse(*body.MachineID)
		if err != nil {
			s.fail(w, notFound())
			return
		}
		if _, err := s.loadAccess(ctx, p, mid, false); err != nil {
			s.fail(w, err)
			return
		}
		machineID = uuid.NullUUID{UUID: mid, Valid: true}
	}
	now := s.now()
	var out map[string]any
	err = s.st.InTx(ctx, func(q *db.Queries) error {
		if err := q.LockSigningRequests(ctx, p.UserID.String()); err != nil {
			return internalErr(err)
		}
		open, err := q.CountOpenSigningRequests(ctx, db.CountOpenSigningRequestsParams{UserID: p.UserID, Now: pgTimestamp(now)})
		if err != nil {
			return internalErr(err)
		}
		if open >= maxOpenSigningRequests {
			return conflict("signing_requests_limit", "at most 3 signing requests can be open at once")
		}
		label := unknownRequesterLabel
		if k, err := q.GetLiveSessionKeyForSID(ctx, db.GetLiveSessionKeyForSIDParams{UserID: p.UserID, Sid: p.SID, Now: pgTimestamp(now)}); err == nil {
			label = k.Label
		} else if !noRows(err) {
			return internalErr(err)
		}
		req, err := q.InsertSigningRequest(ctx, db.InsertSigningRequestParams{
			UserID: p.UserID, RequesterSid: p.SID, DeviceLabel: label, Payload: payload, DocumentKind: kind,
			MachineID: machineID, ExpiresAt: pgTimestamp(now.Add(signingRequestTTL)),
		})
		if err != nil {
			return internalErr(err)
		}
		data := map[string]any{
			"requestId": req.ID.String(), "deviceLabel": label, "documentKind": kind,
			// Portal pushes to the person's other sessions, not to the one that asked.
			"excludeSid": p.SID,
		}
		if machineID.Valid {
			if name := notifybridge.MachineName(ctx, q, machineID.UUID); name != "" {
				data["machineName"] = name
			}
		}
		if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
			ID: notifybridge.TopicSigningRequest + ":" + req.ID.String(), Topic: notifybridge.TopicSigningRequest,
			Recipient: p.UserID.String(), Data: data,
		}); err != nil {
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, nil, "signing_request.created", req.ID.String(), map[string]any{"documentKind": kind}); err != nil {
			return err
		}
		out = map[string]any{"id": req.ID.String(), "expiresAt": req.ExpiresAt.Time.UTC()}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

// listSigningRequests handles GET /signing-requests: the caller's open requests, newest first.
func (s *Server) listSigningRequests(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	now := s.now()
	rows, err := q.ListOpenSigningRequests(ctx, db.ListOpenSigningRequestsParams{UserID: p.UserID, Now: pgTimestamp(now)})
	if err != nil {
		s.fail(w, internalErr(err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, req := range rows {
		items = append(items, signingRequestJSON(ctx, q, req, p, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// loadSigningRequest returns the caller's request; another person's request is not found.
func loadSigningRequest(ctx context.Context, q *db.Queries, r *http.Request, p principal) (db.SigningRequest, error) {
	id, err := pathUUID(r)
	if err != nil {
		return db.SigningRequest{}, err
	}
	req, err := q.GetSigningRequest(ctx, id)
	if err != nil {
		if noRows(err) {
			return db.SigningRequest{}, notFound()
		}
		return db.SigningRequest{}, internalErr(err)
	}
	if req.UserID != p.UserID {
		return db.SigningRequest{}, notFound()
	}
	return req, nil
}

// getSigningRequest handles GET /signing-requests/{id}.
func (s *Server) getSigningRequest(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	q := s.st.Queries()
	req, err := loadSigningRequest(ctx, q, r, p)
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, signingRequestJSON(ctx, q, req, p, s.now()))
}

// pendingOrConflict refuses a request that is no longer open.
func pendingOrConflict(req db.SigningRequest, now time.Time) error {
	switch signingRequestStatus(req, now) {
	case "PENDING":
		return nil
	case "EXPIRED":
		return conflict("request_expired", "the signing request expired")
	default:
		return conflict("request_not_pending", "the signing request was already answered")
	}
}

// signSigningRequest handles POST /signing-requests/{id}/signature {signature, chains}. The approver is another
// session of the same person. The signature must verify over the stored payload against the approver's own chain
// (pinned at its current root, with its revocations), through a delegation in chains when it is a session key.
func (s *Server) signSigningRequest(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Signature *policy.Signature   `json:"signature"`
		Chains    []policy.ChainProof `json:"chains"`
	}
	if err := readJSON(r, &body); err != nil {
		s.fail(w, err)
		return
	}
	if body.Signature == nil {
		s.fail(w, unprocessable(policy.CodeNoSignature, "signature is required"))
		return
	}
	sig := *body.Signature
	ctx := r.Context()
	now := s.now()
	var out map[string]any
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		req, err := loadSigningRequest(ctx, q, r, p)
		if err != nil {
			return err
		}
		if err := pendingOrConflict(req, now); err != nil {
			return err
		}
		if p.SID == "" || p.SID == req.RequesterSid {
			return conflict("same_session", "approve from another device than the one that asked")
		}
		var sessionKey *db.SessionKey
		if sig.Type == policy.KeyTypeP256 {
			k, err := q.GetLiveSessionKeyByKeyID(ctx, db.GetLiveSessionKeyByKeyIDParams{UserID: p.UserID, KeyID: sig.KeyID})
			if err != nil {
				if noRows(err) {
					return unprocessable("session_key_unknown", "the browser key is not registered to you, or it was revoked")
				}
				return internalErr(err)
			}
			if !now.Before(k.ExpiresAt.Time) {
				return unprocessable(policy.CodeSessionKeyExpired, "the browser key expired; sign in again")
			}
			if k.Sid != p.SID {
				return unprocessable("session_key_other_session", "the browser key belongs to another sign-in")
			}
			sessionKey = &k
		}
		if err := s.verifyOwnSignature(ctx, q, p, req.Payload, sig, body.Chains); err != nil {
			return err
		}
		sigRaw, err := json.Marshal(sig)
		if err != nil {
			return internalErr(err)
		}
		var chainsRaw []byte
		if len(body.Chains) > 0 {
			if chainsRaw, err = json.Marshal(body.Chains); err != nil {
				return internalErr(err)
			}
		}
		signed, err := q.SignSigningRequest(ctx, db.SignSigningRequestParams{ID: req.ID, Signature: sigRaw, Chains: chainsRaw, Now: pgTimestamp(now)})
		if err != nil {
			if noRows(err) {
				return conflict("request_not_pending", "the signing request was already answered")
			}
			return internalErr(err)
		}
		if sessionKey != nil {
			if err := q.TouchSessionKey(ctx, db.TouchSessionKeyParams{ID: sessionKey.ID, UsedAt: pgTimestamp(now)}); err != nil {
				return internalErr(err)
			}
		}
		if err := s.audit(ctx, q, p.UserID, nil, "signing_request.signed", req.ID.String(), map[string]any{"signatureType": sig.Type}); err != nil {
			return err
		}
		out = map[string]any{"id": signed.ID.String(), "status": signed.Status}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// verifyOwnSignature checks sig over payload as an envelope {payload, [sig], chains} against the caller's own chain,
// pinned at its current root, with the caller's revoked chain and session keys.
func (s *Server) verifyOwnSignature(ctx context.Context, q *db.Queries, p principal, payload []byte, sig policy.Signature, chains []policy.ChainProof) error {
	rows, err := q.ListDeviceKeysForUser(ctx, p.UserID)
	if err != nil {
		return internalErr(err)
	}
	root, ok := chainRootKeyID(rows)
	if !ok {
		return conflict("chain_empty", "you have no signing devices yet")
	}
	pins := []policy.SignerChain{{UserID: p.UserID.String(), RootKeyID: root}}
	revoked, err := revokedSignerKeys(ctx, q, pins)
	if err != nil {
		return err
	}
	env := policy.Envelope{Payload: policy.EncodeBase64URL(payload), Signatures: []policy.Signature{sig}, Chains: chains}
	if _, err := s.policyVerifier().VerifySigners(env, pins, revoked); err != nil {
		return rejectPolicy(err)
	}
	return nil
}

// denySigningRequest handles POST /signing-requests/{id}/deny. Any session of the person may close it, the
// requesting one included (a cancel).
func (s *Server) denySigningRequest(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	now := s.now()
	var out map[string]any
	err := s.st.InTx(ctx, func(q *db.Queries) error {
		req, err := loadSigningRequest(ctx, q, r, p)
		if err != nil {
			return err
		}
		if err := pendingOrConflict(req, now); err != nil {
			return err
		}
		denied, err := q.DenySigningRequest(ctx, db.DenySigningRequestParams{ID: req.ID, Now: pgTimestamp(now)})
		if err != nil {
			if noRows(err) {
				return conflict("request_not_pending", "the signing request was already answered")
			}
			return internalErr(err)
		}
		if err := s.audit(ctx, q, p.UserID, nil, "signing_request.denied", req.ID.String(), nil); err != nil {
			return err
		}
		out = map[string]any{"id": denied.ID.String(), "status": denied.Status}
		return nil
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
