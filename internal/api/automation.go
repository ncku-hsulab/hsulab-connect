package api

import (
	"context"
	"strings"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// Bounds of the connect.automation_signed data members (PROTOCOL.md 6, P3).
const (
	maxAutomationDocumentKind = 80
	maxAutomationDeviceLabel  = 80
	maxAutomationMachineName  = 120
)

// recordAutomationSigned queues connect.automation_signed when a live chain key of an automation account (P1
// users[].automation) signed env (PROTOCOL.md 6, P3, 2026-12-04). Every upload that stores a document signed by a
// chain key calls it in the transaction that stores the document, after the store, so a new key that signed its own
// link counts. Session keys are not chain keys and never match. The event goes to the first such signer in signature
// order; its ID is the payload hash, so a document uploaded again queues nothing new.
func (s *Server) recordAutomationSigned(ctx context.Context, q *db.Queries, env policy.Envelope, machineID *uuid.UUID) error {
	hashes := make([]string, 0, len(env.Signatures))
	for _, sig := range env.Signatures {
		if h, ok := strings.CutPrefix(sig.KeyID, "sha256:"); ok {
			hashes = append(hashes, h)
		}
	}
	if len(hashes) == 0 {
		return nil
	}
	keys, err := q.ListAutomationSignerKeys(ctx, hashes)
	if err != nil {
		return internalErr(err)
	}
	if len(keys) == 0 {
		return nil
	}
	var signer *db.ListAutomationSignerKeysRow
	for _, h := range hashes {
		for i := range keys {
			if keys[i].KeyHash == h {
				signer = &keys[i]
				break
			}
		}
		if signer != nil {
			break
		}
	}
	if signer == nil {
		return nil
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return internalErr(err)
	}
	data := map[string]any{
		"documentKind": truncateRunes(documentKindOf(payload), maxAutomationDocumentKind),
		"deviceLabel":  truncateRunes(signer.Label, maxAutomationDeviceLabel),
	}
	if machineID != nil {
		if name := notifybridge.MachineName(ctx, q, *machineID); name != "" {
			data["machineName"] = truncateRunes(name, maxAutomationMachineName)
		}
	}
	if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
		ID:        notifybridge.TopicAutomationSigned + ":" + policy.HashBase64URL(payload),
		Topic:     notifybridge.TopicAutomationSigned,
		Recipient: signer.UserID.String(),
		Data:      data,
	}); err != nil {
		return internalErr(err)
	}
	return nil
}

// recordAutomationSignedRaw is recordAutomationSigned for a stored canonical envelope.
func (s *Server) recordAutomationSignedRaw(ctx context.Context, q *db.Queries, canonical []byte, machineID *uuid.UUID) error {
	env, err := policy.DecodeEnvelope(canonical)
	if err != nil {
		return internalErr(err)
	}
	return s.recordAutomationSigned(ctx, q, env, machineID)
}
