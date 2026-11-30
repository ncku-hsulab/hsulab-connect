package api

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"
	"github.com/ncku-hsulab/hsulab-connect/internal/notifybridge"
	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// notifyGrantAdded queues a connect.grant_added event for each newly accepted grant, one per
// recipient: the machine owner, every signer of the version, and the signers a local reset-lock replaced
// (PROTOCOL.md 12.1a, T-A; 12.1, I5). Portal's schema
// is strict, so the payload has exactly the members it lists (PROTOCOL.md 6, P3). The fingerprint
// is the six EFF words of SHA-256(JCS(grant)), the same value the dashboard review and the native
// notice show. Machines without a name are skipped: machineName is required.
func (s *Server) notifyGrantAdded(ctx context.Context, q *db.Queries, machineID uuid.UUID, doc policy.MachinePolicy, g policy.Grant, replaced []policy.SignerChain) error {
	m, err := q.GetMachine(ctx, machineID)
	if err != nil {
		return internalErr(err)
	}
	if m.Name == "" {
		return nil
	}
	granteeID, err := uuid.Parse(g.Grantee.ID)
	if err != nil {
		return unprocessable("document_invalid", "grantee id")
	}
	granteeName, err := s.granteeLabel(ctx, q, g.Grantee, granteeID)
	if err != nil {
		return err
	}
	grantJSON, err := jcs.Marshal(g)
	if err != nil {
		return unprocessable("document_invalid", "grant")
	}
	var until any
	if g.ExpiresAt != nil {
		until = g.ExpiresAt.Time.UTC().Format(time.RFC3339)
	}
	data := map[string]any{
		"machineId":   machineID.String(),
		"machineName": m.Name,
		"granteeName": truncateRunes(granteeName, 120),
		"permissions": g.Permissions,
		"sshAccounts": g.SSHAccounts,
		"until":       until,
		"fingerprint": joinWords(wordlist.Fingerprint(grantJSON)),
	}
	recipients := []uuid.UUID{m.OwnerUserID}
	for _, sc := range append(slices.Clone(doc.Signers), replaced...) {
		if id, err := uuid.Parse(sc.UserID); err == nil && !containsUUID(recipients, id) {
			recipients = append(recipients, id)
		}
	}
	for _, r := range recipients {
		if err := notifybridge.Enqueue(ctx, q, notifybridge.Event{
			ID:        notifybridge.TopicGrantAdded + ":" + g.ID + ":" + r.String(),
			Topic:     notifybridge.TopicGrantAdded,
			Recipient: r.String(),
			Data:      data,
		}); err != nil {
			return internalErr(err)
		}
	}
	return nil
}

// granteeLabel returns the display name of a grantee.
func (s *Server) granteeLabel(ctx context.Context, q *db.Queries, gr policy.Grantee, id uuid.UUID) (string, error) {
	if gr.Type == "role" {
		role, err := q.GetDirectoryRole(ctx, id)
		if err != nil {
			if noRows(err) {
				return "", unprocessable("document_invalid", "role grantee is not in the directory")
			}
			return "", internalErr(err)
		}
		return role.Name, nil
	}
	du, err := q.GetDirectoryUser(ctx, id)
	if err != nil {
		if noRows(err) {
			return "", unprocessable("document_invalid", "user grantee is not in the directory")
		}
		return "", internalErr(err)
	}
	name := du.Username
	if du.Name.Valid && du.Name.String != "" {
		name = du.Name.String
	}
	return name, nil
}

func joinWords(words []string) string {
	return strings.Join(words, " ")
}

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

func containsUUID(list []uuid.UUID, id uuid.UUID) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}
