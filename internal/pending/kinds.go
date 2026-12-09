package pending

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ncku-hsulab/hsulab-connect/internal/store/db"
)

// AccessRequest is the view of an access_request (PROTOCOL.md 12.1a): a person asks a machine's signers for a grant.
type AccessRequest struct {
	ID              uuid.UUID
	MachineID       uuid.UUID
	RequesterUserID uuid.UUID
	DeviceKeyID     uuid.UUID
	Permissions     []string
	SSHAccounts     []string
	DurationSec     pgtype.Int4
	Reason          string
	Status          string
	ExpiresAt       pgtype.Timestamptz
	DecidedByID     uuid.NullUUID
	DecidedAt       pgtype.Timestamptz
	GrantID         uuid.NullUUID
	CreatedAt       pgtype.Timestamptz
	UndoUntil       pgtype.Timestamptz
	UndoneAt        pgtype.Timestamptz
	UndoneByID      uuid.NullUUID
	FinalAt         pgtype.Timestamptz
}

// AccessBody is what an access request asks for.
type AccessBody struct {
	DeviceKeyID uuid.UUID `json:"deviceKeyId"`
	Permissions []string  `json:"permissions"`
	SSHAccounts []string  `json:"sshAccounts"`
	DurationSec *int32    `json:"durationSec"`
	Reason      string    `json:"reason"`
}

// AccessOutcome is what an approval produced: the grant.
type AccessOutcome struct {
	GrantID uuid.UUID `json:"grantId"`
}

// AccessRequestOf reads a stored row as an access request.
func AccessRequestOf(row db.PendingDecision) (AccessRequest, error) {
	var body AccessBody
	var out AccessOutcome
	if err := decode(row.Body, &body); err != nil {
		return AccessRequest{}, err
	}
	if err := decode(row.Outcome, &out); err != nil {
		return AccessRequest{}, err
	}
	r := AccessRequest{
		ID: row.ID, MachineID: row.MachineID.UUID, RequesterUserID: row.UserID, DeviceKeyID: body.DeviceKeyID,
		Permissions: body.Permissions, SSHAccounts: body.SSHAccounts, Reason: body.Reason, Status: row.Status,
		ExpiresAt: row.ExpiresAt, DecidedByID: row.DecidedByID, DecidedAt: row.DecidedAt, CreatedAt: row.CreatedAt,
		UndoUntil: row.UndoUntil, UndoneAt: row.UndoneAt, UndoneByID: row.UndoneByID, FinalAt: row.FinalAt,
	}
	if r.SSHAccounts == nil {
		r.SSHAccounts = []string{}
	}
	if body.DurationSec != nil {
		r.DurationSec = pgtype.Int4{Int32: *body.DurationSec, Valid: true}
	}
	if out.GrantID != uuid.Nil {
		r.GrantID = uuid.NullUUID{UUID: out.GrantID, Valid: true}
	}
	return r, nil
}

// AccessRequestsOf reads stored rows as access requests.
func AccessRequestsOf(rows []db.PendingDecision) ([]AccessRequest, error) {
	out := make([]AccessRequest, 0, len(rows))
	for _, row := range rows {
		r, err := AccessRequestOf(row)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// SigningRequest is the view of a signing_request (PROTOCOL.md 12.3.6): a browser that cannot sign asks another
// session of the same person to sign a payload. Status is PENDING, SIGNED, DENIED or EXPIRED.
type SigningRequest struct {
	ID           uuid.UUID
	UserID       uuid.UUID
	RequesterSid string
	DeviceLabel  string
	Payload      []byte
	DocumentKind string
	MachineID    uuid.NullUUID
	Status       string
	Signature    []byte
	Chains       []byte
	CreatedAt    pgtype.Timestamptz
	ExpiresAt    pgtype.Timestamptz
	DecidedAt    pgtype.Timestamptz
}

// SigningStatusSigned is the wire name of an approved signing request.
const SigningStatusSigned = "SIGNED"

// SigningBody is what a signing request asks to be signed.
type SigningBody struct {
	RequesterSid string `json:"requesterSid"`
	DeviceLabel  string `json:"deviceLabel"`
	Payload      []byte `json:"payload"`
	DocumentKind string `json:"documentKind"`
}

// SigningOutcome is the signature another session made, and its chain proofs.
type SigningOutcome struct {
	Signature json.RawMessage `json:"signature"`
	Chains    json.RawMessage `json:"chains,omitempty"`
}

// SigningRequestOf reads a stored row as a signing request.
func SigningRequestOf(row db.PendingDecision) (SigningRequest, error) {
	var body SigningBody
	var out SigningOutcome
	if err := decode(row.Body, &body); err != nil {
		return SigningRequest{}, err
	}
	if err := decode(row.Outcome, &out); err != nil {
		return SigningRequest{}, err
	}
	status := row.Status
	if status == StatusApproved {
		status = SigningStatusSigned
	}
	return SigningRequest{
		ID: row.ID, UserID: row.UserID, RequesterSid: body.RequesterSid, DeviceLabel: body.DeviceLabel,
		Payload: body.Payload, DocumentKind: body.DocumentKind, MachineID: row.MachineID, Status: status,
		Signature: out.Signature, Chains: out.Chains, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
		DecidedAt: row.DecidedAt,
	}, nil
}

// FindSigned returns the signing request of this session whose payload another session signed with this signature.
func FindSigned(ctx context.Context, q *db.Queries, user uuid.UUID, sid string, payload []byte, keyID, signature string) (SigningRequest, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return SigningRequest{}, err
	}
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return SigningRequest{}, err
	}
	row, err := q.FindSignedRequestForPayload(ctx, db.FindSignedRequestForPayloadParams{
		UserID: user, RequesterSid: sid, Payload: encoded, KeyID: keyID, SignatureValue: signature,
	})
	if err != nil {
		return SigningRequest{}, err
	}
	return SigningRequestOf(row)
}

// DeviceLink is the view of a device_link request (PROTOCOL.md 12.1): a key waits under a code until a signed-in
// device of the same person links it. Kind is CLI or PASSKEY.
type DeviceLink struct {
	ID           uuid.UUID
	Code         string
	UserID       uuid.UUID
	Kind         string
	PublicKey    []byte
	NoiseKey     []byte
	CredentialID []byte
	Label        string
	Status       string
	CreatedAt    pgtype.Timestamptz
	ExpiresAt    pgtype.Timestamptz
	LinkedAt     pgtype.Timestamptz
	LinkedKeyID  uuid.NullUUID
}

// DeviceLinkBody is the key a device link waits to add.
type DeviceLinkBody struct {
	LinkKind     string `json:"linkKind"`
	Label        string `json:"label"`
	PublicKey    []byte `json:"publicKey"`
	NoiseKey     []byte `json:"noiseKey,omitempty"`
	CredentialID []byte `json:"credentialId,omitempty"`
}

// DeviceLinkOutcome is the chain row the link added.
type DeviceLinkOutcome struct {
	LinkedKeyID uuid.UUID `json:"linkedKeyId"`
}

// DeviceLinkOf reads a stored row as a device link.
func DeviceLinkOf(row db.PendingDecision) (DeviceLink, error) {
	var body DeviceLinkBody
	var out DeviceLinkOutcome
	if err := decode(row.Body, &body); err != nil {
		return DeviceLink{}, err
	}
	if err := decode(row.Outcome, &out); err != nil {
		return DeviceLink{}, err
	}
	d := DeviceLink{
		ID: row.ID, Code: row.Code.String, UserID: row.UserID, Kind: body.LinkKind, PublicKey: body.PublicKey,
		NoiseKey: body.NoiseKey, CredentialID: body.CredentialID, Label: body.Label, Status: row.Status,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
	}
	if row.Status == StatusApproved {
		d.LinkedAt = row.DecidedAt
		d.LinkedKeyID = uuid.NullUUID{UUID: out.LinkedKeyID, Valid: out.LinkedKeyID != uuid.Nil}
	}
	return d, nil
}

// GetDeviceLink reads the device link of a code.
func GetDeviceLink(ctx context.Context, q *db.Queries, code string) (DeviceLink, error) {
	row, err := q.GetPendingDecisionByCode(ctx, db.GetPendingDecisionByCodeParams{
		Kind: KindDeviceLink, Code: pgtype.Text{String: code, Valid: true},
	})
	if err != nil {
		return DeviceLink{}, err
	}
	return DeviceLinkOf(row)
}

// AccountConfirmation is the view of an account_confirmation (PROTOCOL.md 12.1a, I3): a person confirms that a shared
// server may create their account, and the daemon reports the result. Status is the wire status: pending, approved,
// created, failed or expired.
type AccountConfirmation struct {
	ID         uuid.UUID
	MachineID  uuid.UUID
	UserID     uuid.UUID
	GrantID    string
	Account    string
	Status     string
	ResultCode pgtype.Text
	ExpiresAt  pgtype.Timestamptz
	CreatedAt  pgtype.Timestamptz
	ResultAt   pgtype.Timestamptz
}

// AccountConfirmationBody names the grant and the account to create.
type AccountConfirmationBody struct {
	GrantID string `json:"grantId"`
	Account string `json:"account"`
}

// AccountConfirmationOutcome is the daemon's result.
type AccountConfirmationOutcome struct {
	Result string    `json:"result"` // created or failed
	Code   string    `json:"code,omitempty"`
	At     time.Time `json:"at"`
}

// AccountConfirmationOf reads a stored row as an account confirmation.
func AccountConfirmationOf(row db.PendingDecision) (AccountConfirmation, error) {
	var body AccountConfirmationBody
	var out AccountConfirmationOutcome
	if err := decode(row.Body, &body); err != nil {
		return AccountConfirmation{}, err
	}
	if err := decode(row.Outcome, &out); err != nil {
		return AccountConfirmation{}, err
	}
	c := AccountConfirmation{
		ID: row.ID, MachineID: row.MachineID.UUID, UserID: row.UserID, GrantID: body.GrantID, Account: body.Account,
		ExpiresAt: row.ExpiresAt, CreatedAt: row.CreatedAt,
	}
	switch {
	case row.Status == StatusPending:
		c.Status = "pending"
	case row.Status == StatusApproved && out.Result != "":
		c.Status = out.Result
		c.ResultCode = pgtype.Text{String: out.Code, Valid: out.Code != ""}
		c.ResultAt = pgtype.Timestamptz{Time: out.At, Valid: true}
	case row.Status == StatusApproved:
		c.Status = "approved"
	default:
		c.Status = "expired"
	}
	return c, nil
}
