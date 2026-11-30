// Package policy implements HsuLab Connect signed documents (design doc section 4.2):
// the envelope, Ed25519 and WebAuthn (ES256 and EdDSA) signature verification, and
// the acceptance rules for the machine-policy chain, the device-link chain, join tokens,
// grant notices and host-key documents.
//
// Trust model: the server (Connect) and the relay store and forward these documents but
// never produce them. Every acceptance decision here is taken by the verifier, which is
// either hsulabd (on the machine) or a client that checks what it displays before signing.
// Nothing in this package reads secrets or performs network I/O.
package policy

import (
	"errors"
	"fmt"
)

// Stable error codes. They match the `code` of problem responses in api/openapi.yaml and
// the negative test vectors in testdata/vectors.
const (
	CodeDocumentInvalid             = "document_invalid"
	CodeDocumentTypeMismatch        = "document_type_mismatch"
	CodeDocumentMachineMismatch     = "document_machine_mismatch"
	CodePayloadEncoding             = "payload_encoding"
	CodePayloadNotCanonical         = "payload_not_canonical"
	CodeNoSignature                 = "no_signature"
	CodeDuplicateSignature          = "duplicate_signature"
	CodeSignerNotInPreviousSet      = "signer_not_in_previous_set"
	CodeSignatureTypeMismatch       = "signature_type_mismatch"
	CodeSignatureInvalid            = "signature_invalid"
	CodePolicyRollback              = "policy_rollback"
	CodePolicyVersionGap            = "policy_version_gap"
	CodePolicyPrevHashMismatch      = "policy_prev_hash_mismatch"
	CodeGrantResurrected            = "grant_resurrected"
	CodeGrantExpired                = "grant_expired"
	CodeIssuedInFuture              = "issued_in_future"
	CodeClockSkew                   = "clock_skew"
	CodeDeviceChainSeqMismatch      = "device_chain_seq_mismatch"
	CodeDevicePrevHashMismatch      = "device_prev_hash_mismatch"
	CodeDeviceKeyDuplicate          = "device_key_duplicate"
	CodeDeviceKeyKindUnsupported    = "device_key_kind_unsupported"
	CodeWebAuthnAuthDataInvalid     = "webauthn_auth_data_invalid"
	CodeWebAuthnRPIDMismatch        = "webauthn_rp_id_mismatch"
	CodeWebAuthnUserPresenceMissing = "webauthn_user_presence_missing"
	CodeWebAuthnUVMissing           = "webauthn_user_verification_missing"
	CodeWebAuthnClientDataInvalid   = "webauthn_client_data_invalid"
	CodeWebAuthnTypeMismatch        = "webauthn_type_mismatch"
	CodeWebAuthnChallengeMismatch   = "webauthn_challenge_mismatch"
	CodeWebAuthnOriginMismatch      = "webauthn_origin_mismatch"
	CodeWebAuthnCrossOrigin         = "webauthn_cross_origin"
	CodeWebAuthnSignatureInvalid    = "webauthn_signature_invalid"
	CodeKeyInvalid                  = "key_invalid"
	CodeSignerRevoked               = "signer_revoked"
	CodeMachineKeyMismatch          = "machine_key_mismatch"
	CodeJoinTokenInvalid            = "join_token_invalid"
	CodeOwnerMismatch               = "owner_mismatch"
	CodeMachineLinkInvalid          = "machine_link_invalid"
	CodeAccountRemovalInvalid       = "account_removal_invalid"
	CodeAccountRemovalStale         = "account_removal_stale"
	CodePortalKeyPinInvalid         = "portal_key_pin_invalid"
	CodePasskeyRootUnlinked         = "passkey_root_unlinked" //nolint:gosec // a stable error code, not a credential
	CodeApprovalInvalid             = "enrollment_approval_invalid"
)

// Error is a verification or acceptance failure with a stable Code.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Detail)
}

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// CodeOf returns the stable code of err, or "" when err is not a policy error.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}
