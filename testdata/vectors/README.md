# Test vectors

Deterministic vectors for the signed-document rules in `docs/PROTOCOL.md`. They are consumed by
Go (`pkg/policy/vectors_test.go`) and by the TypeScript dashboard, which should verify the same
expectations.

Regenerate with `go run ./tools/genvectors testdata/vectors`. ECDSA signatures use fresh randomness,
so regeneration changes those bytes only. Checking the vectors means running the tests, not comparing bytes.

## Keys are test-only

Every key is derived from a label, `SHA-256("hsulab-connect test vector: " + label)`:

- Ed25519 keys use the digest as the seed.
- P-256 passkeys use the digest as the raw private scalar.
- Ed25519 passkeys use the digest as the seed.

No private key material is written to these files. Nothing here authorizes anything real. Do not
reuse these keys.

## Fixed identifiers

| Name | Value |
|---|---|
| machine ID | `7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10` |
| machine key | label `machine key` (key ID is the machine's `machineKeyId`) |
| user A / user B | `5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60` / `9c3d7e10-6b2a-4d8f-a4c1-2e3f4a5b6c70` |
| grant one / two / revoked | `11111111-2222-4333-8444-555555555501` / `…502` / `…503` |
| RP ID and origin | `portal.hsulab.net` and `https://portal.hsulab.net` |
| "now" in most cases | `2026-11-29T12:00:00Z` |

## Common format

Every file has:

```json
{ "format": "hsulab-vectors/1", "suite": "<name>", "cases": [ … ] }
```

`jcs.json` is the exception. It has `cases` (input and canonical output) and `rejects` (inputs that must fail).

### Envelope and signature objects

Envelopes use the shape from `docs/PROTOCOL.md` §3.1. A `keyId` is `sha256:` followed by the hex
SHA-256 of the public key bytes. In `signer` and `keys` entries, `publicKey` is base64url of the raw
Ed25519 key or of the COSE_Key bytes for a passkey.

### `policy-chain.json` (suite `machine-policy`)

Each case:

| Field | Meaning |
|---|---|
| `now` | RFC 3339 verifier time |
| `verifier` | `{rpId, origins}` used for WebAuthn |
| `initial` | `{machineId, machineKeyId, version, headHash, signers, revokedGrantIds, revokedDeviceKeys}`, where `revokedDeviceKeys` is `[{keyId, revokedAtChainSeq}]`: the chain state before the first step. `signers` is a list of `{userId, chainRootKeyId}` |
| `steps` | `[{name, envelope, expect}]`, run in order |

`expect` is either `{"accept": true, "version": n, "headHash": "…"}` or `{"reject": "<code>"}`. A
rejection ends the case, so only the last step of a case rejects. `headHash` is
`base64url(SHA-256(payload bytes))`, which is the next state's head.

Signers are chains. A policy envelope proves membership with an optional `chains` member
(`[{"links": [envelope, …]}]`): each proof is a device-link chain from its self-signed root to a
signing key, replayed from the empty chain. A signature is trusted only when its key is a member of a
proof whose root is pinned as `{userId, chainRootKeyId}` in the previous signer set. Every version
carries `machineKeyId` and `noiseKeyId`. Version 1 is the genesis.

### `device-chain.json` (suite `device-chain`)

Same structure, with `initial` = `{userId, length, headHash, keys}`. `expect.version` holds the
new chain length. A reject ends the case. A CLI (Ed25519) link carries `noiseKey` (32 bytes,
base64url, Q4). A passkey link must not carry one.

### `passkey-root.json` (suite `passkey-root`)

Passkey-rooted chains (PROTOCOL.md 12.1, "Passkey-rooted chain creation"). Each case has `userId`, `links`
(the chain proof from entry 0) and `expect`. The runner calls `policy.VerifyChain(userId, links, verifier)`.
`expect` is `{"accept": true, "length", "headHash", "keys"}` or `{"reject": "<code>"}`.

Entry 0 is one of two forms:

- **Implicit root:** `{type: "hsulab.chain-root/1", credentialId, publicKey}` with `signatures: []`. It has no
  document of its own, so the head before link 1 is the empty string. Link 1 is a device link at `chainSeq 1`
  with `prevHash: ""`, signed by that passkey (WebAuthn, UP and UV). The root is trusted only through that link.
  A proof that ends after the implicit root is rejected with `passkey_root_unlinked`.
- **Signed root document:** the same fields plus `issuedAt`, signed by the passkey itself. Its head is
  `base64url(SHA-256(payload))`, and the next link's `prevHash` must equal it.

A passkey root carries no user ID. The user comes from the link that follows it, or from the expected
`userId` when the proof is only a signed root document.

### `single-signer.json` (suite `single-signer`)

Each case is one document: `{name, type, now, verifier, signer, envelope, expect}`. A join token
carries `signers: [{userId, chainRootKeyId}]`. `type` is one of
`join-token`, `grant-notice` or `host-keys`. `expect` is `{"accept": true}` or `{"reject": "<code>"}`.

### Reject codes

The codes are the constants in `pkg/policy/errors.go` and the `code` values in
`api/openapi.yaml`. Each vector names exactly one. A verifier must return that code, not just any error.

### `wordlist.json` (suite `wordlist`)

Each case has the input bytes (`input`, base64url), the SHA-256 of the input (`sha256`), the six
base-1296 digits (`indexes`, most significant first) and the six words (`words`). The encoding is the
T-A fix (PROTOCOL.md 12.1a): the SHA-256 digest is read as a big-endian 256-bit integer, reduced mod
1296^6, and written as six base-1296 digits. Each digit is an index into the EFF Short Wordlist #1.
The SHA-256 is the only input that another implementation needs to reproduce the digits.

The case `grant object (JCS)` takes the JCS bytes of a grant object. Its words are the grant
fingerprint shown in `connect.grant_added`, the dashboard review and the native notice (12.1a).

### `account-removal.json` (suite `account-removal`)

Each case is one `hsulab.account-removal/1` envelope checked against `initial` (a machine state, as in
`policy-chain.json`). `expect` is `{"accept": true}` or `{"reject": "<code>"}`.

## Coverage

- **Accepted:** device-linked ed25519 signer (non-root device) with signer growth and rotation to
  another user's chain; WebAuthn ES256 passkey in a chain signs v1; WebAuthn EdDSA passkey in a chain
  signs v1; device chain root, CLI link, and passkey link; join token, grant notice and host keys.
- **Grantees:** a user grantee carries `chainRootKeyId`; a role grantee must not.
- **Rejected (machine policy):** rollback; version gap; wrong `prevHash`; signer not in any pinned
  chain (`signer_not_in_previous_set`); signer in a proven chain whose root is not pinned
  (`signer_not_in_previous_set`); tampered signature; non-canonical payload; revoked grant
  resurrection; expired grant; signing key revoked (`signer_revoked`); chain link signed by a revoked
  key (`signer_revoked`); genesis without `machineKeyId` (`document_invalid`); wrong `machineKeyId`
  (`machine_key_mismatch`); WebAuthn bad rpIdHash; WebAuthn UV missing; WebAuthn wrong origin.
- **Passkey-rooted chains:** accepted: implicit root with a link signed by the passkey (UV); signed root
  document followed by a link; signed root document alone. Rejected: root with no link
  (`passkey_root_unlinked`); a link signed by a passkey other than the root (`signer_not_in_previous_set`);
  UV missing (`webauthn_user_verification_missing`); wrong origin (`webauthn_origin_mismatch`); assertion over
  another payload (`webauthn_challenge_mismatch`); a link with a non-empty `prevHash` after an implicit root
  (`device_prev_hash_mismatch`); an unsigned root that carries `issuedAt` (`document_invalid`); a signed root
  document signed by another passkey (`signer_not_in_previous_set`).
- **Rejected (device chain):** device root that is a passkey; CLI link without `noiseKey`
  (`document_invalid`); device wrong `prevHash`; device signer not in chain; device duplicate key;
  join token expired; join token lifetime above 7 days; grant notice signed by another key.

Revocation is by chain position (decided 12.2): a key revoked at `revokedAtChainSeq = n` may still have
signed links with `chainSeq < n`, and no new signature or link at or after `n` is accepted. Revoking a
device does not disable devices it enrolled before the revocation.

- **Owner and MACHINE links:** genesis without `ownerUserId` (`document_invalid`); owner changed after
  genesis (`owner_mismatch`); MACHINE link as root (`machine_link_invalid`); MACHINE link without
  `noiseKey`; a MACHINE key signing a later device link (`signer_not_in_previous_set`); unknown link kind.
- **Account removal:** accepted; unpinned signer; stale (`account_removal_stale`, 25 h old); future; another
  machine; wrong type; duplicate or uppercase account; empty accounts; malformed `removalId`.
- **Portal key pin (`portal-key-pin.json`):** accepted; unpinned signer; future; wrong type; no kids; malformed
  kid; duplicate kid.
- **Local reset (`policy-chain.json`, "local reset" cases):** a version signed by the pinned machine key is accepted and
  re-pins the signers; the same version is refused when the state does not pin the machine key.
- **JCS:** key order including the RFC 8785 UTF-16 example, escapes, negative zero, and rejection of
  fractions, exponents, unsafe integers, duplicate keys, and trailing data.

