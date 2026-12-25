# HsuLab Connect protocol

Code location: the client-side protocol packages (`pkg/jcs`, `pkg/noise`, `pkg/policy`, `pkg/transport`
client side, `pkg/wordlist`, `proto/hsulab/connect/v1`) are in the public module
`hsulab-connect-protocol`; the relay listeners are in `internal/transportserver`. Paths in this document
without a module prefix refer to the protocol module unless they start with `internal/`.

Status: implemented and in production. Sections 1–11 began as the phase C0 contracts; section 12 records every
later decision and, where it supersedes an earlier section, says so. The design doc `hsulab-daemon-design.md`
(rev. 4, 2026-11-29) was the starting point. Items still marked **Proposal** are not decided. The security design as
a whole is summarised in the [security whitepaper](SECURITY-WHITEPAPER.en.md).

Contents

1. Components and trust boundaries
2. Keys and identifiers
3. Signed documents
4. Chain rules
5. Connect API (`connect.hsulab.net`)
6. Portal endpoints P1–P7 as Connect uses them
7. Connect ↔ relay internal API
8. Wire protocol `hsulab-connect/1`
9. Limits
10. Test vectors
11. Deviations from the design doc
12. Questions for the main agent

---

## 1. Components and trust boundaries

| Component | Holds | Never holds or produces |
|---|---|---|
| `hsulabd` (machine) | machine private key (TPM or 0600 file), pinned signer chain, verified policy, local revocation list | another machine's keys |
| `hsulab` CLI | user device private key, device chain it trusts | passkey private keys (those stay in the authenticator) |
| `connect-api` | public keys, signed envelopes, grants and audit in Postgres `connect`, SSH CA key (sealed) | any policy or grant signature, machine private keys |
| `connect-relay` | presence, telemetry ring buffer (memory), routing state from `connect-api` | any authorization decision beyond coarse checks; forwarded payloads are opaque (Noise) |
| Portal | users, roles, sessions, passkeys, notification system, JWT signing key | Connect data, device chains |

The authoritative check is always the target machine's `hsulabd`, which verifies signatures,
chain rules, revocations and its clock locally. Connect and the relay are not trusted to
authorize access; they forward documents and enforce coarse limits.

## 2. Keys and identifiers

| Key | Algorithm | Where it lives | Pinned by |
|---|---|---|---|
| Machine key | Ed25519 | TPM, or `/var/lib/hsulabd/machine.key` (0600, root) | Connect stores the public key; the relay pins it for mTLS |
| CLI device key | Ed25519 | user's OS keychain | user's device chain (first sign-in pins it) |
| Passkey | P-256 (ES256) or Ed25519 (EdDSA) | authenticator | user's device chain, via `device-link/1` |
| Portal JWT key | ES256 | Portal | connect-api via JWKS (P7), **not** the gateway identity key |
| SSH CA key | Ed25519 (`ssh-ed25519` CA) | sealed in Connect's DB | `ssh_ca_keys` and `ssh/ca.pub` |

**Key ID.** `keyId = "sha256:" + hex(SHA-256(publicKeyBytes))`, where `publicKeyBytes` is the
raw 32-byte Ed25519 key, or the COSE_Key bytes of a passkey exactly as stored. A `keyId` in a
document must match its `publicKey` (`PinnedKeyFromRef` checks this).

**Passkey COSE keys** accepted: `kty=2 (EC2), alg=-7 (ES256), crv=1 (P-256)` with `x`, `y` of 32
bytes; and `kty=1 (OKP), alg=-8 (EdDSA), crv=6 (Ed25519)` with `x` of 32 bytes. Anything else is
`key_invalid`.

**Identifiers.** Machine, user, role, grant, request and device-key IDs are UUIDs. Machine names,
service names and SSH account names are DNS labels (`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`) and
POSIX account names (`^[a-z_][a-z0-9_-]{0,31}$`) respectively.

## 3. Signed documents

### 3.1 Envelope

```json
{
  "payload": "<base64url of the JCS bytes that every signature covers>",
  "signatures": [
    {"type": "ed25519", "keyId": "sha256:…", "signature": "<base64url, 64 bytes>"},
    {"type": "webauthn", "keyId": "sha256:…",
     "authenticatorData": "<base64url>", "clientDataJSON": "<base64url>", "signature": "<base64url>"}
  ]
}
```

- Unknown fields are rejected. `signatures` must not be empty and a key may sign only once.
- Optional `chains: [{"links": [envelope, …]}]` (omitted when empty). Each entry proves that a
  signing key is a member of a user's device chain (§4.1, decision Q3). Links are replayed from the
  chain root, at most 8 proofs and 32 links per envelope.
- Stored and forwarded form: `JCS(envelope)` (`Envelope.Canonical()`).
- The payload must already be canonical. A verifier canonicalizes the decoded payload and rejects
  it (`payload_not_canonical`) if the bytes differ. Two implementations therefore never sign
  different bytes for the same document.

### 3.2 Canonical JSON (`hsulab-connect-protocol/pkg/jcs`, RFC 8785 subset)

- Members sorted by UTF-16 code units of their keys; no insignificant whitespace; strings use
  only the mandatory escapes plus lowercase `\u00xx` for other control characters.
- **Numbers must be integers** with magnitude ≤ 2^53−1. `-0` is written as `0`. Fractions and
  exponents are rejected, so no ECMAScript float formatting is involved.
- **Duplicate object keys are rejected.** Trailing data is rejected.
- Timestamps are strings in the form `YYYY-MM-DDTHH:MM:SSZ` (UTC, whole seconds). Anything else
  fails to parse (`hsulab-connect-protocol/pkg/policy/time.go`).
- Arrays are always present. Absent or `null` arrays fail validation.

The Portal's existing `canonicalJson` (`portal/apps/api/src/features/app-routes/gateway-config.ts`)
produces the same bytes for documents restricted to integers and strings, which is the case here.

### 3.3 Signing procedure

1. Build the document as a JSON value; canonicalize with JCS; this is `payload bytes`.
2. Ed25519: `signature = Ed25519.Sign(priv, payload bytes)`.
3. WebAuthn: `challenge = base64url(SHA-256(payload bytes))` (no padding). Ask the authenticator
   with `userVerification: "required"`. Put `authenticatorData` and `clientDataJSON` (both base64url)
   and the assertion `signature` into the signature object. Passkeys that report UV = 0 are rejected.

### 3.4 Verification procedure (`Verifier.VerifyEnvelope`)

1. At least one signature; decode `payload` strictly (unpadded base64url).
2. Payload must be canonical JCS.
3. For each signature: no duplicate `keyId`; the key must be in the trusted set for this step
   (`signer_not_in_previous_set` otherwise); the signature type must match the key type.
4. Ed25519: `ed25519.Verify(pub, payload bytes, sig)`.
5. WebAuthn (`Verifier.verifyWebAuthn`), in this order:
   - `authenticatorData` ≥ 37 bytes; `rpIdHash` (bytes 0–31) = SHA-256(RP ID) (`webauthn_rp_id_mismatch`).
   - Flags byte: UP (0x01) and UV (0x04) must both be set (`webauthn_user_presence_missing`,
     `webauthn_user_verification_missing`).
   - `clientDataJSON.type == "webauthn.get"`, `challenge == base64url(SHA-256(payload bytes))`,
     `origin` in the allowed origins, `crossOrigin != true`.
   - Signature over `authenticatorData ‖ SHA-256(clientDataJSON)`: ES256 with DER signature
     (SHA-256 digest), or EdDSA signing the message directly.
   - The signature counter is not checked (synced passkeys report 0).

### 3.5 Document types

| `type` | Signed by | Verified by | Carries |
|---|---|---|---|
| `hsulab.machine-policy/1` | any key of the previous signer set (one or more) | `MachineState.AcceptPolicy` | §4.1 |
| `hsulab.device-link/1` | root: the new CLI key itself; later: an existing chain key or passkey | `DeviceChain.AcceptLink` | §4.2 |
| `hsulab.join-token/1` | issuer's CLI device key (Ed25519) | `AcceptJoinToken` | §4.3 |
| `hsulab.grant-notice/1` | machine key (Ed25519) | `AcceptGrantNotice` | §4.4 |
| `hsulab.host-keys/1` | machine key (Ed25519) | `AcceptHostKeys` | §4.5 |

#### 3.5.1 Machine policy (`hsulab.machine-policy/1`)

```
{ type, machineId, machineKeyId, noiseKeyId, version, prevHash, kind (PERSONAL|LAB),
  signers: [{userId, chainRootKeyId}],
  adminsAllowed: {tunnel: bool, sshAccounts: [account]},
  ssh: {enabled, portalCert, accountMap: [{grantee, accounts}], sharedServer: {enabled, groups}},
  services: [{name, protocol (TCP|HTTP|UDP), port, publicRoute: bool}], ownerAnyPort,
  grants: [{id (UUID), grantee: {type: user, id, chainRootKeyId} | {type: role, id}, permissions: [VIEW|FORWARD|SSH],
            sshAccounts, deviceKey?: keyId, expiresAt?}],
  issuedAt }
```

#### 3.5.2 Device link (`hsulab.device-link/1`)

`{type, userId, chainSeq, prevHash, newKey: {keyId, type, publicKey, label?}, noiseKey?, label}`

`noiseKey` is the X25519 Noise static key (32 bytes, base64url, Q4). It is required when `newKey` is
Ed25519 and must be absent for passkeys. `noiseKeyId` in machine policy is `sha256:` of those bytes.

#### 3.5.3 Join token (`hsulab.join-token/1`)

`{type, tokenId, issuedBy, kind: "LAB", maxUses (1–1000), issuedAt, expiresAt, tokenHash}`.
`tokenHash` is the lowercase hex SHA-256 of the secret. The CLI generates the secret and sends
only the hash. Lifetime is at most 7 days (`MaxJoinTokenLifetime`, a proposal; see questions).
The document also carries `signers: [{userId, chainRootKeyId}]`, the administrator chains that a LAB
enrollment redeeming the token pins as its genesis signer set (12.1, "Lab genesis"). Empty is
invalid. Connect checks at creation, redemption and approval that every signer is an active
administrator whose chain root is `chainRootKeyId` and not revoked.

#### 3.5.4 Grant notice (`hsulab.grant-notice/1`)

`{type, machineId, grantId, policyVersion, grantee, permissions, issuedAt, expiresAt?}`. Sent
end to end through the relay to the owner's other machines. Portal can drop a notice but cannot
forge one.

#### 3.5.5 Host keys (`hsulab.host-keys/1`)

`{type, machineId, issuedAt, hostKeys: [{algorithm, publicKey (OpenSSH text)}]}`. Clients pin the
keys in `known_hosts`, so there is no trust-on-first-use.

#### 3.5.6 Administrator roster: removed (protocol v0.14.0, owner approved 2026-12-09)

The signed administrator roster (`hsulab.admin-roster/1`, protocol v0.7.0 to v0.13.1) is removed. Administrators are a role
that Portal keeps again, as in Tailscale and Teleport. Connect trusts the administrator set of Portal's signed directory
snapshot: `directory_users.admin` stored as admin and ACTIVE, never an automation account (`internal/adminset`). Only an
administrator whose active chain root is a Passkey that Portal lists counts as trusted, for the administrator revocation path
(AccessViews list no admin entries since 12.24). Changing the administrator set is protected in Portal (fresh Passkey, notice to all
administrators, audit), not by signatures that machines verify.

What Connect changed (removed in the commit "Remove the signed administrator roster (protocol v0.14.0)"):

- The tables `admin_roster_versions` and `admin_roster_pending`, their guards, the roster feed kind and the co-sign notices are
  dropped (migration 00038). The routes `/api/v1/admin-roster*` and the bridge request `admin-roster` are removed. The relay no
  longer sends the control message `AdminRoster`.
- `hsulab.key-revocation/1` no longer names `rosterVersion`. `VerifyKeyRevocation` and `ResolveRevocations` take the administrator
  user IDs and the userPins (the revoked user's own chain root, and the Passkey chains of the trusted administrators).
- A revocation signed with a `rosterVersion` is dropped by migration 00038 (the key is active again). No production database
  stores one.
- Portal's bridge sender for revocations and chain roots is unchanged in behaviour. It is `internal/portalsync` now, woken on the
  topic `portal_sync` by the same triggers.

Migration 00038 drops the roster rows. They remain only in database backups taken before it.

Bridge answers for revocations (`POST /api/v1/connect-bridge/revocations`) and chain roots (`POST /api/v1/connect-bridge/chain-roots`).
Portal answers 2xx with `{"stored": n, "refused": [{userId?, keyId?, rootKeyId?, code}]}`. A 2xx is delivered, even when
entries are refused. Each refused entry is logged at WARN once per (path, entry, code) and counted in
`hsulab_connect_bridge_refused_total{path,code}` on the metrics port (path without `/api/v1/connect-bridge/`), on every answer that refuses it. Refused entries are
not retried on their own: the full set is sent again at the next change or resync. A 409 is not a per-entry answer; it is
retried like any other failure.

## 4. Chain rules

### 4.1 Machine policy chain (`MachineState.AcceptPolicy`)

State: `{machineKeyId, version, headHash, signers, revokedGrantIds, revokedDeviceKeyIds}`. Genesis is
version 0 with `headHash = ""`. The signers are pinned `{userId, chainRootKeyId}` entries confirmed at
enrollment (Q3).

**Signer check (decision Q3, S1 follow-up).** A signature counts only if its key is an active member
of a chain proven in the envelope (`chains`) whose root equals a pinned `chainRootKeyId` for the same
`userId`. The chain is replayed with `DeviceChain.AcceptLink`, so passkey links carry UV. A signature
by a key in `revokedDeviceKeyIds` is `signer_revoked`, and so is any chain link signed by such a key.
Earlier versions are not re-evaluated, which keeps policies signed before a revocation valid.

A candidate envelope is accepted only if, in this order:

1. The payload decodes and `type` and `machineId` match.
2. `version > current` (otherwise `policy_rollback`) **and** `version == current + 1`
   (otherwise `policy_version_gap`).
3. `prevHash == headHash` (`policy_prev_hash_mismatch`).
4. Every signature verifies, and every signing key is a member of a chain pinned in the **previous**
   signer set (`signer_not_in_previous_set`, `signer_revoked`, `signature_invalid`, `payload_not_canonical`, ...).
   Every version must carry `machineKeyId` equal to the machine's key ID (`machine_key_mismatch`);
   a missing or malformed value is `document_invalid`.
5. The document validates structurally (`document_invalid`).
6. `issuedAt` is not more than 5 minutes ahead of the verifier clock (`issued_in_future`).
7. No grant ID is in `revokedGrantIds` (`grant_resurrected`). A revoked ID is never re-introduced,
   by any signer, at any version.
8. No grant's `expiresAt` is more than 5 minutes in the past (`grant_expired`).

On success the new state is `{version, headHash = base64url(SHA-256(payload bytes)), signers = the
document's signers (with public keys), revokedGrantIds unchanged}`. A signer change therefore
takes effect only after a document signed by the previous set, which makes rotation auditable.

Revocations arrive through the relay feed (section 8.5), not through signed policy. They are
accepted unconditionally because they only reduce access. `WithRevocation` adds the grant ID to the
state; earlier states are never mutated.

Grant activity (`GrantActive`): a grant is in force while `now < expiresAt` (no slack). Clock
checks use `CheckClockSkew`, which fails closed when the local clock differs from relay time by
more than 5 minutes.

### 4.2 Device chain (`DeviceChain.AcceptLink`)

- Root (`chainSeq 0`): `prevHash` empty; signed by the new key itself; the key must be Ed25519
  (`device_key_kind_unsupported` otherwise).
- Later links: `chainSeq == length`; `prevHash == headHash`; signed by an **active** key already in
  the chain; the new key is not already in the chain (`device_key_duplicate`).
- Portal never appends a link. The server only stores what the client signed.

### 4.3 Join tokens and grant notices

Checked as in §3.5. A join token additionally requires `expiresAt` not earlier than 5 minutes ago
and a lifetime of at most `MaxJoinTokenLifetime`.

## 5. Connect API (`connect.hsulab.net/api/v1`)

Contract: `api/openapi.yaml` (OpenAPI 3.1, the single source of the Go types in `internal/api/gen`).
Operations and their paths match the design's §4.3 table; section 12 lists the additions.

- **Authentication.** `Authorization: Bearer <JWT>` only; never cookies. The JWT is ES256 with
  audience `https://connect.hsulab.net`, lifetime 5 minutes, claims `iss, aud, sub, username, roles,
  admin, sid, auth_time, amr, iat, exp` (P6). Connect verifies it locally against the JWKS (P7) and
  rejects unknown claims. `auth_time` (Unix seconds) is the session's last verification; `amr` (optional,
  a JSON array of at most 8 strings of at most 32 characters, RFC 8176 style Portal names such as
  `passkey`, `totp`, `oauth_2fa`, `oauth`, `email`, `recovery`, `device`, `automation_key`) is the factor
  behind it. A token outside those bounds is rejected; a token without `amr` has no factor. Administrator
  rights (the trusted administrator set) count only in a strong session: `amr` names `passkey`, `totp`, `oauth_2fa` or
  `device` (Portal's strong factors). Any other session, and a token without `amr`, acts as a plain member.
- **Per-request checks** (design §4.3 obligations): `exp`, audience, signature, `sid` not in
  `directory_revoked_sessions`, and `sub` ACTIVE in `directory_users`. A disabled user is cut off
  within about 1 s of the directory delta.
- **CORS.** Allowlist exactly `https://portal.hsulab.net`, credentials off. Every response also sends `Timing-Allow-Origin` with that origin, so the dashboard can read Resource Timing phases.
- **Errors.** `application/problem+json` (RFC 9457) with a stable `code`. 409 carries the current
  head for policy conflicts; 422 names the rule that failed; 429 carries `Retry-After`.
- **Visibility.** Members see owned and shared machines. Administrators see every machine
  (read-only, `scope=all`) and have no implicit SSH or tunnel access. Visibility filtering is done in
  the server, not in the UI.
- **Signing.** Connect stores and forwards envelopes and never produces one. Policy changes come
  from `POST /machines/{id}/policy` or from approving a request with a signed policy.
- **Presence and metrics** come from the relay (section 7), not from Postgres. Inventory is written
  only when `inventory_hash` changes.
- **SSH certificates.** One hour (`sshca.CertLifetime`, 12.1c), or until the grant it names ends (12.29). Principals are the accounts in the target's signed policy
  that the caller's grant allows. Key ID is `userId:grantId:deviceKeyId`.

## 6. Portal endpoints P1–P7 as Connect uses them

Owned by the Portal session. Connect obligations are listed where they apply. All requests from
Connect use the Portal internal origin, a `BridgeCredential` (scoped, hashed, rotatable) and TLS.
Connect never calls any other Portal endpoint.

| # | Endpoint | Auth and limits | Connect behaviour |
|---|---|---|---|
| P1 | `GET /api/v1/connect-bridge/stream?generation&digest` | `stream:read`; one long poll per credential (second gets 409); waits up to 25 s; gzip; full snapshot at most once per minute unless the digest mismatches | One leader holds `pg_try_advisory_lock` in the `connect` database. Applies snapshot or delta to `directory_*`, then stores `generation` and `digest` in `directory_state`. Triggers: users, roles, statuses, machine-attached routes. |
| P2 | `GET /api/v1/connect-bridge/stream-keys` | public, cacheable 1 h | Verifies P1 signatures. Refetched on unknown key ID. |
| P3 | `POST /api/v1/connect-bridge/notify` | `notify:write`; ≤ 1 request/10 s, ≤ 200 events/request, ≤ 2,000 events/hour; idempotent by event ID (24 h) | Sends `connect.access_request`, `connect.access_decided`, `connect.access_expiring`, `connect.grant_ended`, `connect.grant_added`, `connect.chain_created` (always), `connect.chain_reset` (only with `CONNECT_CHAIN_RESET_NOTIFY=true`, default off), `connect.session_signed`, `connect.signing_request`, `connect.automation_signed` (12.4), `connect.authority_offered`, `connect.authority_decided`, `connect.machine_became_lab` (12.1b, only with `CONNECT_AUTHORITY_NOTIFY=true`, default off), optionally `connect.machine_offline`. Batched, in queue order. Retries with backoff while Portal is down. |
| P4 | `POST /api/v1/connect-bridge/leases/renew` | `leases:write`; 1 per 60 s, ≤ 1,000 IDs | Extends TEMPORARY routes whose holder is connected. Never touches persistent machine routes. |
| P5 | `POST /api/v1/connect-bridge/machine-events` | `routes:write`; `machine.services_changed`: sent when queued, newest full set per machine, Portal 1000/min; the other events coalesced to ≤ 1 per machine per 60 s, Portal 60/min | `machine.services_changed`, `machine.addresses_changed`, `machine.removed`, `service.removed`. Full-state events supersede the pending copy of the same type for the machine. A 422 with `targetProblem` changes nothing and is logged. Shapes in 6.1. |
| P8 | `POST /api/v1/connect-bridge/machine-changes` | `notify:write`; ≤ 200 changes/request; Portal 120 requests/min | Hints for open dashboards: which machines changed and who may see them. ≤ 2 requests/s (12.27), a burst merged per machine. Shapes in 6.2. |

### 6.1 P5 event shapes (decided 2026-11-30)

Each request carries one event: `POST /api/v1/connect-bridge/machine-events`, JSON body, `type` selects the shape.
Portal's contract (`docs/CONNECT-BRIDGE.md`, P5, Portal branch `connect-s2r`, commit 1993439) is matched exactly: no
extra members at any level. `machine.addresses_changed` keeps its `service` key, as before.

- `machine.services_changed` (S2R). Full current service set of the machine, from its latest accepted,
  signature-verified policy. Sent when a newly accepted policy changes the set of services or any `publicRoute` flag
  (not when only a port changes), on Connect start for every machine with an accepted policy, and when the Portal
  directory's generation goes back (unknown to Connect). Portal refuses a route on a service unless `publicRoute` is true.
  ```json
  {"type":"machine.services_changed","machineId":"6f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f","ownerUserId":"0b6e8a2c-1d3f-4e5a-9b7c-8d9e0f1a2b3c","policyVersion":7,"services":[{"name":"jupyter","publicRoute":true},{"name":"ssh","publicRoute":false}]}
  ```
  - Members: exactly `type`, `machineId`, `ownerUserId`, `policyVersion`, `services`. Each service: exactly `name` and `publicRoute`.
  - `ownerUserId` (UUID, 2026-12-02, review item C) is the machine's owner as the machine record holds it. Portal
    checks that the actor of a route change is the owner or an administrator. It is the field name Portal reads.
  - `policyVersion` is a positive integer. `services` has at most 64 entries, sorted by `name`, and may be empty.
    `name` is a DNS label and unique in the set. A set that breaks these rules is logged (`services_invalid`) and not
    sent: Connect cannot send it, and it must not block the accepted policy.
  - Responses (Portal): `200 {"routes":n}` applied. `200 {"ignored":"stale"}` a version lower than Portal stores;
    treated as delivered, not retried. Resending the same version is applied, which is what makes resync work.
    `400 invalid_request` is a bug on this side: logged as an error (`invalid_request`), dropped, not retried.
- `machine.addresses_changed`. Every service with its direct candidate, `"ip:port"` (IPv6 bracketed), or `null`
  when the machine has no usable address (loopback, unspecified, multicast and link-local addresses are not usable).
  Sent when a presence batch changes the daemon's addresses, and once per machine when a route is newly attached
  (a route in Portal's `machineRoutes` that the previous snapshot did not have).
  ```json
  {
    "type": "machine.addresses_changed",
    "machineId": "6f1c2d3e-4b5a-4c6d-8e7f-9a0b1c2d3e4f",
    "services": [
      {"service": "jupyter", "directCandidate": "10.70.50.9:8888"},
      {"service": "ssh", "directCandidate": null}
    ]
  }
  ```
- `machine.removed` and `service.removed` are unchanged.

**Resync.** `machine.services_changed` for every machine with an accepted policy is queued (1) on Connect start, and
(2) when a Portal snapshot arrives with a generation older than the stored one (Portal no longer knows Connect's
generation). Portal rebuilds its state from these full sets, and it applies the same version again (not `ignored`).
A machine whose stored set breaks the rules above is skipped, and the others are still queued.

**Delivery.** The same outbox and retry rules as the other P5 events (400/422 dropped, 501 and transport errors
retried with backoff, 429 honours `Retry-After`). Pending full-state events of the same type for a machine are
replaced by the newest one, so the queue holds at most one copy per type per machine.
`machine.services_changed` (decided 2026-12-07) has no per-machine interval and no pace: it is sent as soon as it is
queued, within its own 1000/min budget. A queued copy replaces pending copies of the same or an older `policyVersion`
and is not queued when a newer one is pending, so a resync never undoes a concurrent upload; when two copies are
pending anyway (concurrent transactions), the sender sends the newest and marks the other done.
| P6 | token endpoint with `resource=https://connect.hsulab.net` | Portal session cookie + CSRF (dashboard) or refresh token (CLI) | Dashboard reuses a token until 60 s before expiry. |
| P7 | `GET /.well-known/connect-token-keys.json` | public, cacheable 1 h; refetch on unknown `kid`, at most once a minute | Verifies P6 tokens. |

### 6.2 P8 machine changes (decided 2026-12-06, user request: Connect state over Portal's realtime channel)

Open dashboards update when a machine changes instead of polling. Connect tells Portal *which* machine changed and
*who may see it*; Portal publishes a realtime event (`connect`, data `{machineId, kinds}`) to those people and to
administrators, and each page refetches through the Connect API, which checks access again. No machine data crosses
the bridge or reaches the browser on this path.

- **Capture.** Triggers (migrations 00023, 00043) note a change as one `bridge_outbox` row per machine, channel
  `machine_change` (12.19), kinds merged: `state` (online, transport, daemon version and OS, inventory, addresses, pending
  command, auto update, name, kind, disabled, directory trust, host keys), `policy` (accepted or applied version),
  `services`, `access` (grants, access changes of the machine such as reductions, owner), `requests` (access requests; deletes by retention are not
  noted), `accounts` (local accounts and account confirmations), `removed`. Writes that change none of these note
  nothing. A grantee whose grant changed or ended, the requester of a request and the owner of a removed machine are
  noted with the change; retention deleting an already ended grant is not a change.
- **Audience.** At send time: the owner and the users and roles of active grants with `VIEW` (the rule of
  `GET /machines?scope=mine`). The people noted besides them get a second change with only `access`, `requests` and
  `removed`. Portal adds administrators (they read every machine with `scope=all`). Lab machines are not broadcast to
  every member: their limited view (name, kind) has nothing a change would update.
- **Body.** `{"changes":[{"machineId","kinds":[…],"userIds":[…],"roleIds":[…]}]}`, at most 200 changes, 1,000 user
  IDs and 100 role IDs per change (more are cut and logged), kinds from the list above.
- **Delivery.** A row is due 300 ms after its first change, so the rest of a burst merges into it. The sender
  (`notifybridge.MachineChangeSender`, an outbox loop woken by `outbox:machine_change`) sends every due machine in one
  request, at most one request a second. A row is deleted only if it did not
  merge a newer change during the send. 200: done. 400: a bug here, logged and dropped. 404/501 (Portal without
  P8): dropped, paused 10 minutes. 401/403: kept, paused 10 minutes. 429: `Retry-After`. Else backoff 1 s → 60 s.
  Rows are hints: a crash or a drop costs a refetch on the page's next focus or stream reconnect.

**Failure behaviour.** If Portal is unreachable, Connect keeps its last verified snapshot. Access
that increases continues only within the JWT lifetime. P3 and P4 queue with backoff. TEMPORARY
routes may expire, as they do today. Revocations and disables resume as soon as P1 reconnects.

**Snapshot digest.** The `digest` covers the canonical snapshot. A mismatch on a delta forces a
full snapshot, which is what makes the stream self-correcting.

## 7. Connect ↔ relay internal API

Internal to the `hsulab-connect` namespace. Connect runs as `connect-api` and the relay as
`connect-relay`; they talk over ClusterIP with mTLS and a NetworkPolicy. These shapes are a
**Proposal**. They are not in `api/openapi.yaml` because they are not public.

| Call | Direction | Shape (proposal) |
|---|---|---|
| `GET /internal/feed?after=seq` | Connect → relay (long-lived) | JSON lines: `{seq, kind, …}` with kinds `machine_key`, `user_chain`, `policy`, `access_change`, `command`, `route_attach`, `route_detach`, `grant_notice`. `access_change` carries every reduction of access (12.15; it replaced the `revocation` and `reduction` kinds). Items are public or signed material only. |
| `POST /internal/presence` | relay → Connect, every 10 s | `[{machineId, online, transport, addrs[], at}]`. Connect writes Postgres only on a transition (online/offline, or a QUIC/TCP switch while online). The batch is posted every flush even when empty: it is the relay heartbeat behind `relayHealthy` (2026-12-06). `last_online_at` is when the machine came online while it is online, and when it was last seen online once offline. |
| `POST /internal/audit` | relay → Connect, batched | `[{at, machineId, userId?, deviceKeyId?, grantId?, action, transport}]` (session open and close, route attach). |
| metrics pull | Connect → relay | `GET /internal/machines/{id}/metrics?range=24h` and a live SSE mode that sets `MetricsMode` on the control stream. `GET /machines/{id}/live` sends the latest stored sample, then proxies `GET /internal/machines/{id}/metrics/live`, so watching switches the daemon to 2 s samples (2026-12-06). |
| directory proof | relay → Connect | `GET /internal/directory-proof` → `{body, signature, kid, jwks}`: the last verified Portal P1 envelope and P2 set, forwarded to daemons as `DirectoryProof` and `PortalKeys` (12.1a). |

Reports (`POST /internal/reports`) are typed items the relay builds from the plain report frames of a daemon (section 8.9, protocol v0.15.0). They include `daemon_hello` `{daemonVersion, os, policyVersion}`, sent when a daemon carrier becomes active: Connect stores the version and OS and marks `policyVersion` applied when it is the current version (2026-12-06). A `policy` feed item for version 1 carries the signed enrollment approval bundle; the relay reads its `genesis` as the policy.

The relay can read public material and report presence. It cannot create grants or change policy.
A feed item that is not a signed document is still checked by the target machine.

### 7.1 Deployment and configuration (decided 2026-11-30)

- **Namespace.** Production runs in the Kubernetes namespace `hsulab-production` (decided 2026-11-30). The Flux and
  manifest layout is in `deploy/k8s/README.md` (not part of this section).
- **Order of a release.** Backup, then `hsulab-connect migrate`, then the API and relay update. The migration is a
  separate step, so a failed migration stops the release before the new code starts.
- **`hsulab-connect migrate`** applies the goose migrations once and exits. It is idempotent: a second run changes
  nothing and exits 0. A failure exits 1 and names the stage. Its own connections set `statement_timeout = 0`, so long
  migration statements are not cut, and `lock_timeout = 30s`, so a blocked migration fails instead of waiting forever.
  It reads `CONNECT_DATABASE_URL` (required), `CONNECT_MIGRATIONS_DIR` (default `db/migrations`) and `CONNECT_LOG_LEVEL`.
- **`CONNECT_MIGRATE`** (API). Migrations at API startup. **Default `false` in production**, so the API never migrates
  on its own during an update. The local e2e stack sets it to `true` (`deploy/local/compose.yaml`). Startup without
  migrations logs that `hsulab-connect migrate` must run first.
- **PROXY protocol on the relay's public TCP port.**
  - `HSULAB_RELAY_PROXY_TRUSTED_CIDRS`: comma-separated CIDRs or single addresses of the load balancers that send a
    PROXY header (v1 or v2). Empty (the default) disables the feature: every PROXY header is refused.
  - A header is read only from a trusted peer. From any other peer it is refused (`handshake fail: proxy_header`), so a
    client cannot choose its own address. A trusted peer that sends no header is served with its own address.
  - The client address the header names is used for the per-source-IP admission (60 s penalty after a failed mTLS
    handshake) and for the logs. A `/0` is refused as too broad.
- **Relay health probes.** `GET /healthz` on the metrics listener (`HSULAB_RELAY_METRICS_ADDR`, default `:9100`) returns
  `200 ok` once `Serve` has started the listeners, and `503 unavailable` before that and while shutting down. It is
  unauthenticated, returns no state, and is the readiness and liveness target in production. Probing the TLS port with a
  bare TCP connect counts as a handshake failure (`proxy_header`), so kubelet must not use a tcpSocket probe on 443.
- **`HSULAB_PORTAL_BRIDGE_URL`** (API). Base URL for the Portal bridge calls P1 to P5 (directory, notifications, machine
  events, leases). It defaults to `CONNECT_PORTAL_ORIGIN`. In production it is the in-cluster Portal service. Plain
  `http` is accepted only for `.svc` and `.svc.cluster.local` names, so the bridge token never travels in clear over the
  public network. **JWT issuer and JWKS validation stay on the public origin** (`CONNECT_TOKEN_ISSUER`,
  `CONNECT_PORTAL_ORIGIN`). Verification links and CORS also keep the public origin.
- **Other relevant environment.** `HSULAB_PORTAL_BRIDGE_TOKEN` (bridge credential, PROTOCOL.md 12.1), `CONNECT_RELAY_*`
  (the API's mTLS to the relay's internal API), `CONNECT_INTERNAL_*` (the feed's mTLS), `CONNECT_TRUSTED_PROXY_CIDRS`
  (X-Forwarded-For, PROTOCOL.md 12.1), `HSULAB_RELAY_FEED_URL` and the `HSULAB_RELAY_*` certificate files.

## 8. Wire protocol `hsulab-connect/1`

### 8.1 Transports

- **ALPN** `hsulab-connect/1` on QUIC (UDP 443 via the relay VIP) and on TLS 1.3 over TCP (443,
  SNI passthrough through Traefik `apps-wan` and the LAN entrypoint).
- **WebSocket** `wss://relay.hsulab.net/v1/ws`, then yamux.
- **Race** (`hsulab-connect-protocol/pkg/transport`): QUIC first; TCP starts after `RaceStagger` (300 ms) and WebSocket one
  stagger later (600 ms); the first to connect wins. Each attempt has its own budget, counted from its own start: `RaceBudget` (3 s) for
  QUIC and TCP, `WebSocketRaceBudget` (20 s: outer handshake and upgrade plus the tunnel's inner TLS) for WebSocket and ws-tunnel,
  which through a TLS-inspecting proxy need several more round trips (protocol v0.20.1). A fast QUIC or TCP win still returns at once;
  only a total failure takes longer to report. The winner is remembered per network through `PathMemory`.
  After a fallback, QUIC is re-probed every `ReprobeInterval` (5 min) and only new streams move to it.
- **QUIC settings**: keepalive 15 s, idle timeout 60 s, handshake timeout 5 s.
- **yamux**: keepalive 15 s, `MaxStreamWindowSize` 8 MiB.
- **WebSocket tunnel** (`ws-tunnel`, 8.1a) joins the race one stagger after WebSocket (900 ms) when the client
  knows a tunnel URL.

### 8.1a WebSocket tunnel (TLS-inspecting proxies)

Some egress proxies end every TLS connection and re-sign it with their own CA (installed in the client's system
store). Through them, the client certificate of QUIC, TCP and `/v1/ws` never reaches the relay: the proxy answers with
its own error (for example Envoy's 503). The tunnel moves the relay's TLS inside a WebSocket the proxy may read.

- **Outer leg.** `wss://connect.hsulab.net/v1/tunnel`. apps-wan Traefik ends TLS with the public certificate and sends
  the request to the relay's plain-HTTP tunnel listener (`HSULAB_RELAY_TUNNEL_ADDR`, `:8091`). The client checks the
  outer certificate against the system roots (so a proxy CA installed there is accepted), sends no client certificate,
  and honours `HTTPS_PROXY`/`NO_PROXY`. The outer request carries no identity and no data.
- **Inner leg.** Inside the WebSocket (binary messages as a byte stream) the client runs a full TLS 1.3 handshake with
  server name `relay.hsulab.net`, ALPN `hsulab-connect/1` and its client certificate, as on TCP. The relay's inner
  certificate (`HSULAB_RELAY_TUNNEL_CERT_FILE`) is signed by the **tunnel CA**. The client verifies it only against the
  tunnel CA embedded in `pkg/transport` (`tunnel_ca.pem`), never against the system roots, so the proxy's CA cannot
  stand in for the relay. The CA is name-constrained to `relay.hsulab.net`, path length 0. Its key is kept offline
  (owner's login Keychain, `net.hsulab.connect-tunnel-ca`); `tools/tunnelcert` in the protocol repository makes the
  relay's leaf. In TLS 1.3 the client verifies the relay before it sends its certificate, so a failed check reveals
  nothing about the client.
- After the inner handshake the session is exactly an `hsulab-connect/1` session: Hello, admission after Hello,
  streams, Noise. Hello reports `TRANSPORT_WS_TUNNEL`; presence, the machines table and the API record `ws-tunnel`, and
  metrics label it `ws-tunnel` (`relay_sessions_admitted_total`, `relay_control_rtt_seconds`).
- **Isolation.** The tunnel listener serves only `GET /v1/tunnel`; every other path is 404 and the upgrade alone
  reaches nothing. `relay.hsulab.net` keeps its listener unchanged: client certificate required at the TLS layer, no
  tunnel path.
- **Limits.** Each upgrade takes an admission token for the client address (the right-most untrusted
  `X-Forwarded-For` hop from the trusted Traefik). A connection may hold a pending slot until its inner handshake
  ends: 256 in total, 8 per source (IPv6 /64), and a /48 or IPv4 /24 at most 4 sources' worth. The inner handshake must
  finish within `TunnelHandshakeTimeout` (10 s); a timeout or a failed handshake closes the connection and penalizes the
  source like a failed mTLS handshake (8.2).
- **Metrics.** `relay_tunnel_handshakes_total{result}` (`opened`, `admission`, `pending`, `upgrade`, `timeout`,
  `inner_tls`, `identity`); failures also count in `relay_handshake_failures_total{reason="tunnel_<result>"}`.
  `relay_tunnel_pending` is the number of unfinished handshakes.
- **Keepalive.** The client sends a WebSocket ping every `TunnelPingInterval` (20 s), under the 60 s idle timeout of
  common proxies; yamux keepalive (15 s) runs inside as on the other transports.
- **What the proxy sees.** The destination host (`connect.hsulab.net`), the upgrade request, the timing and the volume
  of the traffic. It never sees the client certificate, the relay protocol, or stream content.
- **Rotation.** The leaf is replaced like any certificate (the relay reloads it). A new CA ships in client releases
  first (more than one CA may be listed in `tunnel_ca.pem`), then the relay's leaf moves to it.

### 8.2 Client authentication

- mTLS. The client certificate is self-signed by the machine key (daemon) or the user device key
  (CLI without daemon). The relay pins the public key from its feed and admits only active keys.
- Admission: at most 10 new connections per second per source IP. A failed mTLS handshake blocks the
  source for 1 s, doubling up to 60 s (12.21, F7).
- A new session from the same machine replaces the older one (`Goodbye{reason: "replaced"}`).

### 8.3 Control stream (stream 0)

- Client opens stream 0. Each frame is a `uint32` big-endian length followed by one protobuf
  `Envelope` (`hsulab-connect-protocol/proto/hsulab/connect/v1/control.proto`). Maximum frame size: 1 MiB (proposal).
- Sequence: client `Hello` → relay `Welcome` (relay clock, LAN candidates, stream ceiling). Then the
  relay sends the revocations after `Hello.revocations_seen`, the current `Policy`, and any
  `RouteAttach`. The daemon sends its report frames (section 8.9): `Hello` as its startup report after
  `Welcome`, `Inventory` (on change), `HostKeys` (on change), `RouteState` (on change), `Metrics` (60 s, or 2 s
  when `MetricsMode` says so), and the results and states listed in 8.9.
  `GpuUsage.utilization_percent` is `optional` (2026-12-06): a GPU that cannot report it (a vGPU
  answering `[N/A]`) still sends its memory used, and the metrics JSON leaves `utilizationPercent` out.
- `Metrics` (protocol v0.4.1, approved 2026-12-06, additive) also carries the load average
  (`load1/5/15`), swap used and total, the reclaimable file cache (`memory_cache_bytes`: Linux
  buff/cache, macOS file-backed pages), per-interface throughput (`interfaces`: busiest first, at
  most 8, no loopback, container veths or idle interfaces; bridges and tunnels are listed, so the
  entries may add up to more than the totals) and per GPU the temperature, power draw, power limit
  and SM clock. Every new scalar is proto3 `optional`; an unknown value (a vGPU's `[N/A]`, Windows
  load, an older daemon) stays unset, and the relay JSON and the API leave its key out, never 0.
  NVIDIA values come from the same single `nvidia-smi` query (the `-lms` stream while watched), so
  they add no process. The relay keeps them in the 24 h ring like the other fields and drops a
  non-finite or negative reading, an unnamed interface and interfaces past 8.
- `Ping`/`Pong` every 30 s (`AppPingInterval`). A missed pong closes the session.
- Reconnect backoff: 1 s doubling to 32 s with jitter, reset after 5 min stable.

### 8.4 Policy delivery

- The relay forwards `Policy{envelope}` unchanged. The daemon runs `AcceptPolicy`. A rejected
  document is kept out of state and reported by logging a code; the daemon keeps its last good
  policy. A **Proposal** adds a `PolicyResult` message so the server can show the rejection; see Q9.
- `Hello.policy_version` and `policy_head_hash` tell the relay which version the daemon already has,
  so the relay sends the next one only when needed.

### 8.5 Revocations

- `Revocations{seq, items}` is replayed from `Hello.revocations_seen`. The daemon applies each item
  with `WithRevocation` and persists the grant IDs, so an older policy cannot resurrect them.
  Connect's access changes (12.15) reach the daemon as these items (device, session and grant changes) and as
  `Reduction` (the owner's policy reductions). The wire is unchanged in protocol v0.15.0.
- `Ack{seq}` confirms the highest applied sequence. Connect deletes a revocation row only after every
  online machine has acknowledged it (or after 30 days for removed machines).
- Revocations are accepted without a signature because they only reduce access.

### 8.6 Commands and inventory

- `Command{id, kind: RESTART|UPDATE|REMOVE, version}`. Result: `CommandResult{id, ok, error_code}`.
  `UPDATE` installs only a release whose cosign identity verifies, as `hsulab update` does.
- `Inventory` carries a hash. The relay writes the document to Postgres only when the hash changes.
- `Inventory` (protocol v0.4.0 fields, decided 2026-12-06, user request for the 硬體 page) also carries
  the CPU vendor, physical cores, base and maximum frequency, memory type and speed, system maker and
  model, each GPU's vendor and driver version, physical drives (model, size, nvme/ssd/hdd) and network
  interfaces (name, ethernet/wifi/other, link speed). Hardware facts only: never serial numbers, UUIDs,
  asset tags or MAC addresses. hsulabd reads them at start and re-checks hourly, never per sample; a
  fact it cannot read is empty or zero, which the relay drops and the API leaves out (`Inventory`
  schema: `cpu`, `memory`, `system`, `gpus`, `drives`, `interfaces`, `disks`). `cpu_cores` stays the
  logical count (`cpu.threads` in the API). Older daemons send only the first six fields.

### 8.7 Data streams

The relay opens data streams toward the target. Each stream begins with one length-prefixed
`StreamHeader` (same framing as the control stream):

| `kind` | After the header | Authorization |
|---|---|---|
| `KIND_HTTP_ROUTE` | raw bytes from Traefik (TLS ends at Traefik) | Traefik forwardAuth before the relay; the route ID must be attached to this machine |
| `KIND_FORWARD` | Noise IK handshake, then Noise transport | target checks the grant (below) |
| `KIND_SSH` | Noise IK handshake, then SSH bytes | target checks the grant |
| `KIND_UDP` (phase 3) | Noise IK handshake, then 2-byte length-prefixed datagrams, 60 s idle timeout | target checks the grant |

For `FORWARD`, `SSH` and `UDP`, the target `hsulabd`:

1. Checks `grantId` against its verified policy, its revocation list and its clock.
2. If the grant has `deviceKey`, checks that it equals the requester's key ID.
3. Dials `127.0.0.1:<port>` (or sshd on `localhost:22`) only after 1 and 2 pass.

Noise pattern `Noise_IK_25519_ChaChaPoly_BLAKE2s`. **Open:** the Noise static keys are X25519 and the
design keys are Ed25519 (Q4).

### 8.8 Stream limits and errors

- At most `MaxConcurrentStreamsPerMachine` (4,096) data streams per machine. This is a safety ceiling,
  not a quota.
- A stream that fails its header or the target check is closed without data.

### 8.9 Machine reports (protocol v0.15.0)

A machine report is a plain control frame: one `Envelope` body on the daemon's control stream, with no signature
and no sequence number. The machine connection authenticates it. The signed `hsulab.machine-report/1` document
is removed (section 12.14).

| Frame (`Envelope` body) | Relay effect | Connect item `type` |
|---|---|---|
| `hello` (`Hello`, sent after `Welcome`) | none | `daemon_hello` `{daemonVersion ← daemon_version, os, policyVersion ← policy_version}` |
| `inventory` (`Inventory`) | none | `inventory` (stored when `hash` changes) |
| `metrics` (`Metrics`) | sample into the relay's 24 h ring and live view | none (not uploaded) |
| `route_state` (`RouteState`) | none | `route_state` `{routes: [{routeId, health}]}` |
| `command_result` (`CommandResult`) | clears the pending command | `command_result` `{commandId ← id, ok, errorCode}` |
| `policy_result` (`PolicyResult`) | counts the result | `policy_result` `{version, ok, errorCode}` |
| `local_accounts` (`LocalAccounts`) | none | `local_accounts` `{accounts}` |
| `account_removal_result` (`AccountRemovalResult`) | terminal for `removalId` | `account_removal_result` `{removalId, ok, errorCode ← code}` |
| `account_create_result` (`AccountCreateResult`) | none | `account_create_result` `{confirmationId, ok, errorCode ← code}` |
| `directory_status` (`DirectoryStatus`) | none | none: read and dropped by the relay (12.22) |
| `sshd_status` (`SshdStatus`) | none | `sshd_status` `{listening, hostKeys, accounts, loginAccounts, loginAccountsReported}` |

`host_keys` and `grant_notice_out` keep their own machine signatures (sections 3 and 7). `metrics` is not uploaded.
The handshake `Hello` (the first frame) is not a report; only a later `Hello` is. The relay's items carry `machineId`
from the connection and `at` from the relay's clock.

- **Authentication.** A report is accepted only from a daemon carrier whose mTLS key identifies a machine
  (`hub.attach`). The relay sets `machineId` from that carrier. A `Hello` report whose `machine_id` is not the
  carrier's machine is refused (`report_machine_mismatch`). A CLI carrier gets no report effects (its report frames
  are ignored, and a CLI `Hello` is a protocol error), and a carrier without a machine identity is refused
  (`report_no_machine_identity`). Nothing in a payload chooses the machine.
- **Trust after the relay.** Connect no longer checks a report's authenticity itself. It accepts the typed items
  only on the internal `POST /internal/reports` endpoint, which only the relay calls over the internal mTLS. So a
  compromised relay could forge these items (for example a `command_result`, or an `account_removal_result`), as it
  can already forge presence. Only `host_keys` and `grant_notice` keep a machine signature that Connect verifies.
- **Idempotency and ordering.** The relay posts reports through one FIFO uplink queue with one flusher. A failed
  batch goes back to the front, so the items of one relay process reach Connect in the order the relay received
  them. Every stored kind replaces state or is a terminal result, so a repeated delivery changes nothing. No
  sequence number is needed (`machines.report_seq` is removed by migration `00039`).
- **Removed names.** `hsulab.machine-report/1`, `policy.SignMachineReport`, `policy.VerifyMachineReport`,
  `policy.MachineReport`, `policy.TypeMachineReport`, `Envelope.machine_report` (field 38, reserved), the refusal
  codes `machine_report_invalid`, `machine_report_unknown_machine` and `unsigned_report`, the Go package
  `internal/machinereport`, and the `report_seq` column.
- **Kinds with no plain frame.** `session` is written by the relay itself when a pipe is spliced (section 8.7 and
  the relay's own record), not by the daemon, so it has no frame and is kept as it is. `audit` is not a report
  kind: audit events go to `POST /internal/audit`. Nothing is removed for either.
- **Daemon requirements** (`hsulab-cli`). Send a `Hello` report after `Welcome` on each activation with
  `machine_id`, `daemon_version`, `os` and `policy_version`. Send each other frame in the table as its own
  `Envelope` body with the message's own fields. Do not sign them and do not add a sequence. Keep sending `HostKeys`
  and `GrantNoticeOut` as before.
- **Behaviour change.** An older daemon that still sends the signed `machine_report` (field 38) decodes as an empty
  `Envelope`. The relay treats that as a protocol error and closes the control stream, so such a daemon must be
  updated with this release.

## 9. Limits

| Limit | Value | Where |
|---|---|---|
| connect-relay | requests 100m/128 Mi, limits 2 CPU/1 Gi, PriorityClass below Portal and Traefik | K8s (infra) |
| connect-api | requests 50m/128 Mi, limits 1 CPU/512 Mi | K8s (infra) |
| Concurrent data streams per machine | 4,096 | relay (`MAX_STREAMS`) |
| Streams per requester user, per machine | 256 | relay (`MAX_STREAMS_PER_USER`), 12.1a |
| Streams per requester device, per machine | 64 | relay (`MAX_STREAMS_PER_DEVICE`), 12.1a |
| Public route streams per machine (anonymous, separate budget) | 256 | relay (`MAX_PUBLIC_STREAMS`), 12.1a |
| Directory proof wait at the relay | 2 s | relay (`PROOF_TIMEOUT`), 12.1a |
| Control connections | one per machine; newest replaces the old | relay |
| New connections per source IP | 10/s; failed mTLS blocks 60 s | relay |
| Idle timeouts | forwards none (TCP keepalive); UDP flow 60 s | relay |
| Postgres role | `CONNECTION LIMIT 20`, `statement_timeout 5s` | database |
| Audit and retention | 30 days (requests, revocations, grants, audit); an ended grant stays while a signed policy names it (12.30) | Connect hourly job |
| Frame size | 1 MiB | control stream (proposal) |
| Join token | ≤ 1,000 uses, ≤ 7 days | Connect and CLI (proposal for the lifetime) |

## 10. Test vectors

`testdata/vectors/` contains deterministic vectors, generated by `go run ./tools/genvectors
testdata/vectors`. Format and consumers are documented in `testdata/vectors/README.md`. Go verifies
them in `hsulab-connect-protocol/pkg/policy` tests. The same files are for the TypeScript dashboard.

## 11. Deviations from the design doc

1. **Added tables.** `directory_revoked_sessions` (P1 `revokedSessions` plus the per-request `sid`
   check from §4.3) and `directory_machine_routes` (P1 `machineRoutes`) are not in §4.1 but are
   required by §4.3 and §5. `join_tokens` is added for the join-token operation. `directory_roles`
   membership is stored as `role_ids uuid[]` on `directory_users` rather than a join table.
2. **Added endpoints.** `GET /enrollments/{id}` (CLI poll), `GET`/`POST /join-tokens`.
3. **Added protocol messages.** `Welcome` (relay clock and LAN candidates, from §1 rev. 4 O2),
   `CommandResult`, `RouteState` entries with health, and `StreamHeader.Requester` as a message.
4. **`adminsAllowed.sshAccounts`.** The design gives `[..] | "none"`. v1 uses an array; empty means
   none, to avoid a union type.
5. **`deviceKey` in grants.** The design doesn't say whether this is the server row ID or the key
   ID. v1 uses the key ID (`sha256:…`) so the daemon can bind offline (Q2).
6. **Passkey verification.** Implemented as §8.2 of the design, plus the explicit `crossOrigin`
   rejection, which the design does not mention.
7. **Revoked grants in a later version** cause the whole document to be rejected (`grant_resurrected`),
   not just the grant to be dropped (Q6).
8. **JCS scope.** Non-integer numbers are rejected instead of formatted (see §3.2).
9. **`DeleteMachineRequest.confirmName`.** Added to the delete operation as a typed-name confirmation.
   The design's "multi-step confirm" is in the web UI, so this is a server guard only.

## 12. Questions for the main agent

Each item needs a product, security or contract decision. Nothing here is decided in this document.

**Q1. Enrollment status and join tokens are not in the §4.3 table.** The task lists join tokens, and
the CLI's device-code flow (method A) has to poll. I added `GET /enrollments/{id}` and
`GET`/`POST /join-tokens`. Confirm, or name the intended endpoint.

**Q2. `deviceKey` identity.** Grants and `StreamHeader.Requester.deviceKeyId` need one identifier
that both the signed policy and the target can check offline. Proposal: the key ID `sha256:…`.
Decide, and whether Connect's API returns the row UUID separately (currently it does).

**Q3. Genesis signer set for a new machine.** Enrollment carries only the machine public key. Method
B says the CLI "pushes the signer chain over SSH", and method A says the user "confirms the
signer-chain fingerprint". The approval that creates version 1 needs the genesis signer set,
pinned from the user's chain or the lab admin set. Neither §4.1 nor §4.3 defines the object that
carries it, so it is not in the contract yet. Decide the field and what signs it.

**Q4. Noise static keys.** `Noise_IK_25519…` needs X25519 static keys. The design gives Ed25519 keys
to machines, CLIs and (for WebAuthn) passkeys, and passkeys cannot do X25519. Options: a separate
X25519 key per machine and per CLI device, pinned in the signed chain, or a standard Ed25519→X25519
conversion. The choice changes the device-link and machine-policy formats.

**Q5. Clock skew and grant expiry.** §8.1 says ±5 min tolerance and fail closed. Implemented as:
fail closed beyond 5 min, and no slack on grant expiry (`now < expiresAt`). Confirm there is no
grace period for expiry.

**Q6. Revoked grant in a later version.** Currently the whole document is rejected. The alternative
is to drop the grant and accept the rest. Rejecting is stricter. Confirm. The server draft must then
exclude revoked grants, and signers must re-sign after a revocation.

**Q7. WebAuthn origins and RP ID.** Verifier configuration: RP ID `portal.hsulab.net`, origins
`["https://portal.hsulab.net"]`. Confirm there are no other origins (for example a staging host).

**Q8. Join-token lifetime and use counts.** I enforce `maxUses ≤ 1000` and a lifetime of ≤ 7 days.
These are protective choices I made. Confirm the values.

**Q9. Policy rejection feedback.** Nothing in `control.proto` lets the daemon tell the relay that a
policy was rejected. A proposal adds `PolicyResult{version, ok, error_code}`. Accept or decline.

**Q10. Grant notices are not in the control protocol.** Design §3 says notices go end to end through
the relay to the owner's other machines, but there is no envelope variant for them. A proposal adds
`GrantNotice` to the relay → daemon messages. Decide the carrier and whether it is per-stream or on
the control stream.

**Q11. Passkey UV on device-link signing.** I require UV on every WebAuthn signature. Confirm this
also applies to device-link approvals made on the CLI confirm page.

**Q12. Connect JWT claim details.** P6 lists `sub, username, roles, admin, sid, iat, exp` and `aud`.
`iss`, `kid` and `nbf` are not listed. I assume `iss` is the Portal origin and `kid` is required.
Confirm.

**Q13. Internal feed and presence shapes** (section 7) are proposals only. The relay and Connect
sessions should agree on them before S1 and S4 start.

**Q14. Retention of join-token and enrollment rows.** Design §4.1 says 30 days for requests, revocations
and grants. It says nothing about enrollments or join tokens. I delete expired ones on the hourly job.
Confirm.

**Q15. Device-key revocation in the verifier.** Revoking a chain key (`POST /device-keys/{id}/revoke`)
is server state (`user_device_keys.revoked_at`), but the chain is append-only and the verifier has no
feed item for it. Until this is defined, `AcceptLink` cannot tell a revoked key from an active one, so
callers must filter. Decide whether revocations join the relay revocation feed (§8.5) and what happens
to grants bound to that key.

### 12.1 Decisions (main agent, 2026-11-29; binding for S1–S9)

- **Q1.** Accepted: `GET /enrollments/{id}`, `GET`/`POST /join-tokens`.
- **Q2.** Signed documents and `StreamHeader` identify keys by **key ID** (`sha256:` of the public key). The API returns the row UUID as well, for display and links only.
- **Q3. Genesis signer set.** Signers are pinned as user **chains**, `{userId, chainRootKeyId}`, not as individual keys; any active key in a pinned chain may sign.
  - Version 1 of `machine-policy/1` is the genesis document. It carries the signer set and `machineKeyId`.
  - It is signed by a key in the enrolling user's chain: the CLI device key for method B, a chain passkey for method A.
  - For a lab machine, the signer set is the administrators' chains pinned in the signed join token, or in an admin-signed enrollment.
  - The daemon pins version 1 only after the local confirmation: delivery over SSH (B), or the fingerprint words plus the signer-chain fingerprint (A).
  - Add `genesisPolicy` to the enrollment approval body.
- **Q4.** Each machine and each CLI device has a **separate X25519 static key** for Noise. It is listed in the signed machine-registration (genesis) and device-link documents, next to the Ed25519 key. Passkeys never take part in Noise; browsers do not open data streams.
- **Q5.** Confirmed: no grace period on expiry; fail closed beyond ±5 min of clock skew.
- **Q6.** Confirmed: a later version that contains a revoked grant is rejected as a whole. The server draft excludes revoked grants.
- **Q7.** RP ID `portal.hsulab.net`, origin `https://portal.hsulab.net` only. Development builds may override this with a build flag; release builds cannot.
- **Q8.** Confirmed: `maxUses ≤ 1000`, lifetime ≤ 7 days. The CLI default stays 1 h.
- **Q9.** Accepted: `PolicyResult{version, ok, error_code}`, sent daemon → relay and forwarded to connect-api for the UI's 「已生效」 state.
- **Q10.** Accepted: the grant notice travels on the **control stream**.
  - The target daemon sends `GrantNoticeOut{notice}`, signed with its machine key.
  - The relay forwards it to the owner's online machines as `GrantNotice{notice, originMachineId}`.
  - The receiving daemon verifies the notice against the origin machine key from its feed, then raises the OS notification.
  - The notice is also queued in connect-api, which sends push and email through P3.
- **Q11.** Confirmed: UV is required on every WebAuthn signature, including device-link approvals on the CLI confirm page.
- **Q12.** `iss = https://portal.hsulab.net`; `kid` required; `nbf` optional and ≤ `iat`; `exp − iat ≤ 300`; `aud = https://connect.hsulab.net`. Shared with the Portal session.
- **Q13.** The §7 feed and presence shapes are frozen as v1. S1 implements the producer and S4 the consumer; changes go through the main agent.
- **Q14.** Confirmed: expired enrollments and join tokens are deleted 30 days after they expire.
- **Q15.** Device-key revocation is an access reduction, so it is server-side.
  - A `device_key` item goes on the revocation feed. Verifiers treat the key as inactive for any signature made after the revocation sequence.
  - Grants bound to that device (`deviceKey`) are revoked with it.
  - Policies that key signed earlier stay valid, unless the person chose 「一併撤銷」 at removal (rev. 3). In that case Connect revokes those grants explicitly.
- **D12 (user, 2026-11-29). Public routes need the owner's signature.** Each `services[]` entry in `machine-policy/1` gains `publicRoute: bool`. hsulabd accepts `HTTP_ROUTE` streams only for services whose signed `publicRoute` is true. `hsulab expose` run on the machine signs this automatically through the local daemon (machine key or CLI device key).
- **D4 push deny.** Each P3 event may carry `actions: [{id, method, url, token}]`.
  - For `connect.access_request`, Connect adds `deny` with `POST https://connect.hsulab.net/api/v1/requests/{id}/deny` and a one-time token. The token is Connect-signed, bound to the request ID and the recipient user ID, valid until the request expires, and single-use.
  - The Portal service worker posts it cross-origin. CORS allows `https://portal.hsulab.net` only, with no credentials.
  - The endpoint accepts either a normal Bearer JWT or `{"actionToken": …}` in the body.
  - Approving always goes through the dashboard page, because it needs a signature.
- **Bridge credential (Portal session, 2026-11-29).** Connect reads it from env `HSULAB_PORTAL_BRIDGE_TOKEN`, a k8s Secret for connect-api.
  - Scopes: `stream:read`, `notify:write`, `leases:write`, `routes:write`.
  - One active credential at a time. Rotation keeps the old one valid for a 0–24 h overlap (default 1 h). Revoke takes effect immediately.
  - Lifecycle: portal `docs/CONNECT-BRIDGE.md`.
  - Until G1 lands, P5 validates only (422 on a bad `directCandidate`) and answers 501 for changes; Connect treats 501 as retryable-later and keeps the event queued.
- **S3 follow-ups (main agent, 2026-11-29).**
  - **Re-probe versus "newest replaces older".** The carriers of one daemon session share a `pathId` (random 128-bit, created per connection since 12.34) sent in `Hello`.
    - A new session with the same `pathId` is an additional carrier, not a replacement.
    - Control stream 0 migrates: the daemon opens a new control stream on the new carrier with `Hello{pathId, resume:true}`, the relay switches control to it and acks with `Welcome`, and the old carrier drains.
    - Replacement applies only when the `pathId` differs, for example after a daemon restart or on a second host using a copied key, which is also flagged in audit.
  - **Race order.** QUIC at t=0, TCP at 300 ms, WS at 600 ms, within a 3 s budget. §8.1 is updated to match; WS is no longer "forced-only".
  - **WS identity.** WS runs only on `relay.hsulab.net` through SNI passthrough, so the relay terminates TLS and sees the client certificate. There is no Traefik-terminated WS path and no forwarded identity. Networks whose TLS-intercepting proxies break mTLS are unsupported in v1, and the daemon reports `mtls_intercepted`.
  - **QUIC rejection after the handshake.** The caller learns of it through `Done` and treats it as an auth failure, with backoff and the `PolicyResult`/status shown in the CLI.
  - **LAN candidates (O2).** `Welcome` carries `lanEndpoints`. The daemon adds them to the race when its own address is inside a lab network. S4 sends them; S5 consumes them.

**S5 follow-ups (approved by main agent; implemented in S1, migration `00003_enrollment_rename.sql`).**
- **Reserved machine ID.** `POST /enrollments` returns `machineId` at creation (equal to the enrollment ID). Method B builds the genesis document for it before approval.
- **Method A (device code on the machine).** `POST /enrollments` without a bearer token, with `{name, kind, publicKey, noiseKey}`, returns `{id, userCode, verificationUri, pollSecret, machineId, expiresAt}`. Limits: 10 per minute per IP and 100 per hour in total. The enrollment lives 10 minutes. The owner approves in the dashboard with the JWT and `userCode` plus `genesisPolicy`. The machine polls `GET /enrollments/{id}` with `X-Enrollment-Secret: pollSecret` (no JWT). Once approved, the response carries `genesisPolicy` and `signerChainFingerprint`.
- **Rename.** `POST /machines/{id}/rename {name}` is allowed for the owner, a signer, and an administrator of a lab machine. It is audited and adds a `machine_renamed` feed item, so every daemon's hosts block and SSH config follow within about 1 s (D9). The old name is kept in `machine_aliases` for 30 days, resolved by `GET /machines/by-name?name=`, and reserved against new enrollments in that window.
- **S1 follow-ups (main agent, 2026-11-29).**
  - **Chain pinning (fixes the hsulab-connect-protocol/pkg/policy gap).**
    - `machine-policy/1` signers become `{userId, chainRootKeyId}`.
    - The genesis version carries `machineKeyId` and `noiseKeyId`.
    - The policy envelope travels with the device-link documents it needs, the chain from the root to the signing key, so verifiers can check offline that the signing key is an active member of a pinned chain.
    - Owner: the S0b worker. hsulab-connect-protocol/pkg/policy, the vectors and the call sites are updated together.
  - **Revocation delivery does not depend on feed retention.**
    - On every Welcome, including resume, the relay sends a full `Revocations` snapshot for that machine: all revoked grant IDs and device keys that still matter.
    - Incremental items follow after that.
    - Feed items may be deleted after 30 days safely.
    - The daemon acks seq for UI status only.
  - **Device-key revocation** also emits one global `device_key` feed item. The relay kicks sessions using that key, and every daemon marks it inactive.
  - **LAB enrollment** is limited to admins, as implemented. Lab machine signers are admin chains.
  - **Client IP behind Traefik.**
    - `X-Forwarded-For` is trusted only when the immediate peer is in `CONNECT_TRUSTED_PROXY_CIDRS`, the Traefik pod or Service CIDRs. Otherwise `RemoteAddr` is used.
    - Method A rate limits key on that IP.
  - **Expiry notifications** (`access_expiring` 1 h before expiry, `grant_ended`) are an S1b follow-up.
- **S0b follow-ups (main agent, 2026-11-29).**
  - **Revocation and enrolled devices.** Links signed by a revoked key stay valid when their `chainSeq` is lower than the revocation's recorded `revokedAtChainSeq`, and only on the canonical chain (12.1a, "Revocation binds the canonical head"); the chain is append-only and ordered.
    - After revocation, no new link by that key is accepted.
    - The device-removal flow lists the devices this device approved and offers 「一併移除它加入的裝置」. That option is on by default when 遺失／被盜 is chosen, matching rev. 3 for grants.
    - The revocation feed item carries `revokedAtChainSeq`.
  - **Lab genesis.** Approved: the signed join token gains `signers: [{userId, chainRootKeyId}]`. LAB genesis pins exactly that set. Connect redeems join tokens and validates that the signers are current admin chains.
  - **`GET /device-keys`.** Approved: it returns `userId`, `chainRootKeyId` and the chain's link envelopes, so the CLI can build genesis inputs. Since 12.27 the chain comes once (`links`) with each key's `proofLength`.
  - **Test database for workers.** `mise run ci` (tools/ci/run.sh) starts a disposable PostgreSQL 17 on a free port (or `CI_PG_PORT`), runs `mise run check` with `CONNECT_TEST_DATABASE_URL` set, and removes it. CI runs the same entry point. Run it before every push.
- **S6 follow-ups (main agent, 2026-11-29). Implemented by the integration worker after S4 and S0b land.**
  - **Machine Noise key.** It is registered at enrollment, bound by genesis `noiseKeyId`, returned in machine detail and in the relay feed, and verified by clients against the genesis document.
  - **Requester identity in the Noise handshake.** The requester sends its chain proof, the device-link envelopes from its root to the device (which carry `noiseKey`), as the first Noise payload. The target verifies:
    - the proof is valid and not revoked;
    - the device's `noiseKey` matches the Noise static key;
    - the chain root equals the grantee root pinned in the grant.
  - **Pinned grantee roots.** User grants in `machine-policy/1` pin `grantee: {type:"user", id, chainRootKeyId}`, so the server cannot swap a grantee's chain. Role grants cannot pin roots: they rely on Connect for role membership and on each member's own chain. This is an accepted, documented weaker case.
  - **`Authorize` checks the exact `grantId` from the StreamHeader.** The grant must be active and its grantee must match the verified requester. `deviceKey` must match for device-bound grants. Requests from the owner, or from administrators allowed by policy, use pseudo-grant IDs `owner` and `admin`.
  - **Access view for client daemons.** connect-api computes, per owner, the machines and services they can reach, including renames and `noiseKey`s. The relay pushes it on the control stream as `AccessView{version, entries[]}`; the daemon needs no user token. A CLI snapshot push is a manual refresh only. `machine_renamed` arrives as a new `AccessView`.
  - **Owner identity.** The daemon's owner user ID is persisted from genesis, and `Self.UserID` reads it.
  - **Mount preferences.** These stay local in `forwards.json` for v1. D10 asks for per person on all devices, so a Connect preference endpoint is a follow-up and is tracked, not silently dropped.
  - **Shared Connect client.** The generated Connect client moves to `internal/api/connect`, shared by `machinecmd` and `connectcmd`.
- **S4 follow-ups (main agent, 2026-11-29). Implemented by the integration workers.**
  - **Feed snapshot.** connect-api serves `GET /internal/snapshot`: all current-state items at seq N, including machine keys with `ownerUserId` and `noiseKey`, policies, user chains, route attachments, pending commands and active revocations. AccessViews are read on demand from `GET /internal/access-views` (12.17).
    - The relay boots from the snapshot and then follows `feed?after=N`.
    - Retention may delete feed items older than 30 days, because current state always comes from the snapshot.
  - **Feed payload naming.** The feed `kind` stays the envelope kind. Payload subtypes are `commandKind` and `revocationKind`. Producers are renamed accordingly.
  - **Missing producers** to add: `user_disabled` revocations, `route_attach`/`route_detach` `{machineId, routeId, service, port}`, `machine_renamed`, and `access_view`.
  - **Commands are durable.** Pending commands live in Connect state and are cleared by `CommandResult`. The relay delivers them from current state on every connect. There is no 5 s window.
  - **Unknown keys.** A valid TLS handshake with an unregistered key gets `Goodbye{unknown_key}` and the same 60 s per-IP penalty as a failed mTLS check. Revoked, removed or disabled known keys get `Goodbye` without a penalty.
  - **ALPN.** Connections without ALPN go to the WS server, which serves only `/v1/ws`. Accepted.
  - **Certificates.** `hsulab-connect-protocol/pkg/transport` gains a `GetCertificate`-based hot reload; the relay watches the cert-manager files.
  - **WS dial bug.** The WS client uses ALPN `http/1.1`. Fixed in `hsulab-connect-protocol/pkg/transport`.
  - **Metrics rings.** Rings grow lazily, so idle machines don't pre-allocate 1440 slots.
  - **Approved internal endpoints.** `GET /internal/machines/{id}/metrics?range=`, `.../metrics/live` (SSE), and `POST /internal/reports`, whose typed items connect-api consumes.
  - **QUIC accept bursts.** Daemons dial with jittered backoff; the relay raises quic-go's accept queue to 1024.

### 12.1c Zero-trust fixes (H1–H4, M3, M6, 2026-12-09)

- **H1 freshness.** Portal answers an unchanged P1 generation with 204 and a full snapshot at most once a
  minute (contract unchanged; `issuedAt` is already in the signed body, `stream-routes.ts`). Connect asks for
  a full snapshot (`generation=0`) when its applied copy is older than one minute (`directory/stream.go`,
  `proofRefreshAfter`), so the stored envelope keeps a moving `issuedAt`. hsulabd treats a snapshot as fresh for
  `CacheTTL` (5 min) after its `issuedAt`, refuses snapshots more than 2 min in the future, and keeps a persisted
  watermark (generation and issuedAt) in `directory-state.json` so an older snapshot is refused after a restart.
  Compatibility: deploy Connect before hsulabd. If Connect cannot be reached for about 5 minutes, grants fail
  closed.
- **H2 Portal keys from the origin.** hsulabd fetches the stream keys only from its configured Portal origin over
  HTTPS (`GET /api/v1/connect-bridge/stream-keys`, `directory.FetchStreamKeys`). A failed fetch is retried after
  one minute, and the keys are refreshed hourly. `PortalKeys` sent by the relay are ignored. The trusted set only
  grows (`KeySet.AcceptOrigin`). A proof signed by an unknown key waits for the origin fetch.
- **H3 not implemented.** Binding the SSH identity to a chain device key needs a contract change: the CLI uses a
  separate `id_ed25519` and sends no `deviceKeyId`, and the browser terminal uses a separate WebCrypto SSH key.
  This needs a decision from the user before implementation.
- **H4 user grants follow the directory.** A user grant (role grants already failed closed) matches only while its
  grantee is an active account in the verified directory. Index entries are skipped when the directory is not
  fresh, and the certificate `ValidBefore` is the earlier of the grant expiry and the directory's fresh-until time.
  A disabled user therefore loses new access at the next directory refresh, and no later than the end of the
  fresh window.
- **SSH certificate lifetime.** One hour (`sshca.CertLifetime`; was eight hours in section 5). Terminal certificates
  keep the `source-address` critical option.
- **M3 Passkey first.** A chain root must be a Passkey. Connect refuses a CLI root on creation and on reset with
  `passkey_root_required` (403); the root branch of `resetRoot` accepts only the Passkey chain root. The CLI no
  longer creates the first root: `hsulab device link` for an account without a Passkey opens the Portal page
  `/security/passkeys` and stops with a zh-Hant message. An older CLI that still posts a CLI root receives the 403.
- **M6 verified, not fixed.** Revocation and account removal change new authorizations only. No code in hsulabd
  terminates live sshd sessions when a key is revoked or an account is removed. A live session lasts until its own
  disconnect, and the one-hour certificate lifetime bounds only new sessions. Killing live sessions needs session
  tracking and remains open.
- **Admin roster (design only).** The admin roster is not implemented in this pass. It needs a Portal signing UI
  (dashboard owned by another worker) and a bootstrap decision. Until then, the current admins keep working.

### 12.1b Change of authority (2026-12-09)

A machine's **authority** is who controls it: a user (`{type:"user", userId}`, a PERSONAL machine) or the laboratory
(`{type:"lab", userId}`, a LAB machine). `kind` and `ownerUserId` in `machine-policy/1` are derived from it; the
`userId` is the owner and, for a lab, the recorded administrator who has no rights of its own (Connect checks that).
The authority, the tuple `(kind, ownerUserId)`, is immutable except through one operation.

- **Operation.** A `machine-policy/1` version whose authority differs from the previous version carries
  `authorityChange: {to: Authority, acceptance?: Envelope}`. `to` must name the new authority exactly. Without it,
  a change is refused (`owner_mismatch`). A version that names no change must not carry `authorityChange`
  (`authority_invalid`).
- **Signing.** Any one current signer signs the version (the ordinary threshold-1 rule, no special case for LAB).
- **Target lab.** The new signer set is the current administrator chains (computed by Connect, as the LAB genesis
  does). No acceptance.
- **Target user.** The new signer set must be the new user's chain alone (`authority_invalid` otherwise). The version
  takes effect only with `acceptance`: a signature by a device in the new user's chain over
  `hsulab.machine-authority-accept/1` `{type, machineId, version, prevHash, offerHash, ownerUserId, acceptedAt}`.
  `prevHash` is the head the change replaces, `offerHash` is the hash of the version's canonical form with its
  acceptance removed (the new user accepts exactly what they are shown). Until then the change is pending; it is
  cancelled by the proposer on the server, and nothing changes on the machine.
- **Unchanged authority.** Outside `authorityChange`, `kind` and `ownerUserId` must repeat the previous version in every
  version, for LAB too (a LAB's recorded owner included). A change without the declaration is `owner_mismatch`.
- **Reset.** A version signed by the machine's own key (the local reset path, `cli machinecmd resetlock`) may set any
  authority without acceptance. The machine's root decides and is the trust anchor, so no user acceptance is needed; the server cannot produce that signature. Its recorded authority and the cloud's view follow from the accepted version.
- **High risk.** A change of authority is high risk (`HighRisk`): a session key alone never signs it.
- **Server.** Connect and the relay never sign a change. Portal notifications and the CLI sessions step are outside
  the protocol.

Tests: `pkg/policy/handover_test.go` (rule table, offer hash, field validation, high-risk), and
`policy-chain.json` / `session-key.json` vectors (kind recorded as `LAB` in their fixtures).

### 12.1b (continued) Handover API (H1, 2026-12-09)

Implemented in `internal/api/authority.go` (migration 00028, `machine_authority_changes`). Connect stores offers and
acceptances and gives the final version to the current signers. It never signs a version.

- **Flow.** A current signer proposes. A user target accepts with a signature from its own chain (or declines). A
  current signer then signs the final version and submits it. The final version carries the acceptance, so it can only
  be made by a signer, and the signer's envelope goes through the ordinary policy path (`acceptPolicy`). A lab target
  needs no acceptance: the proposal is ready to sign at once.
- **Why accept does not apply the change.** Under 12.1b a version's own signatures are checked against the previous
  signer set, and the acceptance is inside that version. The acceptance cannot be applied without a current signer's
  signature over the version that contains it, and Connect may not sign. So the acceptance step stores the acceptance
  and the final document, and a current signer applies it. Decision needed if the product wants accept to apply on its own.
- **Offer.** The offer is the next version: the new kind, owner and signer set (a user target: its chain alone; a lab
  target: the administrator chains from `adminSignerChains`, the set a lab genesis pins), plus `authorityChange: {to}`.
  Active reductions are folded in as the policy draft does. `offerHash` is the hash of the offer, which the acceptance signs.
  A change is stale when the head moved after it was made: accept and submit refuse it (`409 authority_change_stale`),
  and a new proposal cancels it.
- **previousOwner.** `keep`: the old owner becomes a normal grantee with `VIEW`, `FORWARD` and, when they hold an SSH
  account as owner, `SSH` with that account. `remove`: the old owner's grants and account-map entries leave the document,
  so the mirror revokes them through the existing path. Only the grant entry is new; the revocation and grant mirror are
  the existing code.
- **Who may propose.** The owner of a personal machine, or any current administrator of a lab machine. A lab target needs
  the proposer to be an administrator with a chain (the proposer is the recorded administrator). A user target must be an
  active directory user with a device chain. Other callers get `403 not_a_signer` (or 404 when they cannot see the machine).
- **Endpoints.** All under `/api/v1`:
  - `POST /machines/{id}/authority-changes` `{target:{type:"user",userId|username} | {type:"lab"}, previousOwner}` → 201 AuthorityChange with `payload` (the offer) and `challenge`.
  - `GET /machines/{id}/authority-changes` → `{items}`, newest first, at most 50 (current signers).
  - `GET /machines/{id}/authority-changes/{cid}` → AuthorityChange with `payload` (signers and the target).
  - `POST /machines/{id}/authority-changes/{cid}/accept` body: the acceptance envelope (target) → 200 AuthorityChange, `PENDING_SIGNATURE`, `payload` = final.
  - `POST /machines/{id}/authority-changes/{cid}/decline` (target) → 200, `DECLINED`.
  - `POST /machines/{id}/authority-changes/{cid}/cancel` (proposer or current signer) → 200, `CANCELED`.
  - `POST /machines/{id}/authority-changes/{cid}/submit` body: the signed envelope whose payload is exactly the final document (current signer) → 201 `{machineId, version, headHash, status: "APPLIED"}`.
  - `GET /me/authority-changes` → `{items}` of offers waiting for the caller's acceptance, each with `machineName`.
  - States: `PENDING_ACCEPTANCE` (user target, before acceptance), `PENDING_SIGNATURE`, `APPLIED`, `DECLINED`, `CANCELED`.
  - At most one open change per machine (partial unique index).
- **Machine detail.** `authority` `{type: "user"|"lab", userId}` and `pendingAuthorityChange` (the open change without its
  payload) are null in limited views. `capabilities` is always present (see below).
- **Capabilities.** `capabilitiesOf` in `internal/api/access.go` is the one mapping from access to names:
  `view_all` (`access.full`: owner, administrator or a VIEW grant), `reduce` (`canManage`: reductions, commands, deletion),
  `sign`, `approve` and `handover` (`canApproveRequests`: owner of a personal machine, any administrator of a lab
  machine). The three current-signer names share one rule today and are separate so each UI names its action. `canSign` is kept unchanged.
- **Lab rule.** When an accepted version moves a machine's authority to the lab, every current administrator is notified
  (`connect.machine_became_lab`). This runs in the same path whether the handover or a local reset applied the change.
- **Notifications (P3, behind `CONNECT_AUTHORITY_NOTIFY`, default off).** Portal must allow the three topics before this is
  switched on, or every event is rejected with the batch.
  - `connect.authority_offered`: recipient the target. Data `{changeId, machineId, machineName, proposerUserId, previousOwner}`. Copy: 「{machineName} 要轉交給你」, 「請到 Connect 檢視，接受或拒絕。」
  - `connect.authority_decided`: recipient the proposer. Data `{changeId, machineId, machineName, status: "ACCEPTED"|"DECLINED", targetUserId}`. Copy: 「{machineName} 的轉交已被接受」「請由目前的簽署者完成簽署。」 / 「{machineName} 的轉交已被拒絕」
  - `connect.machine_became_lab`: recipients every current administrator. Data `{machineId, machineName}`. Copy: 「{machineName} 已成為實驗室機器」
  Event IDs: `connect.authority_offered:<changeId>`, `connect.authority_decided:<changeId>:<status>`,
  `connect.machine_became_lab:<machineId>:<version>:<adminId>`.
- **Tests.** `internal/api/handover_test.go` (personal to user, accept/decline/cancel, proposal authorization, personal to lab by one administrator,
  lab to user by one administrator, acceptance checks, stale head and submit mismatch, the policy path refusing an unaccepted change, capabilities,
  `previousOwner` keep and remove) and `handover_capabilities_test.go` (the capability rules). The database tests need `CONNECT_TEST_DATABASE_URL`.

### 12.1a Implementation status (T-A, 2026-11-29)

Recorded against the approved items above. "Implemented" means code and tests exist in this repository.
Anything not listed as implemented is still open.

- **Genesis owner (`ownerUserId`).** Implemented. `machine-policy/1` carries `ownerUserId` (UUID) in every
  version. Version 1 fixes it, and later versions must repeat it (`owner_mismatch`). The API accepts genesis
  only when `ownerUserId` is the approving user. Vectors: `policy-chain.json`, "owner is fixed at genesis".
- **MACHINE device-link kind.** Implemented in `hsulab-connect-protocol/pkg/policy`. `hsulab.device-link/1` may carry
  `kind: "MACHINE"` (default: absent, a user device). A MACHINE link needs an Ed25519 key, a 32-byte
  `noiseKey` and `chainSeq ≥ 1`, and it is signed by a user signing key. The machine key is recorded in
  `DeviceChain.Machines` and is never a signer for links or policies. Vectors: `device-chain.json`.
  Not yet implemented: the enrollment approval that issues the link, and its storage in the owner's chain
  (`internal/api/devicekeys.go` derives the chain length from rows, so it needs a design pass first).
- **`hsulab.account-removal/1`.** Implemented in `hsulab-connect-protocol/pkg/policy` (`AcceptAccountRemoval`): machine ID, 1–32
  distinct POSIX usernames, `removeHome`, `issuedAt`, signed by the machine's current pinned signers.
  Vectors: `account-removal.json`. **Proposal, not approved:** `MaxAccountRemovalAge = 10 min` (a freshness
  window so a captured removal cannot be replayed). Needs approval or a different value.
- **Wordlist fingerprint (D13).** Implemented in `hsulab-connect-protocol/pkg/wordlist`, vectors `wordlist.json`. The 10-bit
  chunk rule described here was replaced by the T-A encoding (12.1 "T-A follow-ups"); see T-B1 below.
- **Admin status for daemons.** Implemented. The P1 snapshot's `users[].admin` is required. Admin counts only
  while the user is ACTIVE. `CONNECT_PORTAL_ADMIN_ROLE_ID` and the role-ID fallback are removed.
- **`connect.grant_added`.** Implemented. Queued in the same transaction as each newly accepted grant
  (a grant that was not active in the previous version). Payload exactly as the Portal schema lists.
  `fingerprint` = the six EFF words of the grantee's pinned identity (user: `chainRootKeyId`; role: role ID),
  joined by spaces. **Assumption to confirm:** which identity the native notice shows. Recipients: the owner
  and each signer user (the lead's brief); the Portal table lists only the owner, so confirm whether signers
  should be included. Event IDs are `connect.grant_added:<grantId>:<recipientId>`.
- **T-B1 (2026-11-29).** Implemented since this list was written: reduction endpoint and kinds, `AccessViewRequest`,
  `DirectoryProofRequest`/`DirectoryProof`/`PortalKeys`, `Reduction`, enrollment kind and LAB signer defaults, join-token
  kind precedence, the MACHINE device link and chain positions, role grants in AccessView, the remote address and
  unknown-key penalty, and `route_state` storage with `routeHealth` on machine detail. See 12.1a (continued).
  Still not implemented: `requesterDevice`, `credentialId`, the other `MachineDetail` fields, `/people`, `/by-code`
  account listing, activity, policy history, command cancel, settings, mounts, device-key grants, passkey-link draft
  and chain reset, account-removal upload endpoint, draft `chains`, the QUIC item beyond the remote address, and the
  daemon-side reduction overlay.

### 12.1a (continued) Implementation status (T-B1, 2026-11-29)

Everything below is implemented and covered by tests in this repository (`mise run check` with
`CONNECT_TEST_DATABASE_URL` set, which runs the database and end-to-end tests). Nothing is committed.

- **Wordlist encoding (T-A fix).** `hsulab-connect-protocol/pkg/wordlist.Fingerprint` reads SHA-256 as a big-endian integer, reduces
  it mod 1296^6 and writes six base-1296 digits, most significant first. `Indexes` exposes the digits.
  `tools/genvectors` computes them with `math/big` independently. Vectors regenerated; `wordlist.json` has
  a `grant object (JCS)` case. `hsulab-connect-protocol/pkg/wordlist` has a test that words 1024–1295 are reachable.
  - **Note.** Vector regeneration also changes the ECDSA signatures in `policy-chain.json` and
    `device-chain.json`, because Go's ECDSA signing is randomized. The verifiers accept both. Deterministic
    vectors would need a fixed signing nonce; not done here.
- **`grant_added` (12.1a, "grant_added recipients").** The fingerprint is six words of SHA-256(JCS(grant
  object)), where the grant object is the `policy.Grant` as it is canonicalized in the signed document. Recipients
  are the owner and each current signer, one event per recipient (`internal/api/grantnotice.go`).
- **Proto (`hsulab-connect-protocol/proto/hsulab/connect/v1/control.proto`, fields only added).**
  - Daemon to relay: `Envelope.access_view_request = 12` (`AccessViewRequest {}`), `Envelope.directory_proof_request = 13`
    (`DirectoryProofRequest {}`).
  - Relay to daemon: `Envelope.directory_proof = 30` (`DirectoryProof {bytes body = 1; bytes signature = 2;
    string kid = 3}`), `Envelope.portal_keys = 31` (`PortalKeys {bytes jwks = 1}`), `Envelope.reduction = 32`
    (`Reduction {uint64 seq = 1; string kind = 2; string target = 3; google.protobuf.Timestamp server_time = 4}`).
  - `body` is the exact P1 snapshot bytes (UTF-8 JSON text), `signature` the 64 raw Ed25519 bytes, `kid` the
    `sha256:` key ID, `jwks` the P2 JWK set as received.
- **AccessView request.** The relay answers `AccessViewRequest` with the owner's current `AccessView` (`internal/relay/control.go`).
- **Directory proof.** connect-api stores the last verified P1 envelope and the P2 set it was checked with (table
  `directory_proof`, written in the same transaction as the snapshot). The relay reads them through
  `GET /internal/directory-proof` (`{body, signature, kid, jwks}`, 404 before the first snapshot) and forwards
  them unchanged (`internal/relay/proof.go`). Connect never signs them. If the proof is unavailable the relay
  sends nothing and logs `directory_proof_unavailable`; the daemon times out.
- **Reductions (U1–U4).** `POST /machines/{id}/reductions {kind, target}` returns 201
  `{id, machineId, kind, target, serverTime, seq}`. Allowed for the owner, a signer, or an administrator of a
  LAB machine (otherwise 404 for users without visibility, as for every machine route). Audited (`machine.reduced`).
  - Kinds and targets: `disable_ssh`, `disable_portal_cert`, `disable_admins`, `disable_shared_server`: no target.
    `remove_service`, `unpublish_route`: the service name. `remove_grantee_account`: `<grantee UUID>:<account>`
    (**decision needed**, see below).
  - Storage: `machine_reductions` (migration `00006`). Each reduction appends a `reduction` feed item with payload
    `{reductionId, reductionKind, target, serverTime}`. `serverTime` is whole seconds.
  - The AccessView changes at once: `remove_service` removes the service. The view lists services only (12.24), so the
    other kinds do not appear in it.
  - `GET /machines/{id}/policy/draft` folds active reductions into the next document (services removed, `publicRoute`
    off, `ssh.enabled` off, `portalCert` off, `sharedServer` off, admin tunnel and accounts off, account removed from
    the grantee's map and grants). The draft's `issuedAt` is at least one second after the latest active reduction.
  - **Clearing.** Accepting a version clears every reduction Connect accepted before it, by feed order, never by
    `issuedAt` (12.20). Connect appends a
    feed item `{reductionId, cleared: true}`; the relay stops replaying it. The snapshot lists only active reductions.
  - **Relay.** Active reductions are pushed to an online daemon as `Reduction` and replayed on every `Welcome`
    after the revocations (`catchUp`). The daemon keeps its own overlay (hsulab-cli), which is not in this repository.
    `ReplayComplete` ends the replay (12.25).
- **Enrollment kind and signers (12.1a, "Machine kind").**
  - The genesis document's `kind` decides the kind. The approval body may repeat it as `kind`; a mismatch is `kind_mismatch`.
  - LAB needs an administrator approver (`admin_required`). A join token fixes the kind to LAB (`kind_fixed`).
  - LAB without a join token pins the current administrator chains (`admin` and `ACTIVE`, each with a device chain root)
    and the genesis must list exactly those chains (`genesis_signers`). With no administrator it is `no_admin_signers`.
  - A join token pins its own signers, exactly as before. A personal genesis pins the approver's chain, as before.
  - **Preview.** `GET /enrollments/by-code/{userCode}?kind=PERSONAL|LAB` returns the pinned signers with names and roots,
    `signerChainFingerprint`, `signerChainWords` and an unsigned genesis draft (`payload`, `challenge`). This endpoint is
    an addition for the approval page (dashboard API), not in the §12.1 list.
  - **Approval response** (201) adds `signers: [{userId, name, chainRootKeyId}]`, `signerChainFingerprint` and
    `signerChainWords`. Words are `wordlist.Fingerprint` over the sorted `userId rootKeyId` lines.
  - **MACHINE link.** The optional body field `machineLink` is a `device-link/1` with `kind: "MACHINE"`, signed by the
    owner's chain. It must name the machine's Ed25519 key and Noise key (`machine_link_mismatch`), replay on the owner's
    chain, and is stored as a `user_device_keys` row of kind `MACHINE` at its `chainSeq`. It is optional in this
    version (**decision needed**).
  - **Chain positions (design).** The position of a new link is the length of the owner's stored link list, not the row
    count. `chainOf` replays the stored envelopes in `chain_seq` order from the root with `DeviceChain.AcceptLink`.
    Every row must sit at its own index and every stored link must replay (a gap or a stored link that fails is a server
    fault, 500). The replay gives the head hash, the length and the signer keys. Revoked keys stay in the replay, because
    they signed earlier links, but are removed from the signers. MACHINE keys are recorded and never signers. Appends
    take a transaction-scoped advisory lock on the user (`LockDeviceChain`), so two appends cannot take the same position.
    `POST /device-keys` uses the same replay.
  - **Access requests.** `deviceKeyId` may name a MACHINE key of the caller's chain. The existing lookup already accepts it
    (`createRequest`), and `deviceKeyForKeyID` resolves it for grants. No new code path.
- **Role grants in AccessView (item 5).** Membership comes from the directory mirror: the owner's `directory_users.role_ids`.
  Active grants to those roles are included, and reductions are folded in as for user grants (`internal/accessview`).
- **Transport and unknown keys (item 6).** `transport.Session` has `RemoteAddr() netip.AddrPort` (zero on client
  sessions and on a `Path`). A carrier records it on accept. An unregistered key, daemon or CLI, gets
  `Goodbye{unknown_key}` and the failed-mTLS penalty for its source address (60 s, the same `transport.Admission`
  table as QUIC, TCP and WS). Revoked, removed and disabled known keys still get Goodbye without a penalty.
- **Route health (item 7).** `route_state` reports are stored in `machine_route_state` (`00006`). Each report replaces the
  machine's set; health names map to `OK`, `SERVICE_DOWN`, `PORT_NOT_LISTENING`, otherwise `UNSPECIFIED`. Machine detail
  adds `routeHealth: [{routeId, health, reportedAt}]`.
- **Tests.** `internal/e2e` adds four scenarios: a reduction reaches the daemon and is replayed on Welcome (after a
  reconnect); `AccessViewRequest` is answered; the DirectoryProof round trip verifies with the Portal key; the
  portal key set lists it. `internal/api` adds `TestReductionsFoldAndClear`, `TestAccessViewRoleGrants`,
  `TestLabKindPreviewAndApproval`, `TestMachineLinkStoredInOwnerChain`. `internal/relay` checks the penalty for
  an unknown key. `internal/internalfeed` checks route health replacement.

**Decisions needed (T-B1).**

1. `remove_grantee_account` target format `<grantee UUID>:<account>`, and that it removes the account from the grantee's
   account map and grants only.
2. Whether a MACHINE link is required at approval. It is optional here, so a machine without it cannot present a
   daemon-originated forward proof.
3. The T-A decision says LAB signers "default to" the current administrator chains. Here the genesis must list exactly
   those chains. Confirm, or allow a subset chosen by the approver.
4. The enrollment preview endpoint `GET /enrollments/by-code/{userCode}`, added here for the approval page.
5. Whether `unpublish_route` and `disable_shared_server` should show in the AccessView. Here they do not.

Not done here: the daemon-side reduction overlay (hsulab-cli), the dashboard contract additions listed in 12.1
(`/people`, accounts, activity, policy history, commands cancel, settings, mounts, device-key grants, passkey-link draft,
chain reset, account-removal upload), and `requesterDevice`, `credentialId`, and the other fields in 12.1 "Contract
additions for the dashboard".

### 12.1a (continued) Implementation status (T-B2, 2026-11-29)

Migration `00007_contract_additions.sql`. `mise run check` passes with the test database. Nothing is committed.

- **T-B1 follow-ups.** Admins (any administrator) may create reductions on any machine, personal or LAB, through
  `POST /machines/{id}/reductions`. `approve` requires `machineLink` (`machine_link_required`). Method B enrollment
  requires `noiseKey` (32-byte X25519, base64url), so the MACHINE link can name it. **Contract change:** the daemon
  and CLI must send it.
- **AccessRequest.requesterDevice** `{keyId, label}`. **DeviceKey.credentialId** (base64url or null).
- **Enrollment approval words (I3).** The approval response adds `machineId`, `signerChainWords` and `machineWords`
  (`wordlist.Fingerprint` of the machine public key). `GET /enrollments/{id}` returns the same words after approval.
- **MachineDetail** adds: `policy` `{ssh{enabled, portalCert, accountMap, sharedServer}, adminsAllowed{tunnel, sshAccounts},
  ownerAnyPort, signers[{userId, name, chainRootKeyId}]}` (null without a stored policy); `autoUpdate`; `latestVersion`
  (config `CONNECT_LATEST_DAEMON_VERSION`, null when empty); `relayHealthy` (the relay sent a presence batch in the last
  60 s; one global heartbeat); `networkRxBytesPerSec` / `networkTxBytesPerSec` (latest relay sample, null when none);
  `appliedPolicyVersion`; `machineKey` (base64url), `machineKeyId`, `noiseKey` (base64url); `grantId` (`owner`, the
  caller's active grant ID, `admin`, or null).
- **PATCH /machines/{id}/settings** `{autoUpdate}`: owner or administrator. Stored on `machines.auto_update`, delivered as a
  feed item `machine_settings {autoUpdate}`. The relay sends the daemon `MachineSettings` now and on every Welcome. The
  snapshot and `machine_key` feed items carry `autoUpdate`.
- **GET /machines/{id}/accounts**: `{items: [{username, createdFor, createdForUserId, createdAt, homeBytes, groups}]}`
  from the daemon's `local_accounts` report (a full list; missing accounts are retired).
- **GET /machines/{id}/activity?before=**: `{items, next}`, newest first, 50 per page. Each item has `id, at, kind, person,
  service, device` (the key ID), `grantId`, `durationSec`, `bytesIn`, `bytesOut`. Sessions come from the relay's `session`
  report at the end of each data stream (kinds SSH, FORWARD, ROUTE; UDP not reported). Kept 30 days.
- **GET /machines/{id}/policy/history?before=**: `{items: [{version, signedAt, signerName, signerDevice, summary, headHash}]}`.
  Every accepted version is stored (`machine_policy_versions`). `signerName` is the uploading user. Not pruned.
- **POST /machines/{id}/commands/{cid}/cancel**: 200 `{id, cancelled}` only while the command is queued. Refused with 409
  `command_in_flight` when the machine is online, because the command was already sent. Feed item `command {commandId, canceled: true}`.
- **GET /people?q=**: ACTIVE users whose username or name matches (case-insensitive, at most 20, 30 requests per minute).
  Items: `{id, username, name, avatar, chainRootKeyId}`.
- **PUT /me/mounts/{machineId}/{service}** `{enabled}`: the caller's preference (`user_service_mounts`). It is applied to
  the caller's AccessView entries (`services[].enabled`). Needs access to the machine and a known service.
- **GET /device-keys/{id}/grants**: active grants bound to the caller's key (`relation: "bound"`) or introduced by it
  (`"signed"`), with machine name and grantee name.
- **POST /device-keys/link-draft** `{kind: "PASSKEY", label, publicKey (COSE), credentialId}`: returns the unsigned
  device-link `{payload, challenge, chainSeq, prevHash}` for the caller's live chain.
- **POST /device-keys/reset** `{chainRoot}`: needs a Passkey-signed chain root whose `issuedAt` is within 10 minutes
  (else 403 `recent_verification_required`; a CLI `root` is refused with `passkey_root_required`, 12.18). It revokes every live CLI and passkey key with its bound and introduced grants, and
  starts a new chain generation (`user_device_keys.chain_generation`) with the new self-signed root. Grant end
  notices come from the existing `grant_ended` job. MACHINE keys are not revoked (see decisions).
- **Draft chains.** `GET /machines/{id}/policy/draft` attaches `chains: [{links}]`, the caller's whole chain, when the
  caller's root is a pinned signer. A chain longer than `policy.MaxChainLinks` (32 in protocol v0.11.4, 1024 from v0.12.0)
fails with `422 chain_too_long` instead of omitting the proof. Protocol v0.12.0 sets the limit to 1024 links.

Size limits (Connect, from v0.12.0): an envelope carries at most 8 chain proofs of 1024 links, about 8 MiB of links at
roughly 1 KiB per link. API request bodies are capped at 16 MiB (`maxBodyBytes`), and relay control frames
(policy and revocations) at 16 MiB (`maxFrameBytes`). The daemon's frame reader must accept the same bound
(a cross-repo change in hsulab-cli and the protocol client, not yet made).
- **Account removal** `POST /machines/{id}/account-removals` (owner or administrator): the body is a signed
  `hsulab.account-removal/1` envelope, verified against the machine's current signers. Single use by the SHA-256 of its
  payload (`machine_account_removals`; 409 `removal_replayed`). Forwarded as feed item `account_removal {envelope}`.
  The relay sends it to an online daemon as `AccountRemoval`. Offline: not stored. Response 202 `{documentHash, online}`.
- **AccessView services** carry `enabled` (proto `AccessService.enabled`, optional bool, absent means true).
- **Relay reports.** `local_accounts` and `session` items (see `internal/relay/reports.go`). Byte counts are the relay's
  per-direction copy counts. The relay never inspects stream content.
- **auth_time.** The verifier reads the optional `auth_time` claim. Portal has sent it since 8f4f7ac, and `amr` (the
  factor behind it) since 2026-12-09 (see the Authentication bullet of section 5).

**Not done in T-B2 (open):**
1. The I3 addendum, items 4 and 5 (`removalId` in `hsulab.account-removal/1`, vector regeneration, `AccountRemovalOut`
   and `AccountRemovalResult`, and the shared-server confirmation endpoints and messages). The relay sends `AccountRemoval`.
2. `api/openapi.yaml` does not describe the new paths yet.
3. End-to-end coverage: account-removal forwarding and the mount preference are covered at API and relay level, not in
   `internal/e2e`.
4. The dashboard uses different paths in places (`/directory/search`, `POST .../services/{s}/mount`, `POST` settings).
   Its client must move to the paths above.

**Decisions needed (T-B2).**
1. Portal must add `auth_time` to P6 (Q12) for the chain reset gate. Until then reset is refused.
2. Chain reset leaves MACHINE keys in the old generation. Machines must be re-linked after a reset, or MACHINE keys should
   be revoked too.
3. Account removal for an offline machine is dropped, not queued. A durable queue would need a pending-state table.
4. `latestVersion` comes from configuration, not from GitHub release metadata.
5. `relayHealthy` is one global heartbeat, not per machine.
6. Command cancel is refused once an online machine has the command.

### 12.1a (continued) Implementation status (T-B3, 2026-11-29)

Migration `00008_removals_confirmations_pins.sql`. `mise run check` passes with the test database (`go test -race`,
lint, `check-generated`). Nothing is committed. The daemon side (hsulabd) is not in this repository.

- **Wire (proto, `hsulab-connect-protocol/proto/hsulab/connect/v1/control.proto`, only added or renamed in place).**
  - Relay to daemon: `AccountRemovalOut {bytes document}` at field 33 (was `AccountRemoval {bytes envelope}`; same
    field number and wire type, so the encoding is unchanged). `AccountCreateConfirm {string confirmation_id,
    string user_id, string grant_id, string account, Timestamp expires_at}` at 35. `PortalKeyPin {bytes document}` at 36.
  - Daemon to relay: `AccountRemovalResult {string removal_id, bool ok, string code}` at 15. `AccountCreateResult
    {string confirmation_id, bool ok, string code}` at 16.
  - `code` is a stable code, empty on success. `already_exists` is a success-like code for an existing account (I4).
- **Account removal delivery (durable).** `hsulab.account-removal/1` gains `removalId` (UUID, single use on the daemon).
  `MaxAccountRemovalAge` is 24 h. The feed item `account_removal {removalId, envelope, expiresAt}` is held by the relay
  per machine until a result arrives or it expires. The relay sends it when the machine is online and again on every
  Welcome. A result (`account_removal_result {removalId, ok, errorCode}` report) is terminal: any result, including a
  refusal, ends the queue for that removalId.
  - `POST /machines/{id}/account-removals` returns 202 `{documentHash, removalId, status: "queued", queuedAt, expiresAt, online}`.
  - `GET /machines/{id}/account-removals/{removalId}` returns `{removalId, documentHash, status: queued|succeeded|failed|expired, errorCode, queuedAt, expiresAt, resultAt}`.
    A queued removal past `expiresAt` reads as `expired`.
  - Vectors: `account-removal.json` (stale case now 25 h old; `removalId` required; non-UUID case added).
- **Shared-server confirmation (I3 and I4).**
  - `POST /machines/{id}/account-confirmations {account, pending?}` returns 202 `{id, account, status, expiresAt, online}`.
    `status` is `approved` (relayed at once, the default) or `pending` (`pending: true`, relayed only by approve).
    The caller's grant or the owner's accountMap must map the account, shared-server mode must be on in the signed policy,
    and the reduction overlay must not turn it off. Otherwise 403 `account_not_mapped`, 422 `shared_server_disabled`,
    400 `account_invalid`.
  - `POST /machines/{id}/account-confirmations/{cid}/approve` (same user only) relays `account_confirm`. 409
    `confirmation_not_pending` or `confirmation_expired` otherwise.
  - `GET /machines/{id}/account-confirmations/{cid}` returns `{id, account, status: pending|approved|created|failed|expired, code, expiresAt, resultAt}`.
    Visible to the person who asked and to owners and administrators. Expiry is two minutes after creation.
  - The daemon's `account_create_result` moves `approved` to `created` or `failed`.
- **Portal stream-key rotation.** P1 `body.streamKeys` is validated when present (at most 14 entries, `kid` of the form
  `sha256:<hex>`, unique, with `x` and `notBefore`). The body is stored and forwarded unchanged. Endorsements are verified by
  the daemon, not by Connect (JCS of `{kid, notBefore, prevKid, x}`, per Portal).
  - Portal key pins (`hsulab.portal-key-pin/1`, `POST /machines/{id}/portal-key-pins`, the `portal_key_pin` feed item)
    are removed (12.22).
- **Reset-lock (local root authority, I4).**
  - `MachineState` pins the machine's own Ed25519 key (`WithMachineKey`). A version signed by that key is accepted as a
    signer change, so `hsulabd` can re-pin the signers after a chain reset. A state without a pinned machine key refuses it
    (`signer_not_in_previous_set`).
  - Connect pins the machine key from `machines.public_key` in `currentState`.
  - `GET /machines/{id}/policy/history` items carry `source: "signed" | "local_reset"`. `local_reset` means the signer key
    ID equals `machineKeyId`. The dashboard shows 「本機重設」.
  - `POST /machines/{id}/machine-links` (owner only) stores a MACHINE link under the owner's live chain. It must name the
    machine's Ed25519 key and Noise key. Returns 201 `{machineId, keyId}`.
  - Migration 00008 changes `user_device_keys` uniqueness from `(user_id, public_key)` to
    `(user_id, chain_generation, public_key)`, so a reset-lock can link the same machine key again.
  - Vectors: `policy-chain.json` gains the "local reset" cases (machine-key signature accepted when pinned, refused when not).
    Initial states may carry `machinePublicKey`.
- **Chain reset (T-B3 item 4).** The `auth_time` gate (since replaced by the Passkey root's `issuedAt`, 12.18)
  was already in place. Reset now revokes the MACHINE links of the live chain as well, with the normal `device_key`
  revocation feed item and `user_chain` items.
- **Relay reports (uplink, `/internal/reports`).** `account_removal_result {removalId, ok, errorCode}` and
  `account_create_result {confirmationId, ok, errorCode}`. Connect updates the stored status only from its pending or
  queued state, so a repeated report changes nothing.
- **Tests.** API: `internal/api/t3_test.go` (confirmation pending and approve, shared-server off, pin rollback, removal
  status, machine-link owner check). Route contract: `internal/api/openapi_test.go`. e2e (`internal/e2e`): removal
  delivery, replay on reconnect and result stored; confirmation relayed and created; pin delivered and replayed;
  mount preference reaches the AccessView as `enabled: false`.

**Not done in T-B3 (open):**
1. The dashboard and CLI are not in this repository. The dashboard must use the paths above and show `source`.
2. The daemon side (hsulabd): the single-use `removalId` set, `already_exists`, the pinned-kid trust set, the `local_reset`
   signing path, and re-sending results for an already-run removal.
3. `go.mod` still marks `gopkg.in/yaml.v3` as indirect, because `internal/api/openapi_test.go` imports it. `go mod tidy`
   was not run.
4. Connect does not verify `streamKeys` endorsements. Daemons verify them.

**Decisions needed (T-B3).**
1. Whether a reset-lock version may also change owner grants without the owner's signer (the current rule accepts any
   version signed by the pinned machine key).
2. The removal queue is held in relay memory, rebuilt from the feed on restart (feed retention is 30 days, and each item
   carries `expiresAt`). Confirm that a relay restart is acceptable as the durability boundary.

### 12.2 Implementation notes (S0b follow-ups, 2026-11-29)

- **Device revocation by chain position.** `user_device_keys.revoked_at_chain_seq` records the chain
  length when the key was revoked. The verifier rejects a new signature by any revoked key, and a link
  signed by a revoked key whose `chainSeq` is at or above that position. Earlier links stay valid. The
  feed item is `revocation {kind: "device_key", keyId, revokedAtChainSeq, lost}`, global. The daemon's
  `Revocation.RevokedAtChainSeq` must be carried by the relay (S4); until then 0 fails closed.
- **Revocation options.** `POST /device-keys/{id}/revoke` takes optional `{lost, alsoRemoveApproved,
  alsoRevokeGrants}`. `lost` is recorded only. Bound grants are always revoked.
  `GET /device-keys/{id}/revoke-preview` lists the devices approved (transitively, with depth) and the
  still-valid grants introduced by the key and those devices (`machine_grants.introduced_by_key_id`).
- **Chain proofs for CLIs.** `GET /device-keys` returns `userId`, `chainRootKeyId`, the chain once as `links`, and per
  item `proofLength` (12.27).
- **Join redemption.** `POST /enrollments` accepts `joinSecret` for LAB kind. It counts one use. The
  enrollment stores `join_token_id`, and approval pins the token's signers exactly. Method B with a
  join secret does not need the admin flag, because the signer check replaces it.
- **Administrator status.** `directory_users.admin` is required for join-token signers. Implemented: P1 carries
  `users[].admin` and the directory sync stores `admin && ACTIVE` (see 12.1a).
- **Trusted proxies.** `CONNECT_TRUSTED_PROXY_CIDRS` lists the Traefik peers. X-Forwarded-For is read only
  from them, and the rightmost untrusted entry is the client. Method A rate limits use that IP.

- **Portal bridge wire format (2026-11-29).** The source of truth is Portal `docs/CONNECT-BRIDGE.md` § "Portal bridge wire format", currently at `/Users/henry753951/Developer/projects/lab-website/.worktrees/portal-connect-bridge/docs/CONNECT-BRIDGE.md` on branch `connect-bridge`, commit b766319. Connect adapts to it.
  - **P1**
    - `body` is a string of canonical JSON, and the Ed25519 signature is over those bytes.
    - `digest` is lowercase hex, stored and echoed as is.
    - The only `kind` for now is snapshot; there are no deltas yet.
    - Honour `Retry-After` on 429.
  - **P2** is a JWK set: `kid` = `sha256:<hex>`, and `x` = base64url raw Ed25519.
  - **P3:** events Portal drops come back as `dropped` inside a 200 and are not retried.
  - **P5:** one event per request. Status handling: 400 is permanent (drop it), 501 is retried later, 422 is dropped. `addresses_changed` carries `services: [{service, directCandidate}]`.
  - **Notification payloads**
    - `access_decided` adds `machineName`, `deciderUserId` and `until`.
    - `access_expiring` and `grant_ended` add `machineName`.
  - **Request validation:** `sshAccounts` defaults to `[]`, and `durationSec` is ≥ 60 or null.
  - **P6:** the dashboard and the CLI both call `POST /api/v1/me/connect-token {resource:"https://connect.hsulab.net"}`. The CLI authenticates with its normal Portal bearer token; there is no OAuth resource refresh.
  - **D6:** the browser login's token response includes `hsulab_device_link`, the signature over the device link. The device-code flow (`--device`) does not offer it. It requires an Ed25519 key, `chainSeq ≥ 1` and `noiseKey`.
  - **Directory**
    - User status is ACTIVE or DISABLED only.
    - `users.roles` holds role IDs; the JWT `roles` claim holds role keys.
  - **D4 deny:** implemented by Portal's service worker. `CONNECT_PUBLIC_API_BASE` must stay `https://connect.hsulab.net/api/v1`.
- **U1–U4 follow-ups (main agent, 2026-11-29).**
  - **Unsigned reductions.** `POST /machines/{id}/reductions {kind, target}`, where `kind` is one of:
    - `disable_ssh`
    - `disable_portal_cert`
    - `remove_service`
    - `unpublish_route` (sets `publicRoute` false)
    - `disable_admins`
    - `disable_shared_server`
    - `remove_grantee_account`

    Rules:
    - Owner, signer or admin; audited.
    - Each produces a `reduction` feed item.
    - The daemon keeps a monotonic reduction overlay on top of its signed policy. A later signed version re-enables something only if that version was signed after the reduction: its `issuedAt` is later than the reduction's server time, checked with the usual skew rule.
    - The draft endpoint folds active reductions into the next document, so signing again clears them.
  - **Contract additions for the dashboard.**
    - `AccessRequest.requesterDevice {keyId, label}`
    - `DeviceKey.credentialId`
    - `MachineDetail`: `policy` summary (ssh, adminsAllowed, signers), `autoUpdate`, `latestVersion`, `relayHealthy`, net rx/tx
    - `GET /enrollments/by-code/{userCode}`, returning the machine info, the genesis draft and `signerChainFingerprint`
    - `GET /people?q=`: members' display name, avatar and `chainRootKeyId`, limited to ACTIVE users, for share pickers and adding signers
    - `GET /machines/{id}/accounts`
    - `GET /machines/{id}/activity`: recent sessions, paginated
    - `GET /machines/{id}/policy/history`
    - `POST /machines/{id}/commands/{cid}/cancel`
    - `PATCH /machines/{id}/settings {autoUpdate}`
    - `PUT /me/mounts/{machineId}/{service} {enabled}`: per-person mount preference, applied on all of that person's devices through AccessView (D10)
    - `GET /device-keys/{id}/grants`
    - The passkey-link draft and the chain reset
    - The `hsulab.account-removal/1` signed document for deleting local accounts and home directories
    - An applied/acknowledged state on policy uploads, from PolicyResult
  - **Envelope `chains`.** The server's draft attaches the chain proofs for the signer's chain. The client signs the document and keeps `chains` as provided.
- **User decisions and I2 follow-ups (2026-11-29).**
  - **D13 fingerprint words.** The EFF Short Wordlist #1 (CC BY 3.0 US) is vendored unmodified at `hsulab-connect-protocol/pkg/wordlist/`, with its NOTICE.
    - `hsulab-connect-protocol/pkg/wordlist` renders the fingerprint as 6 words, from the first 60 bits of SHA-256 taken in 10-bit chunks, mod 1296.
    - The CLI and the dashboard use the same function. Its vectors live in `testdata/vectors/wordlist.json`.
  - **Removing a machine (user).** The dashboard shows the preview and then a press-and-hold confirmation, with the name filled in automatically; the CLI still asks the user to type the name. Deleting local accounts or home directories needs a signature.
  - **Machine kind (user).** The kind can be changed on the web approval page. Switching a personal machine to LAB requires the approver to be an admin.
    - The genesis LAB signer set is the current admin chains, shown to the approver with names and the signer-chain fingerprint before signing.
    - If a signed join token was used, its `signers` take precedence and the kind is fixed.
  - **Requester proof framing.** The proof is a plain frame sent after the StreamHeader and before the Noise handshake. This is accepted: the proof is public, and the target binds it by requiring the proof's `noiseKey` to equal the authenticated static key. `hsulab-connect-protocol/pkg/noise` stays unchanged.
  - **Daemon-originated forwards.** At enrollment approval, the machine key and its noise key are linked into the owner's chain as a `MACHINE` device link, signed together with the genesis. The client daemon presents that proof.
    - An access request made from a machine running hsulabd binds to the machine key: dashboard requests choose a device, and the CLI uses the local machine when its daemon is running.
  - **Role grants and the admin pseudo-grant.**
    - The relay forwards Portal's signed directory snapshot (the P1 `body` bytes, the signature and the `kid`) and the P2 key set to daemons on demand.
    - The daemon verifies with the Portal stream keys, trust-on-first-use from the relay and then rotation-checked, and evaluates role membership and admin status from that snapshot.
    - This is the documented weaker case: it trusts Portal for roles, not Connect.
  - **Manual sync.** A new control message, `AccessViewRequest`, has the relay resend the current AccessView.
  - **Genesis owner.**
    - Personal machines: the enrolling user.
    - Lab machines: the enrolling admin, used for display and AccessView routing only.
    - Either way, the owner is stored explicitly in genesis as `ownerUserId`, not inferred from signers.
- **I2 questions (main agent, 2026-11-29).**
  - **Admin status for daemons** comes from an explicit admin indicator in Portal's signed directory snapshot, never from a role named `admin`. If the snapshot lacks one, I1 reports that and the Portal session adds it.
  - **`disable_portal_cert`** turns off only Portal-certificate logins: the principals command returns nothing. The SSH tunnel and the person's own keys or passwords keep working. `disable_ssh` closes the tunnel.
- **T-A follow-ups (main agent, 2026-11-29).**
  - **Wordlist encoding fix.** The earlier 10-bit rule never selects words 1024–1295. The replacement:
    1. Interpret the full SHA-256 digest as a big-endian 256-bit integer.
    2. Reduce it mod 1296^6.
    3. Emit 6 base-1296 digits, most significant first.

    The bias is negligible (under 2^-190). Regenerate the vectors.
  - **`MaxAccountRemovalAge`.** 10 min is approved. The document ID is also single-use.
  - **`grant_added` recipients.** The union of the owner and all current signers. Each recipient gets one event.
  - **Grant fingerprint.** 6 words of SHA-256(JCS(grant object exactly as in the signed policy)). The dashboard review, the native notice and `grant_added` all show this same value.
- **T-B1 follow-ups (main agent, 2026-11-29).**
  - **`remove_grantee_account` target.** The format is `<granteeUUID>:<account>`. Approved.
  - **`MACHINE` link at enrollment approval.** It is required, because daemon-originated forwards depend on it.
  - **LAB genesis.** The signer set must exactly match the current admin chains, as implemented.
  - **`GET /enrollments/by-code/{userCode}`.** Approved.
  - **AccessView.** It does not reflect `unpublish_route` or `disable_shared_server`, since they don't affect clients.
  - **Reductions by admins.** Admins may reduce access on any machine, personal or LAB (design §1: admins can perform reduce-access actions anywhere). Approving requests keeps its existing rule.
- **I3 follow-ups (main agent, 2026-11-29).**
  - **Enrollment API.** `ApproveEnrollmentRequest.machineLink` is required. The approval response, a dedicated `EnrollmentApproval` (not `MachineDetail`), and `GET /enrollments/{id}` both carry `signerChainWords` and `machineWords`.
  - **`MachineDetail` field names:** `machineKey` (base64url), `machineKeyId`, `noiseKey` (base64url), `grantId` (`owner`, `admin` or a grant ID, or null).
  - **`AccessService.enabled`** becomes `optional bool`; when absent it means true.
  - **Account removal delivery.**
    - Connect stores the signed document and relays it as `AccountRemovalOut{document}` on the control stream, relay → daemon.
    - `hsulab.account-removal/1` gains `removalId` (a UUID); the daemon keeps a single-use set.
    - The daemon reports the result in `AccountRemovalResult{removalId, ok, code}`.
  - **Shared-server account confirmation.**
    1. The connecting person (CLI with a JWT, or a dashboard page) calls `POST /machines/{id}/account-confirmations {account}`. Connect checks that the caller's grant maps that account and that shared-server mode is on, then returns `{id, status}`.
    2. Connect relays `AccountCreateConfirm{confirmationId, userId, grantId, account, expiresAt(2 min)}` to the daemon.
    3. The daemon creates the account only on that message, re-checking its signed policy and overlay, then reports `AccountCreateResult`.
    4. The CLI polls `GET /machines/{id}/account-confirmations/{cid}` for up to 2 min.
    5. The dashboard confirm page is `/connect/m/<machine>/accounts/confirm?account=…`.
  - **Portal stream-key rotation.** The P1 body lists `streamKeys: [{kid, x, notBefore, notAfter}]`, signed under the current key. That list is the announcement channel daemons use to accept rotated keys. This was requested from the Portal session.
- **Portal stream-key rotation (agreed with the Portal session, 2026-11-29).**
  - **Shape.** P1 `body.streamKeys: [{kid, prevKid, x, notBefore, notAfter, endorsement}]`.
    - `endorsement` is an Ed25519 signature by `prevKid`'s key over JCS({kid, x, notBefore, prevKid}). It is null for the first key and for emergency rotations.
    - The list holds the current key, the next key, and the last 12 predecessors.
  - **Daemon rule.** Accept a snapshot signed by K only if K is already trusted, or if a verified endorsement chain leads from a trusted kid to K.
  - **Emergency re-pin (main agent).** A machine signer signs an `hsulab.portal-key-pin/1` document `{kids:[…], issuedAt}` once in the dashboard (Touch ID), and it applies to all of that signer's machines. The relay delivers it, and daemons accept it from any pinned signer of the machine. Until then the affected daemons fail closed on role and admin decisions only. Owner and user grants keep working, because they don't depend on the Portal directory.
  - The exact JCS input follows CONNECT-BRIDGE.md once that lands.
- **T-B2 follow-ups (main agent, 2026-11-29).**
  - **Chain-reset gate.** Requires P6 `auth_time` (requested from Portal). Reset is allowed only when `auth_time` is within 10 min (since replaced by the Passkey root's `issuedAt`, 12.18).
  - **After a chain reset.** The user's MACHINE links in the old generation are revoked along with it. Their own machines then need the local `sudo hsulab connect machine reset-lock`, per design: the machine is re-pinned to the new chain and a new MACHINE link is created.
  - **Account removals.** They are durable. Connect queues a removal for up to 24 h until the machine is online, and `MaxAccountRemovalAge` is 24 h. The `removalId` is single-use on the daemon, which prevents replay.
  - **Accepted as implemented:** `latestVersion` from config, set by the release pipeline. `relayHealthy` is global. Command cancel is refused once delivered.
- **Portal commits 06dd1c6 (streamKeys) and 8f4f7ac (auth_time) on branch connect-bridge (2026-11-29).**
  - **`streamKeys` entries:** `{kid ("sha256:<hex>"), x (base64url, no padding), notBefore (ISO UTC with ms, publish time + 2 h), notAfter (ISO or null), prevKid, endorsement}`.
    - `endorsement` is a base64url Ed25519 signature over the UTF-8 JCS of `{kid, notBefore, prevKid, x}`.
    - It is null for the first key, after an emergency rotation, or after the sealing key changes.
    - At most 14 entries; `notAfter` is never extended.
  - **`auth_time`:** always present.
    - Its value is the session's `verifiedAt`.
    - For the CLI it is the approving browser session's `verifiedAt`; refreshing the token does not move it.
    - A CLI chain reset therefore needs a fresh `hsulab auth login`.
  - **Device links:** Portal's confirm page accepts only passkey-signed links. `MACHINE` links are signed by CLI device keys and go only to Connect, never through Portal.
- **I4 follow-ups (main agent, 2026-11-29).**
  - **A human approves every account creation (design §1).**
    - With a TTY, the CLI asks y/N and then `POST /machines/{id}/account-confirmations {account}`. That request is the approval, and Connect relays `AccountCreateConfirm` right away.
    - Without a TTY (VS Code), the CLI `POST`s `{account, pending:true}`, prints the dashboard URL `/connect/m/<machine>/accounts/confirm/<cid>`, and polls. Connect relays nothing until the same user approves on that page with `POST …/{cid}/approve`. The confirmation expires after 2 min.
  - **Accounts that already exist.** `AccountCreateConfirm` for an account that already exists locally returns `ok` with code `already_exists` and adds no ledger entry. The principals helper already answers for mapped accounts that exist.
  - **`PortalKeyPin`.** The trusted set becomes exactly the pinned kids.
  - **`reset-lock` (local root authority).** Approved:
    - The machine key may sign a policy version, because root on the machine already controls it.
    - `sudo hsulab connect machine reset-lock` makes hsulabd sign v+1 with the machine key. That version replaces the signers with the owner's new chain root and carries a new MACHINE link signed by the new chain's CLI device key.
    - Connect accepts policy uploads signed by the genesis `machineKeyId`, plus MACHINE link re-registration.
    - The dashboard marks such versions as 「本機重設」 in the policy history.
  - **Session records.** The relay produces them; daemons send none.
- **T-B3 follow-ups (main agent, 2026-11-29).**
  - **What a `local_reset` version may change.** Anything. Root on the machine already controls it.
    - Every `local_reset` version is audited.
    - The owner and the signers are notified: `grant_added` for each grant it adds, and the dashboard marks the version 「本機重設」.
  - **Queued account removals live in the `/internal/snapshot` current state.** A relay restart therefore rebuilds them from the snapshot without depending on feed retention. The 24 h expiry also applies.
  - **`go mod tidy`.** The next Connect task runs it, marking yaml.v3 as direct.
- **I5 follow-ups (main agent, 2026-11-29).**
  - **`ssh-host-keys`.** Connect stores the machine-signed host-key envelope and returns it as is, alongside the verified payload for display. Clients verify the envelope against the machine key and never trust the payload alone.
  - **`local_reset` notices.** The recipients are the owner, the new signers and the replaced signers. A replaced signer must learn that a local reset removed them.
  - **reset-lock privilege split.**
    - `hsulab connect machine reset-lock` runs as the normal user. It uses that user's keyring and Portal token to check `auth_time`, fetch the new chain, sign the MACHINE link, and upload both documents.
    - Only the machine-key signing step needs root. The CLI calls `sudo hsulab daemon reset-lock-sign` as a subprocess, which shows the password prompt. That step talks to hsulabd over the local socket as root and returns the signed v+1.
    - The CLI never reads root's config, and root never reads the user's keyring.
- **E2E-local follow-ups (main agent, 2026-11-29).**
  - **Chain root on first sign-in (design rev. 3).**
    - When a user has no chain, the first CLI device key becomes the chain root, trusted on first use, through any sign-in mode, device-code included.
    - The CLI calls `POST /device-keys` with the root registration. Connect requires `auth_time` within 5 min.
    - Adding a key to an existing chain still needs a link signed by a chain key. That signature comes from a passkey (browser login, D6) or from an existing CLI device (`hsulab device approve <code>`, a follow-up).
  - **Daemon install path.** An empty root maps to `/`. The install wrote relative paths before, which was a bug.
  - **CLI hint for `device_key_not_registered`.** It names the actual fix: sign in with `hsulab auth login` (browser) on this computer, or approve this device from one that is already a signing device.
  - **Software WebAuthn authenticator in the dev portal.** It is allowed in `tools/devportal`, DEV ONLY and never in release images, so the e2e can exercise D6 and the passkey-signed paths.
- **Chain root on first sign-in. User decision, 2026-11-30: 「有 passkey 就用，沒有才首次信任」.** This supersedes the first bullet of "E2E-local follow-ups".
  - **The user has at least one Portal passkey.** The chain must be rooted in a passkey: the first CLI key joins through the browser login's D6 passkey-signed link. A device-code sign-in cannot create the chain, and the CLI explains how to proceed.
  - **The user has no passkey.** Their first CLI device key, from any sign-in mode, becomes the chain root, trusted on first use. Connect requires `auth_time` within 5 min.
  - **In both cases** Connect sends a push and email notification when a chain root is created. The topic is requested from Portal.
  - **Connect learns `hasPasskey`** from the P1 directory snapshot (`users[].hasPasskey`), also requested from Portal. Until that field exists, Connect treats the user as having a passkey, which fails safe.
  - Every later addition still needs a signature from a key already in the chain.
- **Dashboard update-pass questions (main agent, 2026-11-30).**
  - **Chain reset:** completed by the next sign-in under the rule above.
  - **Enrollment approval on the web:** one Touch ID. The approver signs a single `hsulab.enrollment-approval/1` bundle `{genesis, machineLink}`, and the daemon and Connect verify the bundle signature in place of two separate ones.
  - **Removing a machine and deleting its accounts:**
    - The machine is removed only after the account-removal result arrives.
    - If the machine is offline, the dashboard offers 「等機器上線後一併刪除帳號」 (queued, up to 24 h) or 「只移除機器，帳號留在電腦上」.
    - Removing a machine whose account deletion is still pending keeps a tombstone, so the queued deletion can still be delivered.
  - **Portal key re-pin:** it pins the kids Portal currently publishes, shown to the signer with their fingerprint words. The signer's Touch ID is the attestation.
  - **Fingerprints:** a grant shows its grant words, and every other document shows its payload words. The public-route switch appears only for HTTP services, because the gateway handles only HTTP/WS.
  - **useradd for shared servers:** `useradd -m -s /bin/bash -c "HsuLab <user>" [-G <owner-listed groups>] <name>`.
- **Portal commit e1a1fe0 on `connect-bridge` (2026-11-30).**
  - P1 `users[].hasPasskey: boolean`.
  - P3 `connect.chain_created`:
    - Payload: `{chainRootKeyId (^sha256:[0-9a-f]{64}$), deviceLabel (1–80, no control characters), method: "passkey"|"first_use"}`.
    - Exactly one recipient per event: the chain owner.
    - Deep link `/security/signing`.
    - Email is on by default but not forced; whether to force it is a Portal question to the user.
  - `GET /api/v1/me/passkeys` items include `credentialId` and `publicKey` (COSE), both base64url.
- **Passkey-rooted chain creation (main agent, 2026-11-30; implements the user's rule).**
  - When a user has a passkey and no chain, the first D6 link at chainSeq 1 is accepted together with an implicit root at chainSeq 0.
  - The root is the passkey that signed the link: kind `PASSKEY`, with the credential ID and COSE key. The CLI supplies that passkey from `GET /api/v1/me/passkeys`.
  - Connect verifies the WebAuthn assertion with that key, checking rpId, origin, the UP+UV flags and the challenge.
  - Connect stores the root and the link atomically and queues `connect.chain_created` with `method:"passkey"`.
  - The dashboard 簽名裝置 page can create a passkey root with a root-only document, using the same checks.
  - The passkey public key comes from Portal, so this is the same trust-on-first-use boundary as `first_use`, accepted by the user's rule. Every later addition still needs a signature from a key already in the chain.
- **`connect.chain_created` email.** On by default and not forced. Each person can turn it off under the HsuLab Connect notification category. User decision, relayed by the Portal session on 2026-11-30.
- **PK-1 follow-ups (main agent, 2026-11-30).**
  - **`POST /device-keys` accepts two passkey-root bodies:**
    - `{passkeyRoot:{credentialId, publicKey}, link}`
    - `{chainRoot}`, where `hsulab.chain-root/1` is a document signed by the passkey
  - **Implicit root.** The root's head is empty, and link 1 has an empty `prevHash`.
  - **`hsulab.chain-root/1` gains `userId`.** A captured root document must not be able to root another account's chain. Connect requires `userId` to equal the JWT subject. Regenerate the vectors.
  - **Passkey matching.** The CLI matches the passkey by `sha256(COSE)` against the signature `keyId`.
  - **New: pending device-link requests.** These solve the first sign-in for passkey users, where the CLI cannot know `userId` or the chain head before signing in, and they also cover `hsulab device approve`.
    1. After signing in, the CLI calls `POST /device-keys/pending {publicKey, noiseKey, label}` and gets back `{code, words, expiresAt (10 min)}`.
    2. It opens `/security/signing/link/<code>` in the dashboard.
    3. The dashboard shows the device label and words, then the user signs the device-link with a passkey: one Touch ID, using the correct `userId`, chain head and `chainSeq`. With an empty chain it uses the implicit passkey root.
    4. Alternatively, an existing CLI device approves the same code with `hsulab device approve <code>`.
    5. The new CLI polls `GET /device-keys/pending/{code}` until the request is linked.

    D6 (a link at browser sign-in) is still used when the CLI already knows the user and the chain head.
  - **Device-code text.** For passkey users, the device-code sign-in message changes from "not available yet" to: run `hsulab device link`, which opens the pending-link page, or approve this device from another one.

### 12.1a (continued) Implementation status (PK-1, 2026-11-30)

Implemented in this repository, with tests (`mise run check`; the database tests run with `CONNECT_TEST_DATABASE_URL`). Nothing is committed.

- **Passkey-rooted chains.**
  - `POST /device-keys` takes `{passkeyRoot:{credentialId, publicKey}, link}` on an empty chain of an account with `hasPasskey`. `link` is an envelope `{payload, signatures:[webauthnSig]}`: the D6 `hsulab_device_link` wrapped as an envelope. It is a canonical link at `chainSeq` 1 with `prevHash` "", signed by that passkey (UP and UV). Connect stores the passkey at `chainSeq` 0 (kind PASSKEY) and the CLI key at `chainSeq` 1 in one transaction, and queues `connect.chain_created` with `method:"passkey"`.
  - `POST /device-keys` takes `{chainRoot}`: a passkey-signed `hsulab.chain-root/1` document `{type, userId, credentialId, publicKey, issuedAt}`. It is accepted only for an empty chain, with `userId` equal to the JWT subject and `issuedAt` within five minutes.
  - The implicit root's stored envelope is `{payload: b64url(JCS{type, userId, credentialId, publicKey}), signatures: []}`. Its head is empty, so link 1 has `prevHash` "". The root is trusted only through the link that the same passkey signs. A proof that ends at the implicit root is refused with `passkey_root_unlinked`.
  - The CLI matches the passkey by `sha256(COSE)` against the signature `keyId`.
- **`hsulab.chain-root/1` names its user** (`userId`). A proof whose root names another user is refused with `document_invalid`.
- **Pending device-link requests.**
  - `POST /device-keys/pending {publicKey, noiseKey, label}` returns `{code, words, expiresAt}` (10 minutes). `words` are the fingerprint of `publicKey`. An account without a passkey, on an empty chain, is refused with `first_use_root`.
  - `GET` status. Deviation from the decision: the route is `GET /device-link-requests/{code}`, not `GET /device-keys/pending/{code}`. Under Go's mux, a `GET /device-keys/<literal>/{code}` overlaps `GET /device-keys/{id}/grants` and the server panics at start. The POST routes keep their paths. The response carries `status` (PENDING, LINKED, EXPIRED) and, while pending, `draft`: `payload`, `challenge`, `chainSeq`, `prevHash`, `userId`, `emptyChain`.
  - `POST /device-keys/pending/{code}/link {link, passkeyRoot?}`. `link` must equal the draft payload byte for byte, so the signer signs only what the server computed. An empty chain also needs `passkeyRoot`. A chain that exists needs one signature by an active chain key. A code is single-use (`request_used`, 409), and an expired one answers `request_expired` (410).
  - The code uses the enrollment code format, 10 characters shown as XXXXX-XXXXX (12.24). The stored row is `device_link_requests` (migration 00011).
- **Device-code sign-in** for a passkey account points to `hsulab device link`, or to `hsulab device approve <code>` from another signed device.
- **Vectors.** `testdata/vectors/passkey-root.json` covers the accepted and rejected passkey-root chains, including the root-with-no-link and cross-user cases.
- **Open.** `hsulab device link` needs a root command registration by the CLI owner. The status route name above needs the main agent's approval.
- **PK-1 route path (main agent, 2026-11-30).** The pending-request status route is `GET /api/v1/device-link-requests/{code}`, which avoids a mux conflict with `/device-keys/{id}/grants`; approved. The POST routes stay under `/device-keys/pending`. The three added route lines in `server.go` are accepted.
- **E2E-2 follow-ups (main agent, 2026-11-30).**
  - **Method A delivers the MACHINE link.** The approver signs the MACHINE link, and Connect returns it to the enrolling machine in the `GET /enrollments/{id}` poll response, next to the genesis. The daemon pins both. No harness injection.
  - **Who may sign the genesis.** Any active key in a pinned chain may sign any document, so a method A genesis may be signed by a CLI device key as well as a passkey. Q3 described the usual case, not a restriction, and this widens nothing.
  - **A machine does not mount its own services.** The owner reaches them on 127.0.0.1. AccessView entries for the machine's own ID are skipped by the forward manager.
  - **`/etc/hosts` as a Docker bind mount** is a harness-only concern. Real machines rename atomically.
- **Known limitation: wildcard listeners on Linux (main agent, 2026-11-30).**
  - **Cause.** A local service bound to `0.0.0.0:<port>` makes Linux refuse a mount on `127.77.x.y:<port>`, the same port. macOS allows it.
  - **What the mount reports.** `port_in_use_by_local_wildcard`, which shows in `hsulab connect status` and in the dashboard.
  - **Fallback.** The mount uses a per-mount alternate port (`hsulab connect service mount <svc> --port <p>`) and keeps the same name.
  - **Not done:** silently remapping to another port.

### 12.1a (continued) Implementation status (E2E-3, 2026-11-30)

Harness: `mise run e2e-local` (`deploy/local/scripts/e2e.sh`). The product fixes below are small and stay within the approved design. Nothing is committed.

- **`GET /machines/by-name` returns MachineDetail.** It was the short Machine view, so `hsulab connect ssh` got no `machineKey`, `machineKeyId` or `grantId` and failed with `machine_key_unknown`. The response is now the same body as `GET /machines/{id}` plus `redirectedFrom`, and the OpenAPI schema says so. The test `enroll_rename_test.go` asserts the keys.
- **The daemon sends a `pathId` in Hello.** It was empty, so every daemon run shared one path. A restarted daemon on a new carrier was treated as an additional carrier, was not activated, and got no catch-up (AccessView). The daemon now draws a random 128-bit `pathId` (`internal/daemon/core/daemon.go`), one per connection since 12.34.
- **Mounts can listen on an alternate port.** `hsulab connect service mount <svc> --port <p>` stores `localPorts[<machine>/<service>]` in `forwards.json`. The service's own port stays the forward target. A listen failure with EADDRINUSE while a local wildcard listener holds the port reports `port_in_use_by_local_wildcard`. Linux only, from `/proc/net/tcp{,6}`.
- **Access view log.** A failed mount no longer reads as "access view refused", because the view is stored. It logs "access view applied with mount problems".
- **Open: `disable_ssh` cut latency.** The target cuts the open session about 1 s after Connect accepts the reduction. The laptop's `ssh` exits about 2.4 s later, so the total is about 3.3 s against the 2 s target. The cut itself is immediate. The gap is between the target's cut and the laptop side (relay pipe close or proxy exit). Not yet traced.
- **Open: `hsulab connect ssh cert --ensure` prints a Connect 429 on every `ssh` call** when Portal certificates are off. `Ensure` treats only refusals as "not offered", so a rate limit reaches the terminal. Each `ssh` should stay quiet in that case.
- **Not run:** share to a second user with request/approve (owner-a has a passkey and the dev portal can sign in only accounts without one), revocation of an open session (needs a grant to a second person), the HTTP route through the relay Traefik with `X-HsuLab-Route` (needs a published route), and the account removal round trip (needs shared-server mode).
- **E2E-3 decision (main agent, 2026-11-30).** `GET /machines/by-name` returns the full `MachineDetail`, with the same authorization as `GET /machines/{id}`. Approved.

### 12.1a (continued) Implementation status (E2E-3 stage 2, 2026-11-30)

Harness: `mise run e2e-local`. Run-39 (full stack, Docker, real binaries): 79 PASS, 0 FAIL, 0 BLOCKED. Nothing is committed.

- **Personal machines need a share before a request.** A PERSONAL machine is not visible to a caller without a grant, so `POST /requests` answers 404 (`loadAccess`). This is the designed behaviour. The harness first shares machine-b with owner-c as VIEW only (signed policy), then owner-c requests SSH root and owner-b approves.
- **Grant named for SSH.** `GET /machines/{id}` (and by-name) returned the first active grant as `grantId`. For owner-c that was the VIEW-only share, so the SSH tunnel was refused with `tunnel_refused`. `callerGrantID` (`internal/api/contract.go`) now prefers an active grant that carries SSH, and falls back to any active grant.
- **Approval binds the device key.** `matchRequestGrant` requires the grant's `deviceKey` to be `KeyIDFor` of the requester's device public key. The DEV ONLY approval helper (`e2e_request_test.go`) sets it from `E2E_REQUESTER_KEY_ID`, which the harness reads from owner-c's device on laptop-c (`TestE2EDeviceKeyID`).
- **Not done: LAB request path (option 2).** A machine-c enrolled as LAB with a join secret, where owner-c sees it with only the request action (D3), was not built in this stage. It needs a new container, an enrollment with a join secret and a second harness run. It is the next item if the coordinator wants it.
- **Open: how an approver learns the requester's device key.** No API lets another user read a device public key. The approving CLI therefore cannot compute the `deviceKey` binding itself. The harness reads it from the requester's machine. This needs a product decision (expose the public key on the request, or on a device-key lookup) before a real approval command exists.
- **Open: daemon mount conflict.** After every view apply, machine-b logs `access view applied with mount problems: listen 127.77.0.2:8888: address already in use`. The web mount on 8888 is not released before the new view binds it. Not root-caused in this stage.
- **Open: relay Hello after restart.** The daemon logs `relay did not answer Hello with Welcome` for a few retries after the relay restart. The harness recovers; the cause is not investigated.
- **Flaky: wildcard check.** The `local 0.0.0.0:8888` wildcard check failed once (run-38) and passed in run-39. Not root-caused.

### 12.1a (continued) Implementation status (T-B4, 2026-11-30, partial)

Scope of this pass: the three bugs and the e2e flake. Nothing else from T-B4 is implemented yet (see Open).

- **Mount rebind (machine-b).** `forward.Manager.Reconcile` now releases listeners that are no longer wanted before it
  opens new ones. A bind that fails with a local wildcard holding the port is recorded as the mount's `problem`
  (`port_in_use_by_local_wildcard`) and no longer fails the whole view, so each view apply stops returning
  `listen ...: address already in use` as an error. Cause of the repeated bind: a wildcard (0.0.0.0) listener on the
  same port blocks a loopback alias on Linux. Not verified on machine-b's own services in this pass.
- **Relay readiness.** The daemon names a Goodbye received before Welcome (`relay not ready: goodbye <reason>`) instead
  of the generic "did not answer Hello" text, and its reconnect backoff is jittered (50 to 100 percent of the step).
  The relay already admits clients only after the snapshot is loaded (`Serve` → `bootFromSnapshot`); unchanged.
- **Wildcard check flake.** Root cause found in the harness: the refused-route check (`route_refused`) read the status
  once, right after the allowed route answered. The refused route's feed item can arrive later, so the answer was 404
  (route unknown) instead of 403. The check now waits up to 60 s (`wait_for route_refused`). The wildcard check itself
  (`wild_mount_on`) fails when `connect on` returns an error for a wildcard conflict; that is the mount-state change above.

**Open (T-B4, not done in this pass):**
1. Approval bundle `hsulab.enrollment-approval/1` (hsulab-connect-protocol/pkg/policy, vectors, Connect approval, daemon pin, method B decision).
2. Contract gaps for the dashboard (`/enrollments/by-code` fields, AccessRequest names, MachineDetail reductions, Machine list
   fields, Grant and Service labels, `/people` role search, Activity device label).
3. Machine removal with accounts (tombstone, `只移除機器` and `等上線後一併刪除帳號` options).
4. `hsulab connect machine requests list|approve|deny` in the CLI.
5. LAB check (machine-c, join secret, owner-c sees request-only access).
6. Relay: no change beyond the existing startup order; the relay-side Goodbye reason behind the restart retries was not
   reproduced.

### 12.1a (continued) Design: enrollment approval bundle (T-B5, 2026-11-30)

Decision record for the one-Touch-ID enrollment approval (dashboard update-pass, "Enrollment approval on the web"). It replaces the
two-envelope form (a separate genesis envelope and MACHINE link envelope). No legacy form is kept: the site is not live, so
method A and method B move to the bundle in the same change.

**Document `hsulab.enrollment-approval/1`.** One object with the two documents embedded as plain JSON objects, not as envelopes:

```
{ "type": "hsulab.enrollment-approval/1",
  "genesis":     { machine-policy/1, version 1, exactly as §3.5.1, unsigned },
  "machineLink": { device-link/1, "kind": "MACHINE", exactly as §3.5.2, unsigned } }
```

- The envelope has `payload = base64url(JCS(bundle))`, **exactly one** signature (CLI device key Ed25519, or a passkey
  WebAuthn assertion with UP and UV), and `chains` as in §3.1: the proof from the pinned root to the signing key.
  No other members are allowed (strict decode).
- The signature covers the bundle bytes only. The embedded documents have no signatures of their own.
- The head hash of version 1 is `HashBase64URL(JCS(genesis))`, the same hash a later version's `prevHash` names. The MACHINE link
  is a chain entry; its position hash is `HashBase64URL(JCS(machineLink))`.

**Verification (`Verifier.AcceptApproval`, pins = the genesis signer set).**
1. Exactly one signature (`approval_invalid` otherwise). The payload is canonical JCS. The signing key must be a member, at the
   chain head, of a proven chain whose root is pinned (`signer_not_in_previous_set`). A revoked signer is `signer_revoked`.
   The signature is checked with the payload-parameterised path (`Verifier.VerifyPayload(payload, signatures, keys)`, factored out
   of `VerifyEnvelope`). This is the same path the envelope uses; the payload is the bundle bytes.
2. MACHINE link, as if signed by that key at that chain position: `userId` is the chain user, `kind` is MACHINE, `chainSeq` equals the
   replayed chain length (`device_chain_seq_mismatch`), `prevHash` equals the replayed head hash (`device_prev_hash_mismatch`),
   the new key is Ed25519 and not already in the chain (`device_key_duplicate`), the Noise key is 32 bytes (`document_invalid`).
   Machine-link failures keep `machine_link_invalid`.
3. Genesis, as version 1: `type`, `version` 1, `prevHash` "", `machineId`, `Validate()`, `kind` PERSONAL or LAB,
   `machineKeyId` = `KeyIDFor(machineLink.newKey)` and `noiseKeyId` = `KeyIDFor(machineLink.noiseKey)` (`machine_key_mismatch`),
   `ownerUserId` = the chain user (`owner_mismatch`), `signers` exactly the pinned set (`approval_invalid`), `issuedAt` not in the future
   and no grant already expired. Each document's own rules still apply.

**Chain replay and proofs.**
- `DeviceChain.AcceptLink` takes a bundle as a MACHINE entry when the signer is in the chain: it checks the bundle signature with the
  chain's keys, the genesis against the chain user, and the MACHINE link at the position. It returns the inner link.
  Chain rows store the bundle as the MACHINE row's link envelope, so `chainOf` and `GET /device-keys` need no new branch.
- The machine's forward proof (`MachineProof`) is the chain links from the root, then the bundle as the last element. `VerifyRequester`
  already reads its last link, so the bundle needs no separate branch there.
- `VerifyTarget` (an access view entry's genesis) takes the bundle, and pins its embedded `genesis.signers`.

**Wire form (Connect).**
- `POST /enrollments/{id}/approve` body: `{userCode | deviceCode, approval}`. `approval` is the signed bundle envelope. `policy`,
  `genesisPolicy` and `machineLink` are removed.
- `GET /enrollments/{id}` (poll, with `X-Enrollment-Secret`) after approval: `approval` (the bundle), `machineProof` (chain links, then the
  bundle), `signerChainFingerprint`, `signerChainWords`, `machineWords`. `genesisPolicy` and `machineLink` are removed.
- `GET /enrollments/by-code/{userCode}` returns `approvalDraft: {payload, challenge}`, where `payload` is JCS of the unsigned bundle.
  The MACHINE link position (chainSeq, prevHash) comes from the approver's chain. `genesisDraft` is removed.
- The approver signs `payload`, attaches the chain proof in `chains`, and sends the envelope. Connect verifies the same bundle
  and returns the stored form.

**Daemon.** `InstallGenesis(signers, approval)` verifies the bundle with `pins = signers` and requires `genesis.signers` to equal them. It
pins version 1, stores the bundle as the policy envelope, and keeps `MachineProof` (chain links, then the bundle). On reload,
`Open` re-verifies a stored bundle with the stored previous signer set. `Accept` of a bundle at version 0 is refused: genesis goes
only through `InstallGenesis`.

**Method B (CLI, SSH).** `signGenesis` builds `{genesis, machineLink}` and signs the bundle with the CLI device key. The SSH push uses the
same bundle, and `machineProof` is the chain links plus the bundle. `GenesisRequest` keeps its fields (`Envelope` = bundle, `MachineProof`).

**Errors.** New code `enrollment_approval_invalid` (`CodeApprovalInvalid`) for shape and cardinality. Other failures use the
codes above.

**Vectors.** `testdata/vectors/enrollment-approval.json` (suite `enrollment-approval`). Negative cases: wrong signer (not in a pinned
chain), signer not a member of the proven chain, two signatures, tampered bundle, non-canonical payload, inner genesis invalid
(version 2, `noiseKeyId` mismatch), link `chainSeq` mismatch, link `prevHash` mismatch, owner mismatch, signers not equal to the pins,
revoked signer. Positive cases: Ed25519 and passkey signers.

**Open (not decided here).**
- `machine-policy` `GET` endpoints that decode v1 from `PolicyEnvelope` (`contract.go`, `policy.go`) need the bundle branch. Those files belong
  to another change this round; the bundle branch is a follow-up there.
- The CLI copy of the Connect contract (`hsulab-cli/internal/api/connect/openapi.yaml`) is refreshed by `mise run sync-contracts`, which needs
  the sibling checkouts. This change does not run it.

### 12.1a (continued) Implementation status (T-B6, 2026-11-30, partial)

Implemented (hsulab-connect working tree, not committed):
- Migration `00012_removal_tombstones`: `machine_tombstones`; `machine_account_removals` no longer cascades from the machine row.
- `DELETE`-style removal: `POST /machines/{id}/delete` takes `accountRemovalId` and `accounts` (`keep` | `queue`). A succeeded removal deletes at once; a queued one with `queue` leaves a tombstone (the daemon keeps its key admitted through the snapshot with `removed: true`) until the removal reports a result or expires; other combinations answer 409 or 422 (`account_removal_pending`, `account_removal_not_done`, `account_removal_required`, `account_removal_unknown`). `DeletionResult.accountsQueued`. The retention job reaps settled tombstones every minute.
- AccessRequest: `requesterName`, `requesterChainRootKeyId`, `machineName`, `decidedByName` (plus the existing `requesterDevice`).
- MachineDetail: `reductions` (active), `services` as ServiceView (`routes`, `users`, `mounted`), grants with `granteeName` and `deviceLabel`.
- Machine list and detail (full views): `ownerName`, `canSign`, `pendingRequestCount`, `myGrantExpiresAt`. (`needsPortalKeyRepin` is removed, 12.22.)
- Activity: `deviceLabel`. `GET /people?include=roles` adds `roles`.
- CLI `hsulab connect machine requests list|approve|deny` (requests.go, with unit tests). The approve review shows who, machine, permissions, accounts, end, and grant words, then signs with the CLI device key. The CLI client is regenerated from the new contract; authcmd call sites use the new `DeviceKeyBody` union helper.
- e2e harness: owner-b made devportal admin; machine-c added to compose; the approval step now calls `hsulab connect machine requests approve`; a LAB check block is added before machine remove. `TestE2EApproveRequest` removed.

Verified: `go test -race ./...` passes in hsulab-connect against the local test database; `golangci-lint` is clean for the files this task owns.

Open:
- `mise run check` fails only on gofumpt in `hsulab-connect-protocol/pkg/policy/approval_vectors_test.go` and `tools/genvectors/approval.go` (T-B5 files).
- `mise run e2e-local` fails at the first step: method B enrollment returns `body_json: a code and the enrollment approval are required`. The cause is the enrollment contract change in progress under T-B5 (`internal/api/enrollment*.go`, CLI `enroll*.go`). The LAB check and the requests approval step have not run.
- LAB enrollment through a join token is not exercised: the CLI cannot send `joinSecret` (enroll*.go is T-B5's). The LAB check uses method B as an administrator instead.
- Tombstone delivery to the daemon (relay admission for `removed: true` keys, daemon handling of the queued removal) is not verified end to end.
- `DeletionPreview` does not yet expose machine online state for the dashboard's offline choice.
- `needsPortalKeyRepin` compares the stored pin's kids with the directory proof kid; the semantics need confirmation.
- Service `users` is a per-machine count in v1.
- Not committed or pushed; CLI worktree has `docs/commands` regenerated but not staged.

#### T-B6 addendum (coordinator decisions, 2026-11-30)
- **DeletionPreview** carries `online` (the daemon is connected to the relay now) and `lastSeenAt` (null when never seen). The dashboard uses `online` to offer 「等機器上線後一併刪除帳號」 or 「只移除機器」.
- **`needsPortalKeyRepin`** is true only when the machine's latest report says it rejected the Portal directory because the signing kid is not trusted (an emergency rotation broke the endorsement chain). That report is the `portal_key_untrusted` item, requested from T-B5's area. Until the item exists, Connect returns `false`. The earlier pin-versus-proof comparison is removed, so the field never reports a state Connect cannot observe.
- **T-B5 decisions (main agent, 2026-11-30).**
  - **Accepted:** the edits to `internal/api/policy.go` and `contract.go`, which use `policy.MachinePolicyOf`.
  - **LAB join-token approvals** are signed by a key in one of the pinned admin chains. The MACHINE link is then linked into that admin's chain, and the admin is the LAB owner for display and AccessView routing.
  - **`portal_key_untrusted` reporting.**
    - A new daemon → relay control message, `DirectoryStatus{trusted: bool, kid: string}`, is sent whenever the trust state changes.
    - The relay posts it to `/internal/reports` as item `directory_status`.
    - Connect sets `needsPortalKeyRepin = !trusted`.

#### T-B6 follow-up (coordinator, 2026-11-30): persisted directory status and approval chains
- **`needsPortalKeyRepin` is now persisted.** The daemon's `directory_status {trusted, kid}` report stores `machines.directory_trusted` (default true) and `machines.directory_kid` (migration `00013_directory_status`). `needsPortalKeyRepin = !directory_trusted` on the machine list and detail. This replaces the earlier interim `false`. Until a machine reports, it reads false.
- **Approvals attach the whole owner chain.** Every approval document (policy versions, enrollment approval bundles, grant approvals from requests) carries `chains` containing the complete owner chain, sorted by `chainSeq` ascending, not only the links of the signing key. T-B5 found this while building the approval bundle. The dashboard follows the same rule. A verifier checks the chain from root to signer, so a partial list fails with the chain-proof error.

### 12.1a (continued) Implementation status (BE-1, 2026-11-30)

Backend pass for the CLI and dashboard workers. Implemented in this repository with tests; `mise run check` green.
Migration `00014_enrollment_requester`. Everything below is the contract the consumers use. The CLI and daemon are
not in this repository.

**Open items resolved here**

- **How an approver learns the requester's device key.** Resolved. Every access request carries the device it names,
  as `requesterDevice` (read model, `GET /requests`, the approve and deny responses, and the `connect.access_request`
  notification). The approver computes the grant's `deviceKey` from `requesterDevice.keyId`. Approval still checks the
  binding on the server (see "Approval binding" below).
- **`relay did not answer Hello with Welcome` after a relay restart.** Cause found and fixed on the relay. A carrier was
  made active under the hub lock, and a feed item for the machine (a revocation, a reduction, an account removal) could be
  written to its control stream before `Welcome`. The daemon read that frame first and reported the generic error. Now
  `Welcome` is always the first frame. Frames sent by other goroutines before Welcome are held and go out right after it,
  in order (`internal/relay/hub.go`, `welcome`/`send`). A relay that is shutting down answers Hello with a retryable
  `Goodbye{reason: "not_ready", retryAfterMs: 1000}` instead of a full session. Covered by `internal/relay/welcome_gate_test.go`.
- **`hsulab connect ssh cert --ensure` 429 on every ssh call.** Server side resolved. See "Portal certificate not offered" below.
- **`disable_ssh` open-session cut.** Server-side delay reduced. See "Cut latency" below; the remainder is client-side.
- **`api/openapi.yaml` does not describe the new paths.** The route contract test (`openapi_test.go`) passes, so every
  registered path is described. The new and changed fields of this pass are added (see "Contract changes").

**Requester device (`requesterDevice`, approved)**

- Shape, exactly (decision of the main agent, 2026-11-30: `label` is kept so the approver sees the device name):
  ```
  requesterDevice: {
    keyId:     "sha256:<hex>",          // KeyIDFor(raw Ed25519 public key); the grant's deviceKey must equal it
    publicKey: "<base64url>",           // raw Ed25519 public key, 32 bytes
    words:     "<w1 w2 w3 w4 w5 w6>",   // wordlist.Fingerprint(publicKey), six EFF words joined by spaces
    label:     "<device name>"         // the device's label (user_device_keys.label), 1..80 characters
  }
  ```
  Null only if the key row is gone. The CLI shows `label` as the device name and `words` next to it.
- Where it appears: `GET /requests?role=incoming|outgoing` items, `POST /requests` (201), `POST /requests/{id}/approve`,
  `POST /requests/{id}/deny`, `POST /requests/{id}/cancel`, and the `connect.access_request` notify payload as
  `data.requesterDevice` (same shape). The notify payload is the one the Portal bridge delivers on topic `access_request`.
- Requests are made only from a CLI or MACHINE device key. A passkey (or any key that is not 32-byte Ed25519) is refused at
  creation with 422 `device_key_unsupported`, because the approver cannot bind a grant to it.

**Approval binding (approved, verified on the server; requests for SSH: see 12.32)**

- `POST /requests/{id}/approve` accepts only a signed policy version that adds a grant to the requester (grantee type user,
  ID the requester, pinned chain root) whose `deviceKey` equals `requesterDevice.keyId` exactly.
- A new grant for the requester that names another device key is refused with 422 `device_key_mismatch`. The approval is
  refused as a whole, nothing is stored.
- No matching grant: 422 `grant_missing`. Permissions, accounts and expiry rules are unchanged (`grant_mismatch`).

**Grant end (approved)**

- `grantEndsAt` on every access request: the approved grant's end time (RFC 3339), or null while pending, denied or
  cancelled, and null for a grant that never expires.

**Requester by-code (interpreted, see note)**

- The request asked for requester hostname, OS and source IP on the by-code read. The only by-code read that names a requester
  is the method A enrollment preview, `GET /enrollments/by-code/{userCode}` (the machine that asks to enroll). Access requests
  have no by-code route, and this pass does not add one. **Note for the main agent:** if the by-code read meant an access
  request, that route does not exist yet and needs an approval.
- Stored at creation of a method A enrollment (`POST /enrollments` without a token): `hostname` and `os` from the body (both
  optional; hostname a DNS name of at most 253 characters, os 1 to 64 printable ASCII characters, otherwise 422 `requester`),
  and `ip` as the server observed it (`clientIP`: X-Forwarded-For only from a trusted proxy).
- Shown on `GET /enrollments/by-code/{userCode}`: `requester: {hostname, os, ip}`, each string or null. Hostname and OS are
  self-reported and not verified; `ip` is the observed address.

**Account removal queue (T-B2 item 4, already durable)**

- Nothing dropped on offline. The queue is `machine_account_removals` (Connect DB, migrations 00008 and 00012), with the feed item and
  the snapshot. A removal posted while the machine is offline is stored with `status: "queued"` (`POST` returns 202 with
  `online: false`), relayed on the next Welcome, and expires 24 h after `issuedAt`. `GET /machines/{id}/account-removals/{removalId}`
  reports `queued`, and `expired` past the window. Tests: `TestAccountRemovalStatusIsQueued`, e2e "account removal" checks.
- Therefore no new migration was added for this item.

**Cut latency (`disable_ssh`)**

- Server side, three changes:
  1. The feed stream of connect-api wakes on each commit made through `store.InTx` (`Store.Changed`), instead of after its 500 ms
     poll. The poll stays as the fallback for writes outside a transaction.
     Since 2026-12-06 (migration 00022) inserts into `feed_items` and `bridge_outbox` also `NOTIFY connect_wake` at commit
     (payload `feed` or `outbox:<channel>`, no data). connect-api keeps one pooled connection on `LISTEN` (`store.Listen`), so
     the feed and the notify / machine-event senders wake on rows from any writer or replica. While it listens, the feed reads
     every 30 s as a safety net and the senders set timers from the queue (`NextBridgeOutboxDue`) and their own rate gates;
     while the listener is down they poll as before (500 ms, 2 s, 1 s). The wire behaviour of the feed and P3/P5 is unchanged.
  2. The relay ends the affected data streams itself when a reduction lands, before the daemon's cut: `disable_ssh` (SSH pipes of
     the machine), `remove_service` (FORWARD pipes and HTTP routes of that service), `unpublish_route` (HTTP route pipes of that
     service), `disable_admins` (pipes on the admin pseudo-grant). Reason `reduced`.
  3. A pipe whose target closes or resets ends in both directions at once (FIN to the requester, then close). Before, the relay
     waited for the requester to close its side, which kept the session open until the requester's proxy exited.
- Not cut by the relay, on purpose: `remove_grantee_account` (pipes do not record the SSH account; the daemon cuts that account),
  `disable_portal_cert` (SSH tunnel and own keys keep working, per I2), `disable_shared_server` (accounts only).
- Remaining client side, for the CLI and daemon worker: (a) the daemon's own cut after it reads `Reduction` (its work); (b) the
  `hsulab connect ssh` proxy must exit when its stream returns EOF or a reset, without waiting for stdin; (c) ssh exits after the proxy
  closes. Target: under 2 s from the reduction being accepted. The server share is now about the feed wake (ms) plus the relay's
  immediate cut.
- Tests: the e2e "disable_ssh reduction cuts the open session within 2 s" check (run-level, see E2E report below).

**Portal certificate not offered (`hsulab connect ssh cert --ensure`)**

- `POST /ssh/certificates` answers **409** `portal_cert_not_offered` when Portal-certificate login is off on the machine (the
  signed policy, or a reduction, turned it off). The earlier 422 `portal_cert_disabled` is gone.
- That answer comes before the signing rate limit (600 per user per hour since 2026-12-10, was 20; normal and scripted
  use must never reach it). Only a successful signing consumes it. A client that
  asks on every ssh call therefore never sees 429 for this case.
- The CLI must treat 409 `portal_cert_not_offered` as "not offered" and stay quiet. This is a contract change for the CLI worker.
- Authorization still comes first: a caller without SSH on the machine gets 403 `ssh_not_granted` as before.

**Contract changes for consumers (all additive or renamed as stated above)**

- `POST /enrollments` (method A body): `hostname`, `os` (optional).
- `GET /enrollments/by-code/{userCode}`: `requester`.
- `AccessRequest`: `requesterDevice` (shape above), `grantEndsAt`.
- `POST /ssh/certificates`: 409 `portal_cert_not_offered`, documented in `api/openapi.yaml`.
- Relay control protocol: `Goodbye.retry_after_ms` (uint32, field 2). Set for `not_ready` and `shutdown` (1000 ms); zero otherwise.
  New reason `not_ready`. New stream end reason `reduced` (internal, in logs only).

**Tests**

- `internal/api/requester_test.go`: `TestRequesterDeviceIsBoundAndVerified` (read model with label, notify payload, mismatch refused,
  `grantEndsAt`), `TestByCodeShowsRequesterAndCertNotOfferedIsFree` (by-code requester; 25 calls answer 409, none 429).
- `internal/relay/welcome_gate_test.go`: Welcome is the first frame; goodbye before Welcome is written with the hint.
- `go mod tidy` is clean: `gopkg.in/yaml.v3` is a direct requirement (used by `openapi_test.go`); nothing to change.

### 12.1a (continued) Implementation status (BE-2, 2026-11-30)

Deployment-required server items. Details and the environment list are in section 7.1. Migration: none.

- **`hsulab-connect migrate`** (`cmd/hsulab-connect/migrate.go`). Applies the migrations once and exits; idempotent
  (tested twice against the test database); nonzero exit on failure. Session `statement_timeout=0`, `lock_timeout=30s`.
- **`CONNECT_MIGRATE`** defaults to **false**. The local e2e stack sets it to true in `deploy/local/compose.yaml`.
- **PROXY protocol v1 and v2** on the relay's public TCP port (`internal/relay/proxyproto.go`). Read only from
  `HSULAB_RELAY_PROXY_TRUSTED_CIDRS`; refused from any other peer; empty disables. The parsed client address is used for
  admission and logs. Tests in `proxyproto_test.go`.
- **`HSULAB_PORTAL_BRIDGE_URL`** for the bridge calls P1 to P5 (directory, notify, machine events, leases). JWT issuer and
  JWKS stay on `CONNECT_PORTAL_ORIGIN`. Plain http only for `.svc` names.
- **Namespace** for production is `hsulab-production` (decided 2026-11-30).

### 12.1a (continued) Implementation status (S2R, 2026-11-30)

Connect side of the route integration. Migration: none.

- **P5 `machine.services_changed`** (section 6.1, Portal contract). Queued on every accepted policy that changes the
  service set or a `publicRoute` flag, on Connect start (all machines with an accepted policy), and on a Portal
  generation regression. Items are `{name, publicRoute}`.
- **P5 `machine.addresses_changed`** now has producers. (a) A presence batch with new addresses stores the usable IPs in
  `machines.addresses` (the daemon's `addrs`, previously discarded) and queues the event in the same transaction.
  (b) A route newly attached by a Portal snapshot queues one event for its machine.
- **Contract.** The event type and item keys follow Portal's finalized P5 contract (`machine.services_changed`,
  items `{name, publicRoute}`). `machine.addresses_changed` keeps `service`.
- **400 handling.** `invalid_request` is logged at error level, with the code, and dropped (not retried forever).
- **openapi.** `api/openapi.yaml` describes Connect's inbound API. P5 is outbound to Portal, so nothing was added there.
- **Tests.** `internal/machineevents/services_test.go` (strict shape, validation, resync, addresses), `internal/api/services_event_test.go`,
  `internal/directory/services_test.go` (route attach and generation regression),
  `internal/internalfeed/addresses_test.go` (presence addresses).

### 12.1a (continued) Implementation status (protective limits and health, 2026-11-30)

- **Services per machine: 64 at upload.** A policy with more than 64 services is refused with 422 `too_many_services`
  (nothing is stored). This is a protective limit, not a quota. The P5 event keeps its own guard for the same limit.
- **`GET /healthz`** (root path, not under `/api/v1`) on the public listener. Unauthenticated, no database call.
  Answers 200 `{"ok":true}` with `Cache-Control: no-store`. CORS is the same as for every route (the Portal dashboard
  origin only). Documented in `api/openapi.yaml` with a path-level `servers` override.

### 12.1a (continued) Implementation status (deny undo, 2026-11-30)

Migration `00015_deny_undo`. A denial can be taken back by its decider for 10 seconds. The requester's notification
waits in the outbox until that window ends, so an undo never reaches the requester.

- **`POST /api/v1/requests/{id}/deny`** keeps its response and adds `undoUntil` (deny time + 10 s, date-time). The
  request also records `undo_previous_status` (always `PENDING`) and `undo_previous_expires_at` (the original
  `expiresAt`), so the restore is exact.
- **`POST /api/v1/requests/{id}/undo-deny`** (new), for the decider only:
  - inside the window: 200, the request is PENDING with the same `expiresAt`, `undoUntil` null, `decidedAt` and
    `decidedBy` cleared. The notification is removed from the outbox in the same transaction;
  - a repeat by the same decider returns the same PENDING state (idempotent);
  - after the window: 409 `undo_expired`; if the request expired meanwhile: 409 `request_expired`;
  - not denied, or undone by someone else: 409 `request_not_denied`; denied by another user: 403 `not_the_decider`.
- **Requester notification.** `connect.access_decided` with `status: DENIED` is queued in `bridge_outbox` with
  `next_attempt_at = undoUntil` and the ID `connect.access_decided:<requestId>:DENIED`. It is not sent before the
  window ends, and it is never sent if the decision is undone (the row is deleted while unsent: `attempts = 0`
  and not done). A row already claimed cannot be deleted by an undo. Approvals are unchanged (sent at once).
- **Final decision.** A job (every 5 s, `RunDenialFinalizer`) sets `decision_final_at` on denials whose window has
  ended without an undo, and writes audit `request.decision_final`. It is idempotent.
- **Audit.** `request.denied` (with `undoUntil`), `request.deny_undone` (with the restored `expiresAt`), and
  `request.decision_final`.
- **Read model.** `undoUntil` on every AccessRequest while the window is in the future; null otherwise.
- **Note for the dashboard and CLI.** An approver who denied from a push action used its one-time token, so the token
  cannot be used again; undo goes through the signed-in session (`POST .../undo-deny` with the bearer token).
- **Tests.** `internal/api/deny_undo_test.go` (restore with the same `expiresAt`, 403 for the requester, idempotent
  repeat, 409 after the window, the notification sent once after the window, the final decision recorded once),
  `internal/notifybridge/delayed_test.go` (not due before its time; an undo removes only an unsent row).

### 12.1a (continued) Implementation status (first run, 2026-11-30)

Three production issues: the directory leader loop, the requester IP, and the D6 passkey root. Migration: none.

**Directory leader loop (fixed).**
- Cause: Portal answers 409 `poll_in_progress` while another long poll holds the credential. The leader treated 409 as
  the end of its leadership, released the advisory lock and re-acquired it at once, so one replica logged
  "directory leader acquired" every few milliseconds.
- The leader now keeps the session lock. A 409 waits with jitter (3 s plus up to 1.5 s) and polls again. The session is
  pinged every 15 s; a failed ping ends leadership with reason `session_lost`. Errors back off with jitter.
- Logs: `directory leader acquired` once per transition; `directory leader lost` (warn, with reason) once; a failure is
  warned once when its run starts, its repeats are debug, and `directory poll recovered` is info once.
- Test: `internal/directory/leader_test.go` (`TestLeaderDoesNotSpin`: 2 s against a Portal that always says 409 gives at
  most 2 polls and one "acquired" line).

**Steady-state logging (data-retention rule).** Per-event and per-retry lines are now debug or transition-only:
- relay: `feed disconnected` (a clean 25-minute rotation is debug; a real failure is one warn line, then `feed connected
  again` once), `uplink retry scheduled` (one warn per failure run per channel, `uplink recovered` once), `audit` (debug,
  one per session), `carrier idle, closing` (debug).
- connect-api: `token rejected` (debug, per request), `grant notice received, not yet delivered` (debug),
  `lease renewal failed` (transition, `lease renewal recovered` once).
- Shared helper: `internal/logstate` (`Tracker.Fail`/`Recover`), tested in `logstate_test.go`.
- Left as they are: one line per real rejected item (`report item rejected`, `machine event rejected by portal`), and
  `request failed` for 5xx responses. These are rare and are the signal we want.

**Requester IP (`requester_ip`): the code is correct; the value is the gateway.**
- Live config (read-only, 2026-11-30): connect-api has `CONNECT_TRUSTED_PROXY_CIDRS=10.42.0.0/16`. That covers the pod
  network, where Traefik runs (`traefik-6599494976-vcq5s`, 10.42.0.252). The needed value is already in the manifest. No change.
- How connect-api chooses: the TCP peer is trusted only inside `CONNECT_TRUSTED_PROXY_CIDRS`. For a trusted peer it reads
  `X-Forwarded-For` and takes the rightmost entry that is not trusted. A client cannot pick its own address this way. For an
  untrusted peer it uses the peer.
- The hop chain: WAN or LAN client → gateway `10.70.50.254` → apps-wan (`traefik-apps-wan` 10.70.50.101, klipper/kube-proxy)
  → Traefik pod (10.42.0.252) → connect-api ClusterIP → pod.
- Traefik's `apps-wan` entrypoint trusts forwarded headers only from Cloudflare ranges. For every other peer it overwrites
  `X-Forwarded-For` with the TCP peer it saw. So Traefik wrote `10.70.50.254`, meaning the packet arrived from the gateway
  with the gateway's address as its source. The original client address was lost before Traefik (NAT or masquerade on the
  gateway). Connect's trust setting is not the cause, and trusting `.254` would not help.
- Telling a genuine `.254` (LAN client via hairpin NAT) from a WAN client seen through SNAT: connect-api cannot tell them apart,
  because both arrive from the gateway. Make a request from a phone on cellular data and read its `requesterIp` from a
  request record. If it is also `10.70.50.254`, the gateway rewrites WAN sources too (SNAT). If it shows the public address, the
  gateway forwards WAN sources unchanged, and `.254` is the hairpin path of LAN clients only.
- Fix needed (outside this repository, owner: gateway/ingress): stop SNAT for DNAT'd WAN traffic to 10.70.50.101, or send PROXY
  protocol from the gateway to the apps-wan entrypoint and add its address to that entrypoint's `proxyProtocol.trustedIPs`. Only
  then can Connect get the real client. Connect needs no change, and `CONNECT_TRUSTED_PROXY_CIDRS` stays `10.42.0.0/16`.

**D6 passkey root at sign-in.**

One browser step (one Touch ID) creates the passkey root and links the CLI key. The step is one WebAuthn assertion over one
device link. The passkey root is implicit: the root is trusted only through the link that the same passkey signs (PK-1). No
second assertion and no separate root document are needed on this path.

1. The CLI, signed in with its bearer token, sends `POST /api/v1/device-keys/pending` with `{publicKey, noiseKey, label}`
   (`publicKey` is its raw Ed25519 key, `noiseKey` its X25519 key, both base64url). Connect returns `{code, words,
   expiresAt}` (10 minutes). The CLI prints the code and the words.
2. The browser opens `/security/signing/link/<code>`. The page calls `GET /api/v1/device-link-requests/{code}`. While the
   status is `PENDING` the response has `draft: {payload, challenge, chainSeq, prevHash, userId, emptyChain}`. The page checks
   `chainSeq` = 1, `prevHash` = "", `emptyChain` = true, and that `userId` is the signed-in user, then shows the words.
3. The page reads the user's passkeys from Portal (`GET /api/v1/me/passkeys`: `credentialId` and COSE `publicKey`, base64url).
   It picks the passkey, then calls `navigator.credentials.get` once with:
   - `challenge`: the 32 raw bytes of base64url-decode(`draft.challenge`). That is SHA-256 of the JCS bytes below;
   - `rpId`: `portal.hsulab.net`; `allowCredentials`: `[{type: "public-key", id: base64url-decode(credentialId)}]`;
   - `userVerification`: `required` (UP and UV are both checked).
4. Documents: exactly one, the device link `hsulab.device-link/1` with `kind` CLI, `chainSeq` 1 and `prevHash` "", as Connect
   computed it in `draft.payload`. The page does not re-serialize it. It signs the bytes of `draft.payload` decoded.
5. JCS bytes and challenge: `payload` = base64url(JCS(link)), exactly `draft.payload`. The WebAuthn challenge is
   `challenge = base64url(SHA-256(JCS bytes))` = `draft.challenge`. The browser writes that same value into
   `clientDataJSON.challenge`, so the check `challenge == base64url(SHA-256(payload))` holds.
6. The page builds the envelope:
   ```json
   {
     "payload": "<draft.payload>",
     "signatures": [{
       "type": "webauthn",
       "keyId": "sha256:<hex of SHA-256(COSE public key bytes)>",
       "authenticatorData": "<base64url of response.authenticatorData>",
       "clientDataJSON": "<base64url of response.clientDataJSON>",
       "signature": "<base64url of response.signature (DER)>"
     }]
   }
   ```
   `keyId` is `KeyIDFor(COSE)`, the hash of the passkey's COSE key. It is not the credential ID.
7. The page then makes one request: `POST /api/v1/device-keys/pending/{code}/link` with
   ```json
   {"link": <envelope from step 6>, "passkeyRoot": {"credentialId": "<base64url>", "publicKey": "<base64url COSE key>"}}
   ```
   Connect stores the passkey as the chain root (chainSeq 0, kind PASSKEY) and the CLI key at chainSeq 1 in one transaction,
   and queues `connect.chain_created` with `method: "passkey"`. The response is the linked device key.
8. The CLI polls `GET /api/v1/device-link-requests/{code}` until `status` is `LINKED`. The CLI posts nothing on this path.

Alternative, only if the page returns the envelope to the CLI instead of posting it: `POST /api/v1/device-keys` with the same
`{passkeyRoot, link}` body. It is checked the same way (`createPasskeyRootLink`). The two endpoints are not both needed.

What Connect checks, and the errors: the payload must equal the draft byte for byte (`link_mismatch`); exactly one signature
(`signature_count`); the signature's `keyId` must be the passkey (`device_key_kind` and the chain checks); `type` must be
`webauthn`; clientData `type` `webauthn.get`; `challenge` as in step 5; `origin` in the allowed list (`https://portal.hsulab.net`);
`crossOrigin` false; rpIdHash equal to SHA-256(`portal.hsulab.net`); UP and UV set; the signature over
`authenticatorData || SHA-256(clientDataJSON)`. A code is single use (`request_used`, 409); an expired one answers
`request_expired` (410); a passkey-less account is refused (`passkey_not_registered`).

Test: `TestPendingPasskeyRootFlow` (`internal/api/devicekeys_pending_test.go`) runs this exact sequence with a software passkey.
No Connect change was needed for D6.

### 12.1a (continued) Implementation status (chain-root notices, 2026-11-30)

Portal keeps `User.connectChainCreatedAt`, set when it accepts `connect.chain_created`, and uses it to offer a chain-root link at
sign-in. Connect must therefore queue `connect.chain_created` exactly once for every root it creates, and `connect.chain_reset`
when a chain is reset so Portal can clear that timestamp. Migration `00016_bridge_outbox_order`.

**Audit: every path that creates a chain root** (each queues `connect.chain_created` once, keyed `connect.chain_created:<root row ID>`;
a repeat of the same request is refused and queues nothing):

| Path | Root method | Code | Test |
|---|---|---|---|
| `POST /device-keys` with `{passkeyRoot, link}` (D6 token path) | `passkey` | `createPasskeyRootLink` → `storePasskeyRootLink` | `TestChainCreatedOnceForPasskeyRootLink` |
| `POST /device-keys/pending/{code}/link` with `passkeyRoot` (pending page) | `passkey` | `linkPendingDevice` → `storePasskeyRootLink` | `TestChainCreatedOnceForPendingPasskeyLink` |
| `POST /device-keys` with `{chainRoot}` (dashboard root-only document) | `passkey` | `createChainRoot` | `TestChainCreatedOnceForRootDocument` |
| CLI first-use root (no passkey, recent sign-in) | `first_use` | `createDeviceKey` (root branch), now through `recordChainCreated` | `TestChainCreatedOnceForFirstUseRoot` |
| Chain re-created after a reset (`POST /device-keys/reset`) | `first_use` | `resetChain` | `TestChainResetQueuesCreatedAfterResetAndGatesReset` |
| Enrollment approval (`MACHINE` link) | none | Not a root: a MACHINE link needs an active signer in the chain, so it cannot root one | `TestChainCreatedNotQueuedByMachineLinks` |

The reset method is `first_use`: the new root is trusted on first use within the five-minute sign-in window, the same rule as a
first-use root. Portal's `method` enum is `passkey | first_use`, so no new value is needed.

**Ordering (migration 00016 and `ListDueNotifyOutbox`).** Portal applies P3 events in arrival order and P3 carries no timestamp,
so the chain events of one user must arrive in queue order. The outbox is sent in `seq` order (a monotonic identity; events queued
in one transaction used to share `created_at`). In addition, a chain event (`connect.chain_created` or `connect.chain_reset`) waits
while an earlier undone chain event of the same recipient exists, even one in backoff. Nothing is coalesced or sent in parallel. A
reset queues `connect.chain_reset` before `connect.chain_created` of the new root.

**`connect.chain_created`.** Portal's strict schema (`connectChainCreated`, `features/notifications/catalog.ts`; Portal b535840):
exactly `chainRootKeyId`, `deviceLabel`, `method`. `method` is `"passkey"` for the passkey-root paths (D6 token and the pending link)
and `"first_use"` for the CLI first-use root and for a root created after a reset. `deviceLabel` is the label of the device linked at
chainSeq 1 or of the root CLI key. The root-only passkey document (`{chainRoot}`) has no linked device, so its `deviceLabel` is
`"Passkey"` (the passkey's own label), a documented exception to be confirmed with Portal.
```json
{"id":"connect.chain_created:<rootRowId>","topic":"connect.chain_created","recipient":"<userId>",
 "data":{"chainRootKeyId":"sha256:<64 hex>","deviceLabel":"<1-80 chars>","method":"passkey"}}
```
`method` is `passkey` or `first_use`. `chainRootKeyId` is `KeyIDFor` of the root's public key.

**`connect.chain_reset`.** Sent only when `CONNECT_CHAIN_RESET_NOTIFY=true` (default `false`). Portal b535840 finalized it. Exactly one
recipient (the user). Data is exactly `chainRootKeyId` and `reason`:
```json
{"id":"connect.chain_reset:<newRootRowId>","topic":"connect.chain_reset","recipient":"<userId>",
 "data":{"chainRootKeyId":"sha256:<replaced root, 64 hex>" or null,"reason":"reset"}}
```
`chainRootKeyId` is the root that the reset replaced (null when the user had none). `reason` is `"reset"` for a signing-devices reset.
`"emptied"` is in Portal's enum but no path sends it yet: every reset creates a new root in the same transaction. Portal clears
`connectChainCreatedAt` on this event. The flag stays off until Portal is released with the topic; a reset sent before that would be
rejected.

**Config.** `CONNECT_CHAIN_RESET_NOTIFY` (default `false`). The flag only gates `connect.chain_reset`; `connect.chain_created` is
always sent.

**Shape tests.** `TestChainResetQueuesCreatedAfterResetAndGatesReset` asserts the exact members of both topics and that the reset is
queued first. `TestChainEventsStayOrderedPerUser` (in `internal/notifybridge/chain_order_test.go`) asserts the per-user hold.

**Tests.** `internal/api/chain_created_test.go` (one per path, plus the reset with the flag on and off, and the order of reset and
created). The harness gained `newFixtureOpts` for configuration changes.

### 12.1a Implementation status (security review, 2026-12-02)

Decisions from the review of 2026-12-01 (items A to H), implemented in `hsulab-connect-protocol` v0.2.0 and this repo.
Each item names its tests. Breaking changes are not migrated: production has no chains to carry over.

**Revocation binds the canonical head (A).** A revoked device key is now a position, not a length. The revocation item
carries:

- `revokedAtChainSeq` (uint64): the chain length at revocation (unchanged).
- `revokedAtHeadHash` (string, base64url SHA-256): the canonical chain head at that length, which is the hash of the
  stored link at `revokedAtChainSeq - 1` (`policy.LinkHeadHash`). Connect computes it from the stored rows, and the
  feed item and `control.proto` `Revocation.revoked_at_head_hash` (field 6) carry it.

`replayState` (`pkg/policy/chain.go`) applies three rules to a chain proof:

1. A link signed by a revoked key at a length at or above `revokedAtChainSeq` is refused with `signer_revoked`.
2. A link signed by a revoked key below that length is accepted only when the proof replays through the canonical head:
   the chain head must equal `revokedAtHeadHash` when the length equals `revokedAtChainSeq`. The hash chain fixes every
   earlier link, so a fork signed by the key cannot match. Otherwise the proof is refused with `revoked_signer_fork`.
3. A proof that stops before `revokedAtChainSeq` cannot show that its links by the key are canonical, so it is refused
   the same way. Connect and the daemon send the signer's full chain (up to 32 links), which always reaches the position.

Vectors: `testdata/vectors/policy-chain.json` case "revoked key signs a link on a fork of the chain" (expects
`revoked_signer_fork`), and "device linked before its root was revoked stays valid". The head check in the server:
`TestRevokedKeysCarryCanonicalHead` (`internal/api/revocation_head_test.go`).

**Passkey roots must be registered (B).** P1 `users[]` carries `passkeyKeyIds` (string array). Each entry is
`sha256:<lowercase hex SHA-256 of the COSE_Key bytes as stored>`, the same key ID that `passkeyRoot` carries. Every
signing-capable passkey (COSE alg -7 ES256 or -8 EdDSA) is listed, and the list is covered by the P1 signature. An empty
array means no signing passkey. A missing field is an empty list (fail closed). Connect stores the list in
`directory_users.passkey_key_ids` (migration 00017) and checks it on `POST /device-keys` with `passkeyRoot`,
`POST /device-keys` with `chainRoot`, and `POST /device-keys/pending/{code}/link` with `passkeyRoot`. A passkey that is
not listed for the caller gets `422 passkey_not_registered`. Tests: `TestPasskeyRootNeedsRegisteredKey` and the
fixtures in `devicekeys_passkey_test.go`. Devportal serves the list for owner-a.

**Route ownership signal (C).** `machine.services_changed` gains `ownerUserId` (section 6.1).

**Port changes re-announce routes (D).** A newly accepted policy that changes the port of a service (or adds it)
queues `route_attach` with the signed port for every route of that service (`reannounceChangedPorts`). The daemon takes
the port from its signed policy (`svc.Port`), and the relay forwards the port it receives. Test:
`TestPortChangeReannouncesRoutes`.

**Public-route connections are per request (E).** The Traefik listener serves each request on its own: the route header
is resolved per request, keep-alives are off, and a plain request goes to its target as one HTTP/1.1 request on its own
stream with `Connection: close`. An upgrade is spliced on a hijacked connection that never returns to the request loop.
No connection can carry a second request for another route. Test: `TestRouteConnectionNeverReachesAnotherRoute`.

**Protective stream budgets and proof deadline (F).** Besides the machine total (`MAX_STREAMS`, 4,096), one target has a
budget per requester user (256), per requester device (64), and a separate budget for anonymous public-route requests
(256). Refusals are counted as `user_stream_limit`, `device_stream_limit`, `public_stream_limit` (and `stream_limit`
for the total). The relay waits 2 s for the directory proof (`PROOF_TIMEOUT`). These are protective limits, not quotas.
Test: `TestStreamBudgetsAreSeparate`, `TestDeviceBudget`.

**Reset-lock signers belong to the owner (G).** A version signed by the machine key (a local reset) is accepted only when
every new signer is the machine's owner (PERSONAL). On a LAB machine, every signer must be an active administrator, as
the LAB genesis already requires. Otherwise `422 reset_signer_not_owner`, and nothing is stored. The PERSONAL genesis
is the owner by construction (the approver becomes the owner), so it has no separate check. Test:
`TestLocalResetSignersMustBeOwner`.

**Sanitized server errors (H).** A 5xx response carries no detail and no raw error. It carries a `correlationId` (16 hex
characters), and the log line carries the same ID, the stable code and the Go type of the cause. Test:
`TestServerErrorsAreSanitized`.

**Rate limiter eviction (H).** The per-key windows of the limiter are swept at most once a minute. A key with no request
left in its window is removed. Test: `TestLimiterEvictsIdleKeys`.

**Deny by action token (H).** The recipient of a deny token must still be the owner, or an administrator of a LAB machine,
when the token is used. The check reads the recipient's current directory row.

### 12.1a Implementation status (signing UX phase 1, 2026-12-03)

User decisions of 2026-12-03 (workspace `SECURITY-UX-PLAN-2026-12.md`, "Decisions you made"). Phase 1 removes dead ends and
stacked prompts without changing signed documents or the verifier. Migration `00018_pending_passkey_links`.

**A chain started by the CLI can gain a passkey.** `POST /device-keys/pending` takes `kind: "PASSKEY"` with `publicKey`
(the passkey's COSE_Key), `credentialId` and `label`. The passkey must be one of the caller's registered signing passkeys
(`passkeyKeyIds`, else 422 `passkey_not_registered`), the chain must exist (else 409 `chain_empty`: the passkey roots an
empty chain itself) and must not already hold it (409 `device_key_duplicate`). The draft is the usual
`hsulab.device-link/1` at the chain head with `newKey.type: "webauthn"` and no `noiseKey`. Any active chain key signs it,
typically `hsulab device approve <code>`, which refuses a draft whose key kind differs from the request's. On link, the
passkey must still be registered; it is stored as kind PASSKEY with its credential ID. `GET /device-link-requests/{code}`
gains `kind` and `keyId`. Tests: `TestPendingPasskeyLinkApprovedByCLI`, `TestPendingPasskeyLinkRefusals`.

**Open requests by key.** `GET /device-link-requests` lists the caller's open requests (newest first, at most 20) with
`code, kind, label, keyId, words, expiresAt`. The dashboard uses it to continue a CLI sign-in in the same tab: the CLI's
loopback page sends the browser to `/security/signing/link?key=<keyId>` when Portal returned no signed link (the chain
exists), and that page opens the request whose `keyId` is the CLI's key. Test: `TestListPendingLinks`.

**Chain reset with a passkey root.** `POST /device-keys/reset` takes exactly one of `root` (unchanged: a CLI root with
`auth_time` within 5 minutes) and `chainRoot`: a `hsulab.chain-root/1` signed by a registered passkey of the caller, with
`issuedAt` within 5 minutes. The passkey's fresh assertion is the recent check, so no `auth_time` is needed; this is
the rule a first passkey root already follows. The new root is stored as kind PASSKEY in a new generation, and
`connect.chain_created` carries `method: "passkey"`. Test: `TestResetWithPasskeyRoot`. The CLI gains `hsulab device reset`
for the `root` form; the dashboard uses `chainRoot` (one Passkey prompt, no separate re-verification).

**Deferred to phase 2 (needs a verifier change).** "The first signature doubles as the chain root" for documents other
than a device link (an enrollment genesis, a policy) needs `pkg/policy` to trust an implicit passkey root for a
signature that the same passkey makes on the enclosing document. That changes `hsulabd`'s verifier, so it ships with the
phase 2 protocol release (see the design addendum below) instead of here.

### 12.3 Design addendum: login-bound browser signing and approval on another device (signing UX phases 2–3, PROPOSAL, 2026-12-03)

Status: **approved by the user on 2026-12-03 ("照建議做"): Q-S1 to Q-S4 are decided as recommended** (accept the
backdating residual; `device-link/1` is high-risk; number matching for CLI sign-in pushes; push every session
signature). The decisions it implements are binding
(workspace `SECURITY-UX-PLAN-2026-12.md`, "Decisions you made (2026-12-03)"): the sign-in Passkey alone authorizes the
browser to sign for the whole sign-in; high-risk actions more than 10 minutes after that sign-in need one more Passkey or
an approval on another device; approval on another device is the general fallback; a first Passkey binds in 2 prompts;
the trust never passes through Portal. The open points are listed in Q-S1 to Q-S4 at the end.

#### 12.3.1 Keys

| Key | Algorithm | Where | Trusted because |
|---|---|---|---|
| Session key | ECDSA P-256 (WebCrypto, `extractable: false`) | IndexedDB of one browser profile or one installed PWA | a `hsulab.session-key/1` document signed by a Passkey that is an active member of the person's chain |

- `keyId = "sha256:" + hex(SHA-256(point))`, `point` the 65-byte uncompressed key `0x04 ‖ X ‖ Y`.
- The browser makes the key before the sign-in assertion and never exports it. Sign-out deletes it. A PWA and the browser
  it was installed from have separate keys (separate storage), and each is listed as its own signing device.
- A session key is **not a chain member**. It is never a root, never signs `hsulab.session-key/1` or
  `hsulab.chain-root/1`, and no link adds it. Connect never trusts a session key that Portal vouches for: only the
  Passkey's signature makes it a signer, and every verifier (Connect and `hsulabd`) checks that signature itself.

#### 12.3.2 Document `hsulab.session-key/1`

```
{ type: "hsulab.session-key/1",
  publicKey: "<base64url, 65 bytes>", keyId: "sha256:…",
  label: "<1–80, as for device links>",            // 「Safari · MacBook」, 「HsuLab App · iPhone」
  nonce: "<base64url, Portal's sign-in challenge>",
  issuedAt: "YYYY-MM-DDTHH:MM:SSZ",                // the sign-in time ("authAt")
  expiresAt: "YYYY-MM-DDTHH:MM:SSZ" }              // at most issuedAt + 30 days
```

- There is no `userId`: a discoverable sign-in does not know the account before the assertion. The chain proof (12.3.4)
  binds the account, and the Passkey belongs to one account (`passkeyKeyIds`).
- **Sign-in.** Portal issues `nonce` (single use, 2 minutes, as today's challenge). The browser builds the document, and
  the WebAuthn challenge is `base64url(SHA-256(JCS(document)))`, exactly as for any signed document (§3.3, UV required).
  Portal checks: `nonce` is its own and unused, `issuedAt` within 2 minutes of its clock, `expiresAt` not after
  `issuedAt + 30 days` nor after the session's end, then the assertion as today with that expected challenge. Portal
  stores nothing new and forwards nothing: the browser keeps `{payload, signatures: [webauthn]}` and registers it with
  Connect itself (12.3.5). A browser without WebCrypto P-256 or IndexedDB signs in as today (challenge = nonce) and has
  no session key.
- **Re-bind.** 確認是你本人 with a Passkey uses the same form with a fresh nonce: one assertion renews Portal's
  `verifiedAt` and issues a new `session-key/1` for the same key with a new `issuedAt`. It is how a high-risk action after
  10 minutes is unlocked (12.3.3). The previous document is superseded on Connect.

#### 12.3.3 Signatures and the high-risk rule

- New signature type `{"type": "p256", "keyId": "sha256:…", "signature": "<base64url, 64 bytes r‖s>"}`: ECDSA P-256 with
  SHA-256 over the payload bytes (WebCrypto's IEEE P1363 form). Verifiers accept high-S and low-S (signatures are never
  used as identifiers).
- **High-risk documents**, decided by the verifier from the document and, for a policy, the previous accepted version:
  1. `machine-policy/1` that adds or widens SSH: a grant gains SSH or SSH accounts, `ssh.accountMap` or
     `adminsAllowed.sshAccounts` gains an account, `ssh.enabled` or `ssh.sharedServer.enabled` turns on, or
     `sharedServer.groups` grows;
  2. `machine-policy/1` that adds a signer or turns on `adminsAllowed.tunnel` (granting admin);
  3. `device-link/1` (any key joining the chain; see Q-S2);
  4. `join-token/1` (lab administration).
- A `p256` signature counts for a high-risk document only when `delegation.issuedAt − 5 min ≤ document.issuedAt ≤
  delegation.issuedAt + 10 min`. Otherwise the verifier answers `session_key_stale`, and the dashboard asks for one more
  Passkey (a re-bind) or an approval on another device. Lower-risk documents (sharing without SSH, services, removals,
  revocations, a lower-risk policy) are accepted for the whole life of the delegation.
- **Backdating.** `issuedAt` is written by the signer, so two more checks bound it: Connect refuses any upload signed only
  by session keys whose `issuedAt` is more than 5 minutes old or more than 30 seconds ahead of its clock (`issued_at_not_recent`, 2026-12-08), and `hsulabd`
  refuses a session-signed high-risk policy whose `issuedAt` is earlier than the previous accepted version's. Residual
  risk: someone who holds a stolen session key **and** controls Connect could date a high-risk change into the first 10
  minutes of that sign-in (no earlier than the machine's last policy). See Q-S1.
- `MachineState` keeps `PrevIssuedAt` and the previous version's SSH and signer summary for these checks.

#### 12.3.4 Chain proofs with a delegation

- `ChainProof` gains `delegation` (optional): the `session-key/1` envelope. `trustedChainKeys` replays `links` as today
  and, when the root is pinned and `delegation` is present, trusts the session key for this envelope only if: the
  delegation is signed (WebAuthn, UP and UV) by a PASSKEY that is an active member of this proven chain and not revoked;
  `now < expiresAt` and `issuedAt ≤ now + 5 min` on the verifier's clock; the session key is not in `revokedDeviceKeyIds`.
  The trusted key carries its `issuedAt` for 12.3.3. Limits: still 8 proofs, 32 links; one delegation per proof.
- **The first signature doubles as the root** (decision 4, and the item deferred from phase 1): a proof whose links are
  only an implicit passkey root (pending, PK-1) trusts that root key when the same Passkey signs the proof's
  `delegation` or the envelope itself. This is the D6 rule ("the root is trusted through the document the same Passkey
  signs") extended from device links to any document. Connect stores the implicit root when it first accepts such a proof
  for a registered Passkey of an empty chain (`passkeyKeyIds`), and queues `connect.chain_created` (`method: "passkey"`).
- Vectors: `testdata/vectors/session-key.json` (valid delegation, expired, revoked key, delegation by a CLI key, by a
  passkey of another chain, by an unlinked passkey, high-risk inside and outside 10 minutes, backdated against
  `PrevIssuedAt`, pending root completed by its own delegation, pending root with another signer).

#### 12.3.5 Connect

- `POST /session-keys {delegation}`: verifies the document and the Passkey's signature, requires that Passkey to be an
  active chain member of the caller (or, on an empty chain, a registered Passkey of the caller: the delegation then roots
  the chain, 12.3.4), `issuedAt` within 5 minutes, and stores `{keyId, publicKey, label, sid, issuedAt, expiresAt,
  passkeyKeyId}` with the JWT's `sid`. A re-bind for the same `keyId` replaces the stored delegation.
- `GET /device-keys` lists session keys as `kind: "SESSION"` (with `label`, `lastUsedAt`, `expiresAt`), outside the
  chain order; `POST /device-keys/{id}/revoke` revokes one. A session key is also revoked when its `sid` is in
  `directory_revoked_sessions` (sign-out, 「登出全部」, admin), when its Passkey leaves the chain, or at `expiresAt`.
  Revocations go out on the existing feed (`revokedDeviceKeyIds`, position at the chain length at revocation; 12.1a A
  applies unchanged).
- Draft responses (`GET /machines/{id}/policy/draft`, pending links, enrollment previews) gain the delegation in their
  `chains` when the caller's browser registered one, so the client attaches it without assembling proofs.
- A document signed by a session key is accepted only from a token whose `sid` is the key's `sid`.
- Every accepted document signed by a session key queues P3 `connect.session_signed` `{deviceLabel, documentKind,
  machineName?, highRisk}` to the signer: decision 1, "every signature still notifies". Portal shows it in the
  notification centre and pushes it to the person's other devices (topic 安全, cannot be switched off, like
  `chain_created`).
- `hsulabd` needs protocol v0.3.0 for `p256` and delegations. The machine view carries `daemonVersion`; for an older
  daemon the dashboard signs with a Passkey as today.

#### 12.3.6 Approval on another device (phase 3)

- `POST /signing-requests {payload, kind, machineId?}` (browser, JWT): Connect stores the canonical payload, the
  requesting `sid` and its device label, for 5 minutes, at most 3 open per person, and queues P3
  `connect.signing_request` `{requestId, deviceLabel, documentKind, machineName?}`. Portal pushes it to the person's
  other signed-in devices and PWAs (not to the requesting session), and `hsulab approve` lists the open requests.
- The approving device opens `/connect/approve/<id>` (a ceremony screen) and renders the summary **from the payload
  bytes** with the same code that renders its own reviews, with the requesting device and time. One tap 「核准」 signs with
  that device's own signer under the usual rules: its session key (12.3.3), a Passkey, or the CLI key. It posts
  `{signature, chains}` to `POST /signing-requests/{id}/signature`. 「拒絕」 closes the request. Connect never signs: it
  stores the signature, and the requesting page builds the envelope and uploads it as for any signature, so machines
  verify it as usual.
- **CLI sign-in from a signed-in app.** `hsulab auth login --device` may send `login_hint` (the account it last signed in
  to, or one the person types). Portal then pushes 「要讓 hsulab 在「<host>」登入？」 to that account's signed-in devices,
  with two digits that the terminal shows; the person picks the matching number and taps 核准 (number matching, because
  anyone can type a user name). Approval completes the device grant as on `/device`, so an iOS PWA user never signs in
  again in Safari. The same screen offers to add the computer's key (D6) and signs it with the session key within the
  rules of 12.3.3.

#### 12.3.7 Prompt counts (Passkey prompts; a tap on 「簽署」 or 「核准」 is not a prompt)

| Flow | Before (2026-12-02) | After phase 1 | After phases 2–3 |
|---|---|---|---|
| Sign in with a Passkey | 1 | 1 | 1 (also authorizes this browser) |
| Share a machine / change services (signed in < 30 days) | 1 | 1 | 0 |
| Grant SSH or admin, within 10 min of sign-in | 1 | 1 | 0 |
| Grant SSH or admin, later | 1 | 1 | 1 (re-bind, or approve on another device) |
| First action with a Passkey and no chain (ChainBootstrap) | 2 | 2 | 0 (the sign-in roots the chain) |
| First action, no Passkey yet (bind) | 3–4 | 3 | 2 (create + one signature that roots and binds) |
| Add a second Passkey | 2 | 2 | 1 (create; the session key signs its link within 10 min) |
| NAS password with encrypted copy | 2 | 1 | 1 |
| Chain reset | 1 + re-check + CLI step | 1 | 1 |
| Second computer CLI login | 1 + a second page | 1, same tab | 0 within 10 min of sign-in, else 1 |
| CLI chain started with no Passkey, add a Passkey | impossible | create + `hsulab device approve` | same |
| No Passkey on this device (e.g. a lab PC) | dead end | dead end | 0 here, 1 tap on another device |
| iOS PWA: approve a CLI sign-in | sign in again in Safari | same | 1 tap in the app |

#### 12.3.8 Questions for the user

- **Q-S1. Backdating residual.** Accept the residual of 12.3.3 (stolen session key plus control of Connect), or also make
  `hsulabd` refuse a session-signed high-risk change whose `issuedAt` is more than 10 minutes behind its own clock (an
  offline machine then needs the owner to sign again with a Passkey when it comes back)? Recommendation: accept; the
  stricter rule turns every offline machine into a pending re-sign.
- **Q-S2. Adding a device is high-risk.** A stolen session key could add a permanent CLI key. Treat `device-link/1` as
  high-risk (10 minutes, then a Passkey)? Recommendation: yes.
- **Q-S3. Number matching for CLI sign-in pushes.** Two digits shown in the terminal and picked on the phone.
  Recommendation: yes; without it anyone who knows a user name can send approval prompts.
- **Q-S4. Notifications per signature.** Decision 1 says every signature notifies. Push every one to the person's other
  devices, or push only high-risk ones and list the rest in the notification centre? Recommendation: push every one for
  now, as decided; revisit after a month of use.

#### 12.3.9 Implementation notes (2026-12-03)

- **Session keys never sign chain links** (stricter than Q-S2). Chain links are permanent and every verifier replays
  them for years; a delegation expires after 30 days, so a link signed through one could not be replayed later.
  Adding a computer or a Passkey therefore always needs a chain key: a Passkey prompt, a CLI device, or an approval
  on another device whose signer is a chain key. In 12.3.7, "Add a second Passkey" stays 2 (create, then the
  existing Passkey signs) and "Second computer CLI login" stays 1. Pinning Portal's SSH keys
  (`hsulab.portal-key-pin/1`) is high-risk like an SSH grant.
- Protocol module (hsulab-connect-protocol, branch `signing-ux-p2`): `KeyTypeP256`, `SessionKeyDoc`,
  `ChainProof.Delegation`, `Verifier.Now`, `MachineState.Previous`, `HighRisk`, `CheckHighRisk`, codes
  `session_key_invalid`, `session_key_expired`, `session_key_stale`, `issued_before_previous`. Vectors
  `session-key.json`. Until v0.3.0 is tagged, Connect and the CLI use a local `replace`.
- **Connect API (contract for the dashboard, Portal and the CLI):**
  - `POST /session-keys {delegation}` → 201 `{id, keyId, label, issuedAt, expiresAt}`. 422 `session_key_invalid`,
    `session_key_expired`, `passkey_not_in_chain` (the delegating Passkey is not an active chain member and the
    chain is not empty), `passkey_not_registered`, `issued_at_not_recent` (issuedAt more than 5 minutes from the
    clock). On an empty chain of an account whose registered Passkey signed, the implicit root is stored with it
    (`connect.chain_created`, method `passkey`). A second delegation for the same `keyId` and caller replaces the
    first (a re-bind). The JWT's `sid` is stored with the key.
  - `GET /device-keys` gains `sessionKeys: [{id, keyId, label, issuedAt, expiresAt, lastUsedAt, current}]`
    (`current`: registered by this token's `sid`); chain `items` are unchanged.
  - `POST /session-keys/{id}/revoke` → 200. Revocation also follows `directory_revoked_sessions` (the `sid`),
    removal of the delegating Passkey from the chain, and expiry; all go out on the revocation feed.
  - Uploads: an envelope with a `p256` signature is accepted only when the key is registered to the caller, not
    revoked, registered under the token's `sid` (`session_key_other_session` otherwise), and the document's
    `issuedAt` is within 5 minutes of the clock (`issued_at_not_recent`). The client adds its own `delegation`
    to the proof of its chain; drafts are unchanged.
  - Every accepted envelope with a session signature queues `connect.session_signed`
    `{deviceLabel, documentKind, machineName?, highRisk}` to the signer.
  - Phase 3: `POST /signing-requests {payload, documentKind, machineId?}` → 201 `{id, expiresAt}` (5 minutes, at
    most 3 open per person, payload canonical JCS ≤ 64 KiB); `GET /signing-requests` (the caller's open requests,
    for other devices and `hsulab approve`); `GET /signing-requests/{id}` → `{id, payload, documentKind,
    machineName?, deviceLabel, createdAt, expiresAt, status: PENDING|SIGNED|DENIED|EXPIRED, signature?, chains?}`;
    `POST /signing-requests/{id}/signature {signature, chains}` (from another session than the requester's;
    the signature must verify over the payload against the caller's own chain or session key, else 422);
    `POST /signing-requests/{id}/deny`. Queues `connect.signing_request` `{requestId, deviceLabel,
    documentKind, machineName?}`, excluding the requesting `sid` from push.

#### 12.3.10 Implementation status (Connect, signing UX phases 2–3, 2026-12-03)

Migration `00019_session_keys_signing_requests` (tables `session_keys`, `signing_requests`). `go.mod` replaces the protocol
module with `../protocol-signing-p2` until v0.3.0 is tagged. `currentState` sets `MachineState.Previous` (the current
version), and the verifier's `Now` is Connect's clock. The routes of 12.3.9 are implemented as written, with these
clarifications and deviations:

- **`POST /session-keys` on an empty chain also takes `passkeyRoot {credentialId, publicKey}`** (as `POST /device-keys`
  does). Connect mirrors only Portal's passkey key IDs, and the implicit root it stores needs the COSE_Key and the
  credential ID. Without it: 422 `passkey_root_required`; a `passkeyRoot` that is not the delegating Passkey: 422
  `session_key_invalid`. A chain that holds only an implicit root accepts later delegations by that root Passkey.
  More codes: 409 `session_key_revoked` (a revoked key cannot be registered again; machines keep it revoked), 422
  `session_required` (a token without `sid`).
- **Upload codes.** A `p256` key that is not a live key of the caller: 422 `session_key_unknown` (revoked keys too);
  past `expiresAt`: 422 `session_key_expired`. The verifier's `session_key_stale`, `issued_before_previous`,
  `session_key_invalid` are 422 like every other rule code. The checks apply to policy uploads, request approvals,
  account removals and Portal key pins. Join tokens, enrollment approvals, machine links and device links refuse a
  session signature through their own rules (they need a chain key).
- **Approved signatures from another session.** A `p256` signature by a key of another `sid` is accepted only when it
  is the stored signature of a `SIGNED` signing request of the same person, for the same payload, created by the
  uploading `sid`. Without this, phase 3 with a session key on the approving device could never be uploaded.
- **Signing requests.** `payload` is base64url of canonical JCS; `documentKind` must equal the payload's `type`
  (422 `document_kind_mismatch`, `payload_not_canonical`, `payload_too_large`). Limits: 409 `signing_requests_limit`
  (3 open), 20 creations per minute per person (429). `machineId` must be visible to the caller (404 otherwise).
  Answers: 409 `same_session`, `request_expired`, `request_not_pending`; a signature that does not verify against
  the caller's own chain (pinned at its current root, with its revoked chain and session keys): 422 with the
  verifier's code; a `p256` signature must be by a key registered under the approving token's `sid`. Deny is open
  to any session of the person (the requester's included, as a cancel). Responses add `machineId` and `current`.
- **Notifications.** `connect.session_signed` id `connect.session_signed:<hash of the payload>`, data exactly
  `{deviceLabel, documentKind, machineName?, highRisk}` (`documentKind` is the document `type`).
  `connect.signing_request` id `connect.signing_request:<requestId>`, data `{requestId, deviceLabel, documentKind,
  machineName?, excludeSid}`: **`excludeSid` is an addition** so Portal can skip the requesting session. Portal must
  accept both topics (and `excludeSid`) before this ships: a 400 from P3 drops the whole batch.
- **Revocations.** Every session-key revocation is a `revocationKind: "device_key"` feed item at the end of the
  owner's live chain (`revokedAtChainSeq` = chain length, `revokedAtHeadHash` = head), so relays and daemons need no
  new item kind. Reasons stored: `user`, `signed_out` (applied when a directory snapshot lists the `sid` in
  `revokedSessions`), `passkey_removed` (`revokeKeyTx` of a PASSKEY, which also covers a chain reset). Retention
  deletes session keys 30 days after expiry and signing requests 30 days after creation.
- **Known gap (protocol).** A chain that holds only the implicit root stored by a first registration cannot sign an
  enrollment approval yet: `AcceptApproval` replays proofs without pending roots, so the first machine of such an
  account fails with `passkey_root_unlinked` until a link completes the chain. Needs a protocol follow-up (allow the
  pending root when the same Passkey signs the bundle) before the 0-prompt ChainBootstrap of 12.3.7 covers enrollment.
- Tests: `internal/api/session_keys_test.go` (`TestSessionKeyRegistration`, `TestSessionSignedUploads`,
  `TestSessionKeysFollowSignOut`, `TestSigningRequestFlow`).

#### 12.3.11 Implementation status (2026-12-03, branches `signing-ux-p2`, not released)

- Protocol module `signing-ux-p2`: 558681b (session keys, delegations, high-risk rule, vectors), a follow-up that keeps
  the genesis as `MachineState.Previous`, and eacb4d3: **an enrollment bundle signed by an implicit passkey root's own Passkey
  completes the root**, so the first machine of a chain the sign-in rooted can be enrolled (the gap 12.3.10 reported).
- Connect: c887c0f (this section's contract, with the deviations in 12.3.10). CLI: 35c7509 (`hsulab approve`,
  `auth login --device --user`, hsulabd re-verifies a stored version as of its own `issuedAt`, so an expired
  delegation never unloads a policy it signed). Portal: 917c37d (API), 484688b + c1a575b + e7b7163 (dashboard).
- Signer choice in the dashboard: this browser's key when Connect has its delegation and the document allows it
  (policies, account removals, Portal key pins; high-risk only within 10 minutes), else a Passkey signs that
  document directly (one prompt; the re-bind form is used by 建立簽名鏈), else 「用其他裝置核准」.
- Before release: tag protocol v0.3.0 and drop the local `replace` in Connect and the CLI; release hsulabd before the
  dashboard turns session signing on for a machine (older daemons refuse `p256`); Portal must accept the new P3 topics
  before Connect sends them (a refused batch is retried as a whole).

Passkey prompts per flow (a tap on 「簽署」「核准」 is not a prompt):

| Flow | Before (2026-12-02) | Now |
|---|---|---|
| Sign in with a Passkey | 1 | 1, and it authorizes this browser |
| Share a machine, change services, remove an account (signed in < 30 days) | 1 | 0 |
| Grant SSH or admin, within 10 minutes of the sign-in | 1 | 0 |
| Grant SSH or admin, later | 1 | 1 (or one tap on another device) |
| Account with a Passkey but no chain, first action | 2 | 1 (roots the chain and authorizes the browser), then 0 |
| No Passkey yet, first action | 3–4 | 2 (create, then the one above) |
| Enroll the first machine | 2 | 1 (an enrollment bundle is a chain entry: a Passkey signs it) |
| Add a second Passkey | 2 | 2 (a chain link always needs a chain key) |
| NAS password with its encrypted copy | 2 | 1 |
| Chain reset | 1 + re-check + a CLI step | 1 |
| Second computer CLI login | 1 + a second page | 1, in the same tab |
| CLI-started chain gains a Passkey | impossible | create + `hsulab device approve` |
| This device has no Passkey | dead end | 0 here, one tap on another device |
| iOS app approves a CLI sign-in | sign in again in Safari | pick the matching number in the app |

### 12.4 Automation test accounts (decided 2026-12-04)

Approved by the main session with Portal and the CLI (workspace contract "Automation test account"). An automation
account signs in to Portal with an Ed25519 key instead of a Passkey and uses the CLI like a person. Migration
`00020_directory_automation`.

**P1.** `users[].automation: boolean`. Portal always sends it; a missing field is `false`. Connect stores it in
`directory_users.automation`. Automation accounts never have passkeys (`hasPasskey: false`, `passkeyKeyIds: []`), so
their chain starts with the CLI's first-use root.

**P3 `connect.automation_signed`.** Every accepted upload that stores a document signed by a live chain key (any key in
`user_device_keys`, MACHINE links included; never a session key) of an automation account queues one event in the
transaction that stores it: id `connect.automation_signed:<HashBase64URL(payload)>`, recipient the signing account,
data `{documentKind (≤ 80), deviceLabel (≤ 80, the signing key's label), machineName? (≤ 120)}`. It covers device links
and roots (`POST /device-keys`, the pending link, chain resets), enrollment approvals, MACHINE links, policy versions
(uploads and request approvals, which carry the grants), join tokens, account removals and Portal key pins. The event
goes to the first automation signer in signature order; the payload hash makes a repeated upload queue nothing new.
Session-key delegations and signing-request signatures are not covered: an automation account has no Passkey and no
browser sign-in, and the upload that carries a collected signature is reported when it is stored. Portal audits each
event and notifies administrators at most once an hour per account. Test: `TestAutomationSignedNotice`.

**Revocation (D2).** When a user whose stored row has `automation = true` is not ACTIVE in a new snapshot (DISABLED, or
missing from it), Connect revokes every live key of that user's chain, MACHINE links included, in the snapshot's
transaction. It uses the chain-reset core (`devicechain.RevokeChain`, shared with `POST /device-keys/reset`) without a
new root: each key gets the `device_key` revocation and the `user_chain` item, its bound grants and the grants it
introduced end, and an audit row `device_chain.revoked` (`reason: automation_inactive`) is written. `lost` is false. No
`connect.chain_reset` is queued; Portal audits the account change itself. A later snapshot finds no live key and does
nothing. Test: `TestAutomationLeavingActiveRevokesChain`.


**Reset with a key of the chain (2026-12-06).** `user_device_keys.credential_id` was unique across every row, revoked
ones included, so `POST /device-keys/reset` with a Passkey that had been in the chain failed with a 500. Migration
00021 makes it unique among live keys only (`user_device_keys_live_credential_key`) and adds `carried_over`.

- A reset whose new root is a live key of the chain being reset carries that key into the new generation: its old
  row is closed with `carried_over = true`, without a `device_key` revocation, so relays and daemons keep trusting
  it, and its grants stay. Every other key is revoked as before.
- A key that was revoked before (announced on the global feed, which relays and daemons key by key ID) can never
  root or join a chain again: reset answers 409 `root_key_revoked`, a new link 409 `device_key_revoked`. Reusing it
  would only move the refusal to the daemon (`signer_revoked` or `revoked_signer_fork`). Generation-scoped
  revocations would lift this and need a verifier change.
- Remaining unique violations on chain inserts answer 409 `device_key_duplicate`, never 500.

Tests: `TestResetWithTheSamePasskeyCarriesIt`, `TestResetRefusesAPasskeyRevokedBefore`, `TestResetWithTheSameCLIKey`.

### 12.5 SSH first run (2026-12-06, branch `ssh-first-run`, not released)

- **`GET /machines/{id}/ssh-host-keys` before the machine reported keys** answers 404 with code
  `host_keys_not_reported` (it was the generic `not_found`). An unknown or hidden machine stays `not_found`.
  `hsulab connect ssh` uses the code to say what to turn on (sshd, macOS Remote Login) instead of a raw 404.
- hsulabd re-reads its host keys every minute and reports them when the set changes, so a machine whose
  sshd is turned on after the daemon started publishes them without a restart (CLI change).
- **Same-name default (同名帳號).** A person with SSH access whom the signed `ssh.accountMap` names nowhere
  logs in as the local account with their Portal username
  (`policy.DefaultSSHAccount` in hsulab-connect-protocol). An accountMap entry for the person replaces the default.
  Names that are not portable POSIX account names, start with `_`, or are reserved (`root`, `daemon`, `nobody`, ...)
  never map by default, and the daemon also refuses system accounts in its principals index (Linux uid < 1000; macOS
  uid < 500 or a leading `_`). A grant's `sshAccounts`, when it names any, still narrow the default. The default is
  not a widening: it needs the same SSH permission, the same signed policy (`ssh.enabled`, `ssh.portalCert`), and
  never creates an account: shared-server account confirmations use the explicit accountMap only.
  `POST /ssh/certificates` puts the default in `principals`.
- **`SshdStatus` (Envelope field 18, daemon → relay).** `listening` (sshd accepts on 127.0.0.1:22), `host_keys`
  (host key files exist), and `accounts[]` = `{username, exists, system}` for the names the policy and the
  same-name default would map, never the full passwd. The daemon checks every minute and sends only on change
  (and once per session). The relay forwards it as report `sshd_status`; connect-api stores it in
  `machines.sshd_status` / `sshd_status_at`.
- **MachineDetail** gains two fields, also in limited views for callers with SSH:
  - `sshLogin: {accounts: string[], sameNameDefault: bool} | null`: the principals the caller's certificate would
    carry; null without SSH access. Empty `accounts` is what `no_principals` (422) means.
  - `sshd: {listening, hostKeys, accounts: [{username, exists, system}], reportedAt} | null`: null before the first
    report. Owners and administrators see every account; others only their own `sshLogin.accounts`. `exists: false`
    shows as 「本機沒有這個帳號」.
  `hsulab connect ssh` uses both to explain a refusal before connecting.
- **Login accounts (2026-12-08, branch `login-accounts`, not released).** `SshdStatus` gains `login_accounts`
  (usernames only, sorted, at most 200) and `login_accounts_reported`. hsulabd lists the ordinary login accounts:
  UID from `UID_MIN` (`/etc/login.defs`, default 1000; macOS 500) below 60000, a shell other than nologin or false,
  and a name that passes the same-name rule (portable, not `_`-prefixed, not reserved). An unreadable account
  database reports nothing (`login_accounts_reported` false). Connect stores the list in `machines.sshd_status`
  and shows it as `sshd.loginAccounts` (string[] or null) only to the owner, a signer of the machine's policy, and
  administrators of a lab machine. Everyone else, and a daemon that reports no list, gets null. The list is a
  convenience for choosing an account in Portal; the signed policy and hsulabd's refusal of system accounts still
  decide every login. Tests: `internal/daemon/sysaccount/login_test.go`, `internal/api/login_accounts_test.go`.

### 12.6 services_changed without the per-machine interval (2026-12-07, branch `services-now`, not released)

- **Problem.** All P5 events shared the per-machine 60 s interval. `hsulab expose --via connect`, Ctrl-C, and expose
  again sent the removal at once but held the new set up to 60 s, so the CLI waited for Portal to learn the service.
- **Decision (owner approved 2026-12-07).** `machine.services_changed` is exempt from the per-machine interval and
  the 1 s pace of the other events. It is full state and idempotent, Portal ignores versions older than it stores,
  and it keeps its own 1000/min budget. `machine.addresses_changed`, `machine.removed` and `service.removed` keep
  ≤ 1 per machine per 60 s and 60/min, and a services_changed send does not start a machine's interval.
- **Coalescing.** `EnqueueServicesChanged` deletes pending copies with `policyVersion` ≤ the new one and queues
  nothing when a newer copy is pending, in the policy upload's transaction. The insert wakes the sender on commit
  (`connect_wake_outbox`). The sender marks a copy done without sending it when a newer one for the machine is due.
- **Latency.** Normal case: the Flush woken by the commit sends it (measured 2–18 ms from queueing to Portal in
  `TestServicesChangedLatency`, local database). A resync drains one machine per Flush, about 50 ms apart.
- **Tests.** `internal/machineevents/services_now_test.go`, `internal/machineevents/services_budget_test.go`.

### 12.7 Lab machines belong to the lab (2026-12-08, owner approved, not released)

- **Decision (owner, 2026-12-08).** Shared lab and infrastructure machines (first: PVE, PBS, K3s control plane) must
  not be owned by, or act as, a person. They belong to the lab, are run by the current administrators, and stay
  when people change. Administrators reach them over Connect SSH and log in as root with a Portal certificate. The
  administrator list is Portal's and follows it live.
- **Owner.** `ownerUserId` of a LAB machine stays in genesis (it is signed and fixed) but means "enrolled by" only.
  Connect gives it no owner rights (`isOwner` is false for LAB): no implicit permissions, no `owner` access-view
  entry, no request approval or policy upload unless the person is a current administrator.
- **Acting as nobody.** `machine_key` feed items of a LAB machine carry `ownerUserId: ""`. The relay then gives the
  daemon no access view and refuses its outbound streams (`no_requester`), so root on a lab machine cannot use the
  enroller's MACHINE link to reach that person's other machines.
- **Administrators.** `adminsAllowed` is the lever, signed once by an administrator (`hsulab connect machine admins
  <machine> --ssh root`, which also turns on `ssh.enabled` and `ssh.portalCert`).
  - `POST /ssh/certificates`: a current administrator on a LAB machine gets `adminsAllowed.sshAccounts` under key ID
    `<user>:admin:<device>`.
  - MachineDetail: `grantId` is `"admin"`, and `sshLogin` lists those accounts. The list and detail `permissions` also show `SSH` to such an administrator (display only, so clients that gate on it, CLI v0.1.23, can log in); decisions never read it.
  - Access views: every current administrator gets an `admin` entry per LAB machine whose policy allows admins.
    Directory snapshots recompute the views of everyone who was or is an administrator.
- **hsulabd.**
  - The principals index lists the current administrators from the verified directory snapshot under `admin`,
    with `validBefore` = snapshot time + 5 min (`CacheTTL`). It is rebuilt on every directory refresh, so a
    removed administrator loses certificate logins at the next refresh, and in any case once the snapshot goes stale.
  - On a LAB machine, a pinned signer is treated as owner (`Requester.Owner`, index owner entries) only while the
    directory lists them as an administrator.
- **Signers.**
  - A LAB genesis pins every current administrator chain (12.1a). Method B (`hsulab connect machine add --kind LAB --ssh`)
    now reads that set from the `signers` field of the `createEnrollment` response and shows the names.
  - A new administrator is not a signer until an existing signer signs a policy that adds them. Root access does
    not need that: it follows the directory.
  - A former administrator's chain stays pinned but has no effect: Connect takes policy uploads only from current
    administrators on LAB, and hsulabd ignores the chain for owner rights.
- **Trust note.** Root follows Portal's signed directory admin flag, not a machine signer's signature. Whoever can
  make Portal sign `admin: true` for a person gives them root on every lab machine whose policy allows admins. The
  owner accepted this for automatic sync. Reductions stay server-side and instant (`disable_admins`).
- **Tests.**
  - Connect: `internal/api/lab_admin_test.go`.
  - hsulab-cli: `internal/daemon/sshd/lab_test.go` and `internal/cmd/machinecmd/labsigners_test.go`.

### 12.8 Web terminal: browser SSH, end to end (2026-12-08, owner approved, DESIGN)

**Decision (owner, 2026-12-08).**
- Portal gets a web terminal: SSH to a Connect machine from the browser, on phone and desktop (with a pop-out
  window).
- It is end to end. The browser holds its own non-extractable WebCrypto keys and runs Noise and SSH itself, so
  Portal, Connect and the relay never see plaintext and cannot connect on the user's behalf.
- Opening a terminal needs a Passkey when the last verification is more than 10 minutes old (the 12.3 high-risk
  rule).
- The page is on the Portal origin with a strict CSP enforced on the terminal document.
- **SSH only.** Browser service forwarding was declined: a forwarded web app on the Portal origin could read the
  signing state, and Service Workers cannot carry WebSocket. Services keep app routes and CLI forwards.
- This amends Q4 ("browsers do not open data streams") for SSH streams only.

**Terminal key (`hsulab.terminal-key/1`).**
- The document has exactly these members: `type`, `userId`, `machineId`, `publicKey`, `keyId`, `noiseKey`,
  `noiseKeyId`, `label`, `nonce`, `issuedAt`, `expiresAt`.
- `publicKey` is a raw Ed25519 key (32 bytes, base64url) and `keyId` = `KeyIDFor(publicKey)`. `noiseKey` is a raw
  X25519 key and `noiseKeyId` its key ID. `label` follows the device-link rule. `nonce` is 16–64 bytes.
- The browser generates both keys with WebCrypto as non-extractable keys and keeps them in memory only, never in
  IndexedDB. Closing the tab ends them.
- Exactly one signature, from one of:
  - a Passkey of the user's chain (`webauthn`); or
  - a session key (12.3) whose delegation `issuedAt` is no more than `HighRiskWindow` (10 min) before this
    document's `issuedAt`. In that case the delegation envelope travels with the proof.
- Lifetime: `expiresAt − issuedAt ≤ 8 h`.
- New streams only while `now < issuedAt + 10 min` (the open window). A stream opened in the window stays up until
  `expiresAt` or revocation; hsulabd closes it then. Reconnecting after the open window needs a new key, so a new
  verification.
- The key opens SSH to `machineId` only (one key per terminal), never FORWARD, UDP or routes.
- It is not a chain member. It adds no link and never signs links, policies or other delegations.

**Registration and revocation (connect-api).**
- `POST /terminal-keys {envelope}` (bearer JWT). For a session-key signature Connect uses the delegation it stored
  for that key, which must belong to this sign-in (`session_key_other_session`):
  - Verifies the document against the caller's chain: the Passkey is an active chain member, or a session key
    delegated by one within the window.
  - Checks that `userId` is the caller and that `machineId` is a machine where the caller may SSH (the same rule as
    `POST /ssh/certificates`).
  - Binds the key to the JWT `sid`, stores it, and appends feed item `terminal_key` `{keyId, userId, machineId,
    publicKey, noiseKey, openUntil, expiresAt}`.
  - Limit: 600 per user per hour (since 2026-12-10, was 20; normal use must never reach it).
  - Audited as `terminal_key.created`.
- The key is revoked when the sign-in ends (the sid appears in `directory_revoked_sessions`), when the user is
  disabled, when the signing Passkey or session key is revoked, or by `DELETE /terminal-keys/{keyId}` (the tab
  closing sends this best effort). Revocation goes out as a `device_key` revocation item.
- **Lost rights (2026-12-08 security review).** A user who is no longer a Portal administrator while still ACTIVE (a
  directory snapshot), or who loses an SSH grant on a machine (`POST .../grants/{id}/revoke`, or a grant that a new signed policy drops), has their live terminal
  keys ended with reason `rights_reduced`: all of the user's keys after a demotion, the machine's keys after a grant
  revocation. Each one is a device-key revocation item carrying `reason`; the relay cuts the browser stream with reason
  `reduced`, and hsulabd closes the SSH session. Connect audits `terminal_key.revoked` once per event with the count. A
  demotion ends the keys of every machine, not only lab machines (a chain reset or automation inactivity, which end the
  user's device chain, end all of the user's terminal keys the same way, 2026-12-08): the user registers a new key after a fresh Passkey
  check. A disabled user's keys end as `user_disabled`.
- `POST /ssh/certificates` accepts a live terminal key of the caller for that machine as `deviceKeyId`, named by its
  row ID (`POST /terminal-keys` returns it as `id`), like device keys. The certificate key ID is
  `<user>:<grant>:<terminal key sha256 key ID>` (2026-12-08: it was the row ID, which hsulabd's revocations never
  named). The certificate ends at the earlier of 8 h and the terminal key's `expiresAt`, and carries the OpenSSH critical
  option `source-address=127.0.0.1/32,::1/128`, because hsulabd dials sshd on loopback. A device-key certificate's key ID
  likewise uses the device key's sha256 key ID (`policy.KeyIDFor` of its public key), not the row ID (2026-12-08), so
  every certificate's device part matches the revocation feed. The browser's SSH user key is a separate non-extractable
  Ed25519 WebCrypto key.

**Relay browser endpoint `wss://connect.hsulab.net/v1/browser`.**
- Why not `relay.hsulab.net`: it is SNI passthrough, and its TLS requires a client certificate for the whole
  listener. A browser cannot finish that handshake, and some would show a certificate picker.
- Instead, apps-wan Traefik terminates TLS for `connect.hsulab.net` and routes path `/v1/browser` to the relay's
  plain internal browser port (`HSULAB_RELAY_BROWSER_ADDR`). Traefik only sees Noise ciphertext.
- The client IP comes from `X-Forwarded-For`, trusted only from `HSULAB_RELAY_PROXY_TRUSTED_CIDRS`.
- No client certificate. `Origin` must be in `HSULAB_RELAY_BROWSER_ORIGINS` (production: `https://portal.hsulab.net`).
- Normal admission limits apply.
- One WebSocket carries one SSH stream, with no yamux. Binary messages carry length-prefixed protobuf frames, then
  raw stream bytes:
  1. relay → browser: `BrowserChallenge{nonce (32 bytes), serverTime}`;
  2. browser → relay: `BrowserHello{terminalKeyId, signature, header (StreamHeader)}`. The signature is Ed25519 by
     the terminal key over `"hsulab.relay-browser/1\n" ‖ nonce ‖ deterministic(header without requester)`.
  3. The relay checks that the key is known from the feed, not revoked, inside its open window and not expired,
     that its `machineId` = `header.targetMachineId`, that `kind` = SSH, and that the user is not disabled.
     Otherwise it sends refusal codes `browser_*`. It then sets `Requester{userId, deviceKeyId = terminalKeyId}`
     and splices the stream exactly like `openClientRequest`.
- After the hello, the bytes are the normal SSH stream: chain proof, Noise IK handshake, then SSH.
- At most 8 open browser streams per user.
- Audited like other streams (`session.open`, transport `browser`). 2026-12-08: the event also carries `keyId` (the
  terminal key's sha256 ID), `sessionId` (the relay's stream ID) and `sourceIp` (the admitted client address). It does not
  carry the SSH login account: the relay cannot see it (the SSH stream is encrypted end to end and `StreamHeader` has no
  account field), so the account is recorded by sshd on the machine and by Connect's certificate audit
  (`ssh.certificate`, with the principals). Adding the account to the relay event would need a protocol change.
- **Refusals are audited** as `browser.refused` with `reason` (the refusal code), `sourceIp`, and `keyId` and `userId` once
  the relay has verified the key. A connection refused for a bad or unknown signature names no key. At most 50 refusals
  per 10 seconds are audited one by one; the rest are counted per code and written as one item with `count` at the next
  uplink flush.
- **No silent audit drops.** An audit event over the uplink queue limit (10,000) is counted in
  `relay_uplink_dropped_total{channel="audit"}` and logged at the next flush.

**Details settled at implementation (2026-12-08).**
- **Frames.** The challenge and hello use a uint32 big-endian length prefix, as the StreamHeader does. The hello
  is at most 16 KiB + 1 KiB.
- **Refusals.** The relay refuses by closing the WebSocket with close code 4403 and the refusal code as the close
  reason (ASCII, at most 123 bytes). Codes before the splice: `browser_origin`, `browser_hello_invalid`,
  `browser_key_expired`, `browser_key_closed`, `browser_machine_mismatch`,
  `browser_user_disabled`, `browser_limit`. After the splice, the existing stream refusal codes travel the same way
  (for example `target_offline`). Close code 1000 is a normal end. The browser shows the code's message and never
  retries on its own.
- **Cuts during a session** also close with 4403 and a reason: `revoked`, `user_disabled`, `reduced`, `removed`,
  `shutdown`, `browser_key_expired`. Only the expected endings (shell exit, target closed) close with 1000.
- **Origin** is checked after the upgrade (close 4403 `browser_origin`), since an HTTP 403 shows the page only a 1006.
- **Unknown keys look like bad signatures (2026-12-08 security review).** A key the relay does not hold (never fed,
  revoked, or dropped after expiry) is answered `browser_hello_invalid`, exactly as a bad signature is. The relay
  verifies the hello against a fixed stand-in key in that case, so the answer and its cost match a known key. A key ID
  alone reveals nothing. `browser_key_unknown` is withdrawn.
- **Bad signatures do not block the source address.** Many people share one campus or NAT address; the per-address
  admission limit bounds attempts. The signature is checked before any key-state answer, so a key ID alone reveals
  nothing.
- **Hello timeout** is 10 seconds (`browser_hello_invalid`).
- **Pending connections (2026-12-08 security review).** A connection that has not completed its hello holds a pending
  slot. At most `HSULAB_RELAY_BROWSER_PENDING` (default 256) are pending in total and at most
  `HSULAB_RELAY_BROWSER_PENDING_PER_SOURCE` (default 8) per source; a source is an IPv4 address or the /64 of an IPv6
  address. A connection over a bound gets HTTP 429 before the upgrade, and the metric
  `relay_handshake_failures_total{reason="browser_pending"}` counts it. The slot is released when the hello is read or
  refused. Before the hello, one WebSocket message may be at most one hello frame (`MaxBrowserFrame` + 4 bytes); the
  limit is raised to the library default once the stream is spliced. The source address is the peer, or the
  `X-Forwarded-For` entry that `HSULAB_RELAY_PROXY_TRUSTED_CIDRS` lets the relay trust, as for admission.
- **Implicit Passkey root.** A web-only account whose chain is only an implicit Passkey root may sign a terminal
  key. The 12.3.4 rule applies: the root is trusted through the terminal key itself or its delegation, signed by
  that same Passkey (`policy.VerifyChainProof`, then `VerifyTerminalKey`).
- **Registration clock.** Connect also requires `issuedAt` to be at most 5 minutes old and at most 30 seconds ahead of its
  clock (`issued_at_not_recent`), and `CanOpen(now)` at registration. The same rule applies to session-key delegations and
  browser-signed documents (12.3). The 30-second future bound keeps the open window within 10 minutes plus 30 seconds of
  Connect's clock; a future `issuedAt` would otherwise extend it (2026-12-08 security review). A key that could never open a stream is not stored.
- **Low-order Noise keys** are refused at parse time (`terminal_key_invalid`), not only at the first handshake.
- **Delegation expiry.** An open stream stays up until the terminal key's `expiresAt` or a revocation, even if the
  delegation expires or is re-bound first. A new stream needs `CanOpen`, so a fresh verification anyway.
- **Proof reader.** The requester proof has one form since protocol v0.16.0 (12.23), parsed strictly
  (`policy.ParseRequesterProof`): no `null`, at most 32 links, at most 256 KiB, no `chains` inside the terminal or
  delegation envelopes.

**Requester proof (target side).**
- The proof frame after the StreamHeader is the JSON object `{"links": [...], "delegation": env?, "terminal": env?}`.
  A device proof (CLI key or machine) has `links` only; a browser terminal adds `terminal`, and `delegation` when a
  session key signed it.
- hsulabd checks, in order:
  1. it replays the chain from the links;
  2. it verifies the terminal document's signer (a Passkey in the chain, or a session key delegated by one within
     the window);
  3. `machineId` is this machine;
  4. now is inside the open window for a new stream, and before `expiresAt`;
  5. the Noise static key equals `noiseKey`;
  6. neither the terminal key nor the delegation is revoked.
- The requester is `{userId, deviceKeyId = terminalKeyId, rootKeyId}`. Owner and Admin are decided as for any device
  of that chain (12.7 for lab machines).
- `Recheck` closes browser streams at `expiresAt` or on revocation.

**Client code.**
- **Genesis for the browser (2026-12-08, coordinator request).** `GET /machines/{id}` returns `genesisBundle`: the
  `hsulab.enrollment-approval/1` envelope that created the machine, exactly as stored (the genesis policy and the MACHINE
  link), or `null`. It goes to the callers who may log in to the machine (the same callers as `sshd`). The browser verifies
  the target against it before it opens the relay (`target_unverified`).
- The browser client is Go compiled to WebAssembly from `hsulab-connect-protocol` (`cmd/webterm`): Noise
  (`pkg/noise`), stream framing (`pkg/clientstream`, moved from hsulab-cli `forward/wire.go`), and
  `golang.org/x/crypto/ssh`.
- Private-key operations call back into WebCrypto: X25519 `deriveBits` for Noise DH, Ed25519 `sign` for the relay
  hello and for SSH user authentication. The ephemeral Noise key lives in WASM memory for one handshake.
- Host keys are pinned from the machine-signed `hsulab.host-keys/1`. There is no trust on first use.

**Portal.**
- The terminal is its own document, `terminal.html`, a top-level page and never framed. Desktop opens it in-app
  or as a pop-out window; phone opens it full screen.
- Headers: `Cross-Origin-Opener-Policy: same-origin`, and an enforced CSP of `default-src 'none'; script-src 'self'
  'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'
  https://connect.hsulab.net wss://connect.hsulab.net; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`.
- The WASM and JS are versioned files from this module, checked by SRI.
- The terminal is xterm.js. All keys are forwarded (Tab completion and history are the remote shell's). Phones get a
  key bar: Esc, Tab, sticky Ctrl/Alt, arrows, Home/End, PgUp/PgDn, `| ~ / -`, F1–F12, paste.
- Multi-line paste into a shell asks first, and bracketed paste is on.
- Nothing typed or shown is sent to Portal or Connect, or logged.

**Security review fixes (2026-12-08).** The web terminal review changed these, in Connect and the relay:
- **Lost rights end terminal keys.** A demotion from Portal administrator (directory snapshot) ends all of the user's
  live terminal keys, and a revoked SSH grant ends the user's keys on that machine, with reason `rights_reduced`
  (migration 00027). The device-key revocation item carries the reason; the relay cuts the browser stream with reason
  `reduced`; the event is audited as `terminal_key.revoked`.
- **Administrator from the mirror.** The principal's admin flag is the directory mirror's (`directory_users.admin`), not
  the token claim (`internal/api/server.go`).
- **Unknown keys.** A hello naming an unknown or revoked key is refused `browser_hello_invalid`, as a bad signature is.
  `browser_key_unknown` is withdrawn (see "Unknown keys look like bad signatures" above).
- **Registration clock.** `issuedAt` may be at most 30 s ahead of Connect's clock (for terminal keys, session keys and
  browser-signed documents). The open window is then at most 10 min plus 30 s from Connect's clock.
- **Terminal certificates.** The key ID is `<user>:<grant>:<terminal key sha256 ID>`, the certificate ends at the key's
  expiry, and it carries `source-address=127.0.0.1/32,::1/128`.
- **Pending connections.** Connections that have not completed their hello are bounded (256 total, 8 per source, IPv6 by
  /64), refused with HTTP 429 over the bound, and the hello read is limited to one hello frame.
- **Audit.** Browser streams are audited with key, session and source; refusals as `browser.refused` (rate-limited and
  aggregated); audit events are never dropped silently (`relay_uplink_dropped_total{channel="audit"}`). The relay does not log the SSH
  login account (see the audit bullet above).
- **Genesis for the browser.** `GET /machines/{id}` returns `genesisBundle` (see "Genesis for the browser" above).

Changes made by the other workers of this review, as recorded in the shared contract:
- **hsulabd (hsulab-cli).** Directory-derived rights (Roles, Admin, and LAB owner-by-admin) apply only when the requester's
  chain root is one of the user's `passkeyKeyIds` in the verified directory snapshot. `VerifyTarget` for access entries of
  other machines requires a genesis signer whose root is in `passkeyKeyIds` of the genesis owner (or, for a LAB genesis,
  of a current administrator), and refuses without a fresh directory (except the local pinned owner). Recheck recomputes
  the requester.
- **Browser (WASM).** The config takes `genesis` (the target's version-1 policy envelope from `GET /machines/{id}`
  `genesisBundle`) and `trustAnchors` (the signing passkey key IDs from Portal's `GET /api/v1/connect/trust-anchors`). The
  browser verifies the genesis against the machine key and the Noise key, and checks that one genesis signer's root is in
  `trustAnchors`. Otherwise it stops with `target_unverified`, before it opens the relay.

### 12.9 Relay traffic metrics

Per machine and per user, approved 2026-12-08, 30-day retention in Prometheus, following Connect activity.
Route identity and owners added 2026-12-09, usernames only; `relay_machine_connected` lists connected hsulabd daemons.

| Family | Labels | Value |
|---|---|---|
| `relay_machine_streams_open` | `machine_id` | Open pipes on a machine |
| `relay_machine_connected` | `machine_id,version,os,transport` | 1 per machine with an active control carrier, using that carrier's daemon version, OS and transport |
| `relay_user_streams_open` | `machine_id,user_id,route_id` | Open pipes by machine, user and route |
| `relay_user_streams_opened_total` | `machine_id,user_id,route_id,kind` | Successful splices |
| `relay_user_bytes_total` | `machine_id,user_id,route_id,direction` | Bytes written while pipes are open |
| `hsulab_connect_machine_info` | `machine_id,name,kind,owner_user_id` | 1 per non-removed machine |
| `hsulab_connect_user_info` | `user_id,username` | 1 per directory user who owns a non-removed machine, had a session in the last 30 days or has an open relay pipe |
| `hsulab_connect_route_info` | `route_id,machine_id,host` | 1 per directory machine route |

The relay serves the traffic and connection families alongside `relay_streams_open` at `GET /metrics` on its
internal `HSULAB_RELAY_METRICS_ADDR` (default `:9100`). Directions are `requester_to_target` and
`target_to_requester`. Traefik HTTP_ROUTE pipes use `user_id=""` and carry their route ID. Pipes
without a route use `route_id=""`. Stream gauge series disappear when their last pipe closes.
Connection gauge series disappear when the machine has no active control carrier. Counters persist until
relay restart. Plain HTTP routes count the response body, matching the aggregate counter's scope.
Upgraded routes count bytes written in both directions after forwarding the request header.

Connect-api serves the info families at `GET /metrics` on its separate
`CONNECT_METRICS_ADDR` listener (default `127.0.0.1:9101`). It caches the lookup for 30 seconds.
Connect-api gets the distinct non-empty user IDs with open pipes from
`GET /internal/metrics/active-users` on the relay's existing internal
listener, using `CONNECT_RELAY_INTERNAL_URL` and the configured relay client mTLS credentials.
Without a relay URL the user lookup uses machine ownership and stored activity.

Scrape each relay's internal metrics port and connect-api's internal metrics port. Allow the
Prometheus workload to reach these ports over the private network. Keep the API metrics port off
public Services and ingress routes. In Grafana, join machine labels on `machine_id`, user labels
on `user_id` and route labels on `route_id`. For owner usernames, match `owner_user_id` from
`hsulab_connect_machine_info` to `user_id` from `hsulab_connect_user_info`. Deduplicate the info
series across API replicas before joining.

### 12.9a Operational metrics (2026-12-09)

Grafana's Connect dashboard and the `hsulab.services.connect` alert rules read these. The full list of families is checked
in as `deploy/metrics/connect-relay.txt` and `deploy/metrics/connect-api.txt`; a golden test fails when the code and the
list differ, and the infrastructure repository checks its dashboards and rules against the same lists.

- **Relay ↔ connect-api.** `relay_feed_connected`, `relay_feed_disconnects_total{reason}` (`rotated` is the planned
  25-minute reconnect), `relay_feed_item_errors_total{kind,code}`, `relay_feed_last_item_timestamp_seconds`,
  `relay_snapshot_loads_total{result}`, `relay_snapshot_items`, `relay_uplink_queue_items{channel}`,
  `relay_uplink_dropped_total{channel}`; the API's `hsulab_connect_feed_head_seq` minus `relay_feed_seq` is the feed lag.
- **Machines.** `relay_sessions_admitted_total{role,transport}`, `relay_machine_sessions_total{machine_id}` (removed with the
  machine), `relay_carrier_closes_total{role,reason}`, `relay_machine_carriers{machine_id,transport}`,
  `relay_control_rtt_seconds{transport}` (Ping to Pong) and `relay_machine_rtt_seconds{machine_id}` (smoothed).
- **Streams.** `relay_streams_cut_total{reason}`, `relay_stream_duration_seconds{kind}`, `relay_browser_streams_open`.
- **Access changes (12.15).** `relay_access_changes_total{kind,action}`, `relay_access_changes_in_force{kind}`; the API
  counts `hsulab_connect_access_changes_total{kind,source}` and `hsulab_connect_access_changes_cleared_total{kind}`.
- **Pending decisions (12.16).** `hsulab_connect_pending_decisions_total{kind,transition}` and
  `hsulab_connect_pending_decisions_open{kind}`.
- **Signing.** `relay_policy_results_total{outcome,code}` (at most 64 series) and
  `hsulab_connect_policy_uploads_total{result,code}`.
- **Limits (12.21).** `relay_limit_drops_total{limit}` (`pending_headers`, `sample_fields`, `report_size`,
  `machine_reports`, `uplink_queue`, `control_rate`, `grant_notice`, `browser_pending`), `relay_control_throttled_total{type}`,
  `relay_admission_total{result}`, `relay_admission_penalties_total{scope}`, `relay_admission_evictions_total`,
  `relay_admission_table_entries` and `_capacity`, `relay_quic_retries_total`; the API counts
  `hsulab_connect_rate_limited_total{limit}` by limiter key prefix.
- **Portal bridge.** `hsulab_connect_bridge_requests_total{path,result}`, `hsulab_connect_bridge_request_duration_seconds`,
  `hsulab_connect_bridge_refused_total`, `hsulab_connect_outbox_pending{channel}`,
  `hsulab_connect_outbox_oldest_age_seconds{channel}`, `hsulab_connect_directory_leader`,
  `hsulab_connect_directory_polls_total{result}`, `hsulab_connect_directory_last_sync_timestamp_seconds`.
- **API.** `hsulab_connect_http_requests_total{route,method,code}` (mux pattern), `hsulab_connect_http_request_duration_seconds{area}`,
  `hsulab_connect_internal_requests_total{route,code}`, `hsulab_connect_feed_streams_open`,
  `hsulab_connect_db_pool_*`, `hsulab_connect_wake_listening`, `hsulab_connect_build_info` (and `relay_build_info`).

Gauges read from the database are the same on every API replica, so dashboards take `max()`; counters are summed.

### 12.10 Portal certificate bound to its own tunnel (2026-12-09, owner decision, hsulabd side)

Decided by the owner on 2026-12-09. The SSH certificate that Portal issues for an administrator's login is accepted only on
the tunnel of that same requester:

- hsulabd's sshd resolves principals through `AuthorizedPrincipalsCommand`, which receives `%C` (the connection). The command
  returns the certificate's principal only when the verified requester of that tunnel is the certificate's user.
- A direct LAN login with a Portal certificate, one that does not come through a tunnel, is refused.
- hsulabd closes a live tunnel when its grant, its user or the user's administrator status is revoked. The revocation comes
  from the same records that Connect already delivers (8.5, revocations), so an administrator change or a grant revocation ends
  the session without waiting for the certificate to expire.

Status. The rules belong to hsulabd (`hsulab-cli`) and sshd configuration; this repository has no `%C` hook. What Connect
already provides for them: the certificate's key ID is `userId:grantId:deviceKey` (`internal/api/ssh.go`), so the user is
recoverable from the certificate, and the principals are the login accounts that the grant maps. The relay verifies the
tunnel's requester.

### 12.11 Session-signed issuedAt window (H5, 2026-12-09)

A document that carries a browser session-key signature is accepted only when its `issuedAt` is at most two minutes old and
at most 30 seconds ahead of Connect's clock (`sessionSignedMaxAge`, enforced in `checkSessionSignatures`). The high-risk
window of 12.3.3 is measured from `issuedAt`, so a backdated `issuedAt` would otherwise stretch it. Delegations and terminal
keys keep their five-minute window.

### 12.13 Signed administrator roster removed (protocol v0.14.0, owner approved 2026-12-09)

Decision: the signed administrator roster is removed (see 3.5.6). Administrators are Portal's directory role, protected in
Portal, and a machine learns them from Portal's signed directory snapshot. Access on a machine still increases only with the
owner's or user's signature; reductions may come from the server.

### 12.14 Plain machine reports (protocol v0.15.0, owner approved 2026-12-09)

Decision: a machine report is a plain control frame, not a signed `hsulab.machine-report/1` document (section 8.9).
The machine connection authenticates it. The relay decodes the frame, applies its own effects, and forwards a typed
item to Connect. Connect stores the decoded fields as before.

- `hsulab.machine-report/1`, its `Envelope.machine_report` field (38, reserved), the `internal/machinereport` package
  and the `report_seq` column (migration `00039_drop_machine_report_seq`) are removed. The signed sequence is not
  replaced: the uplink queue's FIFO order and the idempotent kinds carry the ordering (section 8.9).
- The relay sets `machineId` from the mTLS-bound daemon carrier, and refuses a `Hello` report whose `machine_id`
  differs. No payload chooses the machine.
- Connect trusts the relay for report items (the internal endpoint). A compromised relay can forge them, as it can forge
  presence. This follows from plain frames and is flagged for the owner to confirm. `host_keys` and `grant_notice` keep their signatures.
- `session` stays a relay-written item (no daemon frame). `audit` is not a report kind.
- Connect's internal `POST /internal/reports` accepts the typed kinds in `applyReport`. It no longer refuses them as
  unsigned. `host_keys` and `grant_notice` keep their own signatures.
- Behaviour change: an older daemon that sends `machine_report` is disconnected by the relay until it is updated.
  Daemons must move with this release.
- The external HTTP API (`api/openapi.yaml`) and the Portal and CLI contracts do not change.

### 12.15 One access-change model (2026-12-09, owner approved)

Decision: every reduction of access is one access change, in the style of Teleport's Lock. Before, each reduction had its
own feed item shape (`revocation` for keys, grants, disabled users and removed machines, `reduction` for the owner's policy
reductions), and the relay kept four states for them. This section supersedes the `revocationKind` and `reduction` feed
shapes described in 8.5, 12.1a and 12.2 and the session-key note in 12.3.10.

- **Reductions.** A change has one of these kinds (`internal/accesschange`):
  - `device_key`: a chain key (a device or a Passkey) revoked, or ended by a chain reset. A reset makes one change per key it
    ends, with reason `reset`. A key carried into the new generation is not a reduction.
  - `session_key`: a browser session key or a web terminal key. Terminal keys carry their reason (`rights_reduced`, `closed`).
  - `grant_revoked` and `grant_expired`: a grant of one machine. Expiry is recorded by the retention job once per grant, every minute.
  - `user_disabled`: a directory user who left ACTIVE. It is one global change per user, not one per machine.
  - `machine_removed`: a machine removed from the account.
  - `disable_ssh`, `disable_portal_cert`, `remove_service`, `unpublish_route`, `disable_admins`, `disable_shared_server`,
    `remove_grantee_account`: the owner's policy reductions (`POST /machines/{id}/reductions`, unchanged). They are folded into
    the next signed policy and cleared by it.
- **One writer.** `accesschange.Record` inserts one row into `access_changes` and appends one feed item of kind `access_change`
  in the caller's transaction. The payload is `changeId`, `changeKind`, `serverTime`, and the fields the kind names
  (`userId`, `grantId`, `keyId`, `target`, `reason`, `revokedAtChainSeq`, `revokedAtHeadHash`, and `keyRevocation` for a
  signed device-key document). The machine is the feed line's `machineId`; the global kinds have none.
- **Clearing.** `ClearPolicyReductions` (a policy version accepted after a reduction, 12.20) and `ClearUserDisabled` (the user is
  ACTIVE again) feed one item of the same kind with `cleared: true`. Keys and grants are never cleared: a revoked key never
  becomes active again.
- **One applier.** The relay's `applyAccessChange` stores the change, sets the admission state it implies, cuts the streams
  it ends, and sends the one control message its kind takes. Key and grant changes are `Revocations` items, policy reductions
  are `Reduction` items, and the rest are not sent (the machine learns them from its own state). The daemon wire is unchanged
  (protocol v0.15.0): no message and no field is added or removed.
- **Signed key revocations keep their input format.** The self path and the administrator path still send a
  `hsulab.key-revocation/1` document. It is stored on the change row and carried as `keyRevocation`. A key with no document
  must carry a reason (`directory` for a disabled automation account, `reset` for a chain reset).
- **Snapshot.** `GET /internal/snapshot` carries an `access_change` item for every change in force, at the feed seq it was
  announced with. `machine_removed` is not replayed from the snapshot: a removed machine's state is its `machine_key` item
  (a tombstone or a disabled row), which keeps its daemon admitted until a queued account removal settles.
- **Retention.** Changes in force are state and are kept. A cleared change is kept 30 days after it was cleared. A
  `session_key` change is deleted 30 days after it was made: a session key lives at most 30 days, so it has expired by then.
- **Removed.** The `revocation` and `reduction` feed kinds; the table `machine_reductions`; the column
  `user_device_keys.revocation_unsigned_reason` and its checks; the `user_chain` item with `revoked: true` (the device-key
  change replaces it); the `lost` payload field (it is audit only); `RevokeOptions.UnsignedReason` (now `Reason`); the query
  that attached a document to an unsigned revocation, which had no caller; the relay's `revocationRec` and `reductionRec`.
  The Portal bridge's `reason` for a revocation item is gone: a pushed revocation is always signed, so it never had one.
- **Migration 00040 (`access_changes`).** The owner approved a one-time copy (2026-12-09): one `INSERT … SELECT` copies the
  reductions in force into `access_changes` before the old feed items are deleted, so the relay replays them from the snapshot
  after the cut-over. It copies every `machine_reductions` row (ID, feed seq and cleared time kept); every revoked device key
  that was not carried over (its position, the head at it read from the chain's own link, its signed document or its old
  unsigned reason); every revoked grant; every `DISABLED` directory user; and every revoked session or terminal key that has
  not expired, from its revocation feed item (seq kept). Rows that had no feed seq take new feed seqs. Then the `revocation`
  and `reduction` feed items are deleted. Tested in `internal/store/migrate_00040_test.go`.
- **Behaviour changes.**
  - Grant expiry now ends the grant's streams and is replayed to the daemons. Before, a grant expired by time was only
    refused by the time check.
  - A user who is ACTIVE again is no longer disabled in the relay. Before, that happened only after a relay restart.
  - One `user_disabled` change per user, not one per machine where the user had grants.
  - The snapshot carries unsigned device-key revocations, as the live feed already did. Before, the snapshot skipped them.
- **Unchanged.** `api/openapi.yaml` and the Portal and CLI contracts. `POST /machines/{id}/reductions` and its kinds. The
  daemon wire (`controlv1.Revocation` and `Reduction`).

### 12.16 One pending-decision model (2026-12-09, owner approved)

Decision: access requests, signing requests, device-link requests and account confirmations have one lifecycle and are
one table, `pending_decisions`, with one state machine (`internal/pending`):

- **States.** `Create` makes a `PENDING` row. `Decide` moves a `PENDING` row before its `expires_at` to `APPROVED`,
  `DENIED` or `CANCELLED`, once. The expiry job (`Expire`, every minute) moves overdue `PENDING` rows of every kind to
  `EXPIRED`. A denial may open an undo window (`DenyWithUndo`, `UndoDenial`, `FinalizeDenials`; access requests, 10 s).
  An approved row that is carried out later takes its outcome once (`Settle`; an account confirmation's daemon result).
- **Rows.** Common columns (`kind`, `user_id`, `machine_id`, `code`, `status`, the decision and undo times) plus `body`
  (what the kind asks for) and `outcome` (what its decision produced: the grant, the signature and chains, the linked key,
  the daemon result). Each kind has a typed view in `internal/pending`.
- **Kept per kind.** Who may decide and how a decision is verified stay in each kind's handler (the signer rule and the
  signed policy of an approval, the approver's own chain for a signature, the device link's draft, the confirming person).
- **Not merged.** `machine_authority_changes` (two signed stages and one open change per machine), `machine_enrollments`
  (a one-time code consumed by the daemon, not a decision), `machine_account_removals` (a daemon job keyed by its signed
  document) and `action_tokens` (a capability that points at an access request).
- **HTTP API unchanged.** The wire statuses stay: a signing request reads `SIGNED` for `APPROVED`; a device link reads
  `linked`; an account confirmation reads `pending`, `approved`, `created`, `failed` or `expired`.
- **Behaviour changes.** Device-link requests are deleted 30 days after their decision or expiry (before, never). Signing
  requests are deleted 30 days after their decision (before, 30 days after they were made). An expired row is stored as
  `EXPIRED` instead of being derived from its time.
- **Migration 00041.** The rows of `machine_access_requests`, `signing_requests`, `device_link_requests` and
  `machine_account_confirmations` move into `pending_decisions` (IDs kept, so `action_tokens.request_id` and
  `machine_grants.request_id` point at the new table), and the four tables are dropped.

### 12.17 AccessView computed on read (2026-12-09, owner approved)

connect-api no longer stores AccessViews. Before, each write path called `accessview.Recompute` by hand (about ten call
sites), compared a digest with `access_view_state` and appended the whole view to the feed. A forgotten call left a
stale view. Now the view is a pure function of the database, and the database itself says when it may have changed.

- **Hints.** Triggers on every input of any view append one `access_view` feed item per transaction, payload `{}`.
  - Inputs: `machines` (owner, kind, name, Noise key, policy version and envelope, disabled; insert and delete),
    `machine_grants`, `machine_services`, `machine_local_accounts` (username, removed), `user_service_mounts`,
    `directory_users` (status, roles, admin, Passkey key IDs), `user_device_keys` (insert, delete, revoked),
    `access_changes` and `machine_enrollments` (genesis policy).
  - Presence, inventory, reports and other columns no view reads append nothing.
  - A grant that expires changes no row. Its `grant_expired` access change (12.15, written by the retention job every
    minute) is the hint.
- **Inputs version.** It is the seq of the newest `access_view` item. Feed seqs are never reused, and retention keeps
  the newest hint, so it only grows. It is also the version of every view computed under it.
- **`GET /internal/access-views?owner=<uuid>&owner=...`** (internal listener, at most 1000 owners) answers
  `{"views": [{"ownerUserId", "version", "entries"}]}`. The entries have the shape the old feed item had. The views are
  computed in one repeatable-read transaction, so the inputs version and the state agree.
  - connect-api keeps a per-process cache keyed by the inputs version. A new version drops the whole cache.
- **Relay.**
  - The snapshot has no views, and the feed has no views, only hints.
  - On Welcome and on `AccessViewRequest`, the relay sends the view it holds, unless a hint arrived since it was read.
    Otherwise it asks connect-api first.
  - On a hint, it marks every held view stale. After a 100 ms gathering delay, it asks for the views of the owners of
    its online machines, at most 500 per request. It pushes a view to the owner's online machines only when the
    entries changed; an unchanged view keeps its old version and is not sent again.
- **What is kept.** `machine_grants` and `machine_services` stay as they are. The policy-derived rows ("mirror columns")
  are still what instant reductions and grant checks read. Only the stored view and its version sequence are gone.
- **Wire changes.**
  - hsulabd: none. `AccessView{version, entries}` and `AccessViewRequest` are unchanged.
  - CLI and dashboard: none.
  - Versions still only grow per owner. They are now feed seqs, not `access_view_version` values, so they may jump.
    A daemon must accept any greater version, as before.
- **Migration 00042** drops `access_view_state` and `access_view_version`, deletes the old `access_view` feed items, adds
  the triggers and a partial index, and appends one hint, so a running relay asks for its views again.

### 12.18 One recent-verification window (2026-12-09, owner approved)

A high-risk action needs proof of who the person is from within the last 10 minutes. The value is
`auth.RecentSignInWindow` in `internal/auth/recent.go`. It matches Portal's `packages/recent-sign-in.ts`, and a test
pins it. `auth.RecentSignIn(t, now)` is the one check: `t` must be within the window and no further ahead than the
clock skew, and a zero time is never recent.

- **Chain reset and a first Passkey chain root.** The proof is the Passkey assertion on the `hsulab.chain-root/1`.
  - Its `issuedAt` must pass `RecentSignIn`. This was 5 minutes before.
  - The token's `auth_time` is not asked for as well. Asking for both would put a second prompt before the one Passkey
    prompt, against the signing-UX decision of 2026-12-03.
  - A CLI root is refused at any sign-in age (M3).
- **Signed high-risk changes are already covered** by the high-risk signature rule (12.3.3), checked by Connect and
  again by hsulabd. These are SSH and admin grants in a policy, authority changes (handover), enrollment approval
  (genesis policy), device links and Portal key pins.
  - A browser session-key signature counts for them only within 10 minutes of the Passkey that delegated it. After
    that, the Passkey signs.
  - A CLI device key was linked with a Passkey and signs for itself. An `auth_time` gate on these endpoints would lock
    out the CLI, whose OAuth sign-in is days old, without adding a proof the signature does not already give. So none
    is added.
- **Wire.** Nothing changes for hsulabd. The dashboard and the CLI may send a chain root up to 10 minutes old instead
  of 5.

### 12.19 Machine changes in the bridge outbox (2026-12-09, owner approved)

P8 machine changes no longer have their own table, sender package and wake topic. They are one channel of the bridge
outbox, `machine_change`, sent by the same outbox loop as `notify` and `machine_event`.

- **Row.** One pending row per machine, id `machine_change:<machine id>`, payload
  `{noted, kinds[], userIds[], roleIds[]}`.
  - `connect_note_machine_change` (the trigger helper, unchanged signature) inserts the row due in 300 ms, or merges
    into the pending one: kinds and people are unioned and `noted` moves.
  - The sender deletes a row only when its payload is the one it sent. A change merged during the request stays.
- **Sender.** `notifybridge.MachineChangeSender`. The P8 body, limits, audience rule, pace (1 request a second; 500 ms since 12.27) and
  status handling are unchanged (6.2).
- **Durable now.** `machine_changes` was UNLOGGED. Outbox rows survive a crash; this costs a little WAL per change.
- **Reductions notify again.** Migration 00040 dropped `machine_reductions` with its `access` trigger. Every access
  change of a machine (an `access_changes` insert or clear with a `machine_id`) now notes `access`, including reductions
  and expired grants.
- **Wire.** Nothing changes for Portal, hsulabd or the CLI.
- **Migration 00043** adds the channel, replaces `connect_note_machine_change`, adds the `access_changes` trigger, and
  drops `machine_changes` and `machine_changes_rev`. Pending hints are dropped, not moved: they are hints, and pages
  refetch on focus.

### 12.20 Policy acceptance split; reductions superseded by acceptance order; grant expiry; host keys (2026-12-09, owner approved)

- **Two steps** (`internal/api/policy.go`).
  - `verifyAndStorePolicy` checks the envelope against the stored chain and moves the machine to the new version with a
    compare-and-set. It checks the session signatures, the reset-lock signers and the service limit.
  - `applyPolicyEffects` does everything the stored version drives, in the same transaction: authority, the grant and
    service mirror, re-announced routes, Portal's service set, the history, the `policy` feed item, superseded
    reductions, the audit, and the signing notices.
  - `acceptPolicy` is the two in order. Behaviour is unchanged.
- **S1: acceptance order, not `issuedAt`.**
  - A version clears the policy reductions of its machine whose feed item comes before the version's `policy` feed
    item (`ClearReductionsAcceptedBefore`, `feed_seq < policySeq`).
  - The signer-chosen `issuedAt` plays no part, so a version cannot be dated to keep or to clear a reduction.
  - `createReduction` locks the machine row (`LockMachine`), and a version's compare-and-set takes the same lock. So
    feed order is commit order between a reduction and a version.
  - Behaviour change: a version dated before a reduction, but accepted after it, now clears it.
- **S2: grant expiry.** Verified, with a relay test (`TestExpiredGrantCutsLiveStream`).
  - The retention job records `grant_expired` every minute (12.15).
  - The relay ends every open stream on that grant, and sends the machine a grant `Revocation`.
- **S3: host keys.** connect-api verifies each `host_keys` report itself, against the machine key it pins, as it does a
  grant notice. The relay's check is not trusted.
  - A document older (`issuedAt`) than the stored one is refused, so a replay cannot roll the host keys back
    (`TestHostKeysVerifiedByConnect`).
- **Wire.**
  - hsulabd: nothing new on the wire. Its own overlay should follow the relay's cleared `access_change` items.
    Clearing by its local `issuedAt` rule (12.2 follow-ups) keeps a reduction longer than Connect does, which only
    errs on the restrictive side.
  - CLI and dashboard: no change.

### 12.21 Relay and API resource limits (2026-12-09, owner approved; audit F1–F11)

Each limit has a regression test. None changes a message format.

- **F1, relay frames.** A frame is read in 32 KiB chunks up to its limit, so a peer that announces a large frame and
  stalls holds no memory for it. Limits: Hello 64 KiB, control frames `maxFrameBytes`, stream headers
  `clientstream.MaxHeader`. At most 64 data streams per carrier wait for their header at once.
- **F2, handshakes.**
  - QUIC verifies the source address with a Retry before any TLS work (`VerifySourceAddress`), and refuses an
    unverified address.
  - The admission table is a bounded LRU (65 536 sources, O(1) eviction). A source is an IPv4 address or an IPv6 /64.
- **F3, metrics samples.** At most 16 GPUs, 64 disks and 8 interfaces per sample. A mount path is at most 256 bytes
  of valid UTF-8; others are dropped.
- **F4, uplink.**
  - Batches follow connect-api's limits: 1000 presence or audit items, 500 reports, and at most 3 MiB.
  - A batch refused with a 4xx is split in halves and resent, so only the refused item is lost.
  - A report above 1 MiB is dropped, and one machine holds at most 200 queued reports.
- **F5, daemon control messages.**
  - Each carrier may send 20 control messages a second, burst 100. Messages over the limit are dropped and counted
    (`relay_control_throttled_total{type}` and `relay_limit_drops_total{limit="control_rate"}`); the carrier stays up.
  - Directory proof requests share one connect-api fetch, and its answer is reused for 5 s.
  - A grant notice is forwarded once (a repeat within 10 minutes is dropped). An owner gets at most 10 at once, then
    one every 6 s, across all of the owner's machines.
- **F6, connect-api bodies.**
  - Each request must send its body within 60 s (a per-request read deadline). The live metrics stream clears it.
  - The unauthenticated routes (`POST /enrollments` without a token, token-only `POST /requests/{id}/deny`) check
    their source rate limit first, then read at most 16 KiB.
  - Token-only deny: 30 per minute per source address.
- **F7, penalties.**
  - A failed mTLS handshake blocks its source for 1 s, doubling per further failure up to 60 s. The count is forgotten
    after 10 quiet minutes.
  - An unknown key at Hello is blocked from its source with the same backoff, but only that key: other clients behind
    the same NAT are not affected.
  - A peer in `HSULAB_RELAY_PROXY_TRUSTED_CIDRS` must send a PROXY header. Without one the connection is refused,
    because every client behind the proxy would share its address. Traefik sends PROXY v2, so production is unchanged.
- **F8, browser endpoint.** Pending connections are bounded per /64 (8), per /48 or IPv4 /24 (32) and in total
  (256). The hello must arrive within 4 s (was 10 s).
- **F9, Portal JWKS.**
  - The fetch runs outside the lock, and concurrent callers share it.
  - After a failure, attempts back off from 1 s to 1 minute.
  - A key set older than 24 h (`JWKSMaxAge`) is not used, so a key Portal removed stops working within a day even
    while Portal cannot be reached.
- **F10, enrollment codes.**
  - A method A user code is 10 characters from the 31-letter alphabet (about 49.5 bits), drawn by rejection sampling
    and shown as `XXXXX-XXXXX` (was 8 characters, about 38 bits, biased).
  - `GET /enrollments/by-code/{code}` allows 10 lookups per minute per user (changed to misses only in 12.24).
  - Method A creation allows 10 per minute per IP and 60 per hour per IPv4 /24 or IPv6 /48. The global 100-per-hour
    bound is removed, so one source cannot block method A for everyone.
- **F11, HTTP routes.** `Set-Cookie` from a route target loses its `Domain` attribute, in plain responses and in the
  head of an upgrade. The cookie belongs to the route host alone, so a route cannot set cookies on `hsulab.net`, Portal
  or other apps.
- **Administrator set cache.** The trusted administrator set (`adminset`) is cached per inputs version: the newest
  `access_view` hint (12.17), which every input of the set moves. An authenticated request then costs one indexed query
  instead of one per administrator.
- **Wire.**
  - hsulabd: nothing new. A daemon that sends more than 20 control messages a second loses the excess.
  - CLI and Portal: `userCode` is 10 characters (`XXXXX-XXXXX`). Portal's code field must accept 10 characters.
    `by-code` can answer 429. The unauthenticated bodies are limited to 16 KiB.

### 12.22 No Portal key pins; certificates bound to the device key (2026-12-09, owner approved)

- **Portal key pins are removed.** hsulabd trusts only the Portal key set it fetches from the Portal origin over TLS.
  - Removed: `POST /machines/{id}/portal-key-pins`, the `portal_key_pin` feed item and its relay replay on Welcome,
    the `PortalKeyPin` control frame, and the table `machine_portal_key_pins` (migration 00044).
  - Removed with them: the `directory_status` report, `machines.directory_trusted` and `directory_kid`, and the
    machine field `needsPortalKeyRepin`. The relay reads a `DirectoryStatus` frame and drops it.
- **SSH certificates are bound to the requesting device key.**
  - `POST /ssh/certificates` requires `deviceKeyId` (422 `device_key_required`). The key ID is
    `userId:grantId:<sha256 key ID>`, never `...:none`. hsulabd accepts a login only through a tunnel that this
    device key opened.
  - A MACHINE device key gets no certificate (403 `machine_key_no_ssh`). hsulabd lets a MACHINE requester key forward
    only to declared services: on the owner's other personal machines, and through the owner's user and role grants
    with `FORWARD`. Arbitrary ports (`ownerAnyPort`), SSH, administrator access and owner access to lab machines are
    refused (12.24).
- **Wire.**
  - hsulabd: no `PortalKeyPin` frames. `DirectoryStatus` is no longer used and may be dropped.
  - CLI: send `deviceKeyId` with every certificate request.
  - Portal: remove the pin screen and `needsPortalKeyRepin`.

### 12.23 Protocol v0.16.0: one requester-proof format (2026-12-09, owner approved)

- `go.mod` moves to `hsulab-connect-protocol` v0.16.0. The requester proof is one JSON object,
  `{"links": [...], "delegation"?: envelope, "terminal"?: envelope}`, with no version member. A device proof has no
  terminal envelope; a browser proof has one. The v1 array form, `clientstream.WriteProof` and `ReadProof` are gone.
- Connect never parses a requester proof: the relay splices it with the rest of the stream, and connect-api only
  registers the terminal keys a proof names. So the bump changes no Connect code path; the docs above now describe the
  one format.
- **Wire.** hsulabd and the CLI send and read only the object form (both already on v0.16.0). Nothing changes on
  Connect's HTTP API.

### 12.24 One code format; no DirectoryStatus; AccessViews list declared services only (2026-12-09, owner approved)

- **One code format.** Method A enrollment codes and device-link codes come from one generator (`internal/api/codes.go`):
  10 characters from `ABCDEFGHJKMNPQRSTUVWXYZ23456789`, drawn by rejection sampling, shown as `XXXXX-XXXXX`, stored
  without the dash.
  - Device-link codes were 8 characters from a 32-letter alphabet. Migration 00045 removes the old device-link rows
    (they live 10 minutes) and checks the new form.
  - One per-user limit covers both kinds: after 10 lookups in a minute that find nothing (an unknown code, or another
    person's), every code lookup of that user answers 429 until the minute passes. A CLI polling its own device-link
    code never misses, so polling is not limited.
- **`DirectoryStatus` is a protocol error.** The relay no longer accepts the frame; a daemon that sends it is
  disconnected as for any unexpected control message.
- **AccessViews list declared services only.** A daemon opens streams with its MACHINE key, which a target lets
  forward only to declared services. Any other port, SSH and administrator access are refused for it.
  - An `owner` entry lists the declared services of one of the owner's personal machines. A machine without
    declared services is left out.
  - A grant entry lists the machine's declared services for a live grant with `FORWARD`, to the owner's user ID or
    one of the owner's roles. A grant without `FORWARD`, or a machine without declared services, is left out.
  - Admin entries are gone, and no entry carries `anyPort`, `ssh` or `sshAccounts`. The view no longer needs the
    administrator set.
  - Reductions: only `remove_service` changes a view.
- **Wire.**
  - hsulabd: AccessView entries leave `any_port`, `ssh` and `ssh_accounts` unset. Never send `DirectoryStatus`.
  - CLI and Portal: device-link codes are `XXXXX-XXXXX` (10 characters). `GET /device-link-requests/{code}`,
    `POST /device-keys/pending/{code}/link` and `GET /enrollments/by-code/{code}` can answer 429 after 10 misses.

### 12.25 ReplayComplete ends the Welcome catch-up (2026-12-09, owner approved; protocol v0.17.0)

- **Frame.** `Envelope.replay_complete` (field 39), relay to daemon: `ReplayComplete { uint64 feed_seq = 1; }`.
- **When.** On every Welcome, a resume included, the relay replays the machine's state (`catchUp`): revocations,
  reductions, account removals, the policy when it differs, machine settings, routes, pending commands and the
  metrics mode. `ReplayComplete` is the last frame of that replay; every replayed frame comes before it on the control
  stream.
- **`feed_seq`.** The relay's feed position, read before the replayed state. The replay reflects every feed item up
  to and including `feed_seq`. Later items may be in it too, and also arrive as live frames before or after
  `ReplayComplete`, so applying them is idempotent as before.
- **Not part of the replay.** The AccessView can arrive on its own, before or after `ReplayComplete`.
- **Wire.** hsulabd treats `ReplayComplete` as the end of the replay, for example to rebuild its reduction overlay. It
  no longer infers the end from `MachineSettings` or any other frame order. Connect: `go.mod` moves to protocol v0.17.0
  (`TestReplayCompleteEndsCatchUp`).

### 12.26 Policy.feed_seq; portal-key-pin document removed (2026-12-09, owner approved; protocol v0.18.0, v0.19.0)

- **v0.18.0.** Envelope fields 17 (`directory_status`) and 36 (`portal_key_pin`) are reserved, and their messages
  are deleted.
- **v0.19.0, `Policy.feed_seq`.** A Policy frame names the feed position of the `policy` item that accepted the version.
  Connect clears a machine's reductions with `feed_seq < policySeq` (12.20, S1). A daemon that accepts the version
  clears the same ones: `Reduction.seq < Policy.feed_seq`, live or during the Welcome replay.
  - The relay fills it from the feed item, live and in the replay.
  - A version loaded from the snapshot is sent with 0, because snapshot items carry the snapshot position. That is
    exact: the reductions still in force were all accepted after it.
  - Tests: `TestPolicyCarriesItsFeedSeq`, `TestSnapshotPolicyClearsNothing`.
- **v0.19.0, removed.** The `hsulab.portal-key-pin/1` document type, its checker and its vectors.

### 12.27 Flat chain entries, minimal proofs, results at once (2026-12-09, owner request: perf review of signing at 1000 machines)

- **Chain entries.** A stored chain entry (`user_device_keys.link_envelope`) is its payload and signatures only, never
  a `chains` member (`chainentry.Entry`). Before, a MACHINE entry kept the proof its approval bundle arrived with, and
  the CLI re-sent stored entries with their proofs, so each enrollment doubled the next entry (production: 3.9, 6.1,
  14.2, 28.4, 56.7 KB) and every envelope that carried the chain. A check (`user_device_keys_link_entry`) keeps proofs
  out. Signatures cover payloads only, so nothing verifies differently.
- **Stored envelopes.** Policy versions, approval bundles and revocation documents are stored with flat proofs: every
  proof link is an entry (`chainentry.FlattenProofs`).
- **Minimal proofs.** A document carries the shortest prefix of the signer's chain that proves the signing key: the
  chain up to the key's entry, extended to the revocation position of every revoked key that signed a link inside it
  (the verifier refuses a proof that stops short of it). Nothing else, in particular not the MACHINE entries enrolled
  since. The verifier already accepts such proofs; the protocol module does not change.
  - `GET /device-keys` returns the chain once (`links`) and per key `proofLength`; a client signs with
    `links[:proofLength]` of its key. An enrollment approval extends the head, so it carries every link.
  - The policy draft's `chains` is the prefix that proves every key of the caller that may sign (an active PASSKEY or
    CLI key), since Connect does not know which one will.
  - Revocation documents still carry the whole chain: their position is the head.
- **Chain heads.** The head after a MACHINE entry is the hash of its embedded MACHINE link (`policy.ChainEntryHash`),
  as the verifier's replay computes it. Revocation positions and session-key positions now use it; before, a key
  revoked while a MACHINE entry was the head got a head no proof could reach.
- **Migration 00046** (Go, `internal/store/migrations.go`) rewrites the existing rows: entries to `Entry`, the proofs of
  machines, policy versions, approval bundles, access changes, revocation documents and signed requests to flat ones,
  then adds the check. Tests: `TestChainSizeStaysFlat` (50 enrollments by one person through the CLI path and the
  dashboard path: entries about 1.9 KB each, a signed version about 2 KB after 1 or 50 machines, every entry and version
  verifies), `TestMigrationFlattensChainEntries`, `TestProofLengths`, `TestHeadAtMachineEntry`.
- **Remaining growth.** An approval still carries the whole chain, about 1.9 KB per MACHINE entry, and a key linked
  after many enrollments needs them in its proof. Making MACHINE entries leaves of the chain is a protocol change for
  a later round.
- **Results at once.** The relay posts `policy_result`, `command_result`, `account_create_result` and
  `account_removal_result` reports 25 ms after they arrive (the whole report queue, in order), not on the 10 s uplink
  tick; presence and audit keep the tick (`TestUplinkPostsResultsAtOnce`). P8 machine changes go at most every 500 ms
  (Portal allows 240 a minute), so an applied version reaches open pages within about a second. The dashboard's result
  screen waits on the `connect` realtime event of the machine and reads once, instead of polling.
- **Machine list.** `GET /machines` reads the list with its owners, open request counts, signer users and admin-login
  flag in one query (`ListMachineSummaries`, the signers read from the policy payload in SQL) and the grants of every
  listed machine in one more. No stored envelope leaves the database.
- **Reconnect spread.** The retry hint of `not_ready` and `shutdown` Goodbyes is random per carrier: 1 s plus up to
  4 ms per carrier turned away (at least 4 s, at most 30 s). While the relay is not ready, the refusals since it
  started stand for the fleet. hsulabd honors hints up to 30 s (it capped them at 5 s).

### 12.28 Administrator SSH and root on personal machines (2026-12-10, owner approved; protocol v0.20.0)

A personal machine's owner can let every current Portal administrator log in over Connect SSH, and decide separately
whether root is allowed. Ownership stays with the owner, and nothing opens without the owner's signature.

- **Four controls, existing fields** (`policy.AdminAccessOf`, one mapping for CLI, Connect and Portal):

  | Control | Field |
  |---|---|
  | SSH 登入 | `ssh.enabled` |
  | 允許 Portal 管理員 SSH | `adminsAllowed.sshAccounts` without root (on when the list has any account) |
  | 允許管理員以 root 登入 | `root` in `adminsAllowed.sshAccounts` |
  | 允許管理員連到已發布服務 | `adminsAllowed.tunnel` |

  Each control changes its own field (`policy.SetAdminAccounts`, `SetAdminRoot`, `SetAdminForward`). Turning one on is a
  high-risk signed version; turning one off is a signed version too (a session key may sign it), so the daemon's
  `PolicyResult` confirms it. The unsigned `disable_admins` reduction stays as the switch that turns all three off at
  once. Closing root on a list that holds only root leaves it empty: administrators then have no account, and no other
  account takes its place.
- **Connect.**
  - `adminLogin` no longer needs a lab machine: a trusted administrator (strong session, Passkey chain) gets
    `adminsAllowed.sshAccounts` under the `admin` pseudo-grant wherever the signed policy lists them. Old policies read as
    signed: lab machines `["root"]`, personal `[]`. Production had no personal machine with administrator accounts when this
    shipped.
  - `POST /ssh/certificates` requires `account`. The certificate carries only that account, from the first source that
    allows it (owner, the caller's grants, the administrators), and the key ID names that source.
  - `MachineDetail.sshLogins` lists every source with its accounts. `adminAccess` reads the four controls and the
    daemon's `rootLogin`. `sshd.rootLogin` is the daemon's report.
  - Certificates and their sources are audited as before (`ssh.certificate`, with `source`). Session reports carry the
    tunnel's account, and `GET /machines/{id}/activity` lists it beside `grantId` (`admin` for an administrator's login).
  - `admin_removed` is a global access change, recorded and cleared in one transaction, for a trusted administrator who
    stays ACTIVE but is no longer one (migration 00047). The relay ends the person's `admin` streams on every machine and
    pushes the directory proof to the online daemons. Their grant and owner streams stay.
- **Relay.** It copies `StreamHeader.ssh_account` to the target (the prologue binds it) and reports it in session
  reports.
- **hsulabd (hsulab-cli).**
  - Every SSH stream names its account (`StreamHeader.ssh_account`, required); one without it is refused. The tunnel
    records it, and the principals helper accepts only that login name.
  - Rechecks keep a bound tunnel exactly while `(grant, account)` is allowed. Closing root ends `(admin, root)` tunnels
    only, closing administrator SSH ends `admin` tunnels only, and an individual grant is never touched by either.
  - `SshdStatus.root_login` reports `sshd -T` `permitrootlogin` for root. Portal offers root only when it is `allowed`.
    hsulabd never changes sshd for it.
- **Versions.** No compatibility with earlier releases: the CLI, hsulabd, the web terminal (protocol v0.20.0), Connect
  and Portal ship together, and SSH needs all of them at this release or later.
- **Not supported.**
  - Administrator access has no expiry (`adminsAllowed` has no `expiresAt`); it lasts until it is turned off.
  - An unsigned reduction is not acknowledged by the daemon, so clients show it as sent, not applied.
  - `rootLogin` reads sshd's effective configuration, not a test login: PAM or account rules outside `sshd -T` can
    still refuse root.
- **Tests.**
  - `internal/api/personal_admin_test.go`
  - `internal/directory/admin_removed_test.go`
  - `internal/relay/access_change_test.go` (`TestAdminRemovedCutsOnlyAdminStreams`, `TestTargetHeaderKeepsSSHAccount`)

## Connect 2 development contract (approved 2026-12-13, not deployed)

Admission reserves a single permanent host number in the enrollment transaction.
The number is drawn at random and never ends in .0 or .255, so an address says nothing
about enrollment order. Deleting a machine retires its number. Neither a lease nor a relay connection grants network access.

The control plane assigns the address and the machine vouches for it. `MeshMachine.address` and
`MeshNeighbor.address` carry the current lease, and the machine signs it in its own mesh key. Owners never sign an
address, so a moved lease takes effect without a new approval (decided 2026-12-16). Policies and cards signed before
that still name one; their hash is kept and the value is ignored. The control plane can therefore move an address, but
it cannot make one machine answer for another's name, because a name resolves to a machine whose key is checked.

KIND_MESH (5) uses a dedicated bidirectional stream on an authenticated machine
carrier. The request names the target machine and, when applicable, the grant.
The relay supplies the authenticated machine key ID, ignores asserted requester
fields, enforces existing quotas and revocations, and never chooses the peer's
WireGuard key. No service, account, port or HTTP route is accepted on this stream.
Both nodes exchange their signed mesh-key envelopes (initiator first, using the
existing two-byte big-endian record framing), verify the independently pinned
enrollment key, lease and lifetime, then exchange framed WireGuard datagrams.
Unknown kinds and failed verification close the stream without legacy fallback.

For one-way grants the initiator accepts matching replies from the authenticated
peer without a second grant. Bind return traffic to the peer key, addresses,
protocol and reversed ports. Track TCP state, expire idle UDP mappings after
30 seconds and consume matching echo replies once. Revocation drops the state.
This never grants an inbound SSH login or authorizes an unsolicited connection.

The v1 production contract above remains in force until coordinated cutover. Owners re-sign before migration.
Desktop names become <machine>.hsulab.internal with a search suffix. Phone VPN is deferred until end-to-end
encryption is available. Browser terminal and gateway access remain.

- Reuse the canonical JCS envelope and pinned keys. Only authorized human signers can extend policy or group
  chains. Never derive trust from the incoming signer list. Each successor binds the preceding signed payload hash.
  Any current administrator can manage a lab group. Group access requires both membership and a target grant.
- Each node signs its own address binding and expiring WireGuard public key. Path responses bind both peers,
  the endpoint and a single-use challenge. Ordinary IPv4 nodes use random addresses in 10.77.1.1 to 10.77.255.254 whose last octet is neither 0 nor 255. DNS is 10.77.0.53.
- Enrollment offers a preselected, optional permanent grant to personal machines of the same owner.
  All ports includes TCP, UDP and ICMP echo only. SSH accounts require explicit authorization and certificate
  checks. Other users, roles, groups and future phones default to 30 days idle, starting when the grant takes
  effect. Only the target tracks use. Expired grants require fresh authorization. A role grant may be signed
  without an idle expiry (omit `idleExpiry`), so a machine shared with everyone in a role stays shared until
  the grant is removed (2026-12-24).
- A relay forwards opaque packets. No mobile tunnel termination at the relay. Rollout requires verification
  of live revocation, isolation and end-to-end confidentiality on the real data plane.

M1 local implementation decisions (2026-12-13). A permanent PostgreSQL host number
maps to the low 16 bits of both address families. Retire the number on deletion.
Use the current authenticated relay session for a dedicated bidirectional stream of
length-delimited WireGuard datagrams. A session determines the source, never a claimed
sender in a datagram. QUIC datagrams follow later. Only user-bound personal devices
may exercise user and role grants. Shared machines require explicit group membership.
Overlay TCP 22 requires Connect certificates and account checks. LAN SSH stays separate.

An explicit empty ports array preserves VIEW as status-only. It grants neither DNS
resolution nor network or SSH access. Null and omitted ports are invalid. A migrated
grant retains its device binding, user chain root and absolute expiry. Only effective
grants and services after reductions are eligible for an unsigned migration draft.

### 12.29 Requesting a later end (2026-12-24, owner approved)

A member whose access is about to end may ask for more time before it does. No signed document, relay frame or daemon
rule changes.

- **What a request may ask.** `POST /requests` is accepted when it adds a permission, or when its end would be later than
  the latest end of a requested permission among the caller's own active grants (user and role). Otherwise it is
  409 `already_granted`. A permission held permanently cannot be extended. `durationSec: null` on a timed permission asks
  for a permanent one.
- **How the end is counted.** `durationSec` always counts from the approval, never from the current end: with two hours
  left, "24 h" means 24 hours after the signature, not 26. The check compares the current end with now + `durationSec`,
  the earliest end the request can ask for. Clients show the time that way.
- **Approval is unchanged** (for a request without SSH; 12.32 has the others). The signer signs a policy version that adds one new grant, bound to the requester's device,
  with exactly the requested permissions and at most the requested duration (12.1a). Until then the requester gains
  nothing. The older grant stays in the policy as it was signed, so a shorter approval never shortens access.
- **Extension.** A device-bound grant extends an older grant of the same person on the same machine when they share a
  permission and it ends no earlier. This is derived from the two grants (`internal/grants`); nothing is stored.
  - `myGrantExpiresAt` is the end including an extension that contains the grant. An extension of only some of its
    permissions does not move it: the others still end with the older grant.
  - `grantId`, `sshLogins` and the AccessView name a grant that works on every device while there is one, then the
    device-bound one. A certificate names the best grant for the device and account it is issued to and ends no later
    than that grant, so the client asks for a new one, which then names the extension.
  - A grant that names no SSH accounts still allows every mapped account when its extension names some.
  - Grant lists leave out an active grant that a longer extension on the same device fully contains, and one that was
    approved for less than the person already had (same rights, earlier end). A grant for every
    device stays listed next to its extension, because the person's other devices still depend on it.
  - `access_expiring` and `grant_ended` are not sent for a grant while another with the same rights lasts longer.
- **Revoking ends all of it.** Revoking a grant also ends its extensions. Revoking an extension also ends the grants it
  extends and fully contains (permissions and SSH accounts). Grants the lists leave out end with the one they are behind.
  Each one is its own `grant_revoked` change and audit event. Revoking and accepting a version take the same machine
  lock: an approval that lands first is revoked too, and one that lands second is refused (`grant_resurrected`).
- **Limits.** An extension covers the requesting device only: the person's other devices keep the older end. A stream
  opened under the older grant ends with that grant; the next one uses the extension.
- **Drafts leave ended grants out.** The policy draft no longer carries revoked grants (Q6 says so; the code did not do
  it) or expired ones. Such a draft was refused as a whole (`grant_resurrected`, `grant_expired`), so an older grant that
  ran out would have blocked every later version. Leaving an expired grant out records no revocation.

### 12.30 An ended grant never comes back (2026-12-24)

Retention dropped a revoked grant's row after 30 days even while a signed policy still named the grant. Connect then
forgot that the ID had ended: a draft carried it again and an upload was accepted.

- **The ID.** A grant ID that was revoked or has expired is never accepted again, in a machine policy
  (`grant_resurrected`) or in a Mesh policy (`grant_revoked`). The source is the `grant_revoked` and `grant_expired`
  access changes, which are state and never deleted (12.15), so the rule does not depend on the grant's row. hsulabd
  receives the same changes, keeps the same list and already refuses such a version. Drafts of both kinds leave these
  grants out. A grant ends at its expiry, not when the job records it, so no version renews its ID in between.
- **Mesh-only shares.** A share that was never in the machine policy has no such change: only a signed Mesh policy ends
  it. Connect refuses a user or role ID that a Mesh version left out, as before.
- **The row.** Retention keeps an ended grant while the machine's latest accepted machine policy or latest accepted Mesh
  policy names it. It goes with the first sweep after neither does and the 30 days have passed. Until then lists, drafts
  and Mesh discovery still see that the signed grant is over.

### 12.31 Removing the last SSH account removes SSH (2026-12-24)

An SSH grant that names no account lets its person log in as every account of theirs: the ones the account map lists, or
the same-name one (12.5). Folding `remove_grantee_account` into a draft emptied the list of a grant that named one
account, so signing the draft turned "this account" into "any account".

- **Rule.** Taking a grant's last named account takes `SSH` from the grant. A grant left without a permission leaves the
  draft. A grant that names no account on purpose is unchanged, until the removed account was the only login its person
  had. The emptied account map entry stays, so the same-name account does not come back.
- **Before a signature.** Connect answers with the reduction applied: the caller's `permissions`, `grants`, `sshLogins`,
  certificates and terminal keys. An account taken from a person is in none of their login sources, as hsulabd already
  decides. An account taken from a role is gone from what the role gives its members. For a grant that names no account,
  `permissions` keeps `SSH` until the draft is signed; its logins and certificates are gone at once.
- **Mesh policy.** Mesh drafts drop the account as well, and TCP 22 with the last one; a wider range or `all` stays,
  because it is a port share. A share has one ID in both policies, so its Mesh grant never names an account the machine
  policy's grant does not allow. This holds after the signed machine policy has cleared the reduction. On the member
  network map `ssh` follows the same rule at once; `ports` shows what the signed policy still opens.
- No signed document, relay frame or daemon rule changes.

### Connect 2 automatic discovery (approved 2026-12-13, pre-release)

The authenticated control session distributes signed machine bindings, current leases, policy
and group chains. Endpoints verify these against locally trusted signers, never keys
supplied solely by the relay. Direct candidates are disclosed only to authorized peers.
Signed JCS UDP challenges use hsulab.mesh-probe-request/1 and responses use
hsulab.mesh-probe/1 with reversed node IDs, the same one-time nonce and endpoint.
Only a confirmed path can supersede relay. Larger LAN probes use a separate nonce
and trailing space padding, with replies no larger than requests. Fall back to 1280
when the path changes. These messages do not confer access to services.

MeshView (control field 40) is scoped to one receiving machine. Each machine entry
carries its enrollment genesis, Ed25519 public key, and canonical signed policy chain.
The signed policy's enrollment binds the machine key ID, owner, kind, DNS label and
assigned address. A network endpoint requires this binding even for a view-only
policy. Group chains have independent heads. Reject duplicate keys, addresses and
names, a missing local entry, broken signatures, rollback or divergent chains.
No relay assertion can replace a missing human signature. On reconnection, replay
the scoped view after directory and revocation catch-up.

After signed bindings, the lower node ID writes its signed hsulab.mesh-candidates/2
envelope first, then reads the peer's envelope. The other end reads first. Maximum
4096 bytes per framed envelope. The JCS fields from, to, fromKey, toKey, expiresAt,
lan bind both current transport keys (base64url), IDs and up to eight RFC1918 IPv4
endpoints for 60 seconds. The optional mapped field holds one external IPv4 endpoint.
Use the same UDP socket for a one-second STUN lookup at stun.cloudflare.com:3478.
The lookup discloses the public source address and port only. Exchange candidates
only between authorized peers. Prefer verified LAN, then verified mapped paths,
then relay. A failed lookup leaves LAN and relay available.
Control metadata is visible to relay. No application payload travels outside WireGuard.

Machine policies with payload type hsulab.machine-policy/2 use the existing signed
policy upload and an independent version/hash chain. The draft endpoint accepts
format=mesh for the enrollment and reviewed grant draft. Existing policies remain
effective on the previous data path until cutover. The internal mTLS endpoint
GET /internal/mesh-view?machine=<id> returns one binary MeshView for that
authenticated daemon. The relay refreshes this after catch-up and on access_view
invalidation, only for carriers advertising mesh. No view is distributed before
owner re-signing. Enforce the existing frame bound.

Cross-owner discovery (approved 2026-12-13) must not copy a policy, an
enrollment bundle containing a policy, group lists or SSH accounts to another
owner. The owner signs a public machine card (hsulab.mesh-card/1) binding only
the machine ID, machine public key ID, name, owner and kind. A receiving
machine can issue a scoped hsulab.mesh-invite/1 for one source machine, one
destination and one grant, expiring no later than the signing transport binding.
This is a discovery hint only. Each endpoint checks the peer card against local
directory roots. The receiving endpoint still applies the full policy for packets.
No additional user confirmation is required for automatic discovery.

Durable approval (2026-12-13). One owner review per saved expansion of rights.
Connect 2 policies, groups and machine cards use a direct Passkey assertion or
an enrolled CLI device signature. They cannot depend on a transient P-256 session
delegation. Reductions remain available without a new grant or signature and take
effect immediately. Routine connections do not require human confirmation.

Single confirmation for enrollment and access (approved 2026-12-13).
The draft is unsigned and has no salt. After review, the signing client generates
32 fresh random bytes, encodes them as unpadded base64url and sets the private
policy's salt field. H below is unpadded base64url SHA-256 of JCS bytes.

* P is the complete private hsulab.machine-policy/2 including salt.
* C is {type:"hsulab.mesh-card/1", machine:P.machine, enrollment:P.enrollment}.
* The only signing input is JCS({type:"hsulab.mesh-commitment/1",
  cardHash:H(C), policyHash:H(P)}). WebAuthn uses the SHA-256 of those bytes
  as the challenge. A CLI key signs the bytes directly.
* The uploaded envelope contains base64url(JCS(P)) as payload. The verifier
  reconstructs the signing input locally. The returned head and the next
  prevHash are H(P), never the hash of the signing input.
* Disclosure consists of C, H(P) and its signature with independently trusted
  signer keys. Never forward P, its salt, enrollment bundles or a signing
  chain containing private data. A valid card establishes identity only.
  The destination still checks source, grant, expiry and each packet.

The Unix SSH preview isolates overlay TCP 22 in a private TCP stack. A live
personal peer needs explicit signed SSH accounts and an active Connect CA
login. Intersect the local account index with those accounts and require
a non-revoked CLI signing device from the peer owner's verified chain.
One dedicated sshd -i process handles each accepted socket, without adding
a system listener or changing LAN authentication. Missing prerequisites
disable this path. Never fall back to forwarding raw packets to host port 22.

Scoped signing-key binding (approved 2026-12-13). Only authenticated
connect-api may POST /api/v1/connect-bridge/mesh-signer (roster:write) with
{userId,rootKeyId,keyId,links}. Supply the minimal chain through the signer
link (empty for the active root). Only Portal may receive these links to
verify them. Never log them or send them to another owner. Portal checks
the active user, registered Passkey root, chain signatures and revocations.
It returns {kid,body,signature} using a trusted Portal STREAM key over the
JCS body string {type:"hsulab.mesh-signer/1",userId,rootKeyId,keyId,issuedAt,
expiresAt}. Times are UTC RFC3339 whole seconds, valid for 600 seconds.
The signature uses raw base64url. Only relevant peers receive this proof.
The daemon checks the signed body, trusted origin, freshness, current root,
key hash and revocations before verifying the card. This proof cannot
authorize connections, policies, grants, SSH accounts or group changes.

The alpha.3 MeshNeighbor projection contains the signed card proof, machine
and signer public keys, Portal signer proof, root key ID, grant ID and dial
direction. Only the owner's own machines receive full policy histories.
A reciprocal projection still needs an independent live grant for each
direction. A signed invitation binds the peers before candidate exchange.
Receiving a projection or invitation alone never opens a port.

Dedicated service identities (approved 2026-12-13). Authenticated connect-api
uses the existing roster:write bridge credential to POST
`/api/v1/connect-bridge/mesh-edge` with only `{kind}`, either `gateway` or
`web-terminal`. Portal selects the configured service key and returns
`{kid,body,signature}`. The STREAM key signs the exact JCS body string
`{type:"hsulab.mesh-edge/1",kind,publicKey,issuedAt,expiresAt}`. The Ed25519
public key is 32 bytes in unpadded base64url. UTC whole-second timestamps
span ten minutes. Connect may reuse each proof for five minutes.

The authenticated origin's latest signed grant determines which identities
appear in `MeshView.edges` (field 4). Each `MeshEdge` carries the kind and
the proof JSON in `signer_proof`. An unavailable identity is omitted. Daemons
verify the Portal signature, kind, lifetime and service binding before use.
Only `gateway` may bind 10.77.0.2 and only `web-terminal` may bind 10.77.0.3.
Each request still requires local authorization. Gateway routes must match
the attached HTTP service and its signed public port. Withdrawal or replacement
closes active overlay connections. No overlay failure may fall back to a
legacy route. Browser terminal logins retain proof and SSH account checks.

Ingress control carriers (alpha.5). The gateway (ClientKind 3) and browser
terminal (4) open the existing authenticated control stream without a machine
ID. The relay uses the transport key ID and the requested role to fetch
`GET /internal/mesh-edge-view?kind=…&key=…` over mTLS before Welcome.
The API checks the registered key for that role. No user or machine identity
is inferred. Only pings, pongs and outgoing MESH streams are supported.

The initial and refreshed MeshView contain only destination cards in
neighbors, each with its machine ID and grant ID. Gateway cards also carry
current attachment IDs, service names and exact HTTP ports. Browser cards
never carry routes. A withdrawn destination closes its streams. Every MESH
stream still passes through the existing quota and revocation checks.
The recipient independently verifies the Portal service proof, signed key
binding and its local grants. LAB ingress is withheld until its signer chain
is verifiable. These preview roles do not switch any existing listeners.

### Scoped ingress deployment (Connect 2 preview)

Build `go build -tags connect2 ./cmd/hsulab-edge` and run a separate process
for each role. This binary uses the pinned CLI module's `pkg/connectedge`
library. It installs no CLI executable, host routes or DNS configuration.
Keep the existing listeners until both new paths pass cutover acceptance.

* Configure `CONNECT_EDGE_CLIENT_CA` on connect-api with a dedicated CA
  independent of the relay client CA. Keep internal mTLS enabled. Without
  this setting the existing relay mux is unchanged. Clients verifying under
  both CA sets are denied. Never issue ingress credentials under the relay CA.
* On each ingress set `CONNECT_EDGE_KIND` to `gateway` or `web-terminal`,
  `CONNECT_EDGE_LISTEN` to a private HTTP address behind the existing
  ingress, `CONNECT_EDGE_API_ORIGIN` to the internal HTTPS origin,
  `CONNECT_EDGE_API_CA` to its CA bundle and `CONNECT_EDGE_CERT` and
  `CONNECT_EDGE_KEY` to that role's mTLS certificate and Ed25519 private key.
  The public key must match its Portal registration. Set
  `CONNECT_EDGE_RELAY_HOST` to the TLS hostname on port 443,
  `CONNECT_EDGE_PORTAL_ORIGIN` to the Portal HTTPS origin and
  `CONNECT_EDGE_RP_ID` to its WebAuthn relying party ID. Restart only the
  affected process after key rotation.
* Only trusted ingress may supply route headers after forwardAuth. Keep
  browser traffic on the terminal's /v1/browser path. Never expose the
  gateway listener directly. Restore the previous upstreams before stopping
  a preview. No database rollback is needed for an ingress-only test.

GET /internal/edge-state?kind=gateway or web-terminal returns a complete
replacement with arrays machines, routes, terminalKeys and changes. The
API binds the leaf key to the role's Portal proof on every request. The
gateway receives only authorized route tuples. The terminal receives only
eligible machine keys, scoped login keys and applicable changes. Neither
can read the relay feed or directory. Only the terminal can POST browser
session.open and browser.refused events to /internal/audit. It never sends
relay presence. The gateway refreshes every three seconds. A failed refresh
withdraws the current state and disconnects the carrier. Routing changes
close only the affected paths. Portal signing keys come from the configured
origin, independently of relay hints. The target checks the service identity,
its local authorization and the terminal user's login proof.

**Terminal state push (approved 2026-12-13).** The web-terminal service
requests the same mTLS endpoint with `Accept: application/x-ndjson`. The API sends
one complete authorized state per line, starting with a fresh replacement.
It subscribes to the existing database feed notifications before reading,
coalesces bursts, and sends changes only when the scoped state differs.
No feed offset, global change hint or other role’s data crosses this stream.
A blank line is a keepalive every three seconds. The API checks the service
identity at updates and keepalives, reconciles periodically and recovers
missed changes after a listener outage. The edge bounds each frame to 16 MiB.
A missing initial snapshot, a stalled stream, a malformed frame or a disconnect
withdraws access and forces a fresh snapshot on reconnection. Older peers
can still exchange a single JSON replacement every three seconds.

### Connect 2 preview — shared machine history

For LAB only, submit the verified commitment, signature and active
administrator chain to Portal's POST /api/v1/connect-bridge/mesh-approval
before committing a policy. The identifier is (machineId, version, policyHash).
A retry must use the original salted payload. A different hash at that version
is a conflict. Each write requires a current administrator.

The same endpoint without approval returns a ten-minute STREAM proof for
the recorded identifier, signer and public key. Send one proof per version
in MeshMachine.approvals, in policy order, only to that LAB machine. A
recipient of a share receives only its target card and corresponding proof.
Verify the Portal signature, exact digest, machine, signing key, original
commitment and local chain. Never use a historical receipt to sign another
version. A LAB machine has no personal owner privileges and cannot use
personal grants on behalf of its registering administrator.

### Connect 2 preview — machine groups (approved 2026-12-13)

Current lab administrators manage groups in Connect. GET /api/v1/mesh-groups
lists the current groups for administrators. POST /api/v1/mesh-groups
submits a complete signed revision with its predecessor hash. Removing a
member withdraws its group access. Membership alone opens no ports. Both
machines must opt in through signed grants for that group.

Only administrators see the roster. The signing client salts each leaf
independently and signs the group commitment. Portal records the current
administrator's decision at /api/v1/connect-bridge/mesh-group-approval and
attests only the latest head for ten minutes. Each machine receives just
its pair with each eligible peer, the proof paths and the head attestation.
No historical roster, salts for unrelated members or signing chain travel
to the relay. A connected client withdraws access on removal. In the
absence of fresh evidence the group permission expires with its proof.

For the isolated ingress image use `docker build --target edge .`.
Run that image twice with distinct identities and the role-specific
environment above. The image contains no CLI, daemon, migration files or
deployment keys. The default image remains the API and relay. Keep public
routes on the current service until ingress and SSH acceptance is complete.

### Live network observations (approved 2026-12-14)

While the map is watched, the existing authenticated control connection carries MetricsMode.mesh_watch=true with interval_ms=2000. Metrics.mesh_traffic reports peer_id (node UUID, gateway or web-terminal), path (lan, direct, relay, unknown), tx_bytes, rx_bytes, tx_bps and rx_bps (bytes per second). The reporter comes from the authenticated carrier. Counters describe a link lifetime. They cannot authorize any action. Unsupported clients omit observations. Do not store this field in history. The internal mTLS endpoint GET /internal/mesh-network/live supplies SSE traffic snapshots of online pairs to the authenticated API. The timestamp is assigned by the relay. Do not forward credentials, payloads, endpoints or login names. All signed-in members may inspect network links and their live usage, without changing access to SSH, signing or management operations.

### Member network map (approved 2026-12-14)

GET /api/v1/mesh-network returns the non-removed machine directory and configured
inbound scopes to every authenticated active member. This read-only projection is
separate from machine detail, membership administration, and daemon discovery.
It confers no access, and it never includes SSH login names, key material, LAN
endpoints, signed documents, or group salts. The earlier group roster restriction
continues for the management API and daemon proofs. Members may now inspect
the eligible group machines in this map.

Each node includes its name, kind, owner username (empty for LAB), presence,
current Mesh IPv4 address (null without a matching signed enrollment), and whether
this viewer can open the existing full detail. Each grant points from a shared
selector to one target. A selector's members are source machine IDs, or the
logical ingress ID gateway or web-terminal. Omit self-links and, for user and role
selectors, same-owner personal pairs (covered by owner-machines). Group selectors
require signed opt-in at both ends. Ports are "all" or inclusive protocol ranges,
with an empty list denoting status only. SSH remains independently authorized.
The view shows configuration, not a prediction of connection success. Endpoints
enforce idle expiry, identity checks and current proofs.

A user, role or group selector that includes the caller carries `mine: true`
(2026-12-24, additive). It is published with its grants even when `members` is
empty, so a person without an enrolled machine sees the port shares made to them.
A user selector is the caller's when it pins their current chain root, a role
selector when they hold the role, a group selector when the group has a personal
machine of theirs, and a device-bound one only when the device is theirs too.
No one else receives an empty selector or its grants: a map never tells that a
share exists for another person, or for a role the viewer does not hold, before
an enrolled machine of theirs is a source of it.

GET /api/v1/mesh-network/live sends traffic SSEs for the signed-in member while
watching. Each event's items contain only the authenticated reporter, peer,
path, byte rates, cumulative counters and observation time. No additional
history is retained.

### 12.32 A request for SSH is answered by a share, and a code says when it ends (2026-12-24, owner approved)

**SSH requests.** An approved grant was bound to the requesting device's key. The web terminal connects with a key of
its own, so such a grant never opened a login: the signer had to share the machine as well, and the request stayed
pending for up to 24 hours.

- **Rule.** `POST /requests/{id}/approve` for a request that includes `SSH` accepts a signed policy version in which the
  requester has a share with SSH: grantee type user, the requester and their current chain root, no `deviceKey`, `SSH`
  among the permissions and at least one named account. The share may be new or the one they already have under its own
  ID. The request then records that grant, in the same transaction as the version.
- **Bounds.** The share gives nothing beyond the request and what the requester's active shares gave before. Permissions
  are within both (`VIEW` always is). Accounts are within both and include a requested one; a request that names none
  leaves the choice to the signer. The end is at most now + `durationSec`, or the end such a share already had. Anything
  else is `grant_mismatch`. The signer may give less: `FORWARD` may be left out, when only some services are opened in
  the Mesh policy.
- **Device-bound grants.** A device-bound SSH grant is refused with 422 `grant_device_bound`. Requests without SSH keep
  the binding rule of 12.1a unchanged.
- **Reach.** The share works from any of the person's devices, like every share. The clients say so before the signature.

**Enrolment codes.** `GET /enrollments/by-code/{code}` returns `expiresAt`, the end of the code on the server's clock.
Clients count from the draft's `issuedAt`, the same clock at that read, and never from their own.

No signed document, relay frame, daemon rule or migration changes.

### 12.33 A role grant may have no idle expiry (2026-12-24, owner approved)

The lab NAS is shared with every member once, for good. The owner, on its 30-day idle expiry:
「不需要连续三十天没人用就失效好不好？这别要。」

- **Rule.** In a Mesh policy (`hsulab.machine-policy/2`), a grant to a role has `idleExpiry` 30 or omits it. Omitted
  means the grant lasts until it is removed or reaches its `expiresAt`. Any other value is `mesh_idle_invalid`.
- **Unchanged.** 30 days stays the default for a new role grant. User and group grants still require 30.
- **Reach.** Holding the role is still checked, so a person who loses it loses the access.

Released daemons already treat an omitted `idleExpiry` as none. No document format, relay frame, daemon rule or
migration changes.

### 12.34 A reconnect gets the full catch-up (2026-12-25, owner approved)

After a network change a daemon reconnects while the relay still holds its previous carrier, which ends only at a
transport or idle timeout. Both carriers had the same `pathId`, so the new one became an additional carrier. It took
over control when the old one ended, but without the catch-up: the machine showed as connected and had no Mesh.

- **Daemon.** It draws a new `pathId` for every connection, not one per run. The relay therefore replaces the previous
  carrier at once (`Goodbye{replaced}`) and sends the catch-up of 12.25. `relay_session_replacements_total` and the
  `session.replaced` audit entry now also count these reconnects.
- **Relay.** When the active carrier of a path ends and another carrier takes over, the relay sends that carrier the
  full catch-up, ending with `ReplayComplete`, and starts its Mesh view. This covers daemons released before this
  change, after the old carrier times out (`TestPromotedCarrierCatchesUp`).

No message format, signed document or migration changes.

### 12.35 Revoking a signer keeps the machines connected (2026-12-25, owner approved)

Revoking a device or Passkey stopped Connect on all of its owner's personal machines, and signing again did not help.
The owner: 「修成你覺得最好的方式」.

**Principles.** A revoked key signs nothing new. What it did before stands once a live key has signed after it. The chain
root names the chain; it need not stay a live key.

1. **Newest signature.** Every version of `hsulab.machine-policy/2` holds the complete rules and names the hash of the
   version before it, so the signature of the newest version covers the history. It is the only signature that is checked,
   and its key must be live. Older versions are checked as a hash chain only. The enrollment bundle (genesis) needs valid
   signatures, but not live keys: the rules name its machine key.
2. **One machine at a time.** A machine whose own documents or facts do not verify is left out (`Snapshot.Refused`). It
   does not stop the others, and its name, address and ID stay reserved. A fault of the view or of the local machine still
   refuses the view.
3. **Current chain proofs.** No signature covers the chain proof next to it. Connect replaces the proof of a personal
   machine's newest version with the owner's current chain when it builds a view, so the position rule of 12.1a
   (`revokedAtChainSeq`, `revokedAtHeadHash`) can always be checked. The stored envelope stays as signed.
4. **The root is an anchor, everywhere.** A revoked root still identifies its chain: for Mesh views, neighbours, signer
   proofs, requester proofs, browser terminals, trust anchors, SSH certificates and logins, and account creation. Each of
   these checks the revocation of the key that signed or asks. A chain link signed by a revoked key counts when its
   position is below `revokedAtChainSeq` and the chain replays through `revokedAtHeadHash`.
5. **Removing a Passkey** in Portal is never refused. It ends the Passkey's sign-in at once, and from then on Connect
   accepts nothing new it signs: no device link, rules, delegation, join token or revocation, and Portal attests no proof
   by it. A browser key that it delegated signs nothing new either. What it signed before stands, so the member's own
   machines stay connected, until the key is revoked. Connections shared with other members need Portal's proof of the
   signer, so they need a new signature: the mesh draft reports the rules of such a machine as in rule 7. The dashboard revokes it
   first whenever another Passkey can confirm that; otherwise the Passkey page keeps listing it, with the action that stops
   it. When the removed Passkey is the chain root, Portal keeps its public key with the root
   (`ConnectChainRoot.retiredPublicKey`) and keeps listing its ID in `passkeyKeyIds` and in the trust anchors, revoked or
   not, so the chain stays bound to the member. The directory names it in `users[].retiredRootKeyId` (additive): it is
   bound, but not registered. A new chain root clears it. When the directory does not list a chain's Passkey root at all,
   Connect adds no key to that chain (409 `chain_root_unbound`) and the dashboard offers to start a new one. Portal counts the links of any other removed Passkey only once it
   is revoked.
   **A revocation counts only for the member whose chain it names**, in Portal, Connect, the relay and hsulabd: one
   computer may use the same key for two accounts, and nobody can revoke another member's key by listing it. Internal
   `device_key` and `session_key` changes always carry `userId`. A lab machine belongs to no person: revoking or resetting
   the chain of the administrator who enrolled it does not disconnect it.
6. **Chains sent to Portal** (`mesh-signer`, `mesh-approval`, `mesh-group-approval`). Connect sends the shortest prefix of
   the current chain that contains the signer's link and reaches the revocation position of every revoked key that signed
   a link in it (`devicechain.ProofLengths`), and no links for a root that signs itself. `keyId` names a link at any
   position. Portal is deployed first.
7. **Signing again.** The mesh draft sets `signerRevoked: true` when the key that signed a personal machine's newest rules
   is revoked or is a removed Passkey (rule 5), and then also `enrollmentChanged: true`, which released clients already treat as "review everything". No
   client may sign such a draft without showing the complete rules to a person: they may hold what a stolen key added.
   `GET /device-keys/{id}/revoke-preview` lists `connections`: `[{machineId, name}]`, the machines whose newest rules a key
   of the revocation signed. Lab machines are not affected: Portal's receipts attest their signers.

8. **Missed versions.** `hsulab.machine-policy/1` versions are accepted one by one. A daemon that names an older version in
   `Hello` gets every later version once, in order (`GET /internal/policy-versions?machine=&after=`, 50 at a time). Before,
   it got only the newest and refused it with `policy_version_gap`.
9. **Who uploads signs.** Connect accepts a new rule version only from the member whose key signed it. The reset by the
   machine's own key is the exception.
10. **Delivery to Portal.** Connect sends all signed revocations and then the chain roots. One entry that Portal refuses
    is reported by itself and holds back neither the other entries nor the chain roots.
11. **Upgrade.** `policy.json` of hsulabd v0.1.42 and earlier names no member in its revocation table. The new daemon does not
   read that table; the relay sends the signed revocations, which name the member, on every connection. Checked on
   2026-12-25: the entries in production are keys of chains that were reset, and none is in a current chain of the member
   who revoked it. A daemon is not downgraded.

**Not changed.** A machine whose newest rules a revoked key signed stays closed until a live key signs them: a stolen key
must not keep its last word. No signed document type changes.

### 12.36 A member's new Passkey signs at once (2026-12-25, owner approved)

A Passkey added in Portal could not manage the member's machines until a device of the chain approved it, and with every
device lost each machine needed `reset-lock`. The owner chose 「新增後立即能用」, told that whoever reads the member's mail
or compromises Portal can then control the member's personal machines, SSH included. An account with an authenticator
verifies with a strong method before it adds a Passkey.

1. **Portal-signed link.** A `hsulab.device-link/1` that adds a Passkey may carry exactly one signature of type `portal`,
   by a Portal member key, instead of a signature by a key of the chain (`pkg/policy/portallink.go`). It cannot add a CLI
   or MACHINE key and cannot start a chain; it may follow an implicit root. The Passkey is then an ordinary member: positions, revocation and 12.35 apply.
   It works for a chain with no live key left, so nothing needs a chain reset or `reset-lock` for that.
2. **Member keys.** Dedicated Ed25519 keys that sign nothing else. `GET /connect-bridge/stream-keys` lists them as
   `memberKeys` (the JWK form of `keys`). Portal is configured with the listed public keys and, apart from that, the one
   private key that signs. A key is listed at least two hours before it signs, longer than any verifier keeps a key set,
   and stays listed for good: links it signed must keep verifying. A STREAM key never signs a link, and a member key never signs a directory or a proof.
3. **Portal** signs with `POST /api/v1/me/passkeys/{id}/chain-link` `{payload}` → `{signature}`, for a browser session that
   may add a Passkey now. It parses the payload strictly and signs only when the document is canonical, names the caller,
   adds exactly this registered signing Passkey, and has no other effect. It is audited. Without a member key: 503
   `member_key_not_configured`, and the clients use the approval by an existing device.
4. **Connect** accepts the link on `POST /device-keys` like any other, with the member keys it reads from Portal, and only
   while Portal's directory lists the Passkey for that member: a signature has no end date, a registration has. A key that
   was revoked before still cannot join again.
5. **The dashboard** does this right after a Passkey is added, wherever it is added, and for 「開啟簽署」, without another
   prompt.
6. **Order.** Daemons released before this refuse a chain that holds such a link. Portal gets its member key only after
   every machine runs a daemon that knows the rule.
