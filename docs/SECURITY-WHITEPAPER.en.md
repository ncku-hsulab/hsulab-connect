# HsuLab Security Whitepaper

Version 1.4, 2026-12-25. [繁體中文](SECURITY-WHITEPAPER.md) is the primary version; if the two differ, the Chinese text governs.

This document describes how the HsuLab systems protect accounts, machines and data, what they trust, and which risks we accept. It describes the code in the public repositories as of the date above. Where a statement depends on a specific file, the file is named so it can be checked.

## Contents

1. [Scope](#1-scope)
2. [Threat model and trust roots](#2-threat-model-and-trust-roots)
3. [Identity and sessions](#3-identity-and-sessions)
4. [Authorization and administrators](#4-authorization-and-administrators)
5. [Connect architecture and the signing chain](#5-connect-architecture-and-the-signing-chain)
6. [SSH](#6-ssh)
7. [Web terminal](#7-web-terminal)
8. [Application gateway](#8-application-gateway)
9. [Data protection and retention](#9-data-protection-and-retention)
10. [Supply chain and release signing](#10-supply-chain-and-release-signing)
11. [Infrastructure](#11-infrastructure)
12. [Monitoring and incident response](#12-monitoring-and-incident-response)
13. [Accepted risks](#13-accepted-risks)
14. [Reporting a vulnerability](#14-reporting-a-vulnerability)

---

## 1. Scope

| System | Role | Repository |
|---|---|---|
| Portal | Accounts, sign-in, roles, notifications; OIDC and SAML identity provider; admin console; the application gateway's control plane | [hsulab-portal](https://github.com/ncku-hsulab/hsulab-portal) |
| Application gateway | Sign-in, access tokens and the signed identity header for `*.apps.hsulab.net` and custom domains | hsulab-portal (`apps/api/src/features/app-routes`) |
| Lab website | Public site, publishing workspace, calendar and bookings | [hsulab-web](https://github.com/ncku-hsulab/hsulab-web) |
| Connect API and relay | Machines, shares, signed documents, the SSH CA, the relay that carries machine connections | [hsulab-connect](https://github.com/ncku-hsulab/hsulab-connect) |
| Protocol module | Canonical JSON, signed-document rules, Noise, transports, the browser web terminal | [hsulab-connect-protocol](https://github.com/ncku-hsulab/hsulab-connect-protocol) |
| `hsulab` CLI and `hsulabd` | The user's command line, and the daemon on each machine that makes the final access decision | [hsulab-cli](https://github.com/ncku-hsulab/hsulab-cli) |
| Shared UI | Components used by the signed-in apps | [hsulab-ui](https://github.com/ncku-hsulab/hsulab-ui) |

Out of scope: other self-hosted services in the lab (their own authorization), operating-system hardening of hypervisors and the NAS, and physical security.

### Design principles

1. **Access increases need a signature the machine verifies.** On a personal machine, only the owner's Passkey-rooted device chain can grant access. A server cannot grant it directly; Portal can add a member's new Passkey to that chain.
2. **Most access reductions need no signature.** When the change arrives, recipients recheck open connections and close those that lost access.
3. **Connections between machines and SSH are encrypted end to end.** For public URLs, TLS terminates at the gateway.
4. **Administrators are a central role,** protected by strong sign-in, step-up verification and audit. This is the Tailscale and Teleport model. We do not claim that administrator rights survive a Portal compromise.

---

## 2. Threat model and trust roots

### 2.1 Components and what they hold

```mermaid
flowchart LR
  subgraph User["User devices"]
    B["Browser<br/>Passkey, non-extractable session key<br/>web terminal (WASM)"]
    C["hsulab CLI<br/>device key in the OS keychain"]
    L["local hsulabd<br/>this computer's machine key"]
  end
  subgraph Cluster["Lab cluster"]
    P["Portal<br/>accounts, roles, directory signing key"]
    G["Gateway agent<br/>access state in memory"]
    A["Connect API<br/>public keys, signed documents<br/>sealed SSH CA"]
    E["Connect ingress services<br/>public URLs, web terminal"]
    R["relay<br/>carries ciphertext"]
    DB[("PostgreSQL")]
  end
  subgraph Machine["Target machine"]
    D["hsulabd (root)<br/>machine key, verified policy<br/>final decision"]
    S["OpenSSH"]
  end
  B -- "HTTPS, session cookie" --> P
  C -- "HTTPS, OAuth tokens" --> P
  B & C -- "HTTPS, short-lived JWT" --> A
  P -- "signed directory snapshot" --> A
  A -- "documents, access changes" --> R
  D == "mTLS: QUIC / TCP / WebSocket" ==> R
  L == "mTLS" ==> R
  C -- "local" --> L
  L == "WireGuard, end to end<br/>direct when possible, else through the relay" ==> D
  B == "Noise + SSH in WASM<br/>encrypted all the way to the target" ==> E
  G -- "requests that passed the check" --> E
  E == "WireGuard through the relay" ==> D
  G -. "direct: HTTP in an approved network" .-> D
  D --> S
  P -- "pushed access state" --> G
  P & A --> DB
```

| Component | Holds | Never holds or does |
|---|---|---|
| `hsulabd` | Machine private key, the verified policy chain, its revocation table, a fresh directory snapshot | Other machines' keys |
| CLI | The user's device private key (Ed25519 and X25519) | Passkey private keys; they stay in the authenticator |
| Connect API | Public keys, signed documents, grants, audit, the SSH CA private key (sealed) | Any policy, share or device-link signature for a personal machine; machine private keys |
| relay | Presence, 24 hours of metrics in memory, routing state | Plaintext of forwards and SSH; authorization beyond coarse checks |
| Portal | Accounts, roles, sessions, Passkey public keys, the directory and gateway signing keys, the member keys | Members' device private keys; forwarded traffic |

The final check is always the target machine's `hsulabd`. Connect and the relay store and forward documents and enforce coarse limits. (`hsulab-connect/docs/PROTOCOL.md` §1)

### 2.2 Trust roots

| Root | What it anchors | Where it is checked |
|---|---|---|
| A user's Passkeys | The user's device chain, and through it every access increase on that user's personal machines | `hsulabd` and Connect (`pkg/policy`) |
| The Portal origin's TLS certificate | The Portal directory key set (who is a member, their roles, administrator status, chain roots, revocations), and Portal's member keys, which add a member's new Passkey to the device chain | `hsulabd` fetches the keys from the Portal origin over HTTPS and nowhere else |
| The machine key | The machine's identity on the relay (mTLS) and its signed host keys | relay, Connect, clients |
| The Connect SSH CA | SSH user certificates | `sshd` through `TrustedUserCAKeys` |
| The Portal gateway key | `X-HsuLab-Identity` for applications | Each application, through Portal's published JWKS |
| GitHub Actions OIDC and Sigstore | Release artifacts and images | `hsulab update`, `hsulabd`'s updater, Flux, the release receiver |

### 2.3 What we defend against

| Attacker | Goal | Main defence |
|---|---|---|
| Network observer or man in the middle | Read or change traffic | TLS 1.3, mTLS to the relay, end-to-end encryption (WireGuard, Noise) |
| Someone with a stolen password, mailbox or social account | Sign in as a member | Passkey-first sign-in, number matching for device approval, sign-in rate limits; an account with an authenticator app needs a strong verification before a Passkey can be added |
| Someone who controls the relay or Connect | Reach personal machines, read forwards | Increases need the owner's signature, verified on the machine; end-to-end encryption |
| Someone who controls Portal | Take over a member's personal machine | Only partly defended: Portal cannot sign with a member's existing keys, but it can add a new Passkey for the member and sign with that |
| A revoked user | Keep using an existing connection | The target machine cuts live connections, and the relay also cuts those it forwards; SSH certificates last one hour |
| Another local user on the target | Reuse someone's SSH certificate | A certificate works only on a tunnel that `hsulabd` opened for that person |
| An unauthenticated client on the internet | Exhaust the relay or API | Pre-authentication limits, QUIC Retry, bounded admission tables (§5.8) |

### 2.4 Not defended

- A full Portal compromise. The attacker gets account and website data and can make themselves an administrator, which gives root on lab machines that permit administrator root login (§4.3). The attacker can also add a Passkey for any member and use it to control that member's personal machines, SSH included.
- A compromise of the release pipeline or of the GitHub organization: a malicious release would be signed by our own workflow (§10).
- A compromised user device or machine, and malicious administrators. These are limited by revocation, audit and notifications, not prevented.

### 2.5 Assumptions

- Passkey authenticators are not compromised and perform user verification.
- Machine clocks are within five minutes of the relay's; beyond that `hsulabd` refuses (`pkg/policy/time.go`, `MaxClockSkew`).
- When enrolling a machine by code, the user compares the six fingerprint words shown on both screens.
- Browser WebCrypto, OS keychains and the TLS root stores are correct.

---

## 3. Identity and sessions

### 3.1 Sign-in methods

| Method | Notes |
|---|---|
| Passkey | The primary method. User verification required, discoverable credentials, no attestation collected. |
| Approval on another device | A signed-in device approves the new sign-in (§3.3). |
| Email code | Fallback. 8 digits, 10 minutes, 5 attempts; stored as an HMAC digest and compared in constant time; 60-second cooldown and a daily cap per purpose. Cloudflare Turnstile runs on the email step. |
| GitHub, Discord | Linked accounts. Provider IDs are unique; an email match never merges accounts. |
| Authenticator app (TOTP), recovery codes | Additional factors. A recovery-code sign-in is a member session without administrator rights or other high-risk actions; it may set up a replacement factor. After an administrator resets MFA, the session may only set up a new factor (5 minutes, no roles). |

The sign-in page answers the same way for unknown accounts. Portal is also an OIDC and SAML identity provider for lab applications; OIDC grants are bound to the central session and re-checked on refresh, token exchange and UserInfo.

### 3.2 Strong sessions

Each session records the factor that verified it. Passkey, an authenticator code, approval from a signed-in device, and GitHub or Discord sign-in from an account that has two-factor authentication turned on count as **strong**. Email codes, and OAuth from an account without two-factor, do not.

- **Administrators.** The administrator role counts only in a strong session. In a weaker session an administrator acts as a member, and the admin console asks for a step-up in place (Passkey, authenticator code, or a linked account with two-factor) before it opens.
- **INFRA routes.** Gateway routes in the INFRA zone (hypervisor, backup server, monitoring) require a strong Portal session; a gateway session for such a route is dropped when its Portal session stops being strong.
- **High-risk actions** need a strong verification within the last 10 minutes (`packages/recent-sign-in.ts`, mirrored in Connect as `auth.RecentSignInWindow` and pinned by a test). Granting or removing an administrator and disabling or deleting accounts always need a strong factor (`apps/api/src/http/context.ts`, `highRiskRefusal`). While an account has no strong factor, general high-risk actions accept an email code or a GitHub or Discord sign-in within 10 minutes. Only an administrator in a strong session can reset a member's factors.
- **Adding a Passkey** needs a sign-in or verification within the last 10 minutes. An email code is enough, also when the account already has a Passkey. An account with an authenticator app needs a strong verification or a recovery-code sign-in first (`apps/api/src/http/context.ts`, `addPasskeyRefusal`). The same rule applies to administrators: one without an authenticator app can also add a Passkey after an email sign-in, and use it to get a strong session. A public key can be registered to one account only.
- A step-up updates the current session's verification time and method, so it can change whether the session is strong. It never creates, extends or revives a session.
- Automation test accounts sign in with a key, never count as a person's step-up and can never be administrators.
- The Connect token Portal issues carries `amr`, the factor behind `auth_time`, so Connect can apply the same rule.

### 3.3 Approval on another device

- Eligible approvers are devices used in the last 7 days with push enabled, and devices that have Portal open.
- The new device shows a two-digit number; the approver picks the same number from three choices and confirms with a Passkey.
- A request lasts 2 minutes, is single use and is bound to the requesting browser. The approver sees the requester's browser and operating system, IP address and request time, without geolocation.
- If no device is eligible, the member falls back to an email code.

### 3.4 Sessions and API access

- Cookie `__Host-hsulab_session`: `HttpOnly`, `Secure`, `SameSite=Lax`. Lifetime 30 days. The database stores only the token's SHA-256.
- Every request re-checks that the session is not revoked or expired and that the account is active, so revocation, disabling and role changes apply at once.
- State-changing cookie requests must carry the Portal origin (403 otherwise). Requests with `Authorization: Bearer` never read cookies.
- The CLI signs in with OAuth (PKCE with a loopback redirect, or the RFC 8628 device grant). Access tokens last 5 minutes; refresh tokens rotate and last 30 days. A CLI session can be limited to Connect only, and is listed and revocable with the member's other sign-ins.
- API tokens for scripts are scoped, shown once, and can be rotated and revoked.

### 3.5 The browser signing key

A Passkey sign-in also authorizes a P-256 key that the browser generates with WebCrypto as **non-extractable**. It signs Connect documents for the rest of that sign-in, so routine changes need no further Passkey prompt.

- The delegation `hsulab.session-key/1` is signed by the Passkey and lasts at most 30 days. Sign-out or revocation ends it.
- For **high-risk** documents (granting SSH or administrator access, changing a machine's signers or owner) the session key counts only within 10 minutes of the Passkey that delegated it. After that the Passkey signs, or another device approves. Portal always asks for a Passkey to hand over a machine.
- A machine policy signed by a session key must have `issuedAt` at most 2 minutes old and at most 30 seconds ahead of Connect's clock, so a backdated time cannot stretch the high-risk window; for web terminal keys the limit is 5 minutes (`PROTOCOL.md` §12.11).
- A session key can never add a signing device, enroll a machine, open ports or change a machine group. A Passkey or an authorized CLI device signs those directly.
- Devices without a Passkey get no session key; they use approval on another device (`hsulab approve` in a terminal works too).

---

## 4. Authorization and administrators

### 4.1 Roles

Portal holds all accounts and role grants. Roles reach Connect and the machines through Portal's **signed directory snapshot**: members, status, roles, administrator status, current chain roots and device-key revocations. Applications still own their own object- and field-level authorization; showing an application in the directory is not authorization.

### 4.2 Administrators

Administrator is a Portal role.

- Granting or removing the role needs a strong verification within 10 minutes, is audited, and notifies the person concerned.
- Machines learn who is an administrator from the directory snapshot, which `hsulabd` verifies with the key set the Portal origin serves (§5.6).
- Unless the owner allows it, administrators cannot log in or connect to a member's personal machine (§4.4). They can view its details, shares and activity, reduce access, restart or update `hsulabd`, and remove the machine from Connect. None of these can widen access.

### 4.3 Machine kinds

| Kind | Owner | Who can increase access |
|---|---|---|
| Personal | One member | Only the owner's device chain |
| Lab | The lab | Current Portal administrators |

Current administrators manage lab machines. Enrollment grants no permanent ownership. The policy for SSH, services and administrator accounts is signed by an administrator listed among the machine's signers, and an existing signer adds a new one first; any current administrator can sign the connection rules. Administrator logins require SSH and an account allowed by the machine policy. Root must be explicitly listed and accepted by the host. When a demotion reaches the directory, the user loses administrator access and all their browser terminal keys are revoked. They can sign in again if another grant permits it.

A machine can be handed to another member or to the lab. A handover is one signed policy version; when the target is a person, they accept with their own signature first (`PROTOCOL.md` §12.1b, `pkg/policy/handover.go`). After a handover the old connection rules no longer apply; the new owner adds the machine again before opening ports, the web terminal or public URLs. If a Passkey can no longer join the owner's chain, root on the machine is the last trust anchor: `hsulab connect machine reset-lock` re-pins the machine to a new chain with the machine's own key.

### 4.4 Personal machines: grants and revocation

These **increases** must be signed by the owner's device chain and are verified by `hsulabd`:

- shares to members, roles or machine groups, with optional expiry; SSH can be shared with members only;
- approving access requests;
- allowing Portal administrators to log in: the local accounts they may use, and root (`policy.AdminAccessOf`, `PROTOCOL.md` §12.28);
- publishing services and enabling SSH.

**Sharing scope.** Each share lists the services or ports it covers, and the target machine checks every packet against it. The owner can also open all ports, which includes all TCP, all UDP and ping. SSH additionally needs named local accounts. A share never includes permission to publish a public URL.

- Access is one-way. For connections in both directions, both machines must grant access.
- Port access for members and machine groups stops after 30 days without use and must be granted again. Role grants default to the same limit, and the signer can turn it off. The owner's own other personal machines, SSH shares and public URLs have no idle limit.
- Direct, role and group grants can coexist. After one is withdrawn, reconnection through another may still work.
- Administrators sign machine groups. Joining a group opens no ports; each machine grants access separately. Group proofs last 10 minutes, so if updates stop arriving, access ends with the proof.

**Reductions** (stopping a share, turning off SSH, removing a service, stopping all administrator access at once, disabling a user, revoking a device, removing a machine) are one model, the **access change** (`internal/accesschange`, `PROTOCOL.md` §12.15). A change is recorded in one transaction, replayed to machines on every reconnect, and:

- for connections it forwards, the relay ends the streams the change covers and stops admitting the subject;
- the target `hsulabd` reapplies authorization after every revocation or policy change, and also every 30 seconds. Packets are checked one by one, and open SSH sessions are re-checked every 0.5 seconds and closed when no longer allowed;
- revoked keys and grant IDs are kept permanently, so an older policy cannot bring them back. A key revocation counts only for the member the revocation document names; listing someone else's key in one's own revocation does not affect them.

Removing a service without a signature takes it down and stops its public URL, but does not close a port the connection rules already open. To close it, stop the whole share or sign new connection rules. Owner reductions are folded into the next signed policy. A policy version clears only the reductions that were accepted before it, by feed order rather than by the signer-chosen `issuedAt` (`Policy.feed_seq`). Expired grants become access changes too, so expiry also ends live streams.

**Administrators on personal machines** (`PROTOCOL.md` §12.28)

- Three settings: SSH on the machine; SSH for Portal administrators (`adminsAllowed.sshAccounts`, without root); administrator login as root (`root` in that list). Whether an administrator can reach a service port depends on the shares to members, roles or machine groups in the connection rules.
- Turning any of them on is a high-risk signed version. Turning one off is a signed version too, for which a session key is enough, and `hsulabd` confirms it with `PolicyResult`. The unsigned `disable_admins` turns off every administrator setting at once and leaves SSH on the machine as it is; `hsulabd` does not report reductions, so clients can only show it as sent.
- Root is offered only when `hsulabd` reports that `permitrootlogin` in `sshd -T` allows it; `hsulabd` never changes the sshd configuration. This is not a login test: PAM or account rules can still refuse root.
- An administrator login needs a strong session and a fresh Passkey verification. Each certificate carries one account, and its key ID records the source (`admin`). Logins are audited and listed in the machine's activity.
- Administrators log in through the web terminal, and every stream carries its login account (`StreamHeader.ssh_account`). Turning off root ends only the administrators' root streams, and turning off administrator SSH ends only administrators' streams. Individual shares are unaffected.
- They have no end date (`adminsAllowed` has no `expiresAt`) and stay on until turned off.

### 4.5 Machine keys

A personal machine is linked into its owner's chain as a MACHINE key. A lab machine's key is recorded on the chain of the administrator who approved it but acts for nobody, and can use only machine-group grants. The target machine's signed policy decides which ports a key can reach. An owner can let their other personal machines reach selected ports or all of them; enrollment preselects all ports. This access does not include SSH login or administrator access.

Root on a personal machine can therefore reach the ports that the owner's other machines and its machine groups open to it, and ports others share with the owner or the owner's roles (except shares bound to another device). If a machine is compromised, remove it first, then review what the other machines allow. `hsulab connect ssh` goes through the local `hsulabd` to port 22 of the target, where the login also needs an SSH certificate for the person's own device key.

---

## 5. Connect architecture and the signing chain

### 5.1 Keys

| Key | Algorithm | Location |
|---|---|---|
| Passkey | P-256 (ES256) or Ed25519 | The user's authenticator |
| CLI device key | Ed25519 and X25519 | OS keychain; a 0600 file when there is no usable keychain, when a file is requested, or for automation accounts |
| Browser session key | P-256, non-extractable | Browser (WebCrypto) |
| Web terminal keys | Ed25519 and X25519, non-extractable, memory only | One browser tab |
| Machine key | Ed25519 and X25519 | `/var/lib/hsulabd/machine.key`, mode 0600, root |
| Machine WireGuard key | X25519 | `hsulabd` memory; new at each start, signed for at most 30 days |
| Ingress service keys | Ed25519 | Each ingress service; Portal attests the public key for 10 minutes at a time |
| Portal directory key | Ed25519 | Portal |
| Portal member key | Ed25519 | Portal; signs only the document that adds a member's Passkey |
| Portal → Connect token key | ES256 | Portal; Connect reads it through JWKS |
| Gateway identity key | ES256 | Stored encrypted by Portal; held in memory by the gateway agent, which signs each request's identity |
| SSH CA | Ed25519 | Connect database, sealed with AES-256-GCM under a key from the runtime secret |

Key IDs are `sha256:` followed by the hex SHA-256 of the public key bytes. The machine key is a file; hardware-backed (TPM) storage is not implemented.

### 5.2 The device chain

Each user has one append-only device chain.

- **The root is a Passkey** (`hsulab.chain-root/1`). An account without a Passkey cannot create a chain, and a CLI key can never be a root.
- A computer or a machine is added by an `hsulab.device-link/1` signed by an active key already in the chain.
- **A new Passkey signs at once.** When a member adds a Passkey in Portal, Portal's member key signs the link that adds it, without approval from another device (`PROTOCOL.md` §12.36, `pkg/policy/portallink.go`). A member key can only add a Passkey to an existing chain; it cannot add a computer or a machine, or start a chain. Portal signs only for a browser session that may add a Passkey now and for a Passkey registered to that account, and audits it. Connect accepts the link only while Portal's directory lists the Passkey, and a key that was revoked cannot join again. This also works for a chain with no valid key left, so the chain need not be reset.
- Portal publishes its member keys at the same address as the directory keys. Each key is listed at least two hours before it is used, so that Connect and the machines have it first. It is never taken off the list, because the links it signed must keep verifying.
- The root identifies the chain, and still does after it is revoked or removed. Each check looks at whether the key that actually signed is valid.
- Each link carries a sequence number and the previous link's hash, so links cannot be inserted or forked. A proof has at most 1024 links and a document at most 8 proofs (`pkg/policy/chain.go`).
- **Revocation** is a signed document, `hsulab.key-revocation/1`, that records the chain position at which the key was revoked. Connect, the relay and every machine refuse new signatures by a revoked key. Devices it added before that position stay in the chain unless they are revoked with it. A revocation cannot be undone. Revoking a Passkey needs another Passkey of the same chain, or an administrator's Passkey.
- **Removing a Passkey in Portal** takes effect at once and is never refused. The Passkey can no longer sign in, Connect accepts no new signature by it or by a browser key it delegated, and Portal signs no more proofs for it. What it signed before stays valid, so the member's own machines stay connected. Connections shared with other members need Portal's proof and must be signed again. When another signing Passkey can confirm it, the dashboard revokes the Passkey before removing it (`PROTOCOL.md` §12.35).
- To reset the chain, any Passkey that is registered to the account and was never revoked signs a new chain root within 10 minutes; it need not belong to the old chain. A reset ends every key it does not carry over. Personal machines keep trusting the old root until root on the machine runs `reset-lock`.
- If two verified revocations conflict at the same position, the key is refused on every fork (`hsulab-cli/docs/ARCHITECTURE.md`, "Conflicting revocations").

### 5.3 Signed documents

| Type | Signed by | Purpose |
|---|---|---|
| `hsulab.machine-policy/1` | The machine's current signers | Shares, services, SSH, the administrator settings |
| `hsulab.machine-policy/2` | A Passkey or CLI device key | Connection rules: who, which ports, SSH accounts, public URLs and the web terminal |
| `hsulab.mesh-card/1` | Signed together with the connection rules | Lets other machines verify this machine's identity; contains no connection rules |
| `hsulab.mesh-key/1` | Machine key | The machine's address and WireGuard public key |
| `hsulab.machine-group/1` | An administrator's Passkey or CLI device key | The members of a machine group |
| `hsulab.enrollment-approval/1` | The owner | Approve an enrollment; carries the first policy |
| `hsulab.chain-root/1` | The Passkey itself | Chain root |
| `hsulab.device-link/1` | An existing chain key; for a Passkey, also Portal's member key | Add a device |
| `hsulab.session-key/1` | The sign-in Passkey | Delegate to the browser signing key |
| `hsulab.terminal-key/1` | A Passkey, or a session key within 10 minutes | Authorize one web terminal |
| `hsulab.machine-authority-accept/1` | The new owner | Accept a handover |
| `hsulab.key-revocation/1` | A key of the same chain, or an administrator's Passkey | Revoke a device key |
| `hsulab.join-token/1` | The issuer's device key | Lab bulk enrollment (at most 7 days, 1000 uses) |
| `hsulab.host-keys/1` | Machine key | SSH host keys; clients pin them, no trust on first use |

### 5.4 Canonical form and signatures

- Documents are canonicalized with RFC 8785 JCS restricted to integers of magnitude at most 2^53−1; fractions and exponents are refused. Duplicate keys, unknown fields and trailing data are refused; times are `YYYY-MM-DDTHH:MM:SSZ`. Verifiers re-canonicalize and refuse any byte difference (`pkg/jcs`, `PROTOCOL.md` §3.2).
- A Passkey signs `base64url(SHA-256(document bytes))` as the WebAuthn challenge; the document type is inside the signed bytes. Checks: RP ID hash, UP and UV flags, type `webauthn.get`, challenge, allowed origin, `crossOrigin` not true. The signature counter is not used, because synced Passkeys report 0 (`docs/WEBAUTHN-CHALLENGE.md` in the protocol repository).
- The same rules and test vectors are shared by the Go verifier and the TypeScript dashboard (`testdata/vectors`).

### 5.5 Policy acceptance on the machine

`hsulabd` accepts a policy version only if (`PROTOCOL.md` §4.1):

1. the type and machine ID match;
2. the version is exactly the current version plus one;
3. `prevHash` equals the current head;
4. every signature verifies and every signer belongs to a signer chain of the **previous** version and is not revoked;
5. the document is well formed and names this machine's key;
6. `issuedAt` is no more than 5 minutes ahead of the local clock;
7. no revoked grant ID returns, and no grant has already expired.

**Connection rules** (`hsulab.machine-policy/2`, `PROTOCOL.md` §12.35): every version holds the complete rules and the hash of the version before it. Only the signature of the newest version is checked, and its key must be valid; older versions are checked as a hash chain.

- When a revoked key signed the newest rules, the machine's Connect connections close until a valid key signs them again. The client first shows the complete rules to a person, because they may hold what a stolen key added.
- Each machine is judged by itself. A machine whose documents do not verify is left out; the others stay connected.
- Portal attests the signers of lab machines. Revoking a key of the administrator who enrolled one does not disconnect it.
- Connect accepts a new version only from the member whose key signed it. A machine that was offline gets the versions it missed in order when it reconnects.

A refused document never enters state; the machine keeps its last valid policy. Connect checks the same rules before storing, and checks the high-risk rule for session-key signatures; `hsulabd` checks it again.

### 5.6 Directory snapshots

- Signed by Portal's Ed25519 keys. `hsulabd` takes the key set from the Portal origin over HTTPS with the system's TLS roots; a key that leaves the set stops verifying at once. Keys relayed by the relay are ignored.
- A snapshot is fresh for 5 minutes after `issuedAt` and refused if more than 2 minutes in the future. A persisted generation and time watermark refuses older snapshots after a restart.
- **Fail closed:** without a fresh snapshot that lists the user's current chain root, user grants, roles, administrator status and trust anchors do not apply. A disabled account loses access at the latest when the fresh window ends, and at once when the access change arrives.

### 5.7 Transports

- ALPN `hsulab-connect/1`. The machine (or CLI) starts QUIC on UDP 443, TLS 1.3 over TCP 300 ms later, then WebSocket and the configured WebSocket tunnel at successive 300 ms intervals. Each attempt has its own deadline from launch. QUIC and TCP get 3 seconds each, and each WebSocket mode gets 20 seconds. The first to connect wins. The winner is remembered per network, and after a fallback QUIC is retried every 5 minutes (`pkg/transport`).
- TCP 443 is passed through by SNI; TLS ends at the relay.
- mTLS: the client certificate is self-signed by the machine key (or the CLI device key); the relay pins the public key from Connect and admits only active keys. A newer connection from the same machine replaces the older one.
- **Through TLS-inspecting proxies** (cloud sandboxes such as Codex cloud, for example) the client uses the WebSocket tunnel, shown in Portal as 「WebSocket（經代理）」 (`PROTOCOL.md` §8.1a): an ordinary HTTPS WebSocket to `connect.hsulab.net/v1/tunnel`, which the proxy may decrypt, and inside it the relay's own TLS 1.3 with the client certificate. The client trusts the inner certificate only if it chains to the tunnel CA built into the client, never the system roots, so a proxy CA installed on the machine cannot impersonate the relay. The proxy sees the destination, the timing and the volume, never the content. The tunnel endpoint answers nothing before the inner handshake, which must finish within 10 seconds; upgrades are rate-limited and capped per source.

### 5.8 Relay and API limits

Every limit has a regression test (`PROTOCOL.md` §12.21, audit F1–F11):

- Frames are read in 32 KiB chunks up to their limit; at most 64 data streams per connection wait for their header.
- QUIC verifies the source address with a Retry before any TLS work. The admission table is a bounded LRU of 65,536 sources (an IPv4 address or an IPv6 /64).
- A failed mTLS handshake blocks its source for 1 s, doubling up to 60 s; an unknown key is blocked by key, so others behind the same NAT are not affected.
- Daemon control messages: 20 per second, burst 100, per connection.
- Data streams: 4,096 per machine, 256 per requesting user, 64 per requesting device.
- Connect API: every request body must arrive within 60 s; unauthenticated routes check their rate limit first and read at most 16 KiB. Enrollment and device-link codes are 10 characters (about 49.5 bits) from a 31-letter alphabet; lookups are limited per user after 10 misses a minute.
- Portal JWKS: shared fetches with back-off; a key set older than 24 hours is not used.
- HTTP routes: `Set-Cookie` from a route target loses its `Domain` attribute, so a route cannot set cookies on other hosts.

On the machine, `hsulabd` allows at most 64 streams before their handshake and 1024 open streams per relay session, 32 concurrent SSH sessions through Connect, 8,192 tracked network flows, 4 concurrent commands and one update at a time, and rate-limits the logging of refusals that peers cause.

### 5.9 End-to-end encryption

- Connections between machines use WireGuard. They go direct when possible; otherwise the relay forwards the ciphertext. Each machine signs its own WireGuard public key, and the other side verifies it against signed enrollment data. The relay cannot substitute a key.
- The target machine checks every packet against the source machine's key, the port, the grant and its expiry. The relay and Connect can change a machine's address, but they cannot make one machine pass for another.
- Machines of the same owner verify each other through the signing chain. For other people's machines, lab machines, machine groups and ingress services, a machine also relies on proofs that Portal signs for 10 minutes. Someone who controls both Portal and Connect could forge those identities.
- When a machine sets up a link to another machine, it queries Cloudflare's STUN service to prepare a direct path, even on the same LAN. Cloudflare sees the source IP address and port, not the peer or the content.
- Web terminal streams use `Noise_IK_25519_ChaChaPoly_BLAKE2s` (`pkg/noise`). The initiator is the browser tab and the responder is the target machine; both static keys are pinned by signed documents. Before connecting to `sshd`, the target checks the requester proof against its chain state, the share, its revocation table and its clock.
- For public URLs, TLS ends at Traefik, and after the gateway checks access there are two paths. Through the relay path, Connect's ingress service carries the request to the machine over WireGuard: Traefik and the ingress service see plaintext, the relay only ciphertext. With the automatic and direct-only settings, when the machine is in an approved network, Traefik connects to it straight over HTTP. That hop is not encrypted, and others on that network could read or change the traffic. To encrypt all the way to the machine, choose the relay-only setting.
- Every member can see the network map: machine names, owners, addresses, whether each machine is online, open ports and who they are open to, and live traffic volumes between machines. Traffic content is never shown.

### 5.10 Machine reports

Inventory, metrics, service state and command results are plain protobuf frames on the machine's mTLS connection. The relay attributes them to the machine of the authenticated connection; no payload chooses the machine. SSH host keys remain signed by the machine key, and Connect verifies them itself, refusing older host-key documents. Hardware facts never include serial numbers, UUIDs, asset tags or MAC addresses.

### 5.11 Machine management

The relay can ask a machine to report, restart, update or remove itself. An update installs only the latest release whose signature verifies (§10). There is **no remote command execution**. A remove command uninstalls `hsulabd` and deletes its state (including the machine private key and policies) and the SSH configuration it wrote. Local accounts, home directories, passwords and existing SSH keys stay.

---

## 6. SSH

Connect uses the machine's own OpenSSH server. `hsulabd` writes one configuration file, `/etc/ssh/sshd_config.d/50-hsulab.conf`, and the principals script it calls (`internal/daemon/sshd/dropin.go`):

```
TrustedUserCAKeys <Connect SSH CA public key>
AuthorizedPrincipalsCommand /usr/local/libexec/hsulabd-principals %u %i %C
AuthorizedPrincipalsCommandUser nobody
```

- CLI device SSH certificates last **1 hour**. Their key ID is `userId:grantId:<device key ID>` (the grantId of an administrator login is `admin`): Connect issues them only for a person's device key (`deviceKeyId` is required) and never for a MACHINE key.
- `AuthorizedPrincipalsCommand` is a small root-owned script that runs `hsulab connect ssh principals` as `nobody`. With `%C` (both endpoints of the connection) it finds the `hsulabd` tunnel that carried the login, and refuses when there is none. A web terminal tunnel is bound to one terminal key, one grant and one account. A `hsulab connect ssh` tunnel is opened by another personal machine of the owner and accepts any active CLI key on that owner's chain, limited to the accounts the grant lists. A login from the LAN with a Connect certificate, or through someone else's tunnel, is refused.
- For SSH through Connect, `hsulabd` starts a separate `sshd -i` for each connection, which accepts certificate logins only. The file above is also loaded by the machine's existing `sshd`: it trusts the Connect SSH CA, but the principals script refuses every certificate login that did not arrive through an `hsulabd` tunnel.
- Other members and administrators log in through the web terminal. `hsulab connect ssh` is for the owner's own personal machines, and the target must list the allowed local accounts.
- The principal index and tunnel table are `0640 root:<nobody's group>`.
- Local accounts follow the member's username unless the owner maps another; system and reserved names are never used automatically. Accounts can be created only on a machine with shared-server mode turned on, with an explicit mapping and the person's confirmation. The same-name default only covers existing accounts. Withdrawing a share leaves accounts and home directories intact.
- Revoking a share, an SSH permission, a device or a user ends the live SSH session (§4.4).
- Host keys are pinned from the machine-signed `hsulab.host-keys/1`, so the client never trusts on first use.
- Existing keys and passwords on the machine keep working. Connect does not govern SSH that does not go through it.

---

## 7. Web terminal

Members can open an SSH terminal on a machine in the browser. It is end-to-end SSH, not a server-side terminal.

- Noise and SSH run in the browser as WebAssembly (`cmd/webterm` in the protocol module). Portal, Connect and the relay see only ciphertext.
- Its keys are generated with WebCrypto, non-extractable and held in memory; closing the tab destroys them.
- A terminal key (`hsulab.terminal-key/1`) is for SSH on one machine only and cannot open Connect port connections. It lasts at most 8 hours and can open new streams only within 10 minutes of issue; a later connection needs a new key and may require a fresh Passkey check. An open terminal needs no ten-minute prompts. Sign-out, revocation or expiry ends access. Its certificate carries a `source-address` restriction.
- Before dialing, the terminal verifies the machine's signed enrollment bundle against the owner's Passkey key IDs and pins the signed host keys.
- The page is served with `Cross-Origin-Opener-Policy: same-origin` and a strict CSP: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'`, connections only to Portal and Connect, no framing, no forms (`deploy/dashboard.conf` in Portal).
- Limit: Portal serves the code. A compromised Portal could serve a malicious terminal; end-to-end encryption does not protect against that (§13).

---

## 8. Application gateway

Routes under `*.apps.hsulab.net`, `*.int.hsulab.net` and approved custom domains go through Traefik and a gateway agent that Portal controls.

- **Website access.** Only the machine owner or a Portal administrator can attach a gateway route to a Connect machine. The signed service policy must permit website routing before traffic flows. Withdrawing a private share leaves the site online. Gateway rules determine anonymous access. Protect direct access to the upstream separately.
- **Signed configuration.** Members manage the routes of their own apps, and a saved change takes effect at once. Only administrators can change the lab and infrastructure zones, hosts under lab domains, and approved networks. Portal checks and signs the whole configuration; the agent verifies the signature and the upstreams itself and replaces its file atomically. Metadata, loopback, control endpoints and self-targets are always refused as upstreams.
- **Decisions in memory.** Portal pushes the access state; the agent decides each request locally without calling Portal or a database. New requests use the updated state after delivery. Check existing long-lived connections separately. The signed state is usable for at most 300 seconds from its issue time; after that, protected routes fail closed while public routes keep working.
- **Cookies.** Each route has its own host-only cookie (`HttpOnly`, `SameSite=Lax`, `Secure`), never a cookie on `.hsulab.net`. A route's managers can sign everyone out of it.
- **Access modes.** No sign-in; single sign-on, optionally limited to roles; external people by email code or magic link, through an allowlist, patterns, invitations or approval. Guests admitted by a rule lose access when the rule no longer admits them.
- **Identity header.** `X-HsuLab-Identity` is an ES256 JWS valid for 60 seconds with `aud` set to the route's host. Applications verify it against Portal's published JWKS; the plain `x-auth-request-*` headers are not trustworthy on their own (`docs/GATEWAY-IDENTITY.md` in Portal).
- **Tokens.** Personal access tokens follow their owner's current access; service tokens are bound to a route's token rules. Path rules are a prefix plus HTTP methods.
- **Directory lookups.** An application can list the people who can open it now, and look up people who used it and later lost access, for about 90 days, so it can disable their accounts. It cannot find anyone else. An application open to all members can therefore list every member.
- **Temporary routes** (`hsulab service --temporary`, or its alias `hsulab expose`) are deleted about two minutes after the command's last heartbeat, so a crashed process leaves nothing published.

---

## 9. Data protection and retention

### 9.1 Storage

- Portal, the website and Connect each have their own PostgreSQL database. Each database has a schema-owner role used only by migrations and a runtime role limited to data changes (no DDL, no `TRUNCATE`, cannot disable triggers). `CONNECT` is revoked from `PUBLIC`.
- Session tokens, email codes and recovery codes are stored only as hashes; the SSH CA key is sealed with AES-256-GCM; calendar-feed tokens are stored as a hash plus an encrypted copy so they can be shown again.
- Private media is in private object storage and served through the application's own authorization. Website drafts, internal pages, attachments and previews follow the same permissions as published content.
- The website sanitizes rich text and imported HTML on the server against an allowlist; scripts, event attributes and unsafe URLs are refused regardless of the author's role.

### 9.2 Backups

| Backup | Schedule | Contents |
|---|---|---|
| Hourly | Minute 17 of every UTC hour | Logical dumps of the Portal, website and Connect databases |
| Daily | 19:10 UTC | Databases, private object storage, runtime secrets, workloads and images |
| Release | Before each migration. Writers are stopped for Connect and for migrations that change existing structures | Same as the daily backup |

- Exports are encrypted (CMS, AES-256-GCM, RSA recovery public key). The decryption key is not in the cluster.
- The NAS receiver checks length and SHA-256 before acknowledging. Backups are root-only and kept at least 30 days.
- Backup Jobs run as non-root without hostPath or Kubernetes write access; their network policy allows only the databases, storage, the Kubernetes API and the receiver. GitHub Actions holds no credential for the NAS or the cluster.

### 9.3 Retention

| Data | Kept |
|---|---|
| Portal audit log, website activity log | 60 days; website entries about account creation and linking are kept |
| App route change history | 180 days; the current revision is always kept |
| Other Portal and website history, notifications and the notification log | 30 days |
| Connect audit, decided requests, cleared access changes, grant history | 30 days |
| Connect session activity | 30 days, at most 5,000 entries per machine |
| relay metrics | 24 hours, memory only |
| Backups | At least 30 days |

Only content grows without bound. Access changes still in force are state and are kept.

---

## 10. Supply chain and release signing

- **CLI and daemon.** GitHub Actions builds `hsulab`; `checksums.txt` is signed keyless with Sigstore, with GitHub build provenance. `hsulab update`, the install scripts (when `cosign` is present) and `hsulabd`'s updater accept only a signature from the `release.yml` of `ncku-hsulab/hsulab-cli` at a version tag (issuer `https://token.actions.githubusercontent.com`) and an archive that matches its checksum (`hsulab-cli/internal/update/verify.go`).
- **Automatic updates.** `hsulabd` installs a new release once no SSH or forward session has been open for 10 minutes, and at the latest 24 hours after it first sees the release. A machine can opt out.
- **Server images.** Portal, the website and Connect sign their image digests and their release metadata keyless with Sigstore. Flux verifies the metadata, and the in-cluster release receiver runs `cosign verify` on every image, requiring the repository's `release.yml` at that exact tag, **before** any change. A failed check changes nothing.
- **Recovery dispatch.** A manual re-run of the release workflow deploys only a published version that passed CI; Connect further limits this to the latest release or the one before it. Who can dispatch workflows or push version tags can deploy; those rights are kept to the maintainers.
- **Deployment order.** Flux pulls release metadata only. The receiver runs backup → migration → update and never runs code or manifests supplied by an artifact. Images are deployed by digest.
- **Builds.** Third-party Actions are pinned by commit SHA. Images install dependencies with `bun install --ignore-scripts`. Portal and website CI audits dependencies.
- **Open source.** The CLI and the protocol module (MIT), Connect, Portal, the website and the UI library are public, so client and server behaviour can be reviewed.

A valid signature proves that our workflow built the artifact from our repository. It does not prove the artifact is harmless (§13).

---

## 11. Infrastructure

- **Hosting.** Production runs on lab-owned hardware: a K3s cluster on Proxmox, with PostgreSQL and private object storage in the cluster and encrypted copies on the lab NAS.
- **Ingress.** The public website and Portal are reachable from the internet only through Cloudflare; the origin accepts those hostnames from outside the lab only from Cloudflare's edge. Connect, the relay and gateway routes are served directly. Internal routes (`*.int.hsulab.net`) are reachable only from the lab network and VPN.
- **Traefik.** Its RBAC is scoped: cluster-wide it reads only IngressClasses, Nodes and Namespaces, and it reads routes and Secrets only in the namespaces that hold routes.
- **Pods.** Portal and website pods are configured to meet Pod Security `restricted`: non-root fixed UIDs, read-only root filesystems, no capabilities, seccomp `RuntimeDefault`, resource limits. Release Jobs run non-root with seccomp. Default-deny network policies allow only the needed paths.
- **Secrets.** Kubernetes Secrets, read only by the containers that need them. The GitHub App private key and Cloudflare token used for inventory are given only to the inventory container.
- **Rate limits.** Normal use and the CLI never hit a limit. Strict limits apply only to sign-in, mail and push: at the edge (per client address, IPv6 by /64) and in the application. Too many sign-in requests from one address outside the trusted networks, or too many wrong codes for one account, block for 15 minutes, then 1 hour, then 1 day for repeats within 24 hours.
- **Browser policy.** Frame denial, `base-uri`, `object-src` and `frame-ancestors` restrictions, no referrer, HSTS; the website sends its own nonce-based CSP.

---

## 12. Monitoring and incident response

### 12.1 Audit

- Portal audits sign-ins, role and administrator changes, factor changes, tokens, application and route settings, and deletions.
- Connect audits enrollments, policies, shares, access changes, SSH certificates, terminal keys and handovers.
- Documents signed by a browser session key produce a notice to the signer. Documents signed by automation test accounts are audited.

### 12.2 Alerts and notifications

- Prometheus alerts reach people through Portal's notification system. Only **critical** alerts notify; a resolved alert updates its notification in place.
- Alerts, background jobs, automation accounts and administrator security events go only to administrators who turn on **IT 通知** (IT notifications). It is off by default.
- Portal sends no notification email unless a member turns it on for a category; administrators can force email for a single announcement. The website emails meeting invitations and booking results by default.
- Members and administrators can see every notification of the last 30 days, with each channel's result, on the **通知紀錄** page.
- Grafana shows sign-in activity and Connect traffic per machine and per user. A daily in-cluster job compares the CLI's vendored API contracts with production and alerts on drift.

There is no SSH session recording or command logging.

### 12.3 Response tools

Incidents are handled by the lab's administrators. The tools are:

| Situation | Action | Effect |
|---|---|---|
| Account compromised | Disable the account, or reset its factors | Sessions end; the directory marks the user disabled and machines end their streams |
| Device or Passkey lost | Revoke the device, or stop signing with the Passkey. If a lost computer is enrolled in Connect, remove that machine too. If every device is lost, sign in to Portal, add a Passkey, then revoke the lost devices | The key can no longer sign or log in over SSH; machines whose newest rules it signed disconnect until the rules are signed again; removing the machine ends its Connect network access |
| A site should no longer be accessible | Disable or delete the affected routes and check other entry points | Once applied, the gateway stops forwarding new requests. Signing everyone out ends sessions but leaves anonymous paths accessible |
| Machine compromised | Remove the machine | Its grants are revoked and its connection is refused |
| Bad release | Portal, website and Connect: dispatch `release.yml` with an earlier version. Gateway agent and docs site: pin the previous digest in the infra repository | Portal, website and Connect deploy the earlier version after its signature verifies; for the gateway agent and docs site, Flux applies the pinned digest. Databases are not rolled back; restore the release backup if the schema is incompatible |
| Data loss | Restore from the encrypted backups | Runbook in Portal's `deploy/k8s/README.md` |

---

## 13. Accepted risks

| Situation | Consequence | Why we accept it |
|---|---|---|
| Portal is compromised | Account and website data; the attacker can become an administrator and get root on lab machines that permit administrator root login; they can also add a Passkey for a member and control that member's personal machines, SSH included | The Tailscale and Teleport model. A member who lost every device can recover without visiting each machine |
| Someone can read a member's mail | They can sign in with an email code, add a Passkey and control that member's personal machines, SSH included | A member can always recover access through their mailbox. With an authenticator app, adding a Passkey needs a strong verification first, which raises the bar |
| Portal serves malicious front-end code | It can use the browser session key during a member's sign-in, including high-risk documents within 10 minutes, and can serve a malicious web terminal | Signatures produce notices, so misuse is visible after the fact |
| The relay is compromised | Metadata, denial of service, delayed reductions; it can forge plain machine reports (for example a command result) | It sees no plaintext and cannot increase access. Host keys stay signed. Targets also re-check streams themselves. |
| The release pipeline or GitHub organization is compromised | A malicious release is signed by our workflow and auto-updates onto machines | Signatures prove provenance, not intent |
| Portal's certificate can be issued to someone else | They could serve a different directory key set to `hsulabd` | The same trust as Teleport and Headscale place in their control server |
| A member device or a machine is compromised | Its keys can be misused; any local account can use that machine's Connect network access, though SSH login still needs a separate certificate | The device can be revoked and the machine removed. Enroll only single-user computers as personal machines; enroll shared computers as lab machines, with access from machine groups |
| Machine key in a file | Root on the machine can copy it | TPM storage is not implemented. The key reaches only the ports other machines open to it, and cannot log in over SSH |
| SSH outside Connect | Existing keys and passwords are not governed | Kept so nobody is locked out |
| Fingerprint words not compared | A member may approve the wrong machine | Relies on the member comparing six words |
| Someone can read the mail of an administrator whose account has no authenticator app | They can sign in with an email code, add a Passkey and gain administrator rights in Portal | Administrators too can recover access through their mailbox. With an authenticator app, the mailbox alone is not enough to sign in or to add a Passkey; we recommend one for every administrator |
| Malicious administrator | Portal administration and the administrator accounts allowed by machine policy | Strong sessions, audit and notifications; not technically prevented |
| Revoking a device or Passkey that signed connection rules | Personal machines whose newest rules it signed lose their Connect connections until a valid key signs them again; other machines are not affected | Fails closed: rules signed by a stolen key must not stay in force |
| A Passkey that is removed but not revoked | Only Connect refuses its new signatures; rules it signed before stay valid | Removal does not disconnect the member's own machines. Revoke a lost or stolen Passkey, so that the machines refuse it themselves |

Further detail and per-component accepted risks: `hsulab-cli/docs/AUTHENTICATION.md` ("Accepted risks"), `hsulab-connect/docs/PROTOCOL.md` §12.

We have no external audit or certification.

---

## 14. Reporting a vulnerability

Use GitHub private vulnerability reporting in the repository concerned: **Security › Report a vulnerability**. Do not open a public issue, pull request or discussion. Each repository's `SECURITY.md` lists its scope and supported versions.

| Component | Repository |
|---|---|
| Connect API, relay, SSH CA, this whitepaper | [hsulab-connect](https://github.com/ncku-hsulab/hsulab-connect/security/advisories/new) |
| Protocol, signed documents, web terminal | [hsulab-connect-protocol](https://github.com/ncku-hsulab/hsulab-connect-protocol/security/advisories/new) |
| CLI, `hsulabd`, install scripts, updates | [hsulab-cli](https://github.com/ncku-hsulab/hsulab-cli/security/advisories/new) |
| Portal, sign-in, gateway, admin console | [hsulab-portal](https://github.com/ncku-hsulab/hsulab-portal/security/advisories/new) |
| Lab website | [hsulab-web](https://github.com/ncku-hsulab/hsulab-web/security/advisories/new) |
| Shared UI | [hsulab-ui](https://github.com/ncku-hsulab/hsulab-ui/security/advisories/new) |

Include the component and version, reproduction steps, the impact and the account or URL you tested with. Test only with your own account and data; do not run denial-of-service tests or scan the lab's networks. We reply as soon as we can, and credit reporters in the advisory once fixed unless they prefer not to be named.
