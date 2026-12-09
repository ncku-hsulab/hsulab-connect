# Working on hsulab-connect

Read `README.md` and `docs/PROTOCOL.md` first. This repository is the server side of HsuLab Connect.
The workspace rules in `../portal/devtools/AGENTS.shared.md` and `../portal/devtools/CODING_STYLE.md`
apply as well.

- **The server owns authorization, but machines decide access.** Connect and the relay store and
  forward signed documents and enforce coarse limits. They never produce a policy, grant or device-link
  signature. Access increases are checked by the target machine (`hsulabd`) against its pinned keys.
  Do not add server-side code that signs machine policy.
- **One writer per package.** Each package has one owner in a change; do not edit the same file from
  two parallel tasks. The shared contracts (`api/openapi.yaml`, `db/migrations`, the protocol module
  `hsulab-connect-protocol` (`proto/`, `pkg/policy` documents, `testdata/vectors`) and `docs/PROTOCOL.md`)
  have one owner at a time.
- **Generated files are never edited by hand.** `internal/api/gen` and `internal/store/db` are produced by
  `mise run generate`; protobuf code is generated in `hsulab-connect-protocol`. `mise run check` fails when they are stale.
- **Never log keys, tokens, signatures or secrets.** Log stable error codes (see `hsulab-connect-protocol/pkg/policy/errors.go`),
  not payloads or key material. Tests use fixed, public test vectors and never real keys.
- **Product, security and contract changes need approval first.** This covers the protocol, signed
  document formats, limits, the API surface, retention, anything in `docs/PROTOCOL.md` marked as a
  proposal or question, and any change to the design decisions. Record the decision in
  `docs/PROTOCOL.md` before implementing it.
- **Signed-document rules are shared with the TypeScript dashboard.** Changes to `hsulab-connect-protocol/pkg/policy` or
  `hsulab-connect-protocol/pkg/jcs` must regenerate `testdata/vectors` in `hsulab-connect-protocol` (`mise run vectors` there) and keep the
  format documented in its README. The protocol module is released separately; this repo pins a version.
- **Client and relay code stay apart.** Client-side protocol code (dial, path, memory, backoff, the
  signed-document verification used by clients) belongs in `hsulab-connect-protocol`. Relay listeners,
  admission, certificate reload and the server mTLS check stay in `internal/transportserver`. Neither
  module imports the other's server-only code.
- **Before pushing run `mise run ci`** (the CI entry point: a disposable PostgreSQL on a free port, then `mise run check` with the database tests). Do not commit or push without the maintainers' go-ahead.
