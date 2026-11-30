# Working on hsulab-connect

Read `README.md` and `docs/PROTOCOL.md` first. This repository is the server side of HsuLab Connect.
The workspace rules in `../portal/devtools/AGENTS.shared.md` and `../portal/devtools/CODING_STYLE.md`
apply as well.

- **The server owns authorization, but machines decide access.** Connect and the relay store and
  forward signed documents and enforce coarse limits. They never produce a policy, grant or device-link
  signature. Access increases are checked by the target machine (`hsulabd`) against its pinned keys.
  Do not add server-side code that signs machine policy.
- **One writer per package.** Each package has one owner in a change; do not edit the same file from
  two parallel tasks. The shared contracts (`api/openapi.yaml`, `db/migrations`, `proto/`,
  `pkg/policy` documents and `docs/PROTOCOL.md`) have one owner at a time.
- **Generated files are never edited by hand.** `internal/api/gen`, `internal/store/db` and
  `proto/gen` are produced by `mise run generate`. `mise run check` fails when they are stale.
- **Never log keys, tokens, signatures or secrets.** Log stable error codes (see `pkg/policy/errors.go`),
  not payloads or key material. Tests use fixed, public test vectors and never real keys.
- **Product, security and contract changes need approval first.** This covers the protocol, signed
  document formats, limits, the API surface, retention, anything in `docs/PROTOCOL.md` marked as a
  proposal or question, and any change to the design decisions. Record the decision in
  `docs/PROTOCOL.md` before implementing it.
- **Signed-document rules are shared with the TypeScript dashboard.** Changes to `pkg/policy` or
  `pkg/jcs` must regenerate `testdata/vectors` and keep the format documented in its README.
- **Before committing run `mise run check`.** Do not commit or push without the maintainers' go-ahead.
