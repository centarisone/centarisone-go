# AGENTS.md

The CentarisOne SDK for Go: API client, sign-in, token checks and permission check, in one public
package `centarisone` at the module root. [README.md](README.md) shows how to use it.

## Where things are

- `client.go`, `auth.go`, `webhooks.go`: the API client, with an API key.
- `auth_web.go`, `auth_desktop.go`: the two sign-in clients. `auth_pkce.go`: what they share.
- `auth_oidc.go`: discovery and sending. `auth_jwks.go`: keys and signatures. `auth_tokens.go`: claims.
- `authz.go`: the permission check, by hand until the hub has an SDK document.
- `transport.go`: time limits, size limit, redirects and API retries. `secret.go`: redaction.
- `contract/`: a copy of the hub. `contract/auth/README.md` decides how auth behaves.
- `internal/generated/`: generated, never edited.

## Commands

`gofmt -l .`, `go vet ./...`, `make generate`, `go test -race ./...`. The bar is in
[CONSTRAINTS.md](CONSTRAINTS.md).

## Rules

- Change behavior in the hub's `auth/` first, then `make contract-refresh`. Never edit `contract/` here.
- Keep a value that is secret in a `Secret`, also in an unexported field.
- An error never repeats text from a server or a transport on the auth paths.
- `centarisone-cli` builds against this folder: run its tests after a change to the public API.

## Ask first

A new dependency, token storage, a helper for one web framework, and any change to `state`, `nonce`
or redirect address checks.
