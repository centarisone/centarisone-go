# Constraints

The quality bar of `centarisone-go`. This file is not weakened to make a change pass.

## Floor

- Every case in `contract/auth/**/testcases/*.json` passes. An empty file, a skipped case, or a file
  without a test fails.
- `contract/` matches `SHA256SUMS`, with no missing or extra file.
- No test removed, skipped or made easier without the owner. No lint suppression without a reason.
- RS256 only. A token with an unknown `kid`, a wrong `iss` or `aud`, a past `exp` or a bad signature
  is refused. The keys are kept for a limited time, and read again on an unknown `kid` at most once
  in 10 seconds. Nobody waits for that read once it has run for 2 seconds. Only the check of
  tokens that just came from the token endpoint has neither limit.
- `state`, `nonce` and `code_verifier` come from `crypto/rand` and are never used twice. A wrong
  `state`, a wrong or absent `iss`, or an attempt of another client ends the callback before any request.
- The desktop client takes no secret and returns to a loopback address only.
- A code and a refresh token are sent once: no retry, no redirect, and no stop by the caller halfway.
- The API key goes only to the API origin, and an access token only to its configured origin.
- No secret, code, verifier, nonce, state or token in an error, a log line or debug output.
- On the sign-in, token and permission paths, an error never repeats text of a server.
  Of a transport it shows only which address could not be reached, and why.
- Each request has a time limit, and each answer a size limit.
- `gofmt -l .` prints nothing. `go vet ./...` and `go test -race ./...` pass. `make generate`
  changes nothing.

## Dependencies

Run time: `github.com/oapi-codegen/runtime` and `github.com/golang-jwt/jwt/v5`. Any other needs the
owner's yes. At 5.4.0, `golang-jwt/jwt` has no open advisory in OSV (2026-12-30).

## Needs the owner's yes

- Storage of tokens in the SDK.
- A helper for one web framework.
- A change to the checks of `state`, `nonce` or the redirect address.

## Exceptions

None.
