# CentarisOne Go SDK

Official Go client for the CentarisOne API, modelled on the Stripe Go library: a small
`centarisone` package at the module root, typed response structs generated from the OpenAPI
contract, one error type, retries, idempotency keys and a local webhook signature helper. It also
signs people in, checks access tokens and asks for permission decisions.

The public contract is the OpenAPI hub, not the server code:
[`centarisone/openapi`](https://github.com/centarisone/openapi/blob/main/openapi.yaml).
It describes `GET /v1/auth/session` and `GET /v1/status`. V1 of this SDK wraps the first one.
Other domains arrive when the hub grows a path for them.

API keys, both paths of `/v1` and `NewClient` go away before the first release. Do not start with them:
a service uses [`ServiceClient`](#call-an-api-from-a-service).

## Status

Local only. The GitHub repository `centarisone/centarisone-go` stays empty until the owner says
`gas push go sdk`. Nothing here is published.

## Requirements

- Go 1.27.5 (pinned in `go.mod`)
- `oapi-codegen` v2.9.0, pinned as a `tool` dependency in `tools/go.mod`, a separate module so
  the generator's dependencies stay out of the SDK's `go.mod`. No separate install:
  `go tool -modfile=tools/go.mod oapi-codegen -version` prints the pinned version.
- The OpenAPI hub checked out next door at `../openapi`, only to refresh the vendored contract

## Usage

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/centarisone/centarisone-go"
)

func main() {
	client := centarisone.NewClient(
		"sk_test_123",
		centarisone.WithBaseURL("http://localhost:20010"),
		centarisone.WithMaxRetries(3),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := client.Auth.GetSession(ctx)
	var apiErr *centarisone.Error
	if errors.As(err, &apiErr) {
		log.Fatalf("%s: %v", apiErr.Code, apiErr)
	}
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("%s in %s\n", session.ID, session.Environment)
}
```

`WithHTTPClient` swaps the underlying `*http.Client`. `WithMaxRetries` defaults to 2. The client
retries `429` and `503` with exponential backoff and honours `Retry-After` on `429`.

### Changed for users of `NewClient`

- Each attempt ends after 30 seconds when your `http.Client` has no `Timeout`. Set one to change it.
- An answer over 1 MiB is refused.
- A redirect to another origin is refused, so that the API key stays with the API.

## Sign in from a web application

The examples from here on leave out error handling, so they do not compile as pasted: check every `err`.

For an application with a server that keeps a client secret. It needs no API key.

```go
web, err := centarisone.NewWebClient(centarisone.WebClientConfig{
	Issuer:        "https://auth.example.com",
	ClientID:      os.Getenv("CLIENT_ID"),
	ClientSecret:  centarisone.NewSecret(os.Getenv("CLIENT_SECRET")),
	RedirectURI:   "https://app.example.com/callback",
	ProjectNumber: "1234567890123456",
})

// Start: store the attempt under a random key, and give that key to this browser only.
attempt, err := web.BeginLogin(ctx, centarisone.WithOrganizationNumber("2000000000000001"))
stored, err := attempt.Encode()
key := rand.Text() // crypto/rand
attempts.Put(key, stored)
http.SetCookie(w, &http.Cookie{
	Name: "__Host-login", Value: key, Path: "/", MaxAge: 600,
	HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
})
http.Redirect(w, r, attempt.AuthorizeURL(), http.StatusFound)

// Callback: find the attempt by the cookie, never by the state in the address.
cookie, err := r.Cookie("__Host-login")
if err != nil {
	return // This browser started no sign-in, so the link is from somebody else: ignore it.
}
attempt, err = centarisone.DecodeLoginAttempt(attempts.Get(cookie.Value))
q := r.URL.Query()
if web.CheckCallback(attempt, q.Get("state"), q.Get("iss")) != nil {
	return // Not of this attempt: ignore it, and keep the attempt.
}
if !attempts.Delete(cookie.Value) {
	return // The browser sent this callback twice, and the other one has the attempt.
}
if q.Has("error") {
	return // The person or CentarisOne ended the sign-in, for example with access_denied.
}
tokens, err := web.ExchangeCode(ctx, attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
// Give the browser a new session ID.
fmt.Println(tokens.IDClaims.Subject, tokens.AccessClaims.OrganizationNumber)
```

`attempts` is your own store. Its `Delete` is one atomic step that tells whether the attempt was still
there, such as `DELETE ... RETURNING` in SQL or `DEL` in Redis. Otherwise two callbacks at the same
time both send the code, and the second one ends the sign-in. When `ExchangeCode` fails with
`RequestSent` false, the code is still good: call it again with the attempt you hold, or put the
attempt back in the store.

After that: `Refresh`, `Revoke`, `SignOutURL`, and `ClientCredentials` for the application's own
service account. An application that signs nobody in uses `ServiceClient` for that.

What your application does, because the SDK stores nothing and sets no cookie:

- Keep the attempt on the server until the callback, and take it out before `ExchangeCode`. Tie
  it to the browser that started, as above. An attempt found by `state` alone lets a link from
  somebody else sign the person in to that somebody's account.
- Give the browser a new session ID after the sign-in.
- Store the tokens. `tokens.RefreshToken.Reveal()` gives the text; printing, logging and JSON give
  `[redacted]`.
- Run one refresh at a time for each sign-in, and store the new refresh token before anything else.
  Using an old one again ends the whole sign-in. After a refresh, compare `AccessClaims.Subject`
  with the person who is signed in.
- Wait for `ExchangeCode` and `Refresh`, and store what they return. Once the code or refresh token
  goes out, canceling `ctx` does not stop them. Store the result with `context.WithoutCancel(ctx)`:
  a request that ends early must not lose the new refresh token.
- On `ErrUnavailable`, look at `RequestSent` of the `*centarisone.Error`. When it is false, nothing is
  used up: try again. When it is true, the code or refresh token may be used up: the person signs in
  again.

## Sign in from a program on the person's machine

No client secret. The browser returns to a loopback address, never to `localhost`.

```go
desktop, err := centarisone.NewDesktopClient(centarisone.DesktopClientConfig{
	Issuer:   "https://auth.example.com",
	ClientID: "…",
})
listener, err := net.Listen("tcp", "127.0.0.1:0")
attempt, err := desktop.BeginLogin(ctx, fmt.Sprintf("http://%s/callback", listener.Addr()))
// Open attempt.AuthorizeURL() in the browser, and read the callback from listener.
tokens, err := desktop.ExchangeCode(ctx, attempt, code, state, iss)
```

Until a callback passes `desktop.CheckCallback(attempt, state, iss)`, answer it with 404 and go on
waiting: another program can call the address too.

The ID token is checked. The access token is for the API you send it to, so it is not checked and
`AccessClaims` is nil. Keep tokens in the keychain of the system.

## Call an API from a service

For a job, a command or a server that signs nobody in. It is a confidential application with a service
account, and it needs no redirect address.

```go
service, err := centarisone.NewServiceClient(centarisone.ServiceClientConfig{
	Issuer:        "https://auth.example.com",
	ClientID:      os.Getenv("CLIENT_ID"),
	ClientSecret:  centarisone.NewSecret(os.Getenv("CLIENT_SECRET")),
	ProjectNumber: "1234567890123456",
})
tokens, err := service.ClientCredentials(ctx)
request.Header.Set("Authorization", "Bearer "+tokens.AccessToken.Reveal())
```

The token is checked before you get it. The client keeps no token and there is no refresh token: keep
the token yourself, and ask for another one before `tokens.ExpiresIn` is over.

## Check a token in an API

```go
verifier, err := centarisone.NewTokenVerifier(centarisone.TokenVerifierConfig{
	Issuer:   "https://auth.example.com",
	Audience: "1234567890123456", // your project number
})
claims, err := verifier.VerifyAccessToken(ctx, bearer)
switch {
case errors.Is(err, centarisone.ErrAccessTokenRejected):
	// 401
case err != nil:
	// 503: the token could not be checked, which says nothing about it.
}

// For conditions and policies, ask CentarisOne with the same token.
authz, err := centarisone.NewAuthzClient(centarisone.AuthzClientConfig{BaseURL: "https://auth.example.com"})
decision, err := authz.Check(ctx, bearer, centarisone.CheckRequest{
	Permission: "stock.write",
	Resource:   &centarisone.Resource{Type: "outlet", ID: "7"},
})
if err != nil || !decision.Allowed {
	// Refuse.
}
```

`claims.Roles` and `claims.Permissions` hold the grants without a condition, for the organization in
`claims.OrganizationNumber`, as they were when the token was issued. They know nothing of policies: a
permission that a deny policy takes away is still in the list, and a grant with a condition is not
there at all. A project that uses conditions or policies asks `AuthzClient` and does not decide from
these claims.

Keep one verifier: it holds the issuer's keys for five minutes. `AuthzClient` is written by hand,
because the hub has no SDK document yet to generate it from.

## Errors of sign-in and tokens

Each is a `*centarisone.Error`. Tell them apart with `errors.Is`:

| Error | Meaning |
| --- | --- |
| `ErrStateMismatch`, `ErrIssuerMismatch` | The callback is not of this attempt or issuer, or has no `iss`. No code was sent. |
| `ErrIDTokenRejected`, `ErrAccessTokenRejected` | A check failed. `Error.Code` has the reason, for example `ReasonExpired`. |
| `ErrInvalidGrant` | The code or refresh token does not work any more. The person signs in again. |
| `ErrInvalidClient` | The client ID or secret is wrong. |
| `ErrUnavailable` | No connection, 429 or 5xx, or keys that cannot be read. Says nothing about the token. The permission check gives it only when there is no answer. |
| `ErrUnauthorized`, `ErrForbidden` | The permission check refused the token, or it has no organization. |
| `ErrUnexpectedResponse`, `ErrEndpointMissing`, `ErrInvalidArgument` | An answer outside the contract, a missing endpoint, a wrong setting. The permission check also gives `ErrUnexpectedResponse` for 429 and 5xx. |

A code or refresh token is sent once: no retry and no redirect. An `HTTPClient` of your own must not
retry either. Each request has a limit of 10 seconds (30 for the API client) unless your
`HTTPClient` sets its own, and an answer over 1 MiB is refused.

The clients for sign-in, tokens and the permission check ignore `HTTP_PROXY` and `HTTPS_PROXY`. To use
a proxy, set it in an `HTTPClient` of your own, which is used as it is. `NewClient` uses
`http.DefaultClient`, which does follow them, unless you give `WithHTTPClient`.

## Idempotency

`WithIdempotencyKey` is a per-request option that sets the `Idempotency-Key` header:

```go
req, err := client.NewRequest(
	ctx, http.MethodPost, "/v1/example", body,
	centarisone.WithIdempotencyKey("8f6b9d0c-…"),
)
```

V1 has no mutation path in the hub, so the option is implemented and tested on request
construction; the first mutating call will accept it the same way.

## Webhooks

Signature verification is local crypto, not a generated path:

```go
event, err := client.Webhooks.ConstructEvent(payload, sigHeader, secret)
if errors.Is(err, centarisone.ErrInvalidSignature) {
	log.Fatal("bad signature")
}
fmt.Println(event.Type)
```

`sigHeader` is the raw `Stripe-Signature`-style header `t=<unix>,v1=<hex>`. The helper accepts a
300 second skew by default; widen it with `client.Webhooks.Tolerance` (a `time.Duration`).

## Code generation

The contract is vendored in `contract/`: `openapi.yaml`, the auth contract with its test vectors in
`contract/auth/`, their SHA-256 checksums in `contract/SHA256SUMS`, and the hub commit it came from in `contract/HUB_COMMIT` (a `-dirty`
suffix means it was copied from uncommitted hub changes).

| Target | Source | Notes |
| --- | --- | --- |
| `make generate` | `contract/openapi.yaml` | Checks every checksum first and refuses on a mismatch. Offline. |
| `make contract-refresh` | `HUB=../openapi`, optional `HUB_REF=<commit>` | Copies the contract from a hub checkout and rewrites the checksums and hub commit. Names a file that the hub no longer has: remove it by hand. |
| `make contract-verify` | `contract/` | Fails on a changed, missing or extra file. The tests check the same. |

`make generate` writes `internal/generated/types.gen.go` and `internal/generated/client.gen.go`
from `oapi-codegen.yaml` and `oapi-codegen.client.yaml` with `go tool -modfile=tools/go.mod oapi-codegen`. The
generated package is internal; the `centarisone` package is the API. A contract update is one
reviewed pull request that holds the vendored files, the checksums, and the generated files.

## Project structure

- `client.go`, `auth.go`, `webhooks.go`: the API client, with an API key.
- `auth_web.go`, `auth_desktop.go`: the two sign-in clients. `auth_pkce.go`: what they share.
- `auth_service.go`: tokens for a service account.
- `auth_oidc.go`: discovery and sending. `auth_jwks.go`: keys and signatures. `auth_tokens.go`: claims.
- `authz.go`: the permission check, by hand until the hub has an SDK document.
- `transport.go`: time limits, size limit, redirects and API retries. `secret.go`: redaction.
- `contract/`: a copy of the hub. `contract/auth/README.md` decides how sign-in and token checks behave.
- `internal/generated/`: generated code.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to make a change, and [CONSTRAINTS.md](CONSTRAINTS.md) what stops a merge.

## Checks

```bash
gofmt -l .
go vet ./...
make generate
go test -race ./...
```

`.github/workflows/ci.yml` runs these on a pull request, with `make contract-verify` in place of
`make generate`. CI also has `.github/workflows/codegen.yml` (re-generate on an `openapi-updated` dispatch and open a
PR with an app token) and `.github/workflows/release.yml` (release-please, `go` strategy).
