# CentarisOne Go SDK

Official Go client for the CentarisOne API, modelled on the Stripe Go library: a small
`centarisone` package at the module root, typed response structs generated from the OpenAPI
contract, one error type, retries, idempotency keys and a local webhook signature helper. It also
signs people in, checks access tokens and asks for permission decisions.

The public contract is the OpenAPI hub, not the server code:
[`centarisone/openapi`](https://github.com/centarisone/openapi/blob/main/openapi.yaml).
It describes `GET /v1/auth/session` and `GET /v1/status`. V1 of this SDK wraps the first one.
Other domains arrive when the hub grows a path for them.

## Status

Local only. The GitHub repository `centarisone/centarisone-go` stays empty until the owner says
`gas push go sdk`. Nothing here is published.

## Requirements

- Go 1.27.4 (pinned in `go.mod`)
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

## Sign in from a web application

For an application with a server that keeps a client secret. It needs no API key.

```go
web, err := centarisone.NewWebClient(centarisone.WebClientConfig{
	Issuer:        "https://auth.example.com",
	ClientID:      os.Getenv("CLIENT_ID"),
	ClientSecret:  centarisone.NewSecret(os.Getenv("CLIENT_SECRET")),
	RedirectURI:   "https://app.example.com/callback",
	ProjectNumber: "1234567890123456",
})

// Start: store the attempt for this browser, then redirect to the address.
attempt, err := web.BeginLogin(ctx, centarisone.WithOrganizationNumber("2000000000000001"))
stored, err := attempt.Encode()
http.Redirect(w, r, attempt.AuthorizeURL(), http.StatusFound)

// Callback: load the attempt, and delete it from your store.
attempt, err = centarisone.DecodeLoginAttempt(stored)
q := r.URL.Query()
tokens, err := web.ExchangeCode(ctx, attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
fmt.Println(tokens.IDClaims.Subject, tokens.AccessClaims.OrganizationNumber)
```

After that: `Refresh`, `Revoke`, `SignOutURL`, and `ClientCredentials` for the application's own
service account.

What your application does, because the SDK stores nothing and sets no cookie:

- Keep the attempt until the callback, on the server or in an encrypted cookie, tied to the
  browser that started. Use it once.
- Store the tokens. `tokens.RefreshToken.Reveal()` gives the text; printing, logging and JSON give
  `[redacted]`.
- Run one refresh at a time for each sign-in, and store the new refresh token before anything else.
  Using an old one again ends the whole sign-in. After a refresh, compare `AccessClaims.Subject`
  with the person who is signed in.
- Handle a callback that has `error` instead of `code`, for example `access_denied`.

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

The ID token is checked. The access token is for the API you send it to, so it is not checked and
`AccessClaims` is nil. Keep tokens in the keychain of the system.

## Check a token in an API

```go
verifier, err := centarisone.NewTokenVerifier(centarisone.TokenVerifierConfig{
	Issuer:   "https://auth.example.com",
	Audience: "1234567890123456", // your project number
})
claims, err := verifier.VerifyAccessToken(ctx, bearer)

// For a grant with a condition, ask CentarisOne with the same token.
authz, err := centarisone.NewAuthzClient(centarisone.AuthzClientConfig{BaseURL: "https://auth.example.com"})
decision, err := authz.Check(ctx, bearer, centarisone.CheckRequest{
	Permission: "stock.write",
	Resource:   &centarisone.Resource{Type: "outlet", ID: "7"},
})
if err != nil || !decision.Allowed {
	// Refuse.
}
```

Keep one verifier: it holds the issuer's keys for five minutes. `AuthzClient` is written by hand,
because the hub has no SDK document yet to generate it from.

## Errors of sign-in and tokens

Each is a `*centarisone.Error`. Tell them apart with `errors.Is`:

| Error | Meaning |
| --- | --- |
| `ErrStateMismatch`, `ErrIssuerMismatch` | The callback is not of this attempt or issuer. No code was sent. |
| `ErrIDTokenRejected`, `ErrAccessTokenRejected` | A check failed. `Error.Code` has the reason, for example `ReasonExpired`. |
| `ErrInvalidGrant` | The code or refresh token does not work any more. The person signs in again. |
| `ErrInvalidClient` | The client ID or secret is wrong. |
| `ErrUnavailable` | No connection, 429 or 5xx. Says nothing about the token. |
| `ErrUnauthorized`, `ErrForbidden` | The permission check refused the token, or it has no organization. |
| `ErrUnexpectedResponse`, `ErrEndpointMissing`, `ErrInvalidArgument` | An answer outside the contract, a missing endpoint, a wrong setting. |

A code or refresh token is sent once: no retry and no redirect. An `HTTPClient` of your own must not
retry either. Each request has a limit of 10 seconds (30 for the API client) unless your
`HTTPClient` sets its own, and an answer over 1 MiB is refused.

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

## Checks

```bash
gofmt -l .
go vet ./...
make generate
go test -race ./...
```

CI adds `.github/workflows/codegen.yml` (re-generate on an `openapi-updated` dispatch and open a
PR with an app token) and `.github/workflows/release.yml` (release-please, `go` strategy).
