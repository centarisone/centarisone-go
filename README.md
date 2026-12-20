# CentarisOne Go SDK

Official Go client for the CentarisOne API, modelled on the Stripe Go library: a small
`centarisone` package at the module root, typed response structs generated from the OpenAPI
contract, one error type, retries, idempotency keys and a local webhook signature helper.

The public contract is the OpenAPI hub, not the server code:
[`centarisone/openapi`](https://github.com/centarisone/openapi/blob/main/openapi.yaml).
The starter file in that repo describes `GET /v1/auth/session` only, so V1 of this SDK wraps
exactly that one operation. Other domains arrive when the hub grows a path for them.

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
		centarisone.WithBaseURL("http://localhost:8080"),
		centarisone.WithMaxRetries(3),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	session, err := client.Auth.GetSession(ctx)
	var apiErr *centarisone.Error
	if errors.As(err, &apiErr) {
		log.Printf("type=%s code=%s message=%s param=%v request_id=%s status=%d",
			apiErr.Type, apiErr.Code, apiErr.Message, apiErr.Param,
			apiErr.RequestID, apiErr.HTTPStatusCode)
		return
	}
	if err != nil {
		log.Fatal(err)
	}

	fmt.Printf("%s signed in as %s\n", session.ID, session.Email)
}
```

`WithHTTPClient` swaps the underlying `*http.Client`. `WithMaxRetries` defaults to 2. The client
retries `429` and `503` with exponential backoff and honours `Retry-After` on `429`.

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

The contract is vendored in `contract/`: `openapi.yaml`, its SHA-256 checksum in
`contract/SHA256SUMS`, and the hub commit it came from in `contract/HUB_COMMIT` (a `-dirty`
suffix means it was copied from uncommitted hub changes).

| Target | Source | Notes |
| --- | --- | --- |
| `make generate` | `contract/openapi.yaml` | Checks every checksum first and refuses on a mismatch. Offline. |
| `make contract-refresh` | `HUB=../openapi`, optional `HUB_REF=<commit>` | Copies the contract from a hub checkout and rewrites the checksums and hub commit. |

`make generate` writes `internal/generated/types.gen.go` and `internal/generated/client.gen.go`
from `oapi-codegen.yaml` and `oapi-codegen.client.yaml` with `go tool -modfile=tools/go.mod oapi-codegen`. The
generated package is internal; the `centarisone` package is the API. A contract update is one
reviewed pull request that holds the vendored files, the checksums, and the generated files.

## Checks

```bash
make generate
go vet ./...
make test
```

CI adds `.github/workflows/codegen.yml` (re-generate on an `openapi-updated` dispatch and open a
PR with an app token) and `.github/workflows/release.yml` (release-please, `go` strategy).
