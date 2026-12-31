# CentarisOne Go SDK

Official Go SDK for CentarisOne. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API.

Status: in development. No version is released yet.

Docs: [Contributing](CONTRIBUTING.md) · [Constraints](CONSTRAINTS.md) · [Contract](contract/auth/README.md)

## Requirements

- Go 1.27.5 or later (pinned in `go.mod`).
- A CentarisOne application with its client ID, client secret, callback address and project number.

## Install

Before the first release, install a commit from GitHub:

```bash
go get github.com/centarisone/centarisone-go@<commit>
```

After the first release, install the module by its path:

```bash
go get github.com/centarisone/centarisone-go
```

## Web application

For an application with a server that keeps a client secret. The example below compiles as a standalone program.

```go
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/centarisone/centarisone-go"
)

type session struct {
	subject      string
	refreshToken string
	idToken      string
}

// Replace these maps with a shared store such as a database or Redis.
type store struct {
	mu       sync.Mutex
	attempts map[string][]byte
	sessions map[string]session
}

func (s *store) putAttempt(key string, raw []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts[key] = raw
}

func (s *store) getAttempt(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, ok := s.attempts[key]
	return raw, ok
}

func (s *store) takeAttempt(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.attempts[key]; !ok {
		return false
	}
	delete(s.attempts, key)
	return true
}

func main() {
	web, err := centarisone.NewWebClient(centarisone.WebClientConfig{
		Issuer:        os.Getenv("CENTARISONE_ISSUER"),
		ClientID:      os.Getenv("CENTARISONE_CLIENT_ID"),
		ClientSecret:  centarisone.NewSecret(os.Getenv("CENTARISONE_CLIENT_SECRET")),
		RedirectURI:   "https://app.example.com/callback",
		ProjectNumber: os.Getenv("CENTARISONE_PROJECT_NUMBER"),
	})
	if err != nil {
		log.Fatal(err)
	}

	s := &store{attempts: map[string][]byte{}, sessions: map[string]session{}}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if !web.IsAvailable(r.Context()) {
			http.Error(w, "CentarisOne is unavailable.", http.StatusServiceUnavailable)
			return
		}
		attempt, err := web.BeginLogin(r.Context(), centarisone.WithOrganizationNumber("2000000000000001"))
		if err != nil {
			http.Error(w, "Sign-in failed.", http.StatusServiceUnavailable)
			return
		}
		raw, err := attempt.Encode()
		if err != nil {
			http.Error(w, "Sign-in failed.", http.StatusInternalServerError)
			return
		}
		key := rand.Text()
		s.putAttempt(key, raw)
		http.SetCookie(w, &http.Cookie{
			Name: "__Host-login", Value: key, Path: "/", MaxAge: 600,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, attempt.AuthorizeURL(), http.StatusFound)
	})

	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("__Host-login")
		if err != nil {
			http.Error(w, "Missing login cookie.", http.StatusBadRequest)
			return
		}
		raw, ok := s.getAttempt(cookie.Value)
		if !ok {
			http.Error(w, "Unknown sign-in attempt.", http.StatusBadRequest)
			return
		}
		attempt, err := centarisone.DecodeLoginAttempt(raw)
		if err != nil {
			http.Error(w, "Invalid sign-in attempt.", http.StatusBadRequest)
			return
		}
		q := r.URL.Query()
		if web.CheckCallback(attempt, q.Get("state"), q.Get("iss")) != nil {
			http.Error(w, "Callback does not match.", http.StatusBadRequest)
			return
		}
		if !s.takeAttempt(cookie.Value) {
			http.Error(w, "Attempt already used.", http.StatusBadRequest)
			return
		}
		if q.Has("error") {
			http.Error(w, "Sign-in was refused.", http.StatusForbidden)
			return
		}
		tokens, err := web.ExchangeCode(r.Context(), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
		if err != nil {
			http.Error(w, "Token exchange failed.", http.StatusBadGateway)
			return
		}
		id := rand.Text()
		s.mu.Lock()
		s.sessions[id] = session{
			subject:      tokens.IDClaims.Subject,
			refreshToken: tokens.RefreshToken.Reveal(),
			idToken:      tokens.IDToken.Reveal(),
		}
		s.mu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name: "__Host-session", Value: id, Path: "/", MaxAge: 3600,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
		_, _ = fmt.Fprintf(w, "Signed in as %s\n", tokens.IDClaims.Subject)
	})

	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("__Host-session")
		if err != nil {
			http.Error(w, "Not signed in.", http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		cur, ok := s.sessions[cookie.Value]
		s.mu.Unlock()
		if !ok {
			http.Error(w, "Not signed in.", http.StatusUnauthorized)
			return
		}
		// Run one refresh at a time per session and store the new token without cancellation.
		next, err := web.Refresh(context.WithoutCancel(r.Context()), cur.refreshToken)
		if err != nil {
			var sdkErr *centarisone.Error
			if errors.As(err, &sdkErr) && errors.Is(err, centarisone.ErrUnavailable) && !sdkErr.RequestSent {
				http.Error(w, "Try again.", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "Sign in again.", http.StatusUnauthorized)
			return
		}
		if next.AccessClaims.Subject != cur.subject {
			http.Error(w, "Subject mismatch.", http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		cur.refreshToken = next.RefreshToken.Reveal()
		s.sessions[cookie.Value] = cur
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("__Host-session")
		if err != nil {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !web.IsAvailable(r.Context()) {
			http.Error(w, "CentarisOne is unavailable. You are still signed in.", http.StatusServiceUnavailable)
			return
		}
		s.mu.Lock()
		cur := s.sessions[cookie.Value]
		delete(s.sessions, cookie.Value)
		s.mu.Unlock()
		if cur.refreshToken != "" {
			_ = web.Revoke(r.Context(), cur.refreshToken)
		}
		url, err := web.SignOutURL(
			r.Context(),
			centarisone.WithIDTokenHint(cur.idToken),
			centarisone.WithReturnTo("https://app.example.com/bye"),
		)
		if err != nil {
			http.Error(w, "Sign-out failed.", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: "__Host-session", Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, url, http.StatusSeeOther)
	})

	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

What your application must do, because the SDK stores nothing and sets no cookie:

- Keep the attempt on the server until the callback, and take it out in one atomic step before `ExchangeCode`.
- Tie the attempt to the browser with an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Never look up an attempt by `state` alone.
- Give the browser a new session ID after the sign-in.
- Store tokens on the server. `Reveal()` returns the text; printing, logging and JSON show `[redacted]`.
- Run one `Refresh` at a time for each sign-in, and store the new refresh token before anything else. Compare `AccessClaims.Subject` with the signed-in person.
- Wait for `ExchangeCode` and `Refresh` and store the result with `context.WithoutCancel(ctx)`.
- On `ErrUnavailable`, inspect `RequestSent` of `*centarisone.Error`. If `false`, nothing was used up and you can retry. If `true`, the person signs in again.
- Give an open route that calls `IsAvailable` a rate limit. Each call sends a request for at most 3 seconds.

## Service

For a job, a command or a server that signs nobody in. It uses a confidential application with a service account and needs no redirect address.

```go
package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/centarisone/centarisone-go"
)

func main() {
	service, err := centarisone.NewServiceClient(centarisone.ServiceClientConfig{
		Issuer:        os.Getenv("CENTARISONE_ISSUER"),
		ClientID:      os.Getenv("CENTARISONE_CLIENT_ID"),
		ClientSecret:  centarisone.NewSecret(os.Getenv("CENTARISONE_CLIENT_SECRET")),
		ProjectNumber: os.Getenv("CENTARISONE_PROJECT_NUMBER"),
	})
	if err != nil {
		log.Fatal(err)
	}

	tokens, err := service.ClientCredentials(context.Background())
	if err != nil {
		log.Fatal(err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.example.com/orders", nil)
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken.Reveal())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	_ = resp.Body.Close()
}
```

The token is checked before you get it. The client keeps no token and there is no refresh token. Ask for another token before `tokens.ExpiresIn` ends. `WebClient` has `ClientCredentials` too.

## API

Check access tokens locally with `TokenVerifier`, and ask `AuthzClient` when your project uses conditions or policies.

```go
package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/centarisone/centarisone-go"
)

func main() {
	issuer := os.Getenv("CENTARISONE_ISSUER")
	verifier, err := centarisone.NewTokenVerifier(centarisone.TokenVerifierConfig{
		Issuer:   issuer,
		Audience: os.Getenv("CENTARISONE_PROJECT_NUMBER"),
	})
	if err != nil {
		log.Fatal(err)
	}
	authz, err := centarisone.NewAuthzClient(centarisone.AuthzClientConfig{BaseURL: issuer})
	if err != nil {
		log.Fatal(err)
	}

	http.HandleFunc("POST /stock", func(w http.ResponseWriter, r *http.Request) {
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims, err := verifier.VerifyAccessToken(r.Context(), bearer)
		if errors.Is(err, centarisone.ErrAccessTokenRejected) {
			http.Error(w, "Unauthorized.", http.StatusUnauthorized)
			return
		}
		if err != nil {
			http.Error(w, "Cannot verify token now.", http.StatusServiceUnavailable)
			return
		}

		decision, err := authz.Check(r.Context(), bearer, centarisone.CheckRequest{
			Permission: "stock.write",
			Resource:   &centarisone.Resource{Type: "outlet", ID: "7"},
		})
		if errors.Is(err, centarisone.ErrUnauthorized) {
			http.Error(w, "Unauthorized.", http.StatusUnauthorized)
			return
		}
		if errors.Is(err, centarisone.ErrForbidden) || (err == nil && !decision.Allowed) {
			http.Error(w, "Forbidden.", http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, "Permission check unavailable.", http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprintf(w, "Updated by %s\n", claims.Subject)
	})

	log.Fatal(http.ListenAndServe(":8081", nil))
}
```

`claims.Roles` and `claims.Permissions` hold unconditional grants for `claims.OrganizationNumber` at token issue time. They do not reflect deny policies or conditional grants. If your project uses conditions or policies, call `AuthzClient.Check`. Keep one `TokenVerifier`: it caches the issuer's keys for five minutes.

## Desktop application

No client secret. The browser returns to a loopback IP address, never to `localhost`.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"

	"github.com/centarisone/centarisone-go"
)

func main() {
	desktop, err := centarisone.NewDesktopClient(centarisone.DesktopClientConfig{
		Issuer:   os.Getenv("CENTARISONE_ISSUER"),
		ClientID: os.Getenv("CENTARISONE_CLIENT_ID"),
	})
	if err != nil {
		log.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = listener.Close() }()

	redirectURI := fmt.Sprintf("http://%s/callback", listener.Addr())
	attempt, err := desktop.BeginLogin(context.Background(), redirectURI)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Open in your browser:", attempt.AuthorizeURL())

	done := make(chan *centarisone.Tokens, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/callback" || desktop.CheckCallback(attempt, q.Get("state"), q.Get("iss")) != nil {
			http.NotFound(w, r)
			return
		}
		if q.Has("error") {
			http.Error(w, "Sign-in was refused.", http.StatusForbidden)
			return
		}
		tokens, err := desktop.ExchangeCode(r.Context(), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
		if err != nil {
			http.Error(w, "Token exchange failed.", http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprintln(w, "Signed in. You can close this window.")
		done <- tokens
	})}
	go func() { _ = srv.Serve(listener) }()

	tokens := <-done
	_ = srv.Close()
	fmt.Println("Signed in as:", tokens.IDClaims.Subject)
}
```

Answer any callback that fails `CheckCallback` with 404 and keep waiting. Only the ID token is checked; `AccessClaims` is nil. Keep tokens in the operating system keychain.

## Errors

Each failure is a `*centarisone.Error`. Match it with `errors.Is`:

| Error | Meaning |
| --- | --- |
| `ErrStateMismatch`, `ErrIssuerMismatch` | The callback does not match this attempt or issuer, or has no `iss`. No code was sent. |
| `ErrIDTokenRejected`, `ErrAccessTokenRejected` | A token check failed. `Error.Code` holds the reason, for example `ReasonExpired`. |
| `ErrInvalidGrant` | The code or refresh token no longer works. The person signs in again. |
| `ErrInvalidClient` | The client ID or secret is wrong. |
| `ErrUnavailable` | No connection, 429 or 5xx, or keys that cannot be read. Says nothing about the token. The permission check returns it only when there is no answer. |
| `ErrUnauthorized`, `ErrForbidden` | The permission check refused the token, or it has no organization. |
| `ErrUnexpectedResponse`, `ErrEndpointMissing`, `ErrInvalidArgument` | An answer outside the contract, a missing endpoint, or a wrong setting. The permission check returns `ErrUnexpectedResponse` for 429 and 5xx. |

A code or refresh token goes out once: no retry and no redirect. Each request has a 10-second limit unless your `HTTPClient` sets its own, and answers over 1 MiB are refused. The default client ignores `HTTP_PROXY` and `HTTPS_PROXY`; set a proxy on your own `HTTPClient` if you need one.

## Contract

The contract is vendored in `contract/`: the auth contract and test vectors in `contract/auth/`, SHA-256 checksums in `contract/SHA256SUMS`, and the hub commit in `contract/HUB_COMMIT`.

| Target | Source | Notes |
| --- | --- | --- |
| `make contract-refresh` | `HUB=../openapi`, optional `HUB_REF=<commit>` | Copies the contract from a hub checkout and rewrites checksums and hub commit. |
| `make contract-verify` | `contract/` | Fails on a changed, missing or extra file. |

## Project structure

- `auth_web.go`, `auth_desktop.go`: the two sign-in clients. `auth_pkce.go`: shared OIDC and PKCE logic.
- `auth_service.go`: tokens for a service account.
- `auth_oidc.go`: discovery, probing and HTTP sending. `auth_jwks.go`: keys and signatures. `auth_tokens.go`: claims.
- `authz.go`: the permission check.
- `transport.go`: time limit, size limit and origins. `secret.go`: redaction.
- `contract/`: vendored copy of `centarisone/openapi`.

## Checks

```bash
gofmt -l .
go vet ./...
make contract-verify
go test -race ./...
```

`.github/workflows/ci.yml` runs these on every pull request. `.github/workflows/release.yml` runs release-please, and `.github/workflows/publish.yml` checks tags and loads the module.
