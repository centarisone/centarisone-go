# CentarisOne Go SDK

Official Go SDK for CentarisOne. It signs people in, gets tokens for a service account, checks access tokens and asks for permission decisions. It has no client for the management API.

Docs: [Contributing](CONTRIBUTING.md) · [Constraints](CONSTRAINTS.md) · [Contract](contract/auth/README.md)

## Requirements

- Go 1.27.5 or later (pinned in `go.mod`).
- A CentarisOne application with its client ID, client secret, callback address and project number.

## Install

Install the module by its path:

```bash
go get github.com/centarisone/centarisone-go
```

To install an unreleased commit from GitHub:

```bash
go get github.com/centarisone/centarisone-go@<commit>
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
	"time"

	"github.com/centarisone/centarisone-go"
)

const (
	attemptTTL  = 10 * time.Minute
	maxAttempts = 1000
	renewBefore = 30 * time.Second
)

type pendingAttempt struct {
	raw       []byte
	expiresAt time.Time
}

type session struct {
	subject      string
	accessToken  string
	refreshToken string
	idToken      string
	expiresAt    time.Time
}

type sessionEntry struct {
	refreshMu sync.Mutex
	data      session
}

// Replace these maps with a shared store such as a database or Redis.
type store struct {
	mu       sync.Mutex
	attempts map[string]pendingAttempt
	sessions map[string]*sessionEntry
}

func newStore() *store {
	return &store{
		attempts: map[string]pendingAttempt{},
		sessions: map[string]*sessionEntry{},
	}
}

func (s *store) putAttempt(key string, raw []byte, expiresAt time.Time) bool {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, a := range s.attempts {
		if !now.Before(a.expiresAt) {
			delete(s.attempts, k)
		}
	}
	if _, exists := s.attempts[key]; !exists && len(s.attempts) >= maxAttempts {
		return false
	}
	s.attempts[key] = pendingAttempt{raw: raw, expiresAt: expiresAt}
	return true
}

func (s *store) getAttempt(key string) (pendingAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.attempts[key]
	if !ok || !time.Now().Before(a.expiresAt) {
		delete(s.attempts, key)
		return pendingAttempt{}, false
	}
	return a, true
}

func (s *store) takeAttempt(key string) (pendingAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.attempts[key]
	delete(s.attempts, key)
	if !ok || !time.Now().Before(a.expiresAt) {
		return pendingAttempt{}, false
	}
	return a, true
}

func (s *store) putSession(id string, data session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[id] = &sessionEntry{data: data}
}

func (s *store) endSession(ctx context.Context, web *centarisone.WebClient, id string) {
	s.mu.Lock()
	entry, ok := s.sessions[id]
	var rt string
	if ok {
		rt = entry.data.refreshToken
		delete(s.sessions, id)
	}
	s.mu.Unlock()
	if rt != "" {
		if err := web.Revoke(context.WithoutCancel(ctx), rt); err != nil {
			log.Printf("refresh token not revoked: %v", err)
		}
	}
}

func (s *store) liveSession(ctx context.Context, web *centarisone.WebClient, id string) (*session, error) {
	s.mu.Lock()
	entry, ok := s.sessions[id]
	if !ok {
		s.mu.Unlock()
		return nil, nil
	}
	cur := entry.data
	s.mu.Unlock()
	if time.Now().Add(renewBefore).Before(cur.expiresAt) {
		return &cur, nil
	}

	entry.refreshMu.Lock()
	defer entry.refreshMu.Unlock()

	s.mu.Lock()
	if s.sessions[id] != entry {
		s.mu.Unlock()
		return nil, nil
	}
	cur = entry.data
	s.mu.Unlock()
	if time.Now().Add(renewBefore).Before(cur.expiresAt) {
		return &cur, nil
	}

	next, err := web.Refresh(context.WithoutCancel(ctx), cur.refreshToken)
	if err != nil {
		var sdkErr *centarisone.Error
		if errors.Is(err, centarisone.ErrInvalidClient) ||
			(errors.As(err, &sdkErr) && !sdkErr.RequestSent && !errors.Is(err, centarisone.ErrInvalidArgument)) {
			return nil, err
		}
		s.mu.Lock()
		if s.sessions[id] == entry {
			delete(s.sessions, id)
		}
		s.mu.Unlock()
		return nil, nil
	}
	if next.AccessClaims.Subject != cur.subject {
		s.mu.Lock()
		if s.sessions[id] == entry {
			delete(s.sessions, id)
		}
		s.mu.Unlock()
		return nil, nil
	}
	updated := session{
		subject:      cur.subject,
		accessToken:  next.AccessToken.Reveal(),
		refreshToken: next.RefreshToken.Reveal(),
		idToken:      cur.idToken,
		expiresAt:    next.AccessClaims.ExpiresAt,
	}
	s.mu.Lock()
	if s.sessions[id] != entry {
		s.mu.Unlock()
		return nil, nil
	}
	entry.data = updated
	s.mu.Unlock()
	return &updated, nil
}

func newMux(web *centarisone.WebClient, s *store) *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		if !web.IsAvailable(r.Context()) {
			http.Error(w, "CentarisOne is unavailable.", http.StatusServiceUnavailable)
			return
		}
		attempt, err := web.BeginLogin(r.Context())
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
		if !s.putAttempt(key, raw, time.Now().Add(attemptTTL)) {
			http.Error(w, "Too many pending sign-ins.", http.StatusServiceUnavailable)
			return
		}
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
		a, ok := s.getAttempt(cookie.Value)
		if !ok {
			http.Error(w, "Unknown sign-in attempt.", http.StatusBadRequest)
			return
		}
		attempt, err := centarisone.DecodeLoginAttempt(a.raw)
		if err != nil {
			http.Error(w, "Invalid sign-in attempt.", http.StatusBadRequest)
			return
		}
		q := r.URL.Query()
		if web.CheckCallback(attempt, q.Get("state"), q.Get("iss")) != nil {
			http.Error(w, "Callback does not match.", http.StatusBadRequest)
			return
		}
		taken, ok := s.takeAttempt(cookie.Value)
		if !ok {
			http.Error(w, "Attempt already used.", http.StatusBadRequest)
			return
		}
		if q.Has("error") {
			http.Error(w, "Sign-in was refused.", http.StatusForbidden)
			return
		}
		if prev, err := r.Cookie("__Host-session"); err == nil {
			s.endSession(r.Context(), web, prev.Value)
		}
		tokens, err := web.ExchangeCode(context.WithoutCancel(r.Context()), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
		if err != nil {
			var sdkErr *centarisone.Error
			if errors.As(err, &sdkErr) && errors.Is(err, centarisone.ErrUnavailable) && !sdkErr.RequestSent {
				s.putAttempt(cookie.Value, taken.raw, taken.expiresAt)
				http.Error(w, "Try again.", http.StatusServiceUnavailable)
				return
			}
			http.Error(w, "Token exchange failed.", http.StatusBadGateway)
			return
		}
		id := rand.Text()
		s.putSession(id, session{
			subject:      tokens.IDClaims.Subject,
			accessToken:  tokens.AccessToken.Reveal(),
			refreshToken: tokens.RefreshToken.Reveal(),
			idToken:      tokens.IDToken.Reveal(),
			expiresAt:    tokens.AccessClaims.ExpiresAt,
		})
		http.SetCookie(w, &http.Cookie{
			Name: "__Host-session", Value: id, Path: "/", MaxAge: 3600,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
		_, _ = fmt.Fprintf(w, "Signed in as %s\n", tokens.IDClaims.Subject)
	})

	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("__Host-session")
		if err != nil {
			http.Error(w, "Not signed in.", http.StatusUnauthorized)
			return
		}
		cur, err := s.liveSession(r.Context(), web, cookie.Value)
		if err != nil {
			if errors.Is(err, centarisone.ErrInvalidClient) {
				http.Error(w, "Server configuration error.", http.StatusInternalServerError)
				return
			}
			http.Error(w, "Try again.", http.StatusServiceUnavailable)
			return
		}
		if cur == nil {
			http.Error(w, "Sign in again.", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, "Signed in as %s\n", cur.subject)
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
		var idToken string
		if entry, ok := s.sessions[cookie.Value]; ok {
			idToken = entry.data.idToken
		}
		s.mu.Unlock()
		opts := []centarisone.SignOutOption{centarisone.WithReturnTo("https://app.example.com/bye")}
		if idToken != "" {
			opts = append(opts, centarisone.WithIDTokenHint(idToken))
		}
		url, err := web.SignOutURL(r.Context(), opts...)
		if err != nil {
			http.Error(w, "Sign-out failed.", http.StatusServiceUnavailable)
			return
		}
		s.endSession(r.Context(), web, cookie.Value)
		http.SetCookie(w, &http.Cookie{
			Name: "__Host-session", Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, url, http.StatusSeeOther)
	})

	return mux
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
	log.Fatal(http.ListenAndServe(":8080", newMux(web, newStore())))
}
```

The per-session mutex works inside one process. With more than one server, use a lock in your shared store instead. Read the session again inside the lock, and update it only if it still exists. If CentarisOne is down, waiting renewals try one after another, and your application sets its own time limit.

If CentarisOne is down, do not clear the local session alone. On a shared computer, the session at CentarisOne stays open, so the next sign-in passes without a password.

What your application must do, because the SDK stores nothing and sets no cookie:

- Keep the attempt on the server until the callback, and take it out in one atomic step before `ExchangeCode`.
- Tie the attempt to the browser with an `HttpOnly`, `Secure`, `SameSite=Lax` cookie. Never look up an attempt by `state` alone.
- Give the browser a new session ID after the sign-in.
- Store tokens on the server. `Reveal()` returns the text; printing, logging and JSON show `[redacted]`.
- Run one `Refresh` at a time for each sign-in, and store the new refresh token before anything else. Compare `AccessClaims.Subject` with the signed-in person.
- Wait for `ExchangeCode` and `Refresh` and store the result with `context.WithoutCancel(ctx)`.
- On `ErrUnavailable`, inspect `RequestSent` of `*centarisone.Error`. If `false`, nothing was used up and you can retry. If `true`, the person signs in again.
- Give an open route that calls `IsAvailable` a rate limit. Each call sends a request for at most 3 seconds.
- Limit the login route for each address, because a full store refuses new sign-ins.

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
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/centarisone/centarisone-go"
)

type signInResult struct {
	tokens *centarisone.Tokens
	err    error
}

func desktopSignIn(ctx context.Context, desktop *centarisone.DesktopClient, openURL func(string)) (*centarisone.Tokens, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	redirectURI := fmt.Sprintf("http://%s/callback", listener.Addr())
	attempt, err := desktop.BeginLogin(ctx, redirectURI)
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	openURL(attempt.AuthorizeURL())

	var used atomic.Bool
	done := make(chan signInResult, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/callback" || desktop.CheckCallback(attempt, q.Get("state"), q.Get("iss")) != nil {
			http.NotFound(w, r)
			return
		}
		if !used.CompareAndSwap(false, true) {
			http.Error(w, "Attempt already used.", http.StatusBadRequest)
			return
		}
		if q.Has("error") {
			http.Error(w, "Sign-in was refused.", http.StatusForbidden)
			done <- signInResult{err: errors.New("sign-in was refused")}
			return
		}
		tokens, err := desktop.ExchangeCode(context.WithoutCancel(r.Context()), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
		if err != nil {
			http.Error(w, "Token exchange failed.", http.StatusBadGateway)
			done <- signInResult{err: err}
			return
		}
		_, _ = fmt.Fprintln(w, "Signed in. You can close this window.")
		done <- signInResult{tokens: tokens}
	})}
	go func() { _ = srv.Serve(listener) }()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	select {
	case res := <-done:
		return res.tokens, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func main() {
	desktop, err := centarisone.NewDesktopClient(centarisone.DesktopClientConfig{
		Issuer:   os.Getenv("CENTARISONE_ISSUER"),
		ClientID: os.Getenv("CENTARISONE_CLIENT_ID"),
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	tokens, err := desktopSignIn(ctx, desktop, func(u string) {
		fmt.Println("Open in your browser:", u)
	})
	if err != nil {
		log.Fatal(err)
	}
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
