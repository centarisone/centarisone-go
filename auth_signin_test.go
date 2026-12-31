package centarisone

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWebSignIn(t *testing.T) {
	ctx := context.Background()
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)

	attempt, err := client.BeginLogin(ctx, WithOrganizationNumber("2000000000000001"))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := attempt.Encode()
	if err != nil {
		t.Fatal(err)
	}
	q := issuer.browse(t, attempt)

	// The callback is another request, on another machine.
	loaded, err := DecodeLoginAttempt(stored)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := issuer.webClient(t).ExchangeCode(ctx, loaded, q.Get("code"), q.Get("state"), q.Get("iss"))
	if err != nil {
		t.Fatal(err)
	}
	if tokens.IDClaims.Subject != testPerson || tokens.AccessClaims.Subject != testPerson ||
		tokens.AccessClaims.Audience != testProject || tokens.ExpiresIn != 15*time.Minute ||
		len(tokens.IDClaims.Organizations) != 1 {
		t.Errorf("claims = %+v %+v", tokens.IDClaims, tokens.AccessClaims)
	}
	if tokens.IDToken.IsZero() || tokens.RefreshToken.IsZero() {
		t.Error("a token is missing")
	}

	_, err = client.ExchangeCode(ctx, loaded, q.Get("code"), q.Get("state"), q.Get("iss"))
	if !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("second use of the code: %v", err)
	}

	old := tokens.RefreshToken.Reveal()
	next, err := client.Refresh(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	if next.RefreshToken.Reveal() == old || next.AccessClaims.Subject != testPerson || next.IDClaims != nil || !next.IDToken.IsZero() {
		t.Errorf("refreshed = %+v", next)
	}
	if _, err := client.Refresh(ctx, old); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("second use of the refresh token: %v", err)
	}
	if err := client.Revoke(ctx, next.RefreshToken.Reveal()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Refresh(ctx, next.RefreshToken.Reveal()); !errors.Is(err, ErrInvalidGrant) {
		t.Errorf("refresh after revoke: %v", err)
	}

	address, err := client.SignOutURL(ctx, WithIDTokenHint(tokens.IDToken.Reveal()), WithReturnTo("https://app.example.com/bye"))
	if err != nil || !strings.HasPrefix(address, issuer.URL+"/end_session?") {
		t.Errorf("sign-out address: %v", err)
	}
	if got := issuer.count("/keys"); got != 2 {
		t.Errorf("key fetches = %d, want one for each of the two clients", got)
	}
}

func TestDesktopSignIn(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.desktopClient(t)
	attempt, err := client.BeginLogin(context.Background(), "http://127.0.0.1:54321/callback", WithScopes("openid", "email"))
	if err != nil {
		t.Fatal(err)
	}
	q := issuer.browse(t, attempt)
	tokens, err := client.ExchangeCode(context.Background(), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
	if err != nil {
		t.Fatal(err)
	}
	if tokens.IDClaims.Subject != testPerson || tokens.AccessClaims != nil || !tokens.RefreshToken.IsZero() {
		t.Errorf("tokens = %+v", tokens)
	}
}

func TestClientCredentials(t *testing.T) {
	issuer := newFakeIssuer(t)
	tokens, err := issuer.webClient(t).ClientCredentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessClaims.Subject != testClientID || !tokens.IDToken.IsZero() || !tokens.RefreshToken.IsZero() {
		t.Errorf("tokens = %+v", tokens)
	}

	issuer.accessToken = func(_, claims map[string]any) { claims["sub"] = testPerson }
	_, err = issuer.webClient(t).ClientCredentials(context.Background())
	wantReason(t, err, ErrAccessTokenRejected, ReasonWrongSubject)
}

func wantReason(t *testing.T, err, kind error, reason string) {
	t.Helper()
	var e *Error
	if !errors.Is(err, kind) || !errors.As(err, &e) || e.Code != reason {
		t.Errorf("error = %v, want %v with %q", err, kind, reason)
	}
}

func TestSignInRefusesBadTokens(t *testing.T) {
	past := float64(time.Now().Unix() - 1)
	for _, c := range []struct {
		name          string
		id, access    func(header, claims map[string]any)
		kind          error
		reason        string
		alsoOnRefresh bool
	}{
		{name: "id issuer", id: set("iss", "https://evil.example.com"), kind: ErrIDTokenRejected, reason: ReasonWrongIssuer},
		{name: "id audience", id: set("aud", testProject), kind: ErrIDTokenRejected, reason: ReasonWrongAudience},
		{name: "id expired", id: set("exp", past), kind: ErrIDTokenRejected, reason: ReasonExpired},
		{name: "id nonce", id: set("nonce", "other"), kind: ErrIDTokenRejected, reason: ReasonWrongNonce},
		{name: "id subject", id: set("sub", ""), kind: ErrIDTokenRejected, reason: ReasonNoSubject},
		{name: "id not yet valid", id: set("nbf", past+3600), kind: ErrIDTokenRejected, reason: ReasonNotYetValid},
		{name: "id is an access token", id: setHeader("typ", "at+jwt"), kind: ErrIDTokenRejected, reason: ReasonWrongType},
		{name: "id has crit", id: setHeader("crit", []string{"x"}), kind: ErrIDTokenRejected, reason: ReasonSignature},
		{name: "id unknown kid", id: setHeader("kid", "nobody"), kind: ErrIDTokenRejected, reason: ReasonSignature},
		{name: "access audience", access: set("aud", testClientID), kind: ErrAccessTokenRejected, reason: ReasonWrongAudience, alsoOnRefresh: true},
		{name: "access audience list", access: set("aud", []string{testProject}), kind: ErrAccessTokenRejected, reason: ReasonWrongAudience, alsoOnRefresh: true},
		{name: "access expired", access: set("exp", past), kind: ErrAccessTokenRejected, reason: ReasonExpired, alsoOnRefresh: true},
		{name: "access without expiry", access: set("exp", nil), kind: ErrAccessTokenRejected, reason: ReasonExpired, alsoOnRefresh: true},
		{name: "access type", access: setHeader("typ", "JWT"), kind: ErrAccessTokenRejected, reason: ReasonWrongType, alsoOnRefresh: true},
		{name: "access client", access: set("client_id", "other"), kind: ErrAccessTokenRejected, reason: ReasonWrongClient, alsoOnRefresh: true},
		{name: "access no client", access: set("client_id", nil), kind: ErrAccessTokenRejected, reason: ReasonMalformedClaims, alsoOnRefresh: true},
		{name: "access subject", access: set("sub", "1000000000000002"), kind: ErrAccessTokenRejected, reason: ReasonWrongSubject},
		{name: "access not yet valid", access: set("nbf", past+3600), kind: ErrAccessTokenRejected, reason: ReasonNotYetValid, alsoOnRefresh: true},
		{name: "access null email", access: set("email", nil), kind: ErrAccessTokenRejected, reason: ReasonMalformedClaims, alsoOnRefresh: true},
		{name: "access roles", access: set("roles", "admin"), kind: ErrAccessTokenRejected, reason: ReasonMalformedClaims, alsoOnRefresh: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			issuer := newFakeIssuer(t)
			client := issuer.webClient(t)
			issuer.idToken, issuer.accessToken = c.id, c.access
			tokens, err := issuer.signIn(t, client)
			wantReason(t, err, c.kind, c.reason)
			if tokens != nil {
				t.Error("tokens came with the error")
			}
			if c.alsoOnRefresh {
				issuer.refreshes["r"] = "live"
				_, err := client.Refresh(context.Background(), "r")
				wantReason(t, err, c.kind, c.reason)
			}
			if c.id != nil {
				desktop := issuer.desktopClient(t)
				attempt, err := desktop.BeginLogin(context.Background(), "http://127.0.0.1:1/cb")
				if err != nil {
					t.Fatal(err)
				}
				q := issuer.browse(t, attempt)
				_, err = desktop.ExchangeCode(context.Background(), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
				wantReason(t, err, c.kind, c.reason)
			}
		})
	}
}

func set(name string, value any) func(header, claims map[string]any) {
	return func(_, claims map[string]any) { claims[name] = value }
}

func setHeader(name string, value any) func(header, claims map[string]any) {
	return func(header, _ map[string]any) { header[name] = value }
}

func TestSignInRefusesIncompleteAnswers(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)
	issuer.tokenAnswer = func(body map[string]any) { delete(body, "id_token") }
	if _, err := issuer.signIn(t, client); !errors.Is(err, ErrUnexpectedResponse) {
		t.Errorf("without an ID token: %v", err)
	}
	for name, change := range map[string]func(map[string]any){
		"none": func(body map[string]any) { delete(body, "refresh_token") },
		"same": func(body map[string]any) { body["refresh_token"] = "r" },
	} {
		issuer.refreshes["r"] = "live"
		issuer.tokenAnswer = change
		if _, err := client.Refresh(context.Background(), "r"); !errors.Is(err, ErrUnexpectedResponse) {
			t.Errorf("refresh with new token %s: %v", name, err)
		}
	}
}

func TestNothingIsSentAfterARefusedArgument(t *testing.T) {
	ctx := context.Background()
	issuer := newFakeIssuer(t)
	web, desktop := issuer.webClient(t), issuer.desktopClient(t)
	attempt := web.oauth.newAttempt(testRedirect)
	good := attempt.State()
	otherIssuer, otherClient := *attempt, *attempt
	otherIssuer.issuer, otherClient.clientID = "https://auth.example.com", "other"
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	do := func(_ any, err error) error { return err }

	for name, c := range map[string]struct{ err, want error }{
		"web state":         {do(web.ExchangeCode(ctx, attempt, "c", "other", issuer.URL)), ErrStateMismatch},
		"web no state":      {do(web.ExchangeCode(ctx, attempt, "c", "", issuer.URL)), ErrStateMismatch},
		"web issuer":        {do(web.ExchangeCode(ctx, attempt, "c", good, "https://evil.example.com")), ErrIssuerMismatch},
		"web no code":       {do(web.ExchangeCode(ctx, attempt, "", good, issuer.URL)), ErrInvalidArgument},
		"web no attempt":    {do(web.ExchangeCode(ctx, nil, "c", good, issuer.URL)), ErrInvalidArgument},
		"web empty attempt": {do(web.ExchangeCode(ctx, &LoginAttempt{}, "c", "", issuer.URL)), ErrInvalidArgument},
		"desktop state":     {do(desktop.ExchangeCode(ctx, attempt, "c", "other", issuer.URL)), ErrStateMismatch},
		"desktop issuer":    {do(desktop.ExchangeCode(ctx, attempt, "c", good, issuer.URL+"/x")), ErrIssuerMismatch},
		"web no issuer":     {do(web.ExchangeCode(ctx, attempt, "c", good, "")), ErrIssuerMismatch},
		"desktop no issuer": {do(desktop.ExchangeCode(ctx, attempt, "c", good, "")), ErrIssuerMismatch},
		"desktop no code":   {do(desktop.ExchangeCode(ctx, attempt, "", good, issuer.URL)), ErrInvalidArgument},
		"other issuer":      {do(web.ExchangeCode(ctx, &otherIssuer, "c", good, issuer.URL)), ErrInvalidArgument},
		"other client":      {do(web.ExchangeCode(ctx, &otherClient, "c", good, issuer.URL)), ErrInvalidArgument},
		"desktop other":     {do(desktop.ExchangeCode(ctx, &otherClient, "c", good, issuer.URL)), ErrInvalidArgument},
		"check state":       {web.CheckCallback(attempt, "other", issuer.URL), ErrStateMismatch},
		"check issuer":      {web.CheckCallback(attempt, good, ""), ErrIssuerMismatch},
		"check other":       {web.CheckCallback(&otherClient, good, issuer.URL), ErrInvalidArgument},
		"check desktop":     {desktop.CheckCallback(attempt, "", issuer.URL), ErrStateMismatch},
		"check good":        {web.CheckCallback(attempt, good, issuer.URL), nil},
		"canceled exchange": {do(web.ExchangeCode(canceled, attempt, "c", good, issuer.URL)), context.Canceled},
		"canceled refresh":  {do(web.Refresh(canceled, "r")), context.Canceled},
		"canceled revoke":   {web.Revoke(canceled, "r"), context.Canceled},
		"organization":      {do(web.BeginLogin(ctx, WithOrganizationNumber("123"))), ErrInvalidArgument},
		"no organization":   {do(web.BeginLogin(ctx, WithOrganizationNumber(""))), ErrInvalidArgument},
		"scope":             {do(web.BeginLogin(ctx, WithScopes("email"))), ErrInvalidArgument},
		"desktop redirect":  {do(desktop.BeginLogin(ctx, testRedirect)), ErrInvalidArgument},
		"refresh":           {do(web.Refresh(ctx, "")), ErrInvalidArgument},
		"revoke":            {web.Revoke(ctx, ""), ErrInvalidArgument},
	} {
		if !errors.Is(c.err, c.want) || errorSent(c.err) {
			t.Errorf("%s: error = %v, want %v", name, c.err, c.want)
		}
	}
	if got := issuer.count("/token") + issuer.count("/revoke") + issuer.count("/authorize"); got != 0 {
		t.Errorf("%d requests went out", got)
	}
}

func TestConstructorsRefuseBadSettings(t *testing.T) {
	good := WebClientConfig{
		Issuer: "https://auth.example.com", ClientID: testClientID, ClientSecret: NewSecret("s"),
		RedirectURI: testRedirect, ProjectNumber: testProject,
	}
	if _, err := NewWebClient(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*WebClientConfig){
		"client_id":        func(c *WebClientConfig) { c.ClientID = "" },
		"client_secret":    func(c *WebClientConfig) { c.ClientSecret = NewSecret("") },
		"project_number":   func(c *WebClientConfig) { c.ProjectNumber = "123456789012345a" },
		"no project":       func(c *WebClientConfig) { c.ProjectNumber = "" },
		"redirect_uri":     func(c *WebClientConfig) { c.RedirectURI = "http://app.example.com/" },
		"no issuer":        func(c *WebClientConfig) { c.Issuer = "" },
		"http issuer":      func(c *WebClientConfig) { c.Issuer = "http://auth.example.com" },
		"issuer with user": func(c *WebClientConfig) { c.Issuer = "https://a@auth.example.com" },
		"issuer query":     func(c *WebClientConfig) { c.Issuer = "https://auth.example.com?a" },
	} {
		config := good
		change(&config)
		if _, err := NewWebClient(config); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	if _, err := NewDesktopClient(DesktopClientConfig{Issuer: good.Issuer}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("desktop client_id: %v", err)
	}
	if _, err := NewTokenVerifier(TokenVerifierConfig{Issuer: good.Issuer}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("audience: %v", err)
	}
	if _, err := NewAuthzClient(AuthzClientConfig{BaseURL: "http://auth.example.com"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("base_url: %v", err)
	}
}

func TestDecodeLoginAttemptRefusesAnIncompleteOne(t *testing.T) {
	for _, stored := range []string{"", "{}", "null", `"[redacted]"`, `{"state":"a","nonce":"b","code_verifier":"c"}`, `{"state":"a","nonce":"b","code_verifier":"c","redirect_uri":"d"}`} {
		if attempt, err := DecodeLoginAttempt([]byte(stored)); attempt != nil || !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%q: %v, %v", stored, attempt, err)
		}
	}
}

func TestAttemptsAreNeverTheSame(t *testing.T) {
	client := newFakeIssuer(t).webClient(t).oauth
	seen := map[string]bool{}
	for range 100 {
		a := client.newAttempt(testRedirect)
		if n := len(a.codeVerifier.Reveal()); n < 43 || n > 128 {
			t.Fatalf("verifier has %d characters", n)
		}
		for _, value := range []string{a.state.Reveal(), a.nonce.Reveal(), a.codeVerifier.Reveal()} {
			if seen[value] {
				t.Fatal("a value came twice")
			}
			seen[value] = true
		}
	}
}

// Each failure must leave exactly one request with the code or refresh token.
func TestSingleUseCredentialsAreSentOnce(t *testing.T) {
	var elsewhere int
	other := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere++ })
	for name, c := range map[string]struct {
		answer http.HandlerFunc
		want   error
	}{
		"503": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }, ErrUnavailable},
		"500": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }, ErrUnavailable},
		"429": {func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Retry-After", "0"); w.WriteHeader(429) }, ErrUnavailable},
		"broken connection": {func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			panic(http.ErrAbortHandler)
		}, ErrUnavailable},
		"broken answer": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "{")
		}, ErrUnavailable},
		"redirect 307": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, ErrUnexpectedResponse},
		"redirect 302": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) }, ErrUnexpectedResponse},
		"too large": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"access_token":"`+strings.Repeat("a", maxResponseSize)+`"}`)
		}, ErrUnexpectedResponse},
	} {
		t.Run(name, func(t *testing.T) {
			issuer := newFakeIssuer(t)
			issuer.override["/token"], issuer.override["/revoke"], issuer.override["/elsewhere"] = c.answer, c.answer, other
			client := issuer.webClient(t)
			if _, err := issuer.signIn(t, client); !errors.Is(err, c.want) || !errorSent(err) {
				t.Errorf("exchange: %v", err)
			}
			if got := issuer.count("/token"); got != 1 {
				t.Errorf("the code was sent %d times", got)
			}
			if _, err := client.Refresh(context.Background(), "r"); !errors.Is(err, c.want) || !errorSent(err) {
				t.Errorf("refresh: %v", err)
			}
			if got := issuer.count("/token"); got != 2 {
				t.Errorf("the refresh token was sent %d times", got-1)
			}
			// A 200 ends the token whatever its body is, so the broken bodies do not apply to revoke.
			if c.want == ErrUnavailable && name != "broken answer" || strings.HasPrefix(name, "redirect") {
				if err := client.Revoke(context.Background(), "r"); !errors.Is(err, c.want) {
					t.Errorf("revoke: %v", err)
				}
				if got := issuer.count("/revoke"); got != 1 {
					t.Errorf("revoke was sent %d times", got)
				}
			}
		})
	}
	if elsewhere != 0 {
		t.Errorf("a redirect was followed %d times", elsewhere)
	}
}

func TestTransportCannotReplayARequest(t *testing.T) {
	issuer := newFakeIssuer(t)
	posts := 0
	client, err := NewWebClient(WebClientConfig{
		Issuer: issuer.URL, ClientID: testClientID, ClientSecret: NewSecret(issuer.secret),
		RedirectURI: testRedirect, ProjectNumber: testProject,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodPost {
				posts++
				if req.GetBody != nil {
					t.Error("the body can be sent a second time")
				}
			}
			return http.DefaultTransport.RoundTrip(req)
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.signIn(t, client); err != nil || posts != 1 {
		t.Errorf("error = %v, posts = %d", err, posts)
	}
}

func TestCodeIsKeptWhenTheKeysCannotBeRead(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)
	issuer.override["/keys"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }
	if _, err := issuer.signIn(t, client); !errors.Is(err, ErrUnavailable) || errorSent(err) {
		t.Errorf("error = %v", err)
	}
	if got := issuer.count("/token"); got != 0 {
		t.Errorf("the code was sent %d times", got)
	}
}

func TestWrongClientSecret(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)
	issuer.secret = "changed"
	if _, err := issuer.signIn(t, client); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("exchange: %v", err)
	}
	if err := client.Revoke(context.Background(), "r"); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("revoke: %v", err)
	}
}

func TestDiscover(t *testing.T) {
	issuer := newFakeIssuer(t)
	document := discoveryDocument(issuer.URL)
	serve := func(body string) {
		issuer.override["/.well-known/openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }
	}

	serve(strings.TrimSuffix(document, "}") + `,"centarisone_api_base_url":"https://api.example.com","centarisone_cli_client_id":"cli","centarisone_environment":"test"}`)
	m, err := Discover(context.Background(), issuer.URL+"/", nil)
	if err != nil || m.APIBaseURL != "https://api.example.com" || m.CLIClientID != "cli" || m.Environment != "test" {
		t.Errorf("metadata = %+v, %v", m, err)
	}

	serve(discoveryDocument("https://auth.example.com"))
	if _, err := Discover(context.Background(), issuer.URL, nil); !errors.Is(err, ErrIssuerMismatch) {
		t.Errorf("another issuer: %v", err)
	}
	if _, err := issuer.webClient(t).BeginLogin(context.Background()); !errors.Is(err, ErrIssuerMismatch) {
		t.Errorf("sign-in with another issuer: %v", err)
	}
	if got := issuer.count("/keys") + issuer.count("/token"); got != 0 {
		t.Errorf("%d requests followed a refused document", got)
	}

	serve(strings.Replace(strings.Replace(document, "revocation_endpoint", "x", 1), "end_session_endpoint", "y", 1))
	client := issuer.webClient(t)
	if err := client.Revoke(context.Background(), "r"); !errors.Is(err, ErrEndpointMissing) {
		t.Errorf("revoke: %v", err)
	}
	if _, err := client.SignOutURL(context.Background()); !errors.Is(err, ErrEndpointMissing) {
		t.Errorf("sign out: %v", err)
	}
}

func TestIssuerWithASlashInTheSetting(t *testing.T) {
	issuer := newFakeIssuer(t)
	client, err := NewWebClient(WebClientConfig{
		Issuer: issuer.URL + "/", ClientID: testClientID, ClientSecret: NewSecret(issuer.secret),
		RedirectURI: testRedirect, ProjectNumber: testProject,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.signIn(t, client); err != nil {
		t.Error(err)
	}

	desktop := issuer.desktopClient(t)
	for iss, want := range map[string]error{issuer.URL: nil, issuer.URL + "/": nil, issuer.URL + "//": ErrIssuerMismatch} {
		attempt, err := desktop.BeginLogin(context.Background(), "http://127.0.0.1:1/cb")
		if err != nil {
			t.Fatal(err)
		}
		q := issuer.browse(t, attempt)
		_, err = desktop.ExchangeCode(context.Background(), attempt, q.Get("code"), q.Get("state"), iss)
		if !errors.Is(err, want) {
			t.Errorf("callback with %q: %v", iss, err)
		}
	}
}

func TestIssuerAddress(t *testing.T) {
	for issuer, allowed := range map[string]bool{
		"https://auth.example.com": true, "http://127.0.0.1:1": true, "http://[::1]:1": true, "http://localhost:1": true,
		"http://auth.example.com": false, "http://10.0.0.5": false, "http://localhost.example.com": false, "ftp://localhost": false,
	} {
		_, err := NewDesktopClient(DesktopClientConfig{Issuer: issuer, ClientID: testClientID})
		if (err == nil) != allowed {
			t.Errorf("%s: %v", issuer, err)
		}
	}
}

func TestSignInHasATimeLimit(t *testing.T) {
	for own, want := range map[time.Duration]time.Duration{0: authTimeout, time.Hour: time.Hour} {
		var limit time.Duration
		client, err := newIssuerClient("https://auth.example.com", &http.Client{Timeout: own, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			deadline, _ := req.Context().Deadline()
			limit = time.Until(deadline)
			return answer(500, ""), nil
		})})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = client.metadata(context.Background())
		if limit <= want/2 || limit > want {
			t.Errorf("own limit %v: limit = %v, want %v", own, limit, want)
		}
	}

	issuer := newFakeIssuer(t)
	stop := make(chan struct{})
	defer close(stop)
	issuer.override["/.well-known/openid-configuration"] = func(http.ResponseWriter, *http.Request) { <-stop }
	_, err := Discover(context.Background(), issuer.URL, &http.Client{Timeout: 30 * time.Millisecond})
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Discover(ctx, issuer.URL, &http.Client{Timeout: 50 * time.Millisecond}); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
}

func TestDefaultClientIsNotChanged(t *testing.T) {
	jar := http.DefaultClient.Jar
	client := authHTTPClient(nil)
	if client.Transport.(*http.Transport).Proxy != nil {
		t.Error("the SDK's own client uses the proxy of the environment")
	}
	if client == http.DefaultClient || http.DefaultClient.CheckRedirect != nil || http.DefaultClient.Jar != jar {
		t.Error("http.DefaultClient was changed")
	}
}

func TestSameOrigin(t *testing.T) {
	const base = "https://id.example.com/x"
	for raw, want := range map[string]bool{
		"https://ID.example.com:443/y":     true,
		"https://id.example.com:8443":      false,
		"http://id.example.com":            false,
		"https://\u0130d.example.com":      false,
		"https://%C4%B0d.example.com":      false,
		"https://id.example.com.evil.test": false,
	} {
		a, errA := url.Parse(base)
		b, errB := url.Parse(raw)
		if errA != nil || errB != nil {
			t.Fatal(errA, errB)
		}
		if got := sameOrigin(a, b); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
	httpA, _ := url.Parse("http://a.example.com")
	httpB, _ := url.Parse("http://a.example.com:80")
	if !sameOrigin(httpA, httpB) {
		t.Error("80 is the default port of http")
	}
	// The Kelvin sign is a "k" to a comparison without case.
	kelvin, _ := url.Parse("https://\u212aey.example.com")
	plain, _ := url.Parse("https://key.example.com")
	if sameOrigin(kelvin, plain) || sameOrigin(plain, kelvin) || sameOrigin(kelvin, kelvin) {
		t.Error("a host outside ASCII matched")
	}
	if _, err := NewDesktopClient(DesktopClientConfig{Issuer: "https://\u0130d.example.com", ClientID: "c"}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("issuer outside ASCII: %v", err)
	}
}

// errorSent reads RequestSent.
func errorSent(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.RequestSent
}

func TestCanceledCallerStillGetsTheTokens(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	issuer.refreshes["r"] = "live"
	issuer.tokenAnswer = func(map[string]any) { cancel() }
	tokens, err := client.Refresh(ctx, "r")
	if err != nil || tokens.RefreshToken.IsZero() || ctx.Err() == nil {
		t.Errorf("tokens = %v, error = %v", tokens, err)
	}
}

func TestOptionalAccessClaims(t *testing.T) {
	issuer := newFakeIssuer(t)
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"email", "name", "org_id", "roles", "permissions"} {
		claims := accessClaims(issuer.URL, time.Now().Add(time.Minute))
		delete(claims, name)
		if _, err := verifier.VerifyAccessToken(context.Background(), issuer.sign(map[string]any{"typ": "at+jwt"}, claims)); err != nil {
			t.Errorf("no %s: %v", name, err)
		}
		claims[name] = nil
		_, err := verifier.VerifyAccessToken(context.Background(), issuer.sign(map[string]any{"typ": "at+jwt"}, claims))
		wantReason(t, err, ErrAccessTokenRejected, ReasonMalformedClaims)
	}
}

func TestCanceledCallSendsNothing(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)
	// Discovery and keys are here already, so only the check before sending can stop the call.
	if _, err := issuer.signIn(t, client); err != nil {
		t.Fatal(err)
	}
	before := issuer.total()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	attempt := client.oauth.newAttempt(testRedirect)
	_, exchange := client.ExchangeCode(ctx, attempt, "c", attempt.State(), issuer.URL)
	_, refresh := client.Refresh(ctx, "r")
	for name, err := range map[string]error{"exchange": exchange, "refresh": refresh, "revoke": client.Revoke(ctx, "r")} {
		if !errors.Is(err, context.Canceled) || errorSent(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := issuer.total(); got != before {
		t.Errorf("%d requests went out", got-before)
	}
}

func TestRequestSentAfterAFailedCheck(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)
	issuer.accessToken = set("aud", "other")
	issuer.refreshes["r"] = "live"
	_, err := client.Refresh(context.Background(), "r")
	if !errors.Is(err, ErrAccessTokenRejected) || !errorSent(err) {
		t.Errorf("refresh: %v", err)
	}
	if _, err := issuer.signIn(t, client); !errorSent(err) {
		t.Errorf("exchange: %v", err)
	}
	if _, err := client.ClientCredentials(context.Background()); err == nil || errorSent(err) {
		t.Errorf("client credentials use nothing up: %v", err)
	}
}

func TestRequestSentIsFalseWithoutAConnection(t *testing.T) {
	issuer := newFakeIssuer(t)
	for name, c := range map[string]struct {
		transport http.RoundTripper
		sent      bool
	}{
		"no connection": {&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("refused")
		}}, false},
		"unknown transport": {roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("broken") }), true},
	} {
		client, err := NewWebClient(WebClientConfig{
			Issuer: issuer.URL, ClientID: testClientID, ClientSecret: NewSecret(issuer.secret),
			RedirectURI: testRedirect, ProjectNumber: testProject,
			HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method == http.MethodPost {
					return c.transport.RoundTrip(req)
				}
				return http.DefaultTransport.RoundTrip(req)
			})},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Refresh(context.Background(), "r"); !errors.Is(err, ErrUnavailable) || errorSent(err) != c.sent {
			t.Errorf("%s: %v, sent %v", name, err, errorSent(err))
		}
	}
}

func TestOptionalIDClaimsOfAWrongTypeAreAbsent(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.idToken = func(_, claims map[string]any) {
		claims["email"], claims["email_verified"], claims["name"], claims["sid"], claims["org_id"] = 1, "yes", nil, []any{}, 7
		claims["iat"], claims["auth_time"] = "now", -1
		claims["organizations"] = []any{map[string]any{"organization_number": 1, "slug": "a", "name": "A"}}
	}
	tokens, err := issuer.signIn(t, issuer.webClient(t))
	if err != nil {
		t.Fatal(err)
	}
	got := *tokens.IDClaims
	want := IDClaims{Issuer: issuer.URL, Subject: testPerson, Audience: testClientID, ExpiresAt: got.ExpiresAt}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claims = %+v", got)
	}
}

func TestWebIsAvailable(t *testing.T) {
	ctx := context.Background()
	issuer := newFakeIssuer(t)
	client := issuer.webClient(t)

	if !client.IsAvailable(ctx) {
		t.Fatal("want true when discovery answers")
	}
	// Cache the discovery document first, then break the endpoint to prove IsAvailable reads live.
	if _, err := client.BeginLogin(ctx); err != nil {
		t.Fatal(err)
	}
	issuer.override["/.well-known/openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	if client.IsAvailable(ctx) {
		t.Fatal("want false on 503 even with cached discovery")
	}

	issuer.override["/.well-known/openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, discoveryDocument("https://other.example.com"))
	}
	if client.IsAvailable(ctx) {
		t.Fatal("want false when discovery names another issuer")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	delete(issuer.override, "/.well-known/openid-configuration")
	if client.IsAvailable(canceled) {
		t.Fatal("want false when context is canceled")
	}

	panicking, err := NewWebClient(WebClientConfig{
		Issuer: issuer.URL, ClientID: testClientID, ClientSecret: NewSecret(issuer.secret),
		RedirectURI: testRedirect, ProjectNumber: testProject,
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			panic("transport failed")
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	if panicking.IsAvailable(ctx) {
		t.Fatal("want false when transport panics")
	}
}
