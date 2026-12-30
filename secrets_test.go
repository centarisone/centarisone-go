package centarisone

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// shown is every way a value can end up in a log.
func shown(value any) string {
	var out bytes.Buffer
	nested := struct {
		Exported any
		hidden   any
	}{value, value}
	for _, v := range []any{value, nested, &nested, []any{value}, map[string]any{"k": value}} {
		_, _ = fmt.Fprintf(&out, "%v %+v %#v %s %q %x %d\n", v, v, v, v, v, v, v)
		raw, err := json.Marshal(v)
		_, _ = fmt.Fprintf(&out, "%s %v\n", raw, err)
		for _, handler := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
			slog.New(handler).Info("m", "value", v)
		}
	}
	if err, ok := value.(error); ok {
		for ; err != nil; err = errors.Unwrap(err) {
			_, _ = fmt.Fprintln(&out, err.Error())
		}
	}
	return out.String()
}

// notShown looks for each secret as it is, form-encoded, in hex and in base64.
func notShown(t *testing.T, what, output string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if len(secret) < 8 {
			t.Fatalf("the sentinel %q is too short to look for", secret)
		}
		for _, form := range []string{
			secret, url.QueryEscape(secret), fmt.Sprintf("%x", secret),
			strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(secret)), "="),
		} {
			if strings.Contains(output, form) {
				t.Errorf("%s shows a secret", what)
			}
		}
	}
}

func TestNothingShowsASecret(t *testing.T) {
	ctx := context.Background()
	const code, accessToken, refreshToken, apiKey = "SENTINEL-code", "SENTINEL-access", "SENTINEL-refresh", "SENTINEL-api-key"

	var log bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(previous)

	issuer := newFakeIssuer(t)
	issuer.secret = "SENTINEL-client-secret"
	config := WebClientConfig{
		Issuer: issuer.URL, ClientID: testClientID, ClientSecret: NewSecret(issuer.secret),
		RedirectURI: testRedirect, ProjectNumber: testProject,
	}
	web, err := NewWebClient(config)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := web.BeginLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{
		code, accessToken, refreshToken, apiKey, issuer.secret,
		attempt.state.Reveal(), attempt.nonce.Reveal(), attempt.codeVerifier.Reveal(),
	}
	tokens, err := issuer.signIn(t, web)
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, tokens.AccessToken.Reveal(), tokens.IDToken.Reveal(), tokens.RefreshToken.Reveal())

	api := NewClient(apiKey)
	for name, value := range map[string]any{
		"config": config, "config pointer": &config, "web client": web, "web client value": *web,
		"attempt": attempt, "attempt value": *attempt, "tokens": tokens, "tokens value": *tokens,
		"secret": NewSecret(apiKey), "API client": api, "API client value": *api,
		"access claims": tokens.AccessClaims, "ID claims": tokens.IDClaims,
	} {
		notShown(t, name, shown(value), secrets...)
	}

	// Servers and transports that repeat everything they were sent.
	echo := func(status int, shape string) http.RoundTripper {
		return roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method == http.MethodGet && strings.HasPrefix(req.URL.String(), issuer.URL) {
				return http.DefaultTransport.RoundTrip(req)
			}
			_, password, _ := req.BasicAuth()
			sent := req.Header.Get("Authorization") + " " + password
			if req.Body != nil {
				sent += " " + readAll(t, req.Body)
			}
			if status == 0 {
				return nil, errors.New("transport failed on " + sent)
			}
			response := answer(status, strings.ReplaceAll(shape, "ECHO", strings.ReplaceAll(sent, `"`, `'`)))
			response.Header.Set("Request-Id", sent)
			response.Header.Set("Location", "https://evil.example.com/?"+url.QueryEscape(sent))
			return response, nil
		})
	}
	for _, status := range []int{0, 200, 302, 307, 400, 401, 403, 429, 500} {
		for _, shape := range []string{
			"ECHO",
			`{"error":"ECHO","error_description":"ECHO","code":"ECHO","message":"ECHO","type":"ECHO","param":"ECHO"}`,
			`{"error":"invalid_grant","error_description":"ECHO"}`,
			`{"access_token":"ECHO","token_type":"Bearer","id_token":"ECHO","refresh_token":"ECHO"}`,
			`{"access_token":"ECHO","token_type":"ECHO"}`,
			`{"type":"success","data":{"allowed":true,"reason":"ECHO"}}`,
			`{"id":"x","created_at":"ECHO"}`,
		} {
			client := &http.Client{Transport: echo(status, shape)}
			config := config
			config.HTTPClient = client
			web, err := NewWebClient(config)
			if err != nil {
				t.Fatal(err)
			}
			desktop, err := NewDesktopClient(DesktopClientConfig{Issuer: issuer.URL, ClientID: testClientID, HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewServiceClient(ServiceClientConfig{
				Issuer: config.Issuer, ClientID: config.ClientID, ClientSecret: config.ClientSecret,
				ProjectNumber: config.ProjectNumber, HTTPClient: client,
			})
			if err != nil {
				t.Fatal(err)
			}
			authz, err := NewAuthzClient(AuthzClientConfig{BaseURL: "https://auth.example.com", HTTPClient: client})
			if err != nil {
				t.Fatal(err)
			}
			state := attempt.State()
			var failures []error
			add := func(_ any, err error) { failures = append(failures, err) }
			add(web.ExchangeCode(ctx, attempt, code, state, issuer.URL))
			add(web.ExchangeCode(ctx, attempt, code, code, issuer.URL))
			add(web.ExchangeCode(ctx, attempt, code, state, "https://"+code))
			add(desktop.ExchangeCode(ctx, attempt, code, state, issuer.URL))
			add(nil, web.CheckCallback(attempt, code, issuer.URL))
			add(web.Refresh(ctx, refreshToken))
			add(web.ClientCredentials(ctx))
			add(service.ClientCredentials(ctx))
			add(authz.Check(ctx, accessToken, CheckRequest{Permission: "p"}))
			add(authz.Check(ctx, accessToken+"\n", CheckRequest{Permission: "p"}))
			add(NewClient(apiKey, WithHTTPClient(client), WithMaxRetries(0)).Auth.GetSession(ctx))
			add(DecodeLoginAttempt([]byte(`{"state":"` + code)))
			if status != 200 {
				add(nil, web.Revoke(ctx, refreshToken))
			}
			for i, err := range failures {
				if err == nil {
					t.Errorf("status %d, %s, call %d: want an error", status, shape, i)
					continue
				}
				notShown(t, fmt.Sprintf("status %d, %s, call %d", status, shape, i), shown(err), secrets...)
			}
		}
	}
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: "other"})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{accessToken, tokens.AccessToken.Reveal(), tokens.IDToken.Reveal()} {
		_, err := verifier.VerifyAccessToken(ctx, token)
		if err == nil {
			t.Error("want an error")
		}
		notShown(t, "verifier", shown(err), secrets...)
	}
	notShown(t, "the log", log.String(), secrets...)
}

// The search itself has to work.
func TestShownFindsAPlainString(t *testing.T) {
	type leaky struct{ token string }
	if !strings.Contains(shown(leaky{"SENTINEL-plain"}), "SENTINEL-plain") {
		t.Error("the search misses a plain field")
	}
}

func TestNoSecretKeyOrUUIDInTheSource(t *testing.T) {
	uuid := regexp.MustCompile(`(?i)uuid`)
	key := regexp.MustCompile(`sk_(test|live)_[A-Za-z0-9]{12,}`)
	err := filepath.WalkDir(".", func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			if entry != nil && entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return err
		}
		vendored := strings.HasPrefix(path, "contract/")
		source := strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go")
		if !vendored && !source {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		raw, err := io.ReadAll(file)
		if err != nil {
			return err
		}
		if key.Match(raw) {
			t.Errorf("%s holds a secret key", path)
		}
		if source && !strings.HasPrefix(path, "internal/") && uuid.Match(raw) {
			t.Errorf("%s names a UUID", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
