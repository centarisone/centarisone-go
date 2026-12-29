package centarisone

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestContractMatchesItsChecksums(t *testing.T) {
	sums, err := os.ReadFile("contract/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for line := range strings.Lines(string(sums)) {
		sum, name, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !ok {
			t.Fatalf("bad line %q", line)
		}
		want[name] = sum
	}

	got := map[string]string{}
	err = filepath.WalkDir("contract", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || path == "contract/SHA256SUMS" || path == "contract/HUB_COMMIT" {
			return err
		}
		raw, err := os.ReadFile(path)
		sum := sha256.Sum256(raw)
		got[strings.TrimPrefix(path, "contract/")] = hex.EncodeToString(sum[:])
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) < 2 || !maps.Equal(got, want) {
		t.Errorf("contract/ does not match SHA256SUMS\n got %v\nwant %v", got, want)
	}
}

var vectorTests = map[string]func(*testing.T, []byte){
	"core/testcases/discovery.json":                discoveryVectors,
	"core/testcases/jwks-cache.json":               keyCacheVectors,
	"core/testcases/jwt-verify.json":               signatureVectors,
	"verify/testcases/access-token.json":           accessTokenVectors,
	"verify/testcases/id-token.json":               idTokenVectors,
	"verify/testcases/authz-check.json":            authzVectors,
	"pkce/testcases/authorize-url.json":            authorizeURLVectors,
	"pkce/testcases/basic-auth.json":               basicAuthVectors,
	"pkce/testcases/begin-login-redirect-uri.json": desktopRedirectVectors,
	"pkce/testcases/pkce-challenge.json":           challengeVectors,
	"pkce/testcases/pkce-flow.json":                stateVectors,
	"pkce/testcases/redirect-uri.json":             allowsRedirectVectors,
	"pkce/testcases/sign-out-url.json":             signOutVectors,
	"pkce/testcases/token-response.json":           tokenResponseVectors,
	"pkce/testcases/web-redirect-uri.json":         webRedirectVectors,
}

func TestVectors(t *testing.T) {
	files, err := filepath.Glob("contract/auth/*/testcases/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for i := range files {
		files[i] = strings.TrimPrefix(files[i], "contract/auth/")
	}
	if known := slices.Sorted(maps.Keys(vectorTests)); !slices.Equal(files, known) {
		t.Fatalf("vector files and tests differ\nfiles %v\ntests %v", files, known)
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("contract/auth", file))
			if err != nil {
				t.Fatal(err)
			}
			vectorTests[file](t, raw)
		})
	}
}

// decodeStrict fails on a field the test does not know, so no expectation is overlooked.
func decodeStrict(t *testing.T, raw []byte, target any) {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		t.Fatal(err)
	}
}

// eachCase runs every case and fails when there is none, or when one was not run.
func eachCase[C any](t *testing.T, cases []C, name func(C) string, run func(*testing.T, C)) {
	t.Helper()
	ran := map[string]bool{}
	for _, c := range cases {
		t.Run(name(c), func(t *testing.T) {
			ran[name(c)] = true
			run(t, c)
			if t.Skipped() {
				t.Error("a vector case was skipped")
			}
		})
	}
	if len(cases) == 0 || len(ran) != len(cases) {
		t.Errorf("ran %d of %d cases", len(ran), len(cases))
	}
	t.Logf("%d cases", len(cases))
}

func listCases[C any](t *testing.T, raw []byte, name func(C) string, run func(*testing.T, C)) {
	t.Helper()
	var cases []C
	decodeStrict(t, raw, &cases)
	eachCase(t, cases, name, run)
}

func discoveryVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name                  string          `json:"name"`
		Document              json.RawMessage `json:"document"`
		Error                 bool            `json:"error"`
		Issuer                string          `json:"issuer"`
		AuthorizationEndpoint string          `json:"authorization_endpoint"`
		TokenEndpoint         string          `json:"token_endpoint"`
		JWKSURI               string          `json:"jwks_uri"`
		RevocationEndpoint    string          `json:"revocation_endpoint"`
		EndSessionEndpoint    string          `json:"end_session_endpoint"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		m, err := parseMetadata(c.Document)
		if c.Error {
			if err == nil {
				t.Fatal("want an error")
			}
			return
		}
		want := Metadata{
			Issuer: c.Issuer, AuthorizationEndpoint: c.AuthorizationEndpoint, TokenEndpoint: c.TokenEndpoint,
			JWKSURI: c.JWKSURI, RevocationEndpoint: c.RevocationEndpoint, EndSessionEndpoint: c.EndSessionEndpoint,
		}
		if err != nil || m != want {
			t.Errorf("got %+v, %v\nwant %+v", m, err, want)
		}
	})
}

func keyCacheVectors(t *testing.T, raw []byte) {
	type step struct {
		At     int64  `json:"at_secs"`
		Kid    string `json:"lookup_kid"`
		Count  int    `json:"expect_fetch_count"`
		Expect bool   `json:"expect_found"`
	}
	type vector struct {
		Name    string     `json:"name"`
		TTL     int64      `json:"ttl_secs"`
		Fetches [][]string `json:"fetches"`
		Steps   []step     `json:"steps"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		if len(c.Steps) == 0 {
			t.Fatal("no steps")
		}
		var now int64
		fetched := 0
		cache := &keyCache{
			ttl: time.Duration(c.TTL) * time.Second,
			now: func() time.Time { return time.Unix(1000+now, 0) },
			fetch: func(context.Context) (keySet, error) {
				if fetched >= len(c.Fetches) {
					return nil, errors.New("one fetch too many")
				}
				keys := keySet{}
				for _, kid := range c.Fetches[fetched] {
					keys[kid] = &rsa.PublicKey{}
				}
				fetched++
				return keys, nil
			},
		}
		for i, s := range c.Steps {
			now = s.At
			key, err := cache.find(context.Background(), s.Kid)
			if (key != nil) != s.Expect || fetched != s.Count || (!s.Expect && !errors.Is(err, errUnknownKey)) {
				t.Errorf("step %d: found %v, fetches %d, error %v; want %+v", i, key != nil, fetched, err, s)
			}
		}
	})
}

func fixedKeys(t *testing.T, jwks json.RawMessage) func(context.Context, string) (*rsa.PublicKey, error) {
	t.Helper()
	keys, ok := parseKeySet(jwks)
	if !ok {
		t.Fatal("no keys")
	}
	return func(_ context.Context, kid string) (*rsa.PublicKey, error) {
		if key := keys[kid]; key != nil {
			return key, nil
		}
		return nil, errUnknownKey
	}
}

func signatureVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name    string         `json:"name"`
		Token   string         `json:"token"`
		Outcome string         `json:"outcome"`
		Claims  map[string]any `json:"claims"`
	}
	var file struct {
		JWKS  json.RawMessage `json:"jwks"`
		Cases []vector        `json:"cases"`
	}
	decodeStrict(t, raw, &file)
	find := fixedKeys(t, file.JWKS)
	outcomes := map[string]error{
		"ok": nil, "unknown_kid": errUnknownKey, "unsupported_alg": errUnsupportedAlg,
		"bad_signature": errBadSignature, "malformed": errMalformed,
	}
	eachCase(t, file.Cases, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		want, known := outcomes[c.Outcome]
		if !known {
			t.Fatalf("unknown outcome %q", c.Outcome)
		}
		got, err := verifySignature(context.Background(), c.Token, find)
		if err != want {
			t.Fatalf("error = %v, want %v", err, want)
		}
		if want == nil && !reflect.DeepEqual(got.claims, c.Claims) {
			t.Errorf("claims = %v, want %v", got.claims, c.Claims)
		}
	})
}

// vectorIssuer answers discovery and keys for the issuer of a vector file, without a network.
func vectorIssuer(t *testing.T, issuer string, jwks []byte, now int64) *issuerClient {
	t.Helper()
	client, err := newIssuerClient(issuer, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/keys") {
			return answer(200, string(jwks)), nil
		}
		return answer(200, discoveryDocument(issuer)), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	client.now = func() time.Time { return time.Unix(now, 0) }
	return client
}

type tokenVector struct {
	Name    string          `json:"name"`
	Token   string          `json:"token"`
	Outcome string          `json:"outcome"`
	Reason  string          `json:"reason"`
	Claims  json.RawMessage `json:"claims"`
}

func checkTokenVector(t *testing.T, c tokenVector, kind error, got any, err error, want func(map[string]any) any) {
	t.Helper()
	switch c.Outcome {
	case "ok":
		var claims map[string]any
		if err := json.Unmarshal(c.Claims, &claims); err != nil {
			t.Fatal(err)
		}
		if err != nil || !reflect.DeepEqual(got, want(claims)) {
			t.Errorf("got %+v, %v\nwant %+v", got, err, want(claims))
		}
	case "rejected":
		var e *Error
		if !errors.Is(err, kind) || !errors.As(err, &e) || e.Code != c.Reason || c.Reason == "" {
			t.Errorf("error = %v, want reason %q", err, c.Reason)
		}
	default:
		t.Fatalf("unknown outcome %q", c.Outcome)
	}
}

func claimText(claims map[string]any, name string) string {
	text, _ := claims[name].(string)
	return text
}

func claimTime(claims map[string]any, name string) time.Time {
	if claims[name] == nil {
		return time.Time{}
	}
	return time.Unix(int64(claims[name].(float64)), 0).UTC()
}

func claimTexts(claims map[string]any, name string) []string {
	texts := []string{}
	list, _ := claims[name].([]any)
	for _, item := range list {
		texts = append(texts, item.(string))
	}
	return texts
}

func accessTokenVectors(t *testing.T, raw []byte) {
	var file struct {
		Issuer   string          `json:"configured_issuer"`
		Audience string          `json:"configured_audience"`
		Now      int64           `json:"now"`
		JWKS     json.RawMessage `json:"jwks"`
		Cases    []tokenVector   `json:"cases"`
	}
	decodeStrict(t, raw, &file)
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: file.Issuer, Audience: file.Audience})
	if err != nil {
		t.Fatal(err)
	}
	verifier.issuer = vectorIssuer(t, file.Issuer, file.JWKS, file.Now)
	eachCase(t, file.Cases, func(c tokenVector) string { return c.Name }, func(t *testing.T, c tokenVector) {
		got, err := verifier.VerifyAccessToken(context.Background(), c.Token)
		checkTokenVector(t, c, ErrAccessTokenRejected, got, err, func(w map[string]any) any {
			return &AccessClaims{
				Issuer: claimText(w, "iss"), Subject: claimText(w, "sub"), Audience: claimText(w, "aud"),
				ExpiresAt: claimTime(w, "exp"), IssuedAt: claimTime(w, "iat"), TokenID: claimText(w, "jti"),
				ClientID: claimText(w, "client_id"), Scope: claimText(w, "scope"), SessionID: claimText(w, "sid"),
				Email: claimText(w, "email"), Name: claimText(w, "name"), OrganizationNumber: claimText(w, "org_id"),
				Roles: claimTexts(w, "roles"), Permissions: claimTexts(w, "permissions"),
			}
		})
	})
}

func idTokenVectors(t *testing.T, raw []byte) {
	var file struct {
		Issuer   string          `json:"configured_issuer"`
		ClientID string          `json:"client_id"`
		Nonce    string          `json:"nonce"`
		Now      int64           `json:"now"`
		JWKS     json.RawMessage `json:"jwks"`
		Cases    []tokenVector   `json:"cases"`
	}
	decodeStrict(t, raw, &file)
	issuer := vectorIssuer(t, file.Issuer, file.JWKS, file.Now)
	eachCase(t, file.Cases, func(c tokenVector) string { return c.Name }, func(t *testing.T, c tokenVector) {
		got, err := issuer.verifyIDToken(context.Background(), c.Token, file.ClientID, file.Nonce)
		checkTokenVector(t, c, ErrIDTokenRejected, got, err, func(w map[string]any) any {
			verified, _ := w["email_verified"].(bool)
			var organizations []Organization
			list, _ := w["organizations"].([]any)
			for _, item := range list {
				entry := item.(map[string]any)
				organizations = append(organizations, Organization{
					OrganizationNumber: claimText(entry, "organization_number"), Slug: claimText(entry, "slug"), Name: claimText(entry, "name"),
				})
			}
			return &IDClaims{
				Organizations: organizations,
				Issuer:        claimText(w, "iss"), Subject: claimText(w, "sub"), Audience: claimText(w, "aud"),
				ExpiresAt: claimTime(w, "exp"), IssuedAt: claimTime(w, "iat"), AuthTime: claimTime(w, "auth_time"),
				SessionID: claimText(w, "sid"), Email: claimText(w, "email"), EmailVerified: verified,
				Name: claimText(w, "name"), OrganizationNumber: claimText(w, "org_id"),
			}
		})
	})
}

func authzVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name    string  `json:"name"`
		Status  int     `json:"status"`
		Body    string  `json:"body"`
		Outcome string  `json:"outcome"`
		Allowed bool    `json:"allowed"`
		Reason  string  `json:"reason"`
		By      *string `json:"by"`
	}
	refusals := map[string]error{"unauthorized": ErrUnauthorized, "forbidden": ErrForbidden, "unexpected": ErrUnexpectedResponse}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		client, err := NewAuthzClient(AuthzClientConfig{
			BaseURL: "https://auth.example.com",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return answer(c.Status, c.Body), nil
			})},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.Check(context.Background(), "token", CheckRequest{Permission: "stock.read"})
		if c.Outcome == "decision" {
			want := Decision{Allowed: c.Allowed, Reason: c.Reason}
			if c.By != nil {
				want.By = *c.By
			}
			if err != nil || got != want {
				t.Errorf("got %+v, %v, want %+v", got, err, want)
			}
			return
		}
		if want := refusals[c.Reason]; c.Outcome != "rejected" || want == nil || !errors.Is(err, want) || got != (Decision{}) {
			t.Errorf("got %+v, %v, want %s", got, err, c.Reason)
		}
	})
}

// checkQuery compares every parameter, and that there is no other.
func checkQuery(t *testing.T, address, endpoint string, want map[string]string) {
	t.Helper()
	base, query, _ := strings.Cut(address, "?")
	values, err := url.ParseQuery(query)
	if err != nil || base != endpoint {
		t.Fatalf("address = %q, %v", address, err)
	}
	got := map[string]string{}
	for name, value := range values {
		if len(value) != 1 {
			t.Errorf("%s is there %d times", name, len(value))
		}
		got[name] = value[0]
	}
	if !maps.Equal(got, want) {
		t.Errorf("parameters\n got %v\nwant %v", got, want)
	}
}

func authorizeURLVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name  string `json:"name"`
		Input struct {
			Endpoint     string  `json:"authorization_endpoint"`
			ClientID     string  `json:"client_id"`
			RedirectURI  string  `json:"redirect_uri"`
			State        string  `json:"state"`
			Nonce        string  `json:"nonce"`
			CodeVerifier string  `json:"code_verifier"`
			Organization *string `json:"organization_number"`
			Scope        *string `json:"scope"`
			IDPHint      *string `json:"idp_hint"`
			LoginHint    *string `json:"login_hint"`
			Prompt       *string `json:"prompt"`
		} `json:"input"`
		Params map[string]string `json:"params"`
		Error  bool              `json:"error"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		var opts []LoginOption
		for _, option := range []struct {
			value *string
			with  func(string) LoginOption
		}{
			{c.Input.Organization, WithOrganizationNumber},
			{c.Input.Scope, func(s string) LoginOption { return WithScopes(strings.Fields(s)...) }},
			{c.Input.IDPHint, WithIDPHint},
			{c.Input.LoginHint, WithLoginHint},
			{c.Input.Prompt, WithPrompt},
		} {
			if option.value != nil {
				opts = append(opts, option.with(*option.value))
			}
		}
		params, err := newLoginParams(opts)
		if c.Error {
			if !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("error = %v, want ErrInvalidArgument", err)
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		address, err := authorizeURL(c.Input.Endpoint, c.Input.ClientID, &LoginAttempt{
			state: NewSecret(c.Input.State), nonce: NewSecret(c.Input.Nonce),
			codeVerifier: NewSecret(c.Input.CodeVerifier), redirectURI: c.Input.RedirectURI,
		}, params)
		if err != nil {
			t.Fatal(err)
		}
		checkQuery(t, address, c.Input.Endpoint, c.Params)
	})
}

func basicAuthVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name          string `json:"name"`
		ClientID      string `json:"client_id"`
		ClientSecret  string `json:"client_secret"`
		Authorization string `json:"authorization"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		var got, body string
		issuer, err := newIssuerClient("https://auth.example.com", &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			got = req.Header.Get("Authorization")
			body = readAll(t, req.Body)
			return answer(200, ""), nil
		})})
		if err != nil {
			t.Fatal(err)
		}
		client := &oauthClient{issuer: issuer, clientID: c.ClientID, secret: NewSecret(c.ClientSecret)}
		if _, _, err := client.post(context.Background(), "https://auth.example.com/token", url.Values{"a": {"b"}}); err != nil {
			t.Fatal(err)
		}
		if got != c.Authorization || body != "a=b" {
			t.Errorf("Authorization = %q, body = %q", got, body)
		}
	})
}

type redirectVector struct {
	Name        string `json:"name"`
	RedirectURI string `json:"redirect_uri"`
	Allowed     bool   `json:"allowed"`
}

func desktopRedirectVectors(t *testing.T, raw []byte) {
	issuer := newFakeIssuer(t)
	client := issuer.desktopClient(t)
	listCases(t, raw, func(c redirectVector) string { return c.Name }, func(t *testing.T, c redirectVector) {
		attempt, err := client.BeginLogin(context.Background(), c.RedirectURI)
		if (err == nil) != c.Allowed || (attempt != nil) != c.Allowed {
			t.Errorf("attempt = %v, error = %v, want allowed %v", attempt, err, c.Allowed)
		}
	})
}

func webRedirectVectors(t *testing.T, raw []byte) {
	listCases(t, raw, func(c redirectVector) string { return c.Name }, func(t *testing.T, c redirectVector) {
		_, err := NewWebClient(WebClientConfig{
			Issuer: "https://auth.example.com", ClientID: testClientID, ClientSecret: NewSecret("s"),
			RedirectURI: c.RedirectURI, ProjectNumber: testProject,
		})
		if (err == nil) != c.Allowed {
			t.Errorf("error = %v, want allowed %v", err, c.Allowed)
		}
	})
}

func challengeVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name      string `json:"name"`
		Verifier  string `json:"code_verifier"`
		Challenge string `json:"code_challenge"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		if got := codeChallenge(c.Verifier); got != c.Challenge {
			t.Errorf("got %q, want %q", got, c.Challenge)
		}
	})
}

func stateVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name          string `json:"name"`
		AttemptState  string `json:"attempt_state"`
		ReturnedState string `json:"returned_state"`
		Outcome       string `json:"expect_outcome"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		issuer := newFakeIssuer(t)
		attempt := &LoginAttempt{
			state: NewSecret(c.AttemptState), nonce: NewSecret("n"), codeVerifier: NewSecret("v"), redirectURI: "http://127.0.0.1/cb",
			issuer: issuer.URL, clientID: testClientID,
		}
		_, err := issuer.desktopClient(t).ExchangeCode(context.Background(), attempt, "code", c.ReturnedState, issuer.URL)
		switch c.Outcome {
		case "proceeds":
			if errors.Is(err, ErrStateMismatch) || issuer.count("/token") != 1 {
				t.Errorf("error = %v, token requests = %d", err, issuer.count("/token"))
			}
		case "state_mismatch":
			if !errors.Is(err, ErrStateMismatch) || issuer.total() != 0 {
				t.Errorf("error = %v, requests = %d", err, issuer.total())
			}
		default:
			t.Fatalf("unknown outcome %q", c.Outcome)
		}
	})
}

func allowsRedirectVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name       string `json:"name"`
		Registered string `json:"registered"`
		Requested  string `json:"requested"`
		Allowed    bool   `json:"allowed"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		if got := AllowsRedirect(c.Registered, c.Requested); got != c.Allowed {
			t.Errorf("got %v, want %v", got, c.Allowed)
		}
	})
}

func signOutVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name  string `json:"name"`
		Input struct {
			Endpoint string `json:"end_session_endpoint"`
			ClientID string `json:"client_id"`
			IDToken  string `json:"id_token"`
			ReturnTo string `json:"return_to"`
			State    string `json:"state"`
		} `json:"input"`
		Params map[string]string `json:"params"`
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		address, err := signOutURL(c.Input.Endpoint, c.Input.ClientID, []SignOutOption{
			WithIDTokenHint(c.Input.IDToken), WithReturnTo(c.Input.ReturnTo), WithSignOutState(c.Input.State),
		})
		if err != nil {
			t.Fatal(err)
		}
		checkQuery(t, address, c.Input.Endpoint, c.Params)
	})
}

func tokenResponseVectors(t *testing.T, raw []byte) {
	type vector struct {
		Name         string `json:"name"`
		Status       int    `json:"status"`
		Body         string `json:"body"`
		Outcome      string `json:"outcome"`
		AccessToken  string `json:"access_token"`
		IDToken      string `json:"id_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	refusals := map[string]error{
		"invalid_grant": ErrInvalidGrant, "invalid_client": ErrInvalidClient,
		"unavailable": ErrUnavailable, "unexpected": ErrUnexpectedResponse,
	}
	listCases(t, raw, func(c vector) string { return c.Name }, func(t *testing.T, c vector) {
		got, err := parseTokenResponse(c.Status, []byte(c.Body))
		if c.Outcome == "tokens" {
			if err != nil {
				t.Fatal(err)
			}
			if got.AccessToken.Reveal() != c.AccessToken || got.IDToken.Reveal() != c.IDToken ||
				got.RefreshToken.Reveal() != c.RefreshToken || got.ExpiresIn != time.Duration(c.ExpiresIn)*time.Second {
				t.Error("the tokens differ")
			}
			return
		}
		if want := refusals[c.Outcome]; want == nil || !errors.Is(err, want) || got != nil {
			t.Errorf("error = %v, want %s", err, c.Outcome)
		}
	})
}
