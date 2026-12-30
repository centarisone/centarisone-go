package centarisone

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testProject  = "1234567890123456"
	testClientID = testProject + "-abcdefghijklmnopqrstuvwxyz012345.app-client.centarisone.com"
	testPerson   = "1000000000000001"
	testRedirect = "https://app.example.com/callback"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Error(err)
	}
	return string(raw)
}

func discoveryDocument(issuer string) string {
	return fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,`+
		`"revocation_endpoint":%q,"end_session_endpoint":%q}`,
		issuer, issuer+"/authorize", issuer+"/token", issuer+"/keys", issuer+"/revoke", issuer+"/end_session")
}

var testKeys = sync.OnceValue(func() [2]*rsa.PrivateKey {
	var keys [2]*rsa.PrivateKey
	for i := range keys {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		keys[i] = key
	}
	return keys
})

// fakeIssuer is a CentarisOne on loopback: it checks what a real one checks, and
// a test can change one answer.
type fakeIssuer struct {
	*httptest.Server
	secret string

	mu        sync.Mutex
	requests  map[string]int
	codes     map[string]url.Values
	refreshes map[string]string
	published []string
	number    int

	// browser carries the authorize request.
	browser http.RoundTripper
	// signWith picks the key and its kid.
	signWith int
	// override answers a path in place of the fake.
	override map[string]http.HandlerFunc
	// idToken and accessToken change the header and claims before signing.
	idToken, accessToken func(header, claims map[string]any)
	// tokenAnswer changes the token response.
	tokenAnswer func(map[string]any)
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{
		browser: http.DefaultTransport,
		secret:  "s:e c/r+e%t", requests: map[string]int{}, codes: map[string]url.Values{},
		refreshes: map[string]string{}, published: []string{"key-0"}, override: map[string]http.HandlerFunc{},
	}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeIssuer) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[path]
}

func (f *fakeIssuer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	sum := 0
	for _, n := range f.requests {
		sum += n
	}
	return sum
}

func (f *fakeIssuer) webClient(t *testing.T) *WebClient {
	t.Helper()
	client, err := NewWebClient(WebClientConfig{
		Issuer: f.URL, ClientID: testClientID, ClientSecret: NewSecret(f.secret),
		RedirectURI: testRedirect, ProjectNumber: testProject,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (f *fakeIssuer) serviceClient(t *testing.T) *ServiceClient {
	t.Helper()
	client, err := NewServiceClient(ServiceClientConfig{
		Issuer: f.URL, ClientID: testClientID, ClientSecret: NewSecret(f.secret), ProjectNumber: testProject,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (f *fakeIssuer) desktopClient(t *testing.T) *DesktopClient {
	t.Helper()
	client, err := NewDesktopClient(DesktopClientConfig{Issuer: f.URL, ClientID: testClientID})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func (f *fakeIssuer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests[r.URL.Path]++
	override := f.override[r.URL.Path]
	f.mu.Unlock()
	if override != nil {
		override(w, r)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_, _ = io.WriteString(w, discoveryDocument(f.URL))
	case "/keys":
		_, _ = w.Write(f.keySet())
	case "/authorize":
		f.authorize(w, r)
	case "/token":
		f.token(w, r)
	case "/revoke":
		if f.authenticated(r) && r.PostFormValue("token_type_hint") == "refresh_token" {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.refreshes[r.PostFormValue("token")] = "used"
			return
		}
		oauthRefusal(w, 401, "invalid_client")
	default:
		http.NotFound(w, r)
	}
}

// inMemory answers requests without a network, so that the fake clock of synctest works.
func (f *fakeIssuer) inMemory() *http.Client {
	f.browser = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		f.serve(w, req)
		return w.Result(), nil
	})
	return &http.Client{Transport: f.browser}
}

func (f *fakeIssuer) keySet() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := []map[string]string{{"kid": "future", "kty": "AKP", "alg": "ML-DSA-65"}}
	for i, kid := range f.published {
		public := testKeys()[i].PublicKey
		keys = append(keys, map[string]string{
			"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
		})
	}
	raw, _ := json.Marshal(map[string]any{"keys": keys})
	return raw
}

func accessClaims(issuer string, expiry time.Time) map[string]any {
	return map[string]any{
		"iss": issuer, "sub": testPerson, "aud": testProject, "exp": expiry.Unix(), "iat": time.Now().Unix(), "jti": "j",
		"client_id": testClientID, "scope": "openid", "sid": "", "roles": []any{}, "permissions": []any{},
	}
}

func (f *fakeIssuer) sign(header, claims map[string]any) string {
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(claims))
	header["alg"] = "RS256"
	if _, set := header["kid"]; !set {
		header["kid"] = fmt.Sprintf("key-%d", f.signWith)
	}
	token.Header = header
	signed, err := token.SignedString(testKeys()[f.signWith])
	if err != nil {
		panic(err)
	}
	return signed
}

func (f *fakeIssuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.number++
	code := fmt.Sprintf("code-%d", f.number)
	f.codes[code] = q
	back := url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {f.URL}}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
}

func (f *fakeIssuer) authenticated(r *http.Request) bool {
	id, secret, _ := r.BasicAuth()
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	return id == testClientID && secret == f.secret
}

func oauthRefusal(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q,"error_description":"no"}`, code)
}

func (f *fakeIssuer) token(w http.ResponseWriter, r *http.Request) {
	public := r.Header.Get("Authorization") == "" && r.PostFormValue("client_id") == testClientID
	if !public && !f.authenticated(r) {
		oauthRefusal(w, 401, "invalid_client")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	body := map[string]any{"token_type": "Bearer", "expires_in": 900}
	subject, nonce, refresh := testPerson, "", true
	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		q, known := f.codes[r.PostFormValue("code")]
		delete(f.codes, r.PostFormValue("code"))
		if !known || codeChallenge(r.PostFormValue("code_verifier")) != q.Get("code_challenge") ||
			r.PostFormValue("redirect_uri") != q.Get("redirect_uri") {
			oauthRefusal(w, 400, "invalid_grant")
			return
		}
		nonce = q.Get("nonce")
		refresh = strings.Contains(q.Get("scope"), "offline_access")
	case "refresh_token":
		old := r.PostFormValue("refresh_token")
		if f.refreshes[old] != "live" {
			oauthRefusal(w, 400, "invalid_grant")
			return
		}
		f.refreshes[old] = "used"
	case "client_credentials":
		subject, refresh = testClientID, false
	default:
		oauthRefusal(w, 400, "unsupported_grant_type")
		return
	}
	now := time.Now().Unix()
	if nonce != "" {
		header := map[string]any{"typ": "JWT"}
		claims := map[string]any{
			"iss": f.URL, "sub": subject, "aud": testClientID, "exp": now + 900, "iat": now, "nonce": nonce,
			"organizations": []any{map[string]any{"organization_number": "2000000000000001", "slug": "a", "name": "A"}},
		}
		if f.idToken != nil {
			f.idToken(header, claims)
		}
		body["id_token"] = f.sign(header, claims)
	}
	header := map[string]any{"typ": "at+jwt"}
	claims := accessClaims(f.URL, time.Now().Add(15*time.Minute))
	claims["sub"] = subject
	if f.accessToken != nil {
		f.accessToken(header, claims)
	}
	body["access_token"] = f.sign(header, claims)
	if refresh {
		f.number++
		next := fmt.Sprintf("refresh-%d", f.number)
		f.refreshes[next] = "live"
		body["refresh_token"] = next
	}
	if f.tokenAnswer != nil {
		f.tokenAnswer(body)
	}
	_ = json.NewEncoder(w).Encode(body)
}

// browse plays the browser: it opens the address and returns the callback's query.
func (f *fakeIssuer) browse(t *testing.T, attempt *LoginAttempt) url.Values {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, attempt.AuthorizeURL(), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := f.browser.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	back, err := response.Location()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(back.String(), attempt.RedirectURI()) {
		t.Fatalf("callback = %s", back)
	}
	return back.Query()
}

// signIn runs a web sign-in up to the exchange.
func (f *fakeIssuer) signIn(t *testing.T, client *WebClient, opts ...LoginOption) (*Tokens, error) {
	t.Helper()
	attempt, err := client.BeginLogin(context.Background(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	q := f.browse(t, attempt)
	return client.ExchangeCode(context.Background(), attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
}
