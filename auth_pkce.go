package centarisone

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const defaultScope = "openid email profile offline_access"

// LoginAttempt is one sign-in that has started. The callback is another
// request, so the application keeps the attempt until then: store what
// [LoginAttempt.Encode] returns, and load it with [DecodeLoginAttempt].
// Printing, logging and JSON show none of it.
type LoginAttempt struct {
	authorizeURL Secret
	state        Secret
	nonce        Secret
	codeVerifier Secret
	redirectURI  string
}

// AuthorizeURL is the address for the browser. It is empty on a loaded attempt.
func (a LoginAttempt) AuthorizeURL() string { return a.authorizeURL.Reveal() }

// State is the value the callback brings back. It can be the key to store the attempt under.
func (a LoginAttempt) State() string { return a.state.Reveal() }

// RedirectURI is the address the browser returns to.
func (a LoginAttempt) RedirectURI() string { return a.redirectURI }

// String implements fmt.Stringer without the secrets.
func (a LoginAttempt) String() string {
	return "centarisone.LoginAttempt{" + redacted + "}"
}

// GoString implements fmt.GoStringer without the secrets.
func (a LoginAttempt) GoString() string { return a.String() }

// LogValue implements slog.LogValuer without the secrets.
func (a LoginAttempt) LogValue() slog.Value { return slog.StringValue(a.String()) }

// MarshalJSON writes `[redacted]`. To store the attempt, use [LoginAttempt.Encode].
func (a LoginAttempt) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

type storedAttempt struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	RedirectURI  string `json:"redirect_uri"`
}

// Encode returns the attempt for storage, with its secrets in plain text. Keep
// it on the server or in an encrypted cookie, tied to this browser.
func (a LoginAttempt) Encode() ([]byte, error) {
	return json.Marshal(storedAttempt{
		State:        a.state.Reveal(),
		Nonce:        a.nonce.Reveal(),
		CodeVerifier: a.codeVerifier.Reveal(),
		RedirectURI:  a.redirectURI,
	})
}

// DecodeLoginAttempt loads what [LoginAttempt.Encode] returned.
func DecodeLoginAttempt(data []byte) (*LoginAttempt, error) {
	var stored storedAttempt
	if json.Unmarshal(data, &stored) != nil {
		return nil, argumentError("data", "the stored attempt cannot be read")
	}
	attempt := &LoginAttempt{
		state:        NewSecret(stored.State),
		nonce:        NewSecret(stored.Nonce),
		codeVerifier: NewSecret(stored.CodeVerifier),
		redirectURI:  stored.RedirectURI,
	}
	if !attempt.complete() {
		return nil, argumentError("data", "the stored attempt is not complete")
	}
	return attempt, nil
}

func (a *LoginAttempt) complete() bool {
	return a != nil && !a.state.IsZero() && !a.nonce.IsZero() && !a.codeVerifier.IsZero() && a.redirectURI != ""
}

func newLoginAttempt(redirectURI string) *LoginAttempt {
	return &LoginAttempt{
		state:        NewSecret(randomToken(32)),
		nonce:        NewSecret(randomToken(32)),
		codeVerifier: NewSecret(randomToken(48)),
		redirectURI:  redirectURI,
	}
}

// randomToken encodes n random bytes. crypto/rand never returns an error.
func randomToken(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func codeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// LoginOption changes one sign-in.
type LoginOption func(*loginParams)

type loginParams struct {
	scope              string
	organizationNumber *string
	idpHint            string
	loginHint          string
	prompt             string
}

// WithOrganizationNumber picks the organization in advance. It has 16 digits.
func WithOrganizationNumber(number string) LoginOption {
	return func(p *loginParams) { p.organizationNumber = &number }
}

// WithScopes replaces the default `openid email profile offline_access`. The
// list must hold `openid`.
func WithScopes(scopes ...string) LoginOption {
	return func(p *loginParams) { p.scope = strings.Join(scopes, " ") }
}

// WithIDPHint names the identity provider to use, by its slug.
func WithIDPHint(slug string) LoginOption {
	return func(p *loginParams) { p.idpHint = slug }
}

// WithLoginHint fills in who signs in, for example an email address.
func WithLoginHint(hint string) LoginOption {
	return func(p *loginParams) { p.loginHint = hint }
}

// WithPrompt sets the OIDC `prompt`, for example `login`.
func WithPrompt(prompt string) LoginOption {
	return func(p *loginParams) { p.prompt = prompt }
}

func newLoginParams(opts []LoginOption) (loginParams, error) {
	p := loginParams{scope: defaultScope}
	for _, opt := range opts {
		if opt != nil {
			opt(&p)
		}
	}
	if !slices.Contains(strings.Fields(p.scope), "openid") {
		return loginParams{}, argumentError("scope", "scope must hold openid")
	}
	if p.organizationNumber != nil && !isResourceNumber(*p.organizationNumber) {
		return loginParams{}, argumentError("organization_number", "organization_number must be 16 digits")
	}
	return p, nil
}

// isResourceNumber reports whether s is 16 ASCII digits.
func isResourceNumber(s string) bool {
	return len(s) == 16 && strings.Trim(s, "0123456789") == ""
}

func authorizeURL(endpoint, clientID string, attempt *LoginAttempt, p loginParams) (string, error) {
	params := map[string]string{
		"response_type":         "code",
		"client_id":             clientID,
		"redirect_uri":          attempt.redirectURI,
		"scope":                 p.scope,
		"state":                 attempt.state.Reveal(),
		"nonce":                 attempt.nonce.Reveal(),
		"code_challenge":        codeChallenge(attempt.codeVerifier.Reveal()),
		"code_challenge_method": "S256",
		"idp_hint":              p.idpHint,
		"login_hint":            p.loginHint,
		"prompt":                p.prompt,
	}
	if p.organizationNumber != nil {
		params["organization_number"] = *p.organizationNumber
	}
	return withQuery(endpoint, params)
}

// withQuery adds the parameters that have a value to endpoint.
func withQuery(endpoint string, params map[string]string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", newError(ErrUnexpectedResponse, "discovery names an endpoint that is not a URL")
	}
	query := u.Query()
	for name, value := range params {
		if value != "" {
			query.Set(name, value)
		}
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// parseRedirectURI refuses what no client of CentarisOne may use.
func parseRedirectURI(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return nil, false
	}
	return u, true
}

func isDesktopRedirectURI(raw string) bool {
	u, ok := parseRedirectURI(raw)
	return ok && u.Scheme == "http" && isLoopbackIP(u.Hostname())
}

func isWebRedirectURI(raw string) bool {
	u, ok := parseRedirectURI(raw)
	if !ok {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && (isLoopbackIP(u.Hostname()) || u.Hostname() == "localhost"))
}

// AllowsRedirect reports whether CentarisOne accepts requested for a desktop
// application that registered registered: the two are the same, or differ only in
// the port of `http://127.0.0.1` or `http://[::1]`.
func AllowsRedirect(registered, requested string) bool {
	if registered == requested {
		return true
	}
	if !isDesktopRedirectURI(registered) || !isDesktopRedirectURI(requested) {
		return false
	}
	a, _ := url.Parse(registered)
	b, _ := url.Parse(requested)
	return a.Hostname() == b.Hostname() && a.EscapedPath() == b.EscapedPath() &&
		a.RawQuery == b.RawQuery && a.ForceQuery == b.ForceQuery
}

// oauthClient is what the desktop client and the web client share.
type oauthClient struct {
	issuer   *issuerClient
	clientID string
	// secret is empty for the desktop client.
	secret Secret
}

func (c *oauthClient) beginLogin(ctx context.Context, redirectURI string, opts []LoginOption) (*LoginAttempt, error) {
	params, err := newLoginParams(opts)
	if err != nil {
		return nil, err
	}
	m, err := c.issuer.metadata(ctx)
	if err != nil {
		return nil, err
	}
	attempt := newLoginAttempt(redirectURI)
	address, err := authorizeURL(m.AuthorizationEndpoint, c.clientID, attempt, params)
	if err != nil {
		return nil, err
	}
	attempt.authorizeURL = NewSecret(address)
	return attempt, nil
}

// exchangeCode redeems the code and checks the ID token.
func (c *oauthClient) exchangeCode(ctx context.Context, attempt *LoginAttempt, code, state, iss string) (*Tokens, error) {
	if !attempt.complete() {
		return nil, argumentError("attempt", "the attempt is not complete")
	}
	if !sameSecret(state, attempt.state.Reveal()) {
		return nil, newError(ErrStateMismatch, "state is not that of this attempt; nothing was sent")
	}
	if iss != "" && !sameIssuer(iss, c.issuer.issuer) {
		return nil, newError(ErrIssuerMismatch, "the callback names another issuer; nothing was sent")
	}
	if code == "" {
		return nil, argumentError("code", "code is missing")
	}

	tokens, err := c.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {attempt.redirectURI},
		"code_verifier": {attempt.codeVerifier.Reveal()},
	})
	if err != nil {
		return nil, err
	}
	if tokens.IDToken.IsZero() {
		return nil, newError(ErrUnexpectedResponse, "the answer has no ID token")
	}
	tokens.IDClaims, err = c.issuer.verifyIDToken(ctx, tokens.IDToken.Reveal(), c.clientID, attempt.nonce.Reveal())
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

// token sends one token request. The keys are read first: a code or refresh
// token must not be used up while its answer cannot be checked.
func (c *oauthClient) token(ctx context.Context, form url.Values) (*Tokens, error) {
	m, err := c.issuer.metadata(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.issuer.keys.warm(ctx); err != nil {
		return nil, err
	}
	status, body, err := c.post(ctx, m.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	return parseTokenResponse(status, body)
}

func (c *oauthClient) post(ctx context.Context, endpoint string, form url.Values) (int, []byte, error) {
	if c.secret.IsZero() {
		form.Set("client_id", c.clientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, newError(ErrUnexpectedResponse, "discovery names an endpoint that is not a URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !c.secret.IsZero() {
		req.SetBasicAuth(url.QueryEscape(c.clientID), url.QueryEscape(c.secret.Reveal()))
	}
	return authSend(c.issuer.http, req)
}

// parseTokenResponse sorts an answer of the token endpoint.
func parseTokenResponse(status int, body []byte) (*Tokens, error) {
	if status != http.StatusOK {
		return nil, oauthError(status, body)
	}
	invalid := func(what string) (*Tokens, error) {
		return nil, statusError(ErrUnexpectedResponse, status, "the answer of the token endpoint "+what)
	}
	answer, ok := decodeObject(body)
	if !ok {
		return invalid("is not a JSON object")
	}
	access, ok := optionalString(answer, "access_token")
	if !ok || access == "" {
		return invalid("has no access token")
	}
	if kind, _ := answer["token_type"].(string); !strings.EqualFold(kind, "Bearer") {
		return invalid("has a token type other than Bearer")
	}
	refresh, okRefresh := optionalString(answer, "refresh_token")
	id, okID := optionalString(answer, "id_token")
	if !okRefresh || !okID {
		return invalid("has a token that is not text")
	}
	var seconds float64
	if value := answer["expires_in"]; value != nil {
		if seconds, ok = value.(float64); !ok || seconds < 0 || seconds > maxUnixTime/1000 {
			return invalid("has no valid expires_in")
		}
	}
	return &Tokens{
		AccessToken:  NewSecret(access),
		RefreshToken: NewSecret(refresh),
		IDToken:      NewSecret(id),
		ExpiresIn:    time.Duration(seconds) * time.Second,
	}, nil
}

// knownOAuthErrors are the codes an error may repeat. Any other text stays out of it.
var knownOAuthErrors = []string{
	"access_denied", "invalid_request", "invalid_scope", "invalid_target", "server_error",
	"temporarily_unavailable", "unauthorized_client", "unsupported_grant_type", "unsupported_token_type",
}

// oauthError sorts an answer that is not 200.
func oauthError(status int, body []byte) *Error {
	if unavailableStatus(status) {
		return statusError(ErrUnavailable, status, "CentarisOne cannot answer now")
	}
	answer, _ := decodeObject(body)
	code, _ := answer["error"].(string)
	if status >= http.StatusBadRequest {
		switch {
		case code == "invalid_grant":
			return statusError(ErrInvalidGrant, status, "the code or refresh token does not work any more; sign in again")
		case code == "invalid_client":
			return statusError(ErrInvalidClient, status, "the client ID or client secret is wrong")
		case slices.Contains(knownOAuthErrors, code):
			return statusError(ErrUnexpectedResponse, status, "CentarisOne refused the request: "+code)
		}
	}
	return statusError(ErrUnexpectedResponse, status, "the answer is not one that was expected")
}
