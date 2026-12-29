package centarisone

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultScope = "openid email profile offline_access"
	// maxExpiresIn is 100 years in seconds, far below what a time.Duration can hold.
	maxExpiresIn = 100 * 365 * 24 * 60 * 60
)

// LoginAttempt is one sign-in that has started. The callback is another
// request, so the application keeps the attempt until then: store what
// [LoginAttempt.Encode] returns, and load it with [DecodeLoginAttempt]. Only the
// client that made the attempt, or one with the same issuer and client ID, takes it.
// Printing, logging and JSON show none of it.
type LoginAttempt struct {
	authorizeURL Secret
	state        Secret
	nonce        Secret
	codeVerifier Secret
	redirectURI  string
	issuer       string
	clientID     string
}

// AuthorizeURL is the address for the browser. It is empty on a loaded attempt.
func (a LoginAttempt) AuthorizeURL() string { return a.authorizeURL.Reveal() }

// State is the value the callback brings back. Do not find the attempt by it
// alone: then a link from somebody else signs the person in to that somebody's
// account. Tie the attempt to the browser with a cookie, as in the README.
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
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
}

// Encode returns the attempt for storage, with its secrets in plain text. Keep
// it on the server or in an encrypted cookie, tied to this browser.
func (a LoginAttempt) Encode() ([]byte, error) {
	return json.Marshal(storedAttempt{
		State:        a.state.Reveal(),
		Nonce:        a.nonce.Reveal(),
		CodeVerifier: a.codeVerifier.Reveal(),
		RedirectURI:  a.redirectURI,
		Issuer:       a.issuer,
		ClientID:     a.clientID,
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
		issuer:       stored.Issuer,
		clientID:     stored.ClientID,
	}
	if !attempt.complete() {
		return nil, argumentError("data", "the stored attempt is not complete")
	}
	return attempt, nil
}

func (a *LoginAttempt) complete() bool {
	return a != nil && !a.state.IsZero() && !a.nonce.IsZero() && !a.codeVerifier.IsZero() &&
		a.redirectURI != "" && a.issuer != "" && a.clientID != ""
}

func (c *oauthClient) newAttempt(redirectURI string) *LoginAttempt {
	return &LoginAttempt{
		state:        NewSecret(randomToken(32)),
		nonce:        NewSecret(randomToken(32)),
		codeVerifier: NewSecret(randomToken(48)),
		redirectURI:  redirectURI,
		issuer:       c.issuer.issuer,
		clientID:     c.clientID,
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

func newOAuthClient(issuer *issuerClient, clientID string, secret Secret) *oauthClient {
	issuer.findKey = issuer.keys.findOwn
	return &oauthClient{issuer: issuer, clientID: clientID, secret: secret}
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
	attempt := c.newAttempt(redirectURI)
	address, err := authorizeURL(m.AuthorizationEndpoint, c.clientID, attempt, params)
	if err != nil {
		return nil, err
	}
	attempt.authorizeURL = NewSecret(address)
	return attempt, nil
}

// checkCallback is everything about a callback that needs no request.
func (c *oauthClient) checkCallback(attempt *LoginAttempt, state, iss string) error {
	switch {
	case !attempt.complete():
		return argumentError("attempt", "the attempt is not complete")
	case !sameIssuer(attempt.issuer, c.issuer.issuer) || attempt.clientID != c.clientID:
		return argumentError("attempt", "the attempt is for another issuer or client ID")
	case !sameSecret(state, attempt.state.Reveal()):
		return newError(ErrStateMismatch, "state is not that of this attempt; nothing was sent")
	case iss == "":
		return newError(ErrIssuerMismatch, "the callback has no iss; nothing was sent")
	case !sameIssuer(iss, c.issuer.issuer):
		return newError(ErrIssuerMismatch, "the callback names another issuer; nothing was sent")
	}
	return nil
}

// exchangeCode redeems the code and checks the ID token, then runs check.
func (c *oauthClient) exchangeCode(ctx context.Context, attempt *LoginAttempt, code, state, iss string, check func(context.Context, *Tokens) error) (*Tokens, error) {
	if err := c.checkCallback(attempt, state, iss); err != nil {
		return nil, err
	}
	if code == "" {
		return nil, argumentError("code", "code is missing")
	}
	return c.redeem(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {attempt.redirectURI},
		"code_verifier": {attempt.codeVerifier.Reveal()},
	}, func(ctx context.Context, tokens *Tokens) error {
		if tokens.IDToken.IsZero() {
			return newError(ErrUnexpectedResponse, "the answer has no ID token")
		}
		claims, err := c.issuer.verifyIDToken(ctx, tokens.IDToken.Reveal(), c.clientID, attempt.nonce.Reveal())
		if err != nil {
			return err
		}
		tokens.IDClaims = claims
		return check(ctx, tokens)
	})
}

// redeem uses up a code or refresh token. Everything the check of the answer
// needs is read first, and once the request goes out only the time limits stop
// it: a caller who gives up would lose the new tokens.
func (c *oauthClient) redeem(ctx context.Context, form url.Values, check func(context.Context, *Tokens) error) (*Tokens, error) {
	endpoint, err := c.prepareToken(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, transportError(err)
	}
	ctx, sent := watchSending(context.WithoutCancel(ctx))
	status, body, err := c.post(ctx, endpoint, form)
	if err != nil {
		if sent() {
			err = afterSending(err)
		}
		return nil, err
	}
	tokens, err := parseTokenResponse(status, body)
	if err == nil {
		err = check(ctx, tokens)
	}
	if err != nil {
		return nil, afterSending(err)
	}
	return tokens, nil
}

// prepareToken reads discovery and the keys, and returns the token endpoint.
func (c *oauthClient) prepareToken(ctx context.Context) (string, error) {
	m, err := c.issuer.metadata(ctx)
	if err != nil {
		return "", err
	}
	return m.TokenEndpoint, c.issuer.keys.warm(ctx)
}

// watchSending reports afterwards whether a request can have gone out. It is
// false only when the transport asked for a connection and never got one.
func watchSending(ctx context.Context) (context.Context, func() bool) {
	var asked, connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { asked.Store(true) },
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	})
	return ctx, func() bool { return connected.Load() || !asked.Load() }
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
	seconds, _ := answer["expires_in"].(float64)
	if seconds < 0 || seconds > maxExpiresIn || seconds != math.Trunc(seconds) {
		seconds = 0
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
