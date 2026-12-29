package centarisone

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
)

// WebClientConfig sets up a [WebClient].
type WebClientConfig struct {
	// Issuer is the CentarisOne address, for example `https://auth.example.com`.
	Issuer string
	// ClientID and ClientSecret are those of a confidential application.
	ClientID     string
	ClientSecret Secret
	// RedirectURI is where the browser returns to. It is https, except on this machine.
	RedirectURI string
	// ProjectNumber has 16 digits. It is the audience of the access tokens.
	ProjectNumber string
	// HTTPClient replaces the SDK's own, with its timeout, proxy and TLS settings.
	// The SDK's own ignores HTTP_PROXY and HTTPS_PROXY.
	// Its transport must not retry: a code and a refresh token work once.
	HTTPClient *http.Client
}

// WebClient signs people in to an application with a server. It stores nothing:
// the application keeps the attempt until the callback, and the tokens after it.
// It is safe for concurrent use: keep one.
type WebClient struct {
	oauth         *oauthClient
	redirectURI   string
	projectNumber string
}

// NewWebClient checks the settings. It sends no request.
func NewWebClient(config WebClientConfig) (*WebClient, error) {
	switch {
	case config.ClientID == "":
		return nil, argumentError("client_id", "client_id is missing")
	case config.ClientSecret.IsZero():
		return nil, argumentError("client_secret", "client_secret is missing")
	case !isWebRedirectURI(config.RedirectURI):
		return nil, argumentError("redirect_uri", "redirect_uri must be https, or http on this machine, without a user name or fragment")
	case !isResourceNumber(config.ProjectNumber):
		return nil, argumentError("project_number", "project_number must be 16 digits")
	}
	issuer, err := newIssuerClient(config.Issuer, config.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &WebClient{
		oauth:         &oauthClient{issuer: issuer, clientID: config.ClientID, secret: config.ClientSecret},
		redirectURI:   config.RedirectURI,
		projectNumber: config.ProjectNumber,
	}, nil
}

// String implements fmt.Stringer without the client secret.
func (c WebClient) String() string {
	if c.oauth == nil {
		return "centarisone.WebClient{}"
	}
	return "centarisone.WebClient{" + c.oauth.issuer.issuer + " " + c.oauth.clientID + "}"
}

// GoString implements fmt.GoStringer without the client secret.
func (c WebClient) GoString() string { return c.String() }

// LogValue implements slog.LogValuer without the client secret.
func (c WebClient) LogValue() slog.Value { return slog.StringValue(c.String()) }

// BeginLogin starts a sign-in. Store the attempt, then send the browser to its
// [LoginAttempt.AuthorizeURL].
func (c *WebClient) BeginLogin(ctx context.Context, opts ...LoginOption) (*LoginAttempt, error) {
	return c.oauth.beginLogin(ctx, c.redirectURI, opts)
}

// CheckCallback tells whether a callback with `error` in place of `code` belongs
// to the attempt. Until it does, ignore the callback and keep the attempt;
// otherwise anyone could cancel a sign-in with a link.
func (c *WebClient) CheckCallback(attempt *LoginAttempt, state, iss string) error {
	return c.oauth.checkCallback(attempt, state, iss)
}

// ExchangeCode turns the callback into checked tokens, once. code, state and iss
// are the query parameters of the callback, and each is required. Canceling ctx
// does not stop the request once the code goes out. After a failure,
// [Error].RequestSent says whether the code may be used up.
func (c *WebClient) ExchangeCode(ctx context.Context, attempt *LoginAttempt, code, state, iss string) (*Tokens, error) {
	return c.oauth.exchangeCode(ctx, attempt, code, state, iss, func(ctx context.Context, tokens *Tokens) error {
		return c.checkAccess(ctx, tokens, tokens.IDClaims.Subject)
	})
}

// Refresh trades a refresh token for new tokens. The old one is used up, and
// using it again ends the whole sign-in: store the new one before anything else,
// and let one refresh run at a time for each sign-in.
//
// Canceling ctx does not stop the request once the refresh token goes out, so
// that the new one is not lost. Wait for the result, and store it with a context
// that cannot be canceled either. After a failure, [Error].RequestSent says
// whether the old token may be used up.
//
// An ID token in the answer is not used. Compare AccessClaims.Subject with the
// person who is signed in.
func (c *WebClient) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	if refreshToken == "" {
		return nil, argumentError("refresh_token", "refresh_token is missing")
	}
	return c.oauth.redeem(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}, func(ctx context.Context, tokens *Tokens) error {
		if next := tokens.RefreshToken.Reveal(); next == "" || next == refreshToken {
			return newError(ErrUnexpectedResponse, "the answer has no new refresh token")
		}
		tokens.IDToken = Secret{}
		return c.checkAccess(ctx, tokens, "")
	})
}

// Revoke ends a refresh token. Access tokens already issued work until they
// expire. Canceling ctx does not stop the request once the token goes out.
func (c *WebClient) Revoke(ctx context.Context, refreshToken string) error {
	if refreshToken == "" {
		return argumentError("refresh_token", "refresh_token is missing")
	}
	m, err := c.oauth.issuer.metadata(ctx)
	if err != nil {
		return err
	}
	if m.RevocationEndpoint == "" {
		return newError(ErrEndpointMissing, "discovery names no revocation_endpoint")
	}
	if err := ctx.Err(); err != nil {
		return transportError(err)
	}
	status, body, err := c.oauth.post(context.WithoutCancel(ctx), m.RevocationEndpoint, url.Values{
		"token":           {refreshToken},
		"token_type_hint": {"refresh_token"},
	})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return oauthError(status, body)
	}
	return nil
}

// ClientCredentials returns a token for the application's own service account.
func (c *WebClient) ClientCredentials(ctx context.Context) (*Tokens, error) {
	endpoint, err := c.oauth.prepareToken(ctx)
	if err != nil {
		return nil, err
	}
	status, body, err := c.oauth.post(ctx, endpoint, url.Values{"grant_type": {"client_credentials"}})
	if err != nil {
		return nil, err
	}
	tokens, err := parseTokenResponse(status, body)
	if err != nil {
		return nil, err
	}
	tokens.IDToken, tokens.RefreshToken = Secret{}, Secret{}
	if err := c.checkAccess(ctx, tokens, c.oauth.clientID); err != nil {
		return nil, err
	}
	return tokens, nil
}

// checkAccess checks the access token. An empty subject skips that comparison.
func (c *WebClient) checkAccess(ctx context.Context, tokens *Tokens, subject string) error {
	claims, err := c.oauth.issuer.verifyAccessToken(ctx, tokens.AccessToken.Reveal(), c.projectNumber)
	if err != nil {
		return err
	}
	if claims.ClientID != c.oauth.clientID {
		return rejected(ErrAccessTokenRejected, ReasonWrongClient, "client_id is not this application")
	}
	if subject != "" && claims.Subject != subject {
		return rejected(ErrAccessTokenRejected, ReasonWrongSubject, "sub is not the expected one")
	}
	tokens.AccessClaims = claims
	return nil
}

// SignOutOption adds one parameter to [WebClient.SignOutURL].
type SignOutOption func(map[string]string)

// WithIDTokenHint names the sign-in to end by its ID token.
func WithIDTokenHint(idToken string) SignOutOption {
	return func(p map[string]string) { p["id_token_hint"] = idToken }
}

// WithReturnTo sets where the browser goes after signing out.
func WithReturnTo(address string) SignOutOption {
	return func(p map[string]string) { p["post_logout_redirect_uri"] = address }
}

// WithSignOutState sets a value that comes back with the browser.
func WithSignOutState(state string) SignOutOption {
	return func(p map[string]string) { p["state"] = state }
}

// SignOutURL returns the address that signs the browser out of CentarisOne. With
// [WithIDTokenHint] it holds the ID token: redirect to it and do not log it.
func (c *WebClient) SignOutURL(ctx context.Context, opts ...SignOutOption) (string, error) {
	m, err := c.oauth.issuer.metadata(ctx)
	if err != nil {
		return "", err
	}
	if m.EndSessionEndpoint == "" {
		return "", newError(ErrEndpointMissing, "discovery names no end_session_endpoint")
	}
	return signOutURL(m.EndSessionEndpoint, c.oauth.clientID, opts)
}

func signOutURL(endpoint, clientID string, opts []SignOutOption) (string, error) {
	params := map[string]string{"client_id": clientID}
	for _, opt := range opts {
		if opt != nil {
			opt(params)
		}
	}
	return withQuery(endpoint, params)
}
