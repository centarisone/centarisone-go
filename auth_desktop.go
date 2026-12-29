package centarisone

import (
	"context"
	"net/http"
)

// DesktopClientConfig sets up a [DesktopClient].
type DesktopClientConfig struct {
	// Issuer is the CentarisOne address, for example `https://auth.example.com`.
	Issuer string
	// ClientID is the client ID of a public application.
	ClientID string
	// HTTPClient replaces the SDK's own, with its timeout, proxy and TLS settings.
	// The SDK's own ignores HTTP_PROXY and HTTPS_PROXY.
	// Its transport must not retry: a code works once.
	HTTPClient *http.Client
}

// DesktopClient signs a person in from a program on their own machine. It has
// no client secret, and the browser returns to a loopback address. It is safe
// for concurrent use.
type DesktopClient struct {
	oauth *oauthClient
}

// NewDesktopClient checks the settings. It sends no request.
func NewDesktopClient(config DesktopClientConfig) (*DesktopClient, error) {
	if config.ClientID == "" {
		return nil, argumentError("client_id", "client_id is missing")
	}
	issuer, err := newIssuerClient(config.Issuer, config.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &DesktopClient{oauth: &oauthClient{issuer: issuer, clientID: config.ClientID}}, nil
}

// BeginLogin starts a sign-in. redirectURI is where the program listens:
// `http://127.0.0.1:<port>/…` or `http://[::1]:<port>/…`, never `localhost`.
func (c *DesktopClient) BeginLogin(ctx context.Context, redirectURI string, opts ...LoginOption) (*LoginAttempt, error) {
	if !isDesktopRedirectURI(redirectURI) {
		return nil, argumentError("redirect_uri", "redirect_uri must be http on 127.0.0.1 or [::1]")
	}
	return c.oauth.beginLogin(ctx, redirectURI, opts)
}

// CheckCallback tells whether a callback with `error` in place of `code` belongs
// to the attempt. Until it does, ignore the callback and go on waiting.
func (c *DesktopClient) CheckCallback(attempt *LoginAttempt, state, iss string) error {
	return c.oauth.checkCallback(attempt, state, iss)
}

// ExchangeCode turns the callback into tokens, once. code, state and iss are the
// query parameters of the callback, and each is required. Canceling ctx does not
// stop the request once the code goes out. After a failure, [Error].RequestSent
// says whether the code may be used up.
//
// The ID token is checked. The access token is not: it is for the API it is sent to.
func (c *DesktopClient) ExchangeCode(ctx context.Context, attempt *LoginAttempt, code, state, iss string) (*Tokens, error) {
	return c.oauth.exchangeCode(ctx, attempt, code, state, iss, func(context.Context, *Tokens) error { return nil })
}
