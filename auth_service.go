package centarisone

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
)

// ServiceClientConfig sets up a [ServiceClient].
type ServiceClientConfig struct {
	// Issuer is the CentarisOne address, for example `https://auth.example.com`.
	Issuer string
	// ClientID and ClientSecret are those of a confidential application with a service account.
	ClientID     string
	ClientSecret Secret
	// ProjectNumber has 16 digits. It is the audience of the access tokens.
	ProjectNumber string
	// HTTPClient replaces the SDK's own, with its timeout, proxy and TLS settings.
	// The SDK's own ignores HTTP_PROXY and HTTPS_PROXY.
	HTTPClient *http.Client
}

// ServiceClient gets tokens for the service account of an application that signs
// nobody in, such as a job or a command. It keeps no token.
// It is safe for concurrent use: keep one.
type ServiceClient struct {
	oauth         *oauthClient
	projectNumber string
}

// NewServiceClient checks the settings. It sends no request.
func NewServiceClient(config ServiceClientConfig) (*ServiceClient, error) {
	switch {
	case config.ClientID == "":
		return nil, argumentError("client_id", "client_id is missing")
	case config.ClientSecret.IsZero():
		return nil, argumentError("client_secret", "client_secret is missing")
	case !isResourceNumber(config.ProjectNumber):
		return nil, argumentError("project_number", "project_number must be 16 digits")
	}
	issuer, err := newIssuerClient(config.Issuer, config.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &ServiceClient{
		oauth:         newOAuthClient(issuer, config.ClientID, config.ClientSecret),
		projectNumber: config.ProjectNumber,
	}, nil
}

// String implements fmt.Stringer without the client secret.
func (c ServiceClient) String() string {
	if c.oauth == nil {
		return "centarisone.ServiceClient{}"
	}
	return "centarisone.ServiceClient{" + c.oauth.issuer.issuer + " " + c.oauth.clientID + "}"
}

// GoString implements fmt.GoStringer without the client secret.
func (c ServiceClient) GoString() string { return c.String() }

// LogValue implements slog.LogValuer without the client secret.
func (c ServiceClient) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ClientCredentials returns a checked access token for the service account. There
// is no ID token and no refresh token: ask again before the token expires.
func (c *ServiceClient) ClientCredentials(ctx context.Context) (*Tokens, error) {
	return c.oauth.clientCredentials(ctx, c.projectNumber)
}

func (c *oauthClient) clientCredentials(ctx context.Context, projectNumber string) (*Tokens, error) {
	endpoint, err := c.prepareToken(ctx)
	if err != nil {
		return nil, err
	}
	status, body, err := c.post(ctx, endpoint, url.Values{"grant_type": {"client_credentials"}})
	if err != nil {
		return nil, err
	}
	tokens, err := parseTokenResponse(status, body)
	if err != nil {
		return nil, err
	}
	tokens.IDToken, tokens.RefreshToken = Secret{}, Secret{}
	if err := c.checkAccess(ctx, tokens, projectNumber, c.clientID); err != nil {
		return nil, err
	}
	return tokens, nil
}

// checkAccess checks the access token. An empty subject skips that comparison.
func (c *oauthClient) checkAccess(ctx context.Context, tokens *Tokens, projectNumber, subject string) error {
	claims, err := c.issuer.verifyAccessToken(ctx, tokens.AccessToken.Reveal(), projectNumber)
	if err != nil {
		return err
	}
	if claims.ClientID != c.clientID {
		return rejected(ErrAccessTokenRejected, ReasonWrongClient, "client_id is not this application")
	}
	if subject != "" && claims.Subject != subject {
		return rejected(ErrAccessTokenRejected, ReasonWrongSubject, "sub is not the expected one")
	}
	tokens.AccessClaims = claims
	return nil
}
