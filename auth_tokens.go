package centarisone

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"time"
)

const (
	accessTokenType = "at+jwt"
	idTokenType     = "JWT"
	// maxUnixTime is the last second of the year 9999, the end of what a time can be written as.
	maxUnixTime = 253402300799
)

// AccessClaims is what a checked access token says.
type AccessClaims struct {
	Issuer string `json:"issuer"`
	// Subject is the user number, or the client ID for a service account.
	Subject string `json:"subject"`
	// Audience is the project number.
	Audience  string    `json:"audience"`
	ExpiresAt time.Time `json:"expires_at"`
	IssuedAt  time.Time `json:"issued_at"`
	TokenID   string    `json:"token_id"`
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope"`
	SessionID string    `json:"session_id"`
	Email     string    `json:"email,omitempty"`
	Name      string    `json:"name,omitempty"`
	// OrganizationNumber is empty when no organization is selected.
	OrganizationNumber string `json:"organization_number,omitempty"`
	// Roles and Permissions hold the grants without a condition, in the organization
	// of OrganizationNumber, as they were when the token was issued. They know
	// nothing of policies: a permission that a deny policy takes away is still
	// here, and a grant with a condition is not. A project that uses conditions or
	// policies asks [AuthzClient] and does not decide from these.
	Roles       []string `json:"roles"`
	Permissions []string `json:"permissions"`
}

// IDClaims is what a checked ID token says. The nonce is checked and left out.
type IDClaims struct {
	Issuer string `json:"issuer"`
	// Subject is the user number.
	Subject string `json:"subject"`
	// Audience is the client ID.
	Audience      string    `json:"audience"`
	ExpiresAt     time.Time `json:"expires_at"`
	IssuedAt      time.Time `json:"issued_at"`
	AuthTime      time.Time `json:"auth_time"`
	SessionID     string    `json:"session_id"`
	Email         string    `json:"email,omitempty"`
	EmailVerified bool      `json:"email_verified"`
	Name          string    `json:"name,omitempty"`
	// OrganizationNumber is empty when no organization is selected.
	OrganizationNumber string `json:"organization_number,omitempty"`
	// Organizations lists what the person can pick, when the token names it.
	Organizations []Organization `json:"organizations,omitempty"`
}

// Organization is one organization the person can pick.
type Organization struct {
	OrganizationNumber string `json:"organization_number"`
	Slug               string `json:"slug"`
	Name               string `json:"name"`
}

// Tokens is the result of a sign-in or a refresh. Printing and JSON hide the
// tokens; [Secret.Reveal] returns one.
type Tokens struct {
	AccessToken Secret `json:"access_token"`
	// RefreshToken is empty without the scope `offline_access`.
	RefreshToken Secret `json:"refresh_token"`
	// IDToken is empty after a refresh and for a service account.
	IDToken Secret `json:"id_token"`
	// ExpiresIn is the life of the access token, zero when the issuer did not say.
	ExpiresIn time.Duration `json:"expires_in"`
	// AccessClaims is nil from the desktop client, which does not check access tokens.
	AccessClaims *AccessClaims `json:"access_claims,omitempty"`
	// IDClaims is nil when there is no ID token.
	IDClaims *IDClaims `json:"id_claims,omitempty"`
}

// String implements fmt.Stringer without the tokens.
func (t Tokens) String() string {
	return "centarisone.Tokens{AccessToken:" + t.AccessToken.String() +
		" RefreshToken:" + t.RefreshToken.String() +
		" IDToken:" + t.IDToken.String() +
		" ExpiresIn:" + t.ExpiresIn.String() + "}"
}

// GoString implements fmt.GoStringer without the tokens.
func (t Tokens) GoString() string { return t.String() }

// LogValue implements slog.LogValuer without the tokens.
func (t Tokens) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Any("access_token", t.AccessToken),
		slog.Any("refresh_token", t.RefreshToken),
		slog.Any("id_token", t.IDToken),
		slog.Duration("expires_in", t.ExpiresIn),
	)
}

// TokenVerifierConfig sets up a [TokenVerifier].
type TokenVerifierConfig struct {
	// Issuer is the CentarisOne address, for example `https://auth.example.com`.
	Issuer string
	// Audience is the project number of the API that checks the token.
	Audience string
	// HTTPClient replaces the SDK's own, with its timeout, proxy and TLS settings.
	// The SDK's own ignores HTTP_PROXY and HTTPS_PROXY.
	HTTPClient *http.Client
}

// TokenVerifier checks access tokens for an API. It reads the issuer's keys and
// keeps them for a short time. It is safe for concurrent use: keep one.
type TokenVerifier struct {
	issuer   *issuerClient
	audience string
}

// NewTokenVerifier checks the settings. It sends no request.
func NewTokenVerifier(config TokenVerifierConfig) (*TokenVerifier, error) {
	if config.Audience == "" {
		return nil, argumentError("audience", "audience is missing")
	}
	issuer, err := newIssuerClient(config.Issuer, config.HTTPClient)
	if err != nil {
		return nil, err
	}
	return &TokenVerifier{issuer: issuer, audience: config.Audience}, nil
}

// VerifyAccessToken returns the claims of a token that passes every check. A
// refused token is [ErrAccessTokenRejected]; [ErrUnavailable] means the keys
// could not be read, which says nothing about the token.
func (v *TokenVerifier) VerifyAccessToken(ctx context.Context, token string) (*AccessClaims, error) {
	return v.issuer.verifyAccessToken(ctx, token, v.audience)
}

// tokenRules is what a token is checked against.
type tokenRules struct {
	issuer   string
	audience string
	now      time.Time
}

func (c *issuerClient) verify(ctx context.Context, token string, kind error) (signedToken, tokenRules, error) {
	signed, err := verifySignature(ctx, token, c.keys.find)
	if err != nil {
		if signatureRejected(err) {
			return signedToken{}, tokenRules{}, rejected(kind, ReasonSignature, "the signature was not accepted: "+err.Error())
		}
		return signedToken{}, tokenRules{}, err
	}
	// The document's spelling of the issuer: it can differ from the setting by the last slash.
	m, err := c.metadata(ctx)
	if err != nil {
		return signedToken{}, tokenRules{}, err
	}
	return signed, tokenRules{issuer: m.Issuer, now: c.now()}, nil
}

func (c *issuerClient) verifyAccessToken(ctx context.Context, token, audience string) (*AccessClaims, error) {
	signed, rules, err := c.verify(ctx, token, ErrAccessTokenRejected)
	if err != nil {
		return nil, err
	}
	rules.audience = audience
	return checkAccessToken(signed, rules)
}

func (c *issuerClient) verifyIDToken(ctx context.Context, token, clientID, nonce string) (*IDClaims, error) {
	signed, rules, err := c.verify(ctx, token, ErrIDTokenRejected)
	if err != nil {
		return nil, err
	}
	rules.audience = clientID
	return checkIDToken(signed, rules, nonce)
}

// check covers the issuer, audience and times, in the order of the contract.
func (r tokenRules) check(claims map[string]any, kind error) error {
	if iss, _ := claims["iss"].(string); iss == "" || iss != r.issuer {
		return rejected(kind, ReasonWrongIssuer, "iss is not the configured issuer")
	}
	if aud, _ := claims["aud"].(string); aud == "" || aud != r.audience {
		return rejected(kind, ReasonWrongAudience, "aud is not the expected audience")
	}
	if exp, ok := claims["exp"].(float64); !ok || exp > maxUnixTime || exp <= float64(r.now.Unix()) {
		return rejected(kind, ReasonExpired, "the token has expired, or has no valid exp")
	}
	if nbf, present := claims["nbf"]; present {
		if from, ok := nbf.(float64); !ok || from > float64(r.now.Unix()) {
			return rejected(kind, ReasonNotYetValid, "the token is not valid yet, or has no valid nbf")
		}
	}
	return nil
}

// checkAccessToken follows contract/auth/verify/access-token.md.
func checkAccessToken(token signedToken, rules tokenRules) (*AccessClaims, error) {
	if token.header["typ"] != accessTokenType {
		return nil, rejected(ErrAccessTokenRejected, ReasonWrongType, "typ is not at+jwt")
	}
	if err := rules.check(token.claims, ErrAccessTokenRejected); err != nil {
		return nil, err
	}
	r := claimReader{claims: token.claims}
	claims := &AccessClaims{
		Issuer:             r.text("iss"),
		Subject:            r.text("sub"),
		Audience:           r.text("aud"),
		ExpiresAt:          r.time("exp"),
		IssuedAt:           r.time("iat"),
		TokenID:            r.text("jti"),
		ClientID:           r.text("client_id"),
		Scope:              r.text("scope"),
		SessionID:          r.text("sid"),
		Email:              r.optional("email"),
		Name:               r.optional("name"),
		OrganizationNumber: r.optional("org_id"),
		Roles:              r.texts("roles"),
		Permissions:        r.texts("permissions"),
	}
	if r.bad || claims.Subject == "" || claims.ClientID == "" {
		return nil, rejected(ErrAccessTokenRejected, ReasonMalformedClaims, "a claim is missing or has the wrong type")
	}
	return claims, nil
}

// checkIDToken follows contract/auth/verify/id-token.md.
func checkIDToken(token signedToken, rules tokenRules, nonce string) (*IDClaims, error) {
	if typ, present := token.header["typ"]; present && typ != idTokenType {
		return nil, rejected(ErrIDTokenRejected, ReasonWrongType, "typ is not JWT")
	}
	if err := rules.check(token.claims, ErrIDTokenRejected); err != nil {
		return nil, err
	}
	if got, _ := token.claims["nonce"].(string); !sameSecret(got, nonce) {
		return nil, rejected(ErrIDTokenRejected, ReasonWrongNonce, "nonce is not that of this attempt")
	}
	if sub, _ := token.claims["sub"].(string); sub == "" {
		return nil, rejected(ErrIDTokenRejected, ReasonNoSubject, "sub is missing")
	}
	// Nothing below refuses the token: a claim of the wrong type is left out.
	c := token.claims
	verified, _ := c["email_verified"].(bool)
	return &IDClaims{
		Issuer:             rules.issuer,
		Subject:            textOrNone(c["sub"]),
		Audience:           rules.audience,
		ExpiresAt:          timeOrNone(c["exp"]),
		IssuedAt:           timeOrNone(c["iat"]),
		AuthTime:           timeOrNone(c["auth_time"]),
		SessionID:          textOrNone(c["sid"]),
		Email:              textOrNone(c["email"]),
		EmailVerified:      verified,
		Name:               textOrNone(c["name"]),
		OrganizationNumber: textOrNone(c["org_id"]),
		Organizations:      organizationsOrNone(c["organizations"]),
	}, nil
}

// sameSecret compares in constant time. An empty value never matches.
func sameSecret(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// claimReader reads the claims of an access token and notes one that is missing
// or of the wrong type.
type claimReader struct {
	claims map[string]any
	bad    bool
}

func (r *claimReader) text(name string) string {
	text, ok := r.claims[name].(string)
	r.bad = r.bad || !ok
	return text
}

func (r *claimReader) optional(name string) string {
	if _, present := r.claims[name]; !present {
		return ""
	}
	return r.text(name)
}

func (r *claimReader) time(name string) time.Time {
	at := timeOrNone(r.claims[name])
	r.bad = r.bad || at.IsZero()
	return at
}

func (r *claimReader) texts(name string) []string {
	texts := []string{}
	value, present := r.claims[name]
	if !present {
		return texts
	}
	list, ok := value.([]any)
	r.bad = r.bad || !ok
	for _, item := range list {
		text, ok := item.(string)
		r.bad = r.bad || !ok
		texts = append(texts, text)
	}
	return texts
}

func textOrNone(value any) string {
	text, _ := value.(string)
	return text
}

func timeOrNone(value any) time.Time {
	seconds, ok := value.(float64)
	if !ok || seconds < 0 || seconds > maxUnixTime {
		return time.Time{}
	}
	return time.Unix(int64(seconds), 0).UTC()
}

// organizationsOrNone returns nil when one entry is not complete.
func organizationsOrNone(value any) []Organization {
	list, _ := value.([]any)
	var organizations []Organization
	for _, item := range list {
		entry, _ := item.(map[string]any)
		number, okNumber := entry["organization_number"].(string)
		slug, okSlug := entry["slug"].(string)
		name, okName := entry["name"].(string)
		if !okNumber || !okSlug || !okName {
			return nil
		}
		organizations = append(organizations, Organization{OrganizationNumber: number, Slug: slug, Name: name})
	}
	return organizations
}
