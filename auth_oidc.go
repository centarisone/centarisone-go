package centarisone

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// authTimeout limits one sign-in request when the caller's HTTP client has no timeout.
	authTimeout = 10 * time.Second
	// availableTimeout limits a live reachability check of the issuer.
	availableTimeout = 3 * time.Second
	// metadataTTL is how long a discovery document is used before it is read again.
	metadataTTL = time.Hour
	// metadataRetry is how long the old document is used after reading it again failed.
	metadataRetry = time.Minute
)

// defaultAuthClient ignores the proxy settings of the environment, which could
// otherwise send codes and tokens through another host.
var defaultAuthClient = &http.Client{Transport: &http.Transport{
	ForceAttemptHTTP2:   true,
	MaxIdleConnsPerHost: 10,
	IdleConnTimeout:     90 * time.Second,
}}

// Metadata is the part of the issuer's discovery document that this SDK uses.
type Metadata struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	// RevocationEndpoint is empty when the issuer does not name one.
	RevocationEndpoint string `json:"revocation_endpoint,omitempty"`
	// EndSessionEndpoint is empty when the issuer does not name one.
	EndSessionEndpoint string `json:"end_session_endpoint,omitempty"`

	// APIBaseURL is the API that belongs to this issuer, when it is named.
	APIBaseURL string `json:"centarisone_api_base_url,omitempty"`
	// CLIClientID is the client ID of the CentarisOne CLI, when it is named.
	CLIClientID string `json:"centarisone_cli_client_id,omitempty"`
	// Environment is the issuer's environment, when it is named.
	Environment string `json:"centarisone_environment,omitempty"`
}

// Discover reads the discovery document of issuer. A nil httpClient means the
// SDK's own, which ignores HTTP_PROXY and HTTPS_PROXY. The clients in this
// package do this by themselves.
func Discover(ctx context.Context, issuer string, httpClient *http.Client) (Metadata, error) {
	client, err := newIssuerClient(issuer, httpClient)
	if err != nil {
		return Metadata{}, err
	}
	return client.metadata(ctx)
}

// parseMetadata checks everything in the document except that the issuer is the
// configured one.
func parseMetadata(body []byte) (Metadata, error) {
	document, ok := decodeObject(body)
	if !ok {
		return Metadata{}, newError(ErrUnexpectedResponse, "the discovery document is not a JSON object")
	}

	var m Metadata
	for _, field := range []struct {
		name     string
		target   *string
		required bool
	}{
		{"issuer", &m.Issuer, true},
		{"authorization_endpoint", &m.AuthorizationEndpoint, true},
		{"token_endpoint", &m.TokenEndpoint, true},
		{"jwks_uri", &m.JWKSURI, true},
		{"revocation_endpoint", &m.RevocationEndpoint, false},
		{"end_session_endpoint", &m.EndSessionEndpoint, false},
		{"centarisone_api_base_url", &m.APIBaseURL, false},
		{"centarisone_cli_client_id", &m.CLIClientID, false},
		{"centarisone_environment", &m.Environment, false},
	} {
		value, ok := optionalString(document, field.name)
		if !ok || (field.required && value == "") {
			return Metadata{}, newError(ErrUnexpectedResponse, "the discovery document has no valid "+field.name)
		}
		*field.target = value
	}

	issuer, err := url.Parse(m.Issuer)
	if err != nil || issuer.Host == "" {
		return Metadata{}, newError(ErrUnexpectedResponse, "the discovery document has no valid issuer")
	}
	for _, endpoint := range []struct{ name, value string }{
		{"authorization_endpoint", m.AuthorizationEndpoint},
		{"token_endpoint", m.TokenEndpoint},
		{"jwks_uri", m.JWKSURI},
		{"revocation_endpoint", m.RevocationEndpoint},
		{"end_session_endpoint", m.EndSessionEndpoint},
	} {
		if endpoint.value == "" {
			continue
		}
		u, err := url.Parse(endpoint.value)
		if err != nil || u.User != nil || strings.Contains(endpoint.value, "#") || !sameOrigin(u, issuer) {
			return Metadata{}, newError(ErrUnexpectedResponse, "the discovery document names a "+endpoint.name+" outside the issuer's origin")
		}
	}
	return m, nil
}

// sameIssuer compares two issuers as text, except for one slash at the end.
func sameIssuer(a, b string) bool {
	return strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

// decodeObject reads one JSON object. Keys stay case-sensitive, unlike in a struct.
func decodeObject(body []byte) (map[string]any, bool) {
	var object map[string]any
	if json.Unmarshal(body, &object) != nil || object == nil {
		return nil, false
	}
	return object, true
}

// optionalString returns an empty string when the key is absent or null, and
// false when it holds something other than text.
func optionalString(object map[string]any, key string) (string, bool) {
	value, present := object[key]
	if !present || value == nil {
		return "", true
	}
	text, ok := value.(string)
	return text, ok
}

// checkServiceURL accepts https, and http only on this machine.
func checkServiceURL(param, raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http"):
		return argumentError(param, param+" is not an https URL")
	case !isASCII(u.Host):
		return argumentError(param, param+" must have a host in ASCII")
	case u.User != nil || strings.ContainsAny(raw, "?#"):
		return argumentError(param, param+" must not have a user name, a query or a fragment")
	case u.Scheme == "http" && !isLoopbackIP(u.Hostname()) && u.Hostname() != "localhost":
		return argumentError(param, param+" must be https, except on this machine")
	}
	return nil
}

func isLoopbackIP(host string) bool {
	return host == "127.0.0.1" || host == "::1"
}

// issuerClient talks to one issuer. It is safe for concurrent use.
type issuerClient struct {
	issuer string
	http   *http.Client
	now    func() time.Time
	keys   *keyCache
	// findKey is keys.find, or keys.findOwn in a client that checks only the tokens
	// it got from the token endpoint itself.
	findKey func(context.Context, string) (*rsa.PublicKey, error)

	mu       sync.Mutex
	current  *Metadata
	nextRead time.Time
	call     *flight[Metadata]
}

func newIssuerClient(issuer string, httpClient *http.Client) (*issuerClient, error) {
	if err := checkServiceURL("issuer", issuer); err != nil {
		return nil, err
	}
	c := &issuerClient{issuer: issuer, http: authHTTPClient(httpClient), now: time.Now}
	c.keys = &keyCache{fetch: c.fetchKeys, ttl: keysTTL, now: func() time.Time { return c.now() }}
	c.findKey = c.keys.find
	return c, nil
}

// authHTTPClient copies client, follows no redirect and keeps no cookie.
func authHTTPClient(client *http.Client) *http.Client {
	if client == nil {
		client = defaultAuthClient
	}
	guarded := *client
	guarded.Jar = nil
	guarded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &guarded
}

// metadata returns the discovery document, read again after metadataTTL. When
// that fails, the old document stays in use. While one caller reads it again, the
// others get the old one.
func (c *issuerClient) metadata(ctx context.Context) (Metadata, error) {
	c.mu.Lock()
	if c.current != nil && (c.call != nil || c.now().Before(c.nextRead)) {
		defer c.mu.Unlock()
		return *c.current, nil
	}
	if c.call == nil {
		c.call = startFlight(ctx, c.fetchMetadata, func(m Metadata, err error) (Metadata, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.call = nil
			switch {
			case err == nil:
				c.current, c.nextRead = &m, c.now().Add(metadataTTL)
			case c.current != nil:
				m, err = *c.current, nil
				c.nextRead = c.now().Add(metadataRetry)
			}
			return m, err
		})
	}
	call := c.call
	c.mu.Unlock()
	return call.wait(ctx)
}

// issuerName is the issuer as the document spells it, which can differ from the
// setting by the last slash. It never reads the document: whoever has keys has
// read it before.
func (c *issuerClient) issuerName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return c.issuer
	}
	return c.current.Issuer
}

func (c *issuerClient) isAvailable(ctx context.Context) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	probeCtx, cancel := context.WithTimeout(ctx, availableTimeout)
	defer cancel()
	_, err := c.fetchMetadata(probeCtx)
	return err == nil
}

func (c *issuerClient) fetchMetadata(ctx context.Context) (Metadata, error) {
	body, err := c.get(ctx, strings.TrimSuffix(c.issuer, "/")+"/.well-known/openid-configuration", "the discovery document")
	if err != nil {
		return Metadata{}, err
	}
	m, err := parseMetadata(body)
	if err != nil {
		return Metadata{}, err
	}
	if !sameIssuer(m.Issuer, c.issuer) {
		return Metadata{}, newError(ErrIssuerMismatch, "the discovery document names another issuer than the configured one")
	}
	return m, nil
}

// fetchKeys fails only with ErrUnavailable: a token check without keys says
// nothing about the token, whatever is wrong with the discovery document.
func (c *issuerClient) fetchKeys(ctx context.Context) (keySet, error) {
	m, err := c.metadata(ctx)
	if e := (*Error)(nil); errors.As(err, &e) && !errors.Is(err, ErrUnavailable) {
		return nil, newError(ErrUnavailable, e.Message)
	}
	if err != nil {
		return nil, err
	}
	body, err := c.get(ctx, m.JWKSURI, "the key set")
	if err != nil {
		return nil, err
	}
	keys, ok := parseKeySet(body)
	if !ok {
		return nil, newError(ErrUnavailable, "the key set has no key that can be used")
	}
	return keys, nil
}

func (c *issuerClient) get(ctx context.Context, address, what string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, newError(ErrUnexpectedResponse, "the address of "+what+" is not valid")
	}
	status, body, err := authSend(c.http, req)
	if errors.Is(err, ErrUnexpectedResponse) {
		return nil, newError(ErrUnavailable, what+" is larger than 1 MiB")
	}
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, statusError(ErrUnavailable, status, what+" could not be read")
	}
	return body, nil
}

func unavailableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

// authSend sends one request, once, and reads the whole answer.
func authSend(client *http.Client, req *http.Request) (int, []byte, error) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	// Without GetBody, net/http cannot send the body a second time on another connection.
	req.GetBody = nil

	response, err := sendOnce(client, req, authTimeout)
	if err != nil {
		return 0, nil, transportError(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, nil, transportError(err)
	}
	return response.StatusCode, body, nil
}

// flight is one fetch that several callers wait for.
type flight[T any] struct {
	done  chan struct{}
	value T
	err   error
}

// startFlight runs fetch in the background, so that a caller who gives up does
// not end it for the others. finish runs before anyone sees the result, and can
// change it. A panic in the caller's transport becomes an error, because in this
// goroutine it would end the program.
func startFlight[T any](ctx context.Context, fetch func(context.Context) (T, error), finish func(T, error) (T, error)) *flight[T] {
	f := &flight[T]{done: make(chan struct{})}
	go func() {
		f.err = newError(ErrUnavailable, "the HTTP client panicked")
		defer func() {
			_ = recover()
			f.value, f.err = finish(f.value, f.err)
			close(f.done)
		}()
		f.value, f.err = fetch(context.WithoutCancel(ctx))
	}()
	return f
}

func (f *flight[T]) wait(ctx context.Context) (T, error) {
	select {
	case <-f.done:
		return f.value, f.err
	case <-ctx.Done():
		var zero T
		return zero, transportError(ctx.Err())
	}
}
