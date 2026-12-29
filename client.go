// Package centarisone is the official Go client for the CentarisOne API.
//
// The client follows the shape of the Stripe Go library: one constructor,
// functional options, one sub-service per API tag, a single [Error] type and
// automatic retries. The OpenAPI contract lives in
// github.com/centarisone/openapi; this package wraps it so callers never touch
// the generated code.
//
// The API client covers GET /v1/auth/session:
//
//	client := centarisone.NewClient("sk_test_123")
//	session, err := client.Auth.GetSession(ctx)
//
// Signing people in needs no API key. [WebClient] is for an application with a
// server, [DesktopClient] for a program on the person's own machine. An API
// checks access tokens with [TokenVerifier] and asks for a permission decision
// with [AuthzClient].
package centarisone

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/centarisone/centarisone-go/internal/generated"
)

const (
	// DefaultBaseURL is used when [WithBaseURL] is not set.
	DefaultBaseURL = "https://api.centarisone.com"
	// DefaultMaxRetries is used when [WithMaxRetries] is not set.
	DefaultMaxRetries = 2
	// userAgent identifies this SDK on every request.
	userAgent = "centarisone-go/" + Version
)

// Client talks to the CentarisOne API.
type Client struct {
	apiKey     Secret
	baseURL    *url.URL
	httpClient *http.Client
	maxRetries int

	// initErr reports a bad option (an unparsable base URL). The constructor
	// cannot return an error, so the first call returns it instead.
	initErr error

	generated *generated.ClientWithResponses

	// Auth covers the `auth` tag.
	Auth *AuthService
	// Webhooks verifies incoming webhook signatures locally.
	Webhooks *WebhooksService
}

// Option configures a [Client]. Options never fail; a bad value is reported by
// the first API call.
type Option func(*Client)

// WithBaseURL overrides the API endpoint, for example a local server.
func WithBaseURL(rawURL string) Option {
	return func(c *Client) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			c.initErr = fmt.Errorf("centarisone: invalid base URL %q", rawURL)
			return
		}
		c.baseURL = u
		c.initErr = nil
	}
}

// WithHTTPClient replaces the HTTP client used for transport, including its
// timeouts, proxy and TLS settings.
func WithHTTPClient(client *http.Client) Option {
	return func(c *Client) {
		if client != nil {
			c.httpClient = client
		}
	}
}

// WithMaxRetries sets how many times a 429 or 503 response is retried.
// Zero disables retries; negative values are treated as zero.
func WithMaxRetries(n int) Option {
	return func(c *Client) {
		if n < 0 {
			n = 0
		}
		c.maxRetries = n
	}
}

// NewClient builds a client for apiKey. A test secret key starts with `sk_test_`, a
// live secret key with `sk_live_`.
func NewClient(apiKey string, opts ...Option) *Client {
	c := &Client{
		apiKey:     NewSecret(apiKey),
		httpClient: http.DefaultClient,
		maxRetries: DefaultMaxRetries,
	}
	if base, err := url.Parse(DefaultBaseURL); err == nil {
		c.baseURL = base
	} else {
		// A constant URL cannot fail to parse; report it instead of panicking.
		c.initErr = fmt.Errorf("centarisone: DefaultBaseURL is invalid: %w", err)
	}

	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}

	c.Auth = &AuthService{client: c}
	c.Webhooks = &WebhooksService{Tolerance: DefaultTolerance}

	if c.initErr == nil {
		gen, err := generated.NewClientWithResponses(
			strings.TrimSuffix(c.baseURL.String(), "/"),
			generated.WithHTTPClient(&retryDoer{
				next:       withRedirectPolicy(c.httpClient),
				maxRetries: c.maxRetries,
			}),
			generated.WithRequestEditorFn(c.authorize),
		)
		if err != nil {
			c.initErr = err
		}
		c.generated = gen
	}

	return c
}

// String implements fmt.Stringer without the API key.
func (c Client) String() string {
	base := ""
	if c.baseURL != nil {
		base = c.baseURL.Redacted()
	}
	return "centarisone.Client{" + base + "}"
}

// GoString implements fmt.GoStringer without the API key.
func (c Client) GoString() string { return c.String() }

// LogValue implements slog.LogValuer without the API key.
func (c Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// authorize adds the bearer token and SDK headers to every generated request.
func (c *Client) authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+c.apiKey.Reveal())
	req.Header.Set("Accept", "application/json")
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", userAgent)
	}
	return nil
}

// RequestOption changes one outgoing request.
type RequestOption func(*http.Request) error

// WithIdempotencyKey sets the Idempotency-Key header, so a retried mutation is
// applied once. V1 has no mutation in the contract; the option ships now so
// later mutating calls and the CLI can use the same request builder.
func WithIdempotencyKey(key string) RequestOption {
	return func(req *http.Request) error {
		req.Header.Set("Idempotency-Key", key)
		return nil
	}
}

// NewRequest builds an authenticated request against the client base URL.
// Mutating calls added later use it, and callers can use it for endpoints the
// SDK does not wrap yet.
func (c *Client) NewRequest(ctx context.Context, method, path string, body io.Reader, opts ...RequestOption) (*http.Request, error) {
	if c.initErr != nil {
		return nil, c.initErr
	}

	u := *c.baseURL
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if err := c.authorize(ctx, req); err != nil {
		return nil, err
	}
	if err := applyRequestOptions(req, opts...); err != nil {
		return nil, err
	}
	return req, nil
}

func applyRequestOptions(req *http.Request, opts ...RequestOption) error {
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(req); err != nil {
			return err
		}
	}
	return nil
}
