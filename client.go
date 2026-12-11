// Package centarisone is the official Go client for the CentarisOne API.
//
// The client follows the shape of the Stripe Go library: one constructor,
// functional options, one sub-service per API tag, a single [Error] type and
// automatic retries. The OpenAPI contract lives in
// github.com/centarisone/openapi; this package wraps it so callers never touch
// the generated code.
//
// V1 covers GET /v1/auth/session only:
//
//	client := centarisone.NewClient("sk_test_123")
//	session, err := client.Auth.GetSession(ctx)
package centarisone

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/centarisone/centarisone-go/internal/generated"
)

const (
	// DefaultBaseURL is used when [WithBaseURL] is not set.
	DefaultBaseURL = "https://api.centarisone.com"
	// DefaultMaxRetries is used when [WithMaxRetries] is not set.
	DefaultMaxRetries = 2
	// userAgent identifies this SDK on every request.
	userAgent = "centarisone-go/" + Version

	// retryBaseDelay is the first backoff step for 503 (then 2x per attempt).
	retryBaseDelay = 100 * time.Millisecond
	// maxRetryAfter caps a server-provided Retry-After so one response cannot
	// block a caller for hours.
	maxRetryAfter = 60 * time.Second
)

// Client talks to the CentarisOne API.
type Client struct {
	apiKey     string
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
		apiKey:     apiKey,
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
				next:       c.httpClient,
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

// authorize adds the bearer token and SDK headers to every generated request.
func (c *Client) authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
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

// retryDoer retries 429 and 503 responses around the caller's HTTP client.
type retryDoer struct {
	next       *http.Client
	maxRetries int
}

func (d *retryDoer) Do(req *http.Request) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		response, err := d.send(req, attempt)
		if err != nil {
			return response, err
		}
		if attempt >= d.maxRetries || !retryableStatus(response.StatusCode) {
			return response, nil
		}

		delay := retryDelay(attempt, response)
		drain(response)

		timer := time.NewTimer(delay)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		case <-timer.C:
		}
	}
}

// send performs one attempt, replaying the body when the request can be rebuilt.
func (d *retryDoer) send(req *http.Request, attempt int) (*http.Response, error) {
	if attempt == 0 || req.GetBody == nil {
		return d.next.Do(req)
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	clone.Body = body
	return d.next.Do(clone)
}

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
}

// retryDelay honours Retry-After on 429 and backs off exponentially otherwise.
func retryDelay(attempt int, response *http.Response) time.Duration {
	if response.StatusCode == http.StatusTooManyRequests {
		if delay, ok := parseRetryAfter(response.Header.Get("Retry-After")); ok {
			return delay
		}
	}
	delay := retryBaseDelay << attempt
	if delay > maxRetryAfter || delay <= 0 {
		return maxRetryAfter
	}
	return delay
}

// parseRetryAfter accepts both forms from RFC 9110: delay seconds or a date.
func parseRetryAfter(value string) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			seconds = 0
		}
		return min(time.Duration(seconds)*time.Second, maxRetryAfter), true
	}
	if when, err := http.ParseTime(value); err == nil {
		delay := time.Until(when)
		if delay < 0 {
			delay = 0
		}
		return min(delay, maxRetryAfter), true
	}
	return 0, false
}

// drain empties and closes a response the client will not read, so the
// connection can be reused.
func drain(response *http.Response) {
	if response.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<10))
	_ = response.Body.Close()
}
