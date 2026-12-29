package centarisone

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	// maxResponseSize is the most this SDK reads of one answer.
	maxResponseSize = 1 << 20
	// apiTimeout limits one API attempt when the caller's HTTP client has no timeout.
	apiTimeout = 30 * time.Second
	// maxRedirects is what net/http allows by default.
	maxRedirects = 10

	// retryBaseDelay is the first backoff step for 503 (then 2x per attempt).
	retryBaseDelay = 100 * time.Millisecond
	// maxRetryAfter caps a server-provided Retry-After so one response cannot
	// block a caller for hours.
	maxRetryAfter = 60 * time.Second
)

var (
	errResponseTooLarge = errors.New("centarisone: the response is larger than 1 MiB")
	errTooManyRedirects = errors.New("centarisone: stopped after 10 redirects")
)

// withRedirectPolicy copies client and refuses a redirect to another origin,
// because the request carries a credential.
func withRedirectPolicy(client *http.Client) *http.Client {
	guarded := *client
	guarded.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(req.URL, via[0].URL) {
			return newError(ErrUnexpectedResponse, "the server redirected to another origin; the redirect was not followed")
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		if len(via) >= maxRedirects {
			return errTooManyRedirects
		}
		return nil
	}
	return &guarded
}

// sameOrigin compares scheme, host and port. A host outside ASCII matches
// nothing: another letter can look the same, or become the same in lower case.
func sameOrigin(a, b *url.URL) bool {
	return isASCII(a.Host) && isASCII(b.Host) && a.Scheme == b.Scheme &&
		strings.EqualFold(a.Hostname(), b.Hostname()) && portOf(a) == portOf(b)
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII })
}

func portOf(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	return map[string]string{"https": "443", "http": "80"}[u.Scheme]
}

// sendOnce sends req with a time limit that also covers reading the body, and
// caps the body at maxResponseSize.
func sendOnce(client *http.Client, req *http.Request, limit time.Duration) (*http.Response, error) {
	if client.Timeout > 0 {
		limit = client.Timeout
	}
	ctx, cancel := context.WithTimeout(req.Context(), limit)
	response, err := client.Do(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	response.Body = &limitedBody{body: response.Body, left: maxResponseSize, cancel: cancel}
	return response, nil
}

type limitedBody struct {
	body   io.ReadCloser
	left   int
	cancel context.CancelFunc
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.left == 0 {
		var probe [1]byte
		n, err := b.body.Read(probe[:])
		if n > 0 {
			return 0, errResponseTooLarge
		}
		return 0, err
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.body.Read(p)
	b.left -= n
	return n, err
}

func (b *limitedBody) Close() error {
	defer b.cancel()
	return b.body.Close()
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
		return sendOnce(d.next, req, apiTimeout)
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	clone := req.Clone(req.Context())
	clone.Body = body
	return sendOnce(d.next, clone, apiTimeout)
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
