package centarisone

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// maxResponseSize is the most this SDK reads of one answer.
const maxResponseSize = 1 << 20

var errResponseTooLarge = errors.New("centarisone: the response is larger than 1 MiB")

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
