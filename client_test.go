package centarisone

import (
	"net/http"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	client := NewClient("co_test_123")

	if client.maxRetries != DefaultMaxRetries {
		t.Errorf("maxRetries = %d, want %d", client.maxRetries, DefaultMaxRetries)
	}
	if got, want := client.baseURL.String(), DefaultBaseURL; got != want {
		t.Errorf("baseURL = %q, want %q", got, want)
	}
	if client.httpClient != http.DefaultClient {
		t.Error("httpClient is not http.DefaultClient")
	}
	if client.Auth == nil || client.Webhooks == nil {
		t.Fatal("sub-services are not wired")
	}
	if client.Webhooks.Tolerance != DefaultTolerance {
		t.Errorf("webhook tolerance = %v, want %v", client.Webhooks.Tolerance, DefaultTolerance)
	}
}

func TestOptions(t *testing.T) {
	custom := &http.Client{Timeout: 3 * time.Second}

	client := NewClient("co_test_123",
		WithBaseURL("http://127.0.0.1:8080/"),
		WithHTTPClient(custom),
		WithMaxRetries(5),
	)

	if got, want := client.baseURL.String(), "http://127.0.0.1:8080/"; got != want {
		t.Errorf("baseURL = %q, want %q", got, want)
	}
	if client.httpClient != custom {
		t.Error("httpClient was not replaced")
	}
	if client.maxRetries != 5 {
		t.Errorf("maxRetries = %d, want 5", client.maxRetries)
	}
}

func TestWithMaxRetriesClampsNegative(t *testing.T) {
	if got := NewClient("co_test_123", WithMaxRetries(-4)).maxRetries; got != 0 {
		t.Errorf("maxRetries = %d, want 0", got)
	}
}

func TestOptionsAreOptional(t *testing.T) {
	// A nil option must not crash callers that pass a computed option.
	if client := NewClient("co_test_123", nil); client.maxRetries != DefaultMaxRetries {
		t.Error("nil option changed the defaults")
	}
}
