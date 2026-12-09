package centarisone

import (
	"context"
	"net/http"
	"testing"
)

func TestWithIdempotencyKeySetsHeader(t *testing.T) {
	client := NewClient("co_test_123")

	req, err := client.NewRequest(
		context.Background(),
		http.MethodPost,
		"/v1/auth/session",
		nil,
		WithIdempotencyKey("8f6b9d0c-idempotency"),
	)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}

	if got := req.Header.Get("Idempotency-Key"); got != "8f6b9d0c-idempotency" {
		t.Errorf("Idempotency-Key = %q", got)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer co_test_123" {
		t.Errorf("Authorization = %q", got)
	}
}

func TestNewRequestWithoutIdempotencyKey(t *testing.T) {
	req, err := NewClient("co_test_123").NewRequest(context.Background(), http.MethodGet, "/v1/auth/session", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if got := req.Header.Get("Idempotency-Key"); got != "" {
		t.Errorf("Idempotency-Key = %q, want empty", got)
	}
}

func TestNewRequestDefaultBaseURL(t *testing.T) {
	req, err := NewClient("co_test_123").NewRequest(context.Background(), http.MethodGet, "/v1/auth/session", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if got, want := req.URL.String(), "https://api.centarisone.com/v1/auth/session"; got != want {
		t.Errorf("URL = %q, want %q", got, want)
	}
}
