package centarisone

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryHonoursRetryAfterOn429(t *testing.T) {
	var attempts int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"session","id":"ses_01example","environment":"test","created_at":"2026-12-10T00:00:00Z"}`))
	}))
	defer server.Close()

	client := NewClient("co_test_123", WithBaseURL(server.URL), WithMaxRetries(2))
	if _, err := client.Auth.GetSession(context.Background()); err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

func TestRetryBacksOffOn503(t *testing.T) {
	var attempts int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"session","id":"ses_01example","environment":"test","created_at":"2026-12-10T00:00:00Z"}`))
	}))
	defer server.Close()

	client := NewClient("co_test_123", WithBaseURL(server.URL), WithMaxRetries(2))
	if _, err := client.Auth.GetSession(context.Background()); err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Errorf("attempts = %d, want 3", got)
	}
}

func TestRetryGivesUpAndReturnsAPIError(t *testing.T) {
	var attempts int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"type":"api_error","code":"unavailable","message":"try later","request_id":"req_1"}`))
	}))
	defer server.Close()

	client := NewClient("co_test_123", WithBaseURL(server.URL), WithMaxRetries(1))
	_, err := client.Auth.GetSession(context.Background())

	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.HTTPStatusCode != http.StatusServiceUnavailable {
		t.Fatalf("error = %v, want a 503 *centarisone.Error", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 2 {
		t.Errorf("attempts = %d, want 2 (one call plus one retry)", got)
	}
}

func TestNoRetryWhenMaxRetriesIsZero(t *testing.T) {
	var attempts int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&attempts, 1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	client := NewClient("co_test_123", WithBaseURL(server.URL), WithMaxRetries(0))
	_, _ = client.Auth.GetSession(context.Background())

	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Errorf("attempts = %d, want 1", got)
	}
}

func TestRetryStopsWhenContextIsDone(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	client := NewClient("co_test_123", WithBaseURL(server.URL), WithMaxRetries(2))
	_, err := client.Auth.GetSession(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Now().Add(2 * time.Second).UTC().Format(http.TimeFormat)

	cases := []struct {
		name   string
		value  string
		want   time.Duration
		wantOK bool
	}{
		{"seconds", "7", 7 * time.Second, true},
		{"zero", "0", 0, true},
		{"negative seconds", "-3", 0, true},
		{"date", now, 0, true},
		{"empty", "", 0, false},
		{"garbage", "soon", 0, false},
		{"capped", "9999", maxRetryAfter, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseRetryAfter(tc.value)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if tc.name == "date" {
				if got <= 0 || got > 3*time.Second {
					t.Fatalf("date delay = %v, want about 2s", got)
				}
				return
			}
			if got != tc.want {
				t.Errorf("delay = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRetryReplaysBody(t *testing.T) {
	var bodies []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if len(bodies) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewClient("co_test_123", WithBaseURL(server.URL), WithMaxRetries(1))
	req, err := client.NewRequest(context.Background(), http.MethodPost, "/v1/example", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")

	doer := &retryDoer{next: client.httpClient, maxRetries: 1}
	response, err := doer.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", response.StatusCode)
	}
	if len(bodies) != 2 {
		t.Fatalf("bodies = %v, want two attempts", bodies)
	}
	if bodies[0] != `{"a":1}` || bodies[1] != `{"a":1}` {
		t.Errorf("bodies = %v, want the body replayed", bodies)
	}
}
