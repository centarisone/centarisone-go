package centarisone

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGetSession(t *testing.T) {
	var gotPath, gotAuth, gotAgent string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotAgent = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"object": "session",
			"id": "ses_01example",
			"environment": "test",
			"created_at": "2026-12-10T07:00:00.123456+07:00"
		}`))
	}))
	defer server.Close()

	client := NewClient("co_test_123", WithBaseURL(server.URL))
	session, err := client.Auth.GetSession(context.Background())
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}

	if gotPath != "/v1/auth/session" {
		t.Errorf("path = %q, want /v1/auth/session", gotPath)
	}
	if gotAuth != "Bearer co_test_123" {
		t.Errorf("Authorization = %q, want bearer key", gotAuth)
	}
	if gotAgent != "centarisone-go/"+Version {
		t.Errorf("User-Agent = %q, want centarisone-go/%s", gotAgent, Version)
	}

	if session.Object != "session" || session.ID != "ses_01example" || session.Environment != "test" {
		t.Errorf("session = %+v", session)
	}
	if !session.CreatedAt.Equal(time.Date(2026, 12, 10, 0, 0, 0, 123456000, time.UTC)) {
		t.Errorf("CreatedAt = %v", session.CreatedAt)
	}
}

func TestGetSessionInvalidCreatedAt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"session","id":"ses_01example","environment":"test","created_at":"yesterday"}`))
	}))
	defer server.Close()

	session, err := NewClient("co_test_123", WithBaseURL(server.URL)).Auth.GetSession(context.Background())
	if err == nil || session != (Session{}) {
		t.Fatalf("session = %+v, error = %v, want an empty session and an error", session, err)
	}
}

func TestGetSessionRevokedKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"authentication_error","code":"key_revoked","message":"The API key is revoked.","param":null,"request_id":"req_x"}`))
	}))
	defer server.Close()

	_, err := NewClient("co_test_123", WithBaseURL(server.URL)).Auth.GetSession(context.Background())

	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "key_revoked" || apiErr.HTTPStatusCode != http.StatusForbidden {
		t.Fatalf("error = %v, want key_revoked with status 403", err)
	}
}

func TestGetSessionUnauthorized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{
			"type": "authentication_error",
			"code": "unauthorized",
			"message": "The bearer token is missing or not valid.",
			"param": null,
			"request_id": "req_01example"
		}`))
	}))
	defer server.Close()

	client := NewClient("co_test_bad", WithBaseURL(server.URL))
	_, err := client.Auth.GetSession(context.Background())
	if err == nil {
		t.Fatal("want error for 401")
	}

	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error type = %T, want *centarisone.Error", err)
	}
	if apiErr.Type != "authentication_error" {
		t.Errorf("Type = %q", apiErr.Type)
	}
	if apiErr.Code != "unauthorized" {
		t.Errorf("Code = %q", apiErr.Code)
	}
	if apiErr.Message != "The bearer token is missing or not valid." {
		t.Errorf("Message = %q", apiErr.Message)
	}
	if apiErr.Param != nil {
		t.Errorf("Param = %v, want nil", *apiErr.Param)
	}
	if apiErr.RequestID != "req_01example" {
		t.Errorf("RequestID = %q", apiErr.RequestID)
	}
	if apiErr.HTTPStatusCode != http.StatusUnauthorized {
		t.Errorf("HTTPStatusCode = %d", apiErr.HTTPStatusCode)
	}
	if err.Error() == "" {
		t.Error("Error() returned an empty string")
	}
}

func TestGetSessionErrorParam(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"type":"invalid_request_error","code":"missing_param","message":"bad","param":"email","request_id":"req_x"}`))
	}))
	defer server.Close()

	_, err := NewClient("co_test_123", WithBaseURL(server.URL)).Auth.GetSession(context.Background())

	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Param == nil || *apiErr.Param != "email" {
		t.Fatalf("error = %v, want param email", err)
	}
}

func TestGetSessionNonJSONError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream is down\n"))
	}))
	defer server.Close()

	_, err := NewClient("co_test_123", WithBaseURL(server.URL)).Auth.GetSession(context.Background())

	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *centarisone.Error", err)
	}
	if apiErr.Message != "upstream is down" {
		t.Errorf("Message = %q", apiErr.Message)
	}
	if apiErr.HTTPStatusCode != http.StatusBadGateway {
		t.Errorf("HTTPStatusCode = %d", apiErr.HTTPStatusCode)
	}
}

func TestGetSessionRequestIDHeaderFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Request-Id", "req_from_header")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"type":"api_error","code":"internal_error","message":"boom"}`))
	}))
	defer server.Close()

	_, err := NewClient("co_test_123", WithBaseURL(server.URL)).Auth.GetSession(context.Background())

	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.RequestID != "req_from_header" {
		t.Fatalf("RequestID = %v, want req_from_header", err)
	}
}

func TestNewClientInvalidBaseURL(t *testing.T) {
	client := NewClient("co_test_123", WithBaseURL("://nope"))
	if _, err := client.Auth.GetSession(context.Background()); err == nil {
		t.Fatal("want error for an invalid base URL")
	}
	if _, err := client.NewRequest(context.Background(), http.MethodGet, "/v1/auth/session", nil); err == nil {
		t.Fatal("want error from NewRequest for an invalid base URL")
	}
}

func TestSessionJSONRoundTrip(t *testing.T) {
	// The public type keeps the contract's field names, so callers can log it
	// as-is.
	session := Session{
		Object: "session", ID: "ses_01example", Environment: "test",
		CreatedAt: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
	}
	encoded, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `{"object":"session","id":"ses_01example","environment":"test","created_at":"2026-12-10T00:00:00Z"}` {
		t.Errorf("encoded = %s", encoded)
	}
}
