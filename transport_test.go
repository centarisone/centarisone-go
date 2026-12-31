package centarisone

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnswerHasASizeLimit(t *testing.T) {
	for size, tooLarge := range map[int]bool{maxResponseSize: false, maxResponseSize + 1: true} {
		client, err := NewAuthzClient(AuthzClientConfig{
			BaseURL: "https://auth.example.com",
			HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return answer(200, strings.Repeat("a", size)), nil
			})},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Check(context.Background(), "token", CheckRequest{Permission: "p"})
		if !errors.Is(err, ErrUnexpectedResponse) || strings.Contains(err.Error(), "larger than 1 MiB") != tooLarge {
			t.Errorf("%d bytes: error = %v", size, err)
		}
	}
}

func TestLimitedBodyAllowsExactlyTheLimit(t *testing.T) {
	for extra, want := range map[int]error{0: nil, 1: errResponseTooLarge} {
		body := &limitedBody{body: io.NopCloser(strings.NewReader(strings.Repeat("a", 10+extra))), left: 10, cancel: func() {}}
		if raw, err := io.ReadAll(body); err != want || len(raw) != 10 {
			t.Errorf("%d extra: read %d, %v", extra, len(raw), err)
		}
	}
}

func TestCredentialsReachOnlyTheirOrigin(t *testing.T) {
	const accessToken = "access-token-origin"
	record := func(body string) (*httptest.Server, *[]string) {
		seen := &[]string{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*seen = append(*seen, r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		}))
		t.Cleanup(server.Close)
		return server, seen
	}
	authz, atAuthz := record(`{"type":"success","code":"success","data":{"allowed":true,"reason":"role","by":"manager"}}`)
	issuer := newFakeIssuer(t)
	var atIssuer []string
	issuer.override["/keys"] = func(w http.ResponseWriter, r *http.Request) {
		atIssuer = append(atIssuer, r.Header.Get("Authorization"))
		_, _ = w.Write(issuer.keySet())
	}

	ctx := context.Background()
	client, err := NewAuthzClient(AuthzClientConfig{BaseURL: authz.URL})
	if err != nil {
		t.Fatal(err)
	}
	if decision, err := client.Check(ctx, accessToken, CheckRequest{Permission: "stock.read"}); err != nil || !decision.Allowed {
		t.Fatal(decision, err)
	}
	if _, err := issuer.webClient(t).ClientCredentials(ctx); err != nil {
		t.Fatal(err)
	}
	if len(*atAuthz) != 1 || (*atAuthz)[0] != "Bearer "+accessToken {
		t.Errorf("authorization origin saw %q", *atAuthz)
	}
	if len(atIssuer) != 1 || atIssuer[0] != "" {
		t.Errorf("the key set request carried %q", atIssuer)
	}
}

func TestAuthzCheckRequest(t *testing.T) {
	var got map[string]any
	var path string
	calls := 0
	status := 200
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		path = r.Method + " " + r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got)
		if status == 307 {
			http.Redirect(w, r, "/elsewhere", status)
			return
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"type":"success","code":"success","data":{"allowed":false,"reason":"no_grant"}}`)
	}))
	defer server.Close()
	client, err := NewAuthzClient(AuthzClientConfig{BaseURL: server.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	request := CheckRequest{
		Permission: "stock.write",
		Resource:   &Resource{Type: "outlet", ID: "7", Attributes: map[string]any{"owner": "1"}},
		Context:    map[string]any{"shift": "night"},
	}
	decision, err := client.Check(ctx, "token", request)
	if err != nil || decision.Allowed || decision.Reason != DecisionNoGrant {
		t.Errorf("decision = %+v, %v", decision, err)
	}
	raw, _ := json.Marshal(got)
	if want := `{"context":{"shift":"night"},"permission":"stock.write","resource":{"attributes":{"owner":"1"},"id":"7","type":"outlet"}}`; string(raw) != want || path != "POST /api/v1/authz/check" {
		t.Errorf("%s with %s", path, raw)
	}

	for _, status = range []int{307, 429, 503} {
		calls = 0
		if _, err := client.Check(ctx, "token", request); !errors.Is(err, ErrUnexpectedResponse) || calls != 1 {
			t.Errorf("%d: error = %v, calls = %d", status, err, calls)
		}
	}
	calls = 0
	for _, bad := range []struct {
		token   string
		request CheckRequest
		want    error
	}{
		{"", request, ErrUnauthorized},
		{"a\nb", request, ErrUnauthorized},
		{"tok\u00e9n", request, ErrUnauthorized},
		{"token", CheckRequest{}, ErrInvalidArgument},
		{"token", CheckRequest{Permission: "p", Context: map[string]any{"f": func() {}}}, ErrInvalidArgument},
	} {
		if _, err := client.Check(ctx, bad.token, bad.request); !errors.Is(err, bad.want) {
			t.Errorf("%q: %v", bad.token, err)
		}
	}
	if calls != 0 {
		t.Errorf("%d requests went out", calls)
	}
}

func TestAuthzRefusesAnswersThatAreNotDecisions(t *testing.T) {
	for _, body := range []string{
		`{"type":"success","data":{"reason":"role"}}`,
		`{"type":"success","data":{"allowed":"true","reason":"role"}}`,
		`{"type":"success","data":{"allowed":true}}`,
		`{"type":"success","data":{"allowed":true,"reason":"role"}}`,
		`{"type":"success","code":"success","data":{"allowed":true}}`,
		`{"type":"success","data":{"allowed":true,"reason":"no_grant"}}`,
		`{"type":"success","data":{"allowed":true,"reason":"new_reason"}}`,
		`{"type":"api_error","data":{"allowed":true,"reason":"role"}}`,
		`{"type":"success","data":null}`,
		`null`,
	} {
		if decision, err := parseDecision(200, []byte(body)); !errors.Is(err, ErrUnexpectedResponse) || decision.Allowed {
			t.Errorf("%s: %+v, %v", body, decision, err)
		}
	}
}
