package centarisone

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// The reasons a [Decision] can have.
const (
	DecisionRole           = "role"
	DecisionPolicy         = "policy"
	DecisionDeniedByPolicy = "denied_by_policy"
	DecisionNoGrant        = "no_grant"
)

// AuthzClientConfig sets up an [AuthzClient].
type AuthzClientConfig struct {
	// BaseURL is the CentarisOne address that answers the check, usually the
	// issuer. Access tokens go only there.
	BaseURL string
	// HTTPClient replaces the SDK's own, with its timeout, proxy and TLS settings.
	// The SDK's own ignores HTTP_PROXY and HTTPS_PROXY.
	HTTPClient *http.Client
}

// AuthzClient asks CentarisOne for a permission decision that the claims of a
// token cannot give, such as a grant with a condition. It takes no API key. It
// is safe for concurrent use.
type AuthzClient struct {
	endpoint string
	http     *http.Client
}

// NewAuthzClient checks the settings. It sends no request.
func NewAuthzClient(config AuthzClientConfig) (*AuthzClient, error) {
	if err := checkServiceURL("base_url", config.BaseURL); err != nil {
		return nil, err
	}
	return &AuthzClient{
		endpoint: strings.TrimSuffix(config.BaseURL, "/") + "/api/v1/authz/check",
		http:     authHTTPClient(config.HTTPClient),
	}, nil
}

// CheckRequest is one question: may the owner of the token do this?
type CheckRequest struct {
	Permission string `json:"permission"`
	// Resource is what the permission is about, when there is one.
	Resource *Resource `json:"resource,omitempty"`
	// Context holds more facts for the policies.
	Context map[string]any `json:"context,omitempty"`
}

// Resource is what a permission is about. Take its attributes from your own
// database, never from the request of the person.
type Resource struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Attributes map[string]any `json:"attributes,omitempty"`
}

// Decision is the answer. Only Allowed decides.
type Decision struct {
	Allowed bool `json:"allowed"`
	// Reason is one of the Decision constants.
	Reason string `json:"reason"`
	// By names the role or policy, when the answer has it.
	By string `json:"by,omitempty"`
}

// Check asks with the person's own access token. A denial is a [Decision], not
// an error. [ErrUnauthorized] means the token is not valid, and [ErrForbidden]
// that it has no organization or that access to it has ended.
func (c *AuthzClient) Check(ctx context.Context, accessToken string, request CheckRequest) (Decision, error) {
	if accessToken == "" || strings.ContainsFunc(accessToken, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return Decision{}, newError(ErrUnauthorized, "the access token is empty or has a character that no token has; nothing was sent")
	}
	if request.Permission == "" {
		return Decision{}, argumentError("permission", "permission is missing")
	}
	body, err := json.Marshal(request)
	if err != nil {
		return Decision{}, argumentError("request", "an attribute or the context cannot be written as JSON")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return Decision{}, argumentError("base_url", "base_url is not valid")
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	status, answer, err := authSend(c.http, req)
	if err != nil {
		return Decision{}, err
	}
	return parseDecision(status, answer)
}

// parseDecision follows contract/auth/verify/authz-check.md. A wrong shape is an
// error, so that a missing field is never read as a denial.
func parseDecision(status int, body []byte) (Decision, error) {
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return Decision{}, statusError(ErrUnauthorized, status, "the access token is not valid or has expired")
	case http.StatusForbidden:
		return Decision{}, statusError(ErrForbidden, status, "the token has no organization, or access to it has ended")
	default:
		return Decision{}, statusError(ErrUnexpectedResponse, status, "the answer of the permission check is not a decision")
	}

	envelope, _ := decodeObject(body)
	data, _ := envelope["data"].(map[string]any)
	allowed, okAllowed := data["allowed"].(bool)
	reason, _ := data["reason"].(string)
	by, _ := data["by"].(string)
	if envelope["type"] != "success" || envelope["code"] != "success" || !okAllowed || !reasonAgrees(allowed, reason) {
		return Decision{}, statusError(ErrUnexpectedResponse, status, "the answer of the permission check is not a decision")
	}
	return Decision{Allowed: allowed, Reason: reason, By: by}, nil
}

func reasonAgrees(allowed bool, reason string) bool {
	switch reason {
	case DecisionRole, DecisionPolicy:
		return allowed
	case DecisionDeniedByPolicy, DecisionNoGrant:
		return !allowed
	}
	return false
}
