package centarisone

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// What went wrong with a sign-in, a token or a permission check. Each error of
// these calls is an [Error] that errors.Is matches to one of them.
var (
	// ErrInvalidArgument means a setting or an argument was refused before any request.
	ErrInvalidArgument = errors.New("centarisone: invalid argument")
	// ErrStateMismatch means the callback does not belong to this attempt. Nothing was sent.
	ErrStateMismatch = errors.New("centarisone: state mismatch")
	// ErrIssuerMismatch means the callback or the discovery document names another issuer.
	ErrIssuerMismatch = errors.New("centarisone: issuer mismatch")
	// ErrIDTokenRejected means the ID token failed a check; [Error].Code holds the reason.
	ErrIDTokenRejected = errors.New("centarisone: ID token rejected")
	// ErrAccessTokenRejected means the access token failed a check; [Error].Code holds the reason.
	ErrAccessTokenRejected = errors.New("centarisone: access token rejected")
	// ErrInvalidGrant means the code or refresh token no longer works: the person signs in again.
	ErrInvalidGrant = errors.New("centarisone: invalid grant")
	// ErrInvalidClient means the client ID or client secret is wrong.
	ErrInvalidClient = errors.New("centarisone: invalid client")
	// ErrUnavailable means CentarisOne could not be reached, or answered 429 or
	// 5xx. It says nothing about the token: an API answers 503, not 401. The
	// permission check gives ErrUnexpectedResponse for 429 and 5xx.
	ErrUnavailable = errors.New("centarisone: unavailable")
	// ErrUnexpectedResponse means the answer is not one the contract describes.
	ErrUnexpectedResponse = errors.New("centarisone: unexpected response")
	// ErrEndpointMissing means discovery does not name the endpoint this call needs.
	ErrEndpointMissing = errors.New("centarisone: endpoint missing")
	// ErrUnauthorized means the permission check refused the access token.
	ErrUnauthorized = errors.New("centarisone: unauthorized")
	// ErrForbidden means the token has no organization, or access to it has ended.
	ErrForbidden = errors.New("centarisone: forbidden")
)

// Why a token was refused, as found in [Error].Code.
const (
	ReasonSignature       = "signature"
	ReasonWrongType       = "wrong_typ"
	ReasonWrongIssuer     = "wrong_issuer"
	ReasonWrongAudience   = "wrong_audience"
	ReasonExpired         = "expired"
	ReasonNotYetValid     = "not_yet_valid"
	ReasonWrongNonce      = "wrong_nonce"
	ReasonNoSubject       = "no_subject"
	ReasonMalformedClaims = "malformed_claims"
	ReasonWrongClient     = "wrong_client"
	ReasonWrongSubject    = "wrong_subject"
)

// errorTypes gives the [Error].Type and Code of each sentinel. A rejected token
// puts its reason in Code instead.
var errorTypes = map[error][2]string{
	ErrInvalidArgument:     {"invalid_request_error", "invalid_argument"},
	ErrStateMismatch:       {"callback_error", "state_mismatch"},
	ErrIssuerMismatch:      {"issuer_error", "issuer_mismatch"},
	ErrIDTokenRejected:     {"id_token_error", ""},
	ErrAccessTokenRejected: {"access_token_error", ""},
	ErrInvalidGrant:        {"oauth_error", "invalid_grant"},
	ErrInvalidClient:       {"oauth_error", "invalid_client"},
	ErrUnavailable:         {"connection_error", "unavailable"},
	ErrUnexpectedResponse:  {"response_error", "unexpected_response"},
	ErrEndpointMissing:     {"discovery_error", "endpoint_missing"},
	ErrUnauthorized:        {"authentication_error", "unauthorized"},
	ErrForbidden:           {"authentication_error", "forbidden"},
}

func newError(kind error, message string) *Error {
	names := errorTypes[kind]
	return &Error{Type: names[0], Code: names[1], Message: message, kind: kind}
}

func statusError(kind error, status int, message string) *Error {
	e := newError(kind, message)
	e.HTTPStatusCode = status
	return e
}

func argumentError(param, message string) *Error {
	e := newError(ErrInvalidArgument, message)
	e.Param = &param
	return e
}

func rejected(kind error, reason, message string) *Error {
	e := newError(kind, message)
	e.Code = reason
	return e
}

// afterSending marks a failure that came after the code or refresh token went out.
func afterSending(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	// A copy, because callers that waited for the same fetch share the error.
	marked := *e
	marked.RequestSent = true
	return &marked
}

// transportError reports a request without a usable answer. The text of an
// unknown error is left out: it can repeat what the server sent.
func transportError(err error) *Error {
	if errors.Is(err, errResponseTooLarge) {
		return newError(ErrUnexpectedResponse, "the response is larger than 1 MiB")
	}
	e := newError(ErrUnavailable, "the request got no answer")
	var dial *net.OpError
	var certificate *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.Canceled):
		e.Message, e.cause = "the request was canceled", context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		e.Message, e.cause = "the request took too long", context.DeadlineExceeded
	case errors.As(err, &certificate):
		e.Message = "the TLS certificate was not accepted"
	case errors.As(err, &dial) && dial.Op == "dial":
		e.Message = "could not connect: " + dial.Error()
	}
	return e
}

// Error is a failed call of this SDK. It maps the contract's PublicErrorBody plus the HTTP
// status, so callers branch on data instead of strings:
//
//	var apiErr *centarisone.Error
//	if errors.As(err, &apiErr) && apiErr.Code == "unauthorized" { … }
type Error struct {
	// Type is the error family, for example `authentication_error`.
	Type string `json:"type"`
	// Code is the machine-readable reason, for example `unauthorized`.
	Code string `json:"code"`
	// Message is the human-readable description.
	Message string `json:"message"`
	// Param names the request field that caused the error, when one applies.
	Param *string `json:"param"`
	// RequestID identifies the request in server logs and support replies.
	RequestID string `json:"request_id"`
	// HTTPStatusCode is the status line of the failed response.
	HTTPStatusCode int `json:"-"`
	// RequestSent is true when the code or refresh token went out before the call
	// failed, so it may be used up: the person signs in again. When it is false,
	// nothing is used up and the call can be made again. Only ExchangeCode and
	// Refresh set it.
	RequestSent bool `json:"-"`

	// kind is the sentinel that errors.Is matches; cause is set only when it is safe to show.
	kind  error
	cause error
}

// Error implements error.
func (e *Error) Error() string {
	message := e.Message
	if message == "" {
		message = http.StatusText(e.HTTPStatusCode)
	}

	var details []string
	if e.Type != "" {
		details = append(details, "type="+e.Type)
	}
	if e.Code != "" {
		details = append(details, "code="+e.Code)
	}
	if e.Param != nil {
		details = append(details, "param="+*e.Param)
	}
	if e.RequestID != "" {
		details = append(details, "request_id="+e.RequestID)
	}
	if e.HTTPStatusCode != 0 {
		details = append(details, "status="+strconv.Itoa(e.HTTPStatusCode))
	}

	if len(details) == 0 {
		return "centarisone: " + message
	}
	return "centarisone: " + message + " (" + strings.Join(details, ", ") + ")"
}

// Unwrap lets errors.Is match the sentinel, and a canceled or expired context.
func (e *Error) Unwrap() []error {
	var wrapped []error
	if e.kind != nil {
		wrapped = append(wrapped, e.kind)
	}
	if e.cause != nil {
		wrapped = append(wrapped, e.cause)
	}
	return wrapped
}

// hide removes secret from every text field: a server can repeat what it was sent.
func (e *Error) hide(secret string) *Error {
	if secret == "" {
		return e
	}
	for _, field := range []*string{&e.Type, &e.Code, &e.Message, &e.RequestID, e.Param} {
		if field != nil {
			*field = strings.ReplaceAll(*field, secret, redacted)
		}
	}
	return e
}

// parseError turns a non-2xx response into *Error. A body that is not the
// contract's JSON still yields a usable message.
func parseError(response *http.Response, body []byte) *Error {
	apiErr := &Error{HTTPStatusCode: response.StatusCode}
	parsed := len(body) > 0 && json.Unmarshal(body, apiErr) == nil
	if !parsed || (apiErr.Code == "" && apiErr.Message == "" && apiErr.Type == "") {
		apiErr.Message = strings.TrimSpace(string(body))
		if apiErr.Message == "" {
			apiErr.Message = http.StatusText(response.StatusCode)
		}
	}
	if apiErr.RequestID == "" {
		apiErr.RequestID = firstHeader(response, "Request-Id", "X-Request-Id")
	}
	return apiErr
}

func firstHeader(response *http.Response, names ...string) string {
	for _, name := range names {
		if value := response.Header.Get(name); value != "" {
			return value
		}
	}
	return ""
}
