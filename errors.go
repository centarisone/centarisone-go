package centarisone

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Error is a failed API call. It maps the contract's PublicErrorBody plus the HTTP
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
