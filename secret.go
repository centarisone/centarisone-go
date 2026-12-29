package centarisone

import (
	"encoding/json"
	"log/slog"
)

const redacted = "[redacted]"

// Secret holds a token, a client secret or an API key. Printing, logging and
// JSON show `[redacted]`; only [Secret.Reveal] returns the value.
type Secret struct {
	// A func, because fmt and reflection print the text behind a string field even when it is unexported.
	reveal func() string
}

// NewSecret wraps value.
func NewSecret(value string) Secret {
	if value == "" {
		return Secret{}
	}
	return Secret{reveal: func() string { return value }}
}

// Reveal returns the value, or an empty string when there is none.
func (s Secret) Reveal() string {
	if s.reveal == nil {
		return ""
	}
	return s.reveal()
}

// IsZero reports whether there is no value.
func (s Secret) IsZero() bool { return s.reveal == nil }

// String implements fmt.Stringer without the value.
func (s Secret) String() string {
	if s.IsZero() {
		return ""
	}
	return redacted
}

// GoString implements fmt.GoStringer without the value.
func (s Secret) GoString() string { return "centarisone.Secret(" + s.String() + ")" }

// LogValue implements slog.LogValuer without the value.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalJSON writes `[redacted]`. To store a token, store what [Secret.Reveal] returns.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }
