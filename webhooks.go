package centarisone

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultTolerance is how far a webhook timestamp may be from the local clock
// before the event is rejected.
const DefaultTolerance = 300 * time.Second

var (
	// ErrInvalidSignature means the header or its digest does not match the body.
	ErrInvalidSignature = errors.New("centarisone: invalid webhook signature")
	// ErrTimestampOutsideTolerance means the event is too old or too far ahead.
	ErrTimestampOutsideTolerance = errors.New("centarisone: webhook timestamp outside tolerance")
)

// Event is a verified webhook payload.
type Event struct {
	// ID identifies the event.
	ID string `json:"id"`
	// Type names the event, for example `session.created`.
	Type string `json:"type"`
	// Data holds the event-specific body untouched.
	Data json.RawMessage `json:"data"`
	// Raw is the exact payload that was signed.
	Raw []byte `json:"-"`
}

// WebhooksService verifies webhook signatures locally. The contract in the hub
// has no webhook path, so nothing here is generated.
type WebhooksService struct {
	// Tolerance widens or narrows the replay window; zero means [DefaultTolerance].
	Tolerance time.Duration
}

// ConstructEvent verifies sigHeader against payload and secret, then decodes the
// body. The header form is `t=<unix>,v1=<hex>`; more than one v1 is allowed
// during a secret rotation.
func (s *WebhooksService) ConstructEvent(payload []byte, sigHeader string, secret string) (Event, error) {
	timestamp, signatures, err := parseSignatureHeader(sigHeader)
	if err != nil {
		return Event{}, err
	}

	tolerance := DefaultTolerance
	if s != nil && s.Tolerance > 0 {
		tolerance = s.Tolerance
	}
	skew := time.Since(time.Unix(timestamp, 0))
	if skew > tolerance || skew < -tolerance {
		return Event{}, fmt.Errorf("%w: timestamp %d is %s from now", ErrTimestampOutsideTolerance, timestamp, skew.Round(time.Second))
	}

	expected := signPayload(timestamp, payload, secret)
	valid := false
	for _, signature := range signatures {
		if hmac.Equal(expected, signature) {
			valid = true
			break
		}
	}
	if !valid {
		return Event{}, ErrInvalidSignature
	}

	var event Event
	if err := json.Unmarshal(payload, &event); err != nil {
		return Event{}, fmt.Errorf("centarisone: decode webhook payload: %w", err)
	}
	event.Raw = payload
	return event, nil
}

// signPayload is the digest of `t.payload`, as Stripe's scheme defines it.
func signPayload(timestamp int64, payload []byte, secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(payload)
	return mac.Sum(nil)
}

// parseSignatureHeader reads `t=<unix>,v1=<hex>`; unknown keys are ignored.
func parseSignatureHeader(header string) (int64, [][]byte, error) {
	var (
		timestamp  int64
		haveTime   bool
		signatures [][]byte
	)

	for _, part := range strings.Split(header, ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			seconds, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				return 0, nil, fmt.Errorf("%w: bad timestamp %q", ErrInvalidSignature, value)
			}
			timestamp, haveTime = seconds, true
		case "v1":
			digest, err := hex.DecodeString(value)
			if err != nil {
				return 0, nil, fmt.Errorf("%w: bad digest %q", ErrInvalidSignature, value)
			}
			signatures = append(signatures, digest)
		}
	}

	if !haveTime || len(signatures) == 0 {
		return 0, nil, fmt.Errorf("%w: header needs t= and v1=", ErrInvalidSignature)
	}
	return timestamp, signatures, nil
}
