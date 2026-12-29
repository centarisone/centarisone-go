package centarisone

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testWebhookSecret = "whsec_test_secret"

const testWebhookPayload = `{
	"id": "evt_01example",
	"type": "session.created",
	"data": {"object": "session", "id": "ses_01example", "environment": "test", "created_at": "2026-12-10T00:00:00Z"}
}`

// signHeader builds the header the server would send.
func signHeader(t *testing.T, at time.Time, secret, payload string) string {
	t.Helper()

	timestamp := at.Unix()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write([]byte(payload))
	return fmt.Sprintf("t=%d,v1=%s", timestamp, hex.EncodeToString(mac.Sum(nil)))
}

func TestConstructEventValid(t *testing.T) {
	header := signHeader(t, time.Now(), testWebhookSecret, testWebhookPayload)

	event, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret)
	if err != nil {
		t.Fatalf("ConstructEvent: %v", err)
	}
	if event.ID != "evt_01example" {
		t.Errorf("ID = %q", event.ID)
	}
	if event.Type != "session.created" {
		t.Errorf("Type = %q", event.Type)
	}
	if !strings.Contains(string(event.Data), "ses_01example") {
		t.Errorf("Data = %s", event.Data)
	}
	if string(event.Raw) != testWebhookPayload {
		t.Error("Raw does not hold the signed payload")
	}
}

func TestConstructEventBadSignature(t *testing.T) {
	header := signHeader(t, time.Now(), "whsec_other", testWebhookPayload)

	_, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
}

func TestConstructEventTamperedPayload(t *testing.T) {
	header := signHeader(t, time.Now(), testWebhookSecret, testWebhookPayload)

	_, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(`{"id":"evt_forged"}`), header, testWebhookSecret)
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want ErrInvalidSignature", err)
	}
}

func TestConstructEventExpiredTimestamp(t *testing.T) {
	header := signHeader(t, time.Now().Add(-301*time.Second), testWebhookSecret, testWebhookPayload)

	_, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret)
	if !errors.Is(err, ErrTimestampOutsideTolerance) {
		t.Fatalf("error = %v, want ErrTimestampOutsideTolerance", err)
	}
}

func TestConstructEventFutureTimestamp(t *testing.T) {
	header := signHeader(t, time.Now().Add(10*time.Minute), testWebhookSecret, testWebhookPayload)

	_, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret)
	if !errors.Is(err, ErrTimestampOutsideTolerance) {
		t.Fatalf("error = %v, want ErrTimestampOutsideTolerance", err)
	}
}

func TestConstructEventCustomTolerance(t *testing.T) {
	client := NewClient("co_test_123")
	client.Webhooks.Tolerance = time.Hour

	header := signHeader(t, time.Now().Add(-30*time.Minute), testWebhookSecret, testWebhookPayload)
	if _, err := client.Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret); err != nil {
		t.Fatalf("ConstructEvent with 1h tolerance: %v", err)
	}
}

func TestConstructEventRotatedSecrets(t *testing.T) {
	now := time.Now()
	valid := signHeader(t, now, testWebhookSecret, testWebhookPayload)
	stale := signHeader(t, now, "whsec_old", testWebhookPayload)

	// A rotation window carries the old digest and the new one.
	timestamp := strings.SplitN(valid, ",", 2)[0]
	validDigest := strings.SplitN(valid, ",", 2)[1]
	staleDigest := strings.SplitN(stale, ",", 2)[1]
	header := strings.Join([]string{timestamp, staleDigest, validDigest}, ",")

	if _, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret); err != nil {
		t.Fatalf("ConstructEvent with two v1 entries: %v", err)
	}
}

func TestConstructEventMalformedHeaders(t *testing.T) {
	cases := map[string]string{
		"empty":        "",
		"no timestamp": "v1=abc",
		"no digest":    "t=1700000000",
		"bad time":     "t=soon,v1=abc",
		"bad hex":      "t=1700000000,v1=zz",
	}

	for name, header := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(testWebhookPayload), header, testWebhookSecret)
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("error = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestConstructEventBadPayloadJSON(t *testing.T) {
	payload := "not json"
	header := signHeader(t, time.Now(), testWebhookSecret, payload)

	_, err := NewClient("co_test_123").Webhooks.ConstructEvent([]byte(payload), header, testWebhookSecret)
	if err == nil || errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("error = %v, want a decode error", err)
	}
}
