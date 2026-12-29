package centarisone

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/centarisone/centarisone-go/internal/generated"
)

// Session is what the API key of the client is known by. It names a key, not a person.
type Session struct {
	// Object is the fixed object name, `session`.
	Object string `json:"object"`
	// ID identifies the session. It starts with `ses_`.
	ID string `json:"id"`
	// Environment is `test` or `live`, taken from the API key.
	Environment string `json:"environment"`
	// CreatedAt is when the API key was created.
	CreatedAt time.Time `json:"created_at"`
}

// AuthService covers the contract's `auth` tag.
type AuthService struct {
	client *Client
}

// GetSession returns the session that belongs to the client's API key. It wraps
// GET /v1/auth/session.
func (s *AuthService) GetSession(ctx context.Context) (Session, error) {
	if s == nil || s.client == nil {
		return Session{}, errors.New("centarisone: auth service is not attached to a client")
	}
	if s.client.initErr != nil {
		return Session{}, s.client.initErr
	}
	if s.client.generated == nil {
		return Session{}, errors.New("centarisone: client is not initialized")
	}

	response, err := s.client.generated.GetCurrentSessionWithResponse(ctx)
	if err != nil {
		return Session{}, err
	}
	if response == nil || response.HTTPResponse == nil {
		return Session{}, errors.New("centarisone: empty HTTP response")
	}

	if response.HTTPResponse.StatusCode == http.StatusOK && response.JSON200 != nil {
		return sessionFromGenerated(*response.JSON200)
	}
	return Session{}, parseError(response.HTTPResponse, response.Body)
}

// sessionFromGenerated copies the wire type into the public one, so the
// generated package stays internal.
func sessionFromGenerated(session generated.Session) (Session, error) {
	createdAt, err := time.Parse(time.RFC3339, session.CreatedAt)
	if err != nil {
		return Session{}, fmt.Errorf("centarisone: session created_at: %w", err)
	}
	return Session{
		Object:      session.Object,
		ID:          session.Id,
		Environment: session.Environment,
		CreatedAt:   createdAt,
	}, nil
}
