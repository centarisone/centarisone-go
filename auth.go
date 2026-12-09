package centarisone

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/centarisone/centarisone-go/internal/generated"
)

// Session is an authenticated CentarisOne session.
type Session struct {
	// Object is the fixed object name, `session`.
	Object string `json:"object"`
	// ID identifies the session.
	ID string `json:"id"`
	// Email is the signed-in account.
	Email string `json:"email"`
	// CreatedAt is when the session started.
	CreatedAt *time.Time `json:"created_at,omitempty"`
	// ExpiresAt is when the session stops being valid.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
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

	response, err := s.client.generated.GetSessionWithResponse(ctx)
	if err != nil {
		return Session{}, err
	}
	if response == nil || response.HTTPResponse == nil {
		return Session{}, errors.New("centarisone: empty HTTP response")
	}

	if response.HTTPResponse.StatusCode == http.StatusOK && response.JSON200 != nil {
		return sessionFromGenerated(*response.JSON200), nil
	}
	return Session{}, parseError(response.HTTPResponse, response.Body)
}

// sessionFromGenerated copies the wire type into the public one, so the
// generated package stays internal.
func sessionFromGenerated(session generated.Session) Session {
	return Session{
		Object:    string(session.Object),
		ID:        session.Id,
		Email:     string(session.Email),
		CreatedAt: session.CreatedAt,
		ExpiresAt: session.ExpiresAt,
	}
}
