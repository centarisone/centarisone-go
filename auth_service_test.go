package centarisone

import (
	"context"
	"errors"
	"testing"
)

func TestServiceClientGetsACheckedToken(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.tokenAnswer = func(body map[string]any) {
		body["id_token"], body["refresh_token"] = "unasked", "unasked"
	}
	client := issuer.serviceClient(t)
	tokens, err := client.ClientCredentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessClaims.Subject != testClientID || tokens.AccessToken.IsZero() || !tokens.IDToken.IsZero() || !tokens.RefreshToken.IsZero() {
		t.Errorf("tokens = %+v", tokens)
	}
	notShown(t, "the client", shown(*client)+shown(client), issuer.secret)

	for reason, change := range map[string]func(header, claims map[string]any){
		ReasonWrongSubject:  set("sub", testPerson),
		ReasonWrongClient:   set("client_id", "another"),
		ReasonWrongAudience: set("aud", "9999999999999999"),
	} {
		issuer.accessToken = change
		_, err := client.ClientCredentials(context.Background())
		wantReason(t, err, ErrAccessTokenRejected, reason)
	}
}

func TestServiceClientWithAWrongSecret(t *testing.T) {
	issuer := newFakeIssuer(t)
	client := issuer.serviceClient(t)
	issuer.secret = "another-secret"
	if _, err := client.ClientCredentials(context.Background()); !errors.Is(err, ErrInvalidClient) {
		t.Errorf("error = %v", err)
	}
}

func TestNewServiceClientChecksItsSettings(t *testing.T) {
	good := ServiceClientConfig{
		Issuer: "https://auth.example.com", ClientID: testClientID, ClientSecret: NewSecret("secret-of-the-test"), ProjectNumber: testProject,
	}
	for param, change := range map[string]func(*ServiceClientConfig){
		"issuer":         func(c *ServiceClientConfig) { c.Issuer = "http://auth.example.com" },
		"client_id":      func(c *ServiceClientConfig) { c.ClientID = "" },
		"client_secret":  func(c *ServiceClientConfig) { c.ClientSecret = Secret{} },
		"project_number": func(c *ServiceClientConfig) { c.ProjectNumber = "123" },
	} {
		config := good
		change(&config)
		_, err := NewServiceClient(config)
		var e *Error
		if !errors.As(err, &e) || !errors.Is(err, ErrInvalidArgument) || e.Param == nil || *e.Param != param {
			t.Errorf("%s: %v", param, err)
		}
	}
	if _, err := NewServiceClient(good); err != nil {
		t.Error(err)
	}
}
