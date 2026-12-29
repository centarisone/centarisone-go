package centarisone

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// slowCache fetches keys "a" and what publish adds, and each fetch takes a second.
func slowCache(fetches *atomic.Int32, publish func(n int32) []string) *keyCache {
	return &keyCache{ttl: time.Minute, now: time.Now, fetch: func(ctx context.Context) (keySet, error) {
		n := fetches.Add(1)
		keys := keySet{"a": &rsa.PublicKey{}}
		for _, kid := range publish(n) {
			keys[kid] = &rsa.PublicKey{}
		}
		select {
		case <-time.After(time.Second):
			return keys, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
}

func none(int32) []string { return nil }

func TestConcurrentLookupsShareOneFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, none)
		var wait sync.WaitGroup
		for range 100 {
			wait.Go(func() {
				if _, err := cache.find(t.Context(), "a"); err != nil {
					t.Error(err)
				}
			})
		}
		wait.Wait()
		if got := fetches.Load(); got != 1 {
			t.Errorf("fetches = %d, want 1", got)
		}
	})
}

func TestConcurrentUnknownKeysShareTheirFetches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, none)
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		var wait sync.WaitGroup
		for i := range 100 {
			wait.Go(func() {
				if _, err := cache.find(t.Context(), fmt.Sprint("made-up-", i)); !errors.Is(err, errUnknownKey) {
					t.Error(err)
				}
			})
		}
		wait.Wait()
		if got := fetches.Load(); got > 3 {
			t.Errorf("fetches = %d, want at most 3", got)
		}
	})
}

func TestConcurrentLookupsOfOneUnknownKeyFetchOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, none)
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		var wait sync.WaitGroup
		for range 100 {
			wait.Go(func() {
				if _, err := cache.find(t.Context(), "made-up"); !errors.Is(err, errUnknownKey) {
					t.Error(err)
				}
			})
		}
		wait.Wait()
		if got := fetches.Load(); got != 2 {
			t.Errorf("fetches = %d, want 2", got)
		}
	})
}

func TestKnownKeyDoesNotWaitForARefetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, none)
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = cache.find(t.Context(), "unknown") }()
		synctest.Wait()
		start := time.Now()
		if _, err := cache.find(t.Context(), "a"); err != nil || time.Since(start) != 0 {
			t.Errorf("waited %v, error %v", time.Since(start), err)
		}
		time.Sleep(2 * time.Second)
	})
}

func TestKeyPublishedDuringAFetchIsFound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, func(n int32) []string {
			if n > 1 {
				return []string{"new"}
			}
			return nil
		})
		go func() { _ = cache.warm(t.Context()) }()
		synctest.Wait()
		if _, err := cache.find(t.Context(), "new"); err != nil {
			t.Error(err)
		}
	})
}

func TestCallerWhoGivesUpDoesNotEndTheFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, none)
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := cache.find(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v", err)
		}
		if _, err := cache.find(t.Context(), "a"); err != nil || fetches.Load() != 1 {
			t.Errorf("error = %v, fetches = %d", err, fetches.Load())
		}
	})
}

func TestMadeUpKeysDoNotFillTheCache(t *testing.T) {
	cache := &keyCache{ttl: time.Hour, now: time.Now, fetch: func(context.Context) (keySet, error) { return keySet{}, nil }}
	for i := range maxMissingKeys + 50 {
		_, _ = cache.find(context.Background(), fmt.Sprint(i))
	}
	if len(cache.missing) != maxMissingKeys {
		t.Errorf("missing = %d", len(cache.missing))
	}
}

func TestVerifierFollowsKeyRotation(t *testing.T) {
	issuer := newFakeIssuer(t)
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	token := func() string {
		return issuer.sign(map[string]any{"typ": "at+jwt"}, map[string]any{
			"iss": issuer.URL, "aud": testProject, "sub": testPerson, "client_id": testClientID, "exp": time.Now().Unix() + 60,
		})
	}
	ctx := context.Background()
	if _, err := verifier.VerifyAccessToken(ctx, token()); err != nil {
		t.Fatal(err)
	}

	issuer.signWith = 1
	early := token()
	for range 2 {
		_, err = verifier.VerifyAccessToken(ctx, early)
		wantReason(t, err, ErrAccessTokenRejected, ReasonSignature)
	}
	if got := issuer.count("/keys"); got != 2 {
		t.Errorf("key fetches = %d, want 2", got)
	}

	other, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	issuer.signWith = 0
	if _, err := other.VerifyAccessToken(ctx, token()); err != nil {
		t.Fatal(err)
	}
	issuer.published = append(issuer.published, "key-1")
	issuer.signWith = 1
	if _, err := other.VerifyAccessToken(ctx, token()); err != nil {
		t.Errorf("after the rotation: %v", err)
	}
}

func TestUnreadableKeysAreNotARejection(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.override["/keys"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyAccessToken(context.Background(), issuer.sign(map[string]any{"typ": "at+jwt"}, map[string]any{}))
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrAccessTokenRejected) {
		t.Errorf("error = %v", err)
	}
	before := issuer.total()
	_, err = verifier.VerifyAccessToken(context.Background(), "not a token")
	wantReason(t, err, ErrAccessTokenRejected, ReasonSignature)
	if issuer.total() != before {
		t.Error("a malformed token caused a request")
	}
}

func TestParseKeySetSkipsKeysItCannotUse(t *testing.T) {
	const small = `"n":"AQAB","e":"AQAB"`
	for _, body := range []string{
		`{"keys":[]}`,
		`{"keys":[1,null,{}]}`,
		`{"keys":[{"kid":"a","kty":"RSA",` + small + `}]}`,
		`{"keys":[{"kid":"a","kty":"EC",` + small + `}]}`,
		`{"keys":[{"kid":"a","kty":"RSA","n":"!","e":"AQAB"}]}`,
	} {
		if keys, err := parseKeySet([]byte(body)); err != nil || len(keys) != 0 {
			t.Errorf("%s: %v, %v", body, keys, err)
		}
	}
	for _, body := range []string{``, `[]`, `{}`, `{"keys":{}}`} {
		if _, err := parseKeySet([]byte(body)); !errors.Is(err, ErrUnexpectedResponse) {
			t.Errorf("%q: %v", body, err)
		}
	}
}
