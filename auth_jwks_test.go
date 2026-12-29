package centarisone

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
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
		if got := fetches.Load(); got != 2 {
			t.Errorf("fetches = %d, want 2", got)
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

func TestLookupsWaitForTheRunningFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, func(n int32) []string {
			if n == 1 {
				return nil
			}
			return []string{"b"}
		})
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		var wait sync.WaitGroup
		wait.Go(func() { _, _ = cache.find(t.Context(), "first") })
		synctest.Wait()
		start := time.Now()
		for range 10 {
			wait.Go(func() {
				if _, err := cache.find(t.Context(), "b"); err != nil {
					t.Errorf("b: %v", err)
				}
			})
		}
		wait.Go(func() {
			_, err := cache.find(t.Context(), "made-up")
			if !errors.Is(err, errUnknownKey) || time.Since(start) != time.Second {
				t.Errorf("made-up: %v after %v", err, time.Since(start))
			}
		})
		wait.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			defer cancel()
			_, err := cache.find(ctx, "b")
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Millisecond {
				t.Errorf("a caller who gives up: %v after %v", err, time.Since(start))
			}
		})
		wait.Wait()

		// The fetch is over, so in the pause an unknown kid fails at once.
		start = time.Now()
		for i := range 100 {
			if _, err := cache.find(t.Context(), fmt.Sprint("made-up-", i)); !errors.Is(err, errUnknownKey) {
				t.Error(err)
			}
		}
		if waited := time.Since(start); waited != 0 || fetches.Load() != 2 {
			t.Errorf("waited %v, fetches = %d, want 2", waited, fetches.Load())
		}
		if len(cache.missing) != 1 {
			t.Errorf("missing = %v, want only the first", cache.missing)
		}
	})
}

func TestHangingKeysDoNotHoldEveryLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hang = 10 * time.Second
		var fetches atomic.Int32
		cache := &keyCache{ttl: time.Hour, now: time.Now, fetch: func(context.Context) (keySet, error) {
			if fetches.Add(1) > 1 {
				time.Sleep(hang)
				return nil, newError(ErrUnavailable, "down")
			}
			return keySet{"a": &rsa.PublicKey{}}, nil
		}}
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		find := func(kid string, want error, after time.Duration) {
			t.Helper()
			start := time.Now()
			_, err := cache.find(t.Context(), kid)
			if !errors.Is(err, want) || errors.Is(err, context.DeadlineExceeded) || time.Since(start) != after {
				t.Errorf("%s: %v after %v, want %v after %v", kid, err, time.Since(start), want, after)
			}
		}
		// The caller that starts the fetch, and those that join it.
		var wait sync.WaitGroup
		for i := range 5 {
			wait.Go(func() { find(fmt.Sprint("made-up-", i), ErrUnavailable, 2*time.Second) })
		}
		wait.Wait()
		// The fetch has run for 2 seconds, so nobody waits for it any more.
		find("made-up-again", ErrUnavailable, 0)
		find("a", nil, 0)

		// Ended at 10 s. The pause counts from there: 19 s is in it.
		time.Sleep(hang - 2*time.Second)
		time.Sleep(unknownKeyPause - time.Second)
		find("in-the-pause", ErrUnavailable, 0)
		if got := fetches.Load(); got != 2 {
			t.Errorf("fetches = %d, want 2", got)
		}
		time.Sleep(time.Second)
		find("after-the-pause", ErrUnavailable, 2*time.Second)
		if got := fetches.Load(); got != 3 {
			t.Errorf("fetches = %d, want 3", got)
		}

		// Without a fresh set there is nothing to go on with, so a lookup waits for the fetch.
		cache.mu.Lock()
		cache.ttl = 0
		cache.mu.Unlock()
		find("a", ErrUnavailable, hang-2*time.Second)
	})
}

func TestMadeUpKeysDoNotHoldTheWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := &keyCache{ttl: time.Hour, now: time.Now, fetch: func(context.Context) (keySet, error) {
			if fetches.Add(1) > 1 {
				time.Sleep(10 * time.Second)
				return nil, newError(ErrUnavailable, "down")
			}
			return keySet{"a": &rsa.PublicKey{}}, nil
		}}
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		queue := make(chan string)
		var workers sync.WaitGroup
		for range 8 {
			workers.Go(func() {
				for kid := range queue {
					_, err := cache.find(t.Context(), kid)
					if kid != "a" && !errors.Is(err, ErrUnavailable) {
						t.Errorf("%s: %v", kid, err)
					}
					if kid == "a" && (err != nil || time.Since(start) != 2*time.Second) {
						t.Errorf("the good token: %v after %v", err, time.Since(start))
					}
				}
			})
		}
		for i := range 100 {
			queue <- fmt.Sprint("made-up-", i)
		}
		queue <- "a"
		close(queue)
		workers.Wait()
		if got := fetches.Load(); got != 2 {
			t.Errorf("fetches = %d, want 2", got)
		}
		time.Sleep(10 * time.Second)
	})
}

func TestOwnTokensMakeOneFetchOfTheirOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		cache := slowCache(&fetches, func(n int32) []string {
			if n > 2 {
				return []string{"new"}
			}
			return nil
		})
		if err := cache.warm(t.Context()); err != nil {
			t.Fatal(err)
		}
		// This fetch began before the key was published.
		go func() { _, _ = cache.find(t.Context(), "new") }()
		synctest.Wait()
		var wait sync.WaitGroup
		for range 10 {
			wait.Go(func() {
				if _, err := cache.findOwn(t.Context(), "new"); err != nil {
					t.Error(err)
				}
			})
		}
		wait.Wait()
		if got := fetches.Load(); got != 3 {
			t.Errorf("fetches = %d, want 3", got)
		}
		if _, err := cache.findOwn(t.Context(), "never"); !errors.Is(err, errUnknownKey) || fetches.Load() != 4 {
			t.Errorf("a key that never comes: %v, fetches = %d, want 4", err, fetches.Load())
		}
	})
}

func TestSignInSurvivesASlowRotation(t *testing.T) {
	issuer := newFakeIssuer(t)
	synctest.Test(t, func(t *testing.T) {
		httpClient := issuer.inMemory()
		web, err := NewWebClient(WebClientConfig{
			Issuer: issuer.URL, ClientID: testClientID, ClientSecret: NewSecret(issuer.secret),
			RedirectURI: testRedirect, ProjectNumber: testProject, HTTPClient: httpClient,
		})
		if err != nil {
			t.Fatal(err)
		}
		desktop, err := NewDesktopClient(DesktopClientConfig{Issuer: issuer.URL, ClientID: testClientID, HTTPClient: httpClient})
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject, HTTPClient: httpClient})
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		desktopSignIn := func() error {
			attempt, err := desktop.BeginLogin(ctx, "http://127.0.0.1:4000/cb")
			if err != nil {
				t.Fatal(err)
			}
			q := issuer.browse(t, attempt)
			_, err = desktop.ExchangeCode(ctx, attempt, q.Get("code"), q.Get("state"), q.Get("iss"))
			return err
		}
		tokens, err := issuer.signIn(t, web)
		if err != nil {
			t.Fatal(err)
		}
		if err := desktopSignIn(); err != nil {
			t.Fatal(err)
		}
		if _, err := verifier.VerifyAccessToken(ctx, tokens.AccessToken.Reveal()); err != nil {
			t.Fatal(err)
		}

		// A new key, and an endpoint that takes 3 seconds to give it.
		issuer.override["/keys"] = func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(3 * time.Second)
			_, _ = w.Write(issuer.keySet())
		}
		issuer.signWith, issuer.published = 1, append(issuer.published, "key-1")
		start := time.Now()
		if tokens, err = web.Refresh(ctx, tokens.RefreshToken.Reveal()); err != nil {
			t.Fatalf("refresh: %v", err)
		}
		if err := desktopSignIn(); err != nil {
			t.Errorf("desktop: %v", err)
		}
		if waited := time.Since(start); waited != 6*time.Second {
			t.Errorf("waited %v, want 3 seconds for each client", waited)
		}
		start = time.Now()
		_, err = verifier.VerifyAccessToken(ctx, tokens.AccessToken.Reveal())
		if !errors.Is(err, ErrUnavailable) || time.Since(start) != 2*time.Second {
			t.Errorf("the verifier of an API: %v after %v", err, time.Since(start))
		}
		time.Sleep(time.Second)
	})
}

func TestSignInDuringThePause(t *testing.T) {
	for name, again := range map[string]func(*fakeIssuer, *WebClient) error{
		"exchange": func(issuer *fakeIssuer, client *WebClient) error {
			_, err := issuer.signIn(t, client)
			return err
		},
		"client credentials": func(_ *fakeIssuer, client *WebClient) error {
			_, err := client.ClientCredentials(context.Background())
			return err
		},
	} {
		issuer := newFakeIssuer(t)
		client := issuer.webClient(t)
		tokens, err := issuer.signIn(t, client)
		if err != nil {
			t.Fatal(err)
		}
		// Signed with a key that is not published yet: this starts the pause.
		issuer.signWith = 1
		_, err = client.Refresh(context.Background(), tokens.RefreshToken.Reveal())
		wantReason(t, err, ErrAccessTokenRejected, ReasonSignature)
		issuer.published = append(issuer.published, "key-1")
		if err := again(issuer, client); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFailedRotationIsNeverARejection(t *testing.T) {
	issuer := newFakeIssuer(t)
	synctest.Test(t, func(t *testing.T) {
		verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject, HTTPClient: issuer.inMemory()})
		if err != nil {
			t.Fatal(err)
		}
		check := func() error {
			token := issuer.sign(map[string]any{"typ": "at+jwt"}, accessClaims(issuer.URL, time.Now().Add(time.Minute)))
			_, err := verifier.VerifyAccessToken(t.Context(), token)
			return err
		}
		if err := check(); err != nil {
			t.Fatal(err)
		}
		issuer.signWith = 1
		issuer.override["/keys"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }
		start := time.Now()
		for _, step := range []struct {
			at      time.Duration
			fetches int
		}{{0, 2}, {5 * time.Second, 2}, {11 * time.Second, 3}} {
			time.Sleep(time.Until(start.Add(step.at)))
			if err := check(); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrAccessTokenRejected) {
				t.Errorf("at %v: %v", step.at, err)
			}
			if got := issuer.count("/keys"); got != step.fetches {
				t.Errorf("at %v: fetches = %d, want %d", step.at, got, step.fetches)
			}
		}
	})
}

func TestFailedFetchIsSharedForASecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fetches, fail := 0, true
		cache := &keyCache{ttl: time.Minute, now: time.Now, fetch: func(context.Context) (keySet, error) {
			fetches++
			if fail {
				return nil, newError(ErrUnavailable, "down")
			}
			return keySet{"a": &rsa.PublicKey{}}, nil
		}}
		for range 5 {
			if _, err := cache.find(t.Context(), "a"); !errors.Is(err, ErrUnavailable) {
				t.Error(err)
			}
			if err := cache.warm(t.Context()); !errors.Is(err, ErrUnavailable) {
				t.Error(err)
			}
		}
		if fetches != 1 {
			t.Errorf("fetches = %d, want 1", fetches)
		}
		fail = false
		time.Sleep(time.Second)
		if _, err := cache.find(t.Context(), "a"); err != nil {
			t.Error(err)
		}

		// A failed fetch keeps the old set.
		fail = true
		if _, err := cache.find(t.Context(), "b"); !errors.Is(err, ErrUnavailable) {
			t.Error(err)
		}
		if _, err := cache.find(t.Context(), "a"); err != nil {
			t.Error(err)
		}
	})
}

func TestPanicInTheTransportIsAnError(t *testing.T) {
	calls := 0
	issuer, err := newIssuerClient("https://auth.example.com", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		panic("SENTINEL-panic")
	})})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		_, err = issuer.metadata(context.Background())
		if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("error = %v", err)
		}
	}
	if err := issuer.keys.warm(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("keys: %v", err)
	}
	if calls != 3 {
		t.Errorf("calls = %d: a flight was not finished", calls)
	}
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

func TestKeyPublishedDuringAFetchIsFoundByTheNextLookup(t *testing.T) {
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
		if _, err := cache.find(t.Context(), "new"); !errors.Is(err, errUnknownKey) || fetches.Load() != 1 {
			t.Errorf("during the fetch: %v, fetches = %d, want 1", err, fetches.Load())
		}
		if _, err := cache.find(t.Context(), "new"); err != nil {
			t.Errorf("after it: %v", err)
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
	now := time.Unix(0, 0)
	fetches := 0
	cache := &keyCache{ttl: 24 * time.Hour, now: func() time.Time { return now }, fetch: func(context.Context) (keySet, error) {
		fetches++
		return keySet{"a": &rsa.PublicKey{}}, nil
	}}
	for i := range maxMissingKeys + 50 {
		now = now.Add(unknownKeyPause)
		_, _ = cache.find(context.Background(), fmt.Sprint(i))
	}
	if len(cache.missing) != maxMissingKeys {
		t.Errorf("missing = %d", len(cache.missing))
	}
	before := fetches
	now = now.Add(unknownKeyPause)
	if _, err := cache.find(context.Background(), strings.Repeat("k", maxKeyIDLength+1)); !errors.Is(err, errUnknownKey) || fetches != before {
		t.Errorf("a long kid: %v, fetches %d", err, fetches-before)
	}
}

func TestVerifierFollowsKeyRotation(t *testing.T) {
	issuer := newFakeIssuer(t)
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	token := func() string {
		return issuer.sign(map[string]any{"typ": "at+jwt"}, accessClaims(issuer.URL, time.Now().Add(time.Minute)))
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

	// The first verifier asked for this key too early, and finds it after the TTL.
	start := time.Now()
	verifier.issuer.now = func() time.Time { return start.Add(keysTTL) }
	if _, err := verifier.VerifyAccessToken(ctx, issuer.sign(map[string]any{"typ": "at+jwt"}, accessClaims(issuer.URL, start.Add(time.Hour)))); err != nil {
		t.Errorf("after the rotation: %v", err)
	}
}

func TestVerifierOutlivesDiscovery(t *testing.T) {
	issuer := newFakeIssuer(t)
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/.well-known/openid-configuration"
	// Without fresh keys, each check needs the document.
	verifier.issuer.keys.ttl = 0
	start := time.Now()
	at := func(d time.Duration, want int) {
		t.Helper()
		verifier.issuer.now = func() time.Time { return start.Add(d) }
		token := issuer.sign(map[string]any{"typ": "at+jwt"}, accessClaims(issuer.URL, start.Add(24*time.Hour)))
		if _, err := verifier.VerifyAccessToken(context.Background(), token); err != nil {
			t.Errorf("after %v: %v", d, err)
		}
		if got := issuer.count(path); got != want {
			t.Errorf("after %v: %d reads, want %d", d, got, want)
		}
	}
	at(0, 1)
	at(metadataTTL-time.Second, 1)
	issuer.override[path] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }
	at(metadataTTL+time.Second, 2)
	at(metadataTTL+30*time.Second, 2)
	at(metadataTTL+metadataRetry+2*time.Second, 3)
	delete(issuer.override, path)
	at(metadataTTL+2*metadataRetry+3*time.Second, 4)
	at(2*metadataTTL, 4)
}

func TestTokenCheckDoesNotWaitForDiscovery(t *testing.T) {
	issuer := newFakeIssuer(t)
	verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/.well-known/openid-configuration"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	check := func(when string, wantReads int) {
		t.Helper()
		token := issuer.sign(map[string]any{"typ": "at+jwt"}, accessClaims(issuer.URL, start.Add(24*time.Hour)))
		if _, err := verifier.VerifyAccessToken(ctx, token); err != nil {
			t.Errorf("%s: %v", when, err)
		}
		if got := issuer.count(path); got != wantReads {
			t.Errorf("%s: %d reads, want %d", when, got, wantReads)
		}
	}
	at := func(d time.Duration) { verifier.issuer.now = func() time.Time { return start.Add(d) } }
	at(0)
	check("first", 1)
	at(metadataTTL - time.Second)
	check("keys read again", 1)

	arrived, release := make(chan struct{}, 10), make(chan struct{})
	issuer.override[path] = func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-release
		w.WriteHeader(503)
	}
	at(metadataTTL + time.Second)
	check("old document, fresh keys", 1)

	at(metadataTTL + keysTTL)
	var reader sync.WaitGroup
	reader.Go(func() {
		if _, err := verifier.issuer.metadata(ctx); err != nil {
			t.Errorf("the caller that reads again: %v", err)
		}
	})
	select {
	case <-arrived:
		check("old keys, while another caller reads the document", 2)
	case <-ctx.Done():
		t.Error("the document was not read again")
	}
	close(release)
	reader.Wait()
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

func TestUnreadableDiscoveryIsNotARejection(t *testing.T) {
	for name, c := range map[string]struct{ body, message string }{
		"a page":         {"<html></html>", "discovery document"},
		"another issuer": {discoveryDocument("https://other.example.com"), "another issuer"},
	} {
		issuer := newFakeIssuer(t)
		issuer.override["/.well-known/openid-configuration"] = func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, c.body) }
		verifier, err := NewTokenVerifier(TokenVerifierConfig{Issuer: issuer.URL, Audience: testProject})
		if err != nil {
			t.Fatal(err)
		}
		token := issuer.sign(map[string]any{"typ": "at+jwt"}, accessClaims(issuer.URL, time.Now().Add(time.Minute)))
		_, err = verifier.VerifyAccessToken(context.Background(), token)
		if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrIssuerMismatch) || !strings.Contains(err.Error(), c.message) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseKeySetSkipsKeysItCannotUse(t *testing.T) {
	const small = `"n":"AQAB","e":"AQAB"`
	for _, body := range []string{
		``, `[]`, `{}`, `{"keys":{}}`, `{"keys":[]}`,
		`{"keys":[1,null,{}]}`,
		`{"keys":[{"kid":"a","kty":"RSA",` + small + `}]}`,
		`{"keys":[{"kid":"a","kty":"EC",` + small + `}]}`,
		`{"keys":[{"kid":"a","kty":"RSA","n":"!","e":"AQAB"}]}`,
	} {
		if keys, ok := parseKeySet([]byte(body)); ok {
			t.Errorf("%s: %v", body, keys)
		}
	}
}

func TestMalformedTokensNeedNoKey(t *testing.T) {
	part := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	header := part(`{"alg":"RS256","kid":"a"}`)
	// The same token without a fault gets as far as the key.
	if _, err := verifySignature(context.Background(), header+".e30.AAAA", func(context.Context, string) (*rsa.PublicKey, error) {
		return nil, errUnknownKey
	}); !errors.Is(err, errUnknownKey) {
		t.Fatalf("control: %v", err)
	}
	for name, token := range map[string]string{
		"invalid UTF-8 header": part("{\"alg\":\"RS256\",\"kid\":\"a\xff\"}") + ".e30.AAAA",
		"invalid UTF-8 claims": header + "." + part("{\"sub\":\"\xff\"}") + ".AAAA",
		"line break header":    header[:4] + "\n" + header[4:] + ".e30.AAAA",
		"line break claims":    header + ".e3\r0.AAAA",
		"line break signature": header + ".e30.AA\nAA",
		"line break at end":    header + ".e30.AAAA\n",
		"padding":              header + ".e30=.AAAA",
		"loose bits":           header + ".e30.AB",
		"list":                 header + "." + part(`[]`) + ".AAAA",
		"four parts":           header + ".e30.AAAA.AAAA",
	} {
		_, err := verifySignature(context.Background(), token, func(context.Context, string) (*rsa.PublicKey, error) {
			t.Errorf("%s: a key was looked up", name)
			return nil, errUnknownKey
		})
		if !errors.Is(err, errMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
