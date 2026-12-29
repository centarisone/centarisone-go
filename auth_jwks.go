package centarisone

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	keysTTL = 5 * time.Minute
	// minKeyBits is the least RFC 7518 allows for RS256.
	minKeyBits = 2048
	// maxMissingKeys and maxKeyIDLength bound what made-up tokens can make the cache hold.
	maxMissingKeys = 1000
	maxKeyIDLength = 256
)

var (
	errUnknownKey     = errors.New("no key of the issuer has this kid")
	errUnsupportedAlg = errors.New("the algorithm is not RS256")
	errBadSignature   = errors.New("the signature does not match")
	errMalformed      = errors.New("the token is not a signed JWT")
)

// keySet holds the usable signing keys by kid.
type keySet map[string]*rsa.PublicKey

// parseKeySet skips a key it cannot use, so a new kind of key does not break the others.
func parseKeySet(body []byte) (keySet, error) {
	document, _ := decodeObject(body)
	list, ok := document["keys"].([]any)
	if !ok {
		return nil, newError(ErrUnexpectedResponse, "the key set is not valid")
	}
	keys := keySet{}
	for _, item := range list {
		entry, _ := item.(map[string]any)
		kid, _ := entry["kid"].(string)
		key := parseRSAKey(entry)
		if _, taken := keys[kid]; kid == "" || key == nil || taken {
			continue
		}
		keys[kid] = key
	}
	return keys, nil
}

func parseRSAKey(entry map[string]any) *rsa.PublicKey {
	if entry["kty"] != "RSA" {
		return nil
	}
	if alg, present := entry["alg"]; present && alg != "RS256" {
		return nil
	}
	if use, present := entry["use"]; present && use != "sig" {
		return nil
	}
	n, okN := base64Number(entry["n"])
	e, okE := base64Number(entry["e"])
	if !okN || !okE || n.BitLen() < minKeyBits || e.BitLen() > 31 || e.Int64() < 3 || e.Bit(0) == 0 {
		return nil
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}
}

func base64Number(value any) (*big.Int, bool) {
	text, ok := value.(string)
	if !ok || text == "" {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return nil, false
	}
	return new(big.Int).SetBytes(raw), true
}

// keyCache follows contract/auth/core/jwks-cache.md. One fetch runs at a time,
// and no lock is held while it runs.
type keyCache struct {
	fetch func(context.Context) (keySet, error)
	ttl   time.Duration
	now   func() time.Time

	mu        sync.Mutex
	keys      keySet
	fetchedAt time.Time
	missing   map[string]struct{}
	call      *flight[keySet]
}

// find returns the key named kid, or errUnknownKey.
func (c *keyCache) find(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" || len(kid) > maxKeyIDLength {
		return nil, errUnknownKey
	}
	for joinedBefore := false; ; joinedBefore = true {
		c.mu.Lock()
		if c.fresh() {
			if key := c.keys[kid]; key != nil {
				c.mu.Unlock()
				return key, nil
			}
			if _, gone := c.missing[kid]; gone {
				c.mu.Unlock()
				return nil, errUnknownKey
			}
		}
		call, started := c.call, false
		if call == nil {
			call, started = c.start(ctx, kid), true
		}
		c.mu.Unlock()

		keys, err := call.wait(ctx)
		if err != nil {
			return nil, err
		}
		if key := keys[kid]; key != nil {
			return key, nil
		}
		// A fetch that was already running can be older than the key, so its answer does not settle it.
		if started || joinedBefore {
			c.mu.Lock()
			c.remember(kid)
			c.mu.Unlock()
			return nil, errUnknownKey
		}
	}
}

// warm makes sure the keys are here before a request that can be sent only once.
func (c *keyCache) warm(ctx context.Context) error {
	c.mu.Lock()
	if c.fresh() {
		c.mu.Unlock()
		return nil
	}
	call := c.call
	if call == nil {
		call = c.start(ctx, "")
	}
	c.mu.Unlock()
	_, err := call.wait(ctx)
	return err
}

func (c *keyCache) fresh() bool {
	return c.keys != nil && c.now().Before(c.fetchedAt.Add(c.ttl))
}

// start needs c.mu. A kid that the new set lacks is remembered before anyone sees the result.
func (c *keyCache) start(ctx context.Context, kid string) *flight[keySet] {
	startedAt := c.now()
	c.call = startFlight(ctx, c.fetch, func(keys keySet, err error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.call = nil
		if err != nil {
			return
		}
		expired := !c.fresh()
		c.keys, c.fetchedAt = keys, startedAt
		if expired {
			c.missing = nil
		}
		for known := range keys {
			delete(c.missing, known)
		}
		if kid != "" {
			c.remember(kid)
		}
	})
	return c.call
}

// remember needs c.mu.
func (c *keyCache) remember(kid string) {
	if c.keys[kid] != nil || len(c.missing) >= maxMissingKeys {
		return
	}
	if c.missing == nil {
		c.missing = map[string]struct{}{}
	}
	c.missing[kid] = struct{}{}
}

// signedToken is a token whose signature is good. Nothing in its claims is checked yet.
type signedToken struct {
	header map[string]any
	claims map[string]any
}

// verifySignature follows contract/auth/core/jwt-verify.md. An error that is not
// one of the four outcomes means the keys could not be read.
func verifySignature(ctx context.Context, token string, find func(context.Context, string) (*rsa.PublicKey, error)) (signedToken, error) {
	// The claim checks of the library differ from the contract in order, leeway and `aud` lists.
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithoutClaimsValidation(),
		jwt.WithStrictDecoding(),
	)
	claims := jwt.MapClaims{}
	var keyErr error
	parsed, err := parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		if _, present := t.Header[jwt.HeaderCritical]; present {
			keyErr = errMalformed
			return nil, keyErr
		}
		kid, _ := t.Header[jwt.HeaderKeyID].(string)
		var key *rsa.PublicKey
		key, keyErr = find(ctx, kid)
		if keyErr != nil {
			return nil, keyErr
		}
		return key, nil
	})
	switch {
	case keyErr != nil:
		return signedToken{}, keyErr
	case err == nil:
		return signedToken{header: parsed.Header, claims: claims}, nil
	case errors.Is(err, jwt.ErrTokenMalformed):
		return signedToken{}, errMalformed
	case parsed == nil || parsed.Method != jwt.SigningMethod(jwt.SigningMethodRS256):
		return signedToken{}, errUnsupportedAlg
	default:
		return signedToken{}, errBadSignature
	}
}

// signatureRejected tells a token that failed from keys that could not be read.
func signatureRejected(err error) bool {
	return errors.Is(err, errUnknownKey) || errors.Is(err, errUnsupportedAlg) ||
		errors.Is(err, errBadSignature) || errors.Is(err, errMalformed)
}
