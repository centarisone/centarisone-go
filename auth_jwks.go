package centarisone

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const (
	keysTTL = 5 * time.Minute
	// unknownKeyPause is the least time from the end of a fetch for a kid the set
	// lacks to the start of the next.
	unknownKeyPause = 10 * time.Second
	// unknownKeyWait is the age at which nobody waits for a fetch any more while the
	// set is fresh, so that made-up kids cannot hold every worker of an API when the
	// endpoint hangs.
	unknownKeyWait = 2 * time.Second
	// failurePause is how long a failed fetch answers for the next lookups.
	failurePause = time.Second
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

// parseKeySet skips a key it cannot use, so a new kind of key does not break the
// others. It returns false when no key is left.
func parseKeySet(body []byte) (keySet, bool) {
	document, _ := decodeObject(body)
	list, _ := document["keys"].([]any)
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
	return keys, len(keys) > 0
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
	startedAt time.Time
	// unknownAt is when the last fetch for a kid that the set lacks ended.
	unknownAt time.Time
	failure   error
	failedAt  time.Time
}

// find returns the key named kid, or errUnknownKey. Anyone can choose the kid, so
// what an unknown one can cause is limited.
func (c *keyCache) find(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" || len(kid) > maxKeyIDLength {
		return nil, errUnknownKey
	}
	c.mu.Lock()
	fresh := c.fresh()
	if key := c.keys[kid]; fresh && key != nil {
		c.mu.Unlock()
		return key, nil
	}
	if _, gone := c.missing[kid]; fresh && gone {
		c.mu.Unlock()
		return nil, errUnknownKey
	}
	if err := c.recentFailure(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if c.call == nil {
		if fresh && c.paused() {
			err := c.failure
			c.mu.Unlock()
			if err == nil {
				err = errUnknownKey
			}
			return nil, err
		}
		c.start(ctx, kid)
	}
	call, left := c.call, c.startedAt.Add(unknownKeyWait).Sub(c.now())
	c.mu.Unlock()

	// The answer of a running fetch counts for everyone who waited, also when it lacks the kid.
	waiting := ctx
	if fresh {
		var stop context.CancelFunc
		waiting, stop = context.WithTimeout(ctx, left)
		defer stop()
	}
	keys, err := call.wait(waiting)
	if err != nil {
		if waiting.Err() != nil && ctx.Err() == nil {
			return nil, newError(ErrUnavailable, "the keys of the issuer did not arrive in time")
		}
		return nil, err
	}
	if key := keys[kid]; key != nil {
		return key, nil
	}
	return nil, errUnknownKey
}

// findOwn is find for a token that just came from the token endpoint. Nobody else
// chose its kid, and the code or refresh token is used up, so the limits of find
// do not hold. When a fetch that began earlier lacks the kid, one more is made.
func (c *keyCache) findOwn(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" || len(kid) > maxKeyIDLength {
		return nil, errUnknownKey
	}
	for joined := false; ; joined = true {
		c.mu.Lock()
		if key := c.keys[kid]; key != nil && c.fresh() {
			c.mu.Unlock()
			return key, nil
		}
		if err := c.recentFailure(); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		last := joined || c.call == nil
		if c.call == nil {
			c.start(ctx, kid)
		}
		call := c.call
		c.mu.Unlock()

		keys, err := call.wait(ctx)
		if err != nil {
			return nil, err
		}
		if key := keys[kid]; key != nil {
			return key, nil
		}
		if last {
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
	if err := c.recentFailure(); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.call == nil {
		c.start(ctx, "")
	}
	call := c.call
	c.mu.Unlock()
	_, err := call.wait(ctx)
	return err
}

// fresh, recentFailure, paused, start and remember need c.mu.
func (c *keyCache) fresh() bool {
	return c.keys != nil && c.now().Before(c.fetchedAt.Add(c.ttl))
}

func (c *keyCache) recentFailure() error {
	if c.failure != nil && c.now().Before(c.failedAt.Add(failurePause)) {
		return c.failure
	}
	return nil
}

func (c *keyCache) paused() bool {
	return !c.unknownAt.IsZero() && c.now().Before(c.unknownAt.Add(unknownKeyPause))
}

// start fetches the keys. A kid that the new set lacks is remembered before
// anyone sees the result.
func (c *keyCache) start(ctx context.Context, kid string) {
	startedAt, forUnknown := c.now(), c.fresh()
	c.startedAt = startedAt
	c.call = startFlight(ctx, c.fetch, func(keys keySet, err error) (keySet, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.call = nil
		c.failure, c.failedAt = err, c.now()
		if forUnknown {
			c.unknownAt = c.now()
		}
		if err != nil {
			return nil, err
		}
		if !c.fresh() {
			c.missing = nil
		}
		c.keys, c.fetchedAt = keys, startedAt
		for known := range keys {
			delete(c.missing, known)
		}
		c.remember(kid)
		return keys, nil
	})
}

func (c *keyCache) remember(kid string) {
	if kid == "" || c.keys[kid] != nil || len(c.missing) >= maxMissingKeys {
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
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 {
		return signedToken{}, errMalformed
	}
	header, okHeader := decodePart(parts[0])
	claims, okClaims := decodePart(parts[1])
	signature, err := partDecoder.DecodeSegment(parts[2])
	if _, critical := header[jwt.HeaderCritical]; !okHeader || !okClaims || err != nil || critical {
		return signedToken{}, errMalformed
	}
	if header[jwt.HeaderAlgorithm] != jwt.SigningMethodRS256.Alg() {
		return signedToken{}, errUnsupportedAlg
	}
	kid, _ := header[jwt.HeaderKeyID].(string)
	key, err := find(ctx, kid)
	if err != nil {
		return signedToken{}, err
	}
	if jwt.SigningMethodRS256.Verify(parts[0]+"."+parts[1], signature, key) != nil {
		return signedToken{}, errBadSignature
	}
	return signedToken{header: header, claims: claims}, nil
}

// partDecoder refuses padding, line breaks and loose bits at the end. The parser
// around it is not used: it reads less strictly than the contract, and its claim
// checks differ in order, leeway and `aud` lists.
var partDecoder = jwt.NewParser(jwt.WithStrictDecoding())

func decodePart(part string) (map[string]any, bool) {
	raw, err := partDecoder.DecodeSegment(part)
	if err != nil || !utf8.Valid(raw) {
		return nil, false
	}
	return decodeObject(raw)
}

// signatureRejected tells a token that failed from keys that could not be read.
func signatureRejected(err error) bool {
	return errors.Is(err, errUnknownKey) || errors.Is(err, errUnsupportedAlg) ||
		errors.Is(err, errBadSignature) || errors.Is(err, errMalformed)
}
