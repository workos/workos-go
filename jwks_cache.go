// @oagen-ignore-file

package workos

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	sessionVerificationTimeout = 5 * time.Second
	sessionJWTLeeway           = 60 * time.Second
	jwksCacheTTL               = 5 * time.Minute
	jwksRefreshCooldown        = 30 * time.Second
	jwksCacheLimit             = 128
)

// sessionAlgRS256 and sessionAlgES256 are the allow-list of signature
// algorithms for access tokens. The list is fixed. It does not come from the
// token header, from the JWKS or from the caller. The verifier rejects HS256,
// none and every other algorithm.
const (
	sessionAlgRS256 = "RS256" // RSASSA-PKCS1-v1_5 with SHA-256, for RSA keys only
	sessionAlgES256 = "ES256" // ECDSA with P-256 and SHA-256, for EC P-256 keys only
)

// sessionAlgorithmAllowed reports whether alg is in the allow-list. The
// comparison is exact: "rs256" is not in the list.
func sessionAlgorithmAllowed(alg string) bool {
	return alg == sessionAlgRS256 || alg == sessionAlgES256
}

// A P-256 coordinate has 32 bytes. An ES256 signature in a JWS is R then S,
// each a 32-byte big-endian integer (RFC 7518 section 3.4). It is not a DER
// sequence.
const (
	p256CoordinateSize = 32
	es256SignatureSize = 2 * p256CoordinateSize
)

// ErrSigningKeyUnavailable reports that a session's access token could not be
// verified because its signing key could not be obtained: the JWKS request
// failed, timed out or was canceled, returned a key set that cannot be
// trusted, or an earlier failed request is still within its retry cooldown.
// It says nothing about the token itself.
//
// A key set that was fetched and decoded is a verdict on the token, whatever
// it contains: a kid missing from it, or a key in it that is unusable, is an
// invalid token rather than an unavailable key.
var ErrSigningKeyUnavailable = errors.New("workos: JWT signing key unavailable")

// sessionSigningKeys holds the usable public keys that a key set publishes
// with one key ID. It has at most one key for each algorithm in the
// allow-list. The key type selects the algorithm, and the token does not: an
// RSA key verifies RS256 only and a P-256 key verifies ES256 only. Keys of
// different types can share a key ID (RFC 7517 section 4.5), so each type has
// its own field.
type sessionSigningKeys struct {
	rs256 *rsa.PublicKey
	es256 *ecdsa.PublicKey
}

// verify checks the JWS signature of signingInput (header "." payload) with
// the key for alg. It returns an error if alg is not in the allow-list or if
// the key ID has no key for alg.
func (k *sessionSigningKeys) verify(alg string, signingInput string, signature []byte) error {
	digest := sha256.Sum256([]byte(signingInput))
	switch alg {
	case sessionAlgRS256:
		if k.rs256 == nil {
			return errors.New("workos: JWT algorithm does not match its signing key")
		}
		return rsa.VerifyPKCS1v15(k.rs256, crypto.SHA256, digest[:], signature)
	case sessionAlgES256:
		if k.es256 == nil {
			return errors.New("workos: JWT algorithm does not match its signing key")
		}
		if len(signature) != es256SignatureSize {
			return errors.New("workos: invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(signature[:p256CoordinateSize])
		s := new(big.Int).SetBytes(signature[p256CoordinateSize:])
		// ecdsa.Verify returns false if r or s is zero, or is not less than the
		// order of the curve.
		if !ecdsa.Verify(k.es256, digest[:], r, s) {
			return errors.New("workos: invalid ES256 signature")
		}
		return nil
	default:
		return errors.New("workos: unsupported JWT algorithm")
	}
}

type cachedSessionJWKS struct {
	keys      map[string]*sessionSigningKeys
	fetchedAt time.Time
	attemptAt time.Time
	// lastErr is why the most recent fetch failed, so callers refused during
	// the cooldown still learn the cause. Nil after a successful fetch.
	lastErr error
	loading chan struct{}
}

// Key sets are shared by sessions using the same configured JWKS URL. Bound
// both their lifetime and their count; an unknown kid cannot trigger a fetch
// more than once per cooldown, including when the upstream is unavailable.
var sessionJWKSCache = struct {
	sync.RWMutex
	entries map[string]cachedSessionJWKS
}{entries: make(map[string]cachedSessionJWKS)}

// cachedSessionVerificationKey returns the fresh cached signing keys for kid
// without any I/O, so best-effort callers never wait on a JWKS request.
func (c *Client) cachedSessionVerificationKey(kid string) (*sessionSigningKeys, error) {
	sessionJWKSCache.RLock()
	defer sessionJWKSCache.RUnlock()
	entry := sessionJWKSCache.entries[c.JWKSURLFromClient()]
	if key := entry.keys[kid]; key != nil && time.Since(entry.fetchedAt) < jwksCacheTTL {
		return key, nil
	}
	return nil, errors.New("workos: JWT signing key is not cached")
}

func (c *Client) sessionVerificationKey(ctx context.Context, kid string) (*sessionSigningKeys, error) {
	cacheURL := c.JWKSURLFromClient()
	for {
		if err := ctx.Err(); err != nil {
			return nil, signingKeyUnavailable(err)
		}
		if key, err := c.cachedSessionVerificationKey(kid); err == nil {
			return key, nil
		}
		sessionJWKSCache.RLock()
		inflight := sessionJWKSCache.entries[cacheURL].loading
		sessionJWKSCache.RUnlock()
		if inflight != nil {
			select {
			case <-ctx.Done():
				return nil, signingKeyUnavailable(ctx.Err())
			case <-inflight:
				continue
			}
		}

		sessionJWKSCache.Lock()
		entry := sessionJWKSCache.entries[cacheURL]
		if entry.loading != nil || (time.Since(entry.fetchedAt) < jwksCacheTTL && entry.keys[kid] != nil) {
			sessionJWKSCache.Unlock()
			continue
		}
		if time.Since(entry.attemptAt) < jwksRefreshCooldown {
			sessionJWKSCache.Unlock()
			// A fetch that succeeded leaves fetchedAt at or after attemptAt: the
			// key set is current and does not hold this kid.
			if !entry.fetchedAt.Before(entry.attemptAt) {
				return nil, errors.New("workos: unknown JWT signing key")
			}
			cause := errors.New("retry cooldown after a failed fetch")
			if entry.lastErr != nil {
				cause = fmt.Errorf("retry cooldown after a failed fetch: %w", entry.lastErr)
			}
			return nil, signingKeyUnavailable(cause)
		}
		if _, exists := sessionJWKSCache.entries[cacheURL]; !exists && len(sessionJWKSCache.entries) >= jwksCacheLimit {
			// Evict the least recently attempted idle entry so an in-flight fetch's
			// result still reaches the callers waiting on it. Only when every entry
			// is in flight is the oldest of those evicted, keeping the cache bounded.
			var oldestURL, oldestIdleURL string
			var oldest, oldestIdle time.Time
			for entryURL, cached := range sessionJWKSCache.entries {
				if oldestURL == "" || cached.attemptAt.Before(oldest) {
					oldestURL, oldest = entryURL, cached.attemptAt
				}
				if cached.loading == nil && (oldestIdleURL == "" || cached.attemptAt.Before(oldestIdle)) {
					oldestIdleURL, oldestIdle = entryURL, cached.attemptAt
				}
			}
			if oldestIdleURL != "" {
				oldestURL = oldestIdleURL
			}
			delete(sessionJWKSCache.entries, oldestURL)
		}
		loading := make(chan struct{})
		entry.attemptAt, entry.loading = time.Now(), loading
		sessionJWKSCache.entries[cacheURL] = entry
		sessionJWKSCache.Unlock()

		// Never hold the global lock during I/O: an unavailable JWKS endpoint
		// must not block other clients or callers with shorter deadlines.
		keys, err := c.fetchSessionJWKS(ctx)
		sessionJWKSCache.Lock()
		if sessionJWKSCache.entries[cacheURL].loading == loading {
			entry.loading, entry.lastErr = nil, err
			if err == nil {
				entry.keys, entry.fetchedAt = keys, time.Now()
			} else if errors.Is(err, context.Canceled) {
				// The caller went away before upstream answered, which is no
				// verdict on upstream: let the next caller retry instead of
				// holding every caller in the cooldown. Judge the fetch error,
				// not the context, so an upstream failure that lands as the
				// caller leaves still starts the cooldown. A deadline keeps the
				// cooldown because it may be the verification timeout on a
				// slow upstream.
				entry.attemptAt = time.Time{}
			}
			sessionJWKSCache.entries[cacheURL] = entry
		}
		close(loading)
		sessionJWKSCache.Unlock()
		if err != nil {
			return nil, signingKeyUnavailable(err)
		}
		if keys[kid] == nil {
			return nil, errors.New("workos: unknown JWT signing key")
		}
		return keys[kid], nil
	}
}

func signingKeyUnavailable(cause error) error {
	if cause == nil {
		return ErrSigningKeyUnavailable
	}
	return fmt.Errorf("%w: %w", ErrSigningKeyUnavailable, cause)
}

// sessionJWKSDocument is the JSON document that the JWKS endpoint sends. Each
// key stays raw JSON, and the verifier decodes each key by itself.
type sessionJWKSDocument struct {
	Keys []json.RawMessage `json:"keys"`
}

// fetchSessionJWKS gets the key set and returns its usable keys by key ID. It
// reads the raw JSON, one entry at a time, and not the generated JWKSResponse
// model: that model describes RSA keys only.
//
// It skips each entry that the SDK cannot read or cannot use. Such an entry is
// never an error. Examples are an entry that is not an object, a member with
// the wrong JSON type, an unknown key type, curve, algorithm or use, and key
// material that is not valid. Thus an unknown key has no effect on tokens that
// other keys signed.
func (c *Client) fetchSessionJWKS(ctx context.Context) (map[string]*sessionSigningKeys, error) {
	var jwks sessionJWKSDocument
	path := fmt.Sprintf("/sso/jwks/%s", url.PathEscape(c.clientID))
	if _, err := c.request(ctx, "GET", path, nil, nil, &jwks, []RequestOption{WithRequestMaxRetries(0)}); err != nil {
		return nil, err
	}
	// Two usable RSA keys with one key ID are ambiguous. The SDK does not trust
	// such a key set.
	errDuplicate := errors.New("workos: duplicate JWT signing key ID")
	keys := make(map[string]*sessionSigningKeys)
	// Two usable P-256 keys with one key ID are ambiguous too. The verifier
	// uses neither key, thus an ES256 token that names the key ID is not valid.
	// The key set stays usable: a P-256 key must not change the result for a
	// token that a different key signed.
	ambiguousES256 := make(map[string]bool)
	for _, raw := range jwks.Keys {
		var jwk sessionJWK
		if err := json.Unmarshal(raw, &jwk); err != nil || jwk.Kid == "" || !absentOr(jwk.Use, "sig") {
			continue
		}
		entry := keys[jwk.Kid]
		if entry == nil {
			entry = &sessionSigningKeys{}
		}
		// The key type and the curve select the algorithm. If the key has an
		// alg member, it must name that algorithm.
		switch {
		case jwk.Kty == "RSA" && absentOr(jwk.Alg, sessionAlgRS256):
			key := rsaPublicKey(raw)
			if key == nil {
				continue
			}
			if entry.rs256 != nil {
				return nil, errDuplicate
			}
			entry.rs256 = key
		case jwk.Kty == "EC" && absentOr(jwk.Alg, sessionAlgES256):
			key := p256PublicKey(raw)
			if key == nil {
				continue
			}
			if entry.es256 != nil {
				// Keep the first key until the loop ends. Thus a third key with
				// this key ID is ambiguous too.
				ambiguousES256[jwk.Kid] = true
				continue
			}
			entry.es256 = key
		default:
			continue
		}
		keys[jwk.Kid] = entry
	}
	for kid := range ambiguousES256 {
		entry := keys[kid]
		entry.es256 = nil
		if entry.rs256 == nil {
			delete(keys, kid)
		}
	}
	return keys, nil
}

// sessionJWK holds the members that a JSON Web Key of each key type can have.
// Alg and Use are optional members.
//
// The verifier reads the key material apart from these members, and only the
// members of the applicable key type: n and e for an RSA key, and crv, x and y
// for an EC key. A key can have other members, and the verifier ignores them
// (RFC 7517 section 4).
type sessionJWK struct {
	Kty string           `json:"kty"`
	Kid string           `json:"kid"`
	Alg sessionJWKMember `json:"alg"`
	Use sessionJWKMember `json:"use"`
}

// sessionJWKMember is an optional JWK member whose value must be a JSON
// string. The zero value shows that the key does not have the member.
type sessionJWKMember struct {
	present bool
	value   string
}

// UnmarshalJSON reads one occurrence of the member. The JSON decoder calls it
// for each occurrence, and also for null. A value that is not a string is an
// error, and null is not a string. Thus the verifier skips a key in which one
// occurrence is not a string.
func (m *sessionJWKMember) UnmarshalJSON(data []byte) error {
	// A pointer shows the difference between null and a string.
	var value *string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if value == nil {
		return errors.New("workos: JWK member is not a string")
	}
	m.present, m.value = true, *value
	return nil
}

// absentOr reports whether an optional JWK member is absent or has exactly the
// value want. An empty string is a value: it is not the same as no member.
func absentOr(member sessionJWKMember, want string) bool {
	return !member.present || member.value == want
}

// rsaPublicKey returns the public key of an RSA JWK, or nil if the key is not
// usable.
func rsaPublicKey(raw json.RawMessage) *rsa.PublicKey {
	var jwk struct {
		N string `json:"n"`
		E string `json:"e"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil
	}
	n, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil || len(n) == 0 {
		return nil
	}
	e, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil || len(e) == 0 || len(e) > 4 {
		return nil
	}
	exponent := new(big.Int).SetBytes(e).Int64()
	modulus := new(big.Int).SetBytes(n)
	if exponent < 3 || exponent > 1<<31-1 || exponent%2 == 0 || modulus.BitLen() < 2048 {
		return nil
	}
	return &rsa.PublicKey{N: modulus, E: int(exponent)}
}

// p256PublicKey returns the public key of an EC JWK on the P-256 curve, or nil
// if the key is on a different curve or is not usable.
func p256PublicKey(raw json.RawMessage) *ecdsa.PublicKey {
	var jwk struct {
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil || jwk.Crv != "P-256" {
		return nil
	}
	// Each coordinate must have the full size of a P-256 field element
	// (RFC 7518 sections 6.2.1.2 and 6.2.1.3).
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != p256CoordinateSize {
		return nil
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(y) != p256CoordinateSize {
		return nil
	}
	// The byte 4 starts an uncompressed point. crypto/ecdh rejects a coordinate
	// that is out of range and a point that is not on the curve.
	point := make([]byte, 0, 1+2*p256CoordinateSize)
	point = append(append(append(point, 4), x...), y...)
	if _, err := ecdh.P256().NewPublicKey(point); err != nil {
		return nil
	}
	// The module supports Go 1.23, which does not have
	// ecdsa.ParseUncompressedPublicKey.
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
}

// verifyAccessToken verifies the signature and identity claims before returning
// any authorization claims. Expiration is handled by Authenticate so verified,
// expired tokens can still be used to refresh and log out. When fetch is false
// only an already-cached signing key is used, so verification never performs
// I/O or waits on another caller's JWKS request.
func (s *Session) verifyAccessToken(ctx context.Context, token string, fetch bool) (*JWTClaims, error) {
	if s.client == nil || s.client.clientID == "" {
		return nil, errors.New("workos: a client configured with WithClientID is required for session authentication")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("workos: invalid JWT format")
	}
	var header struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(decoded, &header); err != nil {
		return nil, err
	}
	if !sessionAlgorithmAllowed(header.Alg) || header.Kid == "" || len(header.Crit) != 0 {
		return nil, errors.New("workos: unsupported JWT header")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	var keys *sessionSigningKeys
	if fetch {
		ctx, cancel := context.WithTimeout(ctx, sessionVerificationTimeout)
		defer cancel()
		keys, err = s.client.sessionVerificationKey(ctx, header.Kid)
	} else {
		keys, err = s.client.cachedSessionVerificationKey(header.Kid)
	}
	if err != nil {
		return nil, err
	}
	// The key ID selects the keys and the key type selects the algorithm. The
	// algorithm in the header must agree with the key type.
	if err := keys.verify(header.Alg, parts[0]+"."+parts[1], signature); err != nil {
		return nil, err
	}
	decoded, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var payload struct {
		JWTClaims
		Issuer     string          `json:"iss"`
		Audience   json.RawMessage `json:"aud"`
		NotBefore  int64           `json:"nbf"`
		Expiration *int64          `json:"exp"`
		AuthTime   *float64        `json:"auth_time"`
		SubProfile *string         `json:"sub_profile"`
		SubType    json.RawMessage `json:"sub_type"`
	}
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil, err
	}
	// Other token types signed by the same environment key (agent and widget
	// tokens) must not authenticate a session cookie.
	if payload.SessionID == "" || payload.AuthTime == nil ||
		(payload.SubProfile != nil && *payload.SubProfile != "user") || len(payload.SubType) != 0 {
		return nil, errors.New("workos: JWT is not a user access token")
	}
	if strings.TrimRight(s.issuer, "/") == "" || strings.TrimRight(payload.Issuer, "/") != strings.TrimRight(s.issuer, "/") {
		return nil, errors.New("workos: invalid JWT issuer")
	}
	if payload.NotBefore > time.Now().Add(sessionJWTLeeway).Unix() {
		return nil, errors.New("workos: JWT is not yet valid")
	}
	// A token must have the exp claim. Expiration is nil if the token does not
	// have the claim, or if the claim is null.
	if payload.Expiration == nil {
		return nil, errors.New("workos: JWT has no exp claim")
	}
	// The JSON decoder writes the claim to Expiration and not to JWTClaims.Exp,
	// because the two fields have the same JSON name.
	payload.Exp = *payload.Expiration
	if len(payload.Audience) != 0 {
		var audience string
		var audiences []string
		if err := json.Unmarshal(payload.Audience, &audience); err == nil && audience != "" {
			audiences = []string{audience}
		} else if err := json.Unmarshal(payload.Audience, &audiences); err != nil {
			return nil, errors.New("workos: invalid JWT audience")
		}
		matched := false
		for _, aud := range audiences {
			matched = matched || aud == s.client.clientID
		}
		if !matched {
			return nil, errors.New("workos: invalid JWT audience")
		}
	}
	return &payload.JWTClaims, nil
}
