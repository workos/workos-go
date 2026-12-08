// @oagen-ignore-file

package workos

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	sessionVerificationTimeout = 5 * time.Second
	sessionJWTLeeway           = 60 * time.Second
	jwksCacheTTL               = 5 * time.Minute
	jwksRefreshCooldown        = 30 * time.Second
	jwksCacheLimit             = 128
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

// sessionSigningKey is one public key of a key set, with the alg member of
// its JWK.
type sessionSigningKey struct {
	// key is an *rsa.PublicKey, an *ecdsa.PublicKey or an ed25519.PublicKey.
	// It is never a symmetric key.
	key crypto.PublicKey
	alg sessionJWKMember
}

// sessionSigningKeys holds the public keys that a key set publishes with one
// key ID. Keys of different types can share a key ID (RFC 7517 section 4.5).
//
// The SDK source code has no list of signature algorithms for the access
// token. The alg header member of the token selects a signing method from
// sessionSigningMethods. A key can verify the token only if it fits that
// method.
type sessionSigningKeys struct {
	keys []sessionSigningKey
}

// keyFor counts the keys that fit a token. alg is the alg header member of
// the token, and method is the signing method that sessionSigningMethods has
// for alg. A key fits if two conditions are true. Its type is the key type of
// the method. Its JWK has no alg member, or has an alg member that is equal to
// alg.
//
// If count is 1, key is the key for the token. If count is larger, the key ID
// is ambiguous for alg, and the caller must use none of the keys.
func (k *sessionSigningKeys) keyFor(method jwt.SigningMethod, alg string) (key crypto.PublicKey, count int) {
	for _, candidate := range k.keys {
		// The library does not know the alg member of a JWK. Thus the SDK
		// compares it with the alg of the token. The comparison is exact.
		if absentOr(candidate.alg, alg) && sessionKeyFits(method, candidate.key) {
			key, count = candidate.key, count+1
		}
	}
	return key, count
}

// sessionKeyFits reports whether key has the key type of method. It uses the
// method types of the JWT library, and no algorithm name. No key fits a MAC
// method or the method for unsigned tokens.
func sessionKeyFits(method jwt.SigningMethod, key crypto.PublicKey) bool {
	switch method := method.(type) {
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		_, ok := key.(*rsa.PublicKey)
		return ok
	case *jwt.SigningMethodECDSA:
		// The library does not compare the curve of the key with the curve
		// of the method. Without this comparison, a P-256 key can verify a
		// token whose method is for the P-384 curve.
		ec, ok := key.(*ecdsa.PublicKey)
		return ok && ec.Curve.Params().BitSize == method.CurveBits
	case *jwt.SigningMethodEd25519:
		_, ok := key.(ed25519.PublicKey)
		return ok
	}
	// A package can put a method of a different type into the method list of
	// the library before Go initializes this package. Then
	// sessionSigningMethods has that method. The SDK cannot read the key type
	// or the curve of such a method. Thus no key fits it.
	return false
}

// sessionSigningMethods is a copy of the method list of the JWT library. The
// library has one method list for the process, and jwt.RegisterSigningMethod
// changes that list. Go makes the copy one time, when it initializes this
// package. After that time, the SDK only reads the copy.
//
// The SDK selects the key with a method of the copy, and the library verifies
// the signature with that method. Thus the SDK does not use a method that a
// package puts into the list of the library after that time. The library
// still reads its list for each token. It rejects the token if its list has
// no method for the alg header member at that time.
var sessionSigningMethods = copySessionSigningMethods()

// copySessionSigningMethods returns the methods that the method list of the
// JWT library has at the time of the call. The names come from
// jwt.GetAlgorithms, and not from a list of names in the SDK.
//
// For each name, that list has a function that a package gave to
// jwt.RegisterSigningMethod. A call of jwt.GetSigningMethod calls that
// function. Thus copySessionSigningMethods calls each function of the list
// one time.
//
// Such a function can panic. Go initializes this package when the program
// starts, and a panic at that time stops the program. Thus a deferred call of
// recover stops the panic. The result then has no method for that name.
func copySessionSigningMethods() map[string]jwt.SigningMethod {
	methods := make(map[string]jwt.SigningMethod)
	for _, alg := range jwt.GetAlgorithms() {
		func() {
			defer func() { _ = recover() }()
			methods[alg] = jwt.GetSigningMethod(alg)
		}()
	}
	return methods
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
// never an error. Examples are an entry that is not an object and a member
// with the wrong JSON type. Other examples are an unknown key type, curve or
// use, a symmetric key, and key material that is not valid. Thus an unknown
// key has no effect on tokens that other keys signed.
func (c *Client) fetchSessionJWKS(ctx context.Context) (map[string]*sessionSigningKeys, error) {
	var jwks sessionJWKSDocument
	path := fmt.Sprintf("/sso/jwks/%s", url.PathEscape(c.clientID))
	if _, err := c.request(ctx, "GET", path, nil, nil, &jwks, []RequestOption{WithRequestMaxRetries(0)}); err != nil {
		return nil, err
	}
	keys := make(map[string]*sessionSigningKeys)
	for _, raw := range jwks.Keys {
		var jwk sessionJWK
		if err := json.Unmarshal(raw, &jwk); err != nil || jwk.Kid == "" || !absentOr(jwk.Use, "sig") {
			continue
		}
		// The key type selects the function that reads the key. An entry with
		// a different key type gives no key. An oct entry is such an entry.
		var key crypto.PublicKey
		switch jwk.Kty {
		case "RSA":
			key = rsaPublicKey(raw)
		case "EC":
			key = ecPublicKey(raw)
		case "OKP":
			key = ed25519PublicKey(raw)
		}
		if key == nil {
			continue
		}
		entry := keys[jwk.Kid]
		if entry == nil {
			entry = &sessionSigningKeys{}
			keys[jwk.Kid] = entry
		}
		entry.keys = append(entry.keys, sessionSigningKey{key: key, alg: jwk.Alg})
	}
	// The algorithms come from sessionSigningMethods, and not from a list of
	// names in the SDK source code. An algorithm can use a key ID if exactly
	// one key of that ID fits the algorithm. A key ID that no algorithm can use
	// is an unknown key ID. Examples are a key whose alg member does not fit
	// its key type, and two keys of one type with no alg member.
	//
	// If two or more keys fit one algorithm, a token with that algorithm and
	// that key ID is not valid. The key set stays usable for each other token.
	// One exception is older than these rules, and its result must not change.
	// The SDK does not trust a key set in which two RSA keys with one key ID
	// fit an RSASSA-PKCS1-v1_5 method with SHA-256.
	for kid, entry := range keys {
		usable := false
		for alg, method := range sessionSigningMethods {
			_, count := entry.keyFor(method, alg)
			if pkcs1, ok := method.(*jwt.SigningMethodRSA); ok && pkcs1.Hash == crypto.SHA256 && count > 1 {
				return nil, errors.New("workos: duplicate JWT signing key ID")
			}
			usable = usable || count == 1
		}
		if !usable {
			delete(keys, kid)
		}
	}
	return keys, nil
}

// sessionJWK holds the members that a JSON Web Key of each key type can have.
// Alg and Use are optional members.
//
// The verifier reads the key material apart from these members. It reads only
// the members of the applicable key type. These are n and e for an RSA key,
// crv, x and y for an EC key, and crv and x for an OKP key. A key can have
// other members, and the verifier ignores them (RFC 7517 section 4). It never
// reads a private member.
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

// rsaPublicKey returns the public key of an RSA JWK as an *rsa.PublicKey, or
// nil if the key is not usable.
func rsaPublicKey(raw json.RawMessage) crypto.PublicKey {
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

// ecPublicKey returns the public key of an EC JWK on the P-256, P-384 or P-521
// curve as an *ecdsa.PublicKey. It returns nil if the key is on a different
// curve or is not usable.
func ecPublicKey(raw json.RawMessage) crypto.PublicKey {
	var jwk struct {
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil
	}
	var curve elliptic.Curve
	var check ecdh.Curve
	switch jwk.Crv {
	case "P-256":
		curve, check = elliptic.P256(), ecdh.P256()
	case "P-384":
		curve, check = elliptic.P384(), ecdh.P384()
	case "P-521":
		curve, check = elliptic.P521(), ecdh.P521()
	default:
		return nil
	}
	// Each coordinate must have the full size of a field element of the curve
	// (RFC 7518 sections 6.2.1.2 and 6.2.1.3).
	size := (curve.Params().BitSize + 7) / 8
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != size {
		return nil
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(y) != size {
		return nil
	}
	// The byte 4 starts an uncompressed point. crypto/ecdh rejects a coordinate
	// that is out of range and a point that is not on the curve.
	point := make([]byte, 0, 1+2*size)
	point = append(append(append(point, 4), x...), y...)
	if _, err := check.NewPublicKey(point); err != nil {
		return nil
	}
	// The module supports Go 1.24, which does not have
	// ecdsa.ParseUncompressedPublicKey.
	return &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
}

// ed25519PublicKey returns the public key of an OKP JWK on the Ed25519 curve
// as an ed25519.PublicKey. It returns nil if the key is on a different curve
// or is not usable.
func ed25519PublicKey(raw json.RawMessage) crypto.PublicKey {
	var jwk struct {
		Crv string `json:"crv"`
		X   string `json:"x"`
	}
	if err := json.Unmarshal(raw, &jwk); err != nil || jwk.Crv != "Ed25519" {
		return nil
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(x)
}

// sessionTokenClaims is the payload of an access token. The JWT library reads
// the payload into this type.
type sessionTokenClaims struct {
	JWTClaims
	Issuer     string          `json:"iss"`
	Audience   json.RawMessage `json:"aud"`
	NotBefore  int64           `json:"nbf"`
	Expiration *int64          `json:"exp"`
	AuthTime   *float64        `json:"auth_time"`
	SubProfile *string         `json:"sub_profile"`
	SubType    json.RawMessage `json:"sub_type"`
}

// The methods of jwt.Claims give no value. The parser has the option
// jwt.WithoutClaimsValidation and does not call them: verifyAccessToken does
// the claims checks.
func (*sessionTokenClaims) GetExpirationTime() (*jwt.NumericDate, error) { return nil, nil }
func (*sessionTokenClaims) GetIssuedAt() (*jwt.NumericDate, error)       { return nil, nil }
func (*sessionTokenClaims) GetNotBefore() (*jwt.NumericDate, error)      { return nil, nil }
func (*sessionTokenClaims) GetIssuer() (string, error)                   { return "", nil }
func (*sessionTokenClaims) GetSubject() (string, error)                  { return "", nil }
func (*sessionTokenClaims) GetAudience() (jwt.ClaimStrings, error)       { return nil, nil }

// verifyAccessToken verifies the signature and identity claims before returning
// any authorization claims. Expiration is handled by Authenticate so verified,
// expired tokens can still be used to refresh and log out. When fetch is false
// only an already-cached signing key is used, so verification never performs
// I/O or waits on another caller's JWKS request.
func (s *Session) verifyAccessToken(ctx context.Context, token string, fetch bool) (*JWTClaims, error) {
	if s.client == nil || s.client.clientID == "" {
		return nil, errors.New("workos: a client configured with WithClientID is required for session authentication")
	}
	// The JWT library reads the token. It rejects the token if its method list
	// has no method for the alg header member. Then it calls the key function.
	// The SDK gives the library no list of algorithm names.
	//
	// The key function gives the library the signing method that
	// sessionSigningMethods has for the alg header member. It also gives it
	// the key that the JWKS has for the key ID of the token, and no other key.
	// The library verifies the signature with that method and that key. Thus
	// the token cannot supply a key: the jwk, jku, x5u and x5c header members
	// have no effect.
	var payload sessionTokenClaims
	var keyErr error
	_, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseWithClaims(token, &payload, func(parsed *jwt.Token) (any, error) {
		var key crypto.PublicKey
		key, keyErr = s.sessionKey(ctx, parsed, fetch)
		return key, keyErr
	})
	if keyErr != nil {
		// The library puts its own text before an error of the key function.
		// Return the error of the SDK, so that the text of an error that
		// matches ErrSigningKeyUnavailable stays the same.
		return nil, keyErr
	}
	if err != nil {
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

// sessionKey is the key function of the JWT library. It returns the public
// key for parsed, a token whose signature the library did not verify yet. The
// result is a public key of an asymmetric type or an error. It is never a
// symmetric key, thus a MAC token and an unsigned token cannot verify.
//
// If sessionKey returns a key, it also sets the Method member of parsed to
// the method that sessionSigningMethods has for the alg of the token.
func (s *Session) sessionKey(ctx context.Context, parsed *jwt.Token, fetch bool) (crypto.PublicKey, error) {
	alg, _ := parsed.Header["alg"].(string)
	kid, _ := parsed.Header["kid"].(string)
	// The library does not read the crit header member. The SDK knows no
	// extension, thus a token with this member is not valid (RFC 7515
	// section 4.1.11).
	_, crit := parsed.Header["crit"]
	// The method comes from the copy, and not from parsed.Method. The copy has
	// no method for a name that a package added to the list of the library
	// after Go initialized this package. It also has no method for a name
	// whose function panicked at that time. No key fits a MAC method or the
	// method for unsigned tokens. Reject each such token here, before a JWKS
	// request.
	method := sessionSigningMethods[alg]
	_, mac := method.(*jwt.SigningMethodHMAC)
	if method == nil || mac || method == jwt.SigningMethodNone || kid == "" || crit {
		return nil, errors.New("workos: unsupported JWT header")
	}
	var keys *sessionSigningKeys
	var err error
	if fetch {
		ctx, cancel := context.WithTimeout(ctx, sessionVerificationTimeout)
		defer cancel()
		keys, err = s.client.sessionVerificationKey(ctx, kid)
	} else {
		keys, err = s.client.cachedSessionVerificationKey(kid)
	}
	if err != nil {
		return nil, err
	}
	// The key ID selects the keys. Exactly one of them must fit the signing
	// method and the alg of the token.
	key, count := keys.keyFor(method, alg)
	if count != 1 {
		return nil, errors.New("workos: JWT algorithm does not match its signing key")
	}
	// The library reads parsed.Method after this function returns, and it
	// calls the Verify function of that method. Thus set parsed.Method to the
	// method of the copy.
	parsed.Method = method
	return key, nil
}
