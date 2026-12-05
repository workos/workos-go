// @oagen-ignore-file

package workos

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// cacheTestKey is a JWK as the JWKS endpoint sends it. The tests do not use
// the generated JWKSResponse model, because the verifier does not read it.
type cacheTestKey struct {
	Kid string `json:"kid,omitempty"`
	Kty string `json:"kty,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type cacheTestKeySet struct {
	Keys []*cacheTestKey `json:"keys"`
}

func cacheTestJWK(t *testing.T, kid string) *cacheTestKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return &cacheTestKey{
		Kid: kid, Kty: "RSA", Alg: "RS256", Use: "sig",
		N: base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
	}
}

func cacheTestECJWK(t *testing.T, kid string) *cacheTestKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	public, err := key.PublicKey.ECDH()
	require.NoError(t, err)
	point := public.Bytes() // 0x04, then X and Y with 32 bytes each
	return &cacheTestKey{
		Kid: kid, Kty: "EC", Crv: "P-256", Alg: "ES256", Use: "sig",
		X: base64.RawURLEncoding.EncodeToString(point[1:33]),
		Y: base64.RawURLEncoding.EncodeToString(point[33:]),
	}
}

var uniqueCacheTestClients atomic.Int32

// uniqueCacheTestClientID returns a client ID that no other test uses. The
// JWKS cache key contains the client ID. Thus a client with this ID has its
// own cache entry, also when its test server gets the port of an earlier test
// server.
func uniqueCacheTestClientID() string {
	return fmt.Sprintf("cache-test-%d", uniqueCacheTestClients.Add(1))
}

// usableSessionKey reports whether exactly one key in keys fits a token with
// the algorithm alg.
func usableSessionKey(keys *sessionSigningKeys, alg string) bool {
	_, count := keys.keyFor(sessionSigningMethods[alg], alg)
	return count == 1
}

// SetSessionSigningMethod puts method into sessionSigningMethods for the
// algorithm alg. The cleanup of t puts the earlier state back. The tests of
// the package workos_test call this function, because they have no access to
// sessionSigningMethods.
//
// The SDK reads sessionSigningMethods without a lock. Thus a test that calls
// this function must not run in parallel with a different test.
func SetSessionSigningMethod(t *testing.T, alg string, method jwt.SigningMethod) {
	t.Helper()
	earlier, found := sessionSigningMethods[alg]
	sessionSigningMethods[alg] = method
	t.Cleanup(func() {
		if found {
			sessionSigningMethods[alg] = earlier
		} else {
			delete(sessionSigningMethods, alg)
		}
	})
}

// sessionSigningMethods has each method that the method list of the JWT
// library has, and no other method. The test compares the two lists in the
// two directions. A name that gives no method in the list of the library is
// not a difference. A different test can leave such a name in that list.
func TestSessionSigningMethodsCopy(t *testing.T) {
	require.NotEmpty(t, sessionSigningMethods)
	for alg, method := range sessionSigningMethods {
		require.Same(t, jwt.GetSigningMethod(alg), method, "algorithm %s", alg)
	}
	for _, alg := range jwt.GetAlgorithms() {
		if method := jwt.GetSigningMethod(alg); method != nil {
			require.Same(t, method, sessionSigningMethods[alg], "algorithm %s", alg)
		}
	}
}

// A package can give jwt.RegisterSigningMethod a function that panics.
// copySessionSigningMethods calls that function one time and does not panic.
// Its result has no method for the name of that function, and it has each
// method that sessionSigningMethods has.
func TestSessionSigningMethodsCopyWithPanic(t *testing.T) {
	// The JWT library does not have this name.
	const newName = "APPLICATION-3"
	calls := 0
	jwt.RegisterSigningMethod(newName, func() jwt.SigningMethod {
		calls++
		panic("the method is not ready")
	})
	// The library has no function that removes a name. Thus the new name
	// stays in its list, and it gives no method, as an unknown name does.
	t.Cleanup(func() { jwt.RegisterSigningMethod(newName, func() jwt.SigningMethod { return nil }) })

	var methods map[string]jwt.SigningMethod
	require.NotPanics(t, func() { methods = copySessionSigningMethods() })
	require.Equal(t, 1, calls)
	require.NotContains(t, methods, newName)
	for alg, method := range sessionSigningMethods {
		require.Same(t, method, methods[alg], "algorithm %s", alg)
	}
}

func ageSessionJWKS(client *Client, age time.Duration) {
	sessionJWKSCache.Lock()
	defer sessionJWKSCache.Unlock()
	entry := sessionJWKSCache.entries[client.JWKSURLFromClient()]
	entry.attemptAt = time.Now().Add(-age)
	entry.fetchedAt = time.Now().Add(-age)
	sessionJWKSCache.entries[client.JWKSURLFromClient()] = entry
}

func TestSessionJWKSRotationAndExpiry(t *testing.T) {
	first, rotated := cacheTestJWK(t, "first"), cacheTestJWK(t, "rotated")
	var rotation, unavailable atomic.Bool
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		key := first
		if rotation.Load() {
			key = rotated
		}
		_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: []*cacheTestKey{key}})
	}))
	defer server.Close()
	client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID("rotation"))
	ctx := context.Background()
	_, err := client.sessionVerificationKey(ctx, first.Kid)
	require.NoError(t, err)
	rotation.Store(true)
	_, err = client.sessionVerificationKey(ctx, rotated.Kid)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSigningKeyUnavailable, "a kid missing from a fresh key set is an invalid token")
	require.Equal(t, int32(1), requests.Load())
	ageSessionJWKS(client, jwksRefreshCooldown+time.Second)
	_, err = client.sessionVerificationKey(ctx, rotated.Kid)
	require.NoError(t, err)
	require.Equal(t, int32(2), requests.Load())
	_, err = client.sessionVerificationKey(ctx, first.Kid)
	require.Error(t, err, "removed key must not remain cached")
	ageSessionJWKS(client, jwksCacheTTL+time.Second)
	unavailable.Store(true)
	_, err = client.sessionVerificationKey(ctx, rotated.Kid)
	require.ErrorIs(t, err, ErrSigningKeyUnavailable, "expired cached keys must not bypass a failed fetch")
	_, err = client.sessionVerificationKey(ctx, rotated.Kid)
	require.ErrorIs(t, err, ErrSigningKeyUnavailable)
	var apiErr *APIError
	require.ErrorAs(t, err, &apiErr, "the cooldown must report why the last fetch failed")
	require.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
	require.Equal(t, int32(3), requests.Load(), "upstream errors must also respect cooldown")
}

func TestSessionJWKSCacheBoundAndClientIDIsolation(t *testing.T) {
	jwk := cacheTestJWK(t, "key")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: []*cacheTestKey{jwk}})
	}))
	defer server.Close()
	// The least recently attempted entry still has a fetch in flight: evicting
	// it would discard the result and make the callers waiting on it fetch again.
	inflightURL, inflight := "https://inflight.example/sso/jwks/client", make(chan struct{})
	// The cache has only this entry when the test starts. The other tests
	// leave entries in the cache. A full cache has no place for this entry:
	// the count is then one more than the limit.
	sessionJWKSCache.Lock()
	saved := sessionJWKSCache.entries
	sessionJWKSCache.entries = map[string]cachedSessionJWKS{
		inflightURL: {attemptAt: time.Now().Add(-time.Hour), loading: inflight},
	}
	sessionJWKSCache.Unlock()
	t.Cleanup(func() {
		sessionJWKSCache.Lock()
		sessionJWKSCache.entries = saved
		sessionJWKSCache.Unlock()
		close(inflight)
	})
	for i := 0; i < jwksCacheLimit+1; i++ {
		client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID(fmt.Sprintf("client_%d", i)))
		_, err := client.sessionVerificationKey(context.Background(), jwk.Kid)
		require.NoError(t, err)
	}
	require.Equal(t, int32(jwksCacheLimit+1), requests.Load(), "client IDs must have independent cache entries")
	sessionJWKSCache.RLock()
	count := len(sessionJWKSCache.entries)
	_, kept := sessionJWKSCache.entries[inflightURL]
	sessionJWKSCache.RUnlock()
	require.LessOrEqual(t, count, jwksCacheLimit)
	require.True(t, kept, "eviction must not drop an entry with a fetch in flight")
}

func TestSessionJWKSEvictionStaysBoundedWhenAllInflight(t *testing.T) {
	jwk := cacheTestJWK(t, "key")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: []*cacheTestKey{jwk}})
	}))
	defer server.Close()
	// Fill the cache with in-flight entries only; the oldest attempt is entry 0.
	inflight := make(chan struct{})
	sessionJWKSCache.Lock()
	saved := sessionJWKSCache.entries
	sessionJWKSCache.entries = make(map[string]cachedSessionJWKS)
	for i := 0; i < jwksCacheLimit; i++ {
		sessionJWKSCache.entries[fmt.Sprintf("https://inflight.example/%d", i)] = cachedSessionJWKS{
			attemptAt: time.Now().Add(time.Duration(i-jwksCacheLimit) * time.Second), loading: inflight,
		}
	}
	sessionJWKSCache.Unlock()
	t.Cleanup(func() {
		sessionJWKSCache.Lock()
		sessionJWKSCache.entries = saved
		sessionJWKSCache.Unlock()
		close(inflight)
	})
	client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID("bounded"))
	_, err := client.sessionVerificationKey(context.Background(), jwk.Kid)
	require.NoError(t, err)
	sessionJWKSCache.RLock()
	count := len(sessionJWKSCache.entries)
	_, oldestKept := sessionJWKSCache.entries["https://inflight.example/0"]
	_, newestKept := sessionJWKSCache.entries[fmt.Sprintf("https://inflight.example/%d", jwksCacheLimit-1)]
	sessionJWKSCache.RUnlock()
	require.Equal(t, jwksCacheLimit, count, "cache must stay bounded when every entry is in flight")
	require.False(t, oldestKept, "the oldest in-flight entry must be the one evicted")
	require.True(t, newestKept)
}

func TestSessionJWKSInflightWaitRespectsContext(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID("waiting"))
	done := make(chan struct{})
	defer func() {
		close(release)
		<-done
	}()
	go func() {
		defer close(done)
		_, _ = client.sessionVerificationKey(context.Background(), "key")
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := client.sessionVerificationKey(ctx, "key")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorIs(t, err, ErrSigningKeyUnavailable)
	// A different URL must not wait for the blocked network request either.
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer otherServer.Close()
	other := NewClient("sk_test", WithBaseURL(otherServer.URL), WithClientID("other"))
	otherCtx, otherCancel := context.WithTimeout(context.Background(), time.Second)
	defer otherCancel()
	_, err = other.sessionVerificationKey(otherCtx, "key")
	require.ErrorContains(t, err, "unknown JWT signing key")
}

// A caller that gives up on its own fetch has not learned anything about
// upstream, so the next caller must be allowed to try again at once.
func TestSessionJWKSCanceledFetchDoesNotStartCooldown(t *testing.T) {
	jwk := cacheTestJWK(t, "key")
	t.Run("cancellation", func(t *testing.T) {
		started := make(chan struct{})
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				close(started)
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: []*cacheTestKey{jwk}})
		}))
		defer server.Close()
		client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID("canceled"))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-started
			cancel()
		}()
		_, err := client.sessionVerificationKey(ctx, jwk.Kid)
		require.ErrorIs(t, err, context.Canceled)
		require.ErrorIs(t, err, ErrSigningKeyUnavailable)
		_, err = client.sessionVerificationKey(context.Background(), jwk.Kid)
		require.NoError(t, err, "a canceled fetch must not hold the next caller in the cooldown")
		require.Equal(t, int32(2), requests.Load())
	})
	t.Run("deadline", func(t *testing.T) {
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			<-r.Context().Done()
		}))
		defer server.Close()
		client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID("deadline"))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err := client.sessionVerificationKey(ctx, jwk.Kid)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, err, ErrSigningKeyUnavailable)
		_, err = client.sessionVerificationKey(context.Background(), jwk.Kid)
		require.ErrorIs(t, err, ErrSigningKeyUnavailable, "a deadline may mean a slow upstream, so the cooldown stays")
		require.ErrorIs(t, err, context.DeadlineExceeded, "the cooldown carries the failed fetch's cause")
		require.ErrorContains(t, err, "retry cooldown after a failed fetch")
		require.Equal(t, int32(1), requests.Load())
	})
}

func TestSessionJWKSRejectsInvalidKeyMetadata(t *testing.T) {
	valid := cacheTestJWK(t, "key")
	// A key set that was fetched but holds no usable key for the kid is an
	// invalid token. An ambiguous key set cannot be trusted at all, so the
	// token is not judged and callers may retry once it is corrected.
	for _, tc := range []struct {
		name        string
		mutate      func(*cacheTestKey)
		unavailable bool
	}{
		{"algorithm", func(k *cacheTestKey) { k.Alg = "HS256" }, false},
		{"key type", func(k *cacheTestKey) { k.Kty = "EC" }, false},
		{"key use", func(k *cacheTestKey) { k.Use = "enc" }, false},
		{"exponent", func(k *cacheTestKey) { k.E = "AA" }, false},
		{"weak modulus", func(k *cacheTestKey) { k.N = "AQAB" }, false},
		{"duplicate key ID", func(k *cacheTestKey) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwk := *valid
			tc.mutate(&jwk)
			keys := []*cacheTestKey{&jwk}
			if tc.name == "duplicate key ID" {
				keys = append(keys, valid)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: keys})
			}))
			defer server.Close()
			client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID("invalid"))
			_, err := client.sessionVerificationKey(context.Background(), valid.Kid)
			if tc.unavailable {
				require.ErrorIs(t, err, ErrSigningKeyUnavailable)
			} else {
				require.ErrorContains(t, err, "unknown JWT signing key")
				require.NotErrorIs(t, err, ErrSigningKeyUnavailable)
			}
		})
	}
}

// The same rules apply to an EC key, with one exception. A key is usable only
// if its point is valid for its curve. If the key has an alg member, that
// member must be an algorithm for the curve. A key that is not usable is an
// unknown key, not a fetch failure. The exception is a key ID that two P-256
// keys have: the two keys are not usable, but the key set stays available.
func TestSessionJWKSRejectsInvalidECKeyMetadata(t *testing.T) {
	valid := cacheTestECJWK(t, "key")
	x, err := base64.RawURLEncoding.DecodeString(valid.X)
	require.NoError(t, err)
	y, err := base64.RawURLEncoding.DecodeString(valid.Y)
	require.NoError(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	for _, tc := range []struct {
		name   string
		mutate func(*cacheTestKey)
	}{
		{"algorithm", func(k *cacheTestKey) { k.Alg = "ES384" }},
		{"RSA algorithm", func(k *cacheTestKey) { k.Alg = "RS256" }},
		{"HMAC algorithm", func(k *cacheTestKey) { k.Alg = "HS256" }},
		{"key type", func(k *cacheTestKey) { k.Kty = "RSA" }},
		{"key use", func(k *cacheTestKey) { k.Use = "enc" }},
		{"curve", func(k *cacheTestKey) { k.Crv = "P-384" }},
		{"missing curve", func(k *cacheTestKey) { k.Crv = "" }},
		{"missing coordinate", func(k *cacheTestKey) { k.Y = "" }},
		{"coordinate encoding", func(k *cacheTestKey) { k.X = "!" }},
		{"short coordinate", func(k *cacheTestKey) { k.X = encode(x[1:]) }},
		{"long coordinate", func(k *cacheTestKey) { k.Y = encode(append([]byte{0}, y...)) }},
		// The two coordinates together have the correct size, and their bytes
		// in sequence are the valid point.
		{"last byte of x moved to y", func(k *cacheTestKey) { k.X, k.Y = encode(x[:31]), encode(append([]byte{x[31]}, y...)) }},
		{"point not on the curve", func(k *cacheTestKey) {
			moved := append([]byte(nil), y...)
			moved[31] ^= 1
			k.Y = encode(moved)
		}},
		{"point at infinity", func(k *cacheTestKey) { k.X, k.Y = encode(make([]byte, 32)), encode(make([]byte, 32)) }},
		{"duplicate key ID", func(k *cacheTestKey) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwk := *valid
			tc.mutate(&jwk)
			keys := []*cacheTestKey{&jwk}
			if tc.name == "duplicate key ID" {
				keys = append(keys, valid)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: keys})
			}))
			defer server.Close()
			client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID(uniqueCacheTestClientID()))
			_, err := client.sessionVerificationKey(context.Background(), valid.Kid)
			require.ErrorContains(t, err, "unknown JWT signing key")
			require.NotErrorIs(t, err, ErrSigningKeyUnavailable)
		})
	}
	t.Run("valid", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: []*cacheTestKey{valid}})
		}))
		defer server.Close()
		client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID(uniqueCacheTestClientID()))
		_, err := client.sessionVerificationKey(context.Background(), valid.Kid)
		require.NoError(t, err)
	})
}

// The verifier does four checks on the exponent of an RSA key. Each key here
// has an exponent that fails one check and passes each other check. Such a key
// is an unknown key. All keys are in one key set, thus the test uses only one
// entry of the JWKS cache.
func TestSessionJWKSRejectsInvalidRSAExponent(t *testing.T) {
	valid := cacheTestJWK(t, "valid")
	exponents := []struct {
		kid   string
		value []byte
	}{
		// The smallest exponent is 3.
		{"exponent of 1", []byte{1}},
		// The value is 65536.
		{"even exponent", []byte{1, 0, 0}},
		// The value is 2147483649. The largest exponent is 2147483647.
		{"exponent of 32 bits", []byte{0x80, 0, 0, 1}},
		// The largest size is 4 bytes. The last 8 bytes have the value 65537,
		// which is the exponent of the valid key.
		{"exponent of 9 bytes", []byte{1, 0, 0, 0, 0, 0, 1, 0, 1}},
	}
	keys := []*cacheTestKey{valid}
	for _, tc := range exponents {
		jwk := *valid
		jwk.Kid, jwk.E = tc.kid, base64.RawURLEncoding.EncodeToString(tc.value)
		keys = append(keys, &jwk)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: keys})
	}))
	defer server.Close()
	client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID(uniqueCacheTestClientID()))
	ctx := context.Background()
	_, err := client.sessionVerificationKey(ctx, valid.Kid)
	require.NoError(t, err, "the key with the exponent 65537 must be usable")
	for _, tc := range exponents {
		t.Run(tc.kid, func(t *testing.T) {
			_, err := client.sessionVerificationKey(ctx, tc.kid)
			require.ErrorContains(t, err, "unknown JWT signing key")
			require.NotErrorIs(t, err, ErrSigningKeyUnavailable)
		})
	}
	require.Equal(t, int32(1), requests.Load(), "all keys must come from one cached key set")
}

// Two usable P-256 keys with one key ID are ambiguous, and the verifier uses
// neither key. All other keys stay usable, also an RSA key with the same key
// ID. A third key with the key ID does not become the key for that ID.
func TestSessionJWKSDuplicateP256KeyIDKeepsOtherKeys(t *testing.T) {
	rsaKey, ecKey := cacheTestJWK(t, "rsa"), cacheTestECJWK(t, "ec")
	others := []*cacheTestKey{rsaKey, ecKey, cacheTestJWK(t, "shared")}
	duplicates := []*cacheTestKey{
		cacheTestECJWK(t, "dup"), cacheTestECJWK(t, "dup"), cacheTestECJWK(t, "dup"),
		cacheTestECJWK(t, "shared"), cacheTestECJWK(t, "shared"),
	}
	for _, tc := range []struct {
		name string
		keys []*cacheTestKey
	}{
		{"duplicates last", append(append([]*cacheTestKey{}, others...), duplicates...)},
		{"duplicates first", append(append([]*cacheTestKey{}, duplicates...), others...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: tc.keys})
			}))
			defer server.Close()
			client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID(uniqueCacheTestClientID()))
			ctx := context.Background()
			keys, err := client.sessionVerificationKey(ctx, rsaKey.Kid)
			require.NoError(t, err)
			require.True(t, usableSessionKey(keys, "RS256"))
			keys, err = client.sessionVerificationKey(ctx, ecKey.Kid)
			require.NoError(t, err)
			require.True(t, usableSessionKey(keys, "ES256"))
			_, err = client.sessionVerificationKey(ctx, "dup")
			require.ErrorContains(t, err, "unknown JWT signing key")
			require.NotErrorIs(t, err, ErrSigningKeyUnavailable)
			keys, err = client.sessionVerificationKey(ctx, "shared")
			require.NoError(t, err)
			require.True(t, usableSessionKey(keys, "RS256"), "the RSA key must stay usable")
			require.False(t, usableSessionKey(keys, "ES256"), "an ambiguous P-256 key must not be usable")
			require.Equal(t, int32(1), requests.Load(), "an ambiguous kid must respect the refresh cooldown")
		})
	}
}

// The JWKS can publish an EC key after the SDK cached the key set. At first,
// the kid of that key is unknown. The SDK gets the key set again after the
// cooldown, and not before.
func TestSessionJWKSFetchesAddedECKeyAfterCooldown(t *testing.T) {
	rsaKey, ecKey := cacheTestJWK(t, "rsa"), cacheTestECJWK(t, "ec")
	var published atomic.Bool
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		keys := []*cacheTestKey{rsaKey}
		if published.Load() {
			keys = append(keys, ecKey)
		}
		_ = json.NewEncoder(w).Encode(cacheTestKeySet{Keys: keys})
	}))
	defer server.Close()
	client := NewClient("sk_test", WithBaseURL(server.URL), WithClientID(uniqueCacheTestClientID()))
	ctx := context.Background()
	_, err := client.sessionVerificationKey(ctx, rsaKey.Kid)
	require.NoError(t, err)
	published.Store(true)
	_, err = client.sessionVerificationKey(ctx, ecKey.Kid)
	require.ErrorContains(t, err, "unknown JWT signing key")
	require.NotErrorIs(t, err, ErrSigningKeyUnavailable)
	require.Equal(t, int32(1), requests.Load(), "an unknown kid must respect the refresh cooldown")
	ageSessionJWKS(client, jwksRefreshCooldown+time.Second)
	_, err = client.sessionVerificationKey(ctx, ecKey.Kid)
	require.NoError(t, err)
	require.Equal(t, int32(2), requests.Load())
	_, err = client.sessionVerificationKey(ctx, rsaKey.Kid)
	require.NoError(t, err, "the RSA key must stay usable beside the EC key")
	require.Equal(t, int32(2), requests.Load())
}
