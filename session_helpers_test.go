// @oagen-ignore-file

package workos_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"github.com/workos/workos-go/v11"
)

const testCookiePassword = "test-cookie-password-for-session-helpers"

// buildFakeJWT builds a fake JWT: header.payload.signature
func buildFakeJWT() string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sid":"sess_123","org_id":"org_456","role":"admin","permissions":["read","write"]}`))
	return header + "." + payload + ".fakesig"
}

func TestSealSessionFromAuthResponse_SealAndUnseal(t *testing.T) {
	fakeJWT := buildFakeJWT()

	user := &workos.User{
		ID:    "user_123",
		Email: "test@example.com",
	}

	sealed, err := workos.SealSessionFromAuthResponse(
		fakeJWT,
		"refresh_tok_abc",
		user,
		nil, // no impersonator
		testCookiePassword,
	)
	require.NoError(t, err)
	require.NotEmpty(t, sealed)

	// Verify the sealed data can be unsealed
	unsealed, err := workos.UnsealData(sealed, testCookiePassword)
	require.NoError(t, err)
	require.Equal(t, fakeJWT, unsealed["access_token"])
	require.Equal(t, "refresh_tok_abc", unsealed["refresh_token"])

	userMap, ok := unsealed["user"].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "user_123", userMap["id"])
	require.Equal(t, "test@example.com", userMap["email"])
}

func TestSealSessionFromAuthResponse_WithImpersonator(t *testing.T) {
	fakeJWT := buildFakeJWT()

	user := &workos.User{ID: "user_123"}
	impersonator := &workos.AuthenticateResponseImpersonator{
		Email:  "admin@example.com",
		Reason: ptrString("debugging"),
	}

	sealed, err := workos.SealSessionFromAuthResponse(
		fakeJWT,
		"refresh_tok_abc",
		user,
		impersonator,
		testCookiePassword,
	)
	require.NoError(t, err)
	require.NotEmpty(t, sealed)

	unsealed, err := workos.UnsealData(sealed, testCookiePassword)
	require.NoError(t, err)

	impMap, ok := unsealed["impersonator"].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "admin@example.com", impMap["email"])
}

func TestAuthenticateSession_ValidSession(t *testing.T) {
	client, token := signedSessionFixture(t, sessionTestClaims())

	// Seal a session containing a WorkOS-signed access token.
	sealed, err := workos.SealSessionFromAuthResponse(
		token,
		"refresh_tok_abc",
		&workos.User{ID: "user_123", Email: "test@example.com"},
		nil,
		testCookiePassword,
	)
	require.NoError(t, err)

	result, err := client.AuthenticateSession(context.Background(), sealed, testCookiePassword)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.True(t, result.Authenticated)
	require.Equal(t, "sess_123", result.SessionID)
	require.Equal(t, "org_456", result.OrganizationID)
	require.Equal(t, "admin", result.Role)
	require.Equal(t, []string{"read", "write"}, result.Permissions)

	// User data should be populated
	require.NotNil(t, result.User)
	require.Equal(t, "user_123", result.User.ID)
}

func TestAuthenticateSession_EmptySession(t *testing.T) {
	result, err := workos.AuthenticateSession("", testCookiePassword)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.False(t, result.Authenticated)
	require.Equal(t, "no_session_cookie_provided", result.Reason)
}

func TestAuthenticateSession_InvalidSealedData(t *testing.T) {
	result, err := workos.AuthenticateSession("not-valid-sealed-data", testCookiePassword)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.False(t, result.Authenticated)
	require.Equal(t, "invalid_session_cookie", result.Reason)
}

func TestAuthenticateSession_WrongPassword(t *testing.T) {
	fakeJWT := buildFakeJWT()

	sealed, err := workos.SealSessionFromAuthResponse(
		fakeJWT,
		"refresh_tok_abc",
		nil,
		nil,
		testCookiePassword,
	)
	require.NoError(t, err)

	// Try to unseal with the wrong password
	result, err := workos.AuthenticateSession(sealed, "wrong-password-for-session-testing")
	require.NoError(t, err)
	require.False(t, result.Authenticated)
	require.Equal(t, "invalid_session_cookie", result.Reason)
}

func TestNewSession_Authenticate(t *testing.T) {
	client, token := signedSessionFixture(t, sessionTestClaims())

	sealed, err := workos.SealSessionFromAuthResponse(
		token,
		"refresh_tok_abc",
		&workos.User{ID: "user_789"},
		nil,
		testCookiePassword,
	)
	require.NoError(t, err)

	// Create a Session object and authenticate
	session := workos.NewSession(client, sealed, testCookiePassword)
	require.NotNil(t, session)

	result, err := session.Authenticate()
	require.NoError(t, err)
	require.True(t, result.Authenticated)
	require.Equal(t, "sess_123", result.SessionID)
	require.Equal(t, "org_456", result.OrganizationID)
	require.Equal(t, "admin", result.Role)
	require.Equal(t, []string{"read", "write"}, result.Permissions)
	require.NotNil(t, result.User)
	require.Equal(t, "user_789", result.User.ID)
}

func TestNewSession_Authenticate_EmptySession(t *testing.T) {
	session := workos.NewSession(nil, "", testCookiePassword)
	result, err := session.Authenticate()
	require.NoError(t, err)
	require.False(t, result.Authenticated)
	require.Equal(t, "no_session_cookie_provided", result.Reason)
}

// A terminal refresh failure (OAuth invalid_grant) must be labeled
// refresh_token_revoked. The WorkOS token endpoint returns invalid_grant at
// HTTP 400, so detection must not be coupled to a 401 status.
func TestSession_Refresh_InvalidGrantIsTerminal(t *testing.T) {
	fakeJWT := buildFakeJWT()
	sealed, err := workos.SealSessionFromAuthResponse(fakeJWT, "refresh_tok_abc", nil, nil, testCookiePassword)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/user_management/authenticate", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Refresh token is invalid."}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	result, err := client.RefreshSession(context.Background(), sealed, testCookiePassword)
	require.Error(t, err)
	require.NotNil(t, result)
	require.False(t, result.Authenticated)
	require.Equal(t, "refresh_token_revoked", result.Reason)
}

// A non-invalid_grant failure (e.g. a generic 400) is not a dead token, so it
// must remain the generic refresh_failed rather than being reported as revoked.
func TestSession_Refresh_NonInvalidGrantIsNotRevoked(t *testing.T) {
	fakeJWT := buildFakeJWT()
	sealed, err := workos.SealSessionFromAuthResponse(fakeJWT, "refresh_tok_abc", nil, nil, testCookiePassword)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"Something else."}`))
	}))
	defer server.Close()

	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL))
	result, err := client.RefreshSession(context.Background(), sealed, testCookiePassword)
	require.Error(t, err)
	require.NotNil(t, result)
	require.False(t, result.Authenticated)
	require.Equal(t, "refresh_failed", result.Reason)
}

// Refresh must never spend the caller's context on a JWKS request: the
// organization hint is optional, so it is sent only when the signing key is
// already cached, and an unavailable JWKS endpoint cannot block a valid refresh.
func TestSession_Refresh_UsesOnlyCachedJWKS(t *testing.T) {
	key := sessionTestKey(t)
	jwk := sessionTestJWK(t, key)
	sealed := sealSessionToken(t, signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "session-key"}, sessionTestClaims()))
	var jwksAvailable atomic.Bool
	hints := make(chan *string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sso/jwks/client_session":
			if !jwksAvailable.Load() {
				<-r.Context().Done()
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{jwk}})
		case "/user_management/authenticate":
			var body struct {
				OrganizationID *string `json:"organization_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			hints <- body.OrganizationID
			_, _ = w.Write([]byte(`{"access_token":"new_access","refresh_token":"new_refresh"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID("client_session"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// Cold cache while the JWKS endpoint hangs: refresh immediately, without a hint.
	result, err := client.RefreshSession(ctx, sealed, testCookiePassword)
	require.NoError(t, err)
	require.True(t, result.Authenticated)
	require.Nil(t, <-hints)

	// Warm cache: the verified organization_id is sent as the hint.
	jwksAvailable.Store(true)
	auth, err := client.AuthenticateSession(ctx, sealed, testCookiePassword)
	require.NoError(t, err)
	require.True(t, auth.Authenticated)
	result, err = client.RefreshSession(ctx, sealed, testCookiePassword)
	require.NoError(t, err)
	require.True(t, result.Authenticated)
	hint := <-hints
	require.NotNil(t, hint)
	require.Equal(t, "org_456", *hint)
}

// GetLogoutURL must succeed for a session whose access token has expired:
// the JWT exp check makes Authenticate return Authenticated=false with
// SessionID populated, and the logout endpoint accepts that session ID
// regardless of access-token freshness.
func TestSession_GetLogoutURL_ExpiredJWT(t *testing.T) {
	claims := sessionTestClaims()
	claims["sid"] = "sess_expired"
	claims["exp"] = 1
	client, expiredJWT := signedSessionFixture(t, claims)

	sealed, err := workos.SealSessionFromAuthResponse(
		expiredJWT,
		"refresh_tok_abc",
		&workos.User{ID: "user_123"},
		nil,
		testCookiePassword,
	)
	require.NoError(t, err)

	session := workos.NewSession(client, sealed, testCookiePassword)
	logoutURL, err := session.GetLogoutURL(context.Background(), "")
	require.NoError(t, err)
	require.Contains(t, logoutURL, "session_id=sess_expired")
}

func TestAuthenticateSession_NoAccessToken(t *testing.T) {
	// Seal data that has no access_token field
	data := map[string]interface{}{
		"refresh_token": "refresh_tok_abc",
	}
	sealed, err := workos.SealData(data, testCookiePassword)
	require.NoError(t, err)

	result, err := workos.AuthenticateSession(sealed, testCookiePassword)
	require.ErrorContains(t, err, "Client.AuthenticateSession")
	require.False(t, result.Authenticated)
	require.Equal(t, "invalid_jwt", result.Reason)
}

func sessionTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

// sessionTestJWK returns the public JWK of key with the members that the JWKS
// endpoint sends for an RSA key. It is raw JSON data, not the generated
// JWKSResponse model, because the verifier reads the raw key set.
func sessionTestJWK(t *testing.T, key *rsa.PrivateKey) map[string]any {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	thumbprint := sha256.Sum256(certificate)
	return map[string]any{
		"kid": "session-key", "kty": "RSA", "alg": "RS256", "use": "sig",
		"n":        base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e":        base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		"x5c":      []string{base64.StdEncoding.EncodeToString(certificate)},
		"x5t#S256": base64.RawURLEncoding.EncodeToString(thumbprint[:]),
	}
}

// sessionTestClient returns a client whose JWKS endpoint sends keys. An entry
// can be any JSON value. The client ID is client_session.
func sessionTestClient(t *testing.T, keys ...any) (*workos.Client, *atomic.Int32) {
	t.Helper()
	return sessionTestClientWithID(t, "client_session", keys...)
}

var uniqueSessionTestClients atomic.Int32

// uniqueSessionTestClient is the same as sessionTestClient, but no other
// client has its client ID. The JWKS cache key contains the client ID. Thus
// the client has its own cache entry, also when its test server gets the port
// of an earlier test server.
func uniqueSessionTestClient(t *testing.T, keys ...any) (*workos.Client, *atomic.Int32) {
	t.Helper()
	return sessionTestClientWithID(t, fmt.Sprintf("client_session_%d", uniqueSessionTestClients.Add(1)), keys...)
}

func sessionTestClientWithID(t *testing.T, clientID string, keys ...any) (*workos.Client, *atomic.Int32) {
	t.Helper()
	requests := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/sso/jwks/"+clientID {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(server.Close)
	return workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID(clientID)), requests
}

func sessionTestClaims() map[string]any {
	return map[string]any{
		"iss": "https://api.workos.com/", "sub": "user_123", "sid": "sess_123",
		"org_id": "org_456", "role": "admin", "permissions": []string{"read", "write"},
		"entitlements": []string{"feature_a"}, "exp": time.Now().Add(time.Hour).Unix(),
		"auth_time": time.Now().Unix(),
	}
}

// sessionSigningInput returns the JWS signing input: the encoded header, a dot
// and the encoded claims.
func sessionSigningInput(t *testing.T, header, claims any) string {
	t.Helper()
	headerJSON, err := json.Marshal(header)
	require.NoError(t, err)
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
}

func signSessionJWT(t *testing.T, key *rsa.PrivateKey, header, claims any) string {
	t.Helper()
	input := sessionSigningInput(t, header, claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func signedSessionFixture(t *testing.T, claims map[string]any) (*workos.Client, string) {
	t.Helper()
	key := sessionTestKey(t)
	client, _ := sessionTestClient(t, sessionTestJWK(t, key))
	return client, signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "session-key"}, claims)
}

func sealSessionToken(t *testing.T, token string) string {
	t.Helper()
	sealed, err := workos.SealSessionFromAuthResponse(token, "refresh_token", &workos.User{ID: "user_123"}, nil, testCookiePassword)
	require.NoError(t, err)
	return sealed
}

func TestSessionJWTVerification(t *testing.T) {
	key := sessionTestKey(t)
	attackerKey := sessionTestKey(t)
	client, _ := sessionTestClient(t, sessionTestJWK(t, key))
	tests := []struct {
		name          string
		change        func(map[string]any, map[string]any)
		mutate        func(string) string
		key           *rsa.PrivateKey
		authenticated bool
		expired       bool
	}{
		{name: "valid without audience", authenticated: true},
		{name: "token URLs do not select keys", change: func(h, c map[string]any) {
			h["jku"] = "http://127.0.0.1:1/attacker-jwks"
			h["x5u"] = "http://127.0.0.1:1/attacker-cert"
		}, authenticated: true},
		{name: "issuer without trailing slash", change: func(h, c map[string]any) { c["iss"] = "https://api.workos.com" }, authenticated: true},
		{name: "string audience", change: func(h, c map[string]any) { c["aud"] = "client_session" }, authenticated: true},
		{name: "array audience", change: func(h, c map[string]any) { c["aud"] = []string{"other", "client_session"} }, authenticated: true},
		{name: "wrong audience", change: func(h, c map[string]any) { c["aud"] = "other" }},
		{name: "wrong audience array", change: func(h, c map[string]any) { c["aud"] = []string{"other"} }},
		{name: "malformed audience", change: func(h, c map[string]any) { c["aud"] = 123 }},
		{name: "null audience", change: func(h, c map[string]any) { c["aud"] = nil }},
		{name: "wrong issuer", change: func(h, c map[string]any) { c["iss"] = "https://attacker.example/" }},
		{name: "missing issuer", change: func(h, c map[string]any) { delete(c, "iss") }},
		{name: "none algorithm", change: func(h, c map[string]any) { h["alg"] = "none" }},
		{name: "HS256 algorithm confusion", change: func(h, c map[string]any) { h["alg"] = "HS256" }},
		{name: "RS512 algorithm", change: func(h, c map[string]any) { h["alg"] = "RS512" }},
		{name: "missing kid", change: func(h, c map[string]any) { delete(h, "kid") }},
		{name: "unknown kid", change: func(h, c map[string]any) { h["kid"] = "attacker" }},
		{name: "unsupported critical header", change: func(h, c map[string]any) { h["crit"] = []string{"custom"} }},
		{name: "wrong signing key", key: attackerKey},
		{name: "not yet valid", change: func(h, c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }},
		{name: "nbf within leeway", change: func(h, c map[string]any) { c["nbf"] = time.Now().Add(30 * time.Second).Unix() }, authenticated: true},
		{name: "expired", change: func(h, c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, expired: true},
		{name: "recently expired", change: func(h, c map[string]any) { c["exp"] = time.Now().Add(-30 * time.Second).Unix() }, expired: true},
		{name: "expires now", change: func(h, c map[string]any) { c["exp"] = time.Now().Unix() }, expired: true},
		{name: "expires in one minute", change: func(h, c map[string]any) { c["exp"] = time.Now().Add(time.Minute).Unix() }, authenticated: true},
		{name: "expiration of 0", change: func(h, c map[string]any) { c["exp"] = 0 }, expired: true},
		{name: "expired forged token", key: attackerKey, change: func(h, c map[string]any) { c["exp"] = 1 }},
		{name: "expired wrong issuer", change: func(h, c map[string]any) { c["exp"] = 1; c["iss"] = "https://attacker.example" }},
		{name: "malformed exp", change: func(h, c map[string]any) { c["exp"] = "tomorrow" }},
		{name: "user sub_profile", change: func(h, c map[string]any) { c["sub_profile"] = "user" }, authenticated: true},
		{name: "agent sub_profile", change: func(h, c map[string]any) { c["sub_profile"] = "ai_agent" }},
		{name: "widget sub_type", change: func(h, c map[string]any) { c["sub_type"] = "authkit" }},
		{name: "missing auth_time", change: func(h, c map[string]any) { delete(c, "auth_time") }},
		{name: "string auth_time", change: func(h, c map[string]any) { c["auth_time"] = "1700000000" }},
		{name: "missing sid", change: func(h, c map[string]any) { delete(c, "sid") }},
		{name: "numeric sid", change: func(h, c map[string]any) { c["sid"] = 123 }},
		{name: "tampered authorization claims", mutate: func(token string) string {
			parts := strings.Split(token, ".")
			payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
			parts[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.ReplaceAll(string(payload), "admin", "superadmin")))
			return strings.Join(parts, ".")
		}},
		{name: "empty signature", mutate: func(token string) string { return token[:strings.LastIndex(token, ".")+1] }},
		{name: "invalid base64 signature", mutate: func(token string) string { return token[:strings.LastIndex(token, ".")+1] + "!" }},
		{name: "malformed token", mutate: func(string) string { return "not.a.jwt.token" }},
		{name: "original fake token regression", mutate: func(string) string { return buildFakeJWT() }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := map[string]any{"alg": "RS256", "kid": "session-key"}
			claims := sessionTestClaims()
			if tt.change != nil {
				tt.change(header, claims)
			}
			signingKey := key
			if tt.key != nil {
				signingKey = tt.key
			}
			token := signSessionJWT(t, signingKey, header, claims)
			if tt.mutate != nil {
				token = tt.mutate(token)
			}
			result, err := client.AuthenticateSession(context.Background(), sealSessionToken(t, token), testCookiePassword)
			require.NoError(t, err)
			require.Equal(t, tt.authenticated, result.Authenticated)
			require.Equal(t, tt.expired, result.NeedsRefresh)
			if tt.authenticated || tt.expired {
				require.Equal(t, "sess_123", result.SessionID)
				require.Equal(t, "admin", result.Role)
				require.Equal(t, []string{"feature_a"}, result.Entitlements)
				if tt.expired {
					require.Equal(t, "session_expired", result.Reason)
				}
			} else {
				require.Equal(t, &workos.AuthenticateSessionResult{Reason: "invalid_jwt"}, result)
			}
		})
	}
}

// An access token must have an exp claim, and the value must be a JSON number.
// A token that does not obey this rule gives the invalid_jwt result and no
// error. A token with a signature that is not valid gives the same result.
func TestSessionJWTRequiresExpClaim(t *testing.T) {
	key := sessionTestKey(t)
	client, _ := uniqueSessionTestClient(t, sessionTestJWK(t, key))
	future := time.Now().Add(time.Hour).Unix()
	for _, tt := range []struct {
		name          string
		change        func(claims map[string]any)
		authenticated bool
	}{
		// This token is the control. The other tokens are different only in the
		// exp claim.
		{name: "exp is a number in the future", change: func(c map[string]any) { c["exp"] = future }, authenticated: true},
		{name: "no exp claim", change: func(c map[string]any) { delete(c, "exp") }},
		{name: "exp is null", change: func(c map[string]any) { c["exp"] = nil }},
		{name: "exp is a string", change: func(c map[string]any) { c["exp"] = fmt.Sprint(future) }},
		{name: "exp is a boolean", change: func(c map[string]any) { c["exp"] = true }},
		{name: "exp is an array", change: func(c map[string]any) { c["exp"] = []int64{future} }},
		{name: "exp is an object", change: func(c map[string]any) { c["exp"] = map[string]any{"value": future} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := sessionTestClaims()
			tt.change(claims)
			token := signSessionJWT(t, key, sessionTestHeader("RS256", "session-key"), claims)
			requireSessionToken(t, client, token, tt.authenticated)
		})
	}
}

func TestSessionJWTRequiresConfiguredClient(t *testing.T) {
	client, token := signedSessionFixture(t, sessionTestClaims())
	sealed := sealSessionToken(t, token)
	for _, c := range []*workos.Client{nil, workos.NewClient("sk_test")} {
		result, err := workos.NewSession(c, sealed, testCookiePassword).Authenticate()
		require.NoError(t, err)
		require.Equal(t, &workos.AuthenticateSessionResult{Reason: "invalid_jwt"}, result)
	}
	result, err := workos.AuthenticateSession(sealed, testCookiePassword)
	require.ErrorContains(t, err, "Client.AuthenticateSession")
	require.Equal(t, &workos.AuthenticateSessionResult{Reason: "invalid_jwt"}, result)
	result, err = client.AuthenticateSession(context.Background(), sealed, testCookiePassword)
	require.NoError(t, err)
	require.True(t, result.Authenticated)
}

func TestSessionJWTCustomIssuer(t *testing.T) {
	claims := sessionTestClaims()
	claims["iss"] = "https://auth.example.com/"
	client, token := signedSessionFixture(t, claims)
	sealed := sealSessionToken(t, token)
	result, err := client.AuthenticateSession(context.Background(), sealed, testCookiePassword)
	require.NoError(t, err)
	require.Equal(t, "invalid_jwt", result.Reason)
	result, err = client.AuthenticateSession(context.Background(), sealed, testCookiePassword, workos.WithSessionIssuer("https://auth.example.com"))
	require.NoError(t, err)
	require.True(t, result.Authenticated)
}

func TestSessionJWKSCachesAcrossSessionsConcurrently(t *testing.T) {
	key := sessionTestKey(t)
	client, requests := sessionTestClient(t, sessionTestJWK(t, key))
	token := signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "session-key"}, sessionTestClaims())
	sealed := sealSessionToken(t, token)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := client.AuthenticateSession(context.Background(), sealed, testCookiePassword)
			if err != nil || !result.Authenticated {
				t.Errorf("authentication failed: %v, %+v", err, result)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), requests.Load())
	unknown := signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "unknown"}, sessionTestClaims())
	result, err := client.AuthenticateSession(context.Background(), sealSessionToken(t, unknown), testCookiePassword)
	require.NoError(t, err)
	require.Equal(t, "invalid_jwt", result.Reason)
	require.Equal(t, int32(1), requests.Load(), "unknown kids must respect refresh cooldown")
}

func TestSessionJWKSFailures(t *testing.T) {
	key := sessionTestKey(t)
	token := signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "session-key"}, sessionTestClaims())
	sealed := sealSessionToken(t, token)
	for _, body := range []string{`{}`, `{"keys":[null]}`, `{"keys":[{"kid":"session-key","kty":"RSA","n":"!","e":"AQAB"}]}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer server.Close()
			client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID("client_session"))
			result, err := client.AuthenticateSession(context.Background(), sealed, testCookiePassword)
			require.NoError(t, err)
			require.Equal(t, &workos.AuthenticateSessionResult{Reason: "invalid_jwt"}, result)
		})
	}
}

// A key set that could not be obtained says nothing about the token, so it is
// reported apart from an invalid token and callers can keep the session.
func TestSessionJWKSUnavailable(t *testing.T) {
	key := sessionTestKey(t)
	token := signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "session-key"}, sessionTestClaims())
	sealed := sealSessionToken(t, token)
	requireUnavailable := func(t *testing.T, ctx context.Context, client *workos.Client) error {
		t.Helper()
		result, err := client.AuthenticateSession(ctx, sealed, testCookiePassword)
		require.ErrorIs(t, err, workos.ErrSigningKeyUnavailable)
		require.Equal(t, &workos.AuthenticateSessionResult{Reason: "jwks_unavailable"}, result)
		return err
	}
	t.Run("malformed response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`not json`)) }))
		defer server.Close()
		client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID("client_session"))
		requireUnavailable(t, context.Background(), client)
	})
	t.Run("upstream error and refresh cooldown", func(t *testing.T) {
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()
		client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID("client_session"))
		requireUnavailable(t, context.Background(), client)
		cooldownErr := requireUnavailable(t, context.Background(), client)
		var apiErr *workos.APIError
		require.ErrorAs(t, cooldownErr, &apiErr, "the cooldown carries the failed fetch's cause")
		require.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
		require.ErrorContains(t, cooldownErr, "retry cooldown after a failed fetch")
		require.Equal(t, int32(1), requests.Load(), "the cooldown after a failed fetch is also unavailable")
	})
	t.Run("context timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		defer server.Close()
		client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID("client_session"))
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		require.ErrorIs(t, requireUnavailable(t, ctx, client), context.DeadlineExceeded)
	})
}

func TestSessionJWKSClientIsolation(t *testing.T) {
	client, token := signedSessionFixture(t, sessionTestClaims())
	sealed := sealSessionToken(t, token)
	result, err := client.AuthenticateSession(context.Background(), sealed, testCookiePassword)
	require.NoError(t, err)
	require.True(t, result.Authenticated)
	other, _ := sessionTestClient(t, sessionTestJWK(t, sessionTestKey(t)))
	result, err = other.AuthenticateSession(context.Background(), sealed, testCookiePassword)
	require.NoError(t, err)
	require.Equal(t, "invalid_jwt", result.Reason)
}

// sessionTestKeys holds one key of each type that a JWKS can publish, and the
// public JWK of each key. The key IDs are rsa-key, ec-key, p384-key, okp-key,
// akp-key and unknown-key.
type sessionTestKeys struct {
	rsa  *rsa.PrivateKey
	ec   *ecdsa.PrivateKey // P-256
	p384 *ecdsa.PrivateKey
	okp  ed25519.PrivateKey

	rsaJWK, ecJWK, p384JWK, okpJWK, akpJWK, unknownJWK map[string]any
}

func newSessionTestKeys(t *testing.T) *sessionTestKeys {
	t.Helper()
	k := &sessionTestKeys{rsa: sessionTestKey(t)}
	var err error
	k.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	k.p384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	okpPublic, okpPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k.okp = okpPrivate
	akpPublic := make([]byte, 1312) // the size of an ML-DSA-44 public key
	_, err = rand.Read(akpPublic)
	require.NoError(t, err)

	k.rsaJWK = jwkWith(sessionTestJWK(t, k.rsa), "kid", "rsa-key")
	k.ecJWK = sessionTestECJWK(t, "ec-key", k.ec)
	k.p384JWK = sessionTestECJWK(t, "p384-key", k.p384)
	k.okpJWK = map[string]any{
		"kid": "okp-key", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(okpPublic),
	}
	k.akpJWK = map[string]any{
		"kid": "akp-key", "kty": "AKP", "alg": "ML-DSA-44", "use": "sig",
		"pub": base64.RawURLEncoding.EncodeToString(akpPublic),
	}
	// A key type that does not exist today. Its members have JSON types that
	// no RSA or EC key uses.
	k.unknownJWK = map[string]any{
		"kid": "unknown-key", "kty": "FUTURE", "alg": "FUTURE-1", "use": "sig",
		"n": 1, "e": true, "x": []string{"a", "b"}, "y": map[string]any{"z": nil},
	}
	return k
}

// sessionTestECJWK returns the public JWK of an EC key. Each coordinate has
// the full size of the curve.
func sessionTestECJWK(t *testing.T, kid string, key *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	public, err := key.PublicKey.ECDH()
	require.NoError(t, err)
	point := public.Bytes() // 0x04, then X and Y
	size := (len(point) - 1) / 2
	curve := key.Curve.Params()
	alg := map[int]string{256: "ES256", 384: "ES384", 521: "ES512"}[curve.BitSize]
	return map[string]any{
		"kid": kid, "kty": "EC", "crv": curve.Name, "alg": alg, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(point[1 : 1+size]),
		"y": base64.RawURLEncoding.EncodeToString(point[1+size:]),
	}
}

// jwkWith returns a copy of jwk in which member has the given value.
func jwkWith(jwk map[string]any, member string, value any) map[string]any {
	changed := make(map[string]any, len(jwk)+1)
	for name, current := range jwk {
		changed[name] = current
	}
	changed[member] = value
	return changed
}

// jwkWithout returns a copy of jwk that does not have the given members.
func jwkWithout(jwk map[string]any, members ...string) map[string]any {
	changed := jwkWith(jwk, "kid", jwk["kid"])
	for _, member := range members {
		delete(changed, member)
	}
	return changed
}

// jwkWithRepeatedMember returns jwk as JSON text in which member occurs two
// times. The first occurrence has the JSON value first. The last occurrence
// has the value that jwk has for member.
func jwkWithRepeatedMember(t *testing.T, jwk map[string]any, member, first string) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(jwk)
	require.NoError(t, err)
	return json.RawMessage(fmt.Sprintf("{%q:%s,%s", member, first, encoded[1:]))
}

// ecdsaSessionSignature signs digest and returns the signature in the JWS
// form: R then S, each with the full size of the curve.
func ecdsaSessionSignature(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	require.NoError(t, err)
	size := (key.Curve.Params().BitSize + 7) / 8
	signature := make([]byte, 2*size)
	r.FillBytes(signature[:size])
	s.FillBytes(signature[size:])
	return signature
}

// signSessionJWTECDSA signs a token with ECDSA and SHA-256. With a P-256 key
// and an ES256 header, the result is an ES256 token.
func signSessionJWTECDSA(t *testing.T, key *ecdsa.PrivateKey, header, claims any) string {
	t.Helper()
	input := sessionSigningInput(t, header, claims)
	digest := sha256.Sum256([]byte(input))
	return sessionTokenWithSignature(input, ecdsaSessionSignature(t, key, digest[:]))
}

func sessionTokenWithSignature(input string, signature []byte) string {
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// sessionTestDigest returns the hash function of the algorithm alg and the
// hash of input. The last three characters of alg give the hash size.
func sessionTestDigest(t *testing.T, alg, input string) (crypto.Hash, []byte) {
	t.Helper()
	switch alg[len(alg)-3:] {
	case "256":
		digest := sha256.Sum256([]byte(input))
		return crypto.SHA256, digest[:]
	case "384":
		digest := sha512.Sum384([]byte(input))
		return crypto.SHA384, digest[:]
	case "512":
		digest := sha512.Sum512([]byte(input))
		return crypto.SHA512, digest[:]
	}
	t.Fatalf("no hash function for the algorithm %q", alg)
	return 0, nil
}

// signSessionToken signs a token with the private key. The alg member of the
// header selects the hash function, and for an RSA key also the signature
// scheme. An ECDSA signature has the size of the curve of the key.
func signSessionToken(t *testing.T, key crypto.Signer, header map[string]any, claims any) string {
	t.Helper()
	alg := header["alg"].(string)
	input := sessionSigningInput(t, header, claims)
	var signature []byte
	switch key := key.(type) {
	case ed25519.PrivateKey:
		signature = ed25519.Sign(key, []byte(input))
	case *ecdsa.PrivateKey:
		_, digest := sessionTestDigest(t, alg, input)
		signature = ecdsaSessionSignature(t, key, digest)
	case *rsa.PrivateKey:
		hash, digest := sessionTestDigest(t, alg, input)
		var err error
		if strings.HasPrefix(alg, "PS") {
			signature, err = rsa.SignPSS(rand.Reader, key, hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			signature, err = rsa.SignPKCS1v15(rand.Reader, key, hash, digest)
		}
		require.NoError(t, err)
	default:
		t.Fatalf("no signature function for the key type %T", key)
	}
	return sessionTokenWithSignature(input, signature)
}

// sessionTestRSAJWK returns the public JWK of an RSA key with the key ID kid.
// If alg is nil, the JWK has no alg member.
func sessionTestRSAJWK(t *testing.T, kid string, key *rsa.PrivateKey, alg any) map[string]any {
	t.Helper()
	jwk := jwkWith(sessionTestJWK(t, key), "kid", kid)
	if alg == nil {
		return jwkWithout(jwk, "alg")
	}
	return jwkWith(jwk, "alg", alg)
}

// sessionTestOKPJWK returns the public JWK of an Ed25519 key. Its alg member
// is EdDSA.
func sessionTestOKPJWK(kid string, key ed25519.PrivateKey) map[string]any {
	return map[string]any{
		"kid": kid, "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	}
}

func sessionTestHeader(alg, kid string) map[string]any {
	return map[string]any{"alg": alg, "kid": kid}
}

func authenticateSessionToken(t *testing.T, client *workos.Client, token string) *workos.AuthenticateSessionResult {
	t.Helper()
	result, err := client.AuthenticateSession(context.Background(), sealSessionToken(t, token), testCookiePassword)
	require.NoError(t, err)
	return result
}

// requireSessionToken checks that a token authenticates, or that it gives the
// invalid_jwt result and no error.
func requireSessionToken(t *testing.T, client *workos.Client, token string, authenticated bool) {
	t.Helper()
	result := authenticateSessionToken(t, client, token)
	if authenticated {
		require.True(t, result.Authenticated, "reason: %s", result.Reason)
		require.Equal(t, "sess_123", result.SessionID)
		require.Equal(t, "admin", result.Role)
		return
	}
	require.Equal(t, &workos.AuthenticateSessionResult{Reason: "invalid_jwt"}, result)
}

// Each case has a key set. The test sends one RS256 token for the RSA key and
// one ES256 token for the EC key. A key that the SDK cannot use must have no
// effect on a token that another key signed.
func TestSessionJWTKeySets(t *testing.T) {
	k := newSessionTestKeys(t)
	ecX, err := base64.RawURLEncoding.DecodeString(k.ecJWK["x"].(string))
	require.NoError(t, err)
	ecY, err := base64.RawURLEncoding.DecodeString(k.ecJWK["y"].(string))
	require.NoError(t, err)
	offCurveY := append([]byte(nil), ecY...)
	offCurveY[31] ^= 1
	encode := base64.RawURLEncoding.EncodeToString
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	thirdEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tests := []struct {
		name          string
		keys          []any
		rsaKid, ecKid string // the defaults are rsa-key and ec-key
		rs256, es256  bool   // whether each token authenticates
	}{
		{name: "RSA key only", keys: []any{k.rsaJWK}, rs256: true},
		{name: "EC key only", keys: []any{k.ecJWK}, es256: true},
		{name: "RSA key then EC key", keys: []any{k.rsaJWK, k.ecJWK}, rs256: true, es256: true},
		{name: "EC key then RSA key", keys: []any{k.ecJWK, k.rsaJWK}, rs256: true, es256: true},
		{name: "OKP, AKP and unknown key types", keys: []any{k.okpJWK, k.akpJWK, k.unknownJWK, k.rsaJWK, k.ecJWK}, rs256: true, es256: true},
		{name: "P-384 key", keys: []any{k.p384JWK, k.rsaJWK, k.ecJWK}, rs256: true, es256: true},
		{name: "RSA key without x5c and x5t#S256", keys: []any{jwkWithout(k.rsaJWK, "x5c", "x5t#S256"), k.ecJWK}, rs256: true, es256: true},
		{name: "RSA key with x5c that is not a certificate list", keys: []any{jwkWith(k.rsaJWK, "x5c", "certificate"), k.ecJWK}, rs256: true, es256: true},
		{name: "keys without alg and use", keys: []any{jwkWithout(k.rsaJWK, "alg", "use"), jwkWithout(k.ecJWK, "alg", "use")}, rs256: true, es256: true},
		{name: "keys with key material only", keys: []any{
			map[string]any{"kid": "rsa-key", "kty": "RSA", "n": k.rsaJWK["n"], "e": k.rsaJWK["e"]},
			map[string]any{"kid": "ec-key", "kty": "EC", "crv": "P-256", "x": k.ecJWK["x"], "y": k.ecJWK["y"]},
		}, rs256: true, es256: true},
		{name: "entries that are not objects", keys: []any{"key", nil, 42, true, []any{k.rsaJWK}, k.rsaJWK, k.ecJWK}, rs256: true, es256: true},
		{name: "malformed keys with other key IDs", keys: []any{
			map[string]any{"kty": "RSA", "n": k.rsaJWK["n"], "e": k.rsaJWK["e"]},
			map[string]any{"kid": 7, "kty": "RSA", "n": k.rsaJWK["n"], "e": k.rsaJWK["e"]},
			map[string]any{"kid": "bad-rsa-1", "kty": "RSA", "n": 5, "e": "AQAB"},
			map[string]any{"kid": "bad-rsa-2", "kty": "RSA", "n": "!", "e": "AQAB"},
			map[string]any{"kid": "bad-ec-1", "kty": "EC", "crv": "P-256", "x": 1, "y": true},
			map[string]any{"kid": "bad-ec-2", "kty": "EC", "crv": "P-256"},
			map[string]any{"kid": "bad-ec-3", "kty": "EC", "crv": "P-256", "x": encode(ecX), "y": encode(offCurveY)},
			k.rsaJWK, k.ecJWK,
		}, rs256: true, es256: true},
		{name: "RSA key and EC key with one key ID", keys: []any{jwkWith(k.rsaJWK, "kid", "shared"), jwkWith(k.ecJWK, "kid", "shared")}, rsaKid: "shared", ecKid: "shared", rs256: true, es256: true},
		{name: "EC key and RSA key with one key ID", keys: []any{jwkWith(k.ecJWK, "kid", "shared"), jwkWith(k.rsaJWK, "kid", "shared")}, rsaKid: "shared", ecKid: "shared", rs256: true, es256: true},
		{name: "two P-256 keys with one key ID that no token names", keys: []any{sessionTestECJWK(t, "ec-dup", otherEC), sessionTestECJWK(t, "ec-dup", thirdEC), k.rsaJWK, k.ecJWK}, rs256: true, es256: true},
		{name: "RSA key with EC members that are not strings", keys: []any{jwkWith(jwkWith(jwkWith(k.rsaJWK, "crv", 256), "x", true), "y", []string{"y"}), k.ecJWK}, rs256: true, es256: true},
		{name: "EC key with RSA members that are not strings", keys: []any{k.rsaJWK, jwkWith(jwkWith(k.ecJWK, "n", 1), "e", true)}, rs256: true, es256: true},

		// The key that the kid selects is not usable. The other key is.
		{name: "EC key two times", keys: []any{k.rsaJWK, k.ecJWK, k.ecJWK}, rs256: true},
		{name: "EC key and a different P-256 key with one key ID", keys: []any{k.rsaJWK, k.ecJWK, sessionTestECJWK(t, "ec-key", otherEC)}, rs256: true},
		{name: "RSA key and two P-256 keys with one key ID", keys: []any{jwkWith(k.rsaJWK, "kid", "shared"), jwkWith(k.ecJWK, "kid", "shared"), sessionTestECJWK(t, "shared", otherEC)}, rsaKid: "shared", ecKid: "shared", rs256: true},
		{name: "RSA key for PS256", keys: []any{jwkWith(k.rsaJWK, "alg", "PS256"), k.ecJWK}, es256: true},
		{name: "RSA key for ES256", keys: []any{jwkWith(k.rsaJWK, "alg", "ES256"), k.ecJWK}, es256: true},
		{name: "RSA key for encryption", keys: []any{jwkWith(k.rsaJWK, "use", "enc"), k.ecJWK}, es256: true},
		{name: "RSA key with alg that is not a string", keys: []any{jwkWith(k.rsaJWK, "alg", 256), k.ecJWK}, es256: true},
		{name: "RSA key with an empty alg", keys: []any{jwkWith(k.rsaJWK, "alg", ""), k.ecJWK}, es256: true},
		{name: "RSA key with an alg in lower case", keys: []any{jwkWith(k.rsaJWK, "alg", "rs256"), k.ecJWK}, es256: true},
		{name: "RSA key with an empty use", keys: []any{jwkWith(k.rsaJWK, "use", ""), k.ecJWK}, es256: true},
		{name: "RSA key with a null alg", keys: []any{jwkWith(k.rsaJWK, "alg", nil), k.ecJWK}, es256: true},
		{name: "RSA key with a null use", keys: []any{jwkWith(k.rsaJWK, "use", nil), k.ecJWK}, es256: true},
		{name: "RSA key with use that is not a string", keys: []any{jwkWith(k.rsaJWK, "use", []string{"sig"}), k.ecJWK}, es256: true},
		{name: "RSA key for encryption and EC key with one key ID", keys: []any{jwkWith(jwkWith(k.rsaJWK, "use", "enc"), "kid", "shared"), jwkWith(k.ecJWK, "kid", "shared")}, rsaKid: "shared", ecKid: "shared", es256: true},
		{name: "EC key for ES384", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "alg", "ES384")}, rs256: true},
		{name: "EC key for RS256", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "alg", "RS256")}, rs256: true},
		{name: "EC key for encryption", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "use", "enc")}, rs256: true},
		{name: "EC key with an empty alg", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "alg", "")}, rs256: true},
		{name: "EC key with an empty use", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "use", "")}, rs256: true},
		{name: "EC key with a null alg", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "alg", nil)}, rs256: true},
		{name: "EC key with a null use", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "use", nil)}, rs256: true},
		{name: "EC key with alg that is not a string", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "alg", []string{"ES256"})}, rs256: true},
		{name: "EC key with use that is not a string", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "use", []string{"sig"})}, rs256: true},
		{name: "RSA key and EC key for encryption with one key ID", keys: []any{jwkWith(k.rsaJWK, "kid", "shared"), jwkWith(jwkWith(k.ecJWK, "use", "enc"), "kid", "shared")}, rsaKid: "shared", ecKid: "shared", rs256: true},
		{name: "EC key with the P-384 curve name", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "crv", "P-384")}, rs256: true},
		{name: "EC key without a curve name", keys: []any{k.rsaJWK, jwkWithout(k.ecJWK, "crv")}, rs256: true},
		{name: "EC key with a short coordinate", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "x", encode(ecX[1:]))}, rs256: true},
		{name: "EC key with a point that is not on the curve", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "y", encode(offCurveY))}, rs256: true},
		{name: "EC key with a coordinate that is not a string", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "x", 1)}, rs256: true},
		{name: "EC key with the RSA key type", keys: []any{k.rsaJWK, jwkWith(k.ecJWK, "kty", "RSA")}, rs256: true},
		{name: "RSA key with the EC key type", keys: []any{jwkWith(k.rsaJWK, "kty", "EC"), k.ecJWK}, es256: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rsaKid, ecKid := "rsa-key", "ec-key"
			if tt.rsaKid != "" {
				rsaKid, ecKid = tt.rsaKid, tt.ecKid
			}
			client, requests := uniqueSessionTestClient(t, tt.keys...)
			rs256 := signSessionJWT(t, k.rsa, sessionTestHeader("RS256", rsaKid), sessionTestClaims())
			es256 := signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", ecKid), sessionTestClaims())
			requireSessionToken(t, client, rs256, tt.rs256)
			requireSessionToken(t, client, es256, tt.es256)
			require.Equal(t, int32(1), requests.Load(), "the two tokens must use one cached key set")
		})
	}
}

// Two usable P-256 keys with one key ID are ambiguous. An ES256 token that
// names the key ID gives invalid_jwt and no error, also when one of the keys
// signed it. Each token that names a different key authenticates, and so does
// an RS256 token for an RSA key that has the same key ID.
func TestSessionJWTDuplicateP256KeyID(t *testing.T) {
	k := newSessionTestKeys(t)
	first, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	second, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	client, requests := uniqueSessionTestClient(t,
		k.rsaJWK, k.ecJWK,
		// The third key is the first key again. It must not become the key for ec-dup.
		sessionTestECJWK(t, "ec-dup", first), sessionTestECJWK(t, "ec-dup", second), sessionTestECJWK(t, "ec-dup", first),
		jwkWith(k.rsaJWK, "kid", "shared"), sessionTestECJWK(t, "shared", first), sessionTestECJWK(t, "shared", second),
	)
	claims := sessionTestClaims()
	requireSessionToken(t, client, signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "rsa-key"), claims), true)
	requireSessionToken(t, client, signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "ec-key"), claims), true)
	requireSessionToken(t, client, signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "shared"), claims), true)
	for _, kid := range []string{"ec-dup", "shared"} {
		requireSessionToken(t, client, signSessionJWTECDSA(t, first, sessionTestHeader("ES256", kid), claims), false)
		requireSessionToken(t, client, signSessionJWTECDSA(t, second, sessionTestHeader("ES256", kid), claims), false)
	}
	require.Equal(t, int32(1), requests.Load(), "an ambiguous kid must not cause a second JWKS request during the cooldown")
}

// A member with the JSON value null is a member, and null is not the value
// that the verifier needs. Thus a key with a null alg or a null use is not
// usable. It must not change the result for a usable key with the same type
// and key ID, in each key order.
func TestSessionJWTNullKeyMemberWithSharedKeyID(t *testing.T) {
	k := newSessionTestKeys(t)
	otherRSA := sessionTestKey(t)
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	claims := sessionTestClaims()
	rs256 := signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "rsa-key"), claims)
	es256 := signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "ec-key"), claims)
	// The keys with the null member signed these two tokens.
	otherRS256 := signSessionJWT(t, otherRSA, sessionTestHeader("RS256", "rsa-key"), claims)
	otherES256 := signSessionJWTECDSA(t, otherEC, sessionTestHeader("ES256", "ec-key"), claims)
	for _, member := range []string{"alg", "use"} {
		nullRSA := jwkWith(jwkWith(sessionTestJWK(t, otherRSA), "kid", "rsa-key"), member, nil)
		nullEC := jwkWith(sessionTestECJWK(t, "ec-key", otherEC), member, nil)
		for _, tt := range []struct {
			name string
			keys []any
		}{
			{"P-256 key with a null " + member + " after the usable key", []any{k.rsaJWK, k.ecJWK, nullEC}},
			{"P-256 key with a null " + member + " before the usable key", []any{nullEC, k.ecJWK, k.rsaJWK}},
			{"RSA key with a null " + member + " after the usable key", []any{k.ecJWK, k.rsaJWK, nullRSA}},
			{"RSA key with a null " + member + " before the usable key", []any{nullRSA, k.rsaJWK, k.ecJWK}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				client, requests := uniqueSessionTestClient(t, tt.keys...)
				requireSessionToken(t, client, rs256, true)
				requireSessionToken(t, client, es256, true)
				requireSessionToken(t, client, otherRS256, false)
				requireSessionToken(t, client, otherES256, false)
				require.Equal(t, int32(1), requests.Load(), "the tokens must use one cached key set")
			})
		}
	}
}

// A JSON object can have one member name two times. Each occurrence of alg and
// each occurrence of use must be a JSON string. Thus a key is not usable if
// the first occurrence is a number or null, also when the last occurrence has
// the correct value. Such a key verifies no token. It must not change the
// result for a usable key with the same type and key ID, in each key order.
func TestSessionJWTRepeatedKeyMember(t *testing.T) {
	k := newSessionTestKeys(t)
	otherRSA := sessionTestKey(t)
	otherEC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherRSAJWK, otherECJWK := sessionTestJWK(t, otherRSA), sessionTestECJWK(t, "ec-key", otherEC)
	claims := sessionTestClaims()
	rs256 := signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "rsa-key"), claims)
	es256 := signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "ec-key"), claims)
	// The keys with the repeated member signed these tokens.
	otherTokens := []string{
		signSessionJWT(t, otherRSA, sessionTestHeader("RS256", "rsa-key"), claims),
		signSessionJWT(t, otherRSA, sessionTestHeader("RS256", "other-rsa-key"), claims),
		signSessionJWTECDSA(t, otherEC, sessionTestHeader("ES256", "ec-key"), claims),
		signSessionJWTECDSA(t, otherEC, sessionTestHeader("ES256", "other-ec-key"), claims),
	}
	for _, member := range []string{"alg", "use"} {
		for _, first := range []string{"7", "null"} {
			t.Run(fmt.Sprintf("%s %s, then the correct %s", member, first, member), func(t *testing.T) {
				repeated := func(jwk map[string]any, kid string) json.RawMessage {
					return jwkWithRepeatedMember(t, jwkWith(jwk, "kid", kid), member, first)
				}
				// Such a key is before and after the usable key with the same key
				// ID. The last two keys have a key ID that no usable key has.
				sharedRSA, sharedEC := repeated(otherRSAJWK, "rsa-key"), repeated(otherECJWK, "ec-key")
				client, requests := uniqueSessionTestClient(t,
					sharedRSA, sharedEC, k.rsaJWK, k.ecJWK, sharedRSA, sharedEC,
					repeated(otherRSAJWK, "other-rsa-key"), repeated(otherECJWK, "other-ec-key"),
				)
				requireSessionToken(t, client, rs256, true)
				requireSessionToken(t, client, es256, true)
				for _, token := range otherTokens {
					requireSessionToken(t, client, token, false)
				}
				require.Equal(t, int32(1), requests.Load(), "the tokens must use one cached key set")
			})
		}
	}
}

// The SDK has no list of algorithms. An algorithm verifies only with a key of
// its type, and only if the alg member of the key is absent or is the
// algorithm. Each token in the list of cases must give invalid_jwt and no
// error.
func TestSessionJWTAlgorithmConfusion(t *testing.T) {
	k := newSessionTestKeys(t)
	client, requests := uniqueSessionTestClient(t, k.rsaJWK, k.ecJWK, k.p384JWK, k.okpJWK, k.akpJWK, k.unknownJWK)
	claims := sessionTestClaims()
	requireSessionToken(t, client, signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "rsa-key"), claims), true)
	requireSessionToken(t, client, signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "ec-key"), claims), true)
	// A good signature from a published key of a different type. The JWT
	// library has the algorithm and the key fits it, thus the token is valid.
	t.Run("ES384 token from the P-384 key", func(t *testing.T) {
		requireSessionToken(t, client, signSessionToken(t, k.p384, sessionTestHeader("ES384", "p384-key"), claims), true)
	})
	t.Run("EdDSA token from the OKP key", func(t *testing.T) {
		requireSessionToken(t, client, signSessionToken(t, k.okp, sessionTestHeader("EdDSA", "okp-key"), claims), true)
	})

	rsaSignature := func(input string) []byte {
		digest := sha256.Sum256([]byte(input))
		signature, err := rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, digest[:])
		require.NoError(t, err)
		return signature
	}
	hmacSignature := func(secret []byte, input string) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(input))
		return mac.Sum(nil)
	}
	publicKeyDER := func(key any) []byte {
		der, err := x509.MarshalPKIXPublicKey(key)
		require.NoError(t, err)
		return der
	}
	publicKeyPEM := func(key any) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicKeyDER(key)})
	}

	type tokenCase struct{ name, token string }
	var tests []tokenCase
	add := func(name, token string) { tests = append(tests, tokenCase{name, token}) }

	// The header algorithm does not agree with the type of the key that the kid selects.
	add("RS256 header names the EC key", signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "ec-key"), claims))
	input := sessionSigningInput(t, sessionTestHeader("RS256", "ec-key"), claims)
	digest := sha256.Sum256([]byte(input))
	add("RS256 header names the EC key, ECDSA signature", sessionTokenWithSignature(input, ecdsaSessionSignature(t, k.ec, digest[:])))
	der, err := ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
	require.NoError(t, err)
	add("RS256 header names the EC key, DER ECDSA signature", sessionTokenWithSignature(input, der))
	add("ES256 header names the RSA key", signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "rsa-key"), claims))
	input = sessionSigningInput(t, sessionTestHeader("ES256", "rsa-key"), claims)
	add("ES256 header names the RSA key, RSA signature", sessionTokenWithSignature(input, rsaSignature(input)))
	add("ES256 header names the P-384 key", signSessionJWTECDSA(t, k.p384, sessionTestHeader("ES256", "p384-key"), claims))
	add("ES256 header names the P-384 key, P-256 signature", signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "p384-key"), claims))
	add("ES256 header names the OKP key", signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "okp-key"), claims))

	// HS256 with a public key as the HMAC secret.
	for _, secret := range []struct {
		name, kid string
		value     []byte
	}{
		{"RSA public key in PEM", "rsa-key", publicKeyPEM(&k.rsa.PublicKey)},
		{"RSA public key in DER", "rsa-key", publicKeyDER(&k.rsa.PublicKey)},
		{"RSA modulus", "rsa-key", k.rsa.N.Bytes()},
		{"EC public key in PEM", "ec-key", publicKeyPEM(&k.ec.PublicKey)},
		{"EC public key in DER", "ec-key", publicKeyDER(&k.ec.PublicKey)},
	} {
		input := sessionSigningInput(t, sessionTestHeader("HS256", secret.kid), claims)
		add("HS256 with the "+secret.name+" as the secret", sessionTokenWithSignature(input, hmacSignature(secret.value, input)))
	}

	// No signature.
	for _, alg := range []string{"none", "None", "NONE"} {
		for _, kid := range []string{"rsa-key", "ec-key"} {
			add(alg+" without a signature for "+kid, sessionSigningInput(t, sessionTestHeader(alg, kid), claims)+".")
		}
	}
	add("none without a kid", sessionSigningInput(t, map[string]any{"alg": "none"}, claims)+".")

	// A good signature from a published key. The algorithm of the token is
	// not the alg member of the key, which is RS256.
	input = sessionSigningInput(t, sessionTestHeader("PS256", "rsa-key"), claims)
	digest = sha256.Sum256([]byte(input))
	pss, err := rsa.SignPSS(rand.Reader, k.rsa, crypto.SHA256, digest[:], nil)
	require.NoError(t, err)
	add("PS256 token from the RSA key", sessionTokenWithSignature(input, pss))

	// A good RS256 or ES256 signature below a header with a different algorithm name.
	for _, alg := range []string{"", "rs256", "es256", "RS256 ", "HS256", "HS384", "HS512", "RS384", "RS512", "PS384", "ES384", "ES512", "ES256K", "EdDSA", "ML-DSA-44"} {
		add(fmt.Sprintf("algorithm %q with an RSA signature", alg), signSessionJWT(t, k.rsa, sessionTestHeader(alg, "rsa-key"), claims))
		add(fmt.Sprintf("algorithm %q with an ECDSA signature", alg), signSessionJWTECDSA(t, k.ec, sessionTestHeader(alg, "ec-key"), claims))
	}
	add("algorithm that is not a string", signSessionJWTECDSA(t, k.ec, map[string]any{"alg": []string{"ES256"}, "kid": "ec-key"}, claims))
	add("no algorithm", signSessionJWTECDSA(t, k.ec, map[string]any{"kid": "ec-key"}, claims))

	// The kid does not select a usable key.
	add("ES256 token with an unknown kid", signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "other-key"), claims))
	add("ES256 token without a kid", signSessionJWTECDSA(t, k.ec, map[string]any{"alg": "ES256"}, claims))
	add("ES256 token with a kid that is not a string", signSessionJWTECDSA(t, k.ec, map[string]any{"alg": "ES256", "kid": 1}, claims))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireSessionToken(t, client, tt.token, false)
		})
	}
	require.Equal(t, int32(1), requests.Load(), "a token that is not valid must not cause a second JWKS request during the cooldown")
}

// The checks on the header and on the claims do not depend on the signature
// algorithm. An ES256 token gets the same results as an RS256 token.
func TestSessionJWTES256Claims(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	client, _ := uniqueSessionTestClient(t, sessionTestECJWK(t, "ec-key", key))
	for _, tt := range []struct {
		name          string
		change        func(header, claims map[string]any)
		authenticated bool
		expired       bool
	}{
		{name: "valid", authenticated: true},
		{name: "expired", change: func(h, c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, expired: true},
		{name: "wrong issuer", change: func(h, c map[string]any) { c["iss"] = "https://attacker.example/" }},
		{name: "wrong audience", change: func(h, c map[string]any) { c["aud"] = "other" }},
		{name: "not yet valid", change: func(h, c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() }},
		{name: "agent token", change: func(h, c map[string]any) { c["sub_profile"] = "ai_agent" }},
		{name: "widget token", change: func(h, c map[string]any) { c["sub_type"] = "authkit" }},
		{name: "missing sid", change: func(h, c map[string]any) { delete(c, "sid") }},
		{name: "missing auth_time", change: func(h, c map[string]any) { delete(c, "auth_time") }},
		{name: "critical header", change: func(h, c map[string]any) { h["crit"], h["custom"] = []string{"custom"}, true }},
		{name: "critical header for an unencoded payload", change: func(h, c map[string]any) { h["crit"], h["b64"] = []string{"b64"}, false }},
		{name: "empty critical header", change: func(h, c map[string]any) { h["crit"] = []string{} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			header, claims := sessionTestHeader("ES256", "ec-key"), sessionTestClaims()
			if tt.change != nil {
				tt.change(header, claims)
			}
			result := authenticateSessionToken(t, client, signSessionJWTECDSA(t, key, header, claims))
			switch {
			case tt.authenticated:
				require.True(t, result.Authenticated, "reason: %s", result.Reason)
			case tt.expired:
				require.Equal(t, "session_expired", result.Reason)
				require.True(t, result.NeedsRefresh)
				require.Equal(t, "sess_123", result.SessionID)
			default:
				require.Equal(t, &workos.AuthenticateSessionResult{Reason: "invalid_jwt"}, result)
			}
		})
	}
}

// An ES256 signature in a JWS is R then S, each with 32 bytes. The verifier
// must accept each valid encoding and must reject each other form.
func TestSessionJWTES256Signatures(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	client, _ := uniqueSessionTestClient(t, sessionTestECJWK(t, "ec-key", key))
	input := sessionSigningInput(t, sessionTestHeader("ES256", "ec-key"), sessionTestClaims())
	digest := sha256.Sum256([]byte(input))
	order := elliptic.P256().Params().N
	orderBytes := order.FillBytes(make([]byte, 32))

	// signatureWhere signs again until the signature has the given property.
	// The rarest property here occurs in about one of 256 signatures.
	signatureWhere := func(wanted func(signature []byte) bool) []byte {
		for i := 0; i < 100000; i++ {
			if signature := ecdsaSessionSignature(t, key, digest[:]); wanted(signature) {
				return signature
			}
		}
		t.Fatal("no signature has the wanted property")
		return nil
	}
	signature := ecdsaSessionSignature(t, key, digest[:])
	s := new(big.Int).SetBytes(signature[32:])
	otherS := new(big.Int).Sub(order, s).FillBytes(make([]byte, 32))
	concat := func(parts ...[]byte) []byte {
		var joined []byte
		for _, part := range parts {
			joined = append(joined, part...)
		}
		return joined
	}
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	changedBit := append([]byte(nil), signature...)
	changedBit[63] ^= 1
	changedClaims := sessionTestClaims()
	changedClaims["role"] = "superadmin"

	for _, tt := range []struct {
		name          string
		token         string
		authenticated bool
	}{
		{"signature", sessionTokenWithSignature(input, signature), true},
		{"signature with the other valid s", sessionTokenWithSignature(input, concat(signature[:32], otherS)), true},
		{"r starts with a zero byte", sessionTokenWithSignature(input, signatureWhere(func(sig []byte) bool { return sig[0] == 0 })), true},
		{"s starts with a zero byte", sessionTokenWithSignature(input, signatureWhere(func(sig []byte) bool { return sig[32] == 0 })), true},
		{"r has its top bit set", sessionTokenWithSignature(input, signatureWhere(func(sig []byte) bool { return sig[0] >= 0x80 })), true},

		{"one bit of the signature changed", sessionTokenWithSignature(input, changedBit), false},
		{"signature of different claims", sessionTokenWithSignature(sessionSigningInput(t, sessionTestHeader("ES256", "ec-key"), changedClaims), signature), false},
		{"signature from a different P-256 key", sessionTokenWithSignature(input, ecdsaSessionSignature(t, other, digest[:])), false},
		{"63 bytes", sessionTokenWithSignature(input, signature[:63]), false},
		{"65 bytes", sessionTokenWithSignature(input, concat(signature, []byte{0})), false},
		{"65 bytes with a zero byte first", sessionTokenWithSignature(input, concat([]byte{0}, signature)), false},
		{"66 bytes with a zero byte before r and before s", sessionTokenWithSignature(input, concat([]byte{0}, signature[:32], []byte{0}, signature[32:])), false},
		{"the signature two times", sessionTokenWithSignature(input, concat(signature, signature)), false},
		{"DER", sessionTokenWithSignature(input, der), false},
		{"no signature", input + ".", false},
		{"r and s exchanged", sessionTokenWithSignature(input, concat(signature[32:], signature[:32])), false},
		{"r and s are zero", sessionTokenWithSignature(input, make([]byte, 64)), false},
		{"r is zero", sessionTokenWithSignature(input, concat(make([]byte, 32), signature[32:])), false},
		{"s is zero", sessionTokenWithSignature(input, concat(signature[:32], make([]byte, 32))), false},
		{"r is the order of the curve", sessionTokenWithSignature(input, concat(orderBytes, signature[32:])), false},
		{"s is the order of the curve", sessionTokenWithSignature(input, concat(signature[:32], orderBytes)), false},
		{"signature with padding", sessionTokenWithSignature(input, signature) + "==", false},
		{"signature in the standard base64 alphabet", input + "." + base64.RawStdEncoding.EncodeToString(signatureWhere(func(sig []byte) bool {
			return strings.ContainsAny(base64.RawStdEncoding.EncodeToString(sig), "+/")
		})), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireSessionToken(t, client, tt.token, tt.authenticated)
		})
	}
}

// A P-256 coordinate that starts with a zero byte keeps its 32 bytes in the JWK.
func TestSessionJWTES256KeyWithLeadingZeroCoordinate(t *testing.T) {
	for _, coordinate := range []string{"x", "y"} {
		t.Run(coordinate, func(t *testing.T) {
			var key *ecdsa.PrivateKey
			var jwk map[string]any
			for i := 0; i < 100000 && jwk == nil; i++ {
				candidate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				require.NoError(t, err)
				candidateJWK := sessionTestECJWK(t, "ec-key", candidate)
				value, err := base64.RawURLEncoding.DecodeString(candidateJWK[coordinate].(string))
				require.NoError(t, err)
				require.Len(t, value, 32)
				// About one key in 256 has this property.
				if value[0] == 0 {
					key, jwk = candidate, candidateJWK
				}
			}
			require.NotNil(t, jwk, "no key has the wanted coordinate")
			client, _ := uniqueSessionTestClient(t, jwk)
			token := signSessionJWTECDSA(t, key, sessionTestHeader("ES256", "ec-key"), sessionTestClaims())
			requireSessionToken(t, client, token, true)
		})
	}
}

// The SDK has no list of signature algorithms. A token is valid if the JWT
// library has its algorithm and the key set has one key that fits it. Each
// algorithm here verifies with a key that has no alg member and with a key
// whose alg member is the algorithm. The SDK source code names none of these
// algorithms.
func TestSessionJWTAlgorithms(t *testing.T) {
	newRSA := func(bits int) *rsa.PrivateKey {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		require.NoError(t, err)
		return key
	}
	newEC := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		return key
	}
	rsa2048, rsa3072, rsa4096 := newRSA(2048), newRSA(3072), newRSA(4096)
	p256, p384, p521 := newEC(elliptic.P256()), newEC(elliptic.P384()), newEC(elliptic.P521())
	_, okp, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	_, otherOKP, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keys := []any{
		sessionTestRSAJWK(t, "rsa-2048", rsa2048, "RS256"), sessionTestRSAJWK(t, "rsa-3072", rsa3072, "RS256"),
		sessionTestRSAJWK(t, "rsa-4096", rsa4096, "RS256"), sessionTestRSAJWK(t, "rsa-no-alg", rsa2048, nil),
		sessionTestECJWK(t, "p256", p256), jwkWithout(sessionTestECJWK(t, "p256-no-alg", p256), "alg"),
		sessionTestECJWK(t, "p384", p384), jwkWithout(sessionTestECJWK(t, "p384-no-alg", p384), "alg"),
		sessionTestECJWK(t, "p521", p521), jwkWithout(sessionTestECJWK(t, "p521-no-alg", p521), "alg"),
		sessionTestOKPJWK("okp", okp), jwkWithout(sessionTestOKPJWK("okp-no-alg", okp), "alg"),
		// One key of each type with one key ID and no alg member. The type of
		// the key, and for an EC key its curve, selects the key for a token.
		sessionTestRSAJWK(t, "shared", rsa2048, nil), jwkWithout(sessionTestECJWK(t, "shared", p256), "alg"),
		jwkWithout(sessionTestECJWK(t, "shared", p384), "alg"), jwkWithout(sessionTestECJWK(t, "shared", p521), "alg"),
		jwkWithout(sessionTestOKPJWK("shared", okp), "alg"),
	}
	rsaAlgorithms := []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
	for _, alg := range rsaAlgorithms[1:] {
		keys = append(keys, sessionTestRSAJWK(t, "rsa-"+alg, rsa2048, alg))
	}
	client, requests := uniqueSessionTestClient(t, keys...)
	claims := sessionTestClaims()

	type tokenCase struct{ name, token string }
	var accepted, rejected []tokenCase
	accept := func(alg, kid string, key crypto.Signer) {
		accepted = append(accepted, tokenCase{alg + " with the key " + kid, signSessionToken(t, key, sessionTestHeader(alg, kid), claims)})
	}
	reject := func(name, token string) { rejected = append(rejected, tokenCase{name, token}) }

	accept("RS256", "rsa-2048", rsa2048)
	accept("RS256", "rsa-3072", rsa3072)
	accept("RS256", "rsa-4096", rsa4096)
	for _, alg := range rsaAlgorithms {
		accept(alg, "rsa-no-alg", rsa2048)
		accept(alg, "shared", rsa2048)
	}
	for _, alg := range rsaAlgorithms[1:] {
		accept(alg, "rsa-"+alg, rsa2048)
	}
	for _, kid := range []string{"p256", "p256-no-alg", "shared"} {
		accept("ES256", kid, p256)
	}
	for _, kid := range []string{"p384", "p384-no-alg", "shared"} {
		accept("ES384", kid, p384)
	}
	for _, kid := range []string{"p521", "p521-no-alg", "shared"} {
		accept("ES512", kid, p521)
	}
	for _, kid := range []string{"okp", "okp-no-alg", "shared"} {
		accept("EdDSA", kid, okp)
	}
	// The JWT library accepts each salt length of an RSASSA-PSS signature,
	// and the SDK adds no check. A salt of 20 bytes is not the hash size. The
	// value rsa.PSSSaltLengthAuto gives the largest salt.
	for _, salt := range []int{20, rsa.PSSSaltLengthAuto} {
		input := sessionSigningInput(t, sessionTestHeader("PS256", "rsa-no-alg"), claims)
		hash, digest := sessionTestDigest(t, "PS256", input)
		signature, err := rsa.SignPSS(rand.Reader, rsa2048, hash, digest, &rsa.PSSOptions{SaltLength: salt})
		require.NoError(t, err)
		accepted = append(accepted, tokenCase{fmt.Sprintf("PS256 with the salt length option %d", salt), sessionTokenWithSignature(input, signature)})
	}

	// The algorithm of the token does not fit the type of the key.
	reject("RS256 token for the P-256 key", signSessionToken(t, rsa2048, sessionTestHeader("RS256", "p256-no-alg"), claims))
	reject("PS256 token for the P-384 key", signSessionToken(t, rsa2048, sessionTestHeader("PS256", "p384-no-alg"), claims))
	reject("RS256 token for the Ed25519 key", signSessionToken(t, rsa2048, sessionTestHeader("RS256", "okp-no-alg"), claims))
	reject("ES256 token for the RSA key", signSessionToken(t, p256, sessionTestHeader("ES256", "rsa-no-alg"), claims))
	reject("ES256 token for the Ed25519 key", signSessionToken(t, p256, sessionTestHeader("ES256", "okp-no-alg"), claims))
	reject("EdDSA token for the RSA key", signSessionToken(t, okp, sessionTestHeader("EdDSA", "rsa-no-alg"), claims))
	reject("EdDSA token for the P-256 key", signSessionToken(t, okp, sessionTestHeader("EdDSA", "p256-no-alg"), claims))

	// The curve of the key is not the curve of the algorithm. The JWT library
	// does not compare the two curves. It verifies a signature from a smaller
	// curve if zero bytes fill r and s to the size of the algorithm. The SDK
	// must reject each such token.
	padded := func(alg string, size int, key *ecdsa.PrivateKey, kid string) string {
		input := sessionSigningInput(t, sessionTestHeader(alg, kid), claims)
		_, digest := sessionTestDigest(t, alg, input)
		signature := ecdsaSessionSignature(t, key, digest)
		half := len(signature) / 2
		fill := make([]byte, size-half)
		return sessionTokenWithSignature(input, bytes.Join([][]byte{fill, signature[:half], fill, signature[half:]}, nil))
	}
	reject("ES384 token from the P-256 key", padded("ES384", 48, p256, "p256-no-alg"))
	reject("ES512 token from the P-256 key", padded("ES512", 66, p256, "p256-no-alg"))
	reject("ES512 token from the P-384 key", padded("ES512", 66, p384, "p384-no-alg"))
	reject("ES256 token from the P-384 key", signSessionToken(t, p384, sessionTestHeader("ES256", "p384-no-alg"), claims))
	reject("ES384 token from the P-521 key", signSessionToken(t, p521, sessionTestHeader("ES384", "p521-no-alg"), claims))

	// The alg member of the key is not the algorithm of the token. The
	// signature is good for the key and for the algorithm of the token.
	reject("RS384 token for the key with alg RS256", signSessionToken(t, rsa3072, sessionTestHeader("RS384", "rsa-3072"), claims))
	reject("PS256 token for the key with alg RS256", signSessionToken(t, rsa2048, sessionTestHeader("PS256", "rsa-2048"), claims))
	reject("RS256 token for the key with alg PS256", signSessionToken(t, rsa2048, sessionTestHeader("RS256", "rsa-PS256"), claims))
	reject("PS512 token for the key with alg PS256", signSessionToken(t, rsa2048, sessionTestHeader("PS512", "rsa-PS256"), claims))
	reject("RS512 token for the key with alg RS384", signSessionToken(t, rsa2048, sessionTestHeader("RS512", "rsa-RS384"), claims))

	// An ECDSA signature is r then s, each with the full size of the curve.
	// An EdDSA signature has 64 bytes.
	for _, tt := range []struct {
		alg, kid string
		key      *ecdsa.PrivateKey
	}{{"ES384", "p384", p384}, {"ES512", "p521", p521}} {
		input := sessionSigningInput(t, sessionTestHeader(tt.alg, tt.kid), claims)
		_, digest := sessionTestDigest(t, tt.alg, input)
		signature := ecdsaSessionSignature(t, tt.key, digest)
		half := len(signature) / 2
		der, err := ecdsa.SignASN1(rand.Reader, tt.key, digest)
		require.NoError(t, err)
		reject(tt.alg+" signature in DER", sessionTokenWithSignature(input, der))
		reject(tt.alg+" signature with one byte less", sessionTokenWithSignature(input, signature[:len(signature)-1]))
		reject(tt.alg+" signature with one byte more", sessionTokenWithSignature(input, append(append([]byte(nil), signature...), 0)))
		reject(tt.alg+" signature with a zero byte before r and before s", sessionTokenWithSignature(input, bytes.Join([][]byte{{0}, signature[:half], {0}, signature[half:]}, nil)))
		reject(tt.alg+" signature with r and s exchanged", sessionTokenWithSignature(input, bytes.Join([][]byte{signature[half:], signature[:half]}, nil)))
	}
	input := sessionSigningInput(t, sessionTestHeader("EdDSA", "okp"), claims)
	signature := ed25519.Sign(okp, []byte(input))
	reject("EdDSA signature of 63 bytes", sessionTokenWithSignature(input, signature[:63]))
	reject("EdDSA signature of 65 bytes", sessionTokenWithSignature(input, append(append([]byte(nil), signature...), 0)))
	reject("EdDSA signature from a different key", sessionTokenWithSignature(input, ed25519.Sign(otherOKP, []byte(input))))

	for _, tt := range accepted {
		t.Run(tt.name, func(t *testing.T) { requireSessionToken(t, client, tt.token, true) })
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) { requireSessionToken(t, client, tt.token, false) })
	}
	require.Equal(t, int32(1), requests.Load(), "all tokens must use one cached key set")
}

// An unsigned token and a MAC token are never valid, because the SDK gives
// the JWT library public keys only. The SDK rejects such a token before a
// JWKS request. The same applies to a token with no kid and to a token with a
// crit header member. It also applies to a token with an algorithm that the
// JWT library does not have. The results stay the same when the key set is in
// the cache. The key set has oct entries with the key ID of the tokens.
func TestSessionJWTUnsignedAndMACTokens(t *testing.T) {
	key := sessionTestKey(t)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	modulus := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	secrets := []struct {
		name  string
		value []byte
	}{
		{"RSA public key in PEM", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})},
		{"RSA public key in DER", der},
		{"RSA modulus", key.N.Bytes()},
		{"text of the n member", []byte(modulus)},
	}
	// Each secret is also the k member of an oct entry with the key ID of
	// the tokens. The oct entries are before the RSA key.
	var keys []any
	for _, secret := range secrets {
		keys = append(keys,
			map[string]any{"kid": "rsa-key", "kty": "oct", "k": base64.RawURLEncoding.EncodeToString(secret.value)},
			map[string]any{"kid": "rsa-key", "kty": "oct", "alg": "HS256", "use": "sig", "k": base64.RawURLEncoding.EncodeToString(secret.value)},
		)
	}
	keys = append(keys, sessionTestRSAJWK(t, "rsa-key", key, nil))
	client, requests := uniqueSessionTestClient(t, keys...)
	claims := sessionTestClaims()

	type tokenCase struct{ name, token string }
	var tokens []tokenCase
	add := func(name, token string) { tokens = append(tokens, tokenCase{name, token}) }
	// Each letter case of the name none.
	for i := 0; i < 16; i++ {
		name := []byte("none")
		for letter := range name {
			if i&(1<<letter) != 0 {
				name[letter] -= 'a' - 'A'
			}
		}
		input := sessionSigningInput(t, sessionTestHeader(string(name), "rsa-key"), claims)
		add(string(name)+" without a signature", input+".")
		add(string(name)+" with an RSA signature", signSessionJWT(t, key, sessionTestHeader(string(name), "rsa-key"), claims))
	}
	for _, alg := range []struct {
		name string
		hash func() hash.Hash
	}{{"HS256", sha256.New}, {"HS384", sha512.New384}, {"HS512", sha512.New}} {
		for _, secret := range secrets {
			input := sessionSigningInput(t, sessionTestHeader(alg.name, "rsa-key"), claims)
			mac := hmac.New(alg.hash, secret.value)
			mac.Write([]byte(input))
			add(alg.name+" with the "+secret.name+" as the secret", sessionTokenWithSignature(input, mac.Sum(nil)))
		}
	}
	add("RS256 token without a kid", signSessionJWT(t, key, map[string]any{"alg": "RS256"}, claims))
	add("RS256 token with a crit header member", signSessionJWT(t, key, map[string]any{"alg": "RS256", "kid": "rsa-key", "crit": []string{"custom"}}, claims))
	add("algorithm ES256K, which the JWT library does not have", signSessionJWT(t, key, sessionTestHeader("ES256K", "rsa-key"), claims))
	add("algorithm FUTURE-1, which the JWT library does not have", signSessionJWT(t, key, sessionTestHeader("FUTURE-1", "rsa-key"), claims))

	check := func(t *testing.T) {
		for _, tt := range tokens {
			t.Run(tt.name, func(t *testing.T) { requireSessionToken(t, client, tt.token, false) })
		}
	}
	t.Run("before a JWKS request", check)
	require.Equal(t, int32(0), requests.Load(), "these tokens must not cause a JWKS request")
	// The RSA key verifies a token, thus the key set is correct and is now in
	// the cache.
	requireSessionToken(t, client, signSessionJWT(t, key, sessionTestHeader("RS256", "rsa-key"), claims), true)
	require.Equal(t, int32(1), requests.Load())
	t.Run("with the key set in the cache", check)
	require.Equal(t, int32(1), requests.Load())
}

// sessionTestMethod is a signing method whose type is not a method type of
// the JWT library. An application can put such a method into the method list
// of the library. The calls member counts the calls of Verify.
type sessionTestMethod struct {
	alg    string
	verify func(input string, signature []byte, key any) error
	calls  int
}

func (m *sessionTestMethod) Alg() string { return m.alg }

func (m *sessionTestMethod) Verify(input string, signature []byte, key any) error {
	m.calls++
	return m.verify(input, signature, key)
}

// The tests do not call Sign.
func (m *sessionTestMethod) Sign(string, any) ([]byte, error) { return nil, jwt.ErrInvalidKey }

// registerSessionTestMethod puts method into the method list of the JWT
// library. If inCopy is true, it also puts method into the copy that the SDK
// has of that list. The cleanup of t puts the earlier methods back. The
// library has no function that removes a name. Thus a new name stays in its
// list, and it gives no method, as an unknown name does.
func registerSessionTestMethod(t *testing.T, method *sessionTestMethod, inCopy bool) {
	t.Helper()
	alg := method.alg
	library := jwt.GetSigningMethod(alg)
	jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return method })
	t.Cleanup(func() { jwt.RegisterSigningMethod(alg, func() jwt.SigningMethod { return library }) })
	require.Same(t, method, jwt.GetSigningMethod(alg))
	if inCopy {
		workos.SetSessionSigningMethod(t, alg, method)
	}
}

// sessionTestMethodLists are the two conditions in which a test changes the
// method list of the JWT library. The SDK copies that list one time, when Go
// initializes the SDK package.
//
// In the first condition, only the list of the library has the method of the
// test. That is the result of a change after Go initialized the SDK package.
// In the second condition, the copy of the SDK also has the method. That is
// the result of a change before that time.
var sessionTestMethodLists = []struct {
	name   string
	inCopy bool
}{
	{"method list of the library", false},
	{"method list of the library and copy of the SDK", true},
}

// The JWT library has one list of signing methods for the process. An
// application can add a method to that list. It can also replace a method of
// the library. Each case does one such change, in each condition of
// sessionTestMethodLists.
//
// If only the list of the library has the method, the SDK does not use it. A
// token then has the result that it has with no change of the list.
//
// If the copy of the SDK also has the method, the SDK uses it. The SDK knows
// the key type of a method only from the method types of the JWT library.
// Thus it gives no key to a method of a different type. A token with such a
// method gives invalid_jwt and no error, also when the method accepts the
// signature.
//
// In the two conditions, the JWT library does not call the method.
func TestSessionJWTApplicationMethodTypes(t *testing.T) {
	rsaKey := sessionTestKey(t)
	okpPublic, okp, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	// The keys have no alg member. Thus the alg member of a key rejects no
	// token here. Only the type of the method can reject a token.
	client, requests := uniqueSessionTestClient(t,
		sessionTestRSAJWK(t, "rsa-key", rsaKey, nil), jwkWithout(sessionTestOKPJWK("okp-key", okp), "alg"),
	)
	claims := sessionTestClaims()
	// The two keys verify tokens with the methods of the library, thus the
	// key set is correct. It is now in the cache.
	rs256 := signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims)
	requireSessionToken(t, client, rs256, true)
	requireSessionToken(t, client, signSessionToken(t, okp, sessionTestHeader("EdDSA", "okp-key"), claims), true)

	hs256 := func(secret []byte, input string) []byte {
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(input))
		return mac.Sum(nil)
	}
	// The JWT library does not have this name.
	const newName = "APPLICATION-1"
	newNameInput := sessionSigningInput(t, sessionTestHeader(newName, "rsa-key"), claims)
	hs256Input := sessionSigningInput(t, sessionTestHeader("HS256", "okp-key"), claims)
	for _, tt := range []struct {
		name   string
		method *sessionTestMethod
		token  string
		// authenticated is the result if only the list of the library has the
		// method. It is the result with no change of the list.
		authenticated bool
	}{
		{
			"method with a new name that accepts each signature",
			&sessionTestMethod{alg: newName, verify: func(string, []byte, any) error { return nil }},
			sessionTokenWithSignature(newNameInput, []byte("not a signature")),
			false,
		},
		{
			"HS256 method that takes an Ed25519 public key as the secret",
			&sessionTestMethod{alg: "HS256", verify: func(input string, signature []byte, key any) error {
				secret, ok := key.(ed25519.PublicKey)
				if !ok || !hmac.Equal(signature, hs256(secret, input)) {
					return jwt.ErrSignatureInvalid
				}
				return nil
			}},
			sessionTokenWithSignature(hs256Input, hs256(okpPublic, hs256Input)),
			false,
		},
		{
			"RS256 method that calls the RS256 method of the library",
			&sessionTestMethod{alg: "RS256", verify: jwt.SigningMethodRS256.Verify},
			rs256,
			true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, lists := range sessionTestMethodLists {
				t.Run(lists.name, func(t *testing.T) {
					// Each condition has its own method, thus its own count of
					// calls.
					method := &sessionTestMethod{alg: tt.method.alg, verify: tt.method.verify}
					registerSessionTestMethod(t, method, lists.inCopy)
					requireSessionToken(t, client, tt.token, tt.authenticated && !lists.inCopy)
					require.Zero(t, method.calls, "the JWT library must not call the method")
				})
			}
		})
	}
	// Each method of the library is in its place again.
	require.Nil(t, jwt.GetSigningMethod(newName))
	require.Same(t, jwt.SigningMethodHS256, jwt.GetSigningMethod("HS256"))
	require.Same(t, jwt.SigningMethodRS256, jwt.GetSigningMethod("RS256"))
	requireSessionToken(t, client, rs256, true)
	require.Equal(t, int32(1), requests.Load(), "all tokens must use one cached key set")
}

// A package can replace methods of the JWT library when an application
// imports it. Each method here has the name of a method of the library. It
// calls that method of the library. The SDK gets the key set while the method
// is in the method list of the library. Each case does this in each condition
// of sessionTestMethodLists.
//
// If only the list of the library has the method, the SDK does not use it. A
// token then has the result that it has with no change of the list.
//
// If the copy of the SDK also has the method, a token with that algorithm
// gives invalid_jwt and no error. The alg member of the key does not change
// this result.
//
// In the two conditions, the JWT library does not call the method, and a
// token for a different method of the library stays valid.
func TestSessionJWTReplacedLibraryMethods(t *testing.T) {
	rsaKey := sessionTestKey(t)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, okp, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	claims := sessionTestClaims()
	eddsa := signSessionToken(t, okp, sessionTestHeader("EdDSA", "okp-key"), claims)

	// The P-256 key signs a token with the ES384 header. Zero bytes fill r and
	// s to the size of the P-384 curve. The JWT library does not compare the
	// curve of the key with the curve of the method.
	es384Input := sessionSigningInput(t, sessionTestHeader("ES384", "ec-key"), claims)
	_, digest := sessionTestDigest(t, "ES384", es384Input)
	signature := ecdsaSessionSignature(t, p256, digest)
	fill := make([]byte, 48-32)
	es384 := sessionTokenWithSignature(es384Input, bytes.Join([][]byte{fill, signature[:32], fill, signature[32:]}, nil))

	for _, tt := range []struct {
		name, alg string
		jwk       map[string]any
		token     string
		// authenticated is the result if only the list of the library has the
		// method. It is the result with no change of the list.
		authenticated bool
	}{
		{
			"RS256 token for an RSA key with the alg member RS256", "RS256",
			sessionTestRSAJWK(t, "rsa-key", rsaKey, "RS256"),
			signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims),
			true,
		},
		{
			"RS256 token for an RSA key with no alg member", "RS256",
			sessionTestRSAJWK(t, "rsa-key", rsaKey, nil),
			signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims),
			true,
		},
		{
			"ES256 token for a P-256 key with the alg member ES256", "ES256",
			sessionTestECJWK(t, "ec-key", p256),
			signSessionToken(t, p256, sessionTestHeader("ES256", "ec-key"), claims),
			true,
		},
		{
			// The curve of the key is not the curve of the ES384 method of the
			// library. Thus the token is not valid in each condition.
			"ES384 token from a P-256 key with the alg member ES384", "ES384",
			jwkWith(sessionTestECJWK(t, "ec-key", p256), "alg", "ES384"),
			es384,
			false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, lists := range sessionTestMethodLists {
				t.Run(lists.name, func(t *testing.T) {
					method := &sessionTestMethod{alg: tt.alg, verify: jwt.GetSigningMethod(tt.alg).Verify}
					registerSessionTestMethod(t, method, lists.inCopy)
					// The client is new. Thus its JWKS request comes after the
					// change of the method list.
					client, requests := uniqueSessionTestClient(t, tt.jwk, sessionTestOKPJWK("okp-key", okp))
					requireSessionToken(t, client, tt.token, tt.authenticated && !lists.inCopy)
					require.Zero(t, method.calls, "the JWT library must not call the method")
					requireSessionToken(t, client, eddsa, true)
					require.Equal(t, int32(1), requests.Load(), "the two tokens must use one cached key set")
				})
			}
		})
	}
	// Each method of the library is in its place again.
	require.Same(t, jwt.SigningMethodRS256, jwt.GetSigningMethod("RS256"))
	require.Same(t, jwt.SigningMethodES256, jwt.GetSigningMethod("ES256"))
	require.Same(t, jwt.SigningMethodES384, jwt.GetSigningMethod("ES384"))
}

// An application can replace a method of the JWT library after Go initialized
// the SDK package. The copy of the SDK still has the method of the library,
// and the JWT library verifies each token with the method of the copy. A good
// token authenticates. A token with a bad signature gives invalid_jwt and no
// error, also when the new method accepts each signature. The JWT library
// does not call the new method.
func TestSessionJWTMethodReplacedAfterStart(t *testing.T) {
	rsaKey, otherKey := sessionTestKey(t), sessionTestKey(t)
	client, requests := uniqueSessionTestClient(t, sessionTestRSAJWK(t, "rsa-key", rsaKey, "RS256"))
	claims := sessionTestClaims()
	good := signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims)
	// A different RSA key signed this token.
	bad := signSessionToken(t, otherKey, sessionTestHeader("RS256", "rsa-key"), claims)
	for _, tt := range []struct {
		name   string
		verify func(input string, signature []byte, key any) error
	}{
		{"method that rejects each signature", func(string, []byte, any) error { return jwt.ErrSignatureInvalid }},
		{"method that calls the RS256 method of the library", jwt.SigningMethodRS256.Verify},
		{"method that accepts each signature", func(string, []byte, any) error { return nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			method := &sessionTestMethod{alg: "RS256", verify: tt.verify}
			registerSessionTestMethod(t, method, false)
			requireSessionToken(t, client, good, true)
			requireSessionToken(t, client, bad, false)
			require.Zero(t, method.calls, "the JWT library must not call a method that the copy does not have")
		})
	}
	// The method of the library is in its place again.
	require.Same(t, jwt.SigningMethodRS256, jwt.GetSigningMethod("RS256"))
	require.Equal(t, int32(1), requests.Load(), "all tokens must use one cached key set")
}

// An application can add a method with a new name to the method list of the
// JWT library after Go initialized the SDK package. The copy of the SDK does
// not have that name. A token with that name gives invalid_jwt and no error,
// also when the method accepts each signature. The SDK makes no JWKS request
// for such a token, and the JWT library does not call the method.
func TestSessionJWTMethodNameAddedAfterStart(t *testing.T) {
	rsaKey := sessionTestKey(t)
	client, requests := uniqueSessionTestClient(t, sessionTestRSAJWK(t, "rsa-key", rsaKey, nil))
	claims := sessionTestClaims()
	// The JWT library does not have this name.
	const newName = "APPLICATION-2"
	method := &sessionTestMethod{alg: newName, verify: func(string, []byte, any) error { return nil }}
	registerSessionTestMethod(t, method, false)
	// The RSA key signs the token. The signature is good for RS256.
	token := signSessionJWT(t, rsaKey, sessionTestHeader(newName, "rsa-key"), claims)

	requireSessionToken(t, client, token, false)
	require.Equal(t, int32(0), requests.Load(), "a name that the copy does not have must not cause a JWKS request")
	// The RSA key verifies a token, thus the key set is correct and is now in
	// the cache.
	requireSessionToken(t, client, signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims), true)
	require.Equal(t, int32(1), requests.Load())
	requireSessionToken(t, client, token, false)
	require.Equal(t, int32(1), requests.Load())
	require.Zero(t, method.calls, "the JWT library must not call a method that the copy does not have")
}

// An application can make the method list of the JWT library give no method
// for the name of a library method. The JWT library reads its list for each
// token, before it calls the key function of the SDK. It rejects a token if
// the list has no method for the alg header member. The copy of the SDK
// cannot change this result.
//
// Thus a good token with that algorithm gives invalid_jwt and no error, and
// the SDK makes no JWKS request for it. A token with a different algorithm
// stays valid. The first token is valid again when the list has the method
// of the library again.
func TestSessionJWTMethodRemovedAfterStart(t *testing.T) {
	rsaKey := sessionTestKey(t)
	_, okp, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	client, requests := uniqueSessionTestClient(t, sessionTestRSAJWK(t, "rsa-key", rsaKey, "RS256"), sessionTestOKPJWK("okp-key", okp))
	claims := sessionTestClaims()
	rs256 := signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims)

	t.Run("list with no method for RS256", func(t *testing.T) {
		library := jwt.GetSigningMethod("RS256")
		jwt.RegisterSigningMethod("RS256", func() jwt.SigningMethod { return nil })
		t.Cleanup(func() { jwt.RegisterSigningMethod("RS256", func() jwt.SigningMethod { return library }) })
		require.Nil(t, jwt.GetSigningMethod("RS256"))

		requireSessionToken(t, client, rs256, false)
		require.Equal(t, int32(0), requests.Load(), "the JWT library must reject the token before it calls the key function")
		requireSessionToken(t, client, signSessionToken(t, okp, sessionTestHeader("EdDSA", "okp-key"), claims), true)
		require.Equal(t, int32(1), requests.Load())
		// The key set is now in the cache. The result stays the same.
		requireSessionToken(t, client, rs256, false)
	})
	// The method of the library is in its place again.
	require.Same(t, jwt.SigningMethodRS256, jwt.GetSigningMethod("RS256"))
	requireSessionToken(t, client, rs256, true)
	require.Equal(t, int32(1), requests.Load(), "all tokens must use one cached key set")
}

// Calls of the SDK and changes of the method list of the JWT library can
// occur at the same time. Each goroutine here changes the list before each
// pair of calls. It puts a method that accepts each signature into the list,
// or it puts the method of the library back. Each good token authenticates,
// and each token with a bad signature gives invalid_jwt. The JWT library does
// not call the new method. With the -race flag, a data race in these calls
// makes the test fail.
func TestSessionJWTConcurrentMethodListChanges(t *testing.T) {
	rsaKey, otherKey := sessionTestKey(t), sessionTestKey(t)
	client, requests := uniqueSessionTestClient(t, sessionTestRSAJWK(t, "rsa-key", rsaKey, "RS256"))
	claims := sessionTestClaims()
	good := sealSessionToken(t, signSessionToken(t, rsaKey, sessionTestHeader("RS256", "rsa-key"), claims))
	// A different RSA key signed this token.
	bad := sealSessionToken(t, signSessionToken(t, otherKey, sessionTestHeader("RS256", "rsa-key"), claims))

	library := jwt.GetSigningMethod("RS256")
	method := &sessionTestMethod{alg: "RS256", verify: func(string, []byte, any) error { return nil }}
	t.Cleanup(func() { jwt.RegisterSigningMethod("RS256", func() jwt.SigningMethod { return library }) })

	var calls sync.WaitGroup
	for i := 0; i < 16; i++ {
		calls.Add(1)
		go func() {
			defer calls.Done()
			for j := 0; j < 25; j++ {
				next := jwt.SigningMethod(method)
				if (i+j)%2 == 1 {
					next = library
				}
				jwt.RegisterSigningMethod("RS256", func() jwt.SigningMethod { return next })
				result, err := client.AuthenticateSession(context.Background(), good, testCookiePassword)
				if err != nil || !result.Authenticated {
					t.Errorf("a good token did not authenticate: %v, %+v", err, result)
				}
				result, err = client.AuthenticateSession(context.Background(), bad, testCookiePassword)
				if err != nil || result.Authenticated || result.Reason != "invalid_jwt" {
					t.Errorf("a token with a bad signature did not give invalid_jwt: %v, %+v", err, result)
				}
			}
		}()
	}
	calls.Wait()
	require.Zero(t, method.calls, "the JWT library must not call a method that the copy does not have")
	require.Equal(t, int32(1), requests.Load(), "all tokens must use one cached key set")
}

// Two keys with one key ID are ambiguous for an algorithm that fits the two
// keys. A token with that algorithm and that key ID gives invalid_jwt and no
// error, also when one of the keys signed it. The key set stays usable, and
// each other token authenticates. This includes a token with the same key ID
// and an algorithm that fits only one of the keys.
func TestSessionJWTDuplicateKeyIDs(t *testing.T) {
	k := newSessionTestKeys(t)
	first, second := sessionTestKey(t), sessionTestKey(t)
	otherP384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, otherOKP, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	client, requests := uniqueSessionTestClient(t,
		k.rsaJWK, k.ecJWK,
		// Two RSA keys with the same alg member.
		sessionTestRSAJWK(t, "rsa-same-alg", first, "PS256"), sessionTestRSAJWK(t, "rsa-same-alg", second, "PS256"),
		sessionTestRSAJWK(t, "rsa-same-alg-rs384", first, "RS384"), sessionTestRSAJWK(t, "rsa-same-alg-rs384", second, "RS384"),
		// An RSA key with an alg member and an RSA key with no alg member.
		sessionTestRSAJWK(t, "rsa-one-alg", first, "PS256"), sessionTestRSAJWK(t, "rsa-one-alg", second, nil),
		// Two RSA keys with different alg members.
		sessionTestRSAJWK(t, "rsa-two-algs", first, "RS384"), sessionTestRSAJWK(t, "rsa-two-algs", second, "RS256"),
		// Two P-384 keys, and two Ed25519 keys.
		jwkWithout(sessionTestECJWK(t, "p384-dup", k.p384), "alg"), sessionTestECJWK(t, "p384-dup", otherP384),
		sessionTestOKPJWK("okp-dup", k.okp), sessionTestOKPJWK("okp-dup", otherOKP),
		// A P-256 key and a P-384 key. No algorithm fits the two keys.
		jwkWithout(sessionTestECJWK(t, "two-curves", k.ec), "alg"), jwkWithout(sessionTestECJWK(t, "two-curves", k.p384), "alg"),
	)
	claims := sessionTestClaims()
	for _, tt := range []struct {
		name          string
		alg, kid      string
		key           crypto.Signer
		authenticated bool
	}{
		{"RS256 token for a different key ID", "RS256", "rsa-key", k.rsa, true},
		{"ES256 token for a different key ID", "ES256", "ec-key", k.ec, true},

		{"same alg member, token from the first key", "PS256", "rsa-same-alg", first, false},
		{"same alg member, token from the second key", "PS256", "rsa-same-alg", second, false},
		{"same alg member, token with a different algorithm", "RS256", "rsa-same-alg", first, false},
		{"same alg member RS384, token from the first key", "RS384", "rsa-same-alg-rs384", first, false},
		{"same alg member RS384, token from the second key", "RS384", "rsa-same-alg-rs384", second, false},

		{"one alg member, token with that algorithm from the first key", "PS256", "rsa-one-alg", first, false},
		{"one alg member, token with that algorithm from the second key", "PS256", "rsa-one-alg", second, false},
		{"one alg member, RS256 token from the key with no alg member", "RS256", "rsa-one-alg", second, true},
		{"one alg member, PS512 token from the key with no alg member", "PS512", "rsa-one-alg", second, true},
		{"one alg member, RS256 token from the key with the alg member", "RS256", "rsa-one-alg", first, false},

		{"different alg members, RS384 token from the RS384 key", "RS384", "rsa-two-algs", first, true},
		{"different alg members, RS256 token from the RS256 key", "RS256", "rsa-two-algs", second, true},
		{"different alg members, RS256 token from the RS384 key", "RS256", "rsa-two-algs", first, false},
		{"different alg members, PS256 token", "PS256", "rsa-two-algs", first, false},

		{"two P-384 keys, token from the first key", "ES384", "p384-dup", k.p384, false},
		{"two P-384 keys, token from the second key", "ES384", "p384-dup", otherP384, false},
		{"two Ed25519 keys, token from the first key", "EdDSA", "okp-dup", k.okp, false},
		{"two Ed25519 keys, token from the second key", "EdDSA", "okp-dup", otherOKP, false},

		{"P-256 key and P-384 key, ES256 token", "ES256", "two-curves", k.ec, true},
		{"P-256 key and P-384 key, ES384 token", "ES384", "two-curves", k.p384, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireSessionToken(t, client, signSessionToken(t, tt.key, sessionTestHeader(tt.alg, tt.kid), claims), tt.authenticated)
		})
	}
	require.Equal(t, int32(1), requests.Load(), "an ambiguous kid must not cause a second JWKS request during the cooldown")
}

// One rule for a duplicate key ID is older than the other rules, and its
// result must not change. The SDK does not trust a key set in which two RSA
// keys with one key ID can verify an RS256 token. Each of the two keys has
// the alg member RS256 or no alg member. Each token then gives
// jwks_unavailable and an error that matches ErrSigningKeyUnavailable, also a
// token for a different key. The text of the error must not change.
func TestSessionJWTDuplicateRSAKeyIDIsUnavailable(t *testing.T) {
	k := newSessionTestKeys(t)
	other := sessionTestKey(t)
	claims := sessionTestClaims()
	tokens := []string{
		signSessionJWT(t, k.rsa, sessionTestHeader("RS256", "rsa-key"), claims),
		signSessionToken(t, other, sessionTestHeader("PS256", "rsa-key"), claims),
		signSessionJWTECDSA(t, k.ec, sessionTestHeader("ES256", "ec-key"), claims),
	}
	for _, tt := range []struct {
		name              string
		firstAlg, nextAlg any
	}{
		{"two keys with alg RS256", "RS256", "RS256"},
		{"a key with no alg member and a key with alg RS256", nil, "RS256"},
		{"two keys with no alg member", nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, requests := uniqueSessionTestClient(t,
				k.ecJWK, sessionTestRSAJWK(t, "rsa-key", k.rsa, tt.firstAlg), sessionTestRSAJWK(t, "rsa-key", other, tt.nextAlg),
			)
			for i, token := range tokens {
				result, err := client.AuthenticateSession(context.Background(), sealSessionToken(t, token), testCookiePassword)
				require.Equal(t, &workos.AuthenticateSessionResult{Reason: "jwks_unavailable"}, result)
				require.ErrorIs(t, err, workos.ErrSigningKeyUnavailable)
				// After the first request, the cooldown gives the cause again.
				text := "workos: JWT signing key unavailable: workos: duplicate JWT signing key ID"
				if i > 0 {
					text = "workos: JWT signing key unavailable: retry cooldown after a failed fetch: workos: duplicate JWT signing key ID"
				}
				require.EqualError(t, err, text)
			}
			require.Equal(t, int32(1), requests.Load())
		})
	}
}

// The error for a JWKS request that fails starts with the text of
// ErrSigningKeyUnavailable. No text of the JWT library is before it.
func TestSessionJWKSUnavailableErrorText(t *testing.T) {
	key := sessionTestKey(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	client := workos.NewClient("sk_test", workos.WithBaseURL(server.URL), workos.WithClientID("client_session"))
	token := signSessionJWT(t, key, sessionTestHeader("RS256", "session-key"), sessionTestClaims())
	for i := 0; i < 2; i++ {
		result, err := client.AuthenticateSession(context.Background(), sealSessionToken(t, token), testCookiePassword)
		require.Equal(t, &workos.AuthenticateSessionResult{Reason: "jwks_unavailable"}, result)
		require.ErrorIs(t, err, workos.ErrSigningKeyUnavailable)
		var apiErr *workos.APIError
		require.ErrorAs(t, err, &apiErr)
		prefix := workos.ErrSigningKeyUnavailable.Error() + ": "
		if i > 0 {
			prefix += "retry cooldown after a failed fetch: "
		}
		require.Equal(t, prefix+apiErr.Error(), err.Error())
	}
}

// The name of a header member is case-sensitive (RFC 7515 section 4). The JWT
// library reads the alg member, and the SDK reads the kid and crit members,
// by the exact name. A member whose name has a different letter case is a
// different member, and it has no effect.
func TestSessionJWTHeaderMemberNames(t *testing.T) {
	key := sessionTestKey(t)
	client, requests := uniqueSessionTestClient(t, sessionTestRSAJWK(t, "rsa-key", key, "RS256"), sessionTestRSAJWK(t, "other-key", sessionTestKey(t), "RS256"))
	for _, tt := range []struct {
		header        string
		authenticated bool
	}{
		{`{"alg":"RS256","kid":"rsa-key"}`, true},
		{`{"ALG":"RS256","kid":"rsa-key"}`, false},
		{`{"Alg":"RS256","kid":"rsa-key"}`, false},
		{`{"alg":"RS256","KID":"rsa-key"}`, false},
		{`{"alg":"RS256","Kid":"rsa-key"}`, false},
		{`{"ALG":"RS256","KID":"rsa-key"}`, false},
		// The member with the exact name decides, in each order.
		{`{"alg":"RS256","ALG":"none","kid":"rsa-key"}`, true},
		{`{"ALG":"none","alg":"RS256","kid":"rsa-key"}`, true},
		{`{"alg":"none","ALG":"RS256","kid":"rsa-key"}`, false},
		{`{"alg":"RS256","kid":"rsa-key","KID":"other-key"}`, true},
		{`{"alg":"RS256","KID":"rsa-key","kid":"other-key"}`, false},
		// CRIT is not the crit member. The SDK ignores it, as it ignores each
		// header member that it does not know.
		{`{"alg":"RS256","kid":"rsa-key","CRIT":["custom"]}`, true},
		{`{"alg":"RS256","kid":"rsa-key","crit":["custom"]}`, false},
		{`{"alg":"RS256","kid":"rsa-key","crit":null}`, false},
	} {
		t.Run(tt.header, func(t *testing.T) {
			token := signSessionJWT(t, key, json.RawMessage(tt.header), sessionTestClaims())
			requireSessionToken(t, client, token, tt.authenticated)
		})
	}
	require.Equal(t, int32(1), requests.Load())
}

// The SDK skips each key set entry that it cannot use, also an entry with the
// key ID of a usable key. Such an entry has no effect on the usable keys. A
// token for a skipped key gives invalid_jwt and no error.
func TestSessionJWTSkipsUnusableKeys(t *testing.T) {
	k := newSessionTestKeys(t)
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	_, otherOKP, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	otherP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	encode := base64.RawURLEncoding.EncodeToString
	decode := func(value any) []byte {
		decoded, err := base64.RawURLEncoding.DecodeString(value.(string))
		require.NoError(t, err)
		return decoded
	}
	rsaJWK := sessionTestRSAJWK(t, "rsa-key", k.rsa, nil)
	p384JWK := jwkWithout(k.p384JWK, "alg")
	p521JWK := jwkWithout(sessionTestECJWK(t, "p521-key", p521), "alg")
	okpJWK := jwkWithout(k.okpJWK, "alg")
	otherOKPJWK := jwkWithout(sessionTestOKPJWK("okp-key", otherOKP), "alg")
	offCurve := decode(p384JWK["y"])
	offCurve[len(offCurve)-1] ^= 1

	client, requests := uniqueSessionTestClient(t,
		// Key types and curves that the SDK cannot read.
		k.akpJWK, jwkWith(k.akpJWK, "kid", "rsa-key"), k.unknownJWK, jwkWith(k.unknownJWK, "kid", "rsa-key"),
		map[string]any{"kid": "rsa-key", "kty": "oct", "k": encode([]byte("a secret for a MAC algorithm"))},
		map[string]any{"kid": "p384-key", "kty": "EC", "crv": "secp256k1", "x": encode(make([]byte, 32)), "y": encode(make([]byte, 32))},
		map[string]any{"kid": "okp-key", "kty": "OKP", "crv": "Ed448", "x": encode(make([]byte, 57))},
		map[string]any{"kid": "ed448-key", "kty": "OKP", "crv": "Ed448", "x": encode(make([]byte, 57))},
		jwkWith(otherOKPJWK, "crv", "X25519"),
		// Key material that is not valid for the key type.
		jwkWith(otherOKPJWK, "x", encode(decode(otherOKPJWK["x"])[:31])),
		jwkWith(otherOKPJWK, "x", encode(append(decode(otherOKPJWK["x"]), 0))),
		jwkWith(otherOKPJWK, "x", 25519), jwkWithout(otherOKPJWK, "x"),
		jwkWith(p384JWK, "x", encode(decode(p384JWK["x"])[1:])), jwkWith(p384JWK, "y", encode(offCurve)),
		jwkWith(p384JWK, "crv", "P-521"), jwkWith(jwkWithout(sessionTestECJWK(t, "p384-key", otherP256), "alg"), "crv", "P-384"),
		jwkWith(p521JWK, "x", encode(decode(p521JWK["x"])[:64])), jwkWith(p521JWK, "y", encode(make([]byte, 66))),
		sessionTestRSAJWK(t, "rsa-key", weakRSA, nil), sessionTestRSAJWK(t, "weak-rsa-key", weakRSA, nil),
		// Keys with no key ID. Two of them must not be a duplicate key ID.
		jwkWithout(rsaJWK, "kid"), jwkWithout(rsaJWK, "kid"), jwkWith(rsaJWK, "kid", ""), jwkWith(rsaJWK, "kid", ""),
		// The usable keys.
		rsaJWK, p384JWK, p521JWK, okpJWK,
	)
	claims := sessionTestClaims()
	for _, tt := range []struct {
		name          string
		alg, kid      string
		key           crypto.Signer
		authenticated bool
	}{
		{"RSA key", "RS256", "rsa-key", k.rsa, true},
		{"P-384 key", "ES384", "p384-key", k.p384, true},
		{"P-521 key", "ES512", "p521-key", p521, true},
		{"Ed25519 key", "EdDSA", "okp-key", k.okp, true},
		{"RSA key of 1024 bits with the key ID of the RSA key", "RS256", "rsa-key", weakRSA, false},
		{"RSA key of 1024 bits with its own key ID", "RS256", "weak-rsa-key", weakRSA, false},
		{"Ed25519 key with key material that is not valid", "EdDSA", "okp-key", otherOKP, false},
		{"P-256 key with the P-384 curve name", "ES256", "p384-key", otherP256, false},
		{"key ID of an Ed448 key", "EdDSA", "ed448-key", k.okp, false},
		{"key ID of an AKP key", "RS256", "akp-key", k.rsa, false},
		{"key ID of a key with an unknown key type", "RS256", "unknown-key", k.rsa, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			requireSessionToken(t, client, signSessionToken(t, tt.key, sessionTestHeader(tt.alg, tt.kid), claims), tt.authenticated)
		})
	}
	require.Equal(t, int32(1), requests.Load(), "the tokens must use one cached key set")
}
