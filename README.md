<!-- @oagen-ignore-file -->

# WorkOS Go Library

[![Go Reference](https://pkg.go.dev/badge/github.com/workos/workos-go/v11.svg)](https://pkg.go.dev/github.com/workos/workos-go/v11)

The WorkOS Go library provides a flat, root-level `workos` package for applications written in Go.

## Installation

Requires Go `1.24+`.

```bash
go get github.com/workos/workos-go/v11
```

These guides show how to upgrade to a major version:

- [V11 Migration Guide](docs/V11_MIGRATION_GUIDE.md)
- [V7 Migration Guide](docs/V7_MIGRATION_GUIDE.md)

## Usage

```go
package main

import (
	"context"
	"log"

	"github.com/workos/workos-go/v11"
)

func main() {
	client := workos.NewClient(
		"<WORKOS_API_KEY>",
		workos.WithClientID("<WORKOS_CLIENT_ID>"),
	)

	organization, err := client.Organizations().Get(context.Background(), "org_123")
	if err != nil {
		log.Fatal(err)
	}

	_ = organization
}
```

## Workload identity

A workload that already has an identity on its platform, such as a GitHub Actions job, a Google Cloud service account or an AWS IAM role, can call the WorkOS API without a stored API key. The SDK exchanges the platform's identity token for a short-lived WorkOS access token and sends that instead.

Build the credentials, then build the client from them:

```go
creds, err := workos.NewWorkloadIdentityCredentials(workos.WorkloadIdentityConfig{
	ClientID:              "client_01...",
	EnvironmentID:         "environment_01...", // optional
	IdentityTokenProvider: provider,            // see below
})
if err != nil {
	log.Fatal(err)
}

client := workos.NewClientWithCredentials(creds)
```

| Field                   | Required | Description                                                     |
| ----------------------- | -------- | --------------------------------------------------------------- |
| `ClientID`              | yes      | The M2M application's client ID                                 |
| `IdentityTokenProvider` | yes      | Returns the workload's identity token                           |
| `TokenURL`              | no       | Defaults to `https://signin.workos.com/oauth2/token`            |
| `EnvironmentID`         | no       | A safety check on the environment; see below                    |
| `Resource`              | no       | Defaults to `https://api.workos.com`                            |
| `Scope`                 | no       | Left out of the exchange when empty                             |
| `HTTPClient`            | no       | Sends the exchange request; redirects are never followed        |

The credentials read no environment variable for these settings: every field is set in code. A required setting that is missing is an error from `NewWorkloadIdentityCredentials`. Nothing in the environment switches workload identity on, and a client built with credentials never falls back to an API key.

`TokenURL` is optional. When it is empty, the exchange goes to the WorkOS token endpoint, `https://signin.workos.com/oauth2/token`. A `TokenURL` that you set must be an absolute `https` URL. The exchange sends the workload's identity token and receives the access token, so `NewWorkloadIdentityCredentials` returns an error for any other URL, including an `http` URL for `localhost` or a loopback address. A URL that carries a user name or a password is rejected too. No option or environment variable turns this off.

`EnvironmentID` is optional. WorkOS binds a workload identity client to exactly one environment and takes the environment from that binding, so the `x-url-environment-id` header selects nothing. Setting the field is a safety check: the SDK then sends the header on every API request, and the API refuses a request whose header names a different environment with `403 environment_mismatch`. When the field is empty, the header is not sent.

### Identity token providers

A provider is a function that returns the workload's identity token. Each platform's provider is its own Go module, so the SDK takes on no new dependencies; install only the one you use.

You set no audience. The credentials derive the audience of the identity token from `ClientID`, `urn:workos:client:<client_id>`, and call the provider with it. WorkOS derives the same audience and refuses a token that carries a different one.

**GitHub Actions**

```bash
go get github.com/workos/workos-go/workloadidentity/githubactions
```

```go
provider := githubactions.New()
```

The workflow or job must grant the token permission:

```yaml
permissions:
  id-token: write
```

**Google Cloud**

```bash
go get github.com/workos/workos-go/workloadidentity/gcp
```

```go
provider := gcp.New()
```

The token comes from the metadata server, for the default service account of the Compute Engine, GKE, Cloud Run or Cloud Functions workload.

**AWS**

```bash
go get github.com/workos/workos-go/workloadidentity/aws
```

```go
import workosaws "github.com/workos/workos-go/workloadidentity/aws"

provider, err := workosaws.New(ctx, workosaws.Options{
	Region: "us-east-1", // optional when the AWS SDK can resolve a region
})
```

The token comes from STS `GetWebIdentityToken`, so the IAM identity needs the `sts:GetWebIdentityToken` permission. This is the only module that depends on the AWS SDK.

Each call of the provider sends one STS request and returns within 10 seconds. That limit includes the time the AWS SDK takes to get or renew the AWS credentials that sign the request. The AWS SDK's own retries are turned off for the provider's STS client, whatever `AWS_MAX_ATTEMPTS` says, because the exchange already calls the provider again when it retries.

**Anything else**

```go
// A file that another process writes, such as a sidecar or an earlier CI step that fetches a new token.
provider := workos.TokenFileProvider("/run/workos/identity-token")

// An environment variable.
provider = workos.TokenEnvProvider("MY_IDENTITY_TOKEN")

// Any function with this signature. The audience is `urn:workos:client:<client_id>`.
provider = func(ctx context.Context, audience string) (string, error) {
	return fetchIdentityToken(ctx, audience)
}
```

`TokenFileProvider` and `TokenEnvProvider` only read a token, so they do not use the audience. The process that writes the file or sets the variable must request the token for the audience `urn:workos:client:<client_id>`.

WorkOS accepts an identity token for one exchange only. The SDK exchanges again about every four minutes, and if the file or the environment variable still holds the same token then, that exchange fails with `invalid_grant`. Use `TokenFileProvider` and `TokenEnvProvider` for a source that something rewrites before each exchange, or for a job shorter than four minutes. The GitHub Actions, Google Cloud and AWS providers fetch a new token every time.

### How it behaves

- The access token is cached in memory on the credentials value and exchanged again shortly before it expires. Concurrent requests share one exchange. Reuse one credentials value, and one client, for the life of the process.
- If the API answers 401, the client discards that token, exchanges again and repeats the request once.
- The exchange is retried on network failures, 429 and 5xx, and the provider is called again for each attempt.
- A failure to get a token is a `*workos.WorkloadIdentityError`. Its `Code` is the OAuth error code from the token endpoint (`invalid_grant`, `invalid_client`, ...) or one of `exchange_failed`, `invalid_response`, `provider_failed` and `invalid_configuration`; its `Hint` says what to check.

```go
_, err := client.Organizations().Get(ctx, "org_123")

var wifErr *workos.WorkloadIdentityError
if errors.As(err, &wifErr) {
	log.Printf("workload identity failed (%s): %s", wifErr.Code, wifErr.Hint)
}
```

> [!NOTE]
> A client built with `NewClientWithCredentials` holds no API key. The calls that send the API key as a client secret still need a client built with `NewClient`: `UserManagement().AuthenticateWith...`, `SSO().GetProfileAndToken`, `AuthKitPKCECodeExchange`, `SSOPKCECodeExchange` and a session refresh.

## Services

All API resources are accessed through service accessors on the `Client`:

| Accessor                | Description                                  |
| ----------------------- | -------------------------------------------- |
| `APIKeys()`                  | Organization API key management              |
| `AdminPortal()`              | Admin Portal link generation                 |
| `AuditLogs()`                | Audit log events and retention               |
| `Authorization()`            | Roles, permissions, resources, and authorization checks |
| `ClientAPI()`                | Client API token generation                  |
| `Connect()`                  | Connect application management               |
| `DirectorySync()`            | Directory Sync (directories, users, groups)  |
| `Events()`                   | Event stream                                 |
| `FeatureFlags()`             | Feature flag management and targeting        |
| `Groups()`                   | Organization group management                |
| `MultiFactorAuth()`          | Multi-factor authentication challenges       |
| `OrganizationDomains()`      | Organization domain verification             |
| `OrganizationMembership()`   | Organization membership management           |
| `Organizations()`            | Organization CRUD                            |
| `Passwordless()`             | Passwordless authentication sessions         |
| `Pipes()`                    | Data integration pipes and their organization configuration |
| `Radar()`                    | Radar risk assessment and list management    |
| `SSO()`                      | Single Sign-On connections and profiles      |
| `UserManagement()`           | Users, invitations, auth methods             |
| `Vault()`                    | Key-value storage and client-side encryption |
| `Webhooks()`                 | Webhook endpoint management                  |
| `Widgets()`                  | Widget token generation                      |

## Error Handling

The SDK returns typed errors that can be inspected with `errors.As`, including the base `*workos.APIError`:

| Type                       | HTTP Status | Description                        |
| -------------------------- | ----------- | ---------------------------------- |
| `AuthenticationError`      | 401         | Invalid or missing API key         |
| `NotFoundError`            | 404         | Requested resource does not exist  |
| `UnprocessableEntityError` | 422         | Validation errors                  |
| `RateLimitExceededError`   | 429         | Rate limit exceeded (auto-retried) |
| `ServerError`              | 5xx         | WorkOS server error (500/502/503/504 auto-retried) |
| `NetworkError`             | -           | Connection failure                 |

```go
result, err := client.Organizations().Get(ctx, "org_123")
if err != nil {
	var notFound *workos.NotFoundError
	if errors.As(err, &notFound) {
		log.Printf("Organization not found: %s", notFound.Message)
	}
}
```

## Pagination

Paginated list endpoints return an `Iterator[T]` for auto-pagination:

```go
iter := client.UserManagement().List(ctx, &workos.UserManagementListParams{})
for iter.Next() {
	user := iter.Current()
	fmt.Println(user.Email)
}
if err := iter.Err(); err != nil {
	log.Fatal(err)
}
```

To control pagination yourself, call `FirstPage()`. It gets one page and returns the items with the `Before` and `After` cursors:

```go
page, err := client.Organizations().List(ctx, &workos.OrganizationsListParams{}).FirstPage()
if err != nil {
	log.Fatal(err)
}
for _, org := range page.Data {
	fmt.Println(org.Name)
}

// Pass page.After to get the next page. Pass page.Before to get the previous page.
if page.After != nil {
	next, err := client.Organizations().List(ctx, &workos.OrganizationsListParams{
		PaginationParams: workos.PaginationParams{After: page.After},
	}).FirstPage()
	if err != nil {
		log.Fatal(err)
	}
	_ = next
}
```

## Webhook Verification

Manage webhook endpoints with `client.Webhooks()`. Verify incoming webhook payloads with `workos.NewWebhookVerifier(...)`:

```go
v := workos.NewWebhookVerifier(secret)

// rawBody is the request body as a string, e.g. string(bodyBytes).
payload, err := v.VerifyPayload(sigHeader, rawBody)
if err != nil {
	log.Fatal("invalid webhook signature")
}
_ = payload

event, err := v.ConstructEvent(sigHeader, rawBody)
if err != nil {
	log.Fatal(err)
}
fmt.Println(event.Event, event.ID)
```

## Session Management

The cookie password must be at least 32 bytes long (32 ASCII characters;
multibyte UTF-8 characters count by their byte length). Use a high-entropy secret;
length alone does not make a predictable passphrase safe. We recommend a
64-character hex string encoding 32 random bytes, generated with
`openssl rand -hex 32`. Valid 64-character hex keys are decoded directly;
other passwords meeting the minimum are hashed with SHA-256, as before.
This requirement also applies to the generic `Seal`/`Unseal` and
`SealData`/`UnsealData` helpers.

Upgrading does not invalidate existing sessions sealed under an already-compliant
password: key derivation is unchanged, so no re-login is required. Applications
using empty or shorter passwords must rotate to a strong, compliant secret,
which invalidates their existing cookies and requires users to log in again.
These weak-password cookies are vulnerable to forgery and cannot safely be
preserved. Sealing with a short password returns an error; authenticating a
cookie with one returns `Authenticated: false` and `Reason: "invalid_session_cookie"`.

Authenticate and refresh user sessions using sealed cookies:

```go
session := workos.NewSession(client, sealedCookie, cookiePassword)

result, err := session.Authenticate()
if errors.Is(err, workos.ErrSigningKeyUnavailable) {
	// The signing key could not be fetched, so the token was not judged.
	// Keep the session cookie and retry on a later request.
	return
}
if err != nil {
	log.Fatal(err)
}
if result.Authenticated {
	fmt.Println("User:", result.User)
	fmt.Println("Org:", result.OrganizationID)
}

refreshed, err := session.Refresh(ctx)
if err != nil {
	log.Fatal(err)
}
if refreshed.Authenticated {
	// Set refreshed.SealedSession as the new cookie value
}
```

When the signing key cannot be obtained (the JWKS request failed, timed out or
was canceled), `Authenticate` returns `Reason: "jwks_unavailable"` and an error
matching `workos.ErrSigningKeyUnavailable`. The token was not judged, so keep
the session cookie and retry instead of signing the user out.

### Session Cookies Larger Than 4096 Bytes

A browser does not store a cookie that is larger than 4096 bytes. A sealed
session with a large access token (for example a token with many claims) can
be larger. `SplitSessionCookie`, `JoinSessionCookie` and `SessionCookieNames`
let an application keep one sealed session in more than one cookie. If the
session fits in one cookie, `SplitSessionCookie` gives that one cookie. If it
does not fit, `SplitSessionCookie` gives chunk cookies (`wos-session_0`,
`wos-session_1` and so on) and a head cookie (`wos-session`) with the count of
chunk cookies. The functions do not read or write HTTP cookies. They do not
seal, unseal or verify a session.

```go
const cookieName = "wos-session"

// The cookies and the cookie names of the request. If a name occurs two
// times, the first one counts.
cookies := map[string]string{}
var names []string
for _, cookie := range r.Cookies() {
	if _, ok := cookies[cookie.Name]; !ok {
		cookies[cookie.Name] = cookie.Value
		names = append(names, cookie.Name)
	}
}

// Read path. session.Authenticate verifies the access token of the session.
sealed, ok := workos.JoinSessionCookie(cookieName, cookies)
if !ok {
	// The request has no session.
	return
}
session := workos.NewSession(client, sealed, cookiePassword)
authResult, err := session.Authenticate()
// Examine err and authResult as the example above shows.

// Write path, for example after session.Refresh.
result, err := workos.SplitSessionCookie(cookieName, refreshed.SealedSession, names, maxTotalSize)
if err != nil {
	// Write no session cookie.
	return
}
for _, stale := range result.StaleNames {
	http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
}
for _, cookie := range result.Cookies {
	http.SetCookie(w, &http.Cookie{
		Name: cookie.Name, Value: cookie.Value,
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

// Logout.
for _, stale := range workos.SessionCookieNames(cookieName, names) {
	http.SetCookie(w, &http.Cookie{Name: stale, Path: "/", MaxAge: -1, Secure: true})
}
```

The functions do not make the session smaller. The browser sends all cookies of
the session in one `Cookie` request header, and the server sends them in
`Set-Cookie` response headers. A server and a proxy have limits for the size of
these headers. If a request is larger than the limit, the server refuses it
before the application runs, and the application cannot delete the cookies.

- Give `maxTotalSize`: the largest size that all cookies of the session can
  have together. Calculate it from the header limits of the server and of each
  proxy. The documentation of `SplitSessionCookie` gives the calculation.
- Delete each cookie in `StaleNames` in the same response that writes
  `Cookies`. `SplitSessionCookie` counts only the cookies in `Cookies`. If
  stale chunk cookies stay, the next `Cookie` header can be larger than the
  limit of the server. Stale chunk cookies can also be a full copy of the
  earlier sealed session. If they stay and the browser later has the head
  cookie of that session, `JoinSessionCookie` gives the earlier session.
- If `SplitSessionCookie` gives an error, write no session cookie. The browser
  then keeps the cookies of the earlier session. If the sealed session is from
  a new sign-in, delete them with `SessionCookieNames`. The earlier session
  can be the session of a different user. In each other condition, the
  application can delete them, and the user must then sign in again. The
  application can also keep the earlier session.
- Write each cookie of the session with the same attributes. Delete a cookie
  with the same Path and Domain. A cookie whose name starts with `__Host-` or
  `__Secure-` also needs the Secure attribute in the deletion. The attributes
  of one cookie must fit in 160 bytes.

An application version without these functions cannot read a session in chunk
cookies. If the application has more than one instance, deploy in two steps:

1. Deploy a version that reads the session with `JoinSessionCookie` and that
   writes the sealed session in one cookie, as before. When this version
   writes that cookie, it deletes each other name that `SessionCookieNames`
   gives. On logout, it deletes each name that `SessionCookieNames` gives.
2. When each instance runs that version, deploy the version that writes the
   session with `SplitSessionCookie`.

Roll back only to the version of step 1. An older version writes the head
cookie and does not delete the chunk cookies. The `Cookie` header can then be
larger than the limit of the server.

## Vault

Store and retrieve encrypted key-value data with client-side encryption:

```go
// KV operations
keyContext := map[string]string{"organization_id": "org_123"}

obj, _ := client.Vault().CreateKv(ctx, &workos.VaultCreateKvParams{
	Name: "api-token", Value: "secret-value", KeyContext: keyContext,
})
read, _ := client.Vault().GetKv(ctx, obj.ID)

// Client-side encryption (AES-256-GCM)
encrypted, _ := client.Vault().Encrypt(ctx, "sensitive data", keyContext, "")
decrypted, _ := client.Vault().Decrypt(ctx, encrypted.EncryptedData, "")
```

## Request Options

Customize individual requests with functional options:

```go
result, err := client.Organizations().Get(ctx, "org_123",
	workos.WithTimeout(5 * time.Second),
	workos.WithExtraHeaders(http.Header{"X-Custom": {"value"}}),
)
```

> [!NOTE]
> The SDK automatically attaches an `Idempotency-Key` header (a random UUID, reused across automatic retries) to every `POST` request; use `workos.WithIdempotencyKey` to supply your own. The WorkOS API currently deduplicates on this key only for the [Create Audit Log Event](https://workos.com/docs/reference/audit-logs/event) endpoint (`AuditLogs().CreateEvent`). Other endpoints accept the header but do not deduplicate requests, so a retried mutation elsewhere can still create a duplicate.

## AuthKit / SSO Helpers

Build authorization URLs without making HTTP requests. For browser or other public PKCE flows, prefer `workos.NewPublicClient(...)`:

```go
// AuthKit with PKCE
publicClient := workos.NewPublicClient("<WORKOS_CLIENT_ID>")

result, err := publicClient.GetAuthorizationURL(workos.AuthKitAuthorizationURLParams{
	RedirectURI: "https://example.com/callback",
})
fmt.Println(result.URL)          // redirect the user here
fmt.Println(result.CodeVerifier) // store securely for token exchange

// SSO authorization
url, err := client.GetSSOAuthorizationURL(workos.SSOAuthorizationURLParams{
	RedirectURI: "https://example.com/sso/callback",
	ConnectionID: &connID,
})
```

## Package Layout

This SDK is a Go library that uses a flat package layout at the module root rather than an application-style project layout.

- The public API lives in the root `workos` package; event type constants are additionally available in `github.com/workos/workos-go/v*/pkg/events`.
- Tests are colocated in `*_test.go` files, which is idiomatic for Go libraries.
- Request and response fixtures live in `testdata/`.

Import the root package:

```go
import "github.com/workos/workos-go/v11"
```
