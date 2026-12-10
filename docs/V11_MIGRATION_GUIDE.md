# V11 Migration Guide

This guide lists the breaking changes between `workos-go` v10.8.0 and v11.0.0. For each change, it shows how to update your code.

## At a Glance

- The module path is now `github.com/workos/workos-go/v11`.
- The module needs Go 1.24 or later.
- Version 11.0.0 removes `client.PipesProvider()`. Its two methods are now on `client.Pipes()`.
- Four Directory Sync methods have a different signature. Four new methods have the signatures of v10.8.0.
- Two methods return one more value, and some fields have a new type.
- The SDK now sends an empty list or an empty map in a request. Version 10.8.0 did not send it.

Version 11.0.0 gives no method and no field a new name because of letter case.

## How to Upgrade

1. Use Go 1.24 or later.
2. Replace the text `github.com/workos/workos-go/v10` with `github.com/workos/workos-go/v11` in each Go file.
3. Get the new version.

   ```sh
   go get github.com/workos/workos-go/v11@v11.0.0
   go mod tidy
   ```

4. Build your application.

   ```sh
   go build ./...
   ```

5. Correct each compiler error. The table below shows the applicable section for each error.
6. Read section 6. The compiler gives no error for that change.
7. Run your tests.

The compiler reports each change in sections 2 to 5 as an error.

| Compiler error | Section |
| --- | --- |
| `client.PipesProvider undefined` | 2 |
| `undefined: workos.PipesProviderOwnership` | 2 |
| `cannot use groupID (variable of type string) as workos.RequestOption value` | 3 |
| `assignment mismatch: 1 variable but … returns 2 values` | 4 |
| `cannot use … (variable of type *string) as string value` | 5 |
| `key.Owner.ID undefined (type *workos.APIKeyOwnerUnion has no field or method ID)` | 5 |
| `undefined: workos.RadarListTypeIPAddress` | 5 |
| `cannot use []string{…} (value of type []string) as []interface{} value` | 5 |

## 1. Module Path and Go Version

The import path has the major version of the module. Change it in each file that imports the SDK.

### Before

```go
import "github.com/workos/workos-go/v10"
```

### After

```go
import "github.com/workos/workos-go/v11"
```

The package name stays `workos`. The path of the events package changes in the same way: `github.com/workos/workos-go/v11/pkg/events`.

The `go` directive of the module is now `1.24`. Version 10.8.0 has `1.23`. The generated code uses the `omitzero` option of `encoding/json`, and Go reads that option from version 1.24.

## 2. Pipes Provider Methods

Version 10.8.0 has the accessor `client.PipesProvider()` and the type `PipesProviderService`. Version 11.0.0 removes them. `client.Pipes()` now has their two methods.

| Name in 10.8.0 | Name in 11.0.0 |
| --- | --- |
| `client.PipesProvider().ListOrganizationDataIntegrationConfigurations` | `client.Pipes().ListOrganizationDataIntegrationConfigurations` |
| `client.PipesProvider().UpdateOrganizationDataIntegrationConfiguration` | `client.Pipes().UpdateOrganizationDataIntegrationConfiguration` |
| `PipesProviderListOrganizationDataIntegrationConfigurationsParams` | `PipesListOrganizationDataIntegrationConfigurationsParams` |
| `PipesProviderUpdateOrganizationDataIntegrationConfigurationParams` | `PipesUpdateOrganizationDataIntegrationConfigurationParams` |
| `PipesProviderOwnership` | `PipesOwnership` |

The parameters, the return types and the fields of the two params types do not change.

### Before

```go
ownership := workos.PipesProviderOwnership("organization")
configurations, err := client.PipesProvider().ListOrganizationDataIntegrationConfigurations(
	ctx,
	organizationID,
	&workos.PipesProviderListOrganizationDataIntegrationConfigurationsParams{Ownership: &ownership},
)
```

### After

```go
ownership := workos.PipesOwnership("organization")
configurations, err := client.Pipes().ListOrganizationDataIntegrationConfigurations(
	ctx,
	organizationID,
	&workos.PipesListOrganizationDataIntegrationConfigurationsParams{Ownership: &ownership},
)
```

## 3. Directory Sync Groups and Users

In 10.8.0, four methods of `DirectorySyncService` have a `directoryID` parameter. Version 11.0.0 moves those signatures to four new methods. The four old names now have no `directoryID` parameter.

If your code uses the 10.8.0 signatures, change each call to the new method name.

| Call in 10.8.0 | Call in 11.0.0 |
| --- | --- |
| `ListGroups(ctx, directoryID, params)` | `ListGroupsForDirectory(ctx, directoryID, params)` |
| `GetGroup(ctx, directoryID, groupID)` | `GetGroupForDirectory(ctx, directoryID, groupID)` |
| `ListUsers(ctx, directoryID, params)` | `ListUsersForDirectory(ctx, directoryID, params)` |
| `GetUser(ctx, directoryID, userID)` | `GetUserForDirectory(ctx, directoryID, userID)` |

The two list methods have new params types:

| Params type in 10.8.0 | Params type in 11.0.0 |
| --- | --- |
| `DirectorySyncListGroupsParams` | `DirectorySyncListGroupsForDirectoryParams` |
| `DirectorySyncListUsersParams` | `DirectorySyncListUsersForDirectoryParams` |

### Before

```go
group, err := client.DirectorySync().GetGroup(ctx, directoryID, groupID)

groups := client.DirectorySync().ListGroups(ctx, directoryID, &workos.DirectorySyncListGroupsParams{})
for groups.Next() {
	group := groups.Current()
	// ...
}
```

### After

```go
group, err := client.DirectorySync().GetGroupForDirectory(ctx, directoryID, groupID)

groups := client.DirectorySync().ListGroupsForDirectory(ctx, directoryID, &workos.DirectorySyncListGroupsForDirectoryParams{})
for groups.Next() {
	group := groups.Current()
	// ...
}
```

### The old method names

In 11.0.0, `ListGroups`, `GetGroup`, `ListUsers` and `GetUser` have these signatures:

- `ListGroups(ctx, params)` and `ListUsers(ctx, params)` have no `directoryID` parameter.
- `GetGroup(ctx, id)` and `GetUser(ctx, id)` have one identifier.
- `ListUsers` and `GetUser` return `DirectoryUserWithGroups` values. The methods of 10.8.0 return `DirectoryUser` values.

Each of these four methods is deprecated. Use the `ForDirectory` methods in new code.

## 4. Methods with a New Return Value

| Method | Return values in 10.8.0 | Return values in 11.0.0 |
| --- | --- | --- |
| `client.Authorization().RemoveOrganizationRolePermission` | `error` | `(*Role, error)` |
| `client.Vault().DeleteKv` | `error` | `(*DeleteObjectResponse, error)` |

### Before

```go
err := client.Vault().DeleteKv(ctx, objectID, nil)
```

### After

```go
_, err := client.Vault().DeleteKv(ctx, objectID, nil)
```

## 5. Fields and Constants with a New Type

### Fields that are now pointers

| Field | Type in 10.8.0 | Type in 11.0.0 |
| --- | --- | --- |
| `AuditLogEvent.OccurredAt` | `string` | `*string` |
| `ClaimViewResponse.UserCode` | `string` | `*string` |
| `WebhookEndpoint.Secret` | `string` | `*string` |

Use `workos.String` to set such a field. Examine the pointer before you read it.

#### Before

```go
event.OccurredAt = "2026-12-01T00:00:00Z"

secret := endpoint.Secret
```

#### After

```go
event.OccurredAt = workos.String("2026-12-01T00:00:00Z")

secret := ""
if endpoint.Secret != nil {
	secret = *endpoint.Secret
}
```

### The owner of an API key

An API key can have an organization or a user as its owner. The `Owner` field is now a union type that holds one of the two.

| Field | Type in 10.8.0 | Type in 11.0.0 |
| --- | --- | --- |
| `APIKey.Owner` | `*APIKeyOwner` | `*APIKeyOwnerUnion` |
| `APIKeyCreatedData.Owner` | `*APIKeyCreatedDataOwner` | `*APIKeyCreatedDataOwnerUnion` |
| `APIKeyRevokedData.Owner` | `*APIKeyRevokedDataOwner` | `*APIKeyRevokedDataOwnerUnion` |
| `APIKeyUpdatedData.Owner` | `*APIKeyUpdatedDataOwner` | `*APIKeyUpdatedDataOwnerUnion` |

`APIKeyCreatedDataOwner` does not have the field `OrganizationID` now. The user variant, `UserAPIKeyCreatedDataOwner`, has that field.

#### Before

```go
ownerID := key.Owner.ID
```

#### After

```go
ownerID := ""
if organization, ok := key.Owner.AsOrganization(); ok {
	ownerID = organization.ID
}
if user, ok := key.Owner.AsUser(); ok {
	ownerID = user.ID
}
```

### The detail of an agent registration credential

`AgentRegistrationCredentialIssuedData.Detail` is now `*AgentRegistrationCredentialIssuedDataDetailUnion`. Use `AsAPIKey()` or `AsAccessToken()` to get the value.

| Field in 10.8.0 | Field in 11.0.0 |
| --- | --- |
| `AgentRegistrationCredentialIssuedDataDetail.APIKeyID` (`*string`) | `AgentRegistrationCredentialIssuedDataDetail.APIKeyID` (`string`) |
| `AgentRegistrationCredentialIssuedDataDetail.Jti` | `AccessTokenAgentRegistrationCredentialIssuedDataDetail.Jti` |
| `AgentRegistrationCredentialIssuedDataDetail.ExpiresAt` | `AccessTokenAgentRegistrationCredentialIssuedDataDetail.ExpiresAt` |

### Permissions of an agent blueprint

| Field | Type in 10.8.0 | Type in 11.0.0 |
| --- | --- | --- |
| `AgentsCreateBlueprintParams.Permissions` | `[]string` | `[]interface{}` |
| `AgentsUpdateBlueprintParams.Permissions` | `[]string` | `[]interface{}` |

A string is still a valid item.

#### Before

```go
Permissions: []string{"tickets:read"},
```

#### After

```go
Permissions: []interface{}{"tickets:read"},
```

### Radar list type constants

The seven constants of `RadarListType` have a new prefix. The type `RadarListType` stays as an alias of `RadarDetectionListType`. The values of the constants do not change.

| Constant in 10.8.0 | Constant in 11.0.0 |
| --- | --- |
| `RadarListTypeCountry` | `RadarDetectionListTypeCountry` |
| `RadarListTypeDevice` | `RadarDetectionListTypeDevice` |
| `RadarListTypeDeviceFingerprint` | `RadarDetectionListTypeDeviceFingerprint` |
| `RadarListTypeDomain` | `RadarDetectionListTypeDomain` |
| `RadarListTypeEmail` | `RadarDetectionListTypeEmail` |
| `RadarListTypeIPAddress` | `RadarDetectionListTypeIPAddress` |
| `RadarListTypeUserAgent` | `RadarDetectionListTypeUserAgent` |

## 6. Empty Lists and Maps in Requests

This change gives no compiler error.

In 10.8.0, the SDK does not send an optional list or map that is empty. In 11.0.0, the SDK sends it. A list or a map that is `nil` stays out of the request in the two versions.

For the same call, the two versions send these request bodies:

```go
client.Organizations().Create(ctx, &workos.OrganizationsCreateParams{
	Name:     "Acme",
	Domains:  []string{},
	Metadata: map[string]string{},
})
```

| Version | Request body |
| --- | --- |
| 10.8.0 | `{"name":"Acme"}` |
| 11.0.0 | `{"name":"Acme","domains":[],"metadata":{}}` |

For some fields, the API gives an empty list a different meaning than an absent field. For example, an empty `allowed_auth_methods` list permits no method, and an absent field uses the defaults.

Find each request where your code can set an empty list or an empty map. If the field must stay out of the request, set it to `nil`.

## 7. Session Verification

The names, the parameters and the return types of the session functions do not change. These results change:

- Version 10.8.0 accepts only `RS256` tokens. Version 11.0.0 accepts each algorithm that the JWKS key of the token can verify, for example `ES256`.
- A token with no `exp` claim, or with an `exp` claim of `null`, now gives the reason `invalid_jwt`. Version 10.8.0 authenticates it.
- The SDK now reads only the exact header names `alg` and `kid`. A token with these names in a different letter case gives `invalid_jwt`.
- The SDK ignores a JWKS key that it cannot use. The other keys continue to verify tokens.

No code change is necessary for these changes.

## 8. Request Timeouts and Pagination

No code change is necessary for these two corrections. The results of some calls change.

- `WithTimeout` is now a deadline for the full call, with its retries. In 10.8.0, each attempt gets the full timeout, and the wait between two attempts is not part of it.
- A list iterator that starts with a `Before` cursor now gets each page. In 10.8.0, the request for the second page has the two cursors, and the iterator stops with an error.

## 9. Items That Do Not Change

- The package name is `workos`.
- `workos.NewClient` and its options do not change. `workos.NewClientWithCredentials` is new, and it is for workload identity.
- JSON field names and the values of the enum constants do not change.
