# Changelog

## [11.1.0](https://github.com/workos/workos-go/compare/v11.0.0...v11.1.0) (2026-12-19)

### Features

* add FirstPage to the list iterator ([#680](https://github.com/workos/workos-go/issues/680)) ([e64fa49](https://github.com/workos/workos-go/commit/e64fa49cc978bcb793fe607daa05478f69d50da8))


### Bug Fixes

* **deps:** update minor and patch updates ([#675](https://github.com/workos/workos-go/issues/675)) ([95606d1](https://github.com/workos/workos-go/commit/95606d117e5e9d12af4fc8075a623d0ac00c6cc3))

* [#681](https://github.com/workos/workos-go/pull/681) feat(generated)!: regenerate from spec (14 changes)

  **Features**
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Added `authentik scim v2.0` to `DirectoryType`
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Added `last_verified_at` to MFA models
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added `organization_id` to `OrganizationAuthorizedConnectApplicationListData`
    * Added enum `IssuerTrustsCreateRequestType`
    * Added `not_openai_issuer` to `ErrorBodyCode`
  * **[events](https://workos.com/docs/reference/events)**:
    * Added enum `IssuerTrustType`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added enum `ConnectedAccountStateReason`
    * Added enum `DataIntegrationsListResponseDataConnectedAccountStateReason`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added `KeycloakOIDC` to `ConnectionType`
    * Added `KeycloakOIDC` to `ProfileConnectionType`
    * Added `KeycloakOIDC` to `ConnectionsConnectionType`
    * Added `AuthentikOIDC` to `ConnectionType`
    * Added `AuthentikOIDC` to `ProfileConnectionType`
    * Added `AuthentikOIDC` to `ConnectionsConnectionType`
    * Added `AuthentikSAML` to `ConnectionType`
    * Added `AuthentikSAML` to `ProfileConnectionType`
    * Added `AuthentikSAML` to `ConnectionsConnectionType`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added `organization_id` to `AuthorizedConnectApplicationListData`
    * Added parameter `UserManagementUsersAuthorizedApplications.list.organization_id`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `authentication_factor.created` to `CreateWebhookEndpointEvents`
    * Added `authentication_factor.deleted` to `CreateWebhookEndpointEvents`
    * Added `authentication_factor.verified` to `CreateWebhookEndpointEvents`
    * Added `authentication_factor.created` to `UpdateWebhookEndpointEvents`
    * Added `authentication_factor.deleted` to `UpdateWebhookEndpointEvents`
    * Added `authentication_factor.verified` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[events](https://workos.com/docs/reference/events)**:
    * Updated model `EventSchema`
    * Changed the type of `IssuerTrust.type`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Changed the type of `IssuerTrustsCreateRequest.type`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Changed the type of `ConnectedAccount.state_reason`
    * Changed the type of `DataIntegrationsListResponseDataConnectedAccount.state_reason`
    * Updated endpoint `GET /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `POST /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `PUT /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `DELETE /organizations/{organization_id}/connected_accounts/{slug}`
    * Updated endpoint `GET /organizations/{organization_id}/data_providers`
  * **[vault](https://workos.com/docs/reference/vault)**:
    * Updated the documentation of endpoint `POST /vault/v1/keys/data-key`
    * Updated the documentation of endpoint `POST /vault/v1/keys/decrypt`
    * Updated the documentation of endpoint `POST /vault/v1/keys/rekey`

## [11.0.0](https://github.com/workos/workos-go/compare/v10.8.0...v11.0.0) (2026-12-10)

### ⚠ BREAKING CHANGES

* The [v11 migration guide](https://github.com/workos/workos-go/blob/main/docs/V11_MIGRATION_GUIDE.md) shows how to update your code for each breaking change in 11.0.0. The module path is now `github.com/workos/workos-go/v11`, and the module needs Go 1.24 or later. The compiler reports each API change as an error. It gives no error for one change: the SDK now sends an empty list or an empty map in a request. ([#669](https://github.com/workos/workos-go/issues/669))
* **session:** The session functions now accept each algorithm that the JWKS key of the token can verify, and not only `RS256`. The SDK now reads only the exact header names `alg` and `kid`. No public name, parameter or return type changes. ([#659](https://github.com/workos/workos-go/issues/659))

### Features

* **session:** accept each JWT algorithm that the JWKS key can verify ([#659](https://github.com/workos/workos-go/issues/659)) ([8c24b56](https://github.com/workos/workos-go/commit/8c24b56996ef264d7f714936c26a5cf527341051))
* **workload-identity:** Add workload identity federation ([#651](https://github.com/workos/workos-go/issues/651)) ([888e4df](https://github.com/workos/workos-go/commit/888e4dfdae4852749b95dd3cd44769823bc86d9c))


### Bug Fixes

* clear before cursor when advancing pagination ([#654](https://github.com/workos/workos-go/issues/654)) ([af0f170](https://github.com/workos/workos-go/commit/af0f170d2d84652446a55253c67be3887704732f))
* **deps:crypto:** update module github.com/golang-jwt/jwt/v5 to v5.4.0 ([#660](https://github.com/workos/workos-go/issues/660)) ([d62965c](https://github.com/workos/workos-go/commit/d62965c952d509245aac00fc8b1ae770611ce2ef))
* keep WithTimeout as a deadline across retries ([#657](https://github.com/workos/workos-go/issues/657)) ([f0642a5](https://github.com/workos/workos-go/commit/f0642a5e5464917b8bbb5b01ae0113cb06d3f403))
* **session:** accept ES256 access tokens and ignore unknown JWKS keys ([#656](https://github.com/workos/workos-go/issues/656)) ([633a03a](https://github.com/workos/workos-go/commit/633a03af4f96111732b844d5dca7d2e35149686e))
* **session:** reject an access token that has no exp claim ([#658](https://github.com/workos/workos-go/issues/658)) ([e5e784a](https://github.com/workos/workos-go/commit/e5e784ae7a0fbadbe582b891bf837843643f24fb))


### Documentation

* Add the v11 migration guide and correct the 11.0.0 release notes ([#669](https://github.com/workos/workos-go/issues/669)) ([e68b8d4](https://github.com/workos/workos-go/commit/e68b8d47a2ba8a64eb7c4f481436aa4213f21427))

* [#652](https://github.com/workos/workos-go/pull/652) feat(generated)!: regenerate from spec (4 changes)

  **⚠️ Breaking**

  The [v11 migration guide](https://github.com/workos/workos-go/blob/main/docs/V11_MIGRATION_GUIDE.md) shows how to update your code for each change.

  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Removed the `directoryID` parameter from `DirectorySyncService.ListGroups`, `GetGroup`, `ListUsers` and `GetUser`, and marked each method as deprecated
    * Added `ListGroupsForDirectory`, `GetGroupForDirectory`, `ListUsersForDirectory` and `GetUserForDirectory` with the signatures of 10.8.0
    * Changed the return type of `ListUsers` and `GetUser` from `DirectoryUser` to `DirectoryUserWithGroups`
  * **[radar](https://workos.com/docs/reference/radar)**:
    * Renamed the constants `RadarListType*` to `RadarDetectionListType*`
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Changed the type of `AgentsCreateBlueprintParams.Permissions` and `AgentsUpdateBlueprintParams.Permissions` from `[]string` to `[]interface{}`
  * **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    * Changed the type of `AuditLogEvent.OccurredAt` from `string` to `*string`

  **Features**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added model `AgentBlueprintScopedPermission`
    * Added model `AgentBlueprintsCreateRequestPermission`
    * Added model `AgentBlueprintsUpdateRequestPermission`
    * Added `scoped_permissions` to `AgentBlueprint`
    * Changed access for `AgentBlueprint.permissions`
    * Changed access for `AgentBlueprintsCreateRequest.permissions`
    * Changed access for `AgentBlueprintsUpdateRequest.permissions`
    * Added enum `AgentBlueprintScopedPermissionInstanceTypes`
    * Added enum `AgentBlueprintsCreateRequestPermissionInstanceTypes`
    * Added enum `AgentBlueprintsUpdateRequestPermissionInstanceTypes`
  * **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    * Made `AuditLogEvent.occurred_at` optional
  * **[authorization](https://workos.com/docs/reference/fga)**:
    * Added model `PatchRoleAssignmentEntry`
    * Added model `PatchRoleAssignments`
    * Added model `RoleAssignmentUpdateOverlapErrorBody`
    * Added endpoint `PATCH /authorization/organization_memberships/{organization_membership_id}/role_assignments`
  * **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    * Added model `EntityNotFoundErrorBodyWithIdsList`
    * Added model `EntityNotFoundErrorBodyWithEntityId`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added model `IssuerTrustsCreateRequest`
    * Added model `IssuerTrustsUpdateRequest`
    * Added `invalid_issuer_metadata` to `ErrorBodyCode`
    * Added `invalid_issuer_url` to `ErrorBodyCode`
    * Added `issuer_already_trusted` to `ErrorBodyCode`
    * Added `not_claude_issuer` to `ErrorBodyCode`
    * Added `organization_already_has_trust` to `ErrorBodyCode`
    * Added `organization_has_idp_managed_ema` to `ErrorBodyCode`
    * Added `organization_without_verified_domain` to `ErrorBodyCode`
    * Added endpoint `POST /organizations/{organization_id}/issuer_trusts`
    * Added endpoint `PATCH /organizations/{organization_id}/issuer_trusts/{id}`
    * Added endpoint `DELETE /organizations/{organization_id}/issuer_trusts/{id}`
    * Added model `IssuerTrustList`
    * Added model `IssuerTrustListListMetadata`
    * Added service `OrganizationsIssuerTrusts`
  * **[events](https://workos.com/docs/reference/events)**:
    * Added model `IssuerTrust`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `radar_sms_challenge` to `ErrorBodyCode`
    * Added `entities_not_found` to `ErrorBodyCode`
    * Added `discovery_endpoint_tenant_not_allowed` to `ErrorBodyCode`
    * Added `cannot_remove_group_sourced_role` to `ErrorBodyCode`
    * Added `role_assignment_update_overlap` to `ErrorBodyCode`
  * **[radar](https://workos.com/docs/reference/radar)**:
    * Added model `RadarDetectionList`
    * Added model `RadarDetectionAllowedBy`
    * Added model `RadarDetectionEvidence`
    * Added model `RadarDetection`
    * Added model `RadarDetectionLocation`
    * Added enum `RadarDetectionListType`
    * Added enum `RadarDetectionListAction`
    * Added enum `RadarDetectionControl`
    * Added enum `RadarDetectionVerdict`
    * Added enum `RadarDetectionChallengeType`
    * Added enum `RadarDetectionAction`
    * Added enum `RadarDetectionAuthMethod`
    * Added endpoint `GET /radar/detections/{id}`
    * Added model `RadarSmsChallengeErrorBody`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added endpoint `DELETE /user_management/cors_origins/{id}`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `connection.saml_certificate_replaced` to `CreateWebhookEndpointEvents`
    * Added `connection.saml_certificate_replaced` to `UpdateWebhookEndpointEvents`
    * Added `issuer_trust.created` to `CreateWebhookEndpointEvents`
    * Added `issuer_trust.deleted` to `CreateWebhookEndpointEvents`
    * Added `issuer_trust.updated` to `CreateWebhookEndpointEvents`
    * Added `issuer_trust.created` to `UpdateWebhookEndpointEvents`
    * Added `issuer_trust.deleted` to `UpdateWebhookEndpointEvents`
    * Added `issuer_trust.updated` to `UpdateWebhookEndpointEvents`
    * Added endpoint `GET /webhook_endpoints/{id}`
    * Added `application.token_exchange_failed` to `CreateWebhookEndpointEvents`
    * Added `application.token_exchange_succeeded` to `CreateWebhookEndpointEvents`
    * Added `application.token_exchange_failed` to `UpdateWebhookEndpointEvents`
    * Added `application.token_exchange_succeeded` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Changed the type of `AgentBlueprintsCreateRequest.permissions`
    * Changed the type of `AgentBlueprintsUpdateRequest.permissions`
  * **[events](https://workos.com/docs/reference/events)**:
    * Updated model `EventSchema`
  * **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    * Changed errors for endpoint `POST /user_management/organization_memberships`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/authenticate`
    * Changed errors for endpoint `POST /user_management/users`

* [#655](https://github.com/workos/workos-go/pull/655) feat(generated): regenerate from spec (6 changes)

  **Features**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added endpoint `GET /agents/registrations`
  * **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    * Added model `InvalidOrganizationMembershipErrorBody`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added `organization_id` to `UserManagementLoginRequest`
    * Added endpoint `GET /user_management/users/identities/{provider}/{idp_id}`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added `invalid_organization_membership` to `ErrorBodyCode`
    * Added `radar_email_challenge` to `ErrorBodyCode`
  * **[radar](https://workos.com/docs/reference/radar)**:
    * Added model `RadarEmailChallengeErrorBody`

  **Fixes**
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * Changed errors for endpoint `POST /authkit/oauth2/complete`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/authenticate`

* [#663](https://github.com/workos/workos-go/pull/663) feat(generated)!: regenerate from spec (15 changes)

  **⚠️ Breaking**

  The [v11 migration guide](https://github.com/workos/workos-go/blob/main/docs/V11_MIGRATION_GUIDE.md) shows how to update your code for each change.

  * **module**:
    * The module now needs Go 1.24 or later
    * Changed the JSON option of each optional list and map from `omitempty` to `omitzero`: the SDK now sends an empty list or an empty map in a request
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Removed `Client.PipesProvider` and service `PipesProviderService`
    * Moved `ListOrganizationDataIntegrationConfigurations` and `UpdateOrganizationDataIntegrationConfiguration` to `client.Pipes()`
    * Renamed the params types of these two methods from `PipesProvider*Params` to `Pipes*Params`
    * Removed type `PipesProviderOwnership`: use `PipesOwnership`
  * **api_keys**:
    * Changed the type of the `Owner` field of `APIKey`, `APIKeyCreatedData`, `APIKeyRevokedData` and `APIKeyUpdatedData` to a union type
    * Removed `APIKeyCreatedDataOwner.OrganizationID`: `UserAPIKeyCreatedDataOwner` has the field
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Changed the type of `AgentRegistrationCredentialIssuedData.Detail` to a union type
    * Moved `Jti` and `ExpiresAt` from `AgentRegistrationCredentialIssuedDataDetail` to `AccessTokenAgentRegistrationCredentialIssuedDataDetail`
    * Changed the type of `AgentRegistrationCredentialIssuedDataDetail.APIKeyID` from `*string` to `string`
    * Changed the type of `ClaimViewResponse.UserCode` from `string` to `*string`
  * **[authorization](https://workos.com/docs/reference/fga)**:
    * Changed the return values of `RemoveOrganizationRolePermission` from `error` to `(*Role, error)`
  * **[vault](https://workos.com/docs/reference/vault)**:
    * Changed the return values of `DeleteKv` from `error` to `(*DeleteObjectResponse, error)`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Changed the type of `WebhookEndpoint.Secret` from `string` to `*string`

  **Features**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added model `ClaimViewResponseAgentClient`
    * Added model `ClaimViewResponseResource`
    * Added model `ClaimViewResponseAgentProfile`
    * Added `agent_client` to `ClaimViewResponse`
    * Added `resource` to `ClaimViewResponse`
    * Added `organization` to `ClaimViewResponse`
    * Added `agent_profiles` to `ClaimViewResponse`
    * Added enum `ClaimViewResponseAgentProfilePermissionsEnforcement`
    * Added `allowed_auth_methods` to `AgentBlueprint`
    * Added `allowed_auth_methods` to `AgentBlueprintsCreateRequest`
    * Added `allowed_auth_methods` to `AgentBlueprintsUpdateRequest`
    * Added `revoke_existing_grants` to `AgentBlueprintsUpdateRequest`
    * Added enum `AgentBlueprintAllowedAuthMethods`
    * Added enum `AgentBlueprintsCreateRequestAllowedAuthMethods`
    * Added enum `AgentBlueprintsUpdateRequestAllowedAuthMethods`
    * Changed access for `AgentBlueprintsCreateRequestPermission.instance_types`
    * Changed access for `AgentBlueprintsCreateRequestInvocableAs.instance_types`
    * Changed access for `AgentBlueprintsUpdateRequestPermission.instance_types`
    * Changed access for `AgentBlueprintsUpdateRequestInvocableAs.instance_types`
    * Added `anonymous` to `AgentInstanceType`
    * Added `anonymous` to `AgentBlueprintScopedPermissionInstanceTypes`
    * Added `anonymous` to `AgentBlueprintInvocableAsInstanceTypes`
    * Added `anonymous` to `AgentBlueprintsCreateRequestPermissionInstanceTypes`
    * Added `anonymous` to `AgentBlueprintsCreateRequestInvocableAsInstanceTypes`
    * Added `anonymous` to `AgentBlueprintsUpdateRequestPermissionInstanceTypes`
    * Added `anonymous` to `AgentBlueprintsUpdateRequestInvocableAsInstanceTypes`
    * Added `permissions_enforcement` to `AgentBlueprint`
    * Added `permissions_enforcement` to `AgentBlueprintsCreateRequest`
    * Added `permissions_enforcement` to `AgentBlueprintsUpdateRequest`
    * Added enum `AgentBlueprintPermissionsEnforcement`
    * Added enum `AgentBlueprintsCreateRequestPermissionsEnforcement`
    * Added enum `AgentBlueprintsUpdateRequestPermissionsEnforcement`
    * Added `application_grant_id` to `AgentTokenValidation`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added endpoint `GET /organizations/{organizationId}/data_integration_configurations`
    * Added endpoint `PUT /organizations/{organizationId}/data_integration_configurations/{slug}`
    * Added `insufficient_scope` to `ErrorBodyCode`
    * Added `auth_method_not_allowed` to `ErrorBodyCode`
    * Added `grant_revoked` to `ErrorBodyCode`
    * Added `protected_resource_in_use` to `ErrorBodyCode`
    * Added `duplicate_logout_uri` to `ErrorBodyCode`
    * Added `invalid_logout_uri` to `ErrorBodyCode`
    * Added `invalid_wildcard_logout_uri` to `ErrorBodyCode`
    * Added `default_redirect_uri_required` to `ErrorBodyCode`
    * Added `wildcard_default_redirect_uri_not_allowed` to `ErrorBodyCode`
  * **data_integrations**:
    * Added service `DataIntegrations`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `none` to `CustomProviderDefinitionAuthenticateVia`
    * Added `none` to `UpdateCustomProviderDefinitionAuthenticateVia`
    * Added `none` to `DataIntegrationCustomProviderAuthenticateVia`
  * **[protected_resources](https://workos.com/docs/reference/protected-resource)**:
    * Added endpoint `PUT /protected_resources/{id}/agent_blueprints/{agent_blueprint_id}`
    * Added endpoint `DELETE /protected_resources/{id}/agent_blueprints/{agent_blueprint_id}`
    * Added model `ProtectedResourcePermission`
    * Added model `ProtectedResourcePermissionList`
    * Added model `ProtectedResourcePermissionListListMetadata`
    * Added model `ProtectedResourcesCreateRequestPermission`
    * Added model `ProtectedResourcesLinkPermissionsRequest`
    * Added model `ProtectedResourcesLinkPermissionsRequestPermission`
    * Added model `ProtectedResourcesLinkPermissionRequest`
    * Added `permissions` to `ProtectedResourcesCreateRequest`
    * Added enum `ProtectedResourcePermissionKind`
    * Added enum `ProtectedResourcesCreateRequestPermissionKind`
    * Added enum `ProtectedResourcesLinkPermissionsRequestPermissionKind`
    * Added enum `ProtectedResourcesLinkPermissionRequestKind`
    * Added endpoint `GET /protected_resources/{id}/permissions`
    * Added endpoint `POST /protected_resources/{id}/permissions`
    * Added endpoint `PUT /protected_resources/{id}/permissions/{permission_slug}`
    * Added endpoint `DELETE /protected_resources/{id}/permissions/{permission_slug}`
    * Added model `ProtectedResourceList`
    * Added model `ProtectedResourceListListMetadata`
    * Added model `ProtectedResourcesCreateRequest`
    * Added model `ProtectedResourcesUpdateRequest`
    * Added enum `ProtectedResourcesCreateRequestKind`
    * Added service `ProtectedResources`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `InvalidLogoutUriErrorBody`
    * Added model `InvalidWildcardLogoutUriErrorBody`
    * Added model `LogoutUri`
    * Added model `LogoutUrisCreateRequest`
    * Added service `UserManagementLogoutUris`
    * Added model `DefaultRedirectUriRequiredErrorBody`
    * Added model `WildcardDefaultRedirectUriNotAllowedErrorBody`
    * Added model `UpdateRedirectUri`
    * Added endpoint `GET /user_management/redirect_uris/{id}`
    * Added endpoint `PATCH /user_management/redirect_uris/{id}`
  * **[vault](https://workos.com/docs/reference/vault)**:
    * Added model `DeleteVaultKeyResponse`
    * Added model `UpdateVaultKeyRequest`
    * Added model `UpdateVaultKeyResponse`
    * Added model `VaultKey`
    * Added model `VaultKeyListResponse`
    * Added model `VaultKeyMetadataRequest`
    * Added model `VaultKeyMetadataResponse`
    * Added model `VaultKeyRotation`
    * Added model `VaultKeySummary`
    * Added enum `VaultKeyProvider`
    * Added enum `VaultKeySummaryProvider`
    * Added endpoint `GET /vault/v1/keys`
    * Added endpoint `PUT /vault/v1/keys/metadata`
    * Added endpoint `GET /vault/v1/keys/{id}`
    * Added endpoint `PUT /vault/v1/keys/{id}`
    * Added endpoint `DELETE /vault/v1/keys/{id}`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added model `InsufficientScopeErrorBodyWithRequiredScope`
    * Made `WebhookEndpoint.secret` optional
    * Changed errors for endpoint `POST /webhook_endpoints`
    * Changed errors for endpoint `PATCH /webhook_endpoints/{id}`
    * Added `agent.identity.deleted` to `CreateWebhookEndpointEvents`
    * Added `agent.identity.merged` to `CreateWebhookEndpointEvents`
    * Added `agent.identity.deleted` to `UpdateWebhookEndpointEvents`
    * Added `agent.identity.merged` to `UpdateWebhookEndpointEvents`
    * Added `protected_resource.created` to `CreateWebhookEndpointEvents`
    * Added `protected_resource.deleted` to `CreateWebhookEndpointEvents`
    * Added `protected_resource.updated` to `CreateWebhookEndpointEvents`
    * Added `protected_resource.created` to `UpdateWebhookEndpointEvents`
    * Added `protected_resource.deleted` to `UpdateWebhookEndpointEvents`
    * Added `protected_resource.updated` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Changed the type of `ClaimViewResponse.user_code`
  * **[events](https://workos.com/docs/reference/events)**:
    * Updated model `EventSchema`
  * **[protected_resources](https://workos.com/docs/reference/protected-resource)**:
    * Changed errors for endpoint `DELETE /protected_resources/{id}`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Updated endpoint `GET /sso/authorize`
    * Updated endpoint `GET /sso/logout`
    * Updated endpoint `GET /sso/profile`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Updated model `AuthorizationCodeSessionAuthenticateRequest`
    * Updated model `RefreshTokenSessionAuthenticateRequest`
    * Updated model `DeviceCodeSessionAuthenticateRequest`
    * Updated endpoint `GET /sso/jwks/{clientId}`
    * Updated endpoint `GET /user_management/authorize`
    * Updated endpoint `POST /user_management/authorize/device`
    * Updated endpoint `GET /user_management/sessions/logout`

* [#668](https://github.com/workos/workos-go/pull/668) feat(generated)!: regenerate from spec (4 changes)

  **Features**
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added `deprecated_events` to `ErrorBodyCode`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added model `DeprecatedEventsErrorBody`

  **Fixes**
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Changed errors for endpoint `POST /webhook_endpoints`
    * Changed errors for endpoint `PATCH /webhook_endpoints/{id}`

## [10.8.0](https://github.com/workos/workos-go/compare/v10.7.0...v10.8.0) (2026-11-13)

### Bug Fixes

* **session:** Reject non-user access tokens in session cookies ([#644](https://github.com/workos/workos-go/issues/644)) ([295518e](https://github.com/workos/workos-go/commit/295518eddd1839798b737d1aa00e7a7f22fa7a12))

* [#645](https://github.com/workos/workos-go/pull/645) feat(generated)!: regenerate from spec (3 changes)

  **⚠️ Breaking**
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Added parameter `Directories.find.directoryId`
    * Added parameter `Directories.find.groupId`
    * Removed parameter `Directories.find.id`
    * Changed path for endpoint `GET /directories/{directoryId}/groups/{groupId}`
    * Changed server default for parameter `DirectoryGroups.list`
    * Changed server default for parameter `DirectoryGroups.find`
    * Changed server default for parameter `DirectoryUsers.list`
    * Changed server default for parameter `DirectoryUsers.find`

  **Features**
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Added endpoint `GET /directories/{id}`
    * Added endpoint `GET /directories/{directoryId}/groups`
    * Added endpoint `GET /directories/{directoryId}/users`
    * Added endpoint `GET /directories/{directoryId}/users/{userId}`
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Added model `TooManyFailedVerificationAttemptsErrorBodyWithRetryAfter`
    * Changed errors for endpoint `POST /auth/challenges/{id}/verify`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `config` to `CreateOrganizationConnectedAccount`
    * Added `metadata` to `CreateOrganizationConnectedAccount`
    * Added `config` to `OrganizationConnectedAccount`
    * Added `config` to `CreateConnectedAccount`
    * Added `metadata` to `CreateConnectedAccount`
    * Added `config` to `ConnectedAccountInput`
    * Added `too_many_failed_verification_attempts` to `ErrorBodyCode`
    * Added `ip_address_required` to `ErrorBodyCode`
    * Added enum `PipesProviderOwnership`
    * Added parameter `PipesProvider.listForOrganization.ownership`
    * Changed errors for endpoint `GET /organizations/{organizationId}/data_integration_configurations`
    * Added parameter `PipesProvider.configure.ownership`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added `radar_detection_id` to `PolicyDeniedErrorBody`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `feature_flags.flag.created` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag.updated` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag.deleted` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag_rule.created` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag_rule.updated` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag_target.created` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag_rule.deleted` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag_target.deleted` to `CreateWebhookEndpointEvents`
    * Added `feature_flags.flag.created` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag.updated` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag.deleted` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag_rule.created` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag_rule.updated` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag_target.created` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag_rule.deleted` to `UpdateWebhookEndpointEvents`
    * Added `feature_flags.flag_target.deleted` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Changed response of `Directories.find` from `Directory` to `DirectoryGroup`
    * Updated endpoint `GET /directory_groups`
    * Updated endpoint `GET /directory_groups/{id}`
    * Updated endpoint `GET /directory_users`
    * Updated endpoint `GET /directory_users/{id}`
  * **[events](https://workos.com/docs/reference/events)**:
    * Updated model `EventSchema`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Removed `policy_denied` from `ErrorBodyCode`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/users`
    * Changed errors for endpoint `POST /user_management/magic_auth`
    * Changed errors for endpoint `POST /user_management/authenticate`

* [#646](https://github.com/workos/workos-go/pull/646) feat(generated): regenerate from spec (1 change)

  **Features**
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added enum `ConnectionsState`
    * Added parameter `Connections.list.state`

## [10.7.0](https://github.com/workos/workos-go/compare/v10.6.0...v10.7.0) (2026-11-04)

### Bug Fixes

* **sso:** send `connection` and `organization` selectors from GetSSOAuthorizationURL ([#640](https://github.com/workos/workos-go/issues/640)) ([94fea54](https://github.com/workos/workos-go/commit/94fea54606fe00f4b7b82bcb0e90c2ae9bad996b))

* [#643](https://github.com/workos/workos-go/pull/643) feat(generated)!: regenerate from spec (6 changes)

  **⚠️ Breaking**
  * **[groups](https://workos.com/docs/reference/groups)**:
    * Removed model `ReplaceGroupMemberships`
    * Removed endpoint `PUT /organizations/{organizationId}/groups/{groupId}/organization-memberships`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Removed model `ConnectedAccountWriteResponse`
    * Removed model `ConnectedAccountWriteResponseWarning`
    * Removed enum `ConnectedAccountWriteResponseConnectionRole`
    * Removed enum `ConnectedAccountWriteResponseAuthMethod`
    * Removed enum `ConnectedAccountWriteResponseState`
    * Removed model `ReauthorizeDataIntegrationsUpsertApiKeyRequest`
    * Removed model `DataIntegrationsUpsertApiKeyRequest2`
    * Removed model `AddDataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Removed model `ReauthorizeDataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Removed model `ReauthorizeDataIntegrationsUpsertClientCredentialsRequest`
    * Removed model `DataIntegrationsUpsertClientCredentialsRequest2`
    * Removed enum `ReauthorizeDataIntegrationsUpsertApiKeyRequestConnectionOwner`
    * Removed enum `DataIntegrationsUpsertApiKeyRequest2ConnectionOwner`
    * Removed enum `AddDataIntegrationsGetDataIntegrationAuthorizeUrlRequestConnectionOwner`
    * Removed enum `ReauthorizeDataIntegrationsGetDataIntegrationAuthorizeUrlRequestConnectionOwner`
    * Removed enum `ReauthorizeDataIntegrationsUpsertClientCredentialsRequestConnectionOwner`
    * Removed enum `DataIntegrationsUpsertClientCredentialsRequest2ConnectionOwner`

  **Features**
  * **[admin_portal](https://workos.com/docs/reference/admin-portal)**:
    * Added `action_denied` to `ErrorBodyCode`
    * Added `group_membership_update_overlap` to `ErrorBodyCode`
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * Added `cors_origins` to Connect models
  * **[events](https://workos.com/docs/reference/events)**:
    * Changed parameter `Events.list.range_start`
    * Changed parameter `Events.list.range_end`
  * **[groups](https://workos.com/docs/reference/groups)**:
    * Added model `PatchGroupMemberships`
    * Added endpoint `PATCH /organizations/{organizationId}/groups/{groupId}/organization-memberships`
    * Added model `ReplaceGroupMemberships`
    * Added endpoint `PUT /organizations/{organizationId}/groups/{groupId}/organization-memberships`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Changed errors for endpoint `POST /organizations/{organization_id}/it_contacts/{contact_id}/invite`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added model `DataIntegrationFinishConnectionResponse`
    * Added model `DataIntegrationsFinishConnectionRequest`
    * Added model `DataIntegrationsFinishConnectionError400`
    * Added model `DataIntegrationsFinishConnectionError4002`
    * Added model `DataIntegrationsFinishConnectionError403`
    * Added model `DataIntegrationsGetDataIntegrationAuthorizeUrlError4002`
    * Added `completion` to `DataIntegrationAuthorizeUrlResponse`
    * Added `code_challenge` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `code_challenge_method` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `code` to `DataIntegrationsGetDataIntegrationAuthorizeUrlError400`
    * Added enum `DataIntegrationsFinishConnectionError400Code`
    * Added enum `DataIntegrationsGetDataIntegrationAuthorizeUrlError400Code`
    * Added endpoint `POST /data-integrations/finish`
    * Added model `ConnectedAccountWarning`
    * Added model `DataIntegrationsListResponseDataConnectedAccountWarning`
    * Added `warnings` to `ConnectedAccount`
    * Added `warnings` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added `connection_intent` to `DataIntegrationsUpsertApiKeyRequest`
    * Added `connected_account_id` to `DataIntegrationsUpsertApiKeyRequest`
    * Added `connection_intent` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `connected_account_id` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `connection_intent` to `DataIntegrationsUpsertClientCredentialsRequest`
    * Added `connected_account_id` to `DataIntegrationsUpsertClientCredentialsRequest`
    * Added enum `DataIntegrationsGetDataIntegrationAuthorizeUrlRequestConnectionIntent`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `SendVerificationEmail`
    * Added `locale` to `CreateMagicCodeAndReturn`
    * Added `locale` to `CreatePasswordResetToken`
    * Added `locale` to `SendEmailChange`
    * Added enum `CreateMagicCodeAndReturnLocale`
    * Added enum `SendVerificationEmailLocale`
    * Added enum `CreatePasswordResetTokenLocale`
    * Added enum `SendEmailChangeLocale`
  * **[widgets](https://workos.com/docs/reference/widgets)**:
    * Added `widgets:user-api-keys:manage-self` to `WidgetSessionTokenScopes`
    * Added `widgets:user-api-keys:manage-all` to `WidgetSessionTokenScopes`

  **Fixes**
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Changed errors for endpoint `POST /organizations/{organization_id}/it_contacts/{contact_id}/invite`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Changed the type of `DataIntegrationsGetDataIntegrationAuthorizeUrlError400.message`
    * Changed errors for endpoint `POST /data-integrations/{slug}/authorize`
    * Changed response of `Pipes.createApiKeyConnection` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `Pipes.upsertApiKey` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `Pipes.createClientCredentialsConnection` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `Pipes.upsertClientCredentials` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `OrganizationsDataProviders.createOrganizationDataInstallation` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `OrganizationsDataProviders.updateOrganizationDataInstallation` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `UserManagementDataProviders.createUserDataInstallation` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed response of `UserManagementDataProviders.updateUserDataInstallation` from `ConnectedAccountWriteResponse` to `ConnectedAccount`
    * Changed request body for `Pipes.upsertApiKey`
    * Changed request body for `Pipes.getDataIntegrationAuthorizeUrl`
    * Changed request body for `Pipes.upsertClientCredentials`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Changed errors for endpoint `POST /sso/logout/authorize`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/authenticate`
    * Changed request body for `UserManagementUsers.sendVerificationEmail`
    * Changed errors for endpoint `POST /user_management/users/{id}/email_verification/send`
    * Changed errors for endpoint `POST /user_management/invitations`
    * Changed errors for endpoint `POST /user_management/invitations/{id}/resend`
    * Changed errors for endpoint `POST /user_management/waitlist_entries/{id}/approve`

## [10.6.0](https://github.com/workos/workos-go/compare/v10.5.0...v10.6.0) (2026-10-19)

### Bug Fixes

* **session:** return ErrSigningKeyUnavailable instead of invalid_jwt when the JWKS cannot be fetched ([#631](https://github.com/workos/workos-go/issues/631)) ([7d713ee](https://github.com/workos/workos-go/commit/7d713eec1e8f05c56ac630384f969ceb4ff723d1))

* [#626](https://github.com/workos/workos-go/pull/626) feat(generated): regenerate from spec

  **Features**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `UserRoleAssignmentSourceGroup`
    * Added `group` to `UserRoleAssignmentSource`

* [#632](https://github.com/workos/workos-go/pull/632) feat(generated)!: regenerate from spec (9 changes)

  **⚠️ Breaking**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Removed model `AddDataIntegrationsUpsertApiKeyRequest`
    * Removed model `AddDataIntegrationsUpsertClientCredentialsRequest`
    * Removed enum `AddDataIntegrationsUpsertApiKeyRequestConnectionOwner`
    * Removed enum `AddDataIntegrationsUpsertClientCredentialsRequestConnectionOwner`

  **Features**
  * **[admin_portal](https://workos.com/docs/reference/admin-portal)**:
    * Added model `RevokeLink`
    * Added `external_user_id` to `GenerateLink`
    * Added endpoint `POST /portal/revoke_link`
    * Changed errors for endpoint `POST /portal/generate_link`
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added model `AgentBlueprintInvocableAs`
    * Added model `AgentBlueprintsCreateRequestInvocableAs`
    * Added model `AgentBlueprintsUpdateRequestInvocableAs`
    * Added `invocable_as` to `AgentBlueprint`
    * Added `invocable_as` to `AgentBlueprintsCreateRequest`
    * Added `invocable_as` to `AgentBlueprintsUpdateRequest`
    * Added enum `AgentBlueprintInvocableAsInstanceTypes`
    * Added enum `AgentBlueprintsCreateRequestInvocableAsInstanceTypes`
    * Added enum `AgentBlueprintsUpdateRequestInvocableAsInstanceTypes`
  * **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    * Changed errors for endpoint `GET /audit_logs/actions`
    * Changed errors for endpoint `GET /audit_logs/actions/{actionName}/schemas`
    * Changed errors for endpoint `POST /audit_logs/actions/{actionName}/schemas`
    * Changed errors for endpoint `POST /audit_logs/events`
    * Changed errors for endpoint `POST /audit_logs/exports`
    * Changed errors for endpoint `GET /audit_logs/exports/{auditLogExportId}`
  * **[authorization](https://workos.com/docs/reference/fga)**:
    * Changed errors for endpoint `GET /authorization/organization_memberships/{organization_membership_id}/role_assignments`
    * Changed errors for endpoint `POST /authorization/groups/{group_id}/role_assignments`
    * Changed errors for endpoint `PUT /authorization/groups/{group_id}/role_assignments`
    * Changed errors for endpoint `GET /authorization/groups/{group_id}/role_assignments/{role_assignment_id}`
    * Changed errors for endpoint `POST /authorization/organization_memberships/{organization_membership_id}/check`
    * Changed errors for endpoint `GET /authorization/organization_memberships/{organization_membership_id}/resources`
    * Changed errors for endpoint `GET /authorization/organization_memberships/{organization_membership_id}/resources/{resource_id}/permissions`
    * Changed errors for endpoint `GET /authorization/organization_memberships/{organization_membership_id}/resources/{resource_type_slug}/{external_id}/permissions`
    * Changed errors for endpoint `POST /authorization/organization_memberships/{organization_membership_id}/role_assignments`
    * Changed errors for endpoint `GET /authorization/organizations/{organization_id}/resources/{resource_type_slug}/{external_id}`
    * Changed errors for endpoint `PATCH /authorization/organizations/{organization_id}/resources/{resource_type_slug}/{external_id}`
    * Changed errors for endpoint `GET /authorization/organizations/{organization_id}/resources/{resource_type_slug}/{external_id}/organization_memberships`
    * Changed errors for endpoint `GET /authorization/organizations/{organization_id}/resources/{resource_type_slug}/{external_id}/role_assignments`
    * Changed errors for endpoint `GET /authorization/resources`
    * Changed errors for endpoint `POST /authorization/resources`
    * Changed errors for endpoint `GET /authorization/resources/{resource_id}`
    * Changed errors for endpoint `PATCH /authorization/resources/{resource_id}`
    * Changed errors for endpoint `GET /authorization/resources/{resource_id}/organization_memberships`
    * Changed errors for endpoint `GET /authorization/resources/{resource_id}/role_assignments`
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Added model `DirectorySyncResponse`
    * Added model `DirectorySyncRateLimitError`
    * Added endpoint `POST /directories/{id}/sync`
  * **[feature_flags](https://workos.com/docs/reference/feature-flags)**:
    * Changed errors for endpoint `PUT /feature-flags/{slug}/disable`
    * Changed errors for endpoint `PUT /feature-flags/{slug}/enable`
  * **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    * Changed errors for endpoint `DELETE /user_management/organization_memberships/{id}`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Changed errors for endpoint `GET /organizations/{id}/audit_logs_retention`
    * Changed errors for endpoint `PUT /organizations/{id}/audit_logs_retention`
    * Changed errors for endpoint `POST /organizations/{organization_id}/it_contacts/{contact_id}/invite`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `established_by_user_id` to `ConnectedAccountWriteResponse`
    * Added `state_reason` to `ConnectedAccountWriteResponse`
    * Added `established_by_user_id` to `ConnectedAccount`
    * Added `state_reason` to `ConnectedAccount`
    * Added `established_by_user_id` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added `state_reason` to `DataIntegrationsListResponseDataConnectedAccount`
    * Changed idempotency-key contract for endpoint `POST /data-integrations/{slug}/api-key`
    * Changed idempotency-key contract for endpoint `POST /data-integrations/{slug}/client-credentials`
    * Changed idempotency-key contract for endpoint `POST /organizations/{organization_id}/connected_accounts/{slug}`
    * Changed idempotency-key contract for endpoint `POST /user_management/users/{user_id}/connected_accounts/{slug}`
    * Added model `ConnectedAccountWriteResponse`
    * Added model `ConnectedAccountWriteResponseWarning`
    * Added `account_display_name` to `CreateOrganizationConnectedAccount`
    * Added `account_identifier` to `CreateOrganizationConnectedAccount`
    * Added `account_display_name` to `OrganizationConnectedAccount`
    * Added `account_identifier` to `OrganizationConnectedAccount`
    * Added `account_display_name` to `CreateConnectedAccount`
    * Added `account_identifier` to `CreateConnectedAccount`
    * Added `account_display_name` to `ConnectedAccountInput`
    * Added `account_identifier` to `ConnectedAccountInput`
    * Added `account_display_name` to `DataIntegrationsCreateApiKeyConnectionRequest`
    * Added `account_identifier` to `DataIntegrationsCreateApiKeyConnectionRequest`
    * Added `account_display_name` to `DataIntegrationsUpsertApiKeyRequest`
    * Added `account_identifier` to `DataIntegrationsUpsertApiKeyRequest`
    * Added `account_display_name` to `ReauthorizeDataIntegrationsUpsertApiKeyRequest`
    * Added `account_identifier` to `ReauthorizeDataIntegrationsUpsertApiKeyRequest`
    * Added `account_display_name` to `DataIntegrationsUpsertApiKeyRequest2`
    * Added `account_identifier` to `DataIntegrationsUpsertApiKeyRequest2`
    * Added `account_display_name` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `account_display_name` to `AddDataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `account_display_name` to `ReauthorizeDataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `account_display_name` to `DataIntegrationsCreateClientCredentialsConnectionRequest`
    * Added `account_identifier` to `DataIntegrationsCreateClientCredentialsConnectionRequest`
    * Added `account_display_name` to `DataIntegrationsUpsertClientCredentialsRequest`
    * Added `account_identifier` to `DataIntegrationsUpsertClientCredentialsRequest`
    * Added `account_display_name` to `ReauthorizeDataIntegrationsUpsertClientCredentialsRequest`
    * Added `account_identifier` to `ReauthorizeDataIntegrationsUpsertClientCredentialsRequest`
    * Added `account_display_name` to `DataIntegrationsUpsertClientCredentialsRequest2`
    * Added `account_identifier` to `DataIntegrationsUpsertClientCredentialsRequest2`
    * Added enum `ConnectedAccountWriteResponseConnectionRole`
    * Added enum `ConnectedAccountWriteResponseAuthMethod`
    * Added enum `ConnectedAccountWriteResponseState`
    * Changed errors for endpoint `POST /data-integrations/{slug}/api-key`
    * Changed errors for endpoint `POST /data-integrations/{slug}/authorize`
    * Changed errors for endpoint `POST /data-integrations/{slug}/client-credentials`
    * Added model `AddDataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added model `ReauthorizeDataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added enum `AddDataIntegrationsGetDataIntegrationAuthorizeUrlRequestConnectionOwner`
    * Added enum `ReauthorizeDataIntegrationsGetDataIntegrationAuthorizeUrlRequestConnectionOwner`
    * Added model `DataIntegrationsCreateApiKeyConnectionRequest`
    * Added model `DataIntegrationsCreateClientCredentialsConnectionRequest`
    * Added enum `DataIntegrationsCreateApiKeyConnectionRequestConnectionOwner`
    * Added enum `DataIntegrationsCreateClientCredentialsConnectionRequestConnectionOwner`
    * Added endpoint `POST /data-integrations/{slug}/api-key`
    * Added endpoint `POST /data-integrations/{slug}/client-credentials`
    * Added `config` to `DataIntegrationVendedCredential`
    * Added model `DataIntegrationVendedCredential`
    * Added model `CreateOrganizationConnectedAccount`
    * Added model `CreateConnectedAccount`
    * Added model `AddDataIntegrationsUpsertApiKeyRequest`
    * Added model `ReauthorizeDataIntegrationsUpsertApiKeyRequest`
    * Added model `DataIntegrationsUpsertApiKeyRequest2`
    * Added model `AddDataIntegrationsUpsertClientCredentialsRequest`
    * Added model `ReauthorizeDataIntegrationsUpsertClientCredentialsRequest`
    * Added model `DataIntegrationsUpsertClientCredentialsRequest2`
    * Added enum `CreateOrganizationConnectedAccountState`
    * Added enum `CreateConnectedAccountState`
    * Added enum `AddDataIntegrationsUpsertApiKeyRequestConnectionOwner`
    * Added enum `ReauthorizeDataIntegrationsUpsertApiKeyRequestConnectionOwner`
    * Added enum `DataIntegrationsUpsertApiKeyRequest2ConnectionOwner`
    * Added enum `AddDataIntegrationsUpsertClientCredentialsRequestConnectionOwner`
    * Added enum `ReauthorizeDataIntegrationsUpsertClientCredentialsRequestConnectionOwner`
    * Added enum `DataIntegrationsUpsertClientCredentialsRequest2ConnectionOwner`
    * Added parameter `OrganizationsDataProviders.updateOrganizationDataInstallation.connection_intent`
    * Added parameter `UserManagementDataProviders.updateUserDataInstallation.connection_intent`
    * Added model `OrganizationConnectedAccount`
    * Added enum `OrganizationConnectedAccountState`
  * **[radar](https://workos.com/docs/reference/radar)**:
    * Changed errors for endpoint `POST /radar/attempts`
    * Changed errors for endpoint `PUT /radar/attempts/{id}`
    * Changed errors for endpoint `POST /radar/lists/{type}/{action}`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added `code_verifier` to `TokenQuery`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/invitations`
    * Changed errors for endpoint `POST /user_management/invitations/{id}/resend`
    * Changed errors for endpoint `POST /user_management/waitlist_entries/{id}/approve`
    * Changed errors for endpoint `PUT /user_management/users/{id}`

  **Fixes**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Changed errors for endpoint `POST /agents/blueprints/{agent_blueprint_id}/tokens`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Changed response of `Pipes.createApiKeyConnection` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `Pipes.upsertApiKey` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `Pipes.createClientCredentialsConnection` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `Pipes.upsertClientCredentials` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `OrganizationsDataProviders.createOrganizationDataInstallation` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `OrganizationsDataProviders.updateOrganizationDataInstallation` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `UserManagementDataProviders.createUserDataInstallation` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed response of `UserManagementDataProviders.updateUserDataInstallation` from `ConnectedAccount` to `ConnectedAccountWriteResponse`
    * Changed errors for endpoint `POST /organizations/{organization_id}/connected_accounts/{slug}`
    * Changed errors for endpoint `POST /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed errors for endpoint `PUT /data-integrations/{slug}/api-key`
    * Changed request body for `Pipes.getDataIntegrationAuthorizeUrl`
    * Changed errors for endpoint `POST /data-integrations/{slug}/authorize`
    * Changed errors for endpoint `PUT /data-integrations/{slug}/client-credentials`
    * Changed request body for `Pipes.upsertApiKey`
    * Changed request body for `Pipes.upsertClientCredentials`
    * Changed the type of `DataIntegrationCredentialsResponse.credential`
    * Removed `connected_account_id` from `DataIntegrationsUpsertApiKeyRequest`
    * Removed `connected_account_id` from `DataIntegrationsUpsertClientCredentialsRequest`
    * Changed request body of `OrganizationsDataProviders.createOrganizationDataInstallation` from `OrganizationConnectedAccount` to `CreateOrganizationConnectedAccount`
    * Changed request body of `UserManagementDataProviders.createUserDataInstallation` from `ConnectedAccountInput` to `CreateConnectedAccount`
    * Changed request body of `OrganizationsDataProviders.createOrganizationDataInstallation` from `ConnectedAccountInput` to `OrganizationConnectedAccount`
    * Changed request body of `OrganizationsDataProviders.updateOrganizationDataInstallation` from `ConnectedAccountInput` to `OrganizationConnectedAccount`
    * Changed errors for endpoint `PUT /organizations/{organization_id}/connected_accounts/{slug}`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Changed errors for endpoint `POST /connections`
    * Changed errors for endpoint `POST /connections/{connectionId}/saml_sp_signing_cert`

* [#635](https://github.com/workos/workos-go/pull/635) feat(generated)!: regenerate from spec (3 changes)

  **Features**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/users`
    * Changed errors for endpoint `POST /user_management/magic_auth`

  **Fixes**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/authenticate`

* [#637](https://github.com/workos/workos-go/pull/637) fix(generated): regenerate from spec

  **Features**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added `revoked_at` to `AgentRegistration`
    * Added endpoint `POST /agents/registrations/{id}/revoke`

## [10.5.0](https://github.com/workos/workos-go/compare/v10.4.0...v10.5.0) (2026-09-18)

### Features

* add RadarEmailChallengeError with typed radar_challenge_id ([#623](https://github.com/workos/workos-go/issues/623)) ([2426570](https://github.com/workos/workos-go/commit/2426570010267fdb7a6e3eb9edebe4f45c049ce2))


### Bug Fixes

* **deps:** update minor and patch updates ([#620](https://github.com/workos/workos-go/issues/620)) ([77147e2](https://github.com/workos/workos-go/commit/77147e27052017784ad6fad6201013bc0e3ec659))
* **session:** Reject short cookie passwords without changing valid keys ([#617](https://github.com/workos/workos-go/issues/617)) ([9a1395e](https://github.com/workos/workos-go/commit/9a1395e91903bee0e937226e63b7d187f0a0803c))
* **session:** Verify JWTs before trusting authorization claims ([#615](https://github.com/workos/workos-go/issues/615)) ([bb30105](https://github.com/workos/workos-go/commit/bb3010568a9c6c5abd0b411829841508b701fcf0))
* use profile IDs for SSO logout ([#606](https://github.com/workos/workos-go/issues/606)) ([1018564](https://github.com/workos/workos-go/commit/1018564960be7157c7e8916d17918cfda44aa3bf))
* **vault:** Reject overflowing encrypted lengths ([#616](https://github.com/workos/workos-go/issues/616)) ([33af690](https://github.com/workos/workos-go/commit/33af690acbbb73c8f27d0581cdd32b43e4bee17f))

* [#612](https://github.com/workos/workos-go/pull/612) fix(generated): regenerate from spec

  **Features**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `connected_account_id` to `DataIntegrationsVendCredentialsRequest`
    * Added `connected_account_id` to `DataIntegrationsGetUserTokenRequest`
    * Added parameter `UserManagementDataProviders.getUserDataInstallation.connected_account_id`
    * Changed errors for endpoint `GET /user_management/users/{user_id}/connected_accounts/{slug}`
    * Added parameter `UserManagementDataProviders.updateUserDataInstallation.connected_account_id`
    * Changed errors for endpoint `PUT /user_management/users/{user_id}/connected_accounts/{slug}`
    * Added parameter `UserManagementDataProviders.deleteUserDataInstallation.connected_account_id`
    * Changed errors for endpoint `DELETE /user_management/users/{user_id}/connected_accounts/{slug}`
    * Added `connected_accounts` to `DataIntegrationsListResponseData`
    * Changed errors for endpoint `PUT /data-integrations/{slug}`
    * Changed errors for endpoint `PUT /data-integrations/{slug}/api-key`
    * Changed errors for endpoint `PUT /data-integrations/{slug}/client-credentials`
    * Changed errors for endpoint `POST /data-integrations/{slug}/credentials`
    * Changed errors for endpoint `POST /data-integrations/{provider}/token`

* [#614](https://github.com/workos/workos-go/pull/614) fix(generated): regenerate from spec

    **Fixes**
    * **[sso](https://workos.com/docs/reference/sso)**:
      * remove incorrect parameter from getProfileAndToken.

* [#618](https://github.com/workos/workos-go/pull/618) feat(generated): regenerate from spec (4 changes)

  **Features**
  * **[admin_portal](https://workos.com/docs/reference/admin-portal)**:
    * Changed the format of `PortalLinkResponse.link`
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added parameter `AgentsSessions.list.organization_id`
    * Changed the format of `ClaimViewResponse.user_code`
    * Changed the format of `AgentAdminValidateCredentialRequest.credential`
  * **[api_keys](https://workos.com/docs/reference/authkit/api-keys)**:
    * Changed the format of `ValidateApiKey.value`
    * Changed the format of `OrganizationApiKeyWithValue.value`
    * Changed the format of `UserApiKeyWithValue.value`
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Changed the format of `AuthenticationChallenge.code`
    * Changed the format of `AuthenticationFactorEnrolledTotp.secret`
    * Changed the format of `AuthenticationFactorEnrolledTotp.qr_code`
    * Changed the format of `AuthenticationFactorEnrolledTotp.uri`
    * Changed the format of `AuthenticationChallengesVerifyRequest.code`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `supports_multiple_connections` to `DataIntegrationsVendCredentialsRequest`
    * Added `supports_multiple_connections` to `DataIntegrationsGetUserTokenRequest`
    * Added parameter `UserManagementDataProviders.getUserDataInstallation.supports_multiple_connections`
    * Added parameter `UserManagementDataProviders.updateUserDataInstallation.supports_multiple_connections`
    * Added parameter `UserManagementDataProviders.deleteUserDataInstallation.supports_multiple_connections`
    * Added parameter `UserManagementDataProviders.getUserDataIntegrations.supports_multiple_connections`
    * Added enum `PipesOwnership`
    * Added `user` to `CreateDataIntegrationOwnership`
    * Added `user` to `DataIntegrationOwnership`
    * Added endpoint `GET /data-integrations/{slug}/organization`
    * Added endpoint `PUT /data-integrations/{slug}/organization`
    * Added endpoint `DELETE /data-integrations/{slug}/organization`
    * Added parameter `Pipes.listDataIntegrations.ownership`
    * Changed errors for endpoint `GET /data-integrations`
    * Changed errors for endpoint `PUT /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed errors for endpoint `DELETE /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed the format of `DataIntegrationCredentialsResponseCredential.value`
    * Added `connection_owner` to `DataIntegrationsUpsertApiKeyRequest`
    * Added `connection_owner` to `DataIntegrationsUpsertClientCredentialsRequest`
    * Added enum `DataIntegrationsUpsertApiKeyRequestConnectionOwner`
    * Added enum `DataIntegrationsUpsertClientCredentialsRequestConnectionOwner`
    * Added model `AccountSelectionRequiredError`
    * Added `connected_account_id` to `DataIntegrationsUpsertApiKeyRequest`
    * Added `connected_account_id` to `DataIntegrationsUpsertClientCredentialsRequest`
    * Added `ownership` to `CreateDataIntegration`
    * Added `ownership` to `DataIntegration`
    * Added `connection_owner` to `DataIntegrationsVendCredentialsRequest`
    * Added `connection_owner` to `DataIntegrationsGetUserTokenRequest`
    * Added enum `CreateDataIntegrationOwnership`
    * Added enum `DataIntegrationOwnership`
    * Added enum `DataIntegrationsVendCredentialsRequestConnectionOwner`
    * Added enum `DataIntegrationsGetUserTokenRequestConnectionOwner`
    * Changed errors for endpoint `POST /data-integrations/{slug}/credentials`
    * Changed errors for endpoint `POST /data-integrations/{provider}/token`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Changed the format of `CreateConnectionKeyPair.key`
    * Changed the format of `TokenQuery.code`
    * Changed the format of `SSOLogoutAuthorizeResponse.logout_url`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `CreateAuthkitOAuthResource`
    * Added model `AuthkitOAuthResource`
    * Added service `UserManagementAuthkitOAuthResources`
    * Changed the format of `DeviceAuthorizationResponse.verification_uri_complete`
    * Changed the format of `VerifyEmailAddress.code`
    * Changed the format of `ConfirmEmailChange.code`
    * Changed the format of `MagicAuth.code`
    * Changed the format of `UserInvite.accept_invitation_url`
    * Changed the format of `EmailVerification.code`
    * Changed the format of `PasswordReset.password_reset_url`
    * Changed the format of `AuthenticateResponse.authkit_authorization_code`
    * Changed the format of `DeviceAuthorizationResponse.device_code`
    * Changed the format of `DeviceAuthorizationResponse.user_code`
    * Changed the format of `AuthorizationCodeSessionAuthenticateRequest.code`
    * Changed the format of `AuthorizationCodeSessionAuthenticateRequest.code_verifier`
    * Changed the format of `MagicAuthCodeSessionAuthenticateRequest.code`
    * Changed the format of `EmailVerificationCodeSessionAuthenticateRequest.code`
    * Changed the format of `MfaTotpSessionAuthenticateRequest.code`
    * Changed the format of `RadarEmailChallengeCodeSessionAuthenticateRequest.code`
    * Changed the format of `RadarSmsChallengeCodeSessionAuthenticateRequest.code`
    * Changed the format of `DeviceCodeSessionAuthenticateRequest.device_code`
    * Changed the format of `Invitation.accept_invitation_url`
    * Changed the format of `MagicAuthSendMagicAuthCodeAndReturnResponse.code`
  * **[radar](https://workos.com/docs/reference/radar)**:
    * Changed the format of `RadarChallenge.code`
  * **[vault](https://workos.com/docs/reference/vault)**:
    * Changed the format of `CreateObjectRequest.value`
    * Changed the format of `VaultObject.value`
    * Changed the format of `UpdateObjectRequest.value`

  **Fixes**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Removed `userland_user` from `CreateDataIntegrationOwnership`
    * Removed `userland_user` from `DataIntegrationOwnership`
    * Changed errors for endpoint `POST /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed errors for endpoint `PUT /data-integrations/{slug}/api-key`
    * Changed errors for endpoint `PUT /data-integrations/{slug}/client-credentials`
    * Changed errors for endpoint `POST /data-integrations/{slug}/credentials`
    * Changed errors for endpoint `POST /data-integrations/{provider}/token`
    * Changed errors for endpoint `GET /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed errors for endpoint `PUT /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed errors for endpoint `DELETE /user_management/users/{user_id}/connected_accounts/{slug}`
    * Changed the type of `DataIntegrationInstallation.user_id`

* [#622](https://github.com/workos/workos-go/pull/622) fix(generated): regenerate from spec (1 change)

  **Features**
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Changed errors for endpoint `POST /auth/factors/{id}/challenge`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `connection_owner` to `DataIntegrationsListResponseData`
    * Added enum `DataIntegrationsListResponseDataConnectionOwner`
    * Added `connection_role` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added `account_identifier` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added `account_display_name` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added enum `DataIntegrationsListResponseDataConnectedAccountConnectionRole`
    * Added `connection_role` to `DataIntegrationInstallation`
    * Added `account_identifier` to `DataIntegrationInstallation`
    * Added `account_display_name` to `DataIntegrationInstallation`
    * Added enum `DataIntegrationInstallationConnectionRole`
    * Added `connection_owner` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added enum `DataIntegrationsGetDataIntegrationAuthorizeUrlRequestConnectionOwner`
    * Added the organization connected-account operations on `Pipes`: `client.Pipes.GetOrganizationConnectedAccount`, `CreateOrganizationConnectedAccount`, `UpdateOrganizationConnectedAccount`, `DeleteOrganizationConnectedAccount`, `ListOrganizationDataProviders`
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * Added `connection_role` to `ConnectedAccount`
    * Added `account_identifier` to `ConnectedAccount`
    * Added `account_display_name` to `ConnectedAccount`
    * Added enum `ConnectedAccountConnectionRole`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `pipes.account_connection.add_failed` to `CreateWebhookEndpointEvents`
    * Added `pipes.account_connection.connected` to `CreateWebhookEndpointEvents`
    * Added `pipes.account_connection.connection_failed` to `CreateWebhookEndpointEvents`
    * Added `pipes.account_connection.disconnected` to `CreateWebhookEndpointEvents`
    * Added `pipes.account_connection.reauthorization_needed` to `CreateWebhookEndpointEvents`
    * Added `pipes.account_connection.add_failed` to `UpdateWebhookEndpointEvents`
    * Added `pipes.account_connection.connected` to `UpdateWebhookEndpointEvents`
    * Added `pipes.account_connection.connection_failed` to `UpdateWebhookEndpointEvents`
    * Added `pipes.account_connection.disconnected` to `UpdateWebhookEndpointEvents`
    * Added `pipes.account_connection.reauthorization_needed` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Changed errors for endpoint `POST /auth/factors/{id}/challenge`

* [#625](https://github.com/workos/workos-go/pull/625) fix(generated): regenerate from spec (1 change)

  **Fixes**
  * **[multi_factor_auth](https://workos.com/docs/reference/authkit/mfa)**:
    * Changed errors for endpoint `POST /auth/factors/{id}/challenge`

## [10.4.0](https://github.com/workos/workos-go/compare/v10.3.0...v10.4.0) (2026-09-01)

### Bug Fixes

* **deps:** update minor and patch updates ([#602](https://github.com/workos/workos-go/issues/602)) ([10bdaf8](https://github.com/workos/workos-go/commit/10bdaf8d6869ad6ea9b39c254b828219b67f23ee))

* [#609](https://github.com/workos/workos-go/pull/609) feat(generated)!: regenerate from spec (3 changes)

  **⚠️ Breaking**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Removed service `Agents`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Removed model `TokenBody`
    * Removed enum `TokenBodyGrantType`
    * Removed model `TokenQuery`
    * Changed parameter `SSO.token.grant_type`

  **Features**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Added model `AgentBlueprint`
    * Added model `AgentInstance`
    * Added model `AgentToken`
    * Added model `AgentInstanceSession`
    * Added model `AgentBlueprintInvocableBy`
    * Added model `AgentBlueprintSessionSetting`
    * Added model `AgentBlueprintsCreateRequest`
    * Added model `AgentBlueprintsCreateRequestInvocableBy`
    * Added model `AgentBlueprintsCreateRequestSessionSetting`
    * Added model `AgentBlueprintsUpdateRequest`
    * Added model `AgentBlueprintsUpdateRequestInvocableBy`
    * Added model `AgentBlueprintsUpdateRequestSessionSetting`
    * Added model `AgentBlueprintsTokenMintTokenRequest`
    * Added enum `AgentInstanceType`
    * Added enum `AgentInstanceSessionStatus`
    * Added enum `AgentBlueprintsTokenMintTokenRequestType`
  * **agents_blueprints**:
    * Added service `AgentsBlueprints`
  * **agents_blueprints_tokens**:
    * Added service `AgentsBlueprintsTokens`
  * **agents_instances**:
    * Added service `AgentsInstances`
  * **agents_registrations**:
    * Added service `AgentsRegistrations`
  * **agents_sessions**:
    * Added service `AgentsSessions`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added `retention_period` to `UpdateAuditLogsRetention`
    * Made `UpdateAuditLogsRetention.retention_period_in_days` optional
    * Added enum `UpdateAuditLogsRetentionRetentionPeriod`
    * Added model `CreateItContact`
    * Added model `InviteItContact`
    * Added model `ItContact`
    * Added model `ItContactList`
    * Added model `ItContactListListMetadata`
    * Added enum `InviteItContactIntents`
    * Added service `OrganizationsItContacts`
  * **platform_teams**:
    * Added model `CreateTeam`
    * Added model `Team`
    * Added enum `TeamProductionState`
    * Added service `PlatformTeams`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added model `TokenQuery`
    * Added enum `TokenQueryGrantType`
    * Added model `CreateConnectionKeyPair`
    * Added model `CreateConnectionSAMLOptions`
    * Added model `CreateConnectionOidcOptions`
    * Added model `CreateConnectionStandardAttributes`
    * Added model `CreateConnectionAttributeMaps`
    * Added model `CreateConnection`
    * Added model `PatchConnectionSAMLOptions`
    * Added model `PatchConnectionOidcOptions`
    * Added model `PatchConnectionStandardAttributes`
    * Added model `PatchConnectionAttributeMaps`
    * Added model `PatchConnection`
    * Added model `CreateSAMLIdpSigningCertificate`
    * Added model `SAMLIdpSigningCertificate`
    * Added model `SAMLIdpSigningCertificateList`
    * Added model `SAMLSpEncryptionCertificate`
    * Added model `SAMLSpEncryptionCertificateList`
    * Added model `SAMLSpSigningCertificate`
    * Added enum `CreateConnectionOidcOptionsIdTokenSignatureAlgorithm`
    * Added enum `PatchConnectionOidcOptionsIdTokenSignatureAlgorithm`
    * Added endpoint `POST /connections`
    * Added endpoint `GET /connections/{connectionId}/saml_idp_signing_certs`
    * Added endpoint `POST /connections/{connectionId}/saml_idp_signing_certs`
    * Added endpoint `DELETE /connections/{connectionId}/saml_idp_signing_certs/{certificateId}`
    * Added endpoint `GET /connections/{connectionId}/saml_sp_encryption_certs`
    * Added endpoint `POST /connections/{connectionId}/saml_sp_encryption_certs`
    * Added endpoint `DELETE /connections/{connectionId}/saml_sp_encryption_certs/{certificateId}`
    * Added endpoint `GET /connections/{connectionId}/saml_sp_signing_cert`
    * Added endpoint `POST /connections/{connectionId}/saml_sp_signing_cert`
    * Added endpoint `DELETE /connections/{connectionId}/saml_sp_signing_cert/{certificateId}`
    * Added endpoint `PATCH /connections/{id}`
    * Added model `TokenBody`
    * Added enum `TokenBodyGrantType`
    * Added enum `SSOGrantType`
    * Changed required status for parameter `SSO.token.code`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added enum `CreateConnectionOidcOptionsTokenAuthenticationMethod`
    * Added enum `PatchConnectionOidcOptionsTokenAuthenticationMethod`
    * Added model `EmailCompletionSessionAuthenticateRequest`
    * Added model `CreateWaitlistEntry`
    * Added model `Waitlist`
    * Added model `WaitlistEntry`
    * Added enum `WaitlistEntryState`
    * Added enum `UserManagementWaitlistsState`
    * Added service `UserManagementWaitlists`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `agent.instance.created` to `CreateWebhookEndpointEvents`
    * Added `agent.instance.deleted` to `CreateWebhookEndpointEvents`
    * Added `agent.instance.session.created` to `CreateWebhookEndpointEvents`
    * Added `agent.instance.session.revoked` to `CreateWebhookEndpointEvents`
    * Added `agent.instance.created` to `UpdateWebhookEndpointEvents`
    * Added `agent.instance.deleted` to `UpdateWebhookEndpointEvents`
    * Added `agent.instance.session.created` to `UpdateWebhookEndpointEvents`
    * Added `agent.instance.session.revoked` to `UpdateWebhookEndpointEvents`
    * Added `agent.blueprint.created` to `CreateWebhookEndpointEvents`
    * Added `agent.blueprint.deleted` to `CreateWebhookEndpointEvents`
    * Added `agent.blueprint.updated` to `CreateWebhookEndpointEvents`
    * Added `agent.blueprint.created` to `UpdateWebhookEndpointEvents`
    * Added `agent.blueprint.deleted` to `UpdateWebhookEndpointEvents`
    * Added `agent.blueprint.updated` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Changed request body of `SSO.token` from `TokenBody` to `TokenQuery`
    * Removed `DiscordOAuth` from `ConnectionType`
    * Removed `GrokOAuth` from `ConnectionType`
    * Removed `XOAuth` from `ConnectionType`
    * Removed `DiscordOAuth` from `ProfileConnectionType`
    * Removed `GrokOAuth` from `ProfileConnectionType`
    * Removed `XOAuth` from `ProfileConnectionType`
    * Removed `DiscordOAuth` from `ConnectionsConnectionType`
    * Removed `GrokOAuth` from `ConnectionsConnectionType`
    * Removed `XOAuth` from `ConnectionsConnectionType`
    * Changed request body of `SSO.token` from `TokenQuery` to `TokenBody`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed request body for `UserManagementAuthentication.authenticate`
    * Changed errors for endpoint `POST /user_management/authenticate`
    * Removed `DiscordOAuth` from `AuthenticateResponseAuthenticationMethod`
    * Removed `GrokOAuth` from `AuthenticateResponseAuthenticationMethod`
    * Removed `XOAuth` from `AuthenticateResponseAuthenticationMethod`
    * Removed `DiscordOAuth` from `UserIdentitiesGetItemProvider`
    * Removed `GrokOAuth` from `UserIdentitiesGetItemProvider`
    * Removed `XOAuth` from `UserIdentitiesGetItemProvider`
    * Changed errors for endpoint `DELETE /user_management/users/{id}`

* [#611](https://github.com/workos/workos-go/pull/611) fix(generated): regenerate from spec

  **Features**
  * **[agents](https://workos.com/docs/reference/agents)**:
    * Made `AgentBlueprintsCreateRequest.session_settings` optional
    * Added model `AgentTokenValidation`
    * Added model `AgentBlueprintsTokenValidateTokenRequest`
  * **agents_blueprints_tokens**:
    * Added endpoint `POST /agents/blueprints/{agent_blueprint_id}/tokens/validate`

## [10.3.0](https://github.com/workos/workos-go/compare/v10.2.0...v10.3.0) (2026-08-13)


### Features

* expose authentication method on action contexts ([#599](https://github.com/workos/workos-go/issues/599)) ([50283ab](https://github.com/workos/workos-go/commit/50283ab6400201557ffe0fde2014825d11c4389d))

## [10.2.0](https://github.com/workos/workos-go/compare/v10.1.2...v10.2.0) (2026-08-11)

* [#597](https://github.com/workos/workos-go/pull/597) feat(generated)!: regenerate from spec (1 change)

  **⚠️ Breaking**
  * **[events](https://workos.com/docs/reference/events)**:
    * Changed required status for parameter `Events.list.events`

  **Features**
  * **[groups](https://workos.com/docs/reference/groups)**:
    * Added parameter `Groups.list.search`
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * Added `client_id` to `ConnectedAccount`
    * Added `client_secret_last_4` to `ConnectedAccount`
    * Added `config` to `ConnectedAccount`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `client_id` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added `client_secret_last_4` to `DataIntegrationsListResponseDataConnectedAccount`
    * Added `config` to `DataIntegrationsListResponseDataConnectedAccount`
    * Changed errors for endpoint `POST /data-integrations/{slug}/credentials`
    * Made `CustomProviderDefinition.authorization_url` optional
    * Made `CustomProviderDefinition.token_url` optional
    * Added model `DataIntegrationsUpsertClientCredentialsRequest`
    * Added `client_credentials` to `CreateDataIntegrationAuthMethods`
    * Added endpoint `PUT /data-integrations/{slug}/client-credentials`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added `XOAuth` to `ConnectionType`
    * Added `XOAuth` to `ProfileConnectionType`
    * Added `XOAuth` to `ConnectionsConnectionType`
    * Added `GrokOAuth` to `ConnectionType`
    * Added `GrokOAuth` to `ProfileConnectionType`
    * Added `GrokOAuth` to `ConnectionsConnectionType`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `DELETE /user_management/users/{id}`
    * Added `password_salt_position` to `CreateUser`
    * Added `password_salt_position` to `UpdateUser`
    * Made `RadarSmsChallengeCodeSessionAuthenticateRequest.verification_id` optional
    * Made `RadarSmsChallengeCodeSessionAuthenticateRequest.phone_number` optional
    * Added enum `CreateUserPasswordSaltPosition`
    * Added enum `UpdateUserPasswordSaltPosition`
    * Added `XOAuth` to `AuthenticateResponseAuthenticationMethod`
    * Added `XOAuth` to `UserIdentitiesGetItemProvider`
    * Added `GrokOAuth` to `AuthenticateResponseAuthenticationMethod`
    * Added `GrokOAuth` to `UserIdentitiesGetItemProvider`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `agent.registration.refreshed` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.refreshed` to `UpdateWebhookEndpointEvents`

  **Fixes**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Changed the type of `DataIntegration.credentials`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/authenticate`
    * Changed errors for endpoint `POST /user_management/users`
    * Changed errors for endpoint `PUT /user_management/users/{id}`

## [10.1.2](https://github.com/workos/workos-go/compare/v10.1.1...v10.1.2) (2026-08-10)


### Bug Fixes

* correct Actions helper wire format ([#595](https://github.com/workos/workos-go/issues/595)) ([e4ec3c1](https://github.com/workos/workos-go/commit/e4ec3c19c1f8da71dde29e4e51e739d0b591e058))

## [10.1.1](https://github.com/workos/workos-go/compare/v10.1.0...v10.1.1) (2026-08-03)


### Bug Fixes

* Detect revoked refresh token via invalid_grant regardless of status ([#589](https://github.com/workos/workos-go/issues/589)) ([b4fd3dd](https://github.com/workos/workos-go/commit/b4fd3dd07055dc272e923d3aaaed84fc13a45a01))

## [10.1.0](https://github.com/workos/workos-go/compare/v10.0.0...v10.1.0) (2026-07-28)

* [#590](https://github.com/workos/workos-go/pull/590) fix(generated): regenerate from spec

  **Features**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added `config` to `DataIntegrationsGetDataIntegrationAuthorizeUrlRequest`
    * Added `client_credentials` to `DataIntegrationAuthMethods`
    * Added `client_credentials` to `DataIntegrationsListResponseDataAuthMethods`
    * Added `client_credentials` to `DataIntegrationsListResponseDataConnectedAccountAuthMethod`
    * Added `config` to Pipes models
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * Added `client_credentials` to `ConnectedAccountAuthMethod`

  **Fixes**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed errors for endpoint `POST /user_management/invitations`
    * Changed errors for endpoint `POST /user_management/invitations/{id}/resend`
    * Changed errors for endpoint `POST /user_management/magic_auth`
    * Changed errors for endpoint `POST /user_management/authenticate`

* [#592](https://github.com/workos/workos-go/pull/592) fix(generated): regenerate from spec

  **Fixes**
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Removed `callback_endpoint` from `Connection`

## [10.0.0](https://github.com/workos/workos-go/compare/v9.6.0...v10.0.0) (2026-07-22)

### Bug Fixes

* Reject empty cookie password in session seal key derivation ([#587](https://github.com/workos/workos-go/issues/587)) ([6ef65c4](https://github.com/workos/workos-go/commit/6ef65c46fe2cba9890547475b98729719208677e))

* [#582](https://github.com/workos/workos-go/pull/582) fix(generated): regenerate from spec

  **Features**
  * **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    * Added `expired` to `AuditLogExportState`

* [#586](https://github.com/workos/workos-go/pull/586) feat(generated)!: regenerate from spec (6 changes)

  **Features**
  * **agents**:
    * Added model `ClaimViewResponse`
    * Added model `ClaimViewResponseOrganization`
    * Added model `AgentAdminLinkClaimAttemptToExternalUserRequest`
    * Added model `AgentAdminLinkClaimAttemptToExternalUserRequestUser`
    * Added enum `ClaimViewResponseStatus`
    * Added endpoint `PATCH /agents/claims/attempts`
    * Added model `AgentRegistration`
    * Added model `AgentCredentialValidation`
    * Added model `AgentRegistrationAgentIdentity`
    * Added model `AgentRegistrationClaim`
    * Added model `AgentAdminValidateCredentialRequest`
    * Added model `AgentRegistrationClaimClaimCompletion`
    * Added enum `AgentRegistrationStatus`
    * Added enum `AgentRegistrationKind`
    * Added enum `AgentAdminValidateCredentialRequestType`
    * Added service `Agents`
  * **[api_keys](https://workos.com/docs/reference/authkit/api-keys)**:
    * Added `agent_registration_id` to `ApiKeyValidationResponse`
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * Added enum `ApplicationsRegistrationTypes`
    * Added parameter `Applications.list.registration_types`
  * **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    * Added parameter `DirectoryUsers.list.idp_id`
    * Added parameter `DirectoryUsers.list.email`
  * **[organizations](https://workos.com/docs/reference/organization)**:
    * Added model `OrganizationAuthorizedConnectApplicationList`
    * Added model `OrganizationAuthorizedConnectApplicationListData`
    * Added model `OrganizationAuthorizedConnectApplicationListListMetadata`
    * Added service `OrganizationsAuthorizedApplications`
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added model `DataIntegrationInstallation`
    * Added `auth_methods` to `CreateDataIntegration`
    * Added `api_key` to `CreateDataIntegration`
    * Added `api_key` to `UpdateDataIntegration`
    * Added `auth_methods` to `DataIntegration`
    * Added `installation` to `DataIntegration`
    * Added enum `CreateDataIntegrationAuthMethods`
    * Added enum `DataIntegrationAuthMethods`
    * Added model `DataIntegrationCredentialsResponse`
    * Added model `DataIntegrationCredentialsResponseCredential`
    * Added model `DataIntegrationsUpsertApiKeyRequest`
    * Added model `DataIntegrationsVendCredentialsRequest`
    * Added enum `DataIntegrationCredentialsResponseError`
    * Added endpoint `PUT /data-integrations/{slug}/api-key`
    * Added endpoint `POST /data-integrations/{slug}/credentials`
  * **[sso](https://workos.com/docs/reference/sso)**:
    * Added parameter `SSO.authorize.prompt`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added `ssha256` to `CreateUserPasswordHashType`
    * Added `ssha256` to `UpdateUserPasswordHashType`
    * Added endpoint `GET /user_management/radar_challenges/{id}`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `agent.registration.revoked` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.revoked` to `UpdateWebhookEndpointEvents`
    * Added `agent.registration.deleted` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.deleted` to `UpdateWebhookEndpointEvents`
    * Added `radar.challenge_created` to `CreateWebhookEndpointEvents`
    * Added `radar.challenge_created` to `UpdateWebhookEndpointEvents`
    * Added `agent.registration.expired` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.expired` to `UpdateWebhookEndpointEvents`
  * **[widgets](https://workos.com/docs/reference/widgets)**:
    * Made `WidgetSessionToken.organization_id` optional

* [#588](https://github.com/workos/workos-go/pull/588) feat(generated)!: regenerate from spec (5 changes)

  **⚠️ Breaking**
  * **[admin_portal](https://workos.com/docs/reference/admin-portal)**:
    * SDK surface change: Symbol "IntentOptions" was removed
  * **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    * SDK surface change: Symbol "ConnectionOption" was removed
  * **[organization_domains](https://workos.com/docs/reference/domain-verification)**:
    * SDK surface change: Symbol "DomainVerificationIntentOptions" was removed
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * SDK surface change: Symbol "DataIntegrationCredentialsDto" was removed
  * **[sso](https://workos.com/docs/reference/sso)**:
    * SDK surface change: Symbol "SSOIntentOptions" was removed

## [9.6.0](https://github.com/workos/workos-go/compare/v9.5.0...v9.6.0) (2026-07-06)

* [#578](https://github.com/workos/workos-go/pull/578) fix(generated): regenerate from spec

  **Features**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `UserRoleAssignmentSource`
    * Added `source` to `UserRoleAssignment`
    * Added enum `UserRoleAssignmentSourceType`
    * Added parameter `UserManagementAuthentication.authorize.max_age`
    * Added endpoint `GET /user_management/cors_origins`
    * Added endpoint `GET /user_management/redirect_uris`

  **Fixes**
  * Restore mistakenly removed CreateMagicAuth logic from previous release

## [9.5.0](https://github.com/workos/workos-go/compare/v9.4.0...v9.5.0) (2026-07-02)

* [#572](https://github.com/workos/workos-go/pull/572) fix(generated): regenerate from spec

  **Features**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added model `DataIntegrationCredentialsResponse`
    * Added model `DataIntegrationCredentialsResponseCredential`
    * Added model `DataIntegrationsUpsertApiKeyRequest`
    * Added model `DataIntegrationsVendCredentialsRequest`
    * Added enum `DataIntegrationCredentialsResponseError`
    * Added endpoint `PUT /data-integrations/{slug}/api-key`
    * Added endpoint `POST /data-integrations/{slug}/credentials`

* [#574](https://github.com/workos/workos-go/pull/574) fix(generated): regenerate from spec

  **⚠️ Breaking**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Removed model `SessionReauthenticated`
    * Removed model `SessionReauthenticatedData`
    * Removed model `SessionReauthenticatedDataImpersonator`
    * Removed enum `SessionReauthenticatedDataAuthMethod`
    * Removed enum `SessionReauthenticatedDataStatus`

  **Features**
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `agent.registration.created` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.claim.attempt.created` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.claim.completed` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.credential.issued` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.organization.switched` to `CreateWebhookEndpointEvents`
    * Added `authentication.reauthentication_succeeded` to `CreateWebhookEndpointEvents`
    * Added `agent.registration.created` to `UpdateWebhookEndpointEvents`
    * Added `agent.registration.claim.attempt.created` to `UpdateWebhookEndpointEvents`
    * Added `agent.registration.claim.completed` to `UpdateWebhookEndpointEvents`
    * Added `agent.registration.credential.issued` to `UpdateWebhookEndpointEvents`
    * Added `agent.registration.organization.switched` to `UpdateWebhookEndpointEvents`
    * Added `authentication.reauthentication_succeeded` to `UpdateWebhookEndpointEvents`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `session.reauthenticated` to `CreateWebhookEndpointEvents`
    * Added `session.reauthenticated` to `UpdateWebhookEndpointEvents`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Added `pipes.connected_account.connection_failed` to `CreateWebhookEndpointEvents`
    * Added `pipes.connected_account.connection_failed` to `UpdateWebhookEndpointEvents`
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `UserRoleAssignmentSource`
    * Added `source` to `UserRoleAssignment`
    * Added enum `UserRoleAssignmentSourceType`
    * Added parameter `UserManagementAuthentication.authorize.max_age`
    * Added endpoint `GET /user_management/cors_origins`
    * Added endpoint `GET /user_management/redirect_uris`
  * **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    * Changed the format of `AuditLogExportCreation.range_start`
    * Changed the format of `AuditLogExportCreation.range_end`
  * **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    * Added `expired` to `AuditLogExportState`

  **Fixes**
  * **[admin_portal](https://workos.com/docs/reference/admin-portal)**:
    * Removed `intent_options` from `GenerateLink`
  * **[webhooks](https://workos.com/docs/reference/webhooks)**:
    * Removed `session.reauthenticated` from `CreateWebhookEndpointEvents`
    * Removed `session.reauthenticated` from `UpdateWebhookEndpointEvents`

* [#576](https://github.com/workos/workos-go/pull/576) feat(generated): regenerate from spec (1 change)

  **Features**
  * **[pipes](https://workos.com/docs/reference/pipes)**:
    * Added model `DataIntegrationCredentialsDto`
    * Added model `CustomProviderDefinition`
    * Added model `CreateDataIntegration`
    * Added model `UpdateCustomProviderDefinition`
    * Added model `UpdateDataIntegration`
    * Added model `DataIntegration`
    * Added model `DataIntegrationList`
    * Added model `DataIntegrationListListMetadata`
    * Added model `DataIntegrationCredential`
    * Added model `DataIntegrationCustomProvider`
    * Added enum `DataIntegrationCredentialsType`
    * Added enum `CustomProviderDefinitionAuthenticateVia`
    * Added enum `UpdateCustomProviderDefinitionAuthenticateVia`
    * Added enum `DataIntegrationState`
    * Added enum `DataIntegrationCredentialType`
    * Added enum `DataIntegrationCustomProviderAuthenticateVia`
    * Added endpoint `GET /data-integrations`
    * Added endpoint `POST /data-integrations`
    * Added endpoint `GET /data-integrations/{slug}`
    * Added endpoint `PUT /data-integrations/{slug}`
    * Added endpoint `DELETE /data-integrations/{slug}`
    * Added endpoint `POST /user_management/users/{user_id}/connected_accounts/{slug}`
    * Added endpoint `PUT /user_management/users/{user_id}/connected_accounts/{slug}`

* [#577](https://github.com/workos/workos-go/pull/577) feat(generated): regenerate from spec (2 changes)

  **Features**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Added model `SendRadarSmsChallenge`
    * Added model `SendRadarSmsChallengeResponse`
    * Added model `UrnWorkosOAuthGrantTypeRadarEmailChallengeCodeSessionAuthenticateRequest`
    * Added model `UrnWorkosOAuthGrantTypeRadarSmsChallengeCodeSessionAuthenticateRequest`
    * Added model `MagicAuthSendMagicAuthCodeAndReturnResponse`
    * Added model `UserCreateResponse`
    * Added `ip_address` to `CreateMagicCodeAndReturn`
    * Added `user_agent` to `CreateMagicCodeAndReturn`
    * Added `radar_auth_attempt_id` to `CreateMagicCodeAndReturn`
    * Added `signals_id` to `CreateMagicCodeAndReturn`
    * Added `ip_address` to `CreateUser`
    * Added `user_agent` to `CreateUser`
    * Added `signals_id` to `CreateUser`
    * Added `signals_id` to `AuthorizationCodeSessionAuthenticateRequest`
    * Added `signals_id` to `PasswordSessionAuthenticateRequest`
    * Added `radar_auth_attempt_id` to `PasswordSessionAuthenticateRequest`
    * Added `radar_auth_attempt_id` to `UrnWorkosOAuthGrantTypeMagicAuthCodeSessionAuthenticateRequest`
    * Added endpoint `POST /user_management/radar_challenges`
  * **[radar](https://workos.com/docs/reference/radar)**:
    * Added `signals_id` to `RadarStandaloneAssessRequest`

  **Fixes**
  * **[user_management](https://workos.com/docs/reference/authkit/user)**:
    * Changed request body for `UserManagementAuthentication.authenticate`
    * Changed response of `UserManagementUsers.create` from `User` to `UserCreateResponse`
    * Changed response of `UserManagementMagicAuth.sendMagicAuthCodeAndReturn` from `MagicAuth` to `MagicAuthSendMagicAuthCodeAndReturnResponse`

## [9.4.0](https://github.com/workos/workos-go/compare/v9.3.0...v9.4.0) (2026-06-30)

* [#569](https://github.com/workos/workos-go/pull/569) fix(generated): regenerate from spec

  **Fixes**
  * **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    * Added `roles` to organization membership models

## [9.3.0](https://github.com/workos/workos-go/compare/v9.2.0...v9.3.0) (2026-06-18)

- [#566](https://github.com/workos/workos-go/pull/566) feat(generated)!: regenerate from spec (11 changes)

  **⚠️ Breaking**
  - **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    - Changed response of `UserManagementOrganizationMembership.list` from `UserOrganizationMembership` to `UserOrganizationMembershipList`
  - **[pipes](https://workos.com/docs/reference/pipes)**:
    - SDK surface change: `PipeService.CreateDataIntegrationToken` was renamed to `PipeService.GetAccessToken`
  - **[user_management](https://workos.com/docs/reference/authkit/user)**:
    - Changed response of `UserManagementInvitations.list` from `UserInvite` to `UserInviteList`

  **Features**
  - **[authorization](https://workos.com/docs/reference/fga)**:
    - Added model `ReplaceGroupRoleAssignmentEntry`
    - Added model `ReplaceGroupRoleAssignments`
    - Added model `DeleteGroupRoleAssignmentsByCriteria`
    - Added endpoint `POST /authorization/groups/{group_id}/role_assignments`
    - Added endpoint `PUT /authorization/groups/{group_id}/role_assignments`
    - Added endpoint `DELETE /authorization/groups/{group_id}/role_assignments`
    - Added endpoint `GET /authorization/groups/{group_id}/role_assignments/{role_assignment_id}`
    - Added endpoint `DELETE /authorization/groups/{group_id}/role_assignments/{role_assignment_id}`
  - **[client](https://workos.com/docs/reference)**:
    - Added model `ClientApiToken`
    - Added model `ClientApiTokenResponse`
    - Added service `Client`
  - **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    - Added `auth_method` to `ConnectedAccount`
    - Added `api_key_last_4` to `ConnectedAccount`
    - Added enum `ConnectedAccountAuthMethod`
  - **[groups](https://workos.com/docs/reference/groups)**:
    - Added model `CreateGroupRoleAssignment`
    - Added model `GroupRoleAssignment`
    - Added model `GroupRoleAssignmentList`
    - Added model `GroupRoleAssignmentResource`
  - **[organization_membership](https://workos.com/docs/reference/authkit/organization-membership)**:
    - Added model `UserOrganizationMembershipList`
    - Added model `UserOrganizationMembershipListListMetadata`
  - **[pipes](https://workos.com/docs/reference/pipes)**:
    - Added model `DataIntegrationCredentials`
    - Added model `DataIntegrationConfigurationResponse`
    - Added model `DataIntegrationConfigurationListResponse`
    - Added model `ConfigureDataIntegrationBody`
    - Added `auth_methods` to `DataIntegrationsListResponseData`
    - Added `auth_method` to `DataIntegrationsListResponseDataConnectedAccount`
    - Added `api_key_last_4` to `DataIntegrationsListResponseDataConnectedAccount`
    - Added enum `DataIntegrationCredentialsCredentialsType`
    - Added enum `DataIntegrationsListResponseDataAuthMethods`
    - Added enum `DataIntegrationsListResponseDataConnectedAccountAuthMethod`
    - Added service `PipesProvider`
  - **[user_management](https://workos.com/docs/reference/authkit/user)**:
    - Added model `UserInviteList`
    - Added model `UserInviteListListMetadata`
    - Made `AuthorizationCodeSessionAuthenticateRequest.client_secret` optional
    - Made `RefreshTokenSessionAuthenticateRequest.client_secret` optional
  - **[widgets](https://workos.com/docs/reference/widgets)**:
    - Added `widgets:pipes:manage` to `WidgetSessionTokenScopes`

## [9.2.0](https://github.com/workos/workos-go/compare/v9.1.0...v9.2.0) (2026-06-17)

### Bug Fixes

* **renovate:** explicitly enable minor and patch updates ([#556](https://github.com/workos/workos-go/issues/556)) ([8f31158](https://github.com/workos/workos-go/commit/8f31158181395c86a5805988740444e73b8fcc92))

- [#563](https://github.com/workos/workos-go/pull/563) feat(generated): regenerate from spec (5 changes)

  **⚠️ Breaking**
  - **[api_keys](https://workos.com/docs/reference/authkit/api-keys)**:
    - Made `expires_at` required in API key models
  - **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    - Removed model `DsyncDeactivated`
    - Removed model `DsyncDeactivatedData`
    - Removed model `DsyncDeactivatedDataDomain`
    - Removed enum `DsyncDeactivatedDataType`
    - Removed enum `DsyncDeactivatedDataState`
  - **[radar](https://workos.com/docs/reference/radar)**:
    - Removed `domain_sign_up_rate_limit` from `RadarStandaloneResponseControl`
  - **[user_management](https://workos.com/docs/reference/authkit/user)**:
    - Removed `return_to` from `RevokeSession`

  **Features**
  - **[api_keys](https://workos.com/docs/reference/authkit/api-keys)**:
    - Added model `ExpireApiKey`
    - Added model `ApiKeyUpdated`
    - Added model `ApiKeyUpdatedData`
    - Added model `ApiKeyUpdatedDataOwner`
    - Added model `UserApiKeyUpdatedDataOwner`
    - Added model `ApiKeyUpdatedDataPreviousAttribute`
    - Added endpoint `POST /api_keys/{id}/expire`
  - **[audit_logs](https://workos.com/docs/reference/audit-logs)**:
    - Added `Snowflake` to `AuditLogConfigurationLogStreamType`
  - **[connect](https://workos.com/docs/reference/workos-connect/standalone)**:
    - Added `name` to `UserObject`
  - **[directory_sync](https://workos.com/docs/reference/directory-sync)**:
    - Added model `DsyncTokenCreated`
    - Added model `DsyncTokenCreatedData`
    - Added model `DsyncTokenRevoked`
    - Added model `DsyncTokenRevokedData`
  - **[user_management](https://workos.com/docs/reference/authkit/user)**:
    - Added `name` to user management models
  - **[webhooks](https://workos.com/docs/reference/webhooks)**:
    - Added `api_key.updated` to `CreateWebhookEndpointEvents`
    - Added `api_key.updated` to `UpdateWebhookEndpointEvents`

## [9.1.0](https://github.com/workos/workos-go/compare/v9.0.0...v9.1.0) (2026-05-27)

### Features

* add generated events constants package ([#560](https://github.com/workos/workos-go/issues/560)) ([4a57b0d](https://github.com/workos/workos-go/commit/4a57b0de2653001bd1c7abe7c8806626cada35e8))


### Bug Fixes

* v9 module path release workflow ([#559](https://github.com/workos/workos-go/issues/559)) ([b89d38d](https://github.com/workos/workos-go/commit/b89d38d5fe3959a23a6f348424582513ca4bccbc))

* [#554](https://github.com/workos/workos-go/pull/554) feat(generated)!: regenerate from spec (11 changes)

  **⚠️ Breaking**
  * **audit_logs:** Rename audit log model types (breaking)
    * Rename `AuditLogExportJSON` to `AuditLogExport`
    * Rename `AuditLogsRetentionJSON` to `AuditLogsRetention`
    * Rename `AuditLogActionJSON` to `AuditLogAction`
    * Rename `AuditLogExportJSONState` to `AuditLogExportState`
    * Update method signatures to use new type names
  * **authorization:** Remove `Search` parameter from `AuthorizationListResourcesParams`
  * **radar:** Remove device_fingerprint and bot_score parameters
    * Remove `DeviceFingerprint` field from `RadarCreateAttemptParams`
    * Remove `BotScore` field from `RadarCreateAttemptParams`
    * Remove enum values `CREDENTIAL_STUFFING` and `IP_SIGN_UP_RATE_LIMIT` from `RadarStandaloneResponseControl`
    * Remove and update enum values in `RadarStandaloneAssessRequestAction` (keep only `SignUp` and `SignIn` with updated values)
  * **user_management:** Refactor organization membership to dedicated service
    * Move organization membership operations from `UserManagementService` to new `OrganizationMembershipService`
    * Remove `ListOrganizationMemberships`, `CreateOrganizationMembership`, `GetOrganizationMembership`, `UpdateOrganizationMembership`, `DeleteOrganizationMembership`, `DeactivateOrganizationMembership`, `ReactivateOrganizationMembership` methods from user management
    * Remove role helper types (`UserManagementRole`, `UserManagementRoleSingle`, `UserManagementRoleMultiple`) from user management (now in organization_membership)
    * Add `ExpiresAt` field to `UserManagementCreateAPIKeyParams`
    * Remove `UserManagementOrganizationMembershipGroups()` client accessor (replaced by `OrganizationMembership()`)
    * Remove `UserManagementOrganizationMembershipGroupService` type and `ListOrganizationMembershipGroups` method
  * **vault:** Rewrite vault service with breaking API changes
    * Remove `KeyContext` struct (replaced by `map[string]string`)
    * Remove `DataKeyPair` struct (replaced by `CreateDataKeyResponse`)
    * Remove `DataKey` struct (replaced by `DecryptResponse`)
    * Remove hand-written types: `VaultObject`, `VaultObjectDigest`, `VaultObjectVersion`, `VaultListObjectsParams`, `VaultListObjectsResponse`, `VaultCreateObjectParams`, `VaultUpdateObjectParams`, `VaultDecryptDataKeyParams`
    * Rename methods: `ListObjects`→`ListKv`, `CreateObject`→`CreateKv`, `ReadObject`→`GetKv`, `ReadObjectByName`→`GetName`, `UpdateObject`→`UpdateKv`, `DeleteObject`→`DeleteKv`, `ListObjectVersions`→`ListKvVersions`, `DescribeObject`→`ListKvMetadata`, `DecryptDataKey`→`CreateDecrypt`
    * Change `LocalEncrypt` signature: second param from `DataKeyPair` to `CreateDataKeyResponse`
    * Change `LocalDecrypt` signature: second param from `DataKey` to `DecryptResponse`
    * Change `Encrypt` method: `KeyContext` param type to `map[string]string`
    * Change `VaultEncryptResult.KeyContext` field type from `KeyContext` to `map[string]string`

  **Features**
  * **api_keys:** Add expires_at field to API key models
    * Add optional `expires_at` field to `APIKeysCreateOrganizationAPIKeyParams`
    * Add optional `expires_at` field to `UserManagementCreateAPIKeyParams`
    * Add optional `expires_at` field to `APIKey`, `APIKeyCreatedData`, `APIKeyRevokedData`, `OrganizationAPIKey`, `OrganizationAPIKeyWithValue`, `UserAPIKey`, and `UserAPIKeyWithValue` models
  * **authorization:** Add filter parameters to role/resource assignment list
    * Add `ResourceID`, `ResourceExternalID`, `ResourceTypeSlug` parameters to `AuthorizationListRoleAssignmentsParams`
    * Add `RoleSlug` parameter to `AuthorizationListRoleAssignmentsForResourceByExternalIDParams` and `AuthorizationListRoleAssignmentsForResourceParams`
  * **organization_membership:** Add new organization membership service
    * Add new `OrganizationMembershipService` with methods: `List`, `Create`, `Get`, `Update`, `Delete`, `Deactivate`, `Reactivate`, `ListGroups`
    * Define `OrganizationMembershipRole` interface with single and multiple variants for flexible role assignment
    * Add corresponding parameter types for all service methods
  * **vault:** Add new generated vault methods
    * Add `CreateRekey` method for re-encrypting data keys under a new context
    * Add `ListKvMetadata` method for retrieving object metadata
    * Add object CRUD operations via generated service: `CreateKv`, `GetKv`, `GetName`, `UpdateKv`, `DeleteKv`, `ListKv`, `ListKvVersions`
  * **webhooks:** Rename webhook endpoint model type
    * Rename `WebhookEndpointJSON` to `WebhookEndpoint`
    * Rename `WebhookEndpointJSONStatus` to `WebhookEndpointStatus`
    * Update method signatures and return types accordingly
  * **pipes:** Add pipes connected account event models
    * Add `PipeConnectedAccount` model with state tracking
    * Add `PipesConnectedAccountConnected`, `PipesConnectedAccountDisconnected`, `PipesConnectedAccountReauthorizationNeeded` event models
    * Add `PipeConnectedAccountState` enum with `connected` and `needs_reauthorization` values
    * Add webhook event types for pipes integration events
  * **generated:** Add new vault-related model types
    * Add `Actor` model for audit log actor representation
    * Add vault encryption models: `CreateDataKeyResponse`, `DecryptResponse`, `DeleteObjectResponse`
    * Add vault object models: `Object`, `ObjectMetadata`, `ObjectSummary`, `ObjectVersion`, `ObjectWithoutValue`
    * Add vault request models: `CreateDataKeyRequest`, `DecryptRequest`, `RekeyRequest`, `CreateObjectRequest`, `UpdateObjectRequest`
    * Add error and metadata models: `Error`, `ListMetadata`, `VersionListResponse`

* **session:** `Session.Refresh` now returns a non-nil error alongside the result on authentication-level failures (`refresh_token_revoked`, `refresh_failed`). The `RefreshSessionResult.Err` field has been removed — use the second return value instead. Callers should check `result.Authenticated` (not `err == nil`) as the success signal.

  **Migration:** replace `result.Err` with the `err` return value from `Refresh`:

  ```go
  // Before (v8)
  result, _ := session.Refresh(ctx)
  if !result.Authenticated {
      if result.Err != nil {
          var apiErr *workos.APIError
          errors.As(result.Err, &apiErr)
      }
  }

  // After (v9)
  result, err := session.Refresh(ctx)
  if !result.Authenticated {
      if err != nil {
          var apiErr *workos.APIError
          errors.As(err, &apiErr)
      }
  }
  ```

## [9.0.0](https://github.com/workos/workos-go/compare/v8.0.1...v9.0.0) (2026-05-26)


### ⚠ BREAKING CHANGES

* return error from Session.Refresh on auth failures ([#549](https://github.com/workos/workos-go/issues/549))
* **audit_logs:** Rename audit log model types (breaking) ([#554](https://github.com/workos/workos-go/issues/554))
* **radar:** Remove device_fingerprint and bot_score parameters ([#554](https://github.com/workos/workos-go/issues/554))
* **user_management:** Refactor organization membership to dedicated service ([#554](https://github.com/workos/workos-go/issues/554))

### Features

* **api_keys:** Add expires_at field to API key models ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **audit_logs:** Rename audit log model types (breaking) ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **authorization:** Add filter parameters to role/resource assignment list ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **generated:** Add new vault-related model types ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **organization_membership:** Add new organization membership service ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **pipes:** Add pipes connected account event models ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **radar:** Remove device_fingerprint and bot_score parameters ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **user_management:** Refactor organization membership to dedicated service ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **vault:** Add new vault service for encryption key management ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))
* **webhooks:** Rename webhook endpoint model type ([#554](https://github.com/workos/workos-go/issues/554)) ([0add116](https://github.com/workos/workos-go/commit/0add1169ca3254c962d312700208b1972dfd380d))


### Bug Fixes

* return error from Session.Refresh on auth failures ([#549](https://github.com/workos/workos-go/issues/549)) ([239fc22](https://github.com/workos/workos-go/commit/239fc227c6bd0675f2b23b3ae2e883fcaddcb462))

## [8.0.1](https://github.com/workos/workos-go/compare/v8.0.0...v8.0.1) (2026-05-13)


### Bug Fixes

* add URL escaping, JWT exp, and refresh errors ([#548](https://github.com/workos/workos-go/issues/548)) ([d6ba223](https://github.com/workos/workos-go/commit/d6ba223172fdd60c13cdbfdd7cf6c4319b876599))

## [8.0.0](https://github.com/workos/workos-go/compare/v7.1.2...v8.0.0) (2026-05-06)


### ⚠ BREAKING CHANGES

* **authorization:** Change email field type in multiple models
* **user_management:** Add user API key management endpoints
* **user_management:** Change email field type in user management models
* **authorization:** Rename RoleAssignment to UserRoleAssignment

### Features

* add API documentation site generation ([#546](https://github.com/workos/workos-go/issues/546)) ([b9701ea](https://github.com/workos/workos-go/commit/b9701eaaa2f8cb3da002c63564e10860e0aee15f))
* **api_keys:** Add organization and user API key models ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **authorization:** Add pagination order enum and update enum handling ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **authorization:** Change email field type in multiple models ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **authorization:** Rename RoleAssignment to UserRoleAssignment ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **authorization:** Unify BYOK key provider enum ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **directory_sync:** Add name field to directory user models ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **user_management:** Add name field to Profile and SSO models ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **user_management:** Add user API key management endpoints ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **user_management:** Add user field to organization membership models ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **user_management:** Change email field type in user management models ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))


### Bug Fixes

* **events:** Add admin_portal source to EventContextActorSource ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))
* **events:** Add vault.byok_key.deleted event type ([1b8f1d6](https://github.com/workos/workos-go/commit/1b8f1d6d3aaaf907c3c823d712e0b48f8d8a2480))

## [7.1.2](https://github.com/workos/workos-go/compare/v7.1.1...v7.1.2) (2026-05-01)


### Bug Fixes

* set canonical User-Agent header format ([#542](https://github.com/workos/workos-go/issues/542)) ([01d535f](https://github.com/workos/workos-go/commit/01d535fe47a0200ece0fb9d7e45f4cf04c888c0e))

## [7.1.1](https://github.com/workos/workos-go/compare/v7.1.0...v7.1.1) (2026-04-30)


### Bug Fixes

* parse webhook/action signature timestamps as milliseconds ([#539](https://github.com/workos/workos-go/issues/539)) ([ed9b464](https://github.com/workos/workos-go/commit/ed9b464746db86d0b4cd32ea197b8dc7277d0b6b))

## [7.1.0](https://github.com/workos/workos-go/compare/v7.0.0...v7.1.0) (2026-04-28)


### Features

* **generated:** Add Groups API and organization membership groups support ([#537](https://github.com/workos/workos-go/issues/537)) ([e9b53ed](https://github.com/workos/workos-go/commit/e9b53ed4ed537c8036cfdc7766b0e882e648f5e0))

## [7.0.0](https://github.com/workos/workos-go/compare/v6.5.0...v7.0.0) (2026-04-22)


### ⚠ BREAKING CHANGES

* v7 rewrites the SDK around the root `workos` package and a shared `workos.Client`, removing all legacy `pkg/*` imports, package-level `SetAPIKey`/`Configure` helpers, and compatibility re-exports.
* Service access now goes through `client.Service()` accessors, many method signatures changed, and list endpoints now return auto-paginating iterators instead of `List*Response` wrappers with `ListMetadata`.
* AuthKit/SSO/logout URL helpers changed, webhook verification now uses `workos.NewWebhookVerifier(...)`, `pkg/workos_errors` was removed in favor of new root error types, and Vault models have several incompatible shape and field-name changes.

See the [v7 migration guide](https://github.com/workos/workos-go/blob/main/docs/V7_MIGRATION_GUIDE.md) for the full upgrade checklist and code examples.

## [6.5.0](https://github.com/workos/workos-go/compare/v6.4.0...v6.5.0) (2026-03-20)


### Features

* **user-management:** add DirectoryManaged to OrganizationMembership ([#508](https://github.com/workos/workos-go/issues/508)) ([e9206b1](https://github.com/workos/workos-go/commit/e9206b1e4dd3fb134125dc63d484065e9fce7574))


### Bug Fixes

* allow clearing organization domains by sending empty arrays ([#522](https://github.com/workos/workos-go/issues/522)) ([a315391](https://github.com/workos/workos-go/commit/a3153914e5586b1e2ab139ce184ef618156b2157))
* directorysync.UserGroup: add missing fields ([#480](https://github.com/workos/workos-go/issues/480)) ([ba37619](https://github.com/workos/workos-go/commit/ba37619a0b6469af175065901a30e410e1d24249))
* organizations delete has wrong url casing ([#479](https://github.com/workos/workos-go/issues/479)) ([5de4629](https://github.com/workos/workos-go/commit/5de46296e2f53cf1c0bc24c7788dc9409b45b726))
* update renovate rules ([#504](https://github.com/workos/workos-go/issues/504)) ([4158a58](https://github.com/workos/workos-go/commit/4158a588e9baee7779ea9ce3bf883508eb6018ea))
