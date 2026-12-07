# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

Sections, when present, appear in this order: `Added`, `Changed`, `Removed`,
`Fixed`, `Security`. Per our no-backward-compatibility policy
([CONTRIBUTING.md](CONTRIBUTING.md#2-versioning-and-breaking-changes)) there is no
`Deprecated` section: incompatible changes go straight to `Removed` and bump the version.

## [Unreleased]

<!-- New entries go here until the release commit moves them under a version. -->

## [0.7.1] - 2026-12-07

### Fixed

- `request_device_code` now refuses a provider-declared `interval` above 3600 s (with
  the existing `expires_in` limit of 86400 s) with `OIDC_005`, and the `slow_down`
  backoff is capped at the same 3600 s ceiling, matching the TypeScript and Rust SDKs.

## [0.7.0] - 2026-12-07

### Added

- `AuthClient.request_device_code(scopes, *, resource=None)` and
  `AuthClient.poll_device_token(authorization, *, cancel=None)` implement the OAuth 2.0
  Device Authorization Grant (RFC 8628) for public clients. The device code lives in a
  private weak registry (never in `repr`, JSON or errors). `DeviceAuthorization` exposes
  only the verification fields; polling follows the server
  interval, adds five seconds on `slow_down`, and stops on denial, expiry, cancellation
  or `expires_in`. New error `OIDC_005`.
- `ResourceSharingClient.delete_organization(organization_id)` deletes a team and every grant
  naming it. A platform administrator, a superadmin or the team owner may call it; companies
  remain an auth-service admin decision.

## [0.6.0] - 2026-11-30

### Added

- `ResourceSharingClient.list_teams(query=..., member=..., limit=..., offset=...)` lists the
  teams visible to the caller (public teams plus the caller's private teams) through
  `GET /api/user/organizations/discover`, with the new `Team` and `TeamsPage` models;
  `member=False` keeps only public teams the caller has not joined.
- `ResourceSharingClient.update_organization(organization_id, public=...)` changes a team's
  visibility and `join_public_team(organization_id)` joins a public team directly.

### Changed

- The `Organization` model now requires `team` and `public`; an auth-service answer without
  them is rejected.

## [0.5.0] - 2026-11-25

Aligns the resource-sharing clients with application-scoped resources in auth-service: an
application sees and uses the resources it owns or that were shared with it, never everything
a user owns. This breaks 0.4.0 callers of the machine API.

### Added

- **`permission` on grants, `"read"` or `"write"`** (closed set, type `ResourcePermission`).
  `create_grant(permission=...)` accepts it (`read` when absent, `write` covers `read`),
  `Grant.permission` is now typed, and `AccessibleResource.permission` carries the level the
  user holds. An unknown value raises `CFG_001` before any request.
- **`user.resources.update_grant(resource_id, grant_id, permission=...)`** changes the level of
  an active grant without revoking it (`RES_014` for a level the scheme does not support,
  `RES_015` for an inactive grant).
- **`user.resources.delete_grant(resource_id, grant_id)`** deletes a revoked or expired grant
  for good (`RES_020` for an active one).
- **`user.resources.share_with_application(resource_ids, application_slug=..., permission=None,
  expires_at=None)`** shares up to 100 resources with one application in a call and returns one
  `BulkShareResult` per resource.
- **`subject_type="application"`** on `create_grant`: `subject_id` is the application slug.
- **`authorize(permission=...)`** asks for a level (`read` by default); `Allowed` carries
  `permission`, `decision_id` and `expires_at`.
- **Webhook events `resource.grant.updated` and `resource.deleted`.** `ResourceEvent` is now a
  union of `ResourceGrantEvent` (with `grant.permission` and `grant.previous_permission`) and
  `ResourceDeletedEvent` (the resource only).

### Changed

- **`authorize` no longer takes `client_id`.** The application asking is the machine credential;
  pass the client the end user came through as the optional `actor_client_id`, which is
  recorded for audit and never decides anything.
- **`record_usage` takes `decision_id` and `started_at` instead of `subject_id` and
  `client_id`.** The decision returned by `authorize` names the person and the application, so a
  usage event can no longer claim either. `started_at` must fall within the decision's lifetime
  (`RES_016` otherwise).
- **`Allowed.owner_id` and `AccessibleResource.owner_id` are `None`** for an application that
  does not own the resource.
- **`list_accessible` is scoped to the calling application** on the machine and the user
  client: it returns what the application owns or was granted, not everything a user can reach.
- **`user.resources.delete()` deletes for good and returns the `Resource`** (it used to return
  `DeletedResource`, with a `removed` flag, after disabling). It raises `API_001` with
  `RES_019` while the relay still serves the model.
- **A user bearer token is confined to its client's application**: the self-service client sees
  that application's resources only.

### Removed

- `DeletedResource` and the `use` permission value.
- **`user.resources.get()` is removed; use `get_resource()`.** `list` is a Python builtin, so
  every SDK names its listings and lookups after their noun (`get_resource`, next to
  `list_owned` and `list_organizations`). The call and its `CFG_001` validation are unchanged.
  This breaks 0.4.0 callers.

### Fixed

- Documentation: the back-channel logout endpoint answers `200`, not `204`, when the
  logout token is accepted. The core API reference now lists `UserAi.resources` and the
  `resource_sharing` configuration option that enables it.

## [0.4.0] - 2026-11-21

Aligns the SDK with auth-service resource sharing (generic resource registry, grants,
validation, self-service sharing, webhooks, LiteLLM entitlements). The new calls need an
auth-service with `RESOURCE_SHARING_ENABLED`.

### Added

- **`user.resources`** (`auth_ai.ResourceSharingClient`): the signed-in user shares their own
  resources. `list_member_applications`, `list_organizations`, `list_owned`, `get`, `create`,
  `update`, `delete`, `request_validation`, `list_grants`, `create_grant`, `revoke_grant`,
  `list_accessible` and `get_catalogue`. Set `AuthClientConfig(resource_sharing=True)` to ask
  for the `resources:self:manage` scope and the auth-service audience at sign-in. A user grant
  accepts an e-mail (`subject_email`) resolved by auth-service among active members; an
  organisation grant requires the owner to belong to it. Inputs are validated before any
  request (`CFG_001`).
- **`verify_resource_event`** (`auth_ai.server`): verifies and parses the signed
  `X-Auth-Service-Signature` callback auth-service sends to an application's
  `resourceWebhookUrl` (`resource.grant.created`, `resource.grant.revoked`). The timestamp is
  bounded and the payload is typed (`ResourceEvent`, recipients and grant models).
- **`machine.resources.record_usage`** reports the usage a provider billed for a shared
  resource to auth-service (`POST /api/internal/gateway/usage`, scope
  `resources:usage:write`, granted to the platform's metering components only). It returns a
  `UsageReceipt` (`usage`, `replayed`): replaying an event is idempotent, a payload that
  conflicts with the stored event is refused (`RES_012`), and so is a caller with no access to
  the resource (`RES_011`).
- **`machine.resources`** (`auth_ai.server`, class `ResourcesApi`): `authorize` asks whether a
  user may use a resource (`resources:authorize`) and returns `Denied` or `Allowed`;
  `list_accessible` lists the validated resources a user may use; `validate` and `invalidate`
  let the validator bound to a resource scheme report the outcome of an ownership check or its
  loss (`resources:validate`).
- Guide [Resource sharing](docs-site/content/docs/3.guides/3.ai-and-billing/3.resource-sharing.md).

### Changed

- **`JsonHttp` supports `PUT`, `PATCH` and `DELETE`**, plus `request_empty` for a `204`
  answer. Existing methods are unchanged.
- **`GatewayClient.mcp_url(name)` refuses the name `v1`** (any case) with `CFG_001`.
- Gateway access is now decided by auth-service entitlements (ownership, grants, application
  membership) instead of plan teams and access groups.
- The machine scope defaults documented for a new confidential application now include
  `resources:validate`; `resources:authorize` is never a default.

## [0.3.0] - 2026-11-07

### Added

- **UserInfo enrichment**: `AuthClient.fetch_userinfo()` and `AuthClient.apply_userinfo()`.
  The login callback and the claim-renewal path now call the provider's `userinfo_endpoint`
  and fill claims the ID token omits (`email`, `email_verified` and the standard profile
  claims). The UserInfo `sub` is checked against the ID token; claims already present in the
  ID token are never replaced. UserInfo is now part of the sign-in and claim-renewal path: an
  unreachable or invalid endpoint raises `OIDC_003`, so check the provider's `userinfo_endpoint`
  before upgrading. A non-HTTPS endpoint is rejected at the UserInfo call, not during discovery,
  so other provider operations keep working.

### Changed

- Path-based issuer identifiers, including their required trailing slash, are now accepted and
  still compared verbatim with the discovery document and token `iss` claim. Token responses
  without the optional `expires_in` use a conservative five-minute local expiry. JWKS refreshes
  immediately on a previously unknown key, with a short cooldown to bound refresh requests.
- ID tokens and logout tokens are verified using the provider's selected signing algorithm.
  Back-channel logout success returns HTTP 200.

- **RP-initiated logout state**: `/auth/logout` now generates a `state`, sends it to the
  provider's `end_session_endpoint`, and the new `/auth/logout/callback` route accepts the
  provider's redirect even when the state is missing or different. The reference app registers
  `/auth/logout/callback` as its post-logout URI. Applications must register the same absolute
  post-logout redirect URI with the provider, or the callback will never be reached.
- `BackchannelLogoutHandler` and `AuthHandlers` accept an opt-in
  `allow_missing_typ` setting for known non-conforming providers. The default remains strict:
  a missing or incorrect logout-token `typ` is rejected.

## [0.2.0] - 2026-11-04

### Added

- **`build_http_client(*, timeout_seconds, transport=None, auth=None)`**: the HTTP client every
  SDK call uses. HTTP/2 is negotiated over TLS with HTTP/1.1 as the fallback, gzip and brotli
  responses are decoded (zstd where the runtime provides it, Python 3.14), and redirects are
  never followed. Exported from `auth_ai`.

### Changed

- The HTTP stack moved from `httpx` to `httpx2` (BSD-3-Clause), the transport of the `openai`
  3.x package that the gateway integration relies on. `httpx2[brotli,http2]` is a runtime
  dependency; `GatewayClient.create_http_client()` returns an `httpx2.AsyncClient`, which matches
  the `openai` 3.x annotation and needs no type ignore.
- `POST /logout` answers the provider's logout URL even without a local session, built without
  `id_token_hint`: the provider ends its single sign-on session for every application and asks
  the user to confirm. `logoutUrl` is `null` only when the provider advertises no end-session
  endpoint.

### Removed

- The `httpx` dependency. `AuthClient(http_client=...)`, `auth.http` and
  `GatewayClient.create_http_client()` take and return `httpx2` clients: an `httpx.AsyncClient`
  no longer type-checks as `http_client`. Build the client with `build_http_client()`.

## [0.1.0] - 2026-11-02

First release: the Python port of `@circle-rd/auth-ai` 0.1.1, with the same behaviours,
wire contract and error codes.

### Added

- **Core (`auth_ai`)**: `AuthClient` (discovery cache, PKCE login, callback with
  ID-token verification, refresh with RFC 8707 resource narrowing, logout URL, revoke,
  introspect, `client_credentials`), `GrantManager` (serialized refresh-token rotation,
  per-audience access tokens, pluggable `GrantStore` and `GrantLock`), typed claims with
  `has_role` / `has_permission` / `has_feature` / `get_feature`, the error registry
  (`CFG_`, `OIDC_`, `TOK_`, `API_`, `GW_`, `SES_`, `REQ_`, `SRV_`) with `to_public_json()`.
- **Wallet and gateway**: `WalletClient` (balance, statistics, per-session usage,
  transactions, top-up options and link; `int` micro-euros, `format_euros`),
  `GatewayClient` (origin-locked `httpx` client, OpenAI-compatible base URL, models,
  agents, MCP servers, MCP URLs, `post_json`, gateway error mapping),
  `AiClient.for_user()`, and the `gateway_url` option that adds the gateway and
  auth-service audiences and the `wallet:self:read` scope.
- **Server (`auth_ai.server`)**: Bearer-token verifier, back-channel logout handler with
  replay protection, RFC 9728 protected-resource metadata and `WWW-Authenticate`
  challenges, machine API (subscription, metered usage, invoices, consumption reporting).
- **Backend-for-frontend (`auth_ai.web`, `auth_ai.starlette`)**: `AuthHandlers`
  (`/login`, `/callback`, `/me`, `/logout`, `/backchannel-logout`, optional `/wallet`,
  `/wallet/stats`, `/models`), sealed one-shot login cookie (interoperable with the
  TypeScript SDK), hashed session ids, `SessionStore` contract, scheduled claims
  renewal; Starlette and FastAPI adapter with `install_auth`, `require_auth` and
  `load_session`.
- Example application (`examples/minimal`) with an end-to-end self-test, and the
  Docus documentation site.

### Security

- Every failed sign-in callback answers one generic `403 SES_005`; messages and details
  stay in the application's logs.
- `__Host-` cookies, same-origin redirect targets, refused cross-site logout, URLs built
  on the registered origin, client credentials form-urlencoded per RFC 6749 §2.3.1.
- JWTs signed with `EdDSA` are refused: RFC 9864 deprecates that algorithm name. The
  fully specified `Ed25519` and `Ed448` are accepted, next to the ES\*, RS\* and PS\*
  families (auth-service signs with ES256).
- A server-side failure (5xx answer) of the sign-in routes is reported to `on_error`.

[Unreleased]: https://github.com/circle-rd/auth-ai-py/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/circle-rd/auth-ai-py/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/circle-rd/auth-ai-py/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/circle-rd/auth-ai-py/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/circle-rd/auth-ai-py/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/circle-rd/auth-ai-py/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/circle-rd/auth-ai-py/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/circle-rd/auth-ai-py/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/circle-rd/auth-ai-py/releases/tag/v0.1.0
