# Changelog

All notable changes to revetsec-servlet-jakarta are recorded in this file.

Each release gets a `## X.Y.Z (YYYY-MM-DD)` heading with Added, Changed, Fixed, Security and Migration Notes sections as needed. A security fix names its GHSA or CVE ID. Each release also states the minimum Revetsec core version and the Servlet API version it requires.

## 1.2.0 (2026-12-21)

Requires Revetsec core 1.2.0, Jakarta Servlet API 6.1.0 and Java 17 or newer.

### Added

- `ServletDpop` checks a request's DPoP-bound access token and its proof with core's `DpopAccessTokenValidator`. It passes the undecoded request URI and every header occurrence, and uses no host or forwarding header. The [resource-server guide](docs/resource-server.md#dpop-bound-tokens) has a complete example.

### Changed

- The passkey guide covers security keys as a second factor and the additional factor that a passkey without user verification needs. The passkey recipe does not sign in a passkey whose user verification is not established.
- The logout guide describes the sealed pending cookie, the CSRF form field and the `form-action` origins.

### Fixed

- The OIDC and SAML recipes let a new sign-in replace one that the user left unfinished. They answer 409 only while a callback for that attempt is being processed, or when the session has ended or is already signed in.
- The OIDC, SAML, resource-server and SCIM directory recipes use the library's default clock skew, and their own time checks allow the same difference.

## 1.1.0 (2026-11-30)

Requires Revetsec core 1.1.0, Jakarta Servlet API 6.1.0 and Java 17 or newer.

### Added

- Added a transport helper for provider-initiated OIDC back-channel logout. The receiver confirms success after the application finishes terminating matching sessions.
- The [JWKS publication guide](docs/jwks.md) covers ML-DSA public keys, which need Revetsec core 1.1.0. Publishing one needs no ML-DSA support in the Java runtime.

## 1.0.0 (2026-11-16)

First release. Requires Revetsec core 1.0.0, Jakarta Servlet API 6.1.0 and Java 17 or newer.

### Added

- OAuth client transport through `ServletOAuth`: raw browser callbacks become a `ServletOAuthCallbackResult`, and core-prepared redirects are written unchanged. A successful parse grants no identity until core completes the browser-bound transaction.
- Resource-server bearer extraction through `ServletBearer`.
- Issuer transport through `ServletOAuthAuthorizationServer` for application-routed issuer endpoints and exact core-prepared responses.
- SAML service provider (SP) transport through `ServletSaml`, including HTTP-POST Single Logout.
- SCIM transport through `ServletScim`, with raw query, projection and conditional helpers, bounded lazy original headers, provider-capped raw body reads (`ServletScimBodyResult`) and exact prepared response writing. Explicit overflow and unavailable I/O results expose no partial body.
- WebAuthn ceremony transport through `ServletWebAuthn`, with bounded body reads (`ServletWebAuthnBodyResult`).
- Public JSON Web Key Set publication through `ServletJwks`.
- Browser request-origin extraction through `ServletBrowserRequestOrigins`, which passes every raw `Sec-Fetch-Site` and `Origin` occurrence to core's `BrowserRequestOriginPolicy`.
- Compiled cookbook recipes in `docs/`, and a runner that exercises the SCIM recipe on a pinned real Tomcat for User and Group CRUD, PATCH, membership and transport.
