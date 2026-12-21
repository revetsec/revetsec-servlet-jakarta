# revetsec-servlet-jakarta

Revetsec helpers for applications on the `jakarta.servlet` API.

Version 1.2.0 requires Revetsec core 1.2.0 or later, Jakarta Servlet 6.1 and Java 17.0.3 or newer. Before upgrading, review the [core migration notes](https://github.com/revetsec/revetsec/blob/main/CHANGELOG.md#migration-notes).

See the [Javadoc](https://jakarta.javadoc.revetsec.com) for the API reference.

### What Is It?

[Revetsec](https://github.com/revetsec/revetsec) is a zero-dependency Java library for OAuth 2.0 clients and resource servers, OpenID Connect relying parties, JOSE, SAML 2.0 service providers (SPs) and SCIM 2.0 servers. Its core has no framework dependency: it parses raw query strings, form bodies and header values.

This adapter connects Revetsec core to the Servlet API. Its helpers pass an `HttpServletRequest` to Revetsec core as raw input, and write Revetsec results to an `HttpServletResponse`. They apply bounded transport checks for method, media type, body size and redirect shape; core makes protocol and credential validation decisions.

This adapter is for the `jakarta.servlet` API. For the legacy `javax.servlet` API, use [revetsec-servlet-javax](https://github.com/revetsec/revetsec-servlet-javax). The two adapters are maintained as twins, with the same class names in different packages.

The helpers are static classes:

- `ServletOAuth`: the authorization response of an OAuth or OpenID Connect callback, from a GET query or a POST form, controlled rejection of other methods (including HEAD), and redirect responses
- `ServletBearer`: a request's bearer token, for resource servers
- `ServletDpop`: a request's DPoP-bound access token and its proof, checked by core, for resource servers
- `ServletOAuthAuthorizationServer`: bounded raw issuer authorization, token, revocation and introspection input, controlled core rejection at the header-name cutoff, and exact core-prepared response writing
- `ServletSaml`: bounded original-body, Content-Type and raw-query SAML parsing, plus exact HTTPS redirect and prepared authentication/logout POST-form responses
- `ServletScim`: a SCIM request's query, body and precondition headers, and the response for a SCIM result
- `ServletWebAuthn` and `ServletWebAuthnBodyResult`: bounded original JSON ceremony bodies and prepared browser request output
- `ServletBrowserRequestOrigins`: method plus all exposed `Sec-Fetch-Site`/`Origin` occurrences for core's browser request-origin policy

`ServletBrowserRequestOrigins.browserRequestOriginResultFor(policy, request)` installs no filter and changes no
state. Use it on browser-facing mutation routes alongside trusted host routing, current session/action or synchronizer
tokens, and application authorization. The core policy is request-origin admission, not a complete CSRF defense.

### DPoP-bound access tokens (1.2.0)

`ServletDpop.accessTokenResultFor(validator, request)` checks an `Authorization: DPoP` credential and its `DPoP` proof
with core's `DpopAccessTokenValidator`. It needs Revetsec core 1.2.0 or later. The helper passes the method, the undecoded
request URI and both headers, duplicates included. It never uses the request's host, scheme or forwarding headers: set
the API's public address with the validator's `publicBaseUri`. Call it once for each request and before any Servlet
forward. The [recipe](docs/resource-server.md#dpop-bound-tokens) shows a complete check, and the
[guide](https://www.revetsec.com/docs/protect-an-api#accept-dpop-bound-tokens) covers the replay cache, proxies and browser clients.

### Provider-initiated OIDC logout (1.1.0)

On the configured server-to-server logout route, use `ServletOAuth.writeBackChannelLogoutResponse(client, request, response, sessions::endMatching)`.
Supply the OIDC client associated with this endpoint. At sign-in, record the verified issuer,
subject and optional provider session ID alongside the local session and client registration.
The callback receives verified selectors. Match the issuer and every supplied selector in this
client's session index. End all matching sessions and arrange revocation of their stored refresh
tokens without `offline_access`. Return true after this work succeeds, including when no sessions
match. A failed callback returns HTTP 400. The [session matching example](https://github.com/revetsec/revetsec/blob/main/docs/oidc-logout.md#receive-a-provider-initiated-logout)
shows the transaction and the scope of each selector.

### Installation

The 1.2.0 adapter requires Revetsec core 1.2.0 or later. JDK 17 or newer is required, with a minimum runtime of Java 17.0.3. ML-DSA signing and verification need a Java runtime that provides ML-DSA; see the core [post-quantum guide](https://github.com/revetsec/revetsec/blob/main/docs/post-quantum.md).

Revetsec core and the Servlet API are `provided` dependencies of this adapter, so your application declares all three coordinates below. The adapter is compiled against `jakarta.servlet-api` 6.1.0 (Servlet 6.1). At runtime the Servlet API comes from your servlet container, so declare it `provided` (Maven) or `compileOnly` (Gradle).

See [available adapter versions on Maven Central](https://central.sonatype.com/artifact/com.revetsec/revetsec-servlet-jakarta/versions).

#### Maven

```xml
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec-servlet-jakarta</artifactId>
  <version>1.2.0</version>
</dependency>
<dependency>
  <groupId>com.revetsec</groupId>
  <artifactId>revetsec</artifactId>
  <version>1.2.0</version>
</dependency>
<dependency>
  <groupId>jakarta.servlet</groupId>
  <artifactId>jakarta.servlet-api</artifactId>
  <version>6.1.0</version>
  <scope>provided</scope>
</dependency>
```

#### Gradle

```groovy
repositories {
  mavenCentral()
}

dependencies {
  implementation 'com.revetsec:revetsec-servlet-jakarta:1.2.0'
  implementation 'com.revetsec:revetsec:1.2.0'
  compileOnly 'jakarta.servlet:jakarta.servlet-api:6.1.0'
}
```

### Standalone JWKS

Standalone public-key publication without an OAuth authorization server is available through `ServletJwks`; see the [JWKS usage guide](docs/jwks.md) for RS384, certificate chains and other supported algorithms.

### Shared authoritative-store integration

Use matching core and adapter versions for store-backed workflows. Implement
core's store and recovery contracts in your application, including authoritative
time, atomic transitions and recovery admission. Adapters translate HTTP input
and prepared responses; they do not provide durable storage or a recovery controller.

Handle an uncertain write separately from a confirmed transition whose output
cannot be released. Both outcomes withhold credentials and authentication proof;
neither permits replaying the operation to recover lost output. See the
[shared-store contracts](https://github.com/revetsec/revetsec/blob/main/docs/shared-clock-stores.md)
for result handling and coordinated recovery.

### Status

The SAML helpers pass the original body, Content-Type occurrences and raw
Redirect query to core and write prepared redirects or forms. The application
selects identity providers (IdPs), sessions, cookies and CSP. SCIM helpers
preserve raw queries and body bytes and write prepared responses.

See the [workflow recipes](docs/workflows.md) for routes and PostgreSQL storage
wiring, and the [SAML](docs/saml.md) and [SCIM](docs/scim.md) guides for protocol
integration. The [TOTP cookbook](docs/totp.md) calls core directly from
application-owned Servlet routes.

Revetsec has not been independently audited. That includes this adapter.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

### Development Verification

This adapter builds against Revetsec core from source. With `JAVA_HOME` pointing at JDK 17 or newer, and the core repository checked out next to this one:

```shell
$ mvn -B -ntp -f ../revetsec/pom.xml -DskipTests -Dmaven.javadoc.skip=true install
$ mvn -B -ntp -Dmaven.javadoc.skip=true verify
$ python3 scripts/verify-core-drift.py --core-directory ../revetsec
```

[CONTRIBUTING.md](CONTRIBUTING.md) lists every check that CI runs, and explains how CI pins the core commit it builds against.

### License

[Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0)
