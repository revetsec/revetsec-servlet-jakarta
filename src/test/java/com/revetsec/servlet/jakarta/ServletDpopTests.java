/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.revetsec.servlet.jakarta;

import com.revetsec.jose.Jwks;
import com.revetsec.jose.JwksParseResult;
import com.revetsec.jose.JwsAlgorithm;
import com.revetsec.jose.StaticJwksSource;
import com.revetsec.oauth.AccessTokenValidationException;
import com.revetsec.oauth.BearerTokenResult;
import com.revetsec.oauth.DpopAccessTokenResult;
import com.revetsec.oauth.DpopAccessTokenValidator;
import com.revetsec.oauth.DpopChallenge;
import com.revetsec.oauth.InMemoryDpopReplayCache;
import com.revetsec.oauth.JwtAccessTokenValidator;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Raw DPoP request transport; core's own tests cover the proof checks. */
final class ServletDpopTests {
    private static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
    private static final String PATH = "/reports/%7Eann%2F1";

    @Test void methodRawPathAndBothHeadersReachCore() throws Exception {
        var fixture = new Fixture();
        var request = request("GET", PATH, Map.of("Authorization", List.of("DPoP " + fixture.token),
                "DPoP", List.of(fixture.proof("GET", "https://api.example.com" + PATH))));
        var accepted = assertInstanceOf(DpopAccessTokenResult.Succeeded.class, ServletDpop.accessTokenResultFor(fixture.validator, request));
        assertEquals("ann", accepted.getAccessToken().getSubject().orElseThrow());
        assertRejected(AccessTokenValidationException.Reason.PROOF_REPLAYED, fixture, request);
        // The decoded path is another resource.
        assertRejected(AccessTokenValidationException.Reason.PROOF_URI_MISMATCH, fixture, request("GET", PATH,
                Map.of("Authorization", List.of("DPoP " + fixture.token),
                        "DPoP", List.of(fixture.proof("GET", "https://api.example.com/reports/~ann/1")))));
        assertRejected(AccessTokenValidationException.Reason.PROOF_METHOD_MISMATCH, fixture, request("DELETE", PATH,
                Map.of("Authorization", List.of("DPoP " + fixture.token),
                        "DPoP", List.of(fixture.proof("GET", "https://api.example.com" + PATH)))));
    }

    @Test void duplicateHeadersAreRefused() throws Exception {
        var fixture = new Fixture();
        String credential = "DPoP " + fixture.token, proof = fixture.proof("GET", "https://api.example.com" + PATH);
        assertRejected(AccessTokenValidationException.Reason.PROOF_MALFORMED, fixture, request("GET", PATH,
                Map.of("Authorization", List.of(credential), "DPoP", List.of(proof, proof))));
        assertRejected(AccessTokenValidationException.Reason.MALFORMED_REQUEST, fixture, request("GET", PATH,
                Map.of("Authorization", List.of(credential, "Bearer other"), "DPoP", List.of(proof))));
        assertInstanceOf(DpopAccessTokenResult.Succeeded.class, ServletDpop.accessTokenResultFor(fixture.validator, request("GET", PATH,
                Map.of("Authorization", List.of(credential), "DPoP", List.of(proof)))), "a refused request uses up no proof");
    }

    @Test void hostAndForwardingHeadersChangeNothing() throws Exception {
        var fixture = new Fixture();
        for (String host : List.of("api.example.com", "evil.example")) {
            var request = request("GET", PATH, Map.of("Authorization", List.of("DPoP " + fixture.token),
                    "DPoP", List.of(fixture.proof("GET", "https://" + host + PATH)),
                    "Host", List.of("evil.example"), "Forwarded", List.of("host=evil.example;proto=https"),
                    "X-Forwarded-Host", List.of("evil.example"), "X-Forwarded-Proto", List.of("https"),
                    "X-Forwarded-Prefix", List.of("/evil")));
            if (host.equals("evil.example")) assertRejected(AccessTokenValidationException.Reason.PROOF_URI_MISMATCH, fixture, request);
            else assertInstanceOf(DpopAccessTokenResult.Succeeded.class, ServletDpop.accessTokenResultFor(fixture.validator, request));
        }
    }

    @Test void dpopOnlyApiAnswersAnythingElseWithADpopChallenge() throws Exception {
        var fixture = new Fixture();
        for (Map<String, List<String>> headers : List.of(Map.<String, List<String>>of(), Map.of("Authorization", List.of("Bearer " + fixture.token)))) {
            assertInstanceOf(DpopAccessTokenResult.NotPresented.class,
                    ServletDpop.accessTokenResultFor(fixture.validator, request("GET", PATH, headers)));
            assertEquals("DPoP algs=\"ES256\"", DpopChallenge.withAlgorithms(fixture.validator.getAllowedAlgorithms()).build().getHeaderValue());
        }
        // The bearer helper never reads a DPoP credential.
        assertInstanceOf(BearerTokenResult.Malformed.class, ServletBearer.bearerTokenResultFor(request("GET", PATH,
                Map.of("Authorization", List.of("DPoP " + fixture.token)))));
    }

    @SuppressWarnings("NullAway") // Deliberately missing values.
    @Test void missingArgumentsAndHeadersFail() throws Exception {
        var fixture = new Fixture();
        assertThrows(NullPointerException.class, () -> ServletDpop.accessTokenResultFor(null, request("GET", PATH, Map.of())));
        assertThrows(NullPointerException.class, () -> ServletDpop.accessTokenResultFor(fixture.validator, null));
        var unavailable = (HttpServletRequest) Proxy.newProxyInstance(HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (proxy, called, arguments) -> switch (called.getName()) {
                    case "getMethod" -> "GET";
                    case "getRequestURI" -> PATH;
                    case "getHeaders" -> null;
                    default -> throw new UnsupportedOperationException(called.getName());
                });
        assertThrows(IllegalStateException.class, () -> ServletDpop.accessTokenResultFor(fixture.validator, unavailable));
    }

    private static void assertRejected(AccessTokenValidationException.@NonNull Reason reason, @NonNull Fixture fixture,
            @NonNull HttpServletRequest request) {
        assertEquals(reason, assertInstanceOf(DpopAccessTokenResult.Rejected.class,
                ServletDpop.accessTokenResultFor(fixture.validator, request)).getReason());
    }

    /** Anything but the method, the raw path and the headers throws, so no decoded or host-derived value can be used. */
    private static @NonNull HttpServletRequest request(@NonNull String method, @NonNull String requestUri,
            @NonNull Map<@NonNull String, @NonNull List<@NonNull String>> headers) {
        return (HttpServletRequest) Proxy.newProxyInstance(HttpServletRequest.class.getClassLoader(),
                new Class<?>[]{HttpServletRequest.class}, (proxy, called, arguments) -> switch (called.getName()) {
                    case "getMethod" -> method;
                    case "getRequestURI" -> requestUri;
                    case "getHeaders" -> Collections.enumeration(headers.getOrDefault((String) arguments[0], List.of()));
                    default -> throw new UnsupportedOperationException(called.getName());
                });
    }

    /** One client key, which also signs the access token, and a validator for it. */
    private static final class Fixture {
        final @NonNull KeyPair keys;
        final @NonNull String jwk;
        final @NonNull String token;
        final @NonNull DpopAccessTokenValidator validator;
        private int proofs;

        Fixture() throws GeneralSecurityException {
            var generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            keys = generator.generateKeyPair();
            var point = ((ECPublicKey) keys.getPublic()).getW();
            jwk = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + coordinate(point.getAffineX()) + "\",\"y\":\"" + coordinate(point.getAffineY()) + "\"}";
            long now = NOW.getEpochSecond();
            token = sign("{\"typ\":\"at+jwt\",\"alg\":\"ES256\"}", "{\"iss\":\"https://login.example.com\",\"aud\":\"https://api.example.com\","
                    + "\"sub\":\"ann\",\"client_id\":\"app\",\"jti\":\"1\",\"iat\":" + now + ",\"exp\":" + (now + 300)
                    + ",\"cnf\":{\"jkt\":\"" + hash(jwk) + "\"}}");
            var signingKeys = assertInstanceOf(JwksParseResult.Succeeded.class, Jwks.fromJsonResult("{\"keys\":[" + jwk + "]}")).getJwks();
            var accessTokens = JwtAccessTokenValidator.withIssuer("https://login.example.com").expectedAudiences(Set.of("https://api.example.com"))
                    .allowedAlgorithms(Set.of(JwsAlgorithm.ES256)).jwksSource(StaticJwksSource.fromJwks(signingKeys))
                    .clock(Clock.fixed(NOW, ZoneOffset.UTC)).build();
            validator = DpopAccessTokenValidator.withAccessTokenValidator(accessTokens).publicBaseUri(URI.create("https://api.example.com"))
                    .replayCache(InMemoryDpopReplayCache.fromDefaults()).build();
        }

        @NonNull String proof(@NonNull String method, @NonNull String uri) throws GeneralSecurityException {
            return sign("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + jwk + "}", "{\"jti\":\"proof-" + ++proofs + "\",\"htm\":\"" + method
                    + "\",\"htu\":\"" + uri + "\",\"iat\":" + NOW.getEpochSecond() + ",\"ath\":\"" + hash(token) + "\"}");
        }

        private @NonNull String sign(@NonNull String header, @NonNull String claims) throws GeneralSecurityException {
            String input = encode(header.getBytes(StandardCharsets.UTF_8)) + "." + encode(claims.getBytes(StandardCharsets.UTF_8));
            var signature = Signature.getInstance("SHA256withECDSAinP1363Format");
            signature.initSign(keys.getPrivate());
            signature.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + encode(signature.sign());
        }

        private static @NonNull String hash(@NonNull String text) throws GeneralSecurityException {
            return encode(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.US_ASCII)));
        }

        private static @NonNull String coordinate(@NonNull BigInteger value) {
            byte[] bytes = value.toByteArray(), fixed = new byte[32];
            int length = Math.min(bytes.length, fixed.length);
            System.arraycopy(bytes, bytes.length - length, fixed, fixed.length - length, length);
            return encode(fixed);
        }

        private static @NonNull String encode(byte @NonNull [] bytes) {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        }
    }
}
