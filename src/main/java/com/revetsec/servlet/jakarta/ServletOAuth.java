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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import com.revetsec.oidc.OidcClient;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.function.Predicate;

import static java.util.Objects.requireNonNull;

/** Raw OAuth callback and redirect transport for application-routed Servlet endpoints. Parsing
 * grants no identity; core completes the browser-bound authorization transaction.
 * @since 1.0.0
 */
@ThreadSafe
public final class ServletOAuth {
    private static final int MAXIMUM_LOGOUT_BODY_BYTES = 65_536;
    private static final int MAXIMUM_CALLBACK_BODY_BYTES = 32_768;

    private ServletOAuth() { }

    /** Parses the original GET query or bounded POST form without Servlet parameter decoding.
     * Other methods, including HEAD, return Rejected without reading query, headers or body.
     * The application selects the HTTP response (for example, a route-level 405) and must not
     * load or consume pending login state for that rejection.
     * @param request application-routed callback request
     * @return parsed, rejected or oversized callback outcome
     * @throws IOException if the Servlet input stream fails
     * @since 1.0.0
     */
    @CheckReturnValue
    public static @NonNull ServletOAuthCallbackResult authorizationResponseResultFor(@NonNull HttpServletRequest request)
            throws IOException {
        requireNonNull(request);
        String method = request.getMethod();
        if ("GET".equals(method)) {
            String query = request.getQueryString();
            return ServletOAuthCallbackResult.fromParseResult(AuthorizationResponse.fromQueryStringResult(query == null ? "" : query));
        }
        if (!"POST".equals(method))
            return ServletOAuthCallbackResult.fromRejected();
        byte[] body = request.getInputStream().readNBytes(MAXIMUM_CALLBACK_BODY_BYTES + 1);
        if (body.length > MAXIMUM_CALLBACK_BODY_BYTES) return ServletOAuthCallbackResult.fromTooLarge();
        List<String> contentTypes = new ArrayList<>(2);
        Enumeration<String> values = request.getHeaders("Content-Type");
        if (values != null) while (values.hasMoreElements() && contentTypes.size() < 2)
            contentTypes.add(requireNonNull(values.nextElement()));
        return ServletOAuthCallbackResult.fromParseResult(
                AuthorizationResponse.fromFormBodyResult(body, List.copyOf(contentTypes), request.getQueryString()));
    }

    /**
     * Reads a bounded POST from the configured relying party's back-channel logout endpoint.
     * Only a verified token is offered to the application's synchronous session termination
     * callback. Return true after all matching sessions have been ended, including when none
     * match. False or a runtime exception from that callback produces HTTP 400. Configure
     * connector timeouts and invoke this helper before Servlet parameter decoding.
     * @param client the relying party client for this configured endpoint
     * @param request the routed request
     * @param response the application-owned response
     * @param endSessions application session termination for this client
     * @since 1.1.0
     */
    public static void writeBackChannelLogoutResponse(@NonNull OidcClient client,
            @NonNull HttpServletRequest request, @NonNull HttpServletResponse response,
            @NonNull Predicate<OidcBackChannelLogoutResult.@NonNull Verified> endSessions) {
        requireNonNull(client);
        requireNonNull(request);
        requireNonNull(response);
        requireNonNull(endSessions);
        response.setHeader("Cache-Control", "no-store");
        response.setContentLength(0);
        if (!"POST".equals(request.getMethod())) {
            response.setHeader("Allow", "POST");
            response.setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        long declaredLength = request.getContentLengthLong();
        if (declaredLength > MAXIMUM_LOGOUT_BODY_BYTES) return;

        List<String> contentTypes = new ArrayList<>(2);
        Enumeration<String> values = request.getHeaders("Content-Type");
        if (values != null) while (values.hasMoreElements() && contentTypes.size() < 2)
            contentTypes.add(requireNonNull(values.nextElement()));
        byte[] body;
        try {
            body = request.getInputStream().readNBytes(MAXIMUM_LOGOUT_BODY_BYTES + 1);
        } catch (IOException unreadable) {
            if (unreadable instanceof InterruptedIOException && !(unreadable instanceof SocketTimeoutException))
                Thread.currentThread().interrupt();
            return;
        }
        if (body.length > MAXIMUM_LOGOUT_BODY_BYTES || (declaredLength >= 0 && body.length != declaredLength)) return;
        var result = client.verifyBackChannelLogoutResult(contentTypes, body);
        if (result instanceof OidcBackChannelLogoutResult.Verified verified) {
            boolean completed;
            try {
                completed = endSessions.test(verified);
            } catch (RuntimeException unavailable) {
                return;
            }
            if (completed) response.setStatus(HttpServletResponse.SC_OK);
        }
    }

    /** Writes an application-approved absolute HTTP(S) redirect without Servlet URL rewriting.
     * The application sets any browser-bound pending cookie before writing the response.
     * @param response application-owned response
     * @param location trusted redirect destination
     * @since 1.0.0
     */
    public static void writeRedirect(@NonNull HttpServletResponse response, @NonNull URI location) {
        requireNonNull(response);
        String value = redirectLocation(requireNonNull(location));
        response.setStatus(HttpServletResponse.SC_FOUND);
        response.setHeader("Location", value);
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("Referrer-Policy", "no-referrer");
    }

    static @NonNull String redirectLocation(@NonNull URI location) {
        String scheme = location.getScheme();
        if (!location.isAbsolute() || location.isOpaque() || location.getHost() == null
                || location.getHost().isEmpty() || location.getRawUserInfo() != null
                || location.getPort() < -1 || location.getPort() > 65_535
                || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme)))
            throw unsafeRedirect();
        String value = location.toASCIIString();
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (character <= 0x20 || character >= 0x7f) throw unsafeRedirect();
            if (character == '%' && index + 2 < value.length()) {
                int high = Character.digit(value.charAt(index + 1), 16);
                int low = Character.digit(value.charAt(index + 2), 16);
                int decoded = high * 16 + low;
                if (high >= 0 && low >= 0 && (decoded < 0x20 || decoded == 0x7f))
                    throw unsafeRedirect();
            }
        }
        return value;
    }

    private static @NonNull IllegalArgumentException unsafeRedirect() {
        return new IllegalArgumentException("OAuth redirect requires a safe absolute HTTP(S) URI without userinfo");
    }
}
