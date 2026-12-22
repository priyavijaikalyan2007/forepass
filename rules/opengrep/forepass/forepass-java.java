// SPDX-FileCopyrightText: 2026 Priya Vijai Kalyan <priyavijai.kalyan2007@proton.me>
// SPDX-FileCopyrightText: 2026 Outcrop Inc
// SPDX-License-Identifier: GPL-3.0-or-later
// Repository: forepass
// File GUID: 29db01e4-cfea-4646-b7ef-bcc562853294
// Created: 2026

// COMPONENT: ForePassOpengrepJavaRuleTests
// PURPOSE: The planted cases and safe cases of forepass-java.yaml, for `opengrep test`. Each "ruleid" line must give
//   a finding of that rule, and each "ok" line must give none.
// RELATES: [[ForePassOpengrepJavaRules]]

package org.example.service;

import com.auth0.jwt.JWT;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.ClientBuilder;
import jakarta.ws.rs.core.Response;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import org.jboss.logging.Logger;
import org.keycloak.TokenVerifier;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.utils.RedirectUtils;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.AccessTokenResponse;

class Redirects {
    Response settingBase(String base, String path) {
        // ruleid: forepass.java.redirect-built-by-concatenation
        return Response.seeOther(URI.create(base + path)).build();
    }

    void servlet(HttpServletResponse response, String base, String next) throws Exception {
        // ruleid: forepass.java.redirect-built-by-concatenation
        response.sendRedirect(base + next);
    }

    Response fixedHost(String path) {
        // ok: forepass.java.redirect-built-by-concatenation
        return Response.seeOther(URI.create("https://login.example.com/" + path)).build();
    }

    Response checked(Object session, String base, String path) {
        String verified = RedirectUtils.verifyRedirectUri(session, base + path, null);
        // ok: forepass.java.redirect-built-by-concatenation
        return Response.seeOther(URI.create(base + path)).build();
    }

    Response trailingSlash(String requestUri) throws Exception {
        // ok: forepass.java.redirect-built-by-concatenation
        return Response.seeOther(new URI(requestUri + "/")).build();
    }

    Response hostChecked(String base, String path) {
        URI target = URI.create(base + path);
        if (!"login.example.com".equals(target.getHost())) {
            return Response.status(400).build();
        }
        // ok: forepass.java.redirect-built-by-concatenation
        return Response.seeOther(URI.create(base + path)).build();
    }
}

class UnverifiedTokens {
    AccessToken read(String encoded) throws Exception {
        // ruleid: forepass.java.token-parsed-without-signature-check
        return TokenVerifier.create(encoded, AccessToken.class).getToken();
    }

    AccessToken readJws(String encoded) throws Exception {
        // ruleid: forepass.java.token-parsed-without-signature-check
        return new JWSInput(encoded).readJsonContent(AccessToken.class);
    }

    String subject(String encoded) {
        // ruleid: forepass.java.token-parsed-without-signature-check
        return JWT.decode(encoded).getSubject();
    }
}

class TokenRouting {
    boolean isRefresh(String encoded) throws Exception {
        // ok: forepass.java.token-parsed-without-signature-check
        return "Refresh".equals(new JWSInput(encoded).readJsonContent(AccessToken.class).getType());
    }
}

class VerifiedTokens {
    AccessToken read(String encoded, java.security.PublicKey key) throws Exception {
        TokenVerifier<AccessToken> verifier = TokenVerifier.create(encoded, AccessToken.class).publicKey(key);
        verifier.verify();
        // ok: forepass.java.token-parsed-without-signature-check
        return verifier.getToken();
    }
}

class ReplayGuards {
    // ruleid: forepass.java.in-memory-replay-guard
    private static final Set<String> USED_TOKENS = ConcurrentHashMap.newKeySet();

    // ruleid: forepass.java.in-memory-replay-guard
    private static final Map<String, Long> NONCE_CACHE = new ConcurrentHashMap<>();

    // ruleid: forepass.java.in-memory-replay-guard
    static final Map<String, Boolean> REDEEMED_CODES = Collections.synchronizedMap(new HashMap<>());

    // ruleid: forepass.java.in-memory-replay-guard
    private final Set<String> usedNonces;

    // ok: forepass.java.in-memory-replay-guard
    private static final Map<String, String> TOKEN_TYPES = new HashMap<>();

    ReplayGuards() {
        // ok: forepass.java.in-memory-replay-guard
        Set<String> usedTokens = new java.util.HashSet<>();
        usedNonces = usedTokens;
    }

    boolean once(String jti) {
        // ok: forepass.java.in-memory-replay-guard
        Set<String> seenJtis = new java.util.HashSet<>();
        return seenJtis.add(jti);
    }

    // ok: forepass.java.in-memory-replay-guard
    private static final Duration CODE_LIFESPAN = Duration.ofMinutes(5);
}

class Logs {
    private static final Logger logger = Logger.getLogger(Logs.class);

    void tokens(AccessTokenResponse response, UserModel user) {
        // ruleid: forepass.java.secret-in-log
        logger.debugf("Token response %s", response.getToken());
        String refresh = response.getRefreshToken();
        // ruleid: forepass.java.secret-in-log
        logger.info("Refresh token " + refresh);
        // ruleid: forepass.java.secret-in-log
        logger.infof("Login of %s", user.getEmail());
        // ok: forepass.java.secret-in-log
        logger.infof("Login of user %s", user.getId());
        // ok: forepass.java.secret-in-log
        logger.debugf("Token type %s", response.getTokenType());
        // ruleid: forepass.java.secret-in-log
        logger.info(String.format("Token response %s", response.getToken()));
        // ruleid: forepass.java.secret-in-log
        this.logger.warnf("Refresh token %s", refresh);
        // ruleid: forepass.java.secret-in-log
        logger.debugf("Token %s", new String(response.getToken()));
        Object request = new java.util.AbstractMap.SimpleEntry<>(user.getId(), response.getRefreshToken());
        // ok: forepass.java.secret-in-log
        logger.debugf("Request %s", request);
        UserModel holder = lookUp(response.getToken());
        // ok: forepass.java.secret-in-log
        logger.debugf("Token of user %s", holder.getUsername());
    }

    private UserModel lookUp(String token) {
        return null;
    }
}

class Timeouts {
    void clients(URL url) throws Exception {
        // ruleid: forepass.java.outbound-call-without-timeout
        HttpClient plain = HttpClient.newHttpClient();
        // ruleid: forepass.java.outbound-call-without-timeout
        HttpClient built = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
        // ok: forepass.java.outbound-call-without-timeout
        HttpClient timed = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        // ruleid: forepass.java.outbound-call-without-timeout
        Client jaxrs = ClientBuilder.newClient();
        // ok: forepass.java.outbound-call-without-timeout
        Client timedJaxrs = ClientBuilder.newBuilder().connectTimeout(5, TimeUnit.SECONDS).build();
    }

    int open(URL url) throws Exception {
        // ruleid: forepass.java.outbound-call-without-timeout
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        return connection.getResponseCode();
    }

    // A URL of the class path or of a file is not an outbound call.
    long resource(URL url) throws Exception {
        // ok: forepass.java.outbound-call-without-timeout
        java.net.URLConnection connection = url.openConnection();
        return connection.getContentLengthLong();
    }

    int openTimed(URL url) throws Exception {
        // ok: forepass.java.outbound-call-without-timeout
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(5000);
        connection.setReadTimeout(5000);
        return connection.getResponseCode();
    }
}
