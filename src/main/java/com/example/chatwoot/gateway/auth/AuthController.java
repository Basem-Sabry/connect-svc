package com.example.chatwoot.gateway.auth;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Sign-in, sign-out and "who am I".
 *
 * <p>The browser gets an opaque session id in an HttpOnly cookie and nothing else. Both Chatwoot
 * tokens stay in the gateway's session store, which is what makes an XSS in the frontend unable
 * to steal a credential that outlives the session.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final ChatwootAuthClient chatwoot;
    private final SessionStore sessions;
    private final GatewayProperties properties;

    public AuthController(ChatwootAuthClient chatwoot, SessionStore sessions, GatewayProperties properties) {
        this.chatwoot = chatwoot;
        this.sessions = sessions;
        this.properties = properties;
    }

    public record LoginRequest(@NotBlank String email, @NotBlank String password) {
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        ChatwootAuthClient.AuthResult result;
        try {
            result = chatwoot.signIn(request.email(), request.password());
        } catch (ChatwootAuthClient.AuthFailed e) {
            // Mirror Chatwoot's status so the frontend can distinguish "wrong password" (401)
            // from "Chatwoot is unreachable" (502).
            return ResponseEntity.status(e.status()).body(Map.of("message", e.getMessage()));
        }

        GatewaySession session = sessions.create(
                result.accessToken(), result.pubsubToken(), result.userId(), result.accountId(),
                result.name(), result.email(), result.role(), result.accounts());

        log.info("Signed in user {} ({}) on account {}", result.userId(), result.email(), result.accountId());

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, sessionCookie(session.id(), properties.session().ttl()).toString())
                .body(publicView(session));
    }

    /**
     * Clears the gateway session. Chatwoot's own `DELETE /auth/sign_out` is deliberately not
     * called: it only invalidates the rotating header credentials, which this gateway never
     * uses. Dropping the stored token IS the sign-out.
     */
    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            @CookieValue(name = "${gateway.session.cookie-name}", required = false) String sessionId) {

        sessions.remove(sessionId);
        // Max-age 0 tells the browser to delete it rather than keep an unusable value.
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, sessionCookie("", Duration.ZERO).toString())
                .build();
    }

    /** The current user, for a frontend restoring state after a reload. */
    @GetMapping("/me")
    public ResponseEntity<?> me(
            @CookieValue(name = "${gateway.session.cookie-name}", required = false) String sessionId) {

        return sessions.find(sessionId)
                .<ResponseEntity<?>>map(session -> ResponseEntity.ok(publicView(session)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("message", "Not signed in")));
    }

    /**
     * What the browser is allowed to know.
     *
     * <p>Deliberately omits `chatwootAccessToken` and `pubsubToken`. Adding either here would
     * undo the entire point of the gateway, so this method is the one to guard in review.
     */
    private static Map<String, Object> publicView(GatewaySession session) {
        List<Map<String, Object>> accounts = session.accounts().stream()
                .map(a -> Map.<String, Object>of("id", a.id(), "name", a.name(), "role", a.role()))
                .toList();

        return Map.of(
                "id", session.userId(),
                "name", session.name(),
                "email", session.email(),
                "role", session.role(),
                "accountId", session.accountId(),
                "accounts", accounts,
                "isAdministrator", session.isAdministrator());
    }

    private ResponseCookie sessionCookie(String value, Duration maxAge) {
        return ResponseCookie.from(properties.session().cookieName(), value)
                // httpOnly is the whole defence: script in the page cannot read this value.
                .httpOnly(true)
                .secure(properties.session().secure())
                .sameSite(properties.session().sameSite())
                .path("/")
                .maxAge(maxAge)
                .build();
    }
}
