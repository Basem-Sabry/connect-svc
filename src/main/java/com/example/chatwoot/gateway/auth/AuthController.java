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
import java.util.Optional;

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
                result.name(), result.email(), result.role(), result.accounts(), result.superAdmin());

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

    public record SwitchAccountRequest(long accountId) {
    }

    /**
     * Moves the session to another account the user already belongs to.
     *
     * <p>The proxy derives every upstream path from {@code session.accountId()}, so this endpoint
     * is the ONLY way the account can change — a client cannot reach another account by altering
     * a URL. That makes the membership check below the security of the whole thing: without it,
     * any signed-in user could name any account id and read that tenant's data.
     *
     * <p>The membership list is the one Chatwoot returned at sign-in and is never taken from the
     * request, so a user cannot widen their own access by replaying an older session.
     *
     * <p><b>The caller must reconnect the websocket afterwards.</b> The cable relay injects the
     * account id into the subscribe frame when the socket opens, so a socket opened before the
     * switch keeps streaming the PREVIOUS account's events.
     */
    @PostMapping("/switch-account")
    public ResponseEntity<?> switchAccount(
            @CookieValue(name = "${gateway.session.cookie-name}", required = false) String sessionId,
            @Valid @RequestBody SwitchAccountRequest request) {

        Optional<GatewaySession> maybeSession = sessions.find(sessionId);
        if (maybeSession.isEmpty()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Not signed in"));
        }
        GatewaySession session = maybeSession.get();

        Optional<GatewaySession.AccountMembership> target = session.accounts().stream()
                .filter(a -> a.id() == request.accountId())
                .findFirst();

        if (target.isEmpty()) {
            // Worth logging loudly: a well-behaved client only ever offers accounts it was given.
            log.warn("User {} attempted to switch to account {} without membership",
                    session.userId(), request.accountId());
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("message", "Not a member of that account"));
        }

        return sessions.replaceAccount(session.id(), target.get().id(), target.get().role())
                .<ResponseEntity<?>>map(updated -> {
                    log.info("User {} switched to account {} as {}",
                            updated.userId(), updated.accountId(), updated.role());
                    return ResponseEntity.ok(publicView(updated));
                })
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                        .body(Map.of("message", "Not signed in")));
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

        // A LinkedHashMap, not Map.of: the impersonation fields are null on an ordinary
        // session, and Map.of rejects a null value.
        java.util.Map<String, Object> view = new java.util.LinkedHashMap<>();
        view.put("id", session.userId());
        view.put("name", session.name());
        view.put("email", session.email());
        view.put("role", session.role());
        view.put("accountId", session.accountId());
        view.put("accounts", accounts);
        view.put("isAdministrator", session.isAdministrator());
        // A BOOLEAN, never the privilege itself. The frontend uses it to decide what to
        // render; every super admin endpoint re-checks the session server-side, so a
        // client that forges this value gains nothing.
        //
        // False throughout an impersonation, because the session genuinely is not a super
        // admin one - see SessionStore#createImpersonated.
        view.put("isSuperAdmin", session.superAdmin());

        // Lets the frontend show who is really acting, and offer the way out. Without this the
        // operator has no way to tell an impersonated session from their own.
        view.put("impersonating", session.isImpersonating());
        view.put("impersonatedBy",
                session.isImpersonating() ? session.impersonation().byEmail() : null);

        return view;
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
