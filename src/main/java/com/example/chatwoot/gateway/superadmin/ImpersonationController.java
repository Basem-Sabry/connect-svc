package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionCookies;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Starting and ending an impersonation.
 *
 * <p><b>Why the two halves live at different paths.</b> Starting one is a super admin action and
 * sits under {@code /api/superadmin/**}, behind the guard. Ending one must NOT: the session doing
 * the asking is the impersonated user's, and it is deliberately not a super admin. Were the exit
 * behind the same guard it would answer 403 and the operator would be stuck inside the
 * impersonation with no way out but clearing their cookie.
 *
 * <p>That is also why the operator's own session is kept alive in the store rather than replaced:
 * ending an impersonation hands the original cookie back instead of demanding a fresh sign-in.
 */
@RestController
public class ImpersonationController {

    private static final Logger log = LoggerFactory.getLogger(ImpersonationController.class);

    private final SessionStore sessions;
    private final UserDirectory directory;
    private final PlatformApiClient platform;
    private final SessionCookies cookies;
    private final SuperAdminAudit audit;

    public ImpersonationController(
            SessionStore sessions,
            UserDirectory directory,
            PlatformApiClient platform,
            SessionCookies cookies,
            SuperAdminAudit audit) {
        this.sessions = sessions;
        this.directory = directory;
        this.platform = platform;
        this.cookies = cookies;
        this.audit = audit;
    }

    /**
     * Begins viewing Chatwoot as another user.
     *
     * <p>Refusals here are deliberate rather than defensive:
     * <ul>
     *   <li><b>Yourself.</b> It would swap a super admin session for a non-super-admin one with
     *       the same user behind it - a privilege drop disguised as a no-op.</li>
     *   <li><b>Another super admin.</b> Impersonation is for seeing what a user sees; borrowing
     *       another operator's platform-wide authority is a different act, and the audit line
     *       would no longer say whose authority was used.</li>
     *   <li><b>A user with no memberships.</b> There is nothing to see, and the resulting session
     *       would have account id 0, which every account-scoped proxy path would reject in a way
     *       that looks like a bug.</li>
     * </ul>
     */
    @PostMapping("/api/superadmin/users/{id}/impersonate")
    public ResponseEntity<?> start(
            @PathVariable long id, HttpServletRequest request, HttpServletResponse response) {

        GatewaySession operator = (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);
        if (operator == null) {
            // Only reachable if the guard were unwired; fail closed rather than trust the path.
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Not signed in"));
        }

        if (operator.userId() == id) {
            return ResponseEntity.badRequest().body(Map.of(
                    "message", "You are already signed in as this user."));
        }

        Optional<Map<String, Object>> maybe = directory.find(id);
        if (maybe.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "No such user"));
        }
        Map<String, Object> target = maybe.get();

        if (Boolean.TRUE.equals(target.get("superAdmin"))) {
            // Recorded: one super admin reaching for another's session is exactly the
            // attempt an audit log exists to show, whether or not it succeeded.
            audit.refused(request, "impersonation.start", "User", id, "target is a super admin");
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of(
                    "message", "Another super admin cannot be impersonated."));
        }

        List<GatewaySession.AccountMembership> memberships = directory.membershipsFor(id);
        if (memberships.isEmpty()) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of(
                    "message", "This user belongs to no account, so there is nothing to view as them."));
        }

        JsonNode token = platform.impersonationToken(id);
        String accessToken = token.path("access_token").asText("");
        if (accessToken.isEmpty()) {
            return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(Map.of(
                    "message", "Chatwoot returned no access token for that user."));
        }

        GatewaySession.AccountMembership first = memberships.get(0);
        GatewaySession impersonated = sessions.createImpersonated(
                accessToken,
                token.path("user").path("pubsub_token").asText(""),
                id,
                first.id(),
                token.path("user").path("name").asText(String.valueOf(target.get("name"))),
                token.path("user").path("email").asText(String.valueOf(target.get("email"))),
                first.role(),
                memberships,
                new GatewaySession.Impersonation(operator.userId(), operator.email(), operator.id()));

        // WARN, not INFO: acting as another person is the single most sensitive thing this
        // surface can do, and it should be visible at a log level nobody filters out.
        log.warn("IMPERSONATION START super admin {} ({}) -> user {} ({}), account {}",
                operator.userId(), operator.email(), id, target.get("email"), first.id());
        audit.record(request, "impersonation.start", "User", id,
                Map.of("targetEmail", String.valueOf(target.get("email")), "accountId", first.id()));

        setSessionCookie(response, impersonated.id());
        return ResponseEntity.ok(view(impersonated));
    }

    /**
     * Ends the impersonation and returns to the operator's own session.
     *
     * <p>Unguarded by design - see the class comment. The authority to call it comes from the
     * session itself carrying an {@code Impersonation}, which only
     * {@link SessionStore#createImpersonated} sets and nothing from the client can forge.
     */
    @PostMapping("/api/auth/stop-impersonation")
    public ResponseEntity<?> stop(HttpServletRequest request, HttpServletResponse response) {
        String current = readCookie(request, cookies.name());

        GatewaySession session = current == null ? null : sessions.find(current).orElse(null);
        if (session == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("message", "Not signed in"));
        }
        if (!session.isImpersonating()) {
            return ResponseEntity.badRequest().body(Map.of("message", "This session is not an impersonation."));
        }

        GatewaySession.Impersonation origin = session.impersonation();
        Optional<GatewaySession> operator = sessions.find(origin.returnSessionId());

        // The operator's own session can expire while they are inside an impersonation. Say so
        // plainly: the alternative is dropping them on a login page with no explanation of why
        // the thing they were doing ended.
        if (operator.isEmpty()) {
            sessions.remove(session.id());
            clearSessionCookie(response);
            log.warn("IMPERSONATION END (origin session expired) user {} -> super admin {}",
                    session.userId(), origin.byUserId());
            // recordAs, not record: this endpoint runs on the IMPERSONATED session, so the
            // person acting is the operator who started it, not the session's own user.
            audit.recordAs(request, origin.byUserId(), origin.byEmail(),
                    "impersonation.end", "User", session.userId(),
                    Map.of("reason", "operator session expired"));

            return ResponseEntity.status(HttpStatus.GONE).body(Map.of(
                    "message", "Your super admin session expired while you were impersonating. "
                            + "Sign in again to continue."));
        }

        sessions.remove(session.id());
        setSessionCookie(response, operator.get().id());

        log.warn("IMPERSONATION END super admin {} ({}) stopped impersonating user {}",
                origin.byUserId(), origin.byEmail(), session.userId());
        audit.recordAs(request, origin.byUserId(), origin.byEmail(),
                "impersonation.end", "User", session.userId(), Map.of());

        return ResponseEntity.ok(Map.of(
                "stopped", true,
                "returnedTo", Map.of(
                        "userId", operator.get().userId(),
                        "email", operator.get().email())));
    }

    /** What the browser is told. No token of any kind appears here. */
    private static Map<String, Object> view(GatewaySession session) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("userId", session.userId());
        out.put("name", session.name());
        out.put("email", session.email());
        out.put("accountId", session.accountId());
        out.put("role", session.role());
        out.put("impersonating", true);
        out.put("impersonatedBy", session.impersonation().byEmail());
        return out;
    }

    /**
     * Writes the session cookie through the shared writer.
     *
     * <p>httpOnly matters more than usual here: the cookie is the only thing standing between a
     * page script and a credential belonging to somebody else.
     */
    private void setSessionCookie(HttpServletResponse response, String sessionId) {
        response.addHeader("Set-Cookie", cookies.forSession(sessionId).toString());
    }

    private void clearSessionCookie(HttpServletResponse response) {
        response.addHeader("Set-Cookie", cookies.cleared().toString());
    }

    private static String readCookie(HttpServletRequest request, String name) {
        if (request.getCookies() == null) {
            return null;
        }
        for (jakarta.servlet.http.Cookie cookie : request.getCookies()) {
            if (name.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }
}
