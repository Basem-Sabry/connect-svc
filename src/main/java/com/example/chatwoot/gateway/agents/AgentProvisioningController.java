package com.example.chatwoot.gateway.agents;

import com.example.chatwoot.gateway.audit.AuditEvent;
import com.example.chatwoot.gateway.audit.AuditLog;
import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import com.example.chatwoot.gateway.superadmin.PlatformApiClient;
import com.example.chatwoot.gateway.superadmin.UserDirectory;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Creates an agent who can sign in immediately, without an email round-trip.
 *
 * <p>Chatwoot cannot do this through any account-scoped endpoint. {@code AgentBuilder} always
 * creates the user unconfirmed with a random temporary password and then emails confirmation
 * instructions; on a deployment with no working SMTP that invitation can never be accepted, so the
 * agent can never sign in at all. Only the Platform API's {@code skip_confirmation!} produces a
 * usable account, and that API is instance-wide.
 *
 * <p>So this endpoint exists to spend that privilege narrowly and account for it:
 *
 * <ol>
 *   <li><b>Authorise first.</b> The caller must be an administrator of the account they are
 *       provisioning into, checked here BEFORE anything privileged happens. Leaving it to
 *       Chatwoot would mean a non-admin's rejected request had already created an instance user.
 *   <li><b>Create the user</b> through the Platform API: confirmed, with the admin's password.
 *   <li><b>Add the membership</b> through the ordinary account-scoped endpoint, with the admin's
 *       OWN token - so Chatwoot still enforces authorization, the agent seat limit, the role and
 *       {@code inviter_id}. Because the user now exists, {@code AgentBuilder} finds it rather than
 *       creating it, {@code user_needs_confirmation?} is false, and no invitation is sent and no
 *       email quota is consumed.
 *   <li><b>Undo step 2 if step 3 fails</b>, so a rejected provision cannot leave an orphaned
 *       instance-level user behind. Without this, an admin at their seat limit could loop and
 *       create users indefinitely.
 * </ol>
 *
 * <p>Mapped at {@code /api/agents/provision}, which is more specific than the proxy's
 * {@code /api/**} and therefore wins. {@code AgentProvisioningTest} pins that, because the
 * failure mode if it ever stopped winning is the request being forwarded verbatim to Chatwoot,
 * which would answer 404 and look like a Chatwoot problem.
 */
@RestController
public class AgentProvisioningController {

    private static final Logger log = LoggerFactory.getLogger(AgentProvisioningController.class);

    /** Chatwoot's own minimum. Enforced here so the failure is ours and legible. */
    private static final int MIN_PASSWORD = 6;

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final SessionStore sessions;
    private final PlatformApiClient platform;
    private final ChatwootAgentClient agents;
    private final AuditLog audit;
    private final UserDirectory users;
    private final GatewayProperties.Agents config;

    public AgentProvisioningController(SessionStore sessions, PlatformApiClient platform,
            ChatwootAgentClient agents, UserDirectory users, AuditLog audit,
            GatewayProperties properties) {
        this.sessions = sessions;
        this.platform = platform;
        this.agents = agents;
        this.users = users;
        this.audit = audit;
        this.config = GatewayProperties.Agents.orDefault(properties.agents());
    }

    public record ProvisionRequest(
            @NotBlank String name,
            @NotBlank @Email String email,
            /** "administrator" or "agent"; anything else is rejected rather than coerced. */
            @NotBlank String role,
            /**
             * Required, because this endpoint's whole purpose is an account the person can use
             * at once. A caller who wants Chatwoot's invitation flow uses POST /api/agents.
             */
            @NotBlank @Size(min = MIN_PASSWORD) String password) {
    }

    @PostMapping("/api/agents/provision")
    public ResponseEntity<?> provision(
            @CookieValue(name = "CWGW_SESSION", required = false) String sessionId,
            @Valid @RequestBody ProvisionRequest request,
            HttpServletRequest http) {

        Optional<GatewaySession> found = sessionId == null
                ? Optional.empty()
                : sessions.find(sessionId);
        if (found.isEmpty()) {
            // The path is echoed so the answer identifies its own source. The proxy answers an
            // unauthenticated call with almost exactly this wording, and without this field the
            // only way to tell which layer replied - and therefore whether this mapping still
            // beats the proxy's /api/** - was a trailing full stop.
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "Not signed in.", "path", "/api/agents/provision"));
        }
        GatewaySession session = found.get();

        if (!config.allowPreconfirmed()) {
            return refuse(session, http, request.email(), HttpStatus.FORBIDDEN,
                    "disabled by configuration",
                    "Creating an agent without email verification is disabled on this instance. "
                            + "Set gateway.agents.allow-preconfirmed to enable it.");
        }

        // An impersonating session is deliberately refused. The actor in the audit trail would be
        // the impersonated admin while the person acting is somebody else, and a credential set
        // under a borrowed identity is exactly the record you cannot afford to be ambiguous.
        if (session.impersonation() != null) {
            return refuse(session, http, request.email(), HttpStatus.FORBIDDEN,
                    "impersonating",
                    "Not available while impersonating. End the impersonation first.");
        }

        if (!"administrator".equals(session.role())) {
            return refuse(session, http, request.email(), HttpStatus.FORBIDDEN,
                    "not an administrator of account " + session.accountId(),
                    "Only an administrator of this account can create an agent.");
        }

        String role = switch (request.role()) {
            case "administrator", "agent" -> request.role();
            default -> null;
        };
        if (role == null) {
            return ResponseEntity.badRequest()
                    .body(Map.of("message", "role must be \"administrator\" or \"agent\"."));
        }

        if (!platform.isConfigured()) {
            return refuse(session, http, request.email(), HttpStatus.SERVICE_UNAVAILABLE,
                    "platform not configured",
                    "gateway.platform.* is not configured, so an agent cannot be created without "
                            + "email verification. Chatwoot's invitation flow still works.");
        }

        // Asked BEFORE creating anything, because afterwards it cannot be answered reliably:
        // Chatwoot's platform create returns an existing user and a new one identically.
        boolean alreadyExisted = users.isAvailable()
                && users.findByEmail(request.email()).isPresent();

        // Step 2. Fields are built here rather than relayed, so nothing the browser sends can
        // reach the Platform API except these three values.
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("name", request.name());
        fields.put("email", request.email());
        fields.put("password", request.password());

        JsonNode created;
        try {
            created = platform.createUser(fields);

        } catch (PlatformApiClient.PlatformCallFailed e) {
            // Chatwoot REFUSED to create the user, and its reason is the whole value here: a
            // password failing its complexity rules arrives on this path. Letting it escape
            // turned "your password needs a capital letter" into a bare 500 in the console --
            // the blank wall SuperAdminAdvice exists to prevent. That advice is deliberately
            // scoped to its own package so it cannot swallow other controllers' errors, which
            // is correct, and means this path has to answer for itself.
            //
            // Nothing was created, so there is nothing to roll back.
            audit.record(event(session, http, "agent.provision", null, AuditEvent.FAILED,
                    Map.of("email", request.email(), "role", role,
                            "reason", "chatwoot refused the user: " + e.status())));
            return ResponseEntity.status(e.status()).body(Map.of("message", e.getMessage()));
        }
        long userId = created.path("id").asLong();

        // Chatwoot's platform create is `User.from_email(email) || User.new(params)`, so an email
        // that already belongs to somebody returns THAT user and ignores the password entirely.
        // Reporting plain success would tell the admin they had set a password they had not.
        // With no read-only database configured the question cannot be answered, and the
        // created_at window is the only signal left.
        if (!users.isAvailable()) {
            alreadyExisted = wasNotJustCreated(created);
        }

        try {
            agents.addToAccount(session, userId, request.email(), request.name(), role);

        } catch (RestClientResponseException e) {
            // Chatwoot REFUSED the membership, and its reason is the useful part. The seat-limit
            // case answers 402 with "Account limit exceeded. Please purchase more licenses" -
            // actionable, and lost entirely if this became a generic 500.
            boolean undone = undo(alreadyExisted, userId, request.email());
            audit.record(event(session, http, "agent.provision", userId, AuditEvent.FAILED,
                    Map.of("email", request.email(), "role", role,
                            "reason", "chatwoot refused the membership: " + e.getStatusCode(),
                            "rolledBack", undone)));
            return ResponseEntity.status(e.getStatusCode())
                    .body(Map.of("message", chatwootMessage(e)));

        } catch (RuntimeException e) {
            // Anything else - an unreachable Chatwoot, most likely, which UpstreamAdvice turns
            // into a 503. Rolled back the same way, then rethrown so the real cause is reported.
            boolean undone = undo(alreadyExisted, userId, request.email());
            audit.record(event(session, http, "agent.provision", userId, AuditEvent.FAILED,
                    Map.of("email", request.email(), "role", role,
                            "reason", "membership failed: " + e.getMessage(),
                            "rolledBack", undone)));
            throw e;
        }

        audit.record(event(session, http, "agent.provision", userId, AuditEvent.OK,
                Map.of("email", request.email(), "role", role,
                        "accountId", session.accountId(),
                        "emailVerificationSkipped", true,
                        "passwordSetByAdmin", !alreadyExisted,
                        "matchedExistingUser", alreadyExisted)));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", userId);
        body.put("name", created.path("name").asText(request.name()));
        body.put("email", request.email());
        body.put("role", role);
        body.put("confirmed", true);
        body.put("invitationSent", false);
        body.put("matchedExistingUser", alreadyExisted);
        if (alreadyExisted) {
            body.put("notice", "This email already had an account on this instance. It has been "
                    + "added to your account, but the password you entered was NOT applied - "
                    + "they keep their existing one.");
        }
        return ResponseEntity.status(HttpStatus.CREATED).body(body);
    }

    /**
     * Whether the platform returned a user that predates this request.
     *
     * <p>There is no flag for it, so the only available signal is {@code created_at}: a user
     * built by this call was created within the last few seconds. The window is generous because
     * being wrong in the cautious direction only means telling the admin their password may not
     * have applied, while being wrong the other way means claiming a password was set when it
     * was not.
     */
    private static boolean wasNotJustCreated(JsonNode user) {
        String createdAt = user.path("created_at").asText("");
        if (createdAt.isBlank()) {
            return false;
        }
        try {
            return Instant.parse(createdAt).isBefore(Instant.now().minusSeconds(30));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Removes the user this request created, and reports whether it did.
     *
     * <p>A user that existed beforehand belongs to somebody else: adding them to an account and
     * failing is no licence to delete their account.
     */
    private boolean undo(boolean alreadyExisted, long userId, String email) {
        if (alreadyExisted) {
            return false;
        }
        rollBack(userId, email);
        return true;
    }

    /**
     * Chatwoot's own wording where it has any, since it is more specific than ours.
     *
     * <p>Parsed from the body STRING rather than through {@code getResponseBodyAs}, which needs
     * the exception to carry configured message converters and quietly yields nothing when it
     * does not - so the useful message was being replaced by the generic one.
     *
     * <p>Chatwoot uses {@code message} for {@code render_payment_required}, {@code error}
     * elsewhere, and {@code errors} as an array for validation failures. All three are read,
     * because which one appears depends on the controller that refused.
     */
    private static String chatwootMessage(RestClientResponseException e) {
        try {
            String raw = e.getResponseBodyAsString();
            if (raw != null && !raw.isBlank()) {
                JsonNode body = JSON.readTree(raw);
                for (String key : new String[] { "message", "error" }) {
                    String value = body.path(key).asText("");
                    if (!value.isBlank()) {
                        return value;
                    }
                }
                JsonNode errors = body.path("errors");
                if (errors.isArray() && !errors.isEmpty()) {
                    List<String> all = new ArrayList<>();
                    errors.forEach(node -> all.add(node.asText("")));
                    String joined = String.join(", ", all).trim();
                    if (!joined.isBlank()) {
                        return joined;
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Not JSON, or not a shape we know. Fall through to the generic wording.
        }
        return "Chatwoot refused to add this agent to the account (" + e.getStatusCode() + ").";
    }

    private void rollBack(long userId, String email) {
        try {
            platform.deleteUser(userId);
            log.warn("Rolled back provisioned user {} ({}) after the membership call failed",
                    userId, email);
        } catch (RuntimeException e) {
            // Logged loudly rather than rethrown: the caller's own failure is the more useful
            // error, and an orphaned user is a tidy-up job, not a reason to hide the cause.
            log.error("Could not roll back provisioned user {} ({}). It now exists on the "
                    + "instance with no account membership and must be removed by hand.",
                    userId, email, e);
        }
    }

    private ResponseEntity<?> refuse(GatewaySession session, HttpServletRequest http, String email,
            HttpStatus status, String reason, String message) {
        audit.record(event(session, http, "agent.provision", null, AuditEvent.REFUSED,
                Map.of("email", email, "reason", reason)));
        return ResponseEntity.status(status).body(Map.of("message", message));
    }

    private static AuditEvent event(GatewaySession session, HttpServletRequest http,
            String action, Long targetId, String outcome, Map<String, Object> detail) {
        return new AuditEvent(Instant.now(), session.userId(), session.email(), action,
                targetId == null ? null : "User", targetId, outcome,
                AuditEvent.clientIp(http), detail);
    }
}
