package com.example.chatwoot.gateway.audit;

import jakarta.servlet.http.HttpServletRequest;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * One thing a super admin did.
 *
 * <p>The five questions an audit record has to answer are who, what, when, to whom, and did it
 * work. Everything else is {@link #detail}.
 *
 * <h2>What must never be in here</h2>
 *
 * <p>{@code detail} carries field <b>names</b> and ids, never field values. An update records
 * {@code fields: [name, domain]}, not what they were set to. This matters because the data these
 * endpoints touch includes account domains, support emails and - on one path - an agent bot's
 * access token. {@link #scrub} drops secret-shaped keys as a safety net, but the rule is the
 * caller's to keep: the net only catches what it recognises.
 */
public record AuditEvent(
        Instant at,
        long actorUserId,
        String actorEmail,
        /** Dotted action name, e.g. {@code account.create} or {@code impersonation.start}. */
        String action,
        /** Chatwoot's class name for the thing acted on: Account, User, AgentBot, AccountUser. */
        String targetType,
        Long targetId,
        /** {@code ok}, {@code refused} or {@code failed}. */
        String outcome,
        /**
         * Caller IP, for correlating a run of actions with a session.
         *
         * <p>This is operator staff acting on their own instance, which is the one place an IP in
         * a log is both expected and useful. It is not read back into any user-facing surface
         * other than the audit page itself.
         */
        String requestIp,
        Map<String, Object> detail) {

    /**
     * Key names whose values are never recorded, whatever a caller passes.
     *
     * <p>Substring matching, lower-cased, so {@code accessToken} and {@code api_access_token}
     * both match {@code token}.
     */
    private static final Set<String> FORBIDDEN_KEY_PARTS =
            Set.of("token", "secret", "password", "key", "credential");

    public static final String OK = "ok";
    public static final String REFUSED = "refused";
    public static final String FAILED = "failed";

    public AuditEvent {
        detail = scrub(detail);
    }

    /**
     * Drops any entry whose key looks like it names a credential.
     *
     * <p>A net, not the rule - see the class comment. It replaces the value with a marker rather
     * than removing the key, so that a caller passing something it should not is visible in the
     * record instead of silently vanishing.
     */
    private static Map<String, Object> scrub(Map<String, Object> detail) {
        if (detail == null || detail.isEmpty()) {
            return Map.of();
        }

        Map<String, Object> safe = new LinkedHashMap<>();
        detail.forEach((key, value) -> {
            String lower = key.toLowerCase();
            boolean looksSecret = FORBIDDEN_KEY_PARTS.stream().anyMatch(lower::contains);
            safe.put(key, looksSecret ? "[withheld by AuditEvent.scrub]" : value);
        });
        return Map.copyOf(safe);
    }

    /** Builder for the common case: an action by the signed-in super admin that succeeded. */
    public static AuditEvent of(
            long actorUserId, String actorEmail, String action,
            String targetType, Long targetId, HttpServletRequest request,
            Map<String, Object> detail) {

        return new AuditEvent(Instant.now(), actorUserId, actorEmail, action,
                targetType, targetId, OK, clientIp(request), detail);
    }

    public AuditEvent withOutcome(String newOutcome) {
        return new AuditEvent(at, actorUserId, actorEmail, action, targetType, targetId,
                newOutcome, requestIp, detail);
    }

    /**
     * The caller's address.
     *
     * <p>{@code X-Forwarded-For} is read because this gateway sits behind a load balancer in every
     * real deployment, and {@code getRemoteAddr} would record the balancer every time. The header
     * is CLIENT-SUPPLIED and so cannot be trusted on its own - it is recorded as a hint for
     * correlation, never used for a decision. Only the first hop is kept; the rest is proxy chain.
     */
    public static String clientIp(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    /** One-line rendering, used by the fallback store and by failure logging. */
    public String toLogLine() {
        return "actor=" + actorUserId + " (" + actorEmail + ")"
                + " action=" + action
                + " target=" + targetType + "/" + targetId
                + " outcome=" + outcome
                + " ip=" + requestIp
                + " detail=" + detail;
    }
}
