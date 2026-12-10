package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.audit.AuditEvent;
import com.example.chatwoot.gateway.audit.AuditLog;
import com.example.chatwoot.gateway.session.GatewaySession;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * The single call site controllers use to record what a super admin did.
 *
 * <p>It exists so the actor is resolved in <b>one</b> place, from the session the guard put on the
 * request - never from anything the caller sent. Four controllers each resolving it themselves is
 * four chances to record the wrong person, and an audit log naming the wrong person is worse than
 * no audit log.
 *
 * <p>Controllers pass field <b>names</b> and ids in {@code detail}, never values. See
 * {@link AuditEvent} for why, and for the net that catches the obvious mistakes.
 */
@Component
public class SuperAdminAudit {

    private final AuditLog auditLog;

    public SuperAdminAudit(AuditLog auditLog) {
        this.auditLog = auditLog;
    }

    /** Records a successful action. */
    public void record(HttpServletRequest request, String action,
                       String targetType, Long targetId, Map<String, Object> detail) {
        write(request, action, targetType, targetId, AuditEvent.OK, detail);
    }

    /**
     * Records an action this gateway <b>refused</b>.
     *
     * <p>Worth keeping: the interesting pattern in an audit log is often the attempts that did not
     * succeed - a super admin repeatedly trying to delete their own account, or to impersonate
     * another super admin, says something that the successful actions do not.
     */
    public void refused(HttpServletRequest request, String action,
                        String targetType, Long targetId, String reason) {
        write(request, action, targetType, targetId, AuditEvent.REFUSED, Map.of("reason", reason));
    }

    private void write(HttpServletRequest request, String action, String targetType,
                       Long targetId, String outcome, Map<String, Object> detail) {

        GatewaySession session =
                (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);

        // -1 rather than 0, and a name saying what happened: a record that cannot name its actor
        // is still evidence that something occurred, and must not be dropped. In practice the
        // guard always sets the attribute on this surface, so this is for the stop-impersonation
        // endpoint, which deliberately sits outside the guard.
        long actorId = session == null ? -1 : session.userId();
        String actorEmail = session == null ? "unknown (no guarded session)" : session.email();

        auditLog.record(new AuditEvent(java.time.Instant.now(), actorId, actorEmail, action,
                targetType, targetId, outcome, AuditEvent.clientIp(request), detail));
    }

    /**
     * Records an action by a known actor who is not the request's session owner.
     *
     * <p>Only used by stop-impersonation: that endpoint runs on the IMPERSONATED session, so the
     * person acting is the operator who started it, not the session's own user.
     */
    public void recordAs(HttpServletRequest request, long actorUserId, String actorEmail,
                         String action, String targetType, Long targetId,
                         Map<String, Object> detail) {

        auditLog.record(new AuditEvent(java.time.Instant.now(), actorUserId, actorEmail, action,
                targetType, targetId, AuditEvent.OK, AuditEvent.clientIp(request), detail));
    }
}
