package com.example.chatwoot.gateway.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * The fallback store: records go to the application log and nowhere else.
 *
 * <p>Active when {@code gateway.audit-db.url} is not set. It exists so that a gateway with no
 * audit database still produces a trail - on EKS the application log is collected and searchable,
 * so this is weaker than a table rather than worthless.
 *
 * <p>What it cannot do is answer "show me what happened" from the console, so {@link #durable()}
 * is false and the audit endpoint says so on every response. An operator who believes they have an
 * audit trail and does not is worse off than one who knows they do not.
 *
 * <p>Logged at WARN, not INFO: these lines are the trail, and INFO is the first level a
 * deployment turns down when logs get expensive.
 */
public class LoggingAuditLog implements AuditLog {

    private static final Logger log = LoggerFactory.getLogger("SUPERADMIN_AUDIT");

    @Override
    public void record(AuditEvent event) {
        log.warn("{}", event.toLogLine());
    }

    @Override
    public List<AuditEvent> recent(int limit, int offset, String outcome) {
        // Deliberately empty rather than throwing: the endpoint reports durable=false and an
        // empty list, which renders as "nothing to show here" plus the reason. Throwing would
        // surface as a 500 and read like a fault.
        return List.of();
    }

    @Override
    public long count(String outcome) {
        return -1;
    }

    @Override
    public boolean durable() {
        return false;
    }

    @Override
    public String backend() {
        return "application-log";
    }
}
