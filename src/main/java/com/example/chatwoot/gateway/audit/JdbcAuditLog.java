package com.example.chatwoot.gateway.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.sql.Timestamp;
import java.util.List;
import java.util.Map;

/**
 * The durable store: a table the gateway owns.
 *
 * <h2>Why its own database</h2>
 *
 * <p>The gateway's connection to Chatwoot is read-only in three independent ways on purpose (see
 * {@code ChatwootDbConfig}). Writing the audit log through a writable role on that same database
 * would undo all three, and would put a table the gateway owns inside a schema Chatwoot migrates.
 * So the audit log gets its own datasource, and the runbook says to give it its own database.
 *
 * <h2>Append-only</h2>
 *
 * <p>There is no update or delete path here, and the runbook asks for a role with INSERT and
 * SELECT but not DELETE. An audit log the audited party can edit answers nothing.
 */
public class JdbcAuditLog implements AuditLog {

    private static final Logger log = LoggerFactory.getLogger(JdbcAuditLog.class);

    /** Used when the table write fails, so a record is never lost entirely. */
    private static final Logger fallback = LoggerFactory.getLogger("SUPERADMIN_AUDIT");

    private final JdbcTemplate db;
    private final JsonMapper json = JsonMapper.builder().build();

    public JdbcAuditLog(JdbcTemplate db) {
        this.db = db;
    }

    @Override
    public void record(AuditEvent event) {
        try {
            db.update("INSERT INTO gateway_audit_log "
                            + "(at, actor_user_id, actor_email, action, target_type, target_id, "
                            + " outcome, request_ip, detail) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)",
                    Timestamp.from(event.at()), event.actorUserId(), event.actorEmail(),
                    event.action(), event.targetType(), event.targetId(),
                    event.outcome(), event.requestIp(), json.writeValueAsString(event.detail()));

            // Also an INFO line, so an admin action is visible in context with everything
            // else in the application log while debugging. The table is the record; this is
            // the breadcrumb.
            log.info("{}", event.toLogLine());
        } catch (RuntimeException e) {
            // Never rethrow: the change this records has already happened in Chatwoot, and
            // failing the response now would report an error for a change that went through.
            // The record still reaches the application log, so the trail has a gap in the table
            // but not in the system.
            log.error("Audit table write FAILED - record follows in the application log: {}",
                    e.getMessage());
            fallback.warn("{}", event.toLogLine());
        }
    }

    @Override
    public List<AuditEvent> recent(int limit, int offset, String outcome) {
        // Interpolating only a fixed WHERE fragment; the value itself stays a bind parameter.
        String where = outcome == null ? "" : "WHERE outcome = ? ";
        Object[] args = outcome == null
                ? new Object[] { limit, offset }
                : new Object[] { outcome, limit, offset };

        return db.query("SELECT at, actor_user_id, actor_email, action, target_type, target_id, "
                        + "       outcome, request_ip, detail::text AS detail "
                        + "FROM gateway_audit_log " + where
                        + "ORDER BY at DESC, id DESC LIMIT ? OFFSET ?",
                (rs, i) -> {
                    long targetId = rs.getLong("target_id");
                    boolean noTarget = rs.wasNull();

                    Map<String, Object> detail = Map.of();
                    String raw = rs.getString("detail");
                    if (raw != null && !raw.isBlank()) {
                        detail = json.readValue(raw, Map.class);
                    }

                    return new AuditEvent(
                            rs.getTimestamp("at").toInstant(),
                            rs.getLong("actor_user_id"),
                            rs.getString("actor_email"),
                            rs.getString("action"),
                            rs.getString("target_type"),
                            noTarget ? null : targetId,
                            rs.getString("outcome"),
                            rs.getString("request_ip"),
                            detail);
                },
                args);
    }

    @Override
    public long count(String outcome) {
        Long total = outcome == null
                ? db.queryForObject("SELECT count(*) FROM gateway_audit_log", Long.class)
                : db.queryForObject("SELECT count(*) FROM gateway_audit_log WHERE outcome = ?",
                        Long.class, outcome);
        return total == null ? 0 : total;
    }

    @Override
    public boolean durable() {
        return true;
    }

    @Override
    public String backend() {
        return "postgres";
    }
}
