package com.example.chatwoot.gateway.config;

import com.example.chatwoot.gateway.audit.AuditLog;
import com.example.chatwoot.gateway.audit.JdbcAuditLog;
import com.example.chatwoot.gateway.audit.LoggingAuditLog;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;

/**
 * Builds the audit store, and the table it writes to.
 *
 * <p>Conditional on {@code gateway.audit-db.url} being NON-BLANK, for the same reason as
 * {@code ChatwootDbConfig}: an empty value counts as present to {@code @ConditionalOnProperty},
 * which would switch a pool on with no url. {@code @ConditionalOnExpression} treats absent and
 * blank alike. When it is either, the {@link LoggingAuditLog} fallback is used and the gateway
 * starts normally.
 *
 * <p>This datasource is <b>writable</b> - the only writable one in the gateway. It must point at a
 * database the gateway owns, not at Chatwoot's: a writable role on Chatwoot's database would undo
 * the read-only guarantee that {@code ChatwootDbConfig} builds in three layers, and would put a
 * gateway-owned table inside a schema Chatwoot migrates.
 */
@Configuration
public class AuditDbConfig {

    private static final Logger log = LoggerFactory.getLogger(AuditDbConfig.class);

    @Configuration
    @ConditionalOnExpression("!'${gateway.audit-db.url:}'.isBlank()")
    static class Durable {

        @Bean
        public DataSource auditDataSource(GatewayProperties properties) {
            GatewayProperties.AuditDb db = properties.auditDb();

            HikariDataSource ds = new HikariDataSource();
            ds.setJdbcUrl(db.url());
            ds.setUsername(db.username());
            ds.setPassword(db.password());
            ds.setPoolName("gateway-audit");
            // Small: one insert per operator action, and reads only when somebody opens the page.
            ds.setMaximumPoolSize(3);
            ds.setMinimumIdle(0);
            ds.setConnectionTimeout(5_000);
            // Do not block startup on it. A gateway that will not start because its audit
            // database is briefly unreachable is a gateway that is down for a logging problem.
            ds.setInitializationFailTimeout(-1);
            return ds;
        }

        @Bean
        public JdbcTemplate auditJdbcTemplate(DataSource auditDataSource) {
            JdbcTemplate template = new JdbcTemplate(auditDataSource);
            template.setQueryTimeout(10);
            return template;
        }

        /**
         * Creates the table if it is not there - and does nothing at all if it is.
         *
         * <p>The existence probe is not an optimisation. The runbook's recommended setup has the
         * table created by an admin role and the gateway's role granted only INSERT and SELECT,
         * and in that setup Postgres refuses {@code CREATE INDEX IF NOT EXISTS} outright: the
         * ownership check runs before the {@code IF NOT EXISTS} skip, so a non-owner gets an
         * error even though the index is already there. Attempting the DDL unconditionally made
         * the correctly locked-down deployment log an ERROR on every boot - found on the first
         * real run against a database set up that way.
         *
         * <p>Done in code rather than left to a migration tool because this is one table in a
         * database the gateway owns alone, and requiring Flyway for it would be the heavier
         * choice. {@code IF NOT EXISTS} throughout, so creation is still safe on several replicas
         * starting at once.
         */
        @Bean
        public AuditLog jdbcAuditLog(
                @Qualifier("auditJdbcTemplate") JdbcTemplate auditJdbcTemplate) {
            try {
                if (tableExists(auditJdbcTemplate)) {
                    log.info("Super admin audit log: durable (postgres, table gateway_audit_log "
                            + "already present)");
                    return new JdbcAuditLog(auditJdbcTemplate);
                }

                auditJdbcTemplate.execute("""
                        CREATE TABLE IF NOT EXISTS gateway_audit_log (
                          id            bigserial PRIMARY KEY,
                          at            timestamptz NOT NULL,
                          actor_user_id bigint      NOT NULL,
                          actor_email   text        NOT NULL,
                          action        text        NOT NULL,
                          target_type   text,
                          target_id     bigint,
                          outcome       text        NOT NULL,
                          request_ip    text,
                          detail        jsonb       NOT NULL DEFAULT '{}'::jsonb
                        )""");
                // Both read patterns the audit page has: the newest page, and one actor's history.
                auditJdbcTemplate.execute(
                        "CREATE INDEX IF NOT EXISTS gateway_audit_log_at_idx "
                                + "ON gateway_audit_log (at DESC, id DESC)");
                auditJdbcTemplate.execute(
                        "CREATE INDEX IF NOT EXISTS gateway_audit_log_actor_idx "
                                + "ON gateway_audit_log (actor_user_id, at DESC)");

                log.info("Super admin audit log: durable (postgres, table gateway_audit_log created)");
            } catch (RuntimeException e) {
                // Not fatal: a deployment may legitimately withhold CREATE and apply the DDL by
                // hand. Writes fall back to the application log until the table is there.
                log.error("Could not create the audit table ({}). Writes fall back to the "
                        + "application log until it exists - the DDL is in the super admin runbook.",
                        e.getMessage());
            }

            return new JdbcAuditLog(auditJdbcTemplate);
        }

        /** Schema-qualified by the connection's search_path, which is what the writes use too. */
        private static boolean tableExists(JdbcTemplate db) {
            return Boolean.TRUE.equals(db.queryForObject(
                    "SELECT EXISTS (SELECT 1 FROM information_schema.tables "
                            + "WHERE table_name = 'gateway_audit_log')", Boolean.class));
        }
    }

    /**
     * The fallback, when no audit database is configured.
     *
     * <p>WARN rather than INFO at startup: running a platform-wide admin surface with no durable
     * audit trail is a thing somebody should have decided on purpose, not discovered later.
     */
    @Bean
    @ConditionalOnMissingBean(AuditLog.class)
    public AuditLog loggingAuditLog() {
        log.warn("Super admin audit log: NOT durable - no gateway.audit-db.url configured, so "
                + "records go to the application log only and cannot be read back in the console");
        return new LoggingAuditLog();
    }
}
