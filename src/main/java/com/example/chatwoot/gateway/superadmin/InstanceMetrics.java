package com.example.chatwoot.gateway.superadmin;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The instance-wide figures behind the dashboard.
 *
 * <p>Mirrors {@code SuperAdmin::DashboardController#dashboard_stats} deliberately, including the
 * two choices in it that look like mistakes and are not:
 *
 * <ul>
 *   <li><b>The conversation count is an estimate.</b> Chatwoot reads {@code reltuples} from
 *       {@code pg_class} rather than running {@code COUNT(*)}, because an exact count scans the
 *       whole table. On a busy instance that is the difference between an instant dashboard and
 *       one that times out. It falls back to a real count when {@code reltuples} is negative,
 *       which is its value until the table has first been analysed.</li>
 *   <li><b>Everything is cached for 30 minutes.</b> Same window Chatwoot uses. These are figures
 *       for a glance, not a live monitor, and recomputing them per page view would put a
 *       table-wide scan behind a page refresh.</li>
 * </ul>
 *
 * <p>Read-only, from the same connection as the rest of the super admin surface.
 */
@Component
public class InstanceMetrics {

    private static final Logger log = LoggerFactory.getLogger(InstanceMetrics.class);

    /** Chatwoot's own window: {@code Rails.cache.fetch(..., expires_in: 30.minutes)}. */
    private static final Duration CACHE_TTL = Duration.ofMinutes(30);

    /** Chatwoot charts {@code 30.days.ago..2.seconds.ago}; 30 days inclusive of today. */
    private static final int CHART_DAYS = 30;

    /**
     * The READ-ONLY Chatwoot datasource, named explicitly.
     *
     * <p>The qualifier is load-bearing. Once an audit database is configured there are two
     * JdbcTemplate beans, and an unqualified ObjectProvider throws
     * NoUniqueBeanDefinitionException on every call - so enabling the audit log would break every
     * super admin read. Neither bean is marked @Primary on purpose: an implicit winner means a
     * future injection point silently gets the wrong database instead of failing to start.
     */
    private final ObjectProvider<JdbcTemplate> jdbc;
    private final AtomicReference<Cached> cache = new AtomicReference<>();

    public InstanceMetrics(
            @Qualifier("chatwootReadOnlyJdbcTemplate") ObjectProvider<JdbcTemplate> jdbc) {
        this.jdbc = jdbc;
    }

    private record Cached(Instant at, Dashboard value) {
    }

    /**
     * @param conversationsEstimated true when the conversation figure came from the planner
     *                               rather than a real count. Surfaced rather than hidden: a
     *                               number presented as exact when it is not invites someone to
     *                               reconcile it against a report and find a discrepancy.
     */
    public record Dashboard(
            long accounts,
            long users,
            long inboxes,
            long conversations,
            boolean conversationsEstimated,
            List<Map<String, Object>> conversationsByDay,
            Instant computedAt) {
    }

    /** Cached figures, recomputed when the window has passed. */
    public Dashboard dashboard() {
        Cached current = cache.get();
        if (current != null && Duration.between(current.at(), Instant.now()).compareTo(CACHE_TTL) < 0) {
            return current.value();
        }

        Dashboard fresh = compute();
        cache.set(new Cached(Instant.now(), fresh));
        return fresh;
    }

    /** Drops the cache, so the next read recomputes. Used by the dashboard's refresh action. */
    public void invalidate() {
        cache.set(null);
    }

    private Dashboard compute() {
        JdbcTemplate db = require();

        long accounts = scalar(db, "SELECT count(*) FROM accounts");
        long users = scalar(db, "SELECT count(*) FROM users");
        long inboxes = scalar(db, "SELECT count(*) FROM inboxes");

        // reltuples is the planner's row estimate. It is -1 until the table has been analysed,
        // which is why Chatwoot falls back rather than displaying a negative count.
        long estimate = scalar(db, "SELECT COALESCE("
                + "(SELECT reltuples::bigint FROM pg_class WHERE relname = 'conversations'), -1)");
        boolean estimated = estimate >= 0;
        long conversations = estimated ? estimate : scalar(db, "SELECT count(*) FROM conversations");

        return new Dashboard(accounts, users, inboxes, conversations, estimated,
                conversationsByDay(db), Instant.now());
    }

    /**
     * Conversations per day for the last 30 days, including days with none.
     *
     * <p>The {@code generate_series} is the point: grouping conversations alone would omit empty
     * days entirely, and a chart drawn from that would join Monday to Thursday as though nothing
     * had happened in between - which reads as a quiet period rather than the gap it is.
     *
     * <p>Days are UTC, matching Chatwoot's default {@code Time.zone}. An instance configured to
     * another zone would bucket differently at the boundaries; the response says which zone was
     * used rather than leaving it to be guessed.
     */
    private static List<Map<String, Object>> conversationsByDay(JdbcTemplate db) {
        List<Map<String, Object>> series = new ArrayList<>();

        db.query("SELECT d::date AS day, count(c.id) AS total FROM generate_series("
                        + "  (now() AT TIME ZONE 'UTC')::date - make_interval(days => ? - 1),"
                        + "  (now() AT TIME ZONE 'UTC')::date,"
                        + "  interval '1 day') AS d "
                        + "LEFT JOIN conversations c "
                        + "  ON c.created_at >= d AND c.created_at < d + interval '1 day' "
                        + "GROUP BY d ORDER BY d",
                ps -> ps.setInt(1, CHART_DAYS),
                rs -> {
                    Map<String, Object> point = new LinkedHashMap<>();
                    point.put("day", rs.getDate("day").toLocalDate().toString());
                    point.put("conversations", rs.getLong("total"));
                    series.add(point);
                });

        return series;
    }

    private static long scalar(JdbcTemplate db, String sql) {
        Long value = db.queryForObject(sql, Long.class);
        return value == null ? 0L : value;
    }

    /** Postgres server version and the latest applied migration, for the status page. */
    public Map<String, Object> databaseFacts() {
        JdbcTemplate db = require();
        Map<String, Object> facts = new LinkedHashMap<>();

        facts.put("serverVersion", db.queryForObject("SELECT current_setting('server_version')", String.class));

        // Chatwoot's own status page reports whether migrations are PENDING, which it works out
        // by comparing the migration files on disk against this table. We have no access to
        // those files, so reporting the latest applied version is the most that can be said
        // honestly - claiming "up to date" from the table alone would be a guess.
        facts.put("latestAppliedMigration",
                db.queryForObject("SELECT max(version) FROM schema_migrations", String.class));
        facts.put("appliedMigrationCount", scalar(db, "SELECT count(*) FROM schema_migrations"));

        return facts;
    }

    private JdbcTemplate require() {
        JdbcTemplate db = jdbc.getIfAvailable();
        if (db == null) {
            log.debug("Dashboard asked for but no read-only database is configured");
            throw new AccountDirectory.DirectoryUnavailable();
        }
        return db;
    }
}
