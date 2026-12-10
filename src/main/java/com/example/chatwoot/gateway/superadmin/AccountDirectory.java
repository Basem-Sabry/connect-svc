package com.example.chatwoot.gateway.superadmin;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads the account list straight from Chatwoot's Postgres.
 *
 * <p>Not from the Platform API, because its account index returns only this platform app's
 * permissibles. An account created in Chatwoot's own super admin would simply be missing - and a
 * list that silently omits tenants is worse than no list at all.
 *
 * <p>Reading the database instead surfaces that divergence rather than hiding it: every account
 * appears, and {@code manageable} says whether a WRITE to it would succeed. An operator then
 * learns why an account is read-only before attempting the edit, instead of meeting Chatwoot's
 * "Non permissible resource" error afterwards.
 *
 * <p>Read-only by construction: the pool opens connections read-only and the role is granted
 * SELECT alone. There is deliberately no write method here.
 */
@Component
public class AccountDirectory {

    /** Bounded so an operator cannot ask for the whole table in one request. */
    private static final int MAX_PAGE_SIZE = 100;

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

    public AccountDirectory(
            @Qualifier("chatwootReadOnlyJdbcTemplate") ObjectProvider<JdbcTemplate> jdbc) {
        this.jdbc = jdbc;
    }

    /** Thrown when no read-only datasource is configured; the controller turns it into a 503. */
    public static class DirectoryUnavailable extends RuntimeException {
        DirectoryUnavailable() {
            super("No read-only Chatwoot database is configured; set gateway.chatwoot-db.*");
        }
    }

    public boolean isAvailable() {
        return jdbc.getIfAvailable() != null;
    }

    public record Page(List<Map<String, Object>> accounts, int total, int page, int pageSize) {
    }

    /**
     * One page of accounts, newest first, optionally filtered by name.
     *
     * <p>Counts are fetched in three grouped queries restricted to the ids on THIS page, rather
     * than as correlated subqueries per row. On an instance with many conversations the
     * per-row form degrades badly, and it is the kind of query that looks fine against seed data.
     */
    public Page list(String query, int page, int pageSize) {
        JdbcTemplate db = require();

        int size = Math.clamp(pageSize, 1, MAX_PAGE_SIZE);
        int current = Math.max(page, 1);
        int offset = (current - 1) * size;

        String where = (query == null || query.isBlank()) ? "" : " WHERE a.name ILIKE ?";
        Object[] filterArgs = where.isEmpty() ? new Object[0] : new Object[] { "%" + query.trim() + "%" };

        Integer total = db.queryForObject(
                "SELECT count(*) FROM accounts a" + where, Integer.class, filterArgs);

        Object[] pageArgs = new Object[filterArgs.length + 2];
        System.arraycopy(filterArgs, 0, pageArgs, 0, filterArgs.length);
        pageArgs[filterArgs.length] = size;
        pageArgs[filterArgs.length + 1] = offset;

        List<Map<String, Object>> rows = db.query(
                "SELECT a.id, a.name, a.status, a.domain, a.support_email, a.created_at "
                        + "FROM accounts a" + where + " ORDER BY a.id DESC LIMIT ? OFFSET ?",
                (rs, i) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getLong("id"));
                    row.put("name", rs.getString("name"));
                    row.put("status", statusName(rs.getObject("status", Integer.class)));
                    row.put("domain", rs.getString("domain"));
                    row.put("supportEmail", rs.getString("support_email"));
                    row.put("createdAt", String.valueOf(rs.getTimestamp("created_at").toInstant()));
                    return row;
                },
                pageArgs);

        decorate(db, rows);
        return new Page(rows, total == null ? 0 : total, current, size);
    }

    /** One account, or empty when no such row exists. */
    public Optional<Map<String, Object>> find(long id) {
        Page page = new Page(require().query(
                "SELECT a.id, a.name, a.status, a.domain, a.support_email, a.created_at "
                        + "FROM accounts a WHERE a.id = ?",
                (rs, i) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getLong("id"));
                    row.put("name", rs.getString("name"));
                    row.put("status", statusName(rs.getObject("status", Integer.class)));
                    row.put("domain", rs.getString("domain"));
                    row.put("supportEmail", rs.getString("support_email"));
                    row.put("createdAt", String.valueOf(rs.getTimestamp("created_at").toInstant()));
                    return row;
                },
                id), 0, 1, 1);

        if (page.accounts().isEmpty()) {
            return Optional.empty();
        }
        decorate(require(), page.accounts());
        return Optional.of(page.accounts().get(0));
    }

    /** Adds per-account counts and the manageable flag to rows already fetched. */
    private void decorate(JdbcTemplate db, List<Map<String, Object>> rows) {
        if (rows.isEmpty()) {
            return;
        }
        List<Long> ids = rows.stream().map(r -> (Long) r.get("id")).toList();
        Map<Long, Long> users = countBy(db, "account_users", ids);
        Map<Long, Long> inboxes = countBy(db, "inboxes", ids);
        Map<Long, Long> conversations = countBy(db, "conversations", ids);
        Map<Long, Boolean> manageable = manageable(db, ids);

        for (Map<String, Object> row : rows) {
            long id = (Long) row.get("id");
            row.put("userCount", users.getOrDefault(id, 0L));
            row.put("inboxCount", inboxes.getOrDefault(id, 0L));
            row.put("conversationCount", conversations.getOrDefault(id, 0L));
            // False means reads work but any WRITE will be refused by Chatwoot.
            row.put("manageable", manageable.getOrDefault(id, false));
        }
    }

    private static Map<Long, Long> countBy(JdbcTemplate db, String table, List<Long> ids) {
        // Table name is a compile-time constant from this class only - never caller input.
        Map<Long, Long> out = new HashMap<>();
        db.query("SELECT account_id, count(*) AS n FROM " + table
                        + " WHERE account_id = ANY (?) GROUP BY account_id",
                ps -> ps.setArray(1, ps.getConnection().createArrayOf("bigint", ids.toArray())),
                rs -> {
                    out.put(rs.getLong("account_id"), rs.getLong("n"));
                });
        return out;
    }

    private static Map<Long, Boolean> manageable(JdbcTemplate db, List<Long> ids) {
        Map<Long, Boolean> out = new HashMap<>();
        db.query("SELECT DISTINCT permissible_id FROM platform_app_permissibles "
                        + "WHERE permissible_type = 'Account' AND permissible_id = ANY (?)",
                ps -> ps.setArray(1, ps.getConnection().createArrayOf("bigint", ids.toArray())),
                rs -> {
                    out.put(rs.getLong("permissible_id"), true);
                });
        return out;
    }

    /** Mirrors Chatwoot's {@code enum :status, { active: 0, suspended: 1 }}. */
    private static String statusName(Integer status) {
        if (status == null) {
            return "active";
        }
        return switch (status) {
            case 1 -> "suspended";
            case 0 -> "active";
            // An unknown value must not be rendered as "active": that would show a suspended
            // tenant as healthy if Chatwoot ever adds a third state.
            default -> "unknown(" + status + ")";
        };
    }

    private JdbcTemplate require() {
        JdbcTemplate db = jdbc.getIfAvailable();
        if (db == null) {
            throw new DirectoryUnavailable();
        }
        return db;
    }
}
