package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads users and their memberships from Chatwoot's Postgres.
 *
 * <p>Unlike accounts, there is no choice to make here: the Platform API has <b>no users index
 * action at all</b> ({@code resources :users, only: [:create, :show, :update, :destroy]}). A user
 * can only be fetched by an id already known, so a console that needs to answer "who is on this
 * instance?" has to read the table.
 *
 * <p>Read-only by construction - see {@link AccountDirectory}.
 */
@Component
public class UserDirectory {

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

    public UserDirectory(
            @Qualifier("chatwootReadOnlyJdbcTemplate") ObjectProvider<JdbcTemplate> jdbc) {
        this.jdbc = jdbc;
    }

    public record Page(List<Map<String, Object>> users, int total, int page, int pageSize) {
    }

    public boolean isAvailable() {
        return jdbc.getIfAvailable() != null;
    }

    /**
     * Finds a user by email, case-insensitively.
     *
     * <p>Exists because Chatwoot's user create endpoint is {@code User.from_email(...) ||
     * User.new(...)}: posting an existing address returns that user instead of failing, with a
     * 200 that looks exactly like a successful creation. Checking first is the only way to tell
     * the operator which of the two actually happened.
     */
    public Optional<Map<String, Object>> findByEmail(String email) {
        if (email == null || email.isBlank()) {
            return Optional.empty();
        }
        List<Map<String, Object>> rows = require().query(
                "SELECT u.id, u.name, u.display_name, u.email, u.type, u.confirmed_at, u.created_at "
                        + "FROM users u WHERE lower(u.email) = lower(?)",
                (rs, i) -> row(rs), email.trim());

        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    /**
     * One page of users, newest first, optionally filtered by name or email.
     *
     * <p>Memberships are attached from a single join restricted to the ids on this page, for the
     * same reason the account counts are: a per-row query degrades once the table is large.
     */
    public Page list(String query, int page, int pageSize) {
        JdbcTemplate db = require();

        int size = Math.clamp(pageSize, 1, MAX_PAGE_SIZE);
        int current = Math.max(page, 1);
        int offset = (current - 1) * size;

        boolean filtered = query != null && !query.isBlank();
        // Parenthesised: without them, adding any further condition later would silently
        // widen the filter, because OR binds looser than AND.
        String where = filtered ? " WHERE (u.name ILIKE ? OR u.email ILIKE ?)" : "";
        Object[] filterArgs = filtered
                ? new Object[] { "%" + query.trim() + "%", "%" + query.trim() + "%" }
                : new Object[0];

        Integer total = db.queryForObject("SELECT count(*) FROM users u" + where, Integer.class, filterArgs);

        Object[] pageArgs = new Object[filterArgs.length + 2];
        System.arraycopy(filterArgs, 0, pageArgs, 0, filterArgs.length);
        pageArgs[filterArgs.length] = size;
        pageArgs[filterArgs.length + 1] = offset;

        List<Map<String, Object>> rows = db.query(
                "SELECT u.id, u.name, u.display_name, u.email, u.type, u.confirmed_at, u.created_at "
                        + "FROM users u" + where + " ORDER BY u.id DESC LIMIT ? OFFSET ?",
                (rs, i) -> row(rs), pageArgs);

        attachMemberships(db, rows);
        attachManageable(db, rows);
        return new Page(rows, total == null ? 0 : total, current, size);
    }

    public Optional<Map<String, Object>> find(long id) {
        JdbcTemplate db = require();
        List<Map<String, Object>> rows = db.query(
                "SELECT u.id, u.name, u.display_name, u.email, u.type, u.confirmed_at, u.created_at "
                        + "FROM users u WHERE u.id = ?",
                (rs, i) -> row(rs), id);

        if (rows.isEmpty()) {
            return Optional.empty();
        }
        attachMemberships(db, rows);
        attachManageable(db, rows);
        return Optional.of(rows.get(0));
    }

    /**
     * The user's memberships in the shape a session needs.
     *
     * <p>Used when starting an impersonation: Chatwoot's platform token endpoint returns the
     * credential and the user's name, but not which accounts they belong to, and the account
     * switcher and every account-scoped proxy path need exactly that.
     */
    public List<GatewaySession.AccountMembership> membershipsFor(long userId) {
        return require().query(
                "SELECT a.id, a.name, au.role FROM account_users au "
                        + "JOIN accounts a ON a.id = au.account_id WHERE au.user_id = ? ORDER BY a.id",
                (rs, i) -> new GatewaySession.AccountMembership(
                        rs.getLong("id"), rs.getString("name"), roleName(rs.getObject("role", Integer.class))),
                userId);
    }

    private static Map<String, Object> row(java.sql.ResultSet rs) throws java.sql.SQLException {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", rs.getLong("id"));
        row.put("name", rs.getString("name"));
        row.put("displayName", rs.getString("display_name"));
        row.put("email", rs.getString("email"));
        // Chatwoot models a super admin as single-table inheritance on users.type, so this is
        // how one is identified - there is no role or flag column for it.
        row.put("superAdmin", "SuperAdmin".equals(rs.getString("type")));
        row.put("confirmed", rs.getTimestamp("confirmed_at") != null);
        row.put("createdAt", String.valueOf(rs.getTimestamp("created_at").toInstant()));
        return row;
    }

    private void attachMemberships(JdbcTemplate db, List<Map<String, Object>> rows) {
        if (rows.isEmpty()) {
            return;
        }
        List<Long> ids = rows.stream().map(r -> (Long) r.get("id")).toList();
        Map<Long, List<Map<String, Object>>> byUser = new HashMap<>();

        db.query("SELECT au.user_id, a.id AS account_id, a.name, au.role, au.custom_role_id "
                        + "FROM account_users au JOIN accounts a ON a.id = au.account_id "
                        + "WHERE au.user_id = ANY (?) ORDER BY a.id",
                ps -> ps.setArray(1, ps.getConnection().createArrayOf("bigint", ids.toArray())),
                rs -> {
                    Map<String, Object> membership = new LinkedHashMap<>();
                    membership.put("accountId", rs.getLong("account_id"));
                    membership.put("accountName", rs.getString("name"));
                    membership.put("role", roleName(rs.getObject("role", Integer.class)));
                    // Present on enterprise instances. A membership carrying one is NOT a
                    // plain agent, whatever the role column says, so the id is surfaced
                    // rather than letting the label imply permissions the person may exceed.
                    Long customRole = rs.getObject("custom_role_id", Long.class);
                    membership.put("customRoleId", customRole);
                    byUser.computeIfAbsent(rs.getLong("user_id"), k -> new ArrayList<>()).add(membership);
                });

        for (Map<String, Object> row : rows) {
            row.put("memberships", byUser.getOrDefault((Long) row.get("id"), List.of()));
        }
    }

    /** False means readable but not writable - the platform app was never granted this user. */
    private void attachManageable(JdbcTemplate db, List<Map<String, Object>> rows) {
        if (rows.isEmpty()) {
            return;
        }
        List<Long> ids = rows.stream().map(r -> (Long) r.get("id")).toList();
        Map<Long, Boolean> granted = new HashMap<>();

        db.query("SELECT DISTINCT permissible_id FROM platform_app_permissibles "
                        + "WHERE permissible_type = 'User' AND permissible_id = ANY (?)",
                ps -> ps.setArray(1, ps.getConnection().createArrayOf("bigint", ids.toArray())),
                rs -> {
                    granted.put(rs.getLong("permissible_id"), true);
                });

        for (Map<String, Object> row : rows) {
            row.put("manageable", granted.getOrDefault((Long) row.get("id"), false));
        }
    }

    /** Mirrors Chatwoot's {@code enum role: { agent: 0, administrator: 1 }} on AccountUser. */
    private static String roleName(Integer role) {
        if (role == null) {
            return "agent";
        }
        return switch (role) {
            case 1 -> "administrator";
            case 0 -> "agent";
            // Never silently call an unknown role "agent": that would under-report someone's
            // access, which is the direction that hides a problem.
            default -> "unknown(" + role + ")";
        };
    }

    private JdbcTemplate require() {
        JdbcTemplate db = jdbc.getIfAvailable();
        if (db == null) {
            throw new AccountDirectory.DirectoryUnavailable();
        }
        return db;
    }
}
