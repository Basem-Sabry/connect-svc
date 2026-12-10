package com.example.chatwoot.gateway.superadmin;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads agent bots from the database.
 *
 * <p>Not from the Platform API's index, for the same reason as accounts: that action returns only
 * {@code @platform_app.platform_app_permissibles.where(permissible_type: 'AgentBot')}, so a bot
 * created anywhere else would be missing from the list.
 *
 * <p><b>Neither credential column is selected.</b> {@code agent_bots.secret} is never read here,
 * and the bot's access token lives in {@code access_tokens} and is not read either. The Platform
 * API's own bot JSON does include {@code access_token} - that is fetched only for a single bot,
 * on request, and the reasoning is in {@link SuperAdminAgentBotsController}.
 */
@Component
public class AgentBotDirectory {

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

    public AgentBotDirectory(
            @Qualifier("chatwootReadOnlyJdbcTemplate") ObjectProvider<JdbcTemplate> jdbc) {
        this.jdbc = jdbc;
    }

    public boolean isAvailable() {
        return jdbc.getIfAvailable() != null;
    }

    /** Every bot on the instance, newest first. */
    public List<Map<String, Object>> list() {
        return require().query(
                // account_id is nullable: a bot with no account is instance-wide, which is a
                // materially different thing and must not be rendered as a blank cell.
                "SELECT b.id, b.name, b.description, b.outgoing_url, b.bot_type, "
                        + "  b.account_id, a.name AS account_name, b.created_at, "
                        + "  EXISTS (SELECT 1 FROM platform_app_permissibles p "
                        + "    WHERE p.permissible_type = 'AgentBot' AND p.permissible_id = b.id) AS manageable "
                        + "FROM agent_bots b LEFT JOIN accounts a ON a.id = b.account_id "
                        + "ORDER BY b.id DESC",
                (rs, i) -> row(rs));
    }

    public Optional<Map<String, Object>> find(long id) {
        List<Map<String, Object>> rows = require().query(
                "SELECT b.id, b.name, b.description, b.outgoing_url, b.bot_type, "
                        + "  b.account_id, a.name AS account_name, b.created_at, "
                        + "  EXISTS (SELECT 1 FROM platform_app_permissibles p "
                        + "    WHERE p.permissible_type = 'AgentBot' AND p.permissible_id = b.id) AS manageable "
                        + "FROM agent_bots b LEFT JOIN accounts a ON a.id = b.account_id "
                        + "WHERE b.id = ?",
                (rs, i) -> row(rs), id);

        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    private static Map<String, Object> row(java.sql.ResultSet rs) throws java.sql.SQLException {
        Map<String, Object> bot = new LinkedHashMap<>();
        bot.put("id", rs.getLong("id"));
        bot.put("name", rs.getString("name"));
        bot.put("description", rs.getString("description"));
        bot.put("outgoingUrl", rs.getString("outgoing_url"));
        bot.put("botType", botType(rs.getObject("bot_type", Integer.class)));

        long accountId = rs.getLong("account_id");
        boolean global = rs.wasNull();
        bot.put("accountId", global ? null : accountId);
        bot.put("accountName", global ? null : rs.getString("account_name"));
        // Spelled out rather than inferred from a null account id by every caller.
        bot.put("global", global);

        bot.put("createdAt", String.valueOf(rs.getTimestamp("created_at").toInstant()));
        bot.put("manageable", rs.getBoolean("manageable"));
        return bot;
    }

    /** Chatwoot's {@code enum bot_type: { webhook: 0 }} - only one value exists today. */
    private static String botType(Integer type) {
        if (type == null) {
            return "webhook";
        }
        return switch (type) {
            case 0 -> "webhook";
            // A new bot type would behave differently; naming it "webhook" would be a lie that
            // the UI would then act on.
            default -> "unknown(" + type + ")";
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
