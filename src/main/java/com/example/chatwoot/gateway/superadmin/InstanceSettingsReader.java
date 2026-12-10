package com.example.chatwoot.gateway.superadmin;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads Chatwoot's 116 {@code installation_configs} as an inventory - names, editability and
 * restart requirements - with values shown only where that is demonstrably safe.
 *
 * <p><b>Why most values are never read.</b> This table holds the instance's live credentials:
 * {@code FB_APP_SECRET}, {@code WHATSAPP_APP_SECRET}, {@code GOOGLE_OAUTH_CLIENT_SECRET},
 * {@code SHOPIFY_PARTNER_ACCESS_TOKEN}, {@code CAPTAIN_OPEN_AI_API_KEY},
 * {@code FIREBASE_CREDENTIALS}, {@code VAPID_KEYS} and more. A name-matching mask that got one
 * wrong would put a production secret in a browser, and possibly a log. So the decision is not
 * "mask on the way out" but "do not select it in the first place".
 *
 * <p><b>Where the rule lives.</b> In the SQL, not in Java. The query can only return a value for
 * a name in {@link #DISPLAYABLE} or for one whose value is literally {@code true} or
 * {@code false}. A later change to the mapping code cannot widen that, because the value is not
 * in the result set to begin with.
 *
 * <p>Booleans are included because they are the most useful thing on this page - which features
 * are switched on - and a boolean cannot be a secret.
 *
 * <p>Writing is out of scope by {@code S18}: the Platform API has nothing for these, and a direct
 * write would have to hand-replicate the YAML {@code {value:}} shape and the
 * {@code V1:GLOBAL_CONFIG:*} Redis bust that {@code after_commit :clear_cache} performs, while
 * still skipping validations such as the SAML guard.
 */
@Component
public class InstanceSettingsReader {

    /**
     * Chatwoot's {@code InstallationConfig::RESTART_REQUIRED_CONFIG_KEYS}, copied verbatim.
     *
     * <p>Changing one of these in Chatwoot's super admin has no effect until the process
     * restarts, which is the kind of thing that costs an afternoon if nobody says so.
     */
    private static final Set<String> RESTART_REQUIRED = Set.of(
            "CAPTAIN_OPEN_AI_API_KEY",
            "CAPTAIN_OPEN_AI_ENDPOINT",
            "CAPTAIN_OPEN_AI_MODEL",
            "LANGFUSE_BASE_URL",
            "LANGFUSE_PUBLIC_KEY",
            "LANGFUSE_SECRET_KEY",
            "OTEL_PROVIDER");

    /**
     * Names whose values may be displayed: branding, public identifiers, API versions, limits and
     * provider/model names.
     *
     * <p>An allowlist rather than a denylist, deliberately. A denylist is wrong by default - every
     * config Chatwoot adds in a future version would be shown until somebody noticed. This is
     * wrong in the harmless direction: a new config is hidden until it is reviewed.
     *
     * <p>Client and app IDs are here because they are public by design - they travel through the
     * browser in OAuth flows. The matching secrets are not. Webhook URLs are excluded even though
     * they look harmless: a signed webhook URL can carry a token in its path.
     */
    private static final Set<String> DISPLAYABLE = Set.of(
            "BRAND_NAME", "BRAND_URL", "WIDGET_BRAND_URL", "LOGO", "LOGO_DARK", "LOGO_THUMBNAIL",
            "TERMS_URL", "PRIVACY_URL", "LOGOUT_REDIRECT_LINK", "DISPLAY_MANIFEST",
            "DEPLOYMENT_ENV", "INSTALLATION_NAME", "INSTALLATION_PRICING_PLAN",
            "INSTALLATION_PRICING_PLAN_QUANTITY",
            "API_CHANNEL_NAME", "MAILER_SUPPORT_EMAIL", "MAILER_INBOUND_EMAIL_DOMAIN",
            "FACEBOOK_API_VERSION", "INSTAGRAM_API_VERSION", "WHATSAPP_API_VERSION",
            "TIKTOK_API_VERSION", "NOTION_VERSION", "SHOPIFY_PARTNER_API_VERSION",
            "CAPTAIN_OPEN_AI_MODEL", "CAPTAIN_EMBEDDING_MODEL", "CAPTAIN_OPEN_AI_ENDPOINT",
            "OTEL_PROVIDER", "LANGFUSE_BASE_URL",
            "MAXIMUM_FILE_UPLOAD_SIZE", "WEBHOOK_TIMEOUT", "EMAIL_PROCESSING_TIMEOUT_SECONDS",
            "ACCOUNT_EMAILS_LIMIT", "WIDGET_TOKEN_EXPIRY",
            "FB_APP_ID", "INSTAGRAM_APP_ID", "WHATSAPP_APP_ID", "TIKTOK_APP_ID", "AZURE_APP_ID",
            "GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_REDIRECT_URI", "SLACK_CLIENT_ID",
            "NOTION_CLIENT_ID", "LINEAR_CLIENT_ID", "SHOPIFY_CLIENT_ID",
            "SHOPIFY_PARTNER_APP_ID", "SHOPIFY_PARTNER_ORGANIZATION_ID", "SHOPIFY_APP_STORE_URL",
            "HCAPTCHA_SITE_KEY", "CLOUDFLARE_ZONE_ID", "FIREBASE_PROJECT_ID",
            "WHATSAPP_CONFIGURATION_ID", "BLOCKED_EMAIL_DOMAINS", "INACTIVE_WHATSAPP_NUMBERS");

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

    public InstanceSettingsReader(
            @Qualifier("chatwootReadOnlyJdbcTemplate") ObjectProvider<JdbcTemplate> jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * Every installation config, name-ordered.
     *
     * <p>Each entry carries {@code editable} (Chatwoot's {@code locked = false} scope),
     * {@code restartRequired}, and either a {@code value} or {@code masked: true}.
     */
    public List<Map<String, Object>> settings() {
        JdbcTemplate db = require();
        List<Map<String, Object>> out = new ArrayList<>();

        // The two CASE arms below are the whole security of this feature. Outside them the
        // query returns NULL, so there is no value in the result set to leak by accident.
        //
        // serialized_value is a jsonb column holding a Ruby-flavoured YAML document as a JSON
        // STRING, e.g. "--- !ruby/hash:ActiveSupport::HashWithIndifferentAccess | value: Chatwoot"
        // with escaped newlines.
        //
        // The '#>> {}' decodes that JSON string first, so the escapes become real newlines.
        // Matching the raw ::text instead meant trimming a literal backslash-n PAIR, which also
        // ate a trailing letter n from any value ending in one: 'json' became 'jso'.
        //
        // The 200-character cap stops an array-valued config from bloating the page.
        db.query("SELECT name, locked, "
                        + "  CASE "
                        + "    WHEN (serialized_value #>> '{}') ~ 'value: true' THEN 'true' "
                        + "    WHEN (serialized_value #>> '{}') ~ 'value: false' THEN 'false' "
                        + "    WHEN name = ANY (?) THEN left(btrim("
                        + "      split_part(serialized_value #>> '{}', 'value:', 2), E' \n\r\t'), 200) "
                        + "    ELSE NULL "
                        + "  END AS display_value "
                        + "FROM installation_configs ORDER BY name",
                ps -> ps.setArray(1, ps.getConnection()
                        .createArrayOf("text", DISPLAYABLE.toArray())),
                rs -> {
                    String name = rs.getString("name");
                    String value = rs.getString("display_value");

                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("name", name);
                    // Chatwoot's `scope :editable, -> { where(locked: false) }`. A locked config
                    // cannot be changed even in Chatwoot's own super admin.
                    entry.put("editable", !rs.getBoolean("locked"));
                    entry.put("restartRequired", RESTART_REQUIRED.contains(name));

                    if (value == null || value.isEmpty()) {
                        entry.put("masked", true);
                        entry.put("value", null);
                    } else {
                        entry.put("masked", false);
                        entry.put("value", value);
                    }
                    out.add(entry);
                });

        return out;
    }

    /**
     * Platform apps, by name only.
     *
     * <p>Their access tokens live in {@code access_tokens} and are deliberately not read: one of
     * them is the credential this gateway itself authenticates with, and it is instance-wide.
     * The permissible counts are included because "granted nothing" is the usual explanation for
     * a write being refused.
     */
    public List<Map<String, Object>> platformApps() {
        return require().query(
                "SELECT p.id, p.name, p.created_at, "
                        + "  (SELECT count(*) FROM platform_app_permissibles x "
                        + "    WHERE x.platform_app_id = p.id AND x.permissible_type = 'Account') AS accounts, "
                        + "  (SELECT count(*) FROM platform_app_permissibles x "
                        + "    WHERE x.platform_app_id = p.id AND x.permissible_type = 'User') AS users "
                        + "FROM platform_apps p ORDER BY p.id",
                (rs, i) -> {
                    Map<String, Object> app = new LinkedHashMap<>();
                    app.put("id", rs.getLong("id"));
                    app.put("name", rs.getString("name"));
                    app.put("createdAt", String.valueOf(rs.getTimestamp("created_at").toInstant()));
                    app.put("grantedAccounts", rs.getLong("accounts"));
                    app.put("grantedUsers", rs.getLong("users"));
                    return app;
                });
    }

    private JdbcTemplate require() {
        JdbcTemplate db = jdbc.getIfAvailable();
        if (db == null) {
            throw new AccountDirectory.DirectoryUnavailable();
        }
        return db;
    }
}
