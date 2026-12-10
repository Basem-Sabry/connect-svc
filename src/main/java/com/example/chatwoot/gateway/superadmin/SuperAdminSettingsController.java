package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Instance settings and platform apps, both read-only.
 *
 * <p>Read-only is a decision, not an omission - see {@code S18}. Writing an installation config
 * means hand-replicating the YAML {@code {value:}} shape of {@code serialized_value} and the
 * {@code V1:GLOBAL_CONFIG:*} Redis bust that {@code after_commit :clear_cache} performs, while
 * still skipping model validations such as the guard that refuses to disable SAML SSO while SAML
 * users exist. The Platform API offers nothing for any of it.
 *
 * <p>So this reports what the instance is configured to do, and hands editing back to Chatwoot's
 * own super admin via a link. Most values are not read at all; see {@link InstanceSettingsReader}.
 */
@RestController
@RequestMapping("/api/superadmin")
public class SuperAdminSettingsController {

    private final InstanceSettingsReader reader;
    private final GatewayProperties properties;

    public SuperAdminSettingsController(InstanceSettingsReader reader, GatewayProperties properties) {
        this.reader = reader;
        this.properties = properties;
    }

    @GetMapping("/settings")
    public Map<String, Object> settings() {
        List<Map<String, Object>> entries = reader.settings();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("settings", entries);
        body.put("total", entries.size());
        body.put("editableCount", entries.stream()
                .filter(e -> Boolean.TRUE.equals(e.get("editable"))).count());
        body.put("maskedCount", entries.stream()
                .filter(e -> Boolean.TRUE.equals(e.get("masked"))).count());

        // Chatwoot's own super admin, where these can actually be changed. Built from the
        // configured base URL rather than hard-coded, so it is right in every environment.
        body.put("editInChatwootUrl", properties.chatwoot().baseUrl() + "/super_admin/settings");

        body.put("readOnlyReason",
                "Changing an installation config has two side effects outside the row itself: the "
                        + "YAML {value:} shape of serialized_value, and the Redis cache bust that "
                        + "after_commit :clear_cache performs. The Platform API exposes neither, and a "
                        + "direct write would also skip validations such as the SAML SSO guard. Editing "
                        + "therefore stays in Chatwoot's own super admin.");

        body.put("maskingReason",
                "This table holds the instance's live credentials. Values are read only for an "
                        + "explicit allowlist of public settings and for booleans; everything else is "
                        + "never selected from the database at all.");

        return body;
    }

    /**
     * Platform apps, read-only.
     *
     * <p>Creating one is not offered: {@code PlatformApp} generates its {@code AccessToken}
     * through a model callback, and that token is instance-wide god-mode. A raw insert would
     * produce an app that cannot authenticate; routing it through Chatwoot's super admin means
     * the token is shown to whoever is authorised there, and never passes through here.
     */
    @GetMapping("/platform-apps")
    public Map<String, Object> platformApps() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("apps", reader.platformApps());
        body.put("manageInChatwootUrl", properties.chatwoot().baseUrl() + "/super_admin/platform_apps");
        body.put("readOnlyReason",
                "A platform app's access token is created by a model callback and is instance-wide. "
                        + "It is neither created nor read here; Chatwoot's own super admin shows it to "
                        + "whoever is authorised to see it.");
        return body;
    }
}
