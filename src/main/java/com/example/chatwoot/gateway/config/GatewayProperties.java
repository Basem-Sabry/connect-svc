package com.example.chatwoot.gateway.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

/** Configuration for the gateway: where Chatwoot is, who may call us, and how sessions behave. */
@Validated
@ConfigurationProperties(prefix = "gateway")
public record GatewayProperties(
        Chatwoot chatwoot, Cors cors, Session session, Webhook webhook,
        Platform platform, ChatwootDb chatwootDb, AuditDb auditDb, Agents agents) {

    public record Webhook(
            /**
             * Signing secrets of every Chatwoot webhook and API channel that posts here.
             *
             * A LIST rather than one value because Chatwoot issues a separate secret per
             * webhook and per API channel (has_secure_token :secret). With a single value, any
             * sender other than the configured one fails verification - and for an API inbox a
             * rejected delivery marks the agent message failed, so the symptom would be
             * confusing and remote from the cause.
             *
             * Empty disables verification, which is acceptable only on a closed dev machine.
             */
            List<String> secrets) {
    }

    public record Chatwoot(
            /** Base URL of the Chatwoot deployment, no trailing slash. */
            @NotBlank String baseUrl,
            /** WebSocket URL for ActionCable. Derived from baseUrl when blank. */
            String cableUrl) {

        /** `http://host` becomes `ws://host/cable`, `https://` becomes `wss://`. */
        public String resolvedCableUrl() {
            if (cableUrl != null && !cableUrl.isBlank()) {
                return cableUrl;
            }
            return baseUrl.replaceFirst("^http", "ws") + "/cable";
        }
    }

    public record Cors(List<String> allowedOrigins) {
    }

    public record Session(
            String cookieName,
            Duration ttl,
            boolean secure,
            String sameSite) {
    }

    /**
     * Credentials for Chatwoot's Platform API, used by the super admin surface for every WRITE.
     *
     * <p>The token belongs to a {@code PlatformApp} and is effectively instance-wide: it can
     * create, modify and delete accounts and users. It must never be sent to a browser, written
     * to a log, or committed. Real values live in application-local.yml, which is gitignored.
     *
     * <p>A PlatformApp may only act on resources registered in {@code platform_app_permissibles},
     * so an existing account is invisible to this API until it is backfilled. See
     * scripts/backfill-platform-permissibles.rb in the docs repo.
     */
    public record Platform(
            /** Usually the same host as chatwoot.base-url. Blank disables the super admin writes. */
            String baseUrl,
            /** PlatformApp access token, sent as the `api_access_token` header. */
            String apiAccessToken) {

        public boolean isConfigured() {
            return baseUrl != null && !baseUrl.isBlank()
                    && apiAccessToken != null && !apiAccessToken.isBlank();
        }
    }

    /**
     * Portal agent provisioning.
     *
     * @param allowPreconfirmed whether an account ADMINISTRATOR may create an agent that is
     *     already confirmed, with a password the admin chooses, instead of Chatwoot's email
     *     invitation.
     *
     *     <p>Default true. It is a flag at all because the capability has a cost: creating a
     *     confirmed user is only possible through the PlatformApp token, which is instance-wide,
     *     so honouring this request means the gateway briefly exercises instance-level privilege
     *     on behalf of an account-scoped administrator. The account-scoped membership call that
     *     follows is what keeps authorization, seat limits and roles in Chatwoot's hands, and
     *     every provision is audited - but a single property that switches the whole thing off
     *     without a deploy is worth having if it is ever abused.
     *
     *     <p>Turning it off leaves Chatwoot's invitation flow, which is the only flow today.
     */
    public record Agents(boolean allowPreconfirmed) {

        /** Boot binds a missing section to null, and the default has to survive that. */
        public static Agents orDefault(Agents configured) {
            return configured == null ? new Agents(true) : configured;
        }
    }

    /**
     * A READ-ONLY connection to Chatwoot's Postgres, for the super admin lists and counts.
     *
     * <p>It exists because Chatwoot's Platform API cannot serve them: it has no endpoint to list
     * users at all, and its account index returns only this app's permissibles. Chatwoot's own
     * super admin reads the same tables directly.
     *
     * <p>Reads only. Every mutation goes through the Platform API so that Chatwoot's model
     * callbacks and background jobs still run - account creation dispatches events, and deletion
     * goes through DeleteObjectJob rather than leaving orphaned rows behind.
     *
     * <p>Blank url leaves the datasource unconfigured and the gateway starts normally without it.
     */
    public record ChatwootDb(String url, String username, String password) {

        public boolean isConfigured() {
            return url != null && !url.isBlank();
        }
    }

    /**
     * A WRITABLE connection to a database the gateway owns, holding the super admin audit log.
     *
     * <p>Deliberately separate from {@link ChatwootDb}. That one is read-only in three
     * independent layers; giving it a writable role to carry this table would undo all three,
     * and would put a gateway-owned table inside a schema Chatwoot migrates.
     *
     * <p>Blank url leaves the audit log non-durable: records go to the application log only, the
     * gateway warns at startup, and the audit endpoint reports {@code durable: false}.
     */
    public record AuditDb(String url, String username, String password) {

        public boolean isConfigured() {
            return url != null && !url.isBlank();
        }
    }
}
