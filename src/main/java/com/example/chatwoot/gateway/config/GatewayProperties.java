package com.example.chatwoot.gateway.config;

import jakarta.validation.constraints.NotBlank;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

/** Configuration for the gateway: where Chatwoot is, who may call us, and how sessions behave. */
@Validated
@ConfigurationProperties(prefix = "gateway")
public record GatewayProperties(Chatwoot chatwoot, Cors cors, Session session, Webhook webhook) {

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
}
