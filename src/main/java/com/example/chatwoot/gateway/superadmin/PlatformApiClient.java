package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.databind.JsonNode;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Every super admin WRITE goes through here, into Chatwoot's Platform API.
 *
 * <p>Writing to the database directly would be easy and wrong. Chatwoot does real work in model
 * callbacks and background jobs: creating an account dispatches {@code account.created}, and
 * deleting one goes through {@code DeleteObjectJob} rather than leaving orphaned conversations,
 * inboxes and memberships behind. A raw INSERT or DELETE skips all of it silently, and the
 * damage only becomes visible much later.
 *
 * <p>The token authenticates as a {@code PlatformApp} and is effectively instance-wide. It is
 * attached here, server-side, and must never appear in a response, a log line, or a commit.
 *
 * <p><b>Permissibles.</b> Chatwoot refuses show/update/destroy on any resource not registered in
 * {@code platform_app_permissibles}, answering 401 with "Non permissible resource" - which reads
 * like an authentication failure and is not one. {@link PlatformAccessDenied} exists to carry
 * that distinction up to the operator intact.
 */
@Component
public class PlatformApiClient {

    private static final Logger log = LoggerFactory.getLogger(PlatformApiClient.class);

    private final RestClient restClient;
    private final boolean configured;

    public PlatformApiClient(GatewayProperties properties, RestClient.Builder builder) {
        GatewayProperties.Platform platform = properties.platform();
        this.configured = platform != null && platform.isConfigured();

        this.restClient = configured
                ? builder.baseUrl(platform.baseUrl())
                        .defaultHeader("api_access_token", platform.apiAccessToken())
                        .build()
                : null;

        if (!configured) {
            log.info("gateway.platform.* not configured; super admin writes are unavailable");
        }
    }

    /** Whether writes can be attempted at all. The status endpoint reports this. */
    public boolean isConfigured() {
        return configured;
    }

    /** Chatwoot refused the call. Carries its status and its own message. */
    public static class PlatformCallFailed extends RuntimeException {
        private final HttpStatusCode status;

        PlatformCallFailed(HttpStatusCode status, String message) {
            super(message);
            this.status = status;
        }

        public HttpStatusCode status() {
            return status;
        }
    }

    /**
     * The resource exists but this platform app was never granted it.
     *
     * <p>Separate from a plain failure because the fix is completely different: run the
     * permissibles backfill, rather than check the token.
     */
    public static class PlatformAccessDenied extends PlatformCallFailed {
        PlatformAccessDenied(String message) {
            super(HttpStatusCode.valueOf(403), message);
        }
    }

    /** Thrown when a write is attempted with no platform credentials configured. */
    public static class PlatformNotConfigured extends RuntimeException {
        PlatformNotConfigured() {
            super("Chatwoot Platform API is not configured; set gateway.platform.* to enable writes");
        }
    }

    public JsonNode getAccount(long id) {
        return call(() -> restClient.get().uri("/platform/api/v1/accounts/{id}", id)
                .retrieve().body(JsonNode.class));
    }

    public JsonNode createAccount(Map<String, Object> fields) {
        return call(() -> restClient.post().uri("/platform/api/v1/accounts")
                .body(nonNull(fields)).retrieve().body(JsonNode.class));
    }

    public JsonNode updateAccount(long id, Map<String, Object> fields) {
        return call(() -> restClient.patch().uri("/platform/api/v1/accounts/{id}", id)
                .body(nonNull(fields)).retrieve().body(JsonNode.class));
    }

    /**
     * Chatwoot answers immediately and deletes asynchronously via {@code DeleteObjectJob}, so a
     * successful return means "accepted", not "gone". The UI must not promise otherwise.
     */
    public void deleteAccount(long id) {
        call(() -> restClient.delete().uri("/platform/api/v1/accounts/{id}", id)
                .retrieve().body(String.class));
    }

    /**
     * Drops null values. A PATCH that sent {@code null} for every untouched field would blank
     * the account's domain and support email as a side effect of renaming it.
     */
    private static Map<String, Object> nonNull(Map<String, Object> fields) {
        Map<String, Object> out = new LinkedHashMap<>();
        fields.forEach((k, v) -> {
            if (v != null) {
                out.put(k, v);
            }
        });
        return out;
    }

    private <T> T call(java.util.function.Supplier<T> action) {
        if (!configured) {
            throw new PlatformNotConfigured();
        }
        try {
            return action.get();
        } catch (RestClientResponseException e) {
            String body = e.getResponseBodyAsString();

            // Chatwoot uses 401 for BOTH a bad token and an unregistered resource. Only the body
            // tells them apart, and conflating them sends the operator hunting the wrong problem.
            if (body != null && body.contains("Non permissible resource")) {
                throw new PlatformAccessDenied(
                        "This account is not registered with the platform app, so it cannot be modified. "
                                + "Run scripts/backfill-platform-permissibles.rb.");
            }

            log.warn("Platform API call failed: {} {}", e.getStatusCode(), summarise(body));
            throw new PlatformCallFailed(e.getStatusCode(), summarise(body));
        }
    }

    /** Never echoes a whole upstream body back to a browser; just enough to act on. */
    private static String summarise(String body) {
        if (body == null || body.isBlank()) {
            return "Chatwoot rejected the request";
        }
        try {
            JsonNode node = tools.jackson.databind.json.JsonMapper.builder().build().readTree(body);
            if (node.hasNonNull("error")) {
                return node.path("error").asText();
            }
            if (node.path("message").isTextual()) {
                return node.path("message").asText();
            }
        } catch (Exception ignored) {
            // Fall through.
        }
        return body.length() > 200 ? body.substring(0, 200) : body;
    }
}
