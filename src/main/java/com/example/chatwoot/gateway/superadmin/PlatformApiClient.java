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

    // --- users ---------------------------------------------------------------------------------

    public JsonNode getUser(long id) {
        return call(() -> restClient.get().uri("/platform/api/v1/users/{id}", id)
                .retrieve().body(JsonNode.class));
    }

    public JsonNode createUser(Map<String, Object> fields) {
        return call(() -> restClient.post().uri("/platform/api/v1/users")
                .body(nonNull(fields)).retrieve().body(JsonNode.class));
    }

    public JsonNode updateUser(long id, Map<String, Object> fields) {
        return call(() -> restClient.patch().uri("/platform/api/v1/users/{id}", id)
                .body(nonNull(fields)).retrieve().body(JsonNode.class));
    }

    /** Queued through {@code DeleteObjectJob}, like account deletion. */
    public void deleteUser(long id) {
        call(() -> restClient.delete().uri("/platform/api/v1/users/{id}", id)
                .retrieve().body(String.class));
    }

    /**
     * Fetches the credential used to view Chatwoot as this user.
     *
     * <p>This endpoint, not {@code users#login}, and the difference is not cosmetic.
     * {@code users#login} returns an SSO link whose token Chatwoot marks {@code 'normal'}, because
     * only {@code generate_sso_link_with_impersonation} marks one {@code 'impersonation'} and that
     * is reachable solely from Chatwoot's own Administrate view. Redeeming a {@code 'normal'}
     * token at {@code POST /auth/sign_in} then runs the full password-login path, which:
     *
     * <ul>
     *   <li>calls {@code enforce_session_limit_for_password_login} - and since our request carries
     *       no browser user agent, that calls {@code evict_oldest_session}, <b>signing the real
     *       person out of one of their own devices</b> once they hold 25 tokens; and</li>
     *   <li>calls {@code track_user_session}, recording the operator's visit as a session of the
     *       user's own, from the gateway's address.</li>
     * </ul>
     *
     * <p>{@code users#token} touches none of that: it reads the user's existing access token and
     * renders it. No sign-in, no eviction, no session row.
     *
     * <p><b>The cost of that choice.</b> What comes back is the user's permanent personal access
     * token, not a short-lived device token, so it cannot be revoked without also breaking that
     * user's own API access. It is held only in the gateway session, never logged and never sent
     * to the browser - the same handling as every other Chatwoot token here.
     */
    public JsonNode impersonationToken(long userId) {
        return call(() -> restClient.post().uri("/platform/api/v1/users/{id}/token", userId)
                .retrieve().body(JsonNode.class));
    }

    // --- agent bots ----------------------------------------------------------------------------

    /**
     * One agent bot, as Chatwoot serialises it.
     *
     * <p><b>This response contains the bot's access token</b> - the jbuilder ends with
     * {@code json.access_token resource.access_token.token}. The caller decides what to do with
     * that; see {@code SuperAdminAgentBotsController}. It must never be logged.
     */
    public JsonNode getAgentBot(long id) {
        return call(() -> restClient.get().uri("/platform/api/v1/agent_bots/{id}", id)
                .retrieve().body(JsonNode.class));
    }

    public JsonNode createAgentBot(Map<String, Object> fields) {
        return call(() -> restClient.post().uri("/platform/api/v1/agent_bots")
                .body(nonNull(fields)).retrieve().body(JsonNode.class));
    }

    public JsonNode updateAgentBot(long id, Map<String, Object> fields) {
        return call(() -> restClient.patch().uri("/platform/api/v1/agent_bots/{id}", id)
                .body(nonNull(fields)).retrieve().body(JsonNode.class));
    }

    /**
     * Deletes a bot.
     *
     * <p>Unlike accounts and users this is {@code @resource.destroy!} rather than a queued
     * {@code DeleteObjectJob}, so it really is gone when this returns.
     */
    public void deleteAgentBot(long id) {
        call(() -> restClient.delete().uri("/platform/api/v1/agent_bots/{id}", id)
                .retrieve().body(String.class));
    }

    // --- memberships ---------------------------------------------------------------------------

    /**
     * Adds a user to an account, or changes their role in it.
     *
     * <p>Chatwoot's endpoint is {@code find_or_initialize_by(user_id:)} followed by
     * {@code update!}, so one call covers both. Note that it needs BOTH the account and the user
     * to be permissible.
     */
    public JsonNode putMembership(long accountId, long userId, String role) {
        return call(() -> restClient.post()
                .uri("/platform/api/v1/accounts/{id}/account_users", accountId)
                .body(Map.of("user_id", userId, "role", role))
                .retrieve().body(JsonNode.class));
    }

    /**
     * Removes a user from an account.
     *
     * <p>Chatwoot routes this as a DELETE on the <b>collection</b> with the user id in the body,
     * not as a DELETE on a member path - see {@code collection { delete :destroy }} in routes.rb.
     * A member-path DELETE would 404.
     */
    public void removeMembership(long accountId, long userId) {
        call(() -> restClient.method(org.springframework.http.HttpMethod.DELETE)
                .uri("/platform/api/v1/accounts/{id}/account_users", accountId)
                .body(Map.of("user_id", userId))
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
