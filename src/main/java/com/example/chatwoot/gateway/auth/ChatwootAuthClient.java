package com.example.chatwoot.gateway.auth;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Signs in against Chatwoot and reads back the two tokens the gateway then holds. */
@Component
public class ChatwootAuthClient {

    private static final Logger log = LoggerFactory.getLogger(ChatwootAuthClient.class);

    private final RestClient restClient;

    public ChatwootAuthClient(GatewayProperties properties, RestClient.Builder builder) {
        this.restClient = builder.baseUrl(properties.chatwoot().baseUrl()).build();
    }

    /** Thrown when Chatwoot rejects the credentials; carries its own message for the caller. */
    public static class AuthFailed extends RuntimeException {
        private final HttpStatusCode status;

        AuthFailed(HttpStatusCode status, String message) {
            super(message);
            this.status = status;
        }

        public HttpStatusCode status() {
            return status;
        }
    }

    /**
     * Calls {@code POST /auth/sign_in}.
     *
     * <p>The response body carries BOTH tokens the gateway needs, and they are not
     * interchangeable: {@code access_token} authenticates REST calls via the
     * {@code api_access_token} header, while {@code pubsub_token} authenticates the websocket
     * subscription and is rejected by REST.
     *
     * <p>The response ALSO sets rotating {@code access-token} / {@code client} / {@code uid}
     * headers. Those belong to devise_token_auth's cookie-dashboard flow and are deliberately
     * ignored here — the body token is long-lived and does not rotate per request.
     */
    public AuthResult signIn(String email, String password) {
        JsonNode body;
        try {
            body = restClient.post()
                    .uri("/auth/sign_in")
                    .body(Map.of("email", email, "password", password))
                    .retrieve()
                    .body(JsonNode.class);
        } catch (RestClientResponseException e) {
            // Chatwoot answers a bad password and an unconfirmed account with the same shape:
            // 401 and {"errors":["Invalid login credentials."]}. Pass its text through rather
            // than inventing our own, which would lose the distinction entirely.
            String detail = extractError(e.getResponseBodyAsString());
            log.debug("Chatwoot rejected sign-in for {}: {}", email, detail);
            throw new AuthFailed(e.getStatusCode(), detail);
        }

        JsonNode data = body == null ? null : body.path("data");
        if (data == null || data.isMissingNode() || data.path("access_token").asText("").isEmpty()) {
            throw new AuthFailed(HttpStatusCode.valueOf(502), "Chatwoot returned no access token");
        }

        List<GatewaySession.AccountMembership> accounts = new ArrayList<>();
        for (JsonNode account : data.path("accounts")) {
            accounts.add(new GatewaySession.AccountMembership(
                    account.path("id").asLong(),
                    account.path("name").asText(""),
                    account.path("role").asText("agent")));
        }

        // account_id can be absent when the user belongs to exactly one account.
        long accountId = data.path("account_id").asLong(accounts.isEmpty() ? 0 : accounts.get(0).id());
        String role = accounts.stream()
                .filter(a -> a.id() == accountId)
                .map(GatewaySession.AccountMembership::role)
                .findFirst()
                .orElse("agent");

        // Chatwoot's user payload carries `json.type resource.type` - the single-table
        // inheritance discriminator on the users table. "SuperAdmin" is the only value that
        // grants platform-wide access; an ordinary user has null here.
        boolean superAdmin = "SuperAdmin".equals(data.path("type").asText(null));
        if (superAdmin) {
            log.info("User {} signed in as a Chatwoot super admin", data.path("id").asLong());
        }

        return new AuthResult(
                data.path("access_token").asText(),
                data.path("pubsub_token").asText(),
                data.path("id").asLong(),
                accountId,
                data.path("name").asText(""),
                data.path("email").asText(email),
                role,
                accounts,
                superAdmin);
    }

    public record AuthResult(
            String accessToken,
            String pubsubToken,
            long userId,
            long accountId,
            String name,
            String email,
            String role,
            List<GatewaySession.AccountMembership> accounts,
            /** From `users.type`; see GatewaySession#superAdmin. */
            boolean superAdmin) {
    }

    /** Chatwoot uses three different error shapes; this reads whichever one arrived. */
    private static String extractError(String rawBody) {
        if (rawBody == null || rawBody.isBlank()) {
            return "Invalid credentials";
        }
        try {
            JsonNode node = tools.jackson.databind.json.JsonMapper.builder().build().readTree(rawBody);
            if (node.has("errors") && node.path("errors").isArray() && !node.path("errors").isEmpty()) {
                return node.path("errors").get(0).asText();
            }
            if (node.hasNonNull("error")) {
                return node.path("error").asText();
            }
            if (node.hasNonNull("message")) {
                return node.path("message").asText();
            }
        } catch (Exception ignored) {
            // Fall through to the generic message below.
        }
        return "Invalid credentials";
    }
}
