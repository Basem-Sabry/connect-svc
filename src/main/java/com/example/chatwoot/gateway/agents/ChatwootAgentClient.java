package com.example.chatwoot.gateway.agents;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.util.Map;

/**
 * Adds an existing user to an account through Chatwoot's ordinary, account-scoped agents endpoint.
 *
 * <p>Deliberately NOT the Platform API's {@code putMembership}, even though that exists and would
 * be one call instead of two. This one is sent with the <b>administrator's own access token</b>,
 * so Chatwoot decides whether they may do it: {@code check_authorization} runs, the account's
 * agent seat limit is enforced, and the {@code AccountUser} is created with {@code inviter_id} set
 * to the real inviter. Using the platform token here would bypass all three and produce a
 * membership that no account policy had approved.
 *
 * <p>The agent arrives with no email sent. {@code AgentBuilder} only mails confirmation
 * instructions when it created the user itself; here the user already exists, so
 * {@code find_or_create_user} returns it, {@code user_needs_confirmation?} is false, and the
 * account's invitation email quota is untouched.
 */
@Component
public class ChatwootAgentClient {

    private static final Logger log = LoggerFactory.getLogger(ChatwootAgentClient.class);

    private final RestClient restClient;

    public ChatwootAgentClient(GatewayProperties properties, RestClient.Builder builder) {
        this.restClient = builder.baseUrl(properties.chatwoot().baseUrl()).build();
    }

    /**
     * Creates the account membership. Throws whatever Chatwoot answered, so a seat-limit refusal
     * (402) or an authorization failure reaches the caller intact rather than as a gateway error.
     */
    public JsonNode addToAccount(GatewaySession session, long userId, String email, String name,
            String role) {

        log.debug("Adding user {} to account {} as {}", userId, session.accountId(), role);

        return restClient.post()
                .uri("/api/v1/accounts/{accountId}/agents", session.accountId())
                // The admin's credential, not the platform token. This is the whole point.
                .header("api_access_token", session.chatwootAccessToken())
                // Chatwoot requires the params nested under "agent".
                .body(Map.of("agent", Map.of("email", email, "name", name, "role", role)))
                .retrieve()
                .body(JsonNode.class);
    }
}
