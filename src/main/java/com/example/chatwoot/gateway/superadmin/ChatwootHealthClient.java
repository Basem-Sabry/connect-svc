package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Reads Chatwoot's own health endpoint, {@code GET /api}.
 *
 * <p>That endpoint is public and unauthenticated, and returns exactly the three things the
 * instance status page needs which are NOT in the database:
 *
 * <pre>{@code {"version":"4.18.0","timestamp":"...","queue_services":"ok","data_services":"ok"}}</pre>
 *
 * <p>Using it avoids giving the gateway a Redis client. {@code queue_services} is Chatwoot's own
 * Redis ping, so the answer comes from the process that actually depends on Redis, rather than
 * from us reaching into Redis and replicating Sidekiq's key layout. It is also the only route to
 * the version at all: {@code Chatwoot.config[:version]} is a Ruby constant with no table behind
 * it.
 *
 * <p>No credential is attached, because none is needed. Nothing here can leak the platform token.
 */
@Component
public class ChatwootHealthClient {

    private static final Logger log = LoggerFactory.getLogger(ChatwootHealthClient.class);

    private final RestClient restClient;

    public ChatwootHealthClient(GatewayProperties properties, RestClient.Builder builder) {
        this.restClient = builder
                .baseUrl(properties.chatwoot().baseUrl())
                .requestFactory(timeouts())
                .build();
    }

    /**
     * Short timeouts on purpose. A status page whose own request hangs is worse than one that
     * says it could not reach Chatwoot, and this call holds a servlet thread while it waits.
     */
    private static ClientHttpRequestFactory timeouts() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(3));
        factory.setReadTimeout(Duration.ofSeconds(5));
        return factory;
    }

    /**
     * Chatwoot's reported health, or a {@code reachable: false} answer.
     *
     * <p>Never throws. An unreachable Chatwoot is a fact the status page exists to report, not an
     * error that should take the page down with it.
     */
    public Map<String, Object> health() {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            JsonNode body = restClient.get().uri("/api").retrieve().body(JsonNode.class);

            out.put("reachable", true);
            out.put("version", text(body, "version"));
            // Chatwoot's own words: "ok" or "failing". Relayed rather than reinterpreted.
            out.put("queueServices", text(body, "queue_services"));
            out.put("dataServices", text(body, "data_services"));
            out.put("reportedAt", text(body, "timestamp"));
        } catch (RuntimeException e) {
            log.warn("Could not reach Chatwoot's health endpoint: {}", e.getMessage());
            out.put("reachable", false);
            out.put("error", e.getMessage());
        }
        return out;
    }

    private static String text(JsonNode body, String field) {
        return body == null ? null : body.path(field).asText(null);
    }
}
