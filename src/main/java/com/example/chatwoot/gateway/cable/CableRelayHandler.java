package com.example.chatwoot.gateway.cable;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.CloseStatus;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.WebSocketSession;
import org.springframework.web.socket.client.standard.StandardWebSocketClient;
import org.springframework.web.socket.handler.TextWebSocketHandler;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Relays the browser's ActionCable connection to Chatwoot, inserting the credential on the way.
 *
 * <p>The browser connects to {@code ws://gateway/cable} and subscribes WITHOUT a token:
 *
 * <pre>
 *   {"command":"subscribe","identifier":"{\"channel\":\"RoomChannel\"}"}
 * </pre>
 *
 * <p>This handler rewrites that frame, adding {@code pubsub_token}, {@code account_id} and
 * {@code user_id} from the gateway session, then forwards it to Chatwoot. Everything Chatwoot
 * sends back is relayed to the browser untouched.
 *
 * <p>Two details of ActionCable make this fiddlier than a byte pipe:
 * <ul>
 *   <li>{@code identifier} is a JSON STRING nested inside the JSON frame — double-encoded. It
 *       must be parsed, modified, and re-encoded as a string, not as an object.</li>
 *   <li>Chatwoot rejects the subscription unless {@code user_id} and {@code account_id} both
 *       match the token's owner, so all three values must come from the same session.</li>
 * </ul>
 */
@Component
public class CableRelayHandler extends TextWebSocketHandler {

    private static final Logger log = LoggerFactory.getLogger(CableRelayHandler.class);

    /** Attribute key under which {@link CableHandshakeInterceptor} stores the resolved session. */
    static final String SESSION_ATTRIBUTE = "gatewaySession";

    private final BrowserSessionRegistry registry;
    private final ObjectMapper mapper = new ObjectMapper();
    private final StandardWebSocketClient client = new StandardWebSocketClient();
    private final String cableUrl;

    /** Browser session id -> the upstream Chatwoot socket it is paired with. */
    private final Map<String, WebSocketSession> upstreamBySession = new ConcurrentHashMap<>();

    public CableRelayHandler(GatewayProperties properties, BrowserSessionRegistry registry) {
        this.cableUrl = properties.chatwoot().resolvedCableUrl();
        this.registry = registry;
    }

    @Override
    public void afterConnectionEstablished(WebSocketSession browserSession) throws Exception {
        GatewaySession gatewaySession = (GatewaySession) browserSession.getAttributes().get(SESSION_ATTRIBUTE);
        if (gatewaySession == null) {
            // The interceptor rejects unauthenticated handshakes, so this is defence in depth.
            browserSession.close(CloseStatus.POLICY_VIOLATION.withReason("Not signed in"));
            return;
        }

        WebSocketHandler upstreamHandler = new UpstreamHandler(browserSession);
        WebSocketSession upstream = client.execute(upstreamHandler, new org.springframework.web.socket.WebSocketHttpHeaders(), URI.create(cableUrl)).get();
        upstreamBySession.put(browserSession.getId(), upstream);
        // Make this socket reachable for frames the gateway originates, i.e. webhook deliveries.
        registry.register(gatewaySession, browserSession);

        log.debug("Cable relay open for user {} -> {}", gatewaySession.userId(), cableUrl);
    }

    @Override
    protected void handleTextMessage(WebSocketSession browserSession, TextMessage message) throws Exception {
        WebSocketSession upstream = upstreamBySession.get(browserSession.getId());
        if (upstream == null || !upstream.isOpen()) {
            return;
        }

        GatewaySession gatewaySession = (GatewaySession) browserSession.getAttributes().get(SESSION_ATTRIBUTE);
        String outbound = injectCredentials(message.getPayload(), gatewaySession);
        upstream.sendMessage(new TextMessage(outbound));
    }

    @Override
    public void afterConnectionClosed(WebSocketSession browserSession, CloseStatus status) throws Exception {
        registry.unregister((GatewaySession) browserSession.getAttributes().get(SESSION_ATTRIBUTE), browserSession);
        WebSocketSession upstream = upstreamBySession.remove(browserSession.getId());
        if (upstream != null && upstream.isOpen()) {
            upstream.close(status);
        }
        log.debug("Cable relay closed ({})", status);
    }

    /**
     * Adds the session's credentials to a {@code subscribe} frame. Any other frame type is
     * passed through unchanged.
     */
    private String injectCredentials(String payload, GatewaySession session) {
        try {
            JsonNode frame = mapper.readTree(payload);
            String command = frame.path("command").asText("");

            // Only subscribe carries an identifier that needs the token. `message` frames also
            // carry one, but it must match the subscription verbatim, so it is rewritten the
            // same way to stay consistent.
            if (!command.equals("subscribe") && !command.equals("unsubscribe") && !command.equals("message")) {
                return payload;
            }

            String identifierRaw = frame.path("identifier").asText("");
            ObjectNode identifier = identifierRaw.isBlank()
                    ? mapper.createObjectNode()
                    : (ObjectNode) mapper.readTree(identifierRaw);

            // The browser may omit the channel; RoomChannel is the only one Chatwoot exposes here.
            if (!identifier.hasNonNull("channel")) {
                identifier.put("channel", "RoomChannel");
            }
            identifier.put("pubsub_token", session.pubsubToken());
            identifier.put("account_id", session.accountId());
            identifier.put("user_id", session.userId());

            ObjectNode rewritten = (ObjectNode) frame;
            // Re-encoded as a STRING, not an object: that double encoding is ActionCable's
            // convention and the subscription is rejected without it.
            rewritten.put("identifier", mapper.writeValueAsString(identifier));
            return mapper.writeValueAsString(rewritten);

        } catch (Exception e) {
            log.warn("Could not rewrite cable frame; forwarding unchanged", e);
            return payload;
        }
    }

    /** Pipes Chatwoot's frames back to the browser. */
    private final class UpstreamHandler extends TextWebSocketHandler {
        private final WebSocketSession browserSession;

        private UpstreamHandler(WebSocketSession browserSession) {
            this.browserSession = browserSession;
        }

        @Override
        protected void handleTextMessage(WebSocketSession upstream, TextMessage message) throws Exception {
            if (browserSession.isOpen()) {
                // The registry can write to this socket too; a WebSocketSession is not safe for
                // concurrent sends, so both paths lock on the session.
                synchronized (browserSession) {
                    browserSession.sendMessage(new TextMessage(message.getPayload()));
                }
            }
        }

        @Override
        public void afterConnectionClosed(WebSocketSession upstream, CloseStatus status) throws Exception {
            // Chatwoot dropped: close the browser side too so the client's reconnect logic runs
            // rather than leaving it believing it is still subscribed.
            if (browserSession.isOpen()) {
                browserSession.close(status);
            }
        }

        @Override
        public void handleTransportError(WebSocketSession upstream, Throwable exception) throws Exception {
            log.warn("Upstream cable error: {}", exception.getMessage());
            if (browserSession.isOpen()) {
                browserSession.close(CloseStatus.SERVER_ERROR);
            }
        }
    }
}
