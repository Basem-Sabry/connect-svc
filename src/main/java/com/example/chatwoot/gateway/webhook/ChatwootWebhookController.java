package com.example.chatwoot.gateway.webhook;

import com.example.chatwoot.gateway.cable.BrowserSessionRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;

/**
 * Receives Chatwoot's outbound webhooks and forwards them to connected browsers.
 *
 * <p>This completes the chain the architecture calls for: the channel provider posts to
 * <b>Chatwoot</b> (the only party with a public webhook), Chatwoot posts the resulting event
 * <b>here</b>, and the gateway pushes it down the websocket each browser already holds. No
 * other service is involved.
 *
 * <p><b>Events are re-broadcast under a {@code gateway.} prefix</b>, e.g.
 * {@code gateway.message_created}. That is deliberate. Chatwoot ALSO delivers its own events
 * over ActionCable, which this gateway relays verbatim as {@code message.created} — so a
 * frontend listening to the plain names would otherwise handle the same event twice, once from
 * each path. The prefix keeps the two streams distinguishable, and means adding this webhook
 * path cannot break a client that was only listening to the relay.
 *
 * <p>Chatwoot's sender imposes two constraints worth knowing: the delivery timeout is
 * <b>5 seconds</b>, and there is no retry, so handling must be quick and must not assume a
 * second chance.
 */
@RestController
@RequestMapping("/webhooks/chatwoot")
public class ChatwootWebhookController {

    private static final Logger log = LoggerFactory.getLogger(ChatwootWebhookController.class);

    /** Prefix that keeps webhook-sourced events apart from relayed ActionCable events. */
    private static final String EVENT_PREFIX = "gateway.";

    private final SignatureVerifier signatureVerifier;
    private final BrowserSessionRegistry registry;
    private final ObjectMapper mapper = new ObjectMapper();

    public ChatwootWebhookController(SignatureVerifier signatureVerifier, BrowserSessionRegistry registry) {
        this.signatureVerifier = signatureVerifier;
        this.registry = registry;
    }

    /**
     * The body is taken as raw bytes because the HMAC is computed over exactly what Chatwoot
     * sent. Re-serialising a parsed object reorders keys and the signature would never match.
     */
    @PostMapping(consumes = "application/json")
    public ResponseEntity<String> receive(
            @RequestBody byte[] rawBody,
            @RequestHeader(value = "X-Chatwoot-Signature", required = false) String signature,
            @RequestHeader(value = "X-Chatwoot-Timestamp", required = false) String timestamp,
            @RequestHeader(value = "X-Chatwoot-Delivery", required = false) String deliveryId) {

        String body = new String(rawBody, StandardCharsets.UTF_8);

        if (signatureVerifier.required()) {
            SignatureVerifier.Result result = signatureVerifier.verify(body, signature, timestamp);
            if (!result.valid()) {
                log.warn("Rejected webhook delivery {}: {}", deliveryId, result.reason());
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(result.reason());
            }
        } else if (signature != null) {
            log.warn("Delivery carried a signature but gateway.webhook.secret is unset - not verified");
        }

        WebhookPayload payload;
        try {
            payload = mapper.readValue(rawBody, WebhookPayload.class);
        } catch (Exception e) {
            log.error("Could not parse delivery {}; body was: {}", deliveryId, body, e);
            return ResponseEntity.badRequest().body("malformed payload");
        }

        Long accountId = payload.account() == null ? null : payload.account().id();
        if (accountId == null) {
            // Every Chatwoot webhook payload family carries the account; without it there is no
            // way to know which browsers should hear about this.
            log.warn("Delivery {} has no account id; cannot route it", deliveryId);
            return ResponseEntity.ok("ignored");
        }

        int delivered = broadcast(accountId, payload, body);
        log.debug("Delivery {} ({}) fanned out to {} browser(s) on account {}",
                deliveryId, payload.event(), delivered, accountId);

        return ResponseEntity.ok("ok");
    }

    /**
     * Wraps the event in the ActionCable envelope the frontend already understands, so no client
     * change is needed to receive it — only an added listener for the prefixed name.
     */
    private int broadcast(long accountId, WebhookPayload payload, String rawBody) {
        try {
            ObjectNode message = mapper.createObjectNode();
            message.put("event", EVENT_PREFIX + payload.event());
            // The original payload verbatim, so nothing is lost in translation.
            message.set("data", mapper.readTree(rawBody));

            ObjectNode frame = mapper.createObjectNode();
            frame.put("identifier", mapper.writeValueAsString(
                    mapper.createObjectNode().put("channel", "RoomChannel")));
            frame.set("message", message);

            return registry.broadcast(accountId, mapper.writeValueAsString(frame));
        } catch (Exception e) {
            // A broadcast failure must not fail the delivery: for an API inbox a non-2xx marks
            // the agent's message failed in Chatwoot, which would be a lie here.
            log.error("Could not broadcast webhook event {}", payload.event(), e);
            return 0;
        }
    }
}
