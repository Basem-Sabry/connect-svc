package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Agent bots, across the instance.
 *
 * <p>The one place in this surface where the Platform API supports a resource properly: index,
 * create, show, update and destroy all exist. Only the index is bypassed, because it returns
 * permissibles alone.
 *
 * <h2>The bot token</h2>
 *
 * <p>Chatwoot's bot JSON ends with {@code json.access_token resource.access_token.token}. This
 * controller is the single deliberate exception to the rule that no Chatwoot credential reaches
 * the browser, and the reasoning is narrow:
 *
 * <ul>
 *   <li>An agent bot is <b>unusable</b> without its token - it is what the operator pastes into
 *       whatever service answers the webhook. Withholding it would ship a feature that can
 *       create a bot but not run one.</li>
 *   <li>Chatwoot already shows it to any account administrator, so this discloses nothing that
 *       the intended audience cannot already see.</li>
 *   <li>Unlike a session token it is a <b>resource</b> credential: leaking it compromises one
 *       bot, not the console or the person using it.</li>
 * </ul>
 *
 * <p>It is therefore returned only from {@link #show}, never from {@link #list}, and only when
 * explicitly asked for - a list that put every bot's credential into one payload would be
 * needlessly broad. It is never logged. The UI masks it until revealed.
 */
@RestController
@RequestMapping("/api/superadmin/agent-bots")
public class SuperAdminAgentBotsController {

    private static final Logger log = LoggerFactory.getLogger(SuperAdminAgentBotsController.class);

    private final AgentBotDirectory directory;
    private final PlatformApiClient platform;

    public SuperAdminAgentBotsController(AgentBotDirectory directory, PlatformApiClient platform) {
        this.directory = directory;
        this.platform = platform;
    }

    /** {@code accountId} null creates an instance-wide bot, which is what Chatwoot does too. */
    public record CreateBotRequest(
            @NotBlank String name, String description, @NotBlank String outgoingUrl, Long accountId) {
    }

    public record UpdateBotRequest(String name, String description, String outgoingUrl) {
    }

    @GetMapping
    public List<Map<String, Object>> list() {
        return directory.list();
    }

    /**
     * One bot. Pass {@code ?withToken=true} to include its access token.
     *
     * <p>Opt-in rather than always, so that an ordinary page load - or a screenshot of one - does
     * not carry a credential it had no reason to fetch.
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> show(
            @PathVariable long id,
            @org.springframework.web.bind.annotation.RequestParam(
                    name = "withToken", defaultValue = "false") boolean withToken,
            HttpServletRequest http) {

        Optional<Map<String, Object>> maybe = directory.find(id);
        if (maybe.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "No such agent bot"));
        }

        Map<String, Object> bot = new LinkedHashMap<>(maybe.get());

        if (withToken) {
            if (!Boolean.TRUE.equals(bot.get("manageable"))) {
                // Nothing to hide here, but the Platform API would refuse and the error would
                // read like a fault rather than the registration gap it is.
                bot.put("tokenUnavailable", "This bot is not registered with the platform app, "
                        + "so Chatwoot will not disclose its token. Run the permissibles backfill.");
            } else if (!platform.isConfigured()) {
                bot.put("tokenUnavailable", "The Platform API is not configured, so the bot's token "
                        + "cannot be fetched. Set gateway.platform.*");
            } else {
                JsonNode upstream = platform.getAgentBot(id);
                // Logged as an EVENT, never with the value.
                log.info("Super admin {} revealed the access token for agent bot {}", actor(http), id);
                bot.put("accessToken", upstream.path("access_token").asText(null));
            }
        }

        return ResponseEntity.ok(bot);
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateBotRequest request, HttpServletRequest http) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("name", request.name());
        fields.put("outgoing_url", request.outgoingUrl());
        putIfPresent(fields, "description", request.description());
        if (request.accountId() != null) {
            fields.put("account_id", request.accountId());
        }

        JsonNode created = platform.createAgentBot(fields);
        long id = created.path("id").asLong();
        log.info("Super admin {} created agent bot {} ({})", actor(http), id, request.name());

        // body() drops the access token Chatwoot included in its create response: the operator
        // can reveal it from the bot's page, which logs that they did.
        return ResponseEntity.status(HttpStatus.CREATED).body(body(created));
    }

    @PatchMapping("/{id}")
    public ResponseEntity<?> update(
            @PathVariable long id, @RequestBody UpdateBotRequest request, HttpServletRequest http) {

        Map<String, Object> fields = new LinkedHashMap<>();
        putIfPresent(fields, "name", request.name());
        putIfPresent(fields, "description", request.description());
        putIfPresent(fields, "outgoing_url", request.outgoingUrl());

        if (fields.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Nothing to update"));
        }

        JsonNode updated = platform.updateAgentBot(id, fields);
        log.info("Super admin {} updated agent bot {} fields {}", actor(http), id, fields.keySet());
        return ResponseEntity.ok(body(updated));
    }

    /**
     * Deletes a bot immediately.
     *
     * <p>204, not the 202 used for accounts and users: Chatwoot calls {@code destroy!} here
     * rather than queueing a job, so by the time this returns the bot really is gone.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable long id, HttpServletRequest http) {
        platform.deleteAgentBot(id);
        log.warn("Super admin {} DELETED agent bot {}", actor(http), id);
        return ResponseEntity.noContent().build();
    }

    private static void putIfPresent(Map<String, Object> fields, String key, String value) {
        if (value != null && !value.isBlank()) {
            fields.put(key, value);
        }
    }

    /** Chatwoot's bot JSON minus {@code access_token}, which is handled only by {@link #show}. */
    private static Map<String, Object> body(JsonNode node) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", node.path("id").asLong());
        out.put("name", node.path("name").asText(null));
        out.put("description", node.path("description").asText(null));
        out.put("outgoingUrl", node.path("outgoing_url").asText(null));
        out.put("accountId", node.path("account_id").isNull() ? null : node.path("account_id").asLong());
        return out;
    }

    private static String actor(HttpServletRequest request) {
        GatewaySession session = (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);
        return session == null ? "unknown" : session.userId() + " (" + session.email() + ")";
    }
}
