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
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Accounts, across every tenant on the instance.
 *
 * <p>Reads come from the database and writes go to the Platform API - see {@link AccountDirectory}
 * and {@link PlatformApiClient} for why each. Access is enforced by {@link SuperAdminGuard} on the
 * path; there is no per-method check here on purpose.
 */
@RestController
@RequestMapping("/api/superadmin/accounts")
public class SuperAdminAccountsController {

    private static final Logger log = LoggerFactory.getLogger(SuperAdminAccountsController.class);

    private final AccountDirectory directory;
    private final PlatformApiClient platform;

    public SuperAdminAccountsController(AccountDirectory directory, PlatformApiClient platform) {
        this.directory = directory;
        this.platform = platform;
    }

    public record CreateAccountRequest(@NotBlank String name, String locale, String domain, String supportEmail) {
    }

    /** Every field optional: a PATCH that touches only the name must leave the rest alone. */
    public record UpdateAccountRequest(String name, String locale, String domain, String supportEmail, String status) {
    }

    @GetMapping
    public AccountDirectory.Page list(
            @RequestParam(name = "q", required = false) String query,
            @RequestParam(name = "page", defaultValue = "1") int page,
            @RequestParam(name = "pageSize", defaultValue = "25") int pageSize) {

        return directory.list(query, page, pageSize);
    }

    /**
     * One account: counts and status from the database, plus the richer Chatwoot view when the
     * account is manageable.
     *
     * <p>The Platform API call is best-effort. It supplies fields the raw table cannot give
     * honestly - {@code locale} and {@code status} as their enum NAMES, and the decoded feature
     * flags - but it fails for an account this platform app was never granted. Failing the whole
     * page for that would hide an account the operator can legitimately look at.
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> show(@PathVariable long id) {
        Optional<Map<String, Object>> maybe = directory.find(id);
        if (maybe.isEmpty()) {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("message", "No such account"));
        }

        Map<String, Object> account = new LinkedHashMap<>(maybe.get());

        if (Boolean.TRUE.equals(account.get("manageable")) && platform.isConfigured()) {
            try {
                JsonNode upstream = platform.getAccount(id);
                account.put("locale", upstream.path("locale").asText(null));
                account.put("features", upstream.path("features"));
                account.put("limits", upstream.path("limits"));
                account.put("customAttributes", upstream.path("custom_attributes"));
            } catch (RuntimeException e) {
                // Worth seeing, not worth failing on: the database already answered.
                log.warn("Could not enrich account {} from the Platform API: {}", id, e.getMessage());
                account.put("enrichmentFailed", true);
            }
        }

        return ResponseEntity.ok(account);
    }

    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateAccountRequest request, HttpServletRequest http) {
        // Built field by field rather than with Map.of, which throws on a null VALUE - and
        // locale, domain and support email are all optional on create.
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("name", request.name());
        putIfPresent(fields, "locale", request.locale());
        putIfPresent(fields, "domain", request.domain());
        putIfPresent(fields, "support_email", request.supportEmail());

        JsonNode created = platform.createAccount(fields);

        long id = created.path("id").asLong();
        log.info("Super admin {} created account {} ({})", actor(http), id, request.name());

        return ResponseEntity.status(HttpStatus.CREATED).body(body(created));
    }

    @PatchMapping("/{id}")
    public ResponseEntity<?> update(
            @PathVariable long id, @RequestBody UpdateAccountRequest request, HttpServletRequest http) {

        Map<String, Object> fields = new LinkedHashMap<>();
        putIfPresent(fields, "name", request.name());
        putIfPresent(fields, "locale", request.locale());
        putIfPresent(fields, "domain", request.domain());
        putIfPresent(fields, "support_email", request.supportEmail());
        putIfPresent(fields, "status", request.status());

        if (fields.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Nothing to update"));
        }

        JsonNode updated = platform.updateAccount(id, fields);
        log.info("Super admin {} updated account {} fields {}", actor(http), id, fields.keySet());

        return ResponseEntity.ok(body(updated));
    }

    /**
     * Chatwoot accepts the request and deletes asynchronously through {@code DeleteObjectJob},
     * so 202 rather than 204: the account will still be readable for a short time, and claiming
     * otherwise would have the operator reporting a bug that is really just the queue.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable long id, HttpServletRequest http) {
        platform.deleteAccount(id);
        log.warn("Super admin {} DELETED account {}", actor(http), id);

        return ResponseEntity.accepted().body(Map.of(
                "message", "Deletion queued. Chatwoot removes the account and its data in the background."));
    }

    // --- failure translation ------------------------------------------------------------------
    // Each upstream problem keeps its own identity, because each has a different fix.

    @ExceptionHandler(AccountDirectory.DirectoryUnavailable.class)
    public ResponseEntity<?> onNoDatabase(AccountDirectory.DirectoryUnavailable e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("message", e.getMessage()));
    }

    @ExceptionHandler(PlatformApiClient.PlatformNotConfigured.class)
    public ResponseEntity<?> onNoPlatform(PlatformApiClient.PlatformNotConfigured e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("message", e.getMessage()));
    }

    @ExceptionHandler(PlatformApiClient.PlatformAccessDenied.class)
    public ResponseEntity<?> onNotPermissible(PlatformApiClient.PlatformAccessDenied e) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("message", e.getMessage()));
    }

    @ExceptionHandler(PlatformApiClient.PlatformCallFailed.class)
    public ResponseEntity<?> onPlatformFailure(PlatformApiClient.PlatformCallFailed e) {
        return ResponseEntity.status(e.status()).body(Map.of("message", e.getMessage()));
    }

    private static void putIfPresent(Map<String, Object> fields, String key, String value) {
        if (value != null && !value.isBlank()) {
            fields.put(key, value);
        }
    }

    /** Chatwoot's account JSON, relayed as-is. It contains no credential. */
    private static Map<String, Object> body(JsonNode node) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", node.path("id").asLong());
        out.put("name", node.path("name").asText(null));
        out.put("locale", node.path("locale").asText(null));
        out.put("domain", node.path("domain").asText(null));
        out.put("supportEmail", node.path("support_email").asText(null));
        out.put("status", node.path("status").asText(null));
        return out;
    }

    /** Who did it, for the log. The session is put there by the guard. */
    private static String actor(HttpServletRequest request) {
        GatewaySession session = (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);
        return session == null ? "unknown" : session.userId() + " (" + session.email() + ")";
    }
}
