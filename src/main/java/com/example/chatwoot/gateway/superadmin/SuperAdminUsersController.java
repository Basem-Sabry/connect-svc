package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Users and their account memberships, across the instance.
 *
 * <p>Reads come from the database because the Platform API has no users index at all. Writes go
 * to the Platform API for the usual reason - Chatwoot's callbacks and jobs have to run.
 *
 * <p>Guarded by {@link SuperAdminGuard} on the path prefix.
 */
@RestController
@RequestMapping("/api/superadmin/users")
public class SuperAdminUsersController {


    /** Chatwoot's {@code AccountUser} role enum. A custom role is attached separately. */
    private static final Set<String> ROLES = Set.of("agent", "administrator");

    private final UserDirectory directory;
    private final PlatformApiClient platform;
    private final SuperAdminAudit audit;

    public SuperAdminUsersController(UserDirectory directory, PlatformApiClient platform,
                                     SuperAdminAudit audit) {
        this.directory = directory;
        this.platform = platform;
        this.audit = audit;
    }

    public record CreateUserRequest(
            @NotBlank String name,
            @NotBlank @Email String email,
            @NotBlank String password,
            String displayName) {
    }

    public record UpdateUserRequest(String name, String email, String displayName) {
    }

    public record MembershipRequest(long accountId, String role) {
    }

    @GetMapping
    public UserDirectory.Page list(
            @RequestParam(name = "q", required = false) String query,
            @RequestParam(name = "page", defaultValue = "1") int page,
            @RequestParam(name = "pageSize", defaultValue = "25") int pageSize) {

        return directory.list(query, page, pageSize);
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> show(@PathVariable long id) {
        Optional<Map<String, Object>> user = directory.find(id);
        return user.<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(Map.of("message", "No such user")));
    }

    /**
     * Creates a user.
     *
     * <p>Chatwoot's endpoint calls {@code User.from_email(...) || User.new(...)}, so posting an
     * address that already exists quietly returns the EXISTING user rather than failing. The
     * response therefore says which happened, so the operator is not left believing they created
     * an account they did not.
     */
    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody CreateUserRequest request, HttpServletRequest http) {
        boolean existed = directory.isAvailable() && directory.findByEmail(request.email()).isPresent();

        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("name", request.name());
        fields.put("email", request.email());
        fields.put("password", request.password());
        if (request.displayName() != null && !request.displayName().isBlank()) {
            fields.put("display_name", request.displayName());
        }

        JsonNode created = platform.createUser(fields);
        long id = created.path("id").asLong();

        // The password is in `fields` and must never reach a log line or an audit record.
        audit.record(http, existed ? "user.create.matched_existing" : "user.create", "User", id,
                Map.of("email", request.email()));

        Map<String, Object> body = new LinkedHashMap<>(body(created));
        body.put("alreadyExisted", existed);
        return ResponseEntity.status(existed ? HttpStatus.OK : HttpStatus.CREATED).body(body);
    }

    @PatchMapping("/{id}")
    public ResponseEntity<?> update(
            @PathVariable long id, @RequestBody UpdateUserRequest request, HttpServletRequest http) {

        Map<String, Object> fields = new LinkedHashMap<>();
        putIfPresent(fields, "name", request.name());
        putIfPresent(fields, "email", request.email());
        putIfPresent(fields, "display_name", request.displayName());

        if (fields.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Nothing to update"));
        }

        JsonNode updated = platform.updateUser(id, fields);
        audit.record(http, "user.update", "User", id, Map.of("fields", fields.keySet()));
        return ResponseEntity.ok(body(updated));
    }

    /**
     * Deletes a user.
     *
     * <p>Refuses to delete the operator's own account. Doing so would destroy the session being
     * used to issue the request, and on a single-super-admin instance would leave nobody able to
     * reach this surface at all.
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable long id, HttpServletRequest http) {
        GatewaySession session = session(http);
        if (session != null && session.userId() == id) {
            audit.refused(http, "user.delete", "User", id, "would delete own account");
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of(
                    "message", "You cannot delete the account you are signed in as."));
        }

        platform.deleteUser(id);
        audit.record(http, "user.delete", "User", id,
                Map.of("note", "queued as DeleteObjectJob by Chatwoot"));

        return ResponseEntity.accepted().body(Map.of(
                "message", "Deletion queued. Chatwoot removes the user and their data in the background."));
    }

    // --- memberships ---------------------------------------------------------------------------

    /**
     * Adds the user to an account, or changes their role in it.
     *
     * <p>PUT rather than POST because Chatwoot's endpoint is idempotent by user id: the same call
     * twice leaves one membership, not two.
     */
    @PutMapping("/{id}/memberships")
    public ResponseEntity<?> putMembership(
            @PathVariable long id, @RequestBody MembershipRequest request, HttpServletRequest http) {

        if (!ROLES.contains(request.role())) {
            return ResponseEntity.badRequest().body(Map.of(
                    "message", "Role must be one of " + ROLES));
        }

        platform.putMembership(request.accountId(), id, request.role());
        audit.record(http, "membership.set", "User", id,
                Map.of("accountId", request.accountId(), "role", request.role()));

        return ResponseEntity.ok(reread(id));
    }

    /**
     * Removes the user from an account.
     *
     * <p>Refuses to remove the operator's own last membership: it would strip their own access
     * mid-session, and the result looks like a bug rather than a decision.
     */
    @DeleteMapping("/{id}/memberships/{accountId}")
    public ResponseEntity<?> removeMembership(
            @PathVariable long id, @PathVariable long accountId, HttpServletRequest http) {

        GatewaySession session = session(http);
        if (session != null && session.userId() == id && session.accounts().size() <= 1) {
            audit.refused(http, "membership.remove", "User", id, "would remove own last membership");
            return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of(
                    "message", "You cannot remove your own last account membership."));
        }

        platform.removeMembership(accountId, id);
        audit.record(http, "membership.remove", "User", id, Map.of("accountId", accountId));

        return ResponseEntity.ok(reread(id));
    }

    /** Re-reads the user so the client gets the membership list as it now stands. */
    private Map<String, Object> reread(long id) {
        return directory.find(id).orElseGet(() -> Map.of("id", id));
    }

    private static void putIfPresent(Map<String, Object> fields, String key, String value) {
        if (value != null && !value.isBlank()) {
            fields.put(key, value);
        }
    }

    /** Chatwoot's user JSON, minus anything credential-shaped. */
    private static Map<String, Object> body(JsonNode node) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", node.path("id").asLong());
        out.put("name", node.path("name").asText(null));
        out.put("displayName", node.path("display_name").asText(null));
        out.put("email", node.path("email").asText(null));
        return out;
    }

    private static GatewaySession session(HttpServletRequest request) {
        return (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);
    }

}
