package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The super admin surface. Phase 0 provides only its status.
 *
 * <p>Access is enforced by {@link SuperAdminGuard} on the path, not by anything here.
 */
@RestController
public class SuperAdminController {

    private static final Logger log = LoggerFactory.getLogger(SuperAdminController.class);

    private final GatewayProperties properties;
    /**
     * The READ-ONLY Chatwoot datasource, named explicitly.
     *
     * <p>The qualifier is load-bearing. Once an audit database is configured there are two
     * JdbcTemplate beans, and an unqualified ObjectProvider throws
     * NoUniqueBeanDefinitionException on every call - so enabling the audit log would break every
     * super admin read. Neither bean is marked @Primary on purpose: an implicit winner means a
     * future injection point silently gets the wrong database instead of failing to start.
     */
    private final ObjectProvider<JdbcTemplate> readOnlyJdbc;

    public SuperAdminController(
            GatewayProperties properties,
            @Qualifier("chatwootReadOnlyJdbcTemplate") ObjectProvider<JdbcTemplate> readOnlyJdbc) {
        this.properties = properties;
        // ObjectProvider because the datasource is optional: the gateway runs without one, and
        // this endpoint's whole job is to say so out loud rather than fail obscurely later.
        this.readOnlyJdbc = readOnlyJdbc;
    }

    /**
     * Whether the two dependencies the later phases need are actually wired up.
     *
     * <p>Reports only booleans and a reachability result. It deliberately never echoes the
     * platform token, the database url, the username, or any part of them: this response goes to
     * a browser, and a credential that reaches a browser is a leaked credential regardless of who
     * was looking at the screen.
     */
    @GetMapping("/api/superadmin/status")
    public Map<String, Object> status(HttpServletRequest request) {
        GatewaySession session = (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);

        GatewayProperties.Platform platform = properties.platform();
        GatewayProperties.ChatwootDb db = properties.chatwootDb();

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("userId", session.userId());
        body.put("email", session.email());
        body.put("platformApiConfigured", platform != null && platform.isConfigured());
        body.put("readOnlyDbConfigured", db != null && db.isConfigured());
        body.put("readOnlyDbReachable", probeDatabase());
        return body;
    }

    /**
     * Anything else under the super admin namespace is a 404 from the GATEWAY.
     *
     * <p>Without this, an unimplemented super admin path falls through to the catch-all proxy
     * mapping on {@code /api/**} and is forwarded to Chatwoot as an account-scoped URL - which
     * answers 404 too, but only after sending the user's token upstream and producing a confusing
     * error that names a path nobody wrote.
     */
    @RequestMapping("/api/superadmin/**")
    public ResponseEntity<Map<String, Object>> notImplemented(HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of("message", "No such super admin endpoint: " + request.getRequestURI()));
    }

    /** Null when no datasource is configured; otherwise whether a trivial query succeeds. */
    private Boolean probeDatabase() {
        JdbcTemplate jdbc = readOnlyJdbc.getIfAvailable();
        if (jdbc == null) {
            return null;
        }
        try {
            jdbc.queryForObject("SELECT 1", Integer.class);
            return true;
        } catch (Exception e) {
            // Expected when the database is unreachable; the operator needs the fact, not a stack.
            log.warn("Chatwoot read-only database probe failed: {}", e.getMessage());
            return false;
        }
    }
}
