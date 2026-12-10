package com.example.chatwoot.gateway.superadmin;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The dashboard and the instance status page.
 *
 * <p>Guarded by {@link SuperAdminGuard} on the path prefix. Failures are translated by
 * {@link SuperAdminAdvice}.
 */
@RestController
@RequestMapping("/api/superadmin")
public class SuperAdminDashboardController {

    private final InstanceMetrics metrics;
    private final ChatwootHealthClient health;
    private final PlatformApiClient platform;

    public SuperAdminDashboardController(
            InstanceMetrics metrics, ChatwootHealthClient health, PlatformApiClient platform) {
        this.metrics = metrics;
        this.health = health;
        this.platform = platform;
    }

    @GetMapping("/dashboard")
    public InstanceMetrics.Dashboard dashboard() {
        return metrics.dashboard();
    }

    /**
     * Recomputes the figures now.
     *
     * <p>Exists because the 30-minute cache is otherwise indistinguishable from a broken page: an
     * operator who has just created an account and does not see the count move needs a way to
     * tell "cached" from "wrong".
     */
    @PostMapping("/dashboard/refresh")
    public InstanceMetrics.Dashboard refresh() {
        metrics.invalidate();
        return metrics.dashboard();
    }

    /**
     * What this instance is and whether its services are up.
     *
     * <p>Assembled from three sources, and it says which, because they fail independently:
     * Chatwoot's own public health endpoint, our read-only database connection, and this
     * gateway's own configuration.
     *
     * <p>It also lists, explicitly, the metrics Chatwoot's own status page shows that this one
     * cannot. Those are Ruby constants and Redis internals with no API or table behind them, and
     * an operator comparing the two pages deserves to know why one is shorter rather than
     * wondering whether something is broken.
     */
    @GetMapping("/instance")
    public ResponseEntity<?> instance() {
        Map<String, Object> body = new LinkedHashMap<>();

        body.put("chatwoot", health.health());

        Map<String, Object> database = new LinkedHashMap<>();
        try {
            database.put("configured", true);
            database.putAll(metrics.databaseFacts());
            database.put("reachable", true);
        } catch (AccountDirectory.DirectoryUnavailable e) {
            // Not an error here: the status page's job is to report this state.
            database.clear();
            database.put("configured", false);
            database.put("reachable", false);
            database.put("detail", e.getMessage());
        } catch (RuntimeException e) {
            database.put("reachable", false);
            database.put("detail", e.getMessage());
        }
        body.put("database", database);

        Map<String, Object> gateway = new LinkedHashMap<>();
        gateway.put("platformApiConfigured", platform.isConfigured());
        gateway.put("readOnlyDbConfigured", Boolean.TRUE.equals(database.get("configured")));
        body.put("gateway", gateway);

        body.put("unavailableMetrics", List.of(
                Map.of("metric", "Redis memory, connected clients and maxmemory settings",
                        "reason", "Read by Chatwoot from its own Redis connection. This gateway has no "
                                + "Redis client, deliberately: Chatwoot's health endpoint already reports "
                                + "whether Redis is alive, and reaching into Redis for the rest would mean "
                                + "replicating Sidekiq's key layout."),
                Map.of("metric", "Sidekiq queue depth",
                        "reason", "Same: it lives in Redis under Sidekiq's own keys."),
                Map.of("metric", "Git SHA and Chatwoot edition",
                        "reason", "Ruby constants (GIT_HASH, ChatwootApp.enterprise?) with no endpoint or "
                                + "table behind them."),
                Map.of("metric", "Whether database migrations are pending",
                        "reason", "Chatwoot compares the migration files on disk against schema_migrations. "
                                + "Only the applied versions are visible from the database, so the latest "
                                + "applied migration is reported instead.")));

        return ResponseEntity.ok(body);
    }
}
