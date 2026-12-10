package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The dashboard and instance status.
 *
 * <p>The assertions that earn their place are the ones about honesty: that an estimated
 * conversation count is labelled as estimated, that an unreachable Chatwoot is reported rather
 * than thrown, and that the status page still answers when the database is not configured -
 * reporting that state is the whole reason the page exists.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminDashboardTest {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private InstanceMetrics metrics;

    @MockitoBean
    private ChatwootHealthClient health;

    @MockitoBean
    private PlatformApiClient platform;

    private String superAdmin;
    private String agent;

    @BeforeEach
    void setUp() {
        List<GatewaySession.AccountMembership> one =
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator"));

        superAdmin = sessions.create("tok", "pub", 1L, 1L, "Dana", "dana@example.com",
                "administrator", one, true).id();
        agent = sessions.create("tok", "pub", 2L, 1L, "Sam", "sam@example.com",
                "agent", one, false).id();
    }

    private static InstanceMetrics.Dashboard dashboard(boolean estimated) {
        return new InstanceMetrics.Dashboard(2, 4, 7, 23, estimated,
                List.of(Map.of("day", "2026-12-10", "conversations", 0L)), Instant.now());
    }

    @Test
    void refusesAnOrdinaryUser() throws Exception {
        mvc.perform(get("/api/superadmin/dashboard").cookie(new Cookie(COOKIE, agent)))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/superadmin/instance").cookie(new Cookie(COOKIE, agent)))
                .andExpect(status().isForbidden());
    }

    @Test
    void refusesWhenNotSignedIn() throws Exception {
        mvc.perform(get("/api/superadmin/dashboard")).andExpect(status().isUnauthorized());
    }

    @Test
    void returnsTheCountsAndTheChart() throws Exception {
        when(metrics.dashboard()).thenReturn(dashboard(true));

        mvc.perform(get("/api/superadmin/dashboard").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accounts").value(2))
                .andExpect(jsonPath("$.users").value(4))
                .andExpect(jsonPath("$.inboxes").value(7))
                .andExpect(jsonPath("$.conversations").value(23))
                .andExpect(jsonPath("$.conversationsByDay[0].day").value("2026-12-10"));
    }

    /**
     * Chatwoot's figure comes from the planner, not a count. Presenting it as exact invites
     * somebody to reconcile it against a report and conclude the system is wrong.
     */
    @Test
    void saysWhenTheConversationCountIsAnEstimate() throws Exception {
        when(metrics.dashboard()).thenReturn(dashboard(true));

        mvc.perform(get("/api/superadmin/dashboard").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(jsonPath("$.conversationsEstimated").value(true));

        when(metrics.dashboard()).thenReturn(dashboard(false));

        mvc.perform(get("/api/superadmin/dashboard").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(jsonPath("$.conversationsEstimated").value(false));
    }

    /** The 30-minute cache is otherwise indistinguishable from a stuck page. */
    @Test
    void recomputesOnRequest() throws Exception {
        when(metrics.dashboard()).thenReturn(dashboard(true));

        mvc.perform(post("/api/superadmin/dashboard/refresh").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk());

        verify(metrics).invalidate();
    }

    @Test
    void reportsAMissingDatabaseAsUnavailableOnTheDashboard() throws Exception {
        when(metrics.dashboard()).thenThrow(new AccountDirectory.DirectoryUnavailable());

        mvc.perform(get("/api/superadmin/dashboard").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("gateway.chatwoot-db")));
    }

    @Test
    void reportsChatwootVersionAndServiceHealth() throws Exception {
        when(health.health()).thenReturn(Map.of(
                "reachable", true, "version", "4.18.0",
                "queueServices", "ok", "dataServices", "ok"));
        when(metrics.databaseFacts()).thenReturn(Map.of(
                "serverVersion", "16.15", "latestAppliedMigration", "20260831000000"));
        when(platform.isConfigured()).thenReturn(true);

        mvc.perform(get("/api/superadmin/instance").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.chatwoot.version").value("4.18.0"))
                .andExpect(jsonPath("$.chatwoot.queueServices").value("ok"))
                .andExpect(jsonPath("$.database.serverVersion").value("16.15"))
                .andExpect(jsonPath("$.database.reachable").value(true))
                .andExpect(jsonPath("$.gateway.platformApiConfigured").value(true));
    }

    /**
     * The status page must survive the thing it reports on being down. Throwing here would mean
     * the page that exists to say "Chatwoot is unreachable" could not be loaded when it was.
     */
    @Test
    void stillAnswersWhenChatwootIsUnreachable() throws Exception {
        when(health.health()).thenReturn(Map.of("reachable", false, "error", "Connection refused"));
        when(metrics.databaseFacts()).thenReturn(Map.of("serverVersion", "16.15"));

        mvc.perform(get("/api/superadmin/instance").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.chatwoot.reachable").value(false))
                .andExpect(jsonPath("$.database.reachable").value(true));
    }

    /** Same again for the database: "not configured" is a state to report, not a failure. */
    @Test
    void stillAnswersWhenTheDatabaseIsNotConfigured() throws Exception {
        when(health.health()).thenReturn(Map.of("reachable", true, "version", "4.18.0"));
        when(metrics.databaseFacts()).thenThrow(new AccountDirectory.DirectoryUnavailable());

        mvc.perform(get("/api/superadmin/instance").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.database.configured").value(false))
                .andExpect(jsonPath("$.database.reachable").value(false))
                .andExpect(jsonPath("$.gateway.readOnlyDbConfigured").value(false));
    }

    /**
     * An operator comparing this page with Chatwoot's own deserves to know why it is shorter,
     * rather than wondering whether something is broken.
     */
    @Test
    void listsTheMetricsItCannotShowAndWhy() throws Exception {
        when(health.health()).thenReturn(Map.of("reachable", true));
        when(metrics.databaseFacts()).thenReturn(Map.of("serverVersion", "16.15"));

        mvc.perform(get("/api/superadmin/instance").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.unavailableMetrics").isArray())
                .andExpect(jsonPath("$.unavailableMetrics[?(@.metric =~ /.*Sidekiq.*/)]").exists())
                .andExpect(jsonPath("$.unavailableMetrics[0].reason").exists());
    }
}
