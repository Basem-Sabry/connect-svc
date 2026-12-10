package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Agent bots, instance settings and platform apps.
 *
 * <p>The assertions that matter are about credentials: that a bot's token is absent unless asked
 * for, that it never appears in a list or a create response, and that the settings endpoint does
 * not hand back values it has no business reading.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminPhase4Test {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private AgentBotDirectory bots;

    @MockitoBean
    private InstanceSettingsReader settings;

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

        when(platform.isConfigured()).thenReturn(true);
    }

    private static JsonNode json(String raw) {
        return JsonMapper.builder().build().readTree(raw);
    }

    private static Map<String, Object> bot(long id, boolean manageable) {
        Map<String, Object> b = new LinkedHashMap<>();
        b.put("id", id);
        b.put("name", "Triage bot");
        b.put("outgoingUrl", "https://bots.example.com/hook");
        b.put("global", false);
        b.put("accountId", 1L);
        b.put("manageable", manageable);
        return b;
    }

    @Test
    void refusesAnOrdinaryUserEverywhereInPhaseFour() throws Exception {
        for (String path : List.of("/api/superadmin/agent-bots", "/api/superadmin/settings",
                "/api/superadmin/platform-apps")) {
            mvc.perform(get(path).cookie(new Cookie(COOKIE, agent))).andExpect(status().isForbidden());
            mvc.perform(get(path)).andExpect(status().isUnauthorized());
        }
    }

    @Test
    void listsAgentBots() throws Exception {
        when(bots.list()).thenReturn(List.of(bot(5, true)));

        mvc.perform(get("/api/superadmin/agent-bots").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].name").value("Triage bot"));
    }

    /** A list that carried every bot's credential would be needlessly broad. */
    @Test
    void neverPutsABotTokenInTheList() throws Exception {
        when(bots.list()).thenReturn(List.of(bot(5, true)));

        mvc.perform(get("/api/superadmin/agent-bots").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(jsonPath("$[0].accessToken").doesNotExist());

        verify(platform, never()).getAgentBot(anyLong());
    }

    /** An ordinary page load must not fetch a credential it had no reason to want. */
    @Test
    void omitsTheTokenUnlessItIsAskedFor() throws Exception {
        when(bots.find(5L)).thenReturn(Optional.of(bot(5, true)));

        mvc.perform(get("/api/superadmin/agent-bots/5").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").doesNotExist());

        verify(platform, never()).getAgentBot(anyLong());
    }

    @Test
    void returnsTheTokenWhenExplicitlyRequested() throws Exception {
        when(bots.find(5L)).thenReturn(Optional.of(bot(5, true)));
        when(platform.getAgentBot(5L)).thenReturn(json(
                "{\"id\":5,\"name\":\"Triage bot\",\"access_token\":\"bot-secret-value\"}"));

        mvc.perform(get("/api/superadmin/agent-bots/5?withToken=true")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("bot-secret-value"));
    }

    /** The upstream would refuse; saying why beats relaying an error that reads as a fault. */
    @Test
    void explainsWhyAnUnregisteredBotHasNoToken() throws Exception {
        when(bots.find(6L)).thenReturn(Optional.of(bot(6, false)));

        mvc.perform(get("/api/superadmin/agent-bots/6?withToken=true")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").doesNotExist())
                .andExpect(jsonPath("$.tokenUnavailable").value(
                        org.hamcrest.Matchers.containsString("permissibles backfill")));

        verify(platform, never()).getAgentBot(anyLong());
    }

    @Test
    void createsABotWithoutEchoingItsToken() throws Exception {
        when(platform.createAgentBot(any())).thenReturn(json(
                "{\"id\":7,\"name\":\"New bot\",\"outgoing_url\":\"https://x/y\","
                        + "\"account_id\":1,\"access_token\":\"fresh-secret\"}"));

        mvc.perform(post("/api/superadmin/agent-bots").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"New bot\",\"outgoingUrl\":\"https://x/y\",\"accountId\":1}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(7))
                // Chatwoot included it; we drop it. Revealing is a separate, logged action.
                .andExpect(jsonPath("$.accessToken").doesNotExist());
    }

    @Test
    void rejectsABotWithNoNameOrNoUrl() throws Exception {
        mvc.perform(post("/api/superadmin/agent-bots").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"\",\"outgoingUrl\":\"https://x/y\"}"))
                .andExpect(status().isBadRequest());

        mvc.perform(post("/api/superadmin/agent-bots").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Bot\",\"outgoingUrl\":\"\"}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).createAgentBot(any());
    }

    @Test
    void refusesAnUpdateThatChangesNothing() throws Exception {
        mvc.perform(patch("/api/superadmin/agent-bots/5").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).updateAgentBot(anyLong(), any());
    }

    /** 204, not 202: Chatwoot calls destroy! here rather than queueing a job. */
    @Test
    void deletesABotImmediately() throws Exception {
        mvc.perform(delete("/api/superadmin/agent-bots/5").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isNoContent());

        verify(platform).deleteAgentBot(5L);
    }

    @Test
    void reportsSettingsWithTheirEditabilityAndRestartFlags() throws Exception {
        when(settings.settings()).thenReturn(List.of(
                Map.of("name", "ENABLE_ACCOUNT_SIGNUP", "editable", true,
                        "restartRequired", false, "masked", false, "value", "false"),
                Map.of("name", "CAPTAIN_OPEN_AI_API_KEY", "editable", true,
                        "restartRequired", true, "masked", true)));

        mvc.perform(get("/api/superadmin/settings").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(2))
                .andExpect(jsonPath("$.editableCount").value(2))
                .andExpect(jsonPath("$.maskedCount").value(1))
                .andExpect(jsonPath("$.settings[1].restartRequired").value(true))
                // The secret has no value field at all, not a masked placeholder.
                .andExpect(jsonPath("$.settings[1].value").doesNotExist());
    }

    /** Read-only is a decision; the endpoint has to say so and where to go instead. */
    @Test
    void explainsWhySettingsAreReadOnlyAndWhereToEditThem() throws Exception {
        when(settings.settings()).thenReturn(List.of());

        mvc.perform(get("/api/superadmin/settings").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.readOnlyReason").value(
                        org.hamcrest.Matchers.containsString("clear_cache")))
                .andExpect(jsonPath("$.maskingReason").value(
                        org.hamcrest.Matchers.containsString("credentials")))
                .andExpect(jsonPath("$.editInChatwootUrl").value(
                        org.hamcrest.Matchers.containsString("/super_admin/settings")));
    }

    @Test
    void listsPlatformAppsWithTheirGrantCounts() throws Exception {
        when(settings.platformApps()).thenReturn(List.of(Map.of(
                "id", 1L, "name", "Connect By Etisalat", "grantedAccounts", 2L, "grantedUsers", 4L)));

        mvc.perform(get("/api/superadmin/platform-apps").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.apps[0].grantedAccounts").value(2))
                // No token, ever: this one is the credential the gateway itself authenticates with.
                .andExpect(jsonPath("$.apps[0].accessToken").doesNotExist())
                .andExpect(jsonPath("$.readOnlyReason").value(
                        org.hamcrest.Matchers.containsString("instance-wide")));
    }

    @Test
    void reportsAMissingDatabaseAsUnavailable() throws Exception {
        when(settings.settings()).thenThrow(new AccountDirectory.DirectoryUnavailable());

        mvc.perform(get("/api/superadmin/settings").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isServiceUnavailable());
    }
}
