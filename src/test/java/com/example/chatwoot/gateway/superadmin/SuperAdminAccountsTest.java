package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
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
 * Covers the accounts surface: that it is guarded, that writes reach the Platform API rather than
 * the database, and that each upstream failure keeps its own identity.
 *
 * <p>That last point is the reason most of these exist. Chatwoot answers 401 both for a bad token
 * and for an account the platform app was never granted, and the two have completely different
 * fixes. Flattening them would send an operator to check credentials when the real answer is to
 * run the permissibles backfill.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminAccountsTest {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private AccountDirectory directory;

    @MockitoBean
    private PlatformApiClient platform;

    private String superAdmin;
    private String ordinary;

    @BeforeEach
    void signIn() {
        List<GatewaySession.AccountMembership> one =
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator"));

        superAdmin = sessions.create("tok", "pub", 7L, 1L, "Dana", "dana@example.com",
                "administrator", one, true).id();
        ordinary = sessions.create("tok", "pub", 8L, 1L, "Sam", "sam@example.com",
                "administrator", one, false).id();
    }

    private static Map<String, Object> account(long id, String name, boolean manageable) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("name", name);
        row.put("status", "active");
        row.put("manageable", manageable);
        return row;
    }

    private static tools.jackson.databind.JsonNode json(String raw) {
        return JsonMapper.builder().build().readTree(raw);
    }

    @Test
    void refusesAnOrdinaryUserOnEveryVerb() throws Exception {
        mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, ordinary)))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, ordinary))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"X\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(delete("/api/superadmin/accounts/1").cookie(new Cookie(COOKIE, ordinary)))
                .andExpect(status().isForbidden());

        // Nothing reached the Platform API: the guard runs before the controller.
        verify(platform, never()).createAccount(any());
        verify(platform, never()).deleteAccount(anyLong());
    }

    @Test
    void listsAccountsWithTheirCounts() throws Exception {
        when(directory.list(null, 1, 25))
                .thenReturn(new AccountDirectory.Page(List.of(account(1, "Acme", true)), 1, 1, 25));

        mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.accounts[0].name").value("Acme"))
                .andExpect(jsonPath("$.accounts[0].manageable").value(true));
    }

    @Test
    void answersNotFoundForAnAccountThatDoesNotExist() throws Exception {
        when(directory.find(999L)).thenReturn(Optional.empty());

        mvc.perform(get("/api/superadmin/accounts/999").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isNotFound());
    }

    /**
     * An account the platform app was never granted must still be READABLE. It exists, the
     * operator can legitimately look at it, and hiding it would make the instance look smaller
     * than it is.
     */
    @Test
    void stillShowsAnAccountThatCannotBeManaged() throws Exception {
        when(directory.find(5L)).thenReturn(Optional.of(account(5, "Orphan", false)));

        mvc.perform(get("/api/superadmin/accounts/5").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Orphan"))
                .andExpect(jsonPath("$.manageable").value(false));

        // No enrichment attempted - it would only produce a confusing upstream error.
        verify(platform, never()).getAccount(anyLong());
    }

    /** A failed enrichment must degrade, not take the whole page down with it. */
    @Test
    void survivesTheEnrichmentCallFailing() throws Exception {
        when(directory.find(1L)).thenReturn(Optional.of(account(1, "Acme", true)));
        when(platform.isConfigured()).thenReturn(true);
        when(platform.getAccount(1L)).thenThrow(
                new PlatformApiClient.PlatformCallFailed(HttpStatusCode.valueOf(500), "upstream boom"));

        mvc.perform(get("/api/superadmin/accounts/1").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Acme"))
                .andExpect(jsonPath("$.enrichmentFailed").value(true));
    }

    @Test
    void createsAnAccountThroughThePlatformApi() throws Exception {
        when(platform.createAccount(any()))
                .thenReturn(json("{\"id\":42,\"name\":\"New Co\",\"status\":\"active\"}"));

        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"New Co\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(42));
    }

    /**
     * Create must not crash when the optional fields are absent. Map.of throws on a null value,
     * which would turn "name only" - the commonest case - into a 500.
     */
    @Test
    void createsAnAccountWithOnlyANameSupplied() throws Exception {
        when(platform.createAccount(any())).thenReturn(json("{\"id\":43,\"name\":\"Minimal\"}"));

        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Minimal\"}"))
                .andExpect(status().isCreated());
    }

    @Test
    void rejectsAnAccountWithNoName() throws Exception {
        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"\"}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).createAccount(any());
    }

    /** A PATCH must send ONLY what changed, or renaming would blank the other fields. */
    @Test
    void sendsOnlyTheFieldsThatChanged() throws Exception {
        when(platform.updateAccount(eq(1L), any())).thenReturn(json("{\"id\":1,\"name\":\"Renamed\"}"));

        mvc.perform(patch("/api/superadmin/accounts/1").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Renamed\"}"))
                .andExpect(status().isOk());

        verify(platform).updateAccount(1L, Map.of("name", "Renamed"));
    }

    @Test
    void refusesAnUpdateThatChangesNothing() throws Exception {
        mvc.perform(patch("/api/superadmin/accounts/1").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).updateAccount(anyLong(), any());
    }

    @Test
    void suspendsAnAccountByStatus() throws Exception {
        when(platform.updateAccount(eq(1L), any())).thenReturn(json("{\"id\":1,\"status\":\"suspended\"}"));

        mvc.perform(patch("/api/superadmin/accounts/1").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"suspended\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("suspended"));

        verify(platform).updateAccount(1L, Map.of("status", "suspended"));
    }

    /** 202, not 204: Chatwoot queues the work in DeleteObjectJob and the row lingers briefly. */
    @Test
    void reportsDeletionAsAcceptedRatherThanDone() throws Exception {
        mvc.perform(delete("/api/superadmin/accounts/1").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.message").value(org.hamcrest.Matchers.containsString("background")));

        verify(platform).deleteAccount(1L);
    }

    /** The two 401 causes must stay distinguishable, because their fixes are different. */
    @Test
    void translatesAnUnregisteredAccountIntoAnActionableRefusal() throws Exception {
        doThrow(new PlatformApiClient.PlatformAccessDenied(
                "This account is not registered with the platform app, so it cannot be modified. "
                        + "Run scripts/backfill-platform-permissibles.rb."))
                .when(platform).deleteAccount(9L);

        mvc.perform(delete("/api/superadmin/accounts/9").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("backfill-platform-permissibles")));
    }

    @Test
    void reportsMissingPlatformCredentialsAsUnavailable() throws Exception {
        when(platform.createAccount(any())).thenThrow(new PlatformApiClient.PlatformNotConfigured());

        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"X\"}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("gateway.platform")));
    }

    @Test
    void reportsAMissingDatabaseAsUnavailable() throws Exception {
        when(directory.list(any(), anyInt(), anyInt()))
                .thenThrow(new AccountDirectory.DirectoryUnavailable());

        mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("gateway.chatwoot-db")));
    }
}
