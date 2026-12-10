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
import org.springframework.test.web.servlet.MvcResult;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Impersonation: the most dangerous thing this surface does.
 *
 * <p>The tests that matter here are the refusals and the privilege drop. An impersonated session
 * carries another person's credential, so the properties worth pinning down are that it is NOT a
 * super admin session, that the operator can always get back out, and that the exit is reachable
 * from inside - a guard mistake there would strand them with no recourse but clearing a cookie.
 */
@SpringBootTest
@AutoConfigureMockMvc
class ImpersonationTest {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private UserDirectory directory;

    @MockitoBean
    private PlatformApiClient platform;

    @MockitoBean
    private AccountDirectory accounts;

    private static final java.util.concurrent.atomic.AtomicLong NEXT_OPERATOR =
            new java.util.concurrent.atomic.AtomicLong(1L);

    private GatewaySession operator;

    @BeforeEach
    void setUp() {
        // A distinct operator id per test: SuperAdminRateLimiter holds one impersonation
        // bucket per user, so a shared id would let the earlier tests in this class exhaust the
        // allowance for the later ones.
        operator = sessions.create("operator-token", "pub", NEXT_OPERATOR.getAndIncrement(), 1L,
                "Dana", "dana@example.com", "administrator",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator")), true);

        when(platform.impersonationToken(anyLong())).thenReturn(json("""
                {"access_token":"target-token","user":{"id":37,"name":"Sam",
                 "email":"sam@example.com","pubsub_token":"target-pubsub"}}"""));
    }

    private static JsonNode json(String raw) {
        return JsonMapper.builder().build().readTree(raw);
    }

    private static Map<String, Object> user(long id, String email, boolean superAdmin) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id);
        row.put("name", "Sam");
        row.put("email", email);
        row.put("superAdmin", superAdmin);
        row.put("manageable", true);
        return row;
    }

    private void targetIsOrdinary(long id) {
        when(directory.find(id)).thenReturn(Optional.of(user(id, "sam@example.com", false)));
        when(directory.membershipsFor(id))
                .thenReturn(List.of(new GatewaySession.AccountMembership(1L, "Acme", "agent")));
    }

    /** Reads the session id the response told the browser to store. */
    private static String cookieFrom(MvcResult result) {
        Cookie cookie = result.getResponse().getCookie(COOKIE);
        assertNotNull(cookie, "expected a session cookie");
        return cookie.getValue();
    }

    @Test
    void startsAnImpersonationAndHandsBackANewSession() throws Exception {
        targetIsOrdinary(37L);

        MvcResult result = mvc.perform(post("/api/superadmin/users/37/impersonate")
                        .cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(37))
                .andExpect(jsonPath("$.impersonating").value(true))
                .andExpect(jsonPath("$.impersonatedBy").value("dana@example.com"))
                .andReturn();

        String newId = cookieFrom(result);
        assertNotEquals(operator.id(), newId, "impersonation must not reuse the operator's session");

        GatewaySession impersonated = sessions.find(newId).orElseThrow();
        assertEquals(37L, impersonated.userId());
        assertTrue(impersonated.isImpersonating());
        assertEquals("target-token", impersonated.chatwootAccessToken());

        // The operator's own session survives, which is what makes the exit possible.
        assertTrue(sessions.find(operator.id()).isPresent());
    }

    /**
     * The property the whole design rests on. If an impersonated session kept the super admin
     * flag, the person being impersonated could be used to reach this surface and impersonate
     * again, and the logs would no longer say whose authority was in use.
     */
    @Test
    void anImpersonatedSessionIsNotASuperAdminSession() throws Exception {
        targetIsOrdinary(37L);

        MvcResult result = mvc.perform(post("/api/superadmin/users/37/impersonate")
                        .cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isOk()).andReturn();

        String impersonatedId = cookieFrom(result);
        assertFalse(sessions.find(impersonatedId).orElseThrow().superAdmin());

        // And the surface itself refuses it.
        mvc.perform(get("/api/superadmin/users").cookie(new Cookie(COOKIE, impersonatedId)))
                .andExpect(status().isForbidden());

        // /auth/me must say so too, or the UI cannot show the banner or the way out.
        mvc.perform(get("/api/auth/me").cookie(new Cookie(COOKIE, impersonatedId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isSuperAdmin").value(false))
                .andExpect(jsonPath("$.impersonating").value(true))
                .andExpect(jsonPath("$.impersonatedBy").value("dana@example.com"));
    }

    /**
     * The exit must work from inside the impersonation, where the session is NOT a super admin.
     * Putting it behind the super admin guard would answer 403 and strand the operator.
     */
    @Test
    void endsAnImpersonationAndReturnsToTheOperatorsSession() throws Exception {
        targetIsOrdinary(37L);

        String impersonatedId = cookieFrom(mvc.perform(post("/api/superadmin/users/37/impersonate")
                .cookie(new Cookie(COOKIE, operator.id()))).andReturn());

        MvcResult stopped = mvc.perform(post("/api/auth/stop-impersonation")
                        .cookie(new Cookie(COOKIE, impersonatedId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.stopped").value(true))
                .andExpect(jsonPath("$.returnedTo.email").value("dana@example.com"))
                .andReturn();

        assertEquals(operator.id(), cookieFrom(stopped), "must hand the operator's own cookie back");
        assertTrue(sessions.find(impersonatedId).isEmpty(), "the impersonated session must be discarded");

        // And super admin access is usable again immediately.
        when(accounts.list(null, 1, 25))
                .thenReturn(new AccountDirectory.Page(List.of(), 0, 1, 25));
        mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isOk());
    }

    @Test
    void refusesToImpersonateAnotherSuperAdmin() throws Exception {
        when(directory.find(99L)).thenReturn(Optional.of(user(99L, "other@example.com", true)));

        mvc.perform(post("/api/superadmin/users/99/impersonate")
                        .cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("super admin cannot be impersonated")));

        verify(platform, never()).impersonationToken(anyLong());
    }

    @Test
    void refusesToImpersonateYourself() throws Exception {
        mvc.perform(post("/api/superadmin/users/" + operator.userId() + "/impersonate")
                        .cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isBadRequest());

        verify(platform, never()).impersonationToken(anyLong());
    }

    /** Account id 0 would make every account-scoped proxy path fail as if it were a bug. */
    @Test
    void refusesToImpersonateAUserWithNoMemberships() throws Exception {
        when(directory.find(38L)).thenReturn(Optional.of(user(38L, "nobody@example.com", false)));
        when(directory.membershipsFor(38L)).thenReturn(List.of());

        mvc.perform(post("/api/superadmin/users/38/impersonate")
                        .cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("belongs to no account")));

        verify(platform, never()).impersonationToken(anyLong());
    }

    @Test
    void refusesAnOrdinaryUserStartingAnImpersonation() throws Exception {
        GatewaySession agent = sessions.create("tok", "pub", 2L, 1L, "Sam", "sam@example.com",
                "agent", List.of(new GatewaySession.AccountMembership(1L, "Acme", "agent")), false);

        mvc.perform(post("/api/superadmin/users/37/impersonate").cookie(new Cookie(COOKIE, agent.id())))
                .andExpect(status().isForbidden());

        verify(platform, never()).impersonationToken(anyLong());
    }

    @Test
    void rejectsStoppingWhenTheSessionIsNotAnImpersonation() throws Exception {
        mvc.perform(post("/api/auth/stop-impersonation").cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("not an impersonation")));
    }

    /**
     * The operator's own session can expire while they are inside an impersonation. They must be
     * told why, rather than being dropped on a login page with no explanation.
     */
    @Test
    void explainsItselfWhenTheOperatorsOwnSessionExpiredMeanwhile() throws Exception {
        targetIsOrdinary(37L);

        String impersonatedId = cookieFrom(mvc.perform(post("/api/superadmin/users/37/impersonate")
                .cookie(new Cookie(COOKIE, operator.id()))).andReturn());

        sessions.remove(operator.id());

        mvc.perform(post("/api/auth/stop-impersonation").cookie(new Cookie(COOKIE, impersonatedId)))
                .andExpect(status().isGone())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("expired while you were impersonating")));

        assertTrue(sessions.find(impersonatedId).isEmpty(),
                "the impersonated session must not outlive the authority that created it");
    }

    @Test
    void reportsAMissingUserRatherThanMintingAToken() throws Exception {
        when(directory.find(404L)).thenReturn(Optional.empty());

        mvc.perform(post("/api/superadmin/users/404/impersonate")
                        .cookie(new Cookie(COOKIE, operator.id())))
                .andExpect(status().isNotFound());

        verify(platform, never()).impersonationToken(anyLong());
    }
}
