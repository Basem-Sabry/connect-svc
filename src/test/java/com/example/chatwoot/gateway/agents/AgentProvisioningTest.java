package com.example.chatwoot.gateway.agents;

import com.example.chatwoot.gateway.audit.AuditEvent;
import com.example.chatwoot.gateway.audit.AuditLog;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import com.example.chatwoot.gateway.superadmin.PlatformApiClient;
import com.example.chatwoot.gateway.superadmin.UserDirectory;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Creating an agent who can sign in at once, from the portal rather than the super admin console.
 *
 * <p>Most of what is worth testing here is about NOT doing things: not touching the instance-wide
 * Platform API before checking the caller is an administrator, not leaving an orphaned user when
 * the membership is refused, and not claiming to have set a password that Chatwoot ignored.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AgentProvisioningTest {

    private static final String COOKIE = "CWGW_SESSION";
    private static final String URL = "/api/agents/provision";
    private static final AtomicLong NEXT_USER = new AtomicLong(3_000);
    private static final JsonMapper JSON = JsonMapper.builder().build();

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private PlatformApiClient platform;

    @MockitoBean
    private ChatwootAgentClient agents;

    @MockitoBean
    private UserDirectory users;

    @MockitoBean
    private AuditLog audit;

    private String adminSession;

    @BeforeEach
    void setUp() {
        adminSession = signIn("administrator");
        when(platform.isConfigured()).thenReturn(true);
        when(users.isAvailable()).thenReturn(true);
        when(users.findByEmail(anyString())).thenReturn(Optional.empty());
        when(platform.createUser(any())).thenReturn(json("""
                {"id":77,"name":"Sara","email":"sara@example.com"}"""));
        when(agents.addToAccount(any(), anyLong(), anyString(), anyString(), anyString()))
                .thenReturn(json("{\"id\":77}"));
    }

    private String signIn(String role) {
        long id = NEXT_USER.getAndIncrement();
        return sessions.create("admin-token", "pub", id, 1L, "Dana", "dana@example.com", role,
                List.of(new GatewaySession.AccountMembership(1L, "Acme", role)), false).id();
    }

    private static JsonNode json(String raw) {
        return JSON.readTree(raw);
    }

    private static String body(String email, String password, String role) {
        return """
                {"name":"Sara","email":"%s","password":"%s","role":"%s"}"""
                .formatted(email, password, role);
    }

    private org.springframework.test.web.servlet.ResultActions call(String session, String payload)
            throws Exception {
        return mvc.perform(post(URL).cookie(new Cookie(COOKIE, session))
                .contentType(MediaType.APPLICATION_JSON).content(payload));
    }

    // ---------------------------------------------------------------- the happy path

    @Test
    void createsAConfirmedAgentWithNoInvitationEmail() throws Exception {
        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(77))
                .andExpect(jsonPath("$.confirmed").value(true))
                // The point of the whole feature: nothing was emailed.
                .andExpect(jsonPath("$.invitationSent").value(false))
                .andExpect(jsonPath("$.matchedExistingUser").value(false));

        verify(platform).createUser(any());
        verify(agents).addToAccount(any(), eq(77L), eq("sara@example.com"), eq("Sara"), eq("agent"));
    }

    /** The membership must go through the account-scoped call, not the platform one. */
    @Test
    void addsTheMembershipWithTheAdminsOwnTokenNotThePlatformToken() throws Exception {
        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isCreated());

        // putMembership is the Platform API route; using it would bypass Chatwoot's
        // authorization, the account's seat limit and inviter_id.
        verify(platform, never()).putMembership(anyLong(), anyLong(), anyString());
        verify(agents).addToAccount(any(), anyLong(), anyString(), anyString(), anyString());
    }

    @Test
    void neverSendsThePasswordToTheAuditLog() throws Exception {
        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isCreated());

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit).record(captor.capture());
        AuditEvent event = captor.getValue();

        assertThat(event.action()).isEqualTo("agent.provision");
        assertThat(event.outcome()).isEqualTo(AuditEvent.OK);
        assertThat(event.detail().toString()).doesNotContain("s3cret-pass");
        assertThat(event.detail()).containsEntry("emailVerificationSkipped", true);
    }

    // ---------------------------------------------------------------- authorization

    /**
     * The ordering guarantee.
     *
     * <p>A non-admin must be refused BEFORE the Platform API is touched. If the check happened
     * afterwards, or were left to Chatwoot's membership call, the rejected request would already
     * have created a user on the instance.
     */
    @Test
    void refusesANonAdministratorWithoutCreatingAnything() throws Exception {
        call(signIn("agent"), body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isForbidden());

        verify(platform, never()).createUser(any());
        verify(agents, never()).addToAccount(any(), anyLong(), anyString(), anyString(), anyString());
    }

    @Test
    void refusesWithNoSession() throws Exception {
        mvc.perform(post(URL).contentType(MediaType.APPLICATION_JSON)
                        .content(body("sara@example.com", "s3cret-pass", "agent")))
                .andExpect(status().isUnauthorized())
                // Echoed so the answer identifies which layer produced it; the proxy's own
                // unauthenticated reply is otherwise near-identical and carries no path.
                .andExpect(jsonPath("$.path").value(URL));

        verify(platform, never()).createUser(any());
    }

    /** A credential set under a borrowed identity is the one record that cannot be ambiguous. */
    @Test
    void refusesWhileImpersonating() throws Exception {
        // An administrator by role, but the person acting is a super admin wearing their face.
        String impersonating = sessions.createImpersonated("borrowed-token", "pub", 42L, 1L,
                "Someone", "someone@example.com", "administrator",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator")),
                new GatewaySession.Impersonation(1L, "dana@example.com", "return-session")).id();

        call(impersonating, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isForbidden());

        verify(platform, never()).createUser(any());
    }

    // ---------------------------------------------------------------- validation

    @Test
    void rejectsARoleThatIsNeitherAdministratorNorAgent() throws Exception {
        call(adminSession, body("sara@example.com", "s3cret-pass", "superadmin"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).createUser(any());
    }

    @Test
    void rejectsAPasswordChatwootWouldRefuse() throws Exception {
        call(adminSession, body("sara@example.com", "abc", "agent"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).createUser(any());
    }

    @Test
    void rejectsAMissingPassword() throws Exception {
        mvc.perform(post(URL).cookie(new Cookie(COOKIE, adminSession))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Sara\",\"email\":\"sara@example.com\",\"role\":\"agent\"}"))
                .andExpect(status().isBadRequest());

        verify(platform, never()).createUser(any());
    }

    // ---------------------------------------------------------------- the awkward cases

    /**
     * Chatwoot's platform create returns an existing user and ignores the password. Saying
     * nothing would leave the admin believing they had set a credential they had not.
     */
    @Test
    void saysSoWhenTheEmailAlreadyBelongsToSomebody() throws Exception {
        when(users.findByEmail("taken@example.com"))
                .thenReturn(Optional.of(Map.of("id", 9L, "email", "taken@example.com")));

        call(adminSession, body("taken@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.matchedExistingUser").value(true))
                .andExpect(jsonPath("$.notice").value(org.hamcrest.Matchers.containsString("NOT applied")));
    }

    /** And such a user must not be deleted if the membership then fails - they are not ours. */
    @Test
    void doesNotDeleteAPreexistingUserWhenTheMembershipFails() throws Exception {
        when(users.findByEmail("taken@example.com"))
                .thenReturn(Optional.of(Map.of("id", 9L, "email", "taken@example.com")));
        when(agents.addToAccount(any(), anyLong(), anyString(), anyString(), anyString()))
                .thenThrow(seatLimitRefusal());

        call(adminSession, body("taken@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isPaymentRequired());

        verify(platform, never()).deleteUser(anyLong());
    }

    /**
     * A refused membership must not leave an orphan.
     *
     * <p>Without this, an admin at their seat limit could loop and create instance users
     * indefinitely, each one rejected and each one left behind.
     */
    @Test
    void rollsBackTheUserWhenTheMembershipFails() throws Exception {
        when(agents.addToAccount(any(), anyLong(), anyString(), anyString(), anyString()))
                .thenThrow(seatLimitRefusal());

        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isPaymentRequired());

        verify(platform).deleteUser(77L);

        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit).record(captor.capture());
        assertThat(captor.getValue().outcome()).isEqualTo(AuditEvent.FAILED);
        assertThat(captor.getValue().detail()).containsEntry("rolledBack", true);
    }

    /**
     * Chatwoot's reason must survive, because it is the actionable part.
     *
     * <p>A seat-limit refusal that arrived as a generic 500 would send the admin looking for a
     * gateway fault instead of buying a licence.
     */
    @Test
    void relaysChatwootsOwnRefusalMessage() throws Exception {
        when(agents.addToAccount(any(), anyLong(), anyString(), anyString(), anyString()))
                .thenThrow(seatLimitRefusal());

        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isPaymentRequired())
                .andExpect(jsonPath("$.message").value(
                        "Account limit exceeded. Please purchase more licenses"));
    }

    /** An unreachable Chatwoot mid-provision still rolls back, and reports 503 not 500. */
    @Test
    void rollsBackAndReportsUnavailableWhenChatwootVanishesMidProvision() throws Exception {
        when(agents.addToAccount(any(), anyLong(), anyString(), anyString(), anyString()))
                .thenThrow(new org.springframework.web.client.ResourceAccessException(
                        "connect", new java.net.ConnectException("Connection refused")));

        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isServiceUnavailable());

        verify(platform).deleteUser(77L);
    }

    /** Chatwoot's actual seat-limit answer: 402 with its own message. */
    private static RestClientResponseException seatLimitRefusal() {
        return new RestClientResponseException(
                "Payment Required", HttpStatus.PAYMENT_REQUIRED, "Payment Required", null,
                "{\"message\":\"Account limit exceeded. Please purchase more licenses\"}"
                        .getBytes(java.nio.charset.StandardCharsets.UTF_8),
                java.nio.charset.StandardCharsets.UTF_8);
    }

    @Test
    void reportsUnavailableWhenThePlatformTokenIsMissing() throws Exception {
        when(platform.isConfigured()).thenReturn(false);

        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").value(
                        org.hamcrest.Matchers.containsString("invitation flow still works")));

        verify(platform, never()).createUser(any());
    }

    /**
     * The route must beat the proxy's {@code /api/**}.
     *
     * <p>If it ever stopped winning, the request would be forwarded verbatim to Chatwoot, which
     * has no such path - a 404 that looks like a Chatwoot problem rather than a routing one.
     */
    @Test
    void theRouteIsHandledHereAndNotForwardedToChatwoot() throws Exception {
        call(adminSession, body("sara@example.com", "s3cret-pass", "agent"))
                .andExpect(status().isCreated());

        // Handled locally: the gateway's own collaborators ran.
        verify(platform).createUser(any());
    }
}
