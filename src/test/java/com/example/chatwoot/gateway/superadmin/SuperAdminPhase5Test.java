package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.audit.AuditEvent;
import com.example.chatwoot.gateway.audit.AuditLog;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The audit trail and the rate limiter.
 *
 * <p>The assertions that matter are that an action produces a record naming the right person, that
 * no record ever carries a credential, and that the limiter charges the actor rather than the
 * world.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminPhase5Test {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private AuditLog auditLog;

    @MockitoBean
    private AccountDirectory accounts;

    @MockitoBean
    private UserDirectory users;

    @MockitoBean
    private AgentBotDirectory bots;

    @MockitoBean
    private PlatformApiClient platform;

    /**
     * Each test gets its own actor id.
     *
     * <p>{@link SuperAdminRateLimiter} is a singleton holding one bucket per user id, so a shared
     * actor would let the burst test below exhaust the allowance for every test that runs after
     * it. That is exactly what the limiter is supposed to do - it just has to be isolated here.
     */
    private static final java.util.concurrent.atomic.AtomicLong NEXT_ACTOR =
            new java.util.concurrent.atomic.AtomicLong(1_000);

    private String superAdmin;
    private long actorId;
    private String actorEmail;

    @BeforeEach
    void setUp() {
        actorId = NEXT_ACTOR.getAndIncrement();
        actorEmail = "dana" + actorId + "@example.com";

        superAdmin = sessions.create("tok", "pub", actorId, 1L, "Dana", actorEmail,
                "administrator",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator")),
                true).id();

        when(platform.isConfigured()).thenReturn(true);
        when(auditLog.durable()).thenReturn(true);
        when(auditLog.backend()).thenReturn("postgres");
    }

    private static JsonNode json(String raw) {
        return JsonMapper.builder().build().readTree(raw);
    }

    private AuditEvent captureOne() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditLog).record(captor.capture());
        return captor.getValue();
    }

    // --- recording -------------------------------------------------------------------------

    @Test
    void recordsAnAccountCreationAgainstTheSignedInSuperAdmin() throws Exception {
        when(platform.createAccount(any())).thenReturn(json("{\"id\":9,\"name\":\"Globex\"}"));

        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"Globex\"}"))
                .andExpect(status().isCreated());

        AuditEvent event = captureOne();
        assertThat(event.action()).isEqualTo("account.create");
        assertThat(event.targetType()).isEqualTo("Account");
        assertThat(event.targetId()).isEqualTo(9L);
        assertThat(event.outcome()).isEqualTo(AuditEvent.OK);
        // The actor comes from the session the guard resolved, never from the request body.
        assertThat(event.actorUserId()).isEqualTo(actorId);
        assertThat(event.actorEmail()).isEqualTo(actorEmail);
    }

    /** An update must record which fields changed, not what they became. */
    @Test
    void recordsFieldNamesOnAnUpdateRatherThanValues() throws Exception {
        when(platform.updateAccount(any(Long.class), any())).thenReturn(json("{\"id\":9}"));

        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .patch("/api/superadmin/accounts/9").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domain\":\"secret-internal.example.com\"}"))
                .andExpect(status().isOk());

        AuditEvent event = captureOne();
        assertThat(event.detail().toString()).contains("domain");
        assertThat(event.detail().toString()).doesNotContain("secret-internal.example.com");
    }

    /** The reveal is the event; the token must not be in the record. */
    @Test
    void recordsABotTokenRevealWithoutTheToken() throws Exception {
        when(bots.find(5L)).thenReturn(Optional.of(Map.of(
                "id", 5L, "name", "Triage", "manageable", true, "global", false)));
        when(platform.getAgentBot(5L)).thenReturn(json(
                "{\"id\":5,\"access_token\":\"bot-secret-value\"}"));

        mvc.perform(get("/api/superadmin/agent-bots/5?withToken=true")
                .cookie(new Cookie(COOKIE, superAdmin))).andExpect(status().isOk());

        AuditEvent event = captureOne();
        assertThat(event.action()).isEqualTo("bot.token.reveal");
        assertThat(event.toLogLine()).doesNotContain("bot-secret-value");
    }

    /** The attempts that fail are often the interesting ones. */
    @Test
    void recordsARefusedSelfDeletion() throws Exception {
        mvc.perform(delete("/api/superadmin/users/" + actorId).cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isConflict());

        AuditEvent event = captureOne();
        assertThat(event.action()).isEqualTo("user.delete");
        assertThat(event.outcome()).isEqualTo(AuditEvent.REFUSED);
        assertThat(event.detail().get("reason").toString()).contains("own account");
        verify(platform, never()).deleteUser(actorId);
    }

    @Test
    void recordsARefusedImpersonationOfAnotherSuperAdmin() throws Exception {
        when(users.find(7L)).thenReturn(Optional.of(Map.of(
                "id", 7L, "name", "Sam", "email", "sam@example.com", "superAdmin", true)));

        mvc.perform(post("/api/superadmin/users/7/impersonate")
                .cookie(new Cookie(COOKIE, superAdmin))).andExpect(status().isForbidden());

        AuditEvent event = captureOne();
        assertThat(event.action()).isEqualTo("impersonation.start");
        assertThat(event.outcome()).isEqualTo(AuditEvent.REFUSED);
    }

    // --- the scrub net ---------------------------------------------------------------------

    /**
     * A caller that passes a credential-shaped key gets it withheld rather than recorded.
     *
     * <p>The rule is the caller's to keep - this only catches the obvious mistakes - but the net
     * is what stops one careless call site from putting a token in the audit table.
     */
    @Test
    void withholdsCredentialShapedDetailKeys() {
        AuditEvent event = new AuditEvent(Instant.now(), 1L, "dana@example.com", "test",
                "User", 1L, AuditEvent.OK, "127.0.0.1",
                new java.util.LinkedHashMap<>(Map.of(
                        "accessToken", "should-not-appear",
                        "api_secret", "should-not-appear-either",
                        "fields", "[name]")));

        assertThat(event.detail().get("accessToken")).isEqualTo("[withheld by AuditEvent.scrub]");
        assertThat(event.detail().get("api_secret")).isEqualTo("[withheld by AuditEvent.scrub]");
        // Ordinary keys pass through untouched.
        assertThat(event.detail().get("fields")).isEqualTo("[name]");
    }

    // --- reading back ----------------------------------------------------------------------

    @Test
    void readsBackTheTrail() throws Exception {
        when(auditLog.recent(50, 0, null)).thenReturn(List.of(new AuditEvent(
                Instant.parse("2026-12-01T10:00:00Z"), 1L, "dana@example.com",
                "account.delete", "Account", 9L, AuditEvent.OK, "10.0.0.4", Map.of())));
        when(auditLog.count(null)).thenReturn(1L);

        mvc.perform(get("/api/superadmin/audit").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events[0].action").value("account.delete"))
                .andExpect(jsonPath("$.events[0].actorEmail").value("dana@example.com"))
                .andExpect(jsonPath("$.durable").value(true))
                .andExpect(jsonPath("$.notice").doesNotExist());
    }

    /** "Nothing happened" and "nothing was kept" must not render identically. */
    @Test
    void saysSoWhenTheTrailIsNotDurable() throws Exception {
        when(auditLog.durable()).thenReturn(false);
        when(auditLog.backend()).thenReturn("application-log");
        when(auditLog.recent(50, 0, null)).thenReturn(List.of());
        when(auditLog.count(null)).thenReturn(-1L);

        mvc.perform(get("/api/superadmin/audit").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.durable").value(false))
                .andExpect(jsonPath("$.notice").value(
                        org.hamcrest.Matchers.containsString("cannot be read back")));
    }

    /** The runbook's routine check, as one request rather than SQL. */
    @Test
    void narrowsTheTrailToRefusalsWhenAsked() throws Exception {
        when(auditLog.recent(50, 0, "refused")).thenReturn(List.of(new AuditEvent(
                Instant.parse("2026-12-01T10:00:00Z"), 1L, "dana@example.com",
                "impersonation.start", "User", 7L, AuditEvent.REFUSED, "10.0.0.4",
                Map.of("reason", "target is a super admin"))));
        when(auditLog.count("refused")).thenReturn(1L);

        mvc.perform(get("/api/superadmin/audit?outcome=refused")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("refused"))
                .andExpect(jsonPath("$.events[0].outcome").value("refused"));
    }

    /**
     * The count has to use the same filter.
     *
     * <p>Otherwise the total is the unfiltered one, and the UI offers pages that hold nothing -
     * the reader concludes records went missing.
     */
    @Test
    void countsUnderTheSameFilter() throws Exception {
        when(auditLog.recent(50, 0, "refused")).thenReturn(List.of());
        when(auditLog.count("refused")).thenReturn(3L);

        mvc.perform(get("/api/superadmin/audit?outcome=refused")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(jsonPath("$.total").value(3));

        verify(auditLog).count("refused");
        verify(auditLog, never()).count(null);
    }

    /** A typo must not answer an empty page, which would be read as "nothing matched". */
    @Test
    void rejectsAnUnknownOutcome() throws Exception {
        mvc.perform(get("/api/superadmin/audit?outcome=refuzed")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isBadRequest());

        verify(auditLog, never()).recent(any(Integer.class), any(Integer.class), any());
    }

    @Test
    void capsTheAuditPageSize() throws Exception {
        when(auditLog.recent(100, 0, null)).thenReturn(List.of());

        mvc.perform(get("/api/superadmin/audit?pageSize=5000")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pageSize").value(100));

        verify(auditLog).recent(100, 0, null);
    }

    @Test
    void requiresASuperAdminToReadTheTrail() throws Exception {
        String agent = sessions.create("tok", "pub", NEXT_ACTOR.getAndIncrement(), 1L,
                "Sam", "sam@example.com", "agent",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "agent")), false).id();

        mvc.perform(get("/api/superadmin/audit")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/superadmin/audit").cookie(new Cookie(COOKIE, agent)))
                .andExpect(status().isForbidden());
    }

    // --- rate limiting ---------------------------------------------------------------------

    /**
     * The impersonation bucket holds 10, so the eleventh attempt in a burst is refused with
     * Retry-After. Uses the refused-target path so nothing is actually impersonated.
     *
     * <p>Reads the capacity from the limiter rather than hard-coding it, so tuning the limit does
     * not silently turn this into a test of nothing.
     */
    @Test
    void refusesAnImpersonationBurstBeyondTheAllowance() throws Exception {
        when(users.find(7L)).thenReturn(Optional.of(Map.of(
                "id", 7L, "name", "Sam", "email", "sam@example.com", "superAdmin", true)));

        for (int i = 0; i < SuperAdminRateLimiter.impersonationBurst(); i++) {
            mvc.perform(post("/api/superadmin/users/7/impersonate")
                    .cookie(new Cookie(COOKIE, superAdmin))).andExpect(status().isForbidden());
        }

        mvc.perform(post("/api/superadmin/users/7/impersonate")
                        .cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isTooManyRequests())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers
                        .header().exists("Retry-After"));
    }

    /**
     * An unauthenticated flood must not consume a real operator's allowance.
     *
     * <p>This is why the limiter is registered AFTER the guard: reversed, anyone could exhaust a
     * named operator's bucket, or create one bucket per forged cookie.
     */
    @Test
    void doesNotChargeAnyoneForRefusedUnauthenticatedRequests() throws Exception {
        for (int i = 0; i < 40; i++) {
            mvc.perform(post("/api/superadmin/users/7/impersonate"))
                    .andExpect(status().isUnauthorized());
        }

        // The operator's own bucket is untouched, so their next call reaches the handler.
        when(users.find(7L)).thenReturn(Optional.of(Map.of(
                "id", 7L, "name", "Sam", "email", "sam@example.com", "superAdmin", true)));

        mvc.perform(post("/api/superadmin/users/7/impersonate")
                .cookie(new Cookie(COOKIE, superAdmin))).andExpect(status().isForbidden());
    }

    /** Reads are generous on purpose: paging a list must never trip the limiter. */
    @Test
    void allowsNormalReadPaging() throws Exception {
        when(accounts.list(any(), any(Integer.class), any(Integer.class)))
                .thenReturn(new AccountDirectory.Page(List.of(), 0, 1, 25));

        for (int i = 0; i < 30; i++) {
            mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin)))
                    .andExpect(status().isOk());
        }
    }
}
