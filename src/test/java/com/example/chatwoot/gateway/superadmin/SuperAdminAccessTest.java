package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Covers the super admin boundary.
 *
 * <p>These run before any super admin feature exists, which is the point: the namespace grants
 * platform-wide control over every tenant, so the refusal has to be proven correct BEFORE
 * anything valuable is mounted behind it. A later phase that adds an endpoint inherits this
 * protection without having to remember an annotation.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminAccessTest {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    private static final List<GatewaySession.AccountMembership> ONE_ACCOUNT =
            List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator"));

    private GatewaySession signIn(boolean superAdmin) {
        return sessions.create(
                "chatwoot-access-token-value", "pubsub-token-value", 7L, 1L,
                "Dana", "dana@example.com", "administrator", ONE_ACCOUNT, superAdmin);
    }

    @Test
    void refusesAnAccountAdministratorWhoIsNotASuperAdmin() throws Exception {
        // An account administrator is the highest ORDINARY role and still must not pass:
        // Chatwoot models super admin on the user row, not as a role on a membership.
        GatewaySession session = signIn(false);

        mvc.perform(get("/api/superadmin/status").cookie(new Cookie(COOKIE, session.id())))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.message").value("Super admin access required"));
    }

    /**
     * 401, not 403. An expired session and a forbidden one are different problems: signing in
     * again fixes the first and can never fix the second.
     */
    @Test
    void answersUnauthorizedRatherThanForbiddenWhenNotSignedIn() throws Exception {
        mvc.perform(get("/api/superadmin/status"))
                .andExpect(status().isUnauthorized());

        mvc.perform(get("/api/superadmin/status").cookie(new Cookie(COOKIE, "not-a-real-session")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void admitsASuperAdmin() throws Exception {
        GatewaySession session = signIn(true);

        mvc.perform(get("/api/superadmin/status").cookie(new Cookie(COOKIE, session.id())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(7))
                .andExpect(jsonPath("$.email").value("dana@example.com"));
    }

    /**
     * The status endpoint reports WHETHER credentials are configured, never what they are. This
     * response reaches a browser, and a credential that reaches a browser has leaked.
     */
    @Test
    void neverRevealsTheDatabaseOrPlatformCredentials() throws Exception {
        GatewaySession session = signIn(true);

        String body = mvc.perform(get("/api/superadmin/status").cookie(new Cookie(COOKIE, session.id())))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(body)
                .doesNotContain("jdbc:")
                .doesNotContain("password")
                .doesNotContain("apiAccessToken")
                .doesNotContain("api_access_token")
                .doesNotContain("chatwoot-access-token-value")
                .doesNotContain("pubsub-token-value");
    }

    /**
     * Super admin is a property of the PERSON. Switching account must neither grant it nor drop
     * it: dropping it would throw an operator out of the surface mid-task, and granting it would
     * be privilege escalation through a request the client controls.
     */
    @Test
    void survivesAnAccountSwitch() throws Exception {
        GatewaySession session = sessions.create(
                "chatwoot-access-token-value", "pubsub-token-value", 7L, 1L,
                "Dana", "dana@example.com", "administrator",
                List.of(
                        new GatewaySession.AccountMembership(1L, "Acme", "administrator"),
                        new GatewaySession.AccountMembership(2L, "Globex", "agent")),
                true);

        mvc.perform(post("/api/auth/switch-account")
                        .cookie(new Cookie(COOKIE, session.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(2))
                .andExpect(jsonPath("$.role").value("agent"))
                .andExpect(jsonPath("$.isSuperAdmin").value(true));

        assertThat(sessions.find(session.id()).orElseThrow().superAdmin()).isTrue();

        mvc.perform(get("/api/superadmin/status").cookie(new Cookie(COOKIE, session.id())))
                .andExpect(status().isOk());
    }

    /** The convenience overload must fail closed, never granting the privilege by omission. */
    @Test
    void theShorterCreateOverloadDoesNotGrantSuperAdmin() {
        GatewaySession session = sessions.create(
                "token", "pubsub", 9L, 1L, "Sam", "sam@example.com", "administrator", ONE_ACCOUNT);

        assertThat(session.superAdmin()).isFalse();
    }

    @Test
    void reportsTheFlagOnAuthMe() throws Exception {
        mvc.perform(get("/api/auth/me").cookie(new Cookie(COOKIE, signIn(true).id())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isSuperAdmin").value(true));

        mvc.perform(get("/api/auth/me").cookie(new Cookie(COOKIE, signIn(false).id())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isSuperAdmin").value(false));
    }

    /**
     * An unimplemented super admin path must 404 HERE rather than fall through to the catch-all
     * proxy on /api/**, which would forward it to Chatwoot as an account-scoped URL - sending the
     * user's token upstream and reporting a path nobody wrote.
     */
    @Test
    void refusesAnUnknownSuperAdminPathWithoutProxyingIt() throws Exception {
        GatewaySession session = signIn(true);

        // Deliberately a path no phase implements. This assertion previously used
        // /api/superadmin/accounts, which phase 1 then implemented - a good failure, but it
        // meant the catch-all stopped being covered at exactly the moment more paths appeared.
        mvc.perform(get("/api/superadmin/not-a-real-section").cookie(new Cookie(COOKIE, session.id())))
                .andExpect(status().isNotFound())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("No such super admin endpoint")));
    }
}
