package com.example.chatwoot.gateway.auth;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Covers POST /api/auth/switch-account.
 *
 * <p>These assertions exist because this endpoint is the only thing standing between a
 * signed-in user and another tenant's data. The proxy derives every upstream path from the
 * session's account id, so if the membership check here is ever weakened, a client can read any
 * account by naming its id — and nothing else in the stack would stop it.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SwitchAccountTest {

    private static final String COOKIE = "CWGW_SESSION";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    private GatewaySession session;

    /** A user who is an administrator of account 1 and only an agent in account 2. */
    @BeforeEach
    void signIn() {
        session = sessions.create(
                "chatwoot-access-token-value", "pubsub-token-value", 7L, 1L,
                "Dana", "dana@example.com", "administrator",
                List.of(
                        new GatewaySession.AccountMembership(1L, "Acme", "administrator"),
                        new GatewaySession.AccountMembership(2L, "Globex", "agent")));
    }

    @Test
    void switchesToAnAccountTheUserBelongsTo() throws Exception {
        mvc.perform(post("/api/auth/switch-account")
                        .cookie(new Cookie(COOKIE, session.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(2));

        assertThat(sessions.find(session.id()).orElseThrow().accountId()).isEqualTo(2L);
    }

    /**
     * The role must travel with the account. Carrying the old one across would leave this user
     * holding administrator rights in an account where Chatwoot says they are only an agent.
     */
    @Test
    void adoptsTheRoleOfTheNewAccount() throws Exception {
        mvc.perform(post("/api/auth/switch-account")
                        .cookie(new Cookie(COOKIE, session.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("agent"))
                .andExpect(jsonPath("$.isAdministrator").value(false));

        assertThat(sessions.find(session.id()).orElseThrow().isAdministrator()).isFalse();
    }

    @Test
    void refusesAnAccountTheUserDoesNotBelongTo() throws Exception {
        mvc.perform(post("/api/auth/switch-account")
                        .cookie(new Cookie(COOKIE, session.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":999}"))
                .andExpect(status().isForbidden());

        // The refusal must leave the session untouched, not half-switched.
        GatewaySession after = sessions.find(session.id()).orElseThrow();
        assertThat(after.accountId()).isEqualTo(1L);
        assertThat(after.role()).isEqualTo("administrator");
    }

    @Test
    void rejectsAnUnauthenticatedSwitch() throws Exception {
        mvc.perform(post("/api/auth/switch-account")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2}"))
                .andExpect(status().isUnauthorized());
    }

    /** The response is built by publicView; this is the regression guard on that. */
    @Test
    void neverReturnsChatwootCredentials() throws Exception {
        String body = mvc.perform(post("/api/auth/switch-account")
                        .cookie(new Cookie(COOKIE, session.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"accountId\":2}"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andReturn().getResponse().getContentAsString();

        assertThat(body)
                .doesNotContain("chatwoot-access-token-value")
                .doesNotContain("pubsub-token-value");
    }
}
