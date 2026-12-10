package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.NoUniqueBeanDefinitionException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The catch-all in {@link SuperAdminAdvice}.
 *
 * <p>Written after a real incident: a bean-wiring mistake made every super admin read throw
 * {@code NoUniqueBeanDefinitionException}, nothing handled it, and the console showed a bare 500
 * with no JSON body and nothing naming the path.
 *
 * <p>The second test is the one that keeps this honest. A catch-all on {@code Exception} is one
 * careless line away from swallowing Spring's own validation failures and turning every 400 into
 * a 500 - a worse bug than the one it fixes.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SuperAdminAdviceTest {

    private static final String COOKIE = "CWGW_SESSION";

    private static final java.util.concurrent.atomic.AtomicLong NEXT_ACTOR =
            new java.util.concurrent.atomic.AtomicLong(5_000);

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    @MockitoBean
    private AccountDirectory accounts;

    @MockitoBean
    private PlatformApiClient platform;

    private String superAdmin;

    @BeforeEach
    void setUp() {
        superAdmin = sessions.create("tok", "pub", NEXT_ACTOR.getAndIncrement(), 1L,
                "Dana", "dana@example.com", "administrator",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator")),
                true).id();
        when(platform.isConfigured()).thenReturn(true);
    }

    /** The exact failure that prompted this: an unforeseen exception from a read. */
    @Test
    void turnsAnUnforeseenFailureIntoAJsonFiveHundred() throws Exception {
        when(accounts.list(any(), any(Integer.class), any(Integer.class)))
                .thenThrow(new NoUniqueBeanDefinitionException(JdbcTemplate.class, 2, "two of them"));

        mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isInternalServerError())
                // A body at all, which is what was missing.
                .andExpect(jsonPath("$.message").exists())
                // And the path, so the console can say which call failed.
                .andExpect(jsonPath("$.path").value("/api/superadmin/accounts"));
    }

    /** The operator cannot act on a Java exception message, and some of them quote config. */
    @Test
    void doesNotLeakTheExceptionDetailToTheCaller() throws Exception {
        when(accounts.list(any(), any(Integer.class), any(Integer.class)))
                .thenThrow(new IllegalStateException("jdbc:postgresql://db/secret?password=hunter2"));

        mvc.perform(get("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.message")
                        .value(org.hamcrest.Matchers.not(
                                org.hamcrest.Matchers.containsString("hunter2"))))
                .andExpect(jsonPath("$.message")
                        .value(org.hamcrest.Matchers.not(
                                org.hamcrest.Matchers.containsString("jdbc:"))));
    }

    /**
     * Validation must still be a 400.
     *
     * <p>{@code MethodArgumentNotValidException} implements {@code ErrorResponse} and already
     * carries its own status; the catch-all has to defer to that rather than flatten it.
     */
    @Test
    void leavesValidationFailuresAsBadRequests() throws Exception {
        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"\"}"))
                .andExpect(status().isBadRequest());
    }

    /** And so must a malformed body, which Spring also classifies for itself. */
    @Test
    void leavesAMalformedBodyAsABadRequest() throws Exception {
        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{not json"))
                .andExpect(status().isBadRequest());
    }

    /** The guard still runs first: an unauthenticated caller gets 401, not the catch-all. */
    @Test
    void doesNotInterfereWithTheGuard() throws Exception {
        mvc.perform(get("/api/superadmin/accounts")).andExpect(status().isUnauthorized());
    }
}
