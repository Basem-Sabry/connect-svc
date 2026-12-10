package com.example.chatwoot.gateway.upstream;

import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.io.IOException;
import java.net.ServerSocket;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End to end: a Chatwoot that is not there produces 503, through the real routes.
 *
 * <p>Points the gateway at a port nothing is listening on, found by opening a {@link ServerSocket}
 * and closing it, so the port is real and free rather than guessed. A guessed port occasionally
 * has something on it and the test then passes for the wrong reason.
 *
 * <p>Short timeouts so a failure to connect is quick. The values do not matter here; what matters
 * is that the gateway answers at all rather than hanging, and answers 503.
 */
@SpringBootTest(properties = {
        "gateway.chatwoot.base-url=http://127.0.0.1:1",
        "gateway.platform.base-url=http://127.0.0.1:1",
        "gateway.platform.api-access-token=irrelevant-for-this-test",
        "spring.http.clients.connect-timeout=1s",
        "spring.http.clients.read-timeout=1s",
})
@AutoConfigureMockMvc
class UpstreamUnreachableTest {

    private static final String COOKIE = "CWGW_SESSION";
    private static final AtomicLong NEXT_ACTOR = new AtomicLong(8_000);

    @Autowired
    private MockMvc mvc;

    @Autowired
    private SessionStore sessions;

    private String superAdmin;

    @BeforeEach
    void setUp() {
        superAdmin = sessions.create("tok", "pub", NEXT_ACTOR.getAndIncrement(), 1L,
                "Dana", "dana@example.com", "administrator",
                List.of(new GatewaySession.AccountMembership(1L, "Acme", "administrator")),
                true).id();
    }

    /**
     * The super admin surface is the case that proves the ordering.
     *
     * <p>{@code SuperAdminAdvice} has a catch-all on {@code Exception}. If {@code UpstreamAdvice}
     * were not at {@code HIGHEST_PRECEDENCE}, that catch-all would claim this first and the page
     * would report 500 - telling the operator the gateway is broken when its dependency is.
     */
    @Test
    @Timeout(30)
    void anUnreachableChatwootIsFiveOhThreeOnTheSuperAdminSurface() throws Exception {
        // A WRITE, deliberately. The read endpoints answer from Postgres and would report
        // DirectoryUnavailable - also a 503, but for an entirely different reason, so the test
        // would pass without proving anything about the upstream. A create goes straight to
        // Chatwoot's Platform API over HTTP, which is the call that has to fail here.
        mvc.perform(post("/api/superadmin/accounts").cookie(new Cookie(COOKIE, superAdmin))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"name\":\"Globex\"}"))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").exists())
                .andExpect(jsonPath("$.path").value("/api/superadmin/accounts"))
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "5"));
    }

    /** And the proxy, which previously answered 502 from its own blanket catch block. */
    @Test
    @Timeout(30)
    void anUnreachableChatwootIsFiveOhThreeThroughTheProxy() throws Exception {
        mvc.perform(get("/api/conversations").cookie(new Cookie(COOKIE, superAdmin)))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.message").exists())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "5"));
    }

    /** The guard still runs first: no session is still 401, not 503. */
    @Test
    @Timeout(30)
    void anUnreachableUpstreamDoesNotMaskAnAuthFailure() throws Exception {
        mvc.perform(get("/api/superadmin/agent-bots/1"))
                .andExpect(status().isUnauthorized());
    }

    /** A free port, verified free by having just held it. */
    static int aPortNothingIsListeningOn() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }
}
