package com.example.chatwoot.gateway.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * C9: an outbound call must not be able to hang forever.
 *
 * <p>Against localhost the missing timeouts were invisible — nothing ever failed to respond. Now
 * that Chatwoot is on EKS every proxied call crosses a network that can blackhole a connection,
 * and with no read timeout one such call holds a servlet thread until the OS gives up.
 *
 * <p>Asserting the property is set would prove nothing; the question is whether it reaches the
 * {@code RestClient.Builder} that {@code ChatwootAuthClient}, {@code ChatwootProxyController} and
 * {@code PlatformApiClient} all inject. So this points a client built from that very builder at a
 * socket which accepts the connection and then says nothing at all — the blackhole case — and
 * requires it to give up.
 *
 * <p>This test earned its keep immediately. The fix was first written with
 * {@code spring.http.client.*} (singular), which is deprecated since Boot 4.0.0 and inert: it
 * binds without complaint and leaves the client with no timeout whatsoever. This test hung for ten
 * minutes. The working property is {@code spring.http.clients.*}, plural.
 *
 * <p>Deliberately a top-level class. The first version nested both halves as {@code static}
 * classes, which Surefire only discovers when named explicitly — so a full {@code mvn test} ran
 * neither of them and reported the same count as before. A guard that does not run is worse than
 * no guard, because it reads as coverage.
 *
 * <p>1s rather than the shipped 20s so this costs a second, not twenty. {@link HttpClientConfigTest}
 * is what proves production sets a real value.
 */
@SpringBootTest(properties = {
        "spring.http.clients.read-timeout=1s",
        "spring.http.clients.connect-timeout=1s",
})
class HttpClientTimeoutTest {

    @Autowired
    private RestClient.Builder builder;

    @Test
    @Timeout(30) // If the timeout regresses this hangs forever; fail fast instead.
    void givesUpOnAServerThatAcceptsAndThenSaysNothing() throws IOException {
        // Accepts the TCP connection, never writes a byte, never closes. With no read timeout a
        // client waits here indefinitely - which was the state of every call but two.
        try (ServerSocket silent = new ServerSocket(0)) {
            RestClient client = builder.baseUrl("http://127.0.0.1:" + silent.getLocalPort()).build();

            long startedAt = System.nanoTime();
            assertThatThrownBy(() -> client.get().uri("/anything").retrieve().body(String.class))
                    .isInstanceOf(ResourceAccessException.class);
            Duration waited = Duration.ofNanos(System.nanoTime() - startedAt);

            // The floor matters as much as the ceiling: failing instantly would mean the
            // connection was refused, which would make this pass for the wrong reason.
            assertThat(waited).isBetween(Duration.ofMillis(700), Duration.ofSeconds(10));
        }
    }
}
