package com.example.chatwoot.gateway.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;
import org.springframework.web.client.RestClient;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * C9, the other half: the shipped configuration actually sets the timeouts.
 *
 * <p>{@link HttpClientTimeoutTest} proves the mechanism works, but it supplies its own properties
 * — so without this class someone could delete the two lines from {@code application.yml} and that
 * test would still pass. Verified: reinstating the deprecated singular form makes
 * {@link #applicationConfigSetsBothTimeouts()} fail.
 */
@SpringBootTest
class HttpClientConfigTest {

    @Autowired
    private Environment environment;

    @Autowired
    private RestClient.Builder builder;

    @Test
    void applicationConfigSetsBothTimeouts() {
        assertThat(environment.getProperty("spring.http.clients.connect-timeout"))
                .as("C9: a connect timeout must be configured")
                .isNotBlank();
        assertThat(environment.getProperty("spring.http.clients.read-timeout"))
                .as("C9: a read timeout must be configured")
                .isNotBlank();
    }

    /** Bounded is the whole point: the fault being fixed is a call that never returns. */
    @Test
    void theShippedReadTimeoutIsBoundedAndSane() {
        assertThat(shipped("spring.http.clients.read-timeout"))
                .isGreaterThan(Duration.ZERO)
                .isLessThanOrEqualTo(Duration.ofSeconds(60));
    }

    /** Connecting is either quick or broken, so this one stays short. */
    @Test
    void theShippedConnectTimeoutIsShort() {
        assertThat(shipped("spring.http.clients.connect-timeout"))
                .isGreaterThan(Duration.ZERO)
                .isLessThanOrEqualTo(Duration.ofSeconds(10));
    }

    @Test
    void theSharedBuilderIsAvailableForInjection() {
        assertThat(builder).isNotNull();
    }

    /** Resolved through Spring's own conversion, so "3s" is parsed the way Boot parses it. */
    private Duration shipped(String key) {
        Duration value = environment.getProperty(key, Duration.class);
        assertThat(value).as(key + " must be set").isNotNull();
        return value;
    }
}
