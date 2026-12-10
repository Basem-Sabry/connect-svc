package com.example.chatwoot.gateway.upstream;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.ResourceAccessException;

import java.io.IOException;
import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * How {@link UpstreamAdvice} classifies an upstream failure.
 *
 * <p>The distinction is the point: "could not connect" and "connected then waited too long" have
 * different causes and different fixes, so they get different statuses. Collapsing both into 503
 * would throw away the most useful part of the failure.
 */
class UpstreamAdviceTest {

    @Test
    void connectionRefusedIsUnavailable() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("boom", new ConnectException("Connection refused")));

        assertThat(f.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(f.because()).isEqualTo("connection refused");
        // The message has to point at the fix, not merely restate the failure.
        assertThat(f.message()).contains("gateway.chatwoot.base-url");
    }

    @Test
    void unknownHostIsUnavailable() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("boom", new UnknownHostException("chatwoot.invalid")));

        assertThat(f.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(f.because()).isEqualTo("unknown host");
    }

    @Test
    void noRouteIsUnavailableAndNamesTheUsualCause() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("boom", new NoRouteToHostException("no route")));

        assertThat(f.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(f.message()).contains("security group");
    }

    /** Connected, then too slow. A different problem from being unreachable. */
    @Test
    void aReadTimeoutIsAGatewayTimeout() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("boom", new HttpTimeoutException("request timed out")));

        assertThat(f.status()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
        assertThat(f.because()).isEqualTo("read timeout");
    }

    @Test
    void aSocketReadTimeoutIsAlsoAGatewayTimeout() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("boom", new SocketTimeoutException("Read timed out")));

        assertThat(f.status()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
    }

    /**
     * The ordering trap.
     *
     * <p>{@code HttpConnectTimeoutException} extends {@code HttpTimeoutException}. Checked in the
     * wrong order, a connect timeout reports 504 "answered too slowly" when nothing ever answered
     * at all - sending the reader to look at Chatwoot's load instead of its reachability.
     */
    @Test
    void aConnectTimeoutIsUnavailableNotAGatewayTimeout() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("boom", new HttpConnectTimeoutException("connect timed out")));

        assertThat(f.status())
                .as("a connect timeout means unreachable, even though it is an HttpTimeoutException")
                .isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(f.because()).isEqualTo("connect timeout");
    }

    /** Nested deeper than one level, which is how these actually arrive. */
    @Test
    void findsTheCauseDeepInTheChain() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(new ResourceAccessException("outer",
                new IOException("middle", new ConnectException("Connection refused"))));

        assertThat(f.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(f.because()).isEqualTo("connection refused");
    }

    /** An I/O failure that is none of the above is still the dependency's, so 503 not 500. */
    @Test
    void anUnrecognisedIoFailureIsStillUnavailable() {
        UpstreamAdvice.Failure f = UpstreamAdvice.classify(
                new ResourceAccessException("stream closed", new IOException("stream closed")));

        assertThat(f.status()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(f.because()).startsWith("i/o failure");
    }
}
