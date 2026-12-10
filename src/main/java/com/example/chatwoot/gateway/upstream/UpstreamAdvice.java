package com.example.chatwoot.gateway.upstream;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.ResourceAccessException;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Turns an unreachable or unresponsive Chatwoot into a deliberate answer.
 *
 * <p>Needed because of the C9 fix. Before it, a blackholed upstream never returned at all, so
 * there was nothing to map; now those calls fail, and without this they surface as a bare 500 —
 * which tells an operator the gateway is broken when in fact its dependency is.
 *
 * <p><b>Two statuses, not one, because the fixes differ.</b> "Could not connect" means wrong host,
 * wrong port, Chatwoot down, or a security group dropping the packet. "Connected, then waited too
 * long" means Chatwoot is up but overloaded, or the query behind that endpoint is pathological.
 * Collapsing both into 503 would hide the single most useful bit of information in the failure, so
 * unreachable is 503 and a read timeout is 504.
 *
 * <p>Registered at {@link Ordered#HIGHEST_PRECEDENCE} on purpose. {@code SuperAdminAdvice} has a
 * catch-all on {@code Exception}; without this ordering that catch-all would claim these first and
 * every super admin page would report 500 for a dependency outage. The ordering is load-bearing
 * and {@code UpstreamAdviceTest} pins it.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class UpstreamAdvice {

    private static final Logger log = LoggerFactory.getLogger(UpstreamAdvice.class);

    /** Advisory only. Short, because an upstream restart is usually seconds, not minutes. */
    private static final String RETRY_AFTER_SECONDS = "5";

    @ExceptionHandler(ResourceAccessException.class)
    public ResponseEntity<?> onUpstreamFailure(ResourceAccessException e, HttpServletRequest request) {
        Failure failure = classify(e);

        // WARN, not ERROR: the gateway is behaving correctly. Repetition in the log is the
        // signal, so the message carries the path and the cause rather than a stack trace.
        log.warn("Upstream {} {} -> {} ({})",
                request.getMethod(), request.getRequestURI(), failure.status().value(), failure.because());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", failure.message());
        body.put("path", request.getRequestURI());

        ResponseEntity.BodyBuilder response = ResponseEntity.status(failure.status());
        if (failure.status() == HttpStatus.SERVICE_UNAVAILABLE) {
            response.header(HttpHeaders.RETRY_AFTER, RETRY_AFTER_SECONDS);
        }
        return response.body(body);
    }

    /** What the gateway will answer, and the short reason that goes in the log. */
    record Failure(HttpStatus status, String message, String because) {
    }

    /**
     * Unreachable (503) or too slow (504), decided from the cause chain.
     *
     * <p>Package-private and static so {@code UpstreamAdviceTest} can drive it with constructed
     * exceptions. Testing this through a real socket for every branch would mean provoking a
     * genuine unroutable host and a genuine slow response, which is slow and platform-dependent;
     * one end-to-end test covers the wiring and this covers the branches.
     */
    static Failure classify(Throwable e) {
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {

            // MUST precede the HttpTimeoutException check below - it is a subclass of it, and a
            // connect timeout means "could not reach", not "answered slowly".
            if (cause instanceof HttpConnectTimeoutException) {
                return new Failure(HttpStatus.SERVICE_UNAVAILABLE,
                        "Chatwoot did not accept a connection in time. It may be down or unreachable "
                                + "from the gateway.",
                        "connect timeout");
            }
            if (cause instanceof ConnectException) {
                return new Failure(HttpStatus.SERVICE_UNAVAILABLE,
                        "Chatwoot refused the connection. Check that it is running and that "
                                + "gateway.chatwoot.base-url points at it.",
                        "connection refused");
            }
            if (cause instanceof UnknownHostException) {
                return new Failure(HttpStatus.SERVICE_UNAVAILABLE,
                        "The host in gateway.chatwoot.base-url could not be resolved.",
                        "unknown host");
            }
            if (cause instanceof NoRouteToHostException) {
                return new Failure(HttpStatus.SERVICE_UNAVAILABLE,
                        "No network route to Chatwoot. A firewall or security group is the usual cause.",
                        "no route to host");
            }
            if (cause instanceof HttpTimeoutException || cause instanceof SocketTimeoutException) {
                return new Failure(HttpStatus.GATEWAY_TIMEOUT,
                        "Chatwoot accepted the request but did not answer in time.",
                        "read timeout");
            }
        }

        // Something in the ResourceAccessException family that is not one of the above - an I/O
        // error mid-response, for instance. Still the dependency's failure, not the gateway's,
        // so 503 rather than 500; the log line carries the detail.
        return new Failure(HttpStatus.SERVICE_UNAVAILABLE,
                "Chatwoot could not be reached.",
                "i/o failure: " + e.getMessage());
    }
}
