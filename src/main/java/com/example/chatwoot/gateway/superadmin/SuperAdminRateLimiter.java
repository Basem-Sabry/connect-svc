package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Caps how fast one super admin can drive this surface.
 *
 * <h2>What this is for</h2>
 *
 * <p>Not for protecting the gateway from load - these endpoints are operator-paced and there are
 * a handful of super admins. It is for the case where a super admin session is <b>driven by
 * something that is not the super admin</b>: a stolen cookie, a script pointed at the wrong
 * environment, a loop in somebody's tooling. The limits are set so that no human working normally
 * can reach them, which means hitting one is itself a signal.
 *
 * <p>Three classes, because the actions are not comparable:
 * <ul>
 *   <li><b>reads</b> - listing and paging, done constantly while working;</li>
 *   <li><b>writes</b> - creating, changing and deleting accounts, users and bots;</li>
 *   <li><b>impersonation</b> - the highest-stakes action here, and the one whose abuse looks
 *       most like normal use.</li>
 * </ul>
 *
 * <p>A token bucket rather than a fixed window: an operator legitimately works in bursts - open a
 * page, page through it, fix three things - and a fixed window either refuses that or has to be
 * set so high it stops meaning anything.
 *
 * <h2>Why these are constants</h2>
 *
 * <p>They are far enough above human pace that tuning should not be needed, and a limit that can
 * be raised in configuration tends to get raised at the moment it fires rather than examined.
 * Making them properties is a small change if a real deployment needs it.
 *
 * <p>Per-instance, in memory. Behind several replicas each gets its own allowance, so the
 * effective limit is multiplied by the replica count. That is noted in the runbook; it does not
 * undermine the purpose, because a runaway caller hits one replica's bucket at a time and the
 * limits are already generous.
 */
@Component
public class SuperAdminRateLimiter implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(SuperAdminRateLimiter.class);

    /** 1200/hour sustained, 100 at once: more paging than anybody does by hand. */
    private static final Limit READ = new Limit(100, 1200.0 / 3600);

    /** 300/hour sustained, 30 at once: covers a bulk tidy-up done by clicking. */
    private static final Limit WRITE = new Limit(30, 300.0 / 3600);

    /**
     * 60/hour sustained, 10 at once.
     *
     * <p>Started tighter - 20/hour, burst 5 - and raised after working through an actual support
     * workflow: "what do these eight users see?" is a real thing to do, and at the first numbers
     * it would have stalled for three minutes between the sixth and seventh. A limit that fires on
     * legitimate work gets raised in a hurry by whoever is on call, which is how a control ends up
     * disabled. These numbers are still an order of magnitude below a script.
     */
    private static final Limit IMPERSONATE = new Limit(10, 60.0 / 3600);

    /**
     * The impersonation burst allowance.
     *
     * <p>Exposed so the test asserting that a burst is refused reads the real number instead
     * of repeating it. A test with the limit copied into it keeps passing after the limit is
     * raised, while no longer testing anything.
     */
    static int impersonationBurst() {
        return (int) IMPERSONATE.capacity();
    }

    /** Buckets idle longer than this are dropped during a sweep. */
    private static final Duration IDLE_EVICTION = Duration.ofHours(2);

    /** Above this many buckets, sweep before adding more. Normal use sits in single digits. */
    private static final int SWEEP_THRESHOLD = 1_000;

    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    /** capacity = burst allowance; refillPerSecond = sustained rate. */
    private record Limit(double capacity, double refillPerSecond) {
    }

    private static final class Bucket {
        private double tokens;
        private Instant updatedAt;

        private Bucket(double tokens, Instant updatedAt) {
            this.tokens = tokens;
            this.updatedAt = updatedAt;
        }

        /**
         * Takes one token if there is one.
         *
         * <p>Synchronized on the bucket rather than done with a compare-and-set loop: contention
         * is one operator's own requests, so the lock is never actually contended, and the
         * read-modify-write is obvious this way.
         */
        private synchronized boolean tryConsume(Limit limit, Instant now) {
            double elapsed = Duration.between(updatedAt, now).toMillis() / 1000.0;
            tokens = Math.min(limit.capacity(), tokens + elapsed * limit.refillPerSecond());
            updatedAt = now;

            if (tokens < 1.0) {
                return false;
            }
            tokens -= 1.0;
            return true;
        }

        private synchronized double secondsUntilNextToken(Limit limit) {
            if (tokens >= 1.0) {
                return 0;
            }
            return Math.ceil((1.0 - tokens) / limit.refillPerSecond());
        }

        private synchronized Instant lastUsed() {
            return updatedAt;
        }
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws Exception {

        GatewaySession session =
                (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);

        if (session == null) {
            // The guard refused this request and never set the attribute, so there is nobody to
            // charge. Registered after the guard precisely so an unauthenticated flood cannot
            // consume a real operator's allowance - or create a bucket per forged cookie.
            return true;
        }

        String kind = classify(request);
        Limit limit = switch (kind) {
            case "impersonate" -> IMPERSONATE;
            case "write" -> WRITE;
            default -> READ;
        };

        Bucket bucket = bucketFor(session.userId() + ":" + kind, limit);

        if (bucket.tryConsume(limit, Instant.now())) {
            return true;
        }

        long retryAfter = (long) bucket.secondsUntilNextToken(limit);

        // WARN, and deliberately NOT an audit record: a caller hammering this surface would then
        // be writing rows into the audit table as fast as it is refused, which turns a rate limit
        // into an amplifier against the one store that has to stay readable.
        log.warn("RATE LIMIT super admin {} ({}) exceeded the {} limit on {} {}; retry after {}s",
                session.userId(), session.email(), kind,
                request.getMethod(), request.getRequestURI(), retryAfter);

        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setHeader("Retry-After", String.valueOf(retryAfter));
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"message\":\"Too many " + kind
                + " requests. Retry in " + retryAfter + " seconds.\"}");
        return false;
    }

    /** Impersonation first: it is a POST, so it would otherwise be charged as an ordinary write. */
    private static String classify(HttpServletRequest request) {
        if (request.getRequestURI().endsWith("/impersonate")) {
            return "impersonate";
        }
        return switch (request.getMethod()) {
            case "GET", "HEAD" -> "read";
            default -> "write";
        };
    }

    private Bucket bucketFor(String key, Limit limit) {
        if (buckets.size() > SWEEP_THRESHOLD) {
            sweep();
        }
        // Starts full, so an operator's first action is never refused.
        return buckets.computeIfAbsent(key, k -> new Bucket(limit.capacity(), Instant.now()));
    }

    private void sweep() {
        Instant cutoff = Instant.now().minus(IDLE_EVICTION);
        buckets.entrySet().removeIf(entry -> entry.getValue().lastUsed().isBefore(cutoff));
    }
}
