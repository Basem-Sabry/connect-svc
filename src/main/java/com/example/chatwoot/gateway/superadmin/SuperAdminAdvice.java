package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.session.GatewaySession;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageConversionException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * Turns upstream failures into responses, for every super admin controller.
 *
 * <p>Shared rather than repeated per controller because the mapping is the point: each of these
 * has a different cause and a different fix, and duplicating the translation is how two
 * controllers end up disagreeing about what a 403 means.
 *
 * <p>Scoped to this package by {@code basePackageClasses}, so it cannot start swallowing
 * exceptions from the proxy or the auth controller.
 */
@RestControllerAdvice(basePackageClasses = SuperAdminAdvice.class)
public class SuperAdminAdvice {

    private static final Logger log = LoggerFactory.getLogger(SuperAdminAdvice.class);

    /** No read-only database configured: the reads simply cannot be served. */
    @ExceptionHandler(AccountDirectory.DirectoryUnavailable.class)
    public ResponseEntity<?> onNoDatabase(AccountDirectory.DirectoryUnavailable e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("message", e.getMessage()));
    }

    /** No platform credentials configured: reads still work, writes cannot. */
    @ExceptionHandler(PlatformApiClient.PlatformNotConfigured.class)
    public ResponseEntity<?> onNoPlatform(PlatformApiClient.PlatformNotConfigured e) {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of("message", e.getMessage()));
    }

    /**
     * The resource exists but was never granted to the platform app.
     *
     * <p>Deliberately a 403 and not the 401 Chatwoot sends. Chatwoot uses 401 for both a bad
     * token and an unregistered resource; relaying that would send the operator to check
     * credentials when the fix is to run the permissibles backfill.
     */
    @ExceptionHandler(PlatformApiClient.PlatformAccessDenied.class)
    public ResponseEntity<?> onNotPermissible(PlatformApiClient.PlatformAccessDenied e) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("message", e.getMessage()));
    }

    /** Anything else Chatwoot refused, with its own status and message preserved. */
    @ExceptionHandler(PlatformApiClient.PlatformCallFailed.class)
    public ResponseEntity<?> onPlatformFailure(PlatformApiClient.PlatformCallFailed e) {
        return ResponseEntity.status(e.status()).body(Map.of("message", e.getMessage()));
    }

    /**
     * The catch-all: anything unforeseen becomes a logged 500 with a JSON body.
     *
     * <p>Added after a real failure. A bean-wiring mistake made every read throw
     * {@code NoUniqueBeanDefinitionException}, and because nothing here handled it the console got
     * Boot's default error response - no JSON {@code message}, nothing naming the path, nothing in
     * the UI but "500". The fault took seconds to find in the server log and would have taken none
     * at all had the response said anything. The handler does not prevent bugs; it stops them
     * presenting as a blank wall.
     *
     * <p>The body is deliberately vague about the cause. An operator cannot act on a Java
     * exception message, and some of them quote SQL or configuration; the server log is where the
     * detail belongs.
     *
     * <p><b>Exceptions Spring already classifies are left alone</b>, by
     * {@link #alreadyClassified}. A catch-all that swallowed those would quietly turn every 400
     * into a 500, which is a worse bug than the one this fixes.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<?> onUnexpected(Exception e, HttpServletRequest request) {
        HttpStatus known = alreadyClassified(e);
        if (known != null) {
            return ResponseEntity.status(known).body(Map.of("message", e.getMessage()));
        }

        GatewaySession session =
                (GatewaySession) request.getAttribute(SuperAdminGuard.SESSION_ATTRIBUTE);
        String actor = session == null ? "unknown" : session.userId() + " (" + session.email() + ")";

        // Full stack trace: this is by definition a case nobody anticipated, so the one thing
        // not to do is summarise it away.
        log.error("Unhandled super admin failure on {} {} for actor {}",
                request.getMethod(), request.getRequestURI(), actor, e);

        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of(
                "message", "Something failed inside the gateway handling this request. "
                        + "The details are in the gateway log.",
                "path", request.getRequestURI()));
    }

    /**
     * The status Spring would already have given this, or null if it is genuinely unexpected.
     *
     * <p>Enumerated rather than inferred, because there is no single interface covering it.
     * {@link ErrorResponse} covers most of the MVC exceptions - validation failures, unsupported
     * methods and media types - but <b>not</b> {@code HttpMessageConversionException}, which is
     * what a malformed JSON body raises. Found by a test: before that second branch existed, a
     * malformed request body came back as 500 instead of 400.
     *
     * <p>The list being incomplete is a known limit, not an oversight. A future Spring exception
     * missing from it is reported as a 500 rather than its proper 4xx - a wrong status on a
     * malformed request, which is visible and harmless next to the alternative of letting real
     * faults through unlogged.
     */
    private static HttpStatus alreadyClassified(Exception e) {
        if (e instanceof ErrorResponse classified) {
            return HttpStatus.valueOf(classified.getStatusCode().value());
        }
        // A malformed or unmappable request body. Spring does not mark these as ErrorResponse.
        if (e instanceof HttpMessageConversionException) {
            return HttpStatus.BAD_REQUEST;
        }
        // Anything a developer annotated with its own status, including ours.
        ResponseStatus annotated = e.getClass().getAnnotation(ResponseStatus.class);
        if (annotated != null) {
            return annotated.value();
        }
        return null;
    }
}
