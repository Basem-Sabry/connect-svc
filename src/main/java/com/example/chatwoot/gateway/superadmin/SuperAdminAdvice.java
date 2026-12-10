package com.example.chatwoot.gateway.superadmin;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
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
}
