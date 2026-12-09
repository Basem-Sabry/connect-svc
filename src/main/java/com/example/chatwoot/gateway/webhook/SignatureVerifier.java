package com.example.chatwoot.gateway.webhook;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;

/**
 * Verifies the HMAC signature Chatwoot puts on each webhook delivery.
 *
 * <p>Mirrors {@code Webhooks::Trigger#request_headers}:
 * <pre>
 *   ts        = Time.now.to_i.to_s
 *   signature = "sha256=" + OpenSSL::HMAC.hexdigest('SHA256', secret, "#{ts}.#{body}")
 * </pre>
 *
 * <p>The timestamp is part of the signed string, so it cannot be altered without breaking the
 * signature — which is what makes the freshness window below meaningful rather than cosmetic.
 */
@Service
public class SignatureVerifier {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final String SIGNATURE_PREFIX = "sha256=";

    /** How old a delivery may be and still be accepted; blunts replay of a captured request. */
    private static final Duration MAX_AGE = Duration.ofMinutes(5);

    private final GatewayProperties properties;

    public SignatureVerifier(GatewayProperties properties) {
        this.properties = properties;
    }

    public record Result(boolean valid, String reason) {
        static Result ok() {
            return new Result(true, null);
        }

        static Result fail(String reason) {
            return new Result(false, reason);
        }
    }

    /** True when at least one secret is configured and deliveries must therefore be verified. */
    public boolean required() {
        return !configuredSecrets().isEmpty();
    }

    private java.util.List<String> configuredSecrets() {
        if (properties.webhook() == null || properties.webhook().secrets() == null) {
            return java.util.List.of();
        }
        return properties.webhook().secrets().stream()
                .filter(secret -> secret != null && !secret.isBlank())
                .toList();
    }

    public Result verify(String body, String signatureHeader, String timestampHeader) {
        if (signatureHeader == null || signatureHeader.isBlank()) {
            return Result.fail("missing X-Chatwoot-Signature");
        }
        if (timestampHeader == null || timestampHeader.isBlank()) {
            return Result.fail("missing X-Chatwoot-Timestamp");
        }
        if (!signatureHeader.startsWith(SIGNATURE_PREFIX)) {
            return Result.fail("signature is not in sha256=<hex> form");
        }

        long timestampSeconds;
        try {
            timestampSeconds = Long.parseLong(timestampHeader.trim());
        } catch (NumberFormatException e) {
            return Result.fail("timestamp is not a number");
        }

        // Reject far past and far future alike: a skewed clock either way is worth surfacing.
        Duration age = Duration.between(Instant.ofEpochSecond(timestampSeconds), Instant.now());
        if (age.abs().compareTo(MAX_AGE) > 0) {
            return Result.fail("timestamp is " + age.toSeconds() + "s away from now");
        }

        String provided = signatureHeader.substring(SIGNATURE_PREFIX.length());
        String signedPayload = timestampHeader.trim() + "." + body;

        // Try every configured secret. Each is compared in constant time so a wrong signature
        // cannot be refined byte by byte; the loop itself leaks only which SENDER matched,
        // which is not secret.
        for (String secret : configuredSecrets()) {
            String expected = hmacHex(secret, signedPayload);
            if (MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    provided.getBytes(StandardCharsets.UTF_8))) {
                return Result.ok();
            }
        }
        return Result.fail("signature matches none of the configured secrets");
    }

    private static String hmacHex(String secret, String signedPayload) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            return HexFormat.of().formatHex(mac.doFinal(signedPayload.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("Could not compute HMAC", e);
        }
    }
}
