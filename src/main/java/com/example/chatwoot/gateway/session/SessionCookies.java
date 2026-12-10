package com.example.chatwoot.gateway.session;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * The one place the session cookie's attributes are decided.
 *
 * <p>Shared rather than written out per controller because these attributes ARE the security
 * boundary. {@code httpOnly} is what stops a page script reading a Chatwoot credential, and
 * {@code secure} and {@code sameSite} come from configuration that differs between local and
 * deployed. Two copies of this logic is two chances for one of them to be wrong - and the wrong
 * one would keep working locally, where {@code secure} is false anyway.
 */
@Component
public class SessionCookies {

    private final GatewayProperties properties;

    public SessionCookies(GatewayProperties properties) {
        this.properties = properties;
    }

    public String name() {
        return properties.session().cookieName();
    }

    /** A cookie carrying the given session id, living for the configured TTL. */
    public ResponseCookie forSession(String sessionId) {
        return build(sessionId, properties.session().ttl());
    }

    /** A cookie that tells the browser to delete the stored value. */
    public ResponseCookie cleared() {
        return build("", Duration.ZERO);
    }

    private ResponseCookie build(String value, Duration maxAge) {
        GatewayProperties.Session config = properties.session();
        return ResponseCookie.from(config.cookieName(), value)
                // httpOnly is the whole defence: script in the page cannot read this value.
                .httpOnly(true)
                .secure(config.secure())
                .sameSite(config.sameSite())
                .path("/")
                .maxAge(maxAge)
                .build();
    }
}
