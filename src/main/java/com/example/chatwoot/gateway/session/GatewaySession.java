package com.example.chatwoot.gateway.session;

import java.time.Instant;
import java.util.List;

/**
 * One signed-in user, as the gateway holds them.
 *
 * <p>This record is the whole reason the gateway exists: it keeps Chatwoot's credentials on the
 * server. The browser receives only an opaque session id in an HttpOnly cookie, so neither token
 * below is reachable from JavaScript.
 *
 * <p>That matters because Chatwoot's {@code accessToken} is a long-lived personal access token
 * which does not rotate per request. Held in browser storage, a single XSS compromises the
 * account permanently; held here, an XSS can at most ride the session until it expires.
 */
public record GatewaySession(

        /** Opaque id handed to the browser. Never derived from user data. */
        String id,

        /** Chatwoot's `api_access_token`. Sent on every proxied REST call. NEVER leaves the server. */
        String chatwootAccessToken,

        /** Chatwoot's ActionCable credential. Injected into the subscribe frame by the relay. */
        String pubsubToken,

        long userId,
        long accountId,
        String name,
        String email,
        String role,
        List<AccountMembership> accounts,

        /**
         * True when Chatwoot reports {@code users.type = 'SuperAdmin'} for this user.
         *
         * <p>Read from the sign-in response and never from the client. Chatwoot models a super
         * admin as single-table inheritance on the users table, NOT as a role on a membership,
         * so it is a property of the person and does not change when they switch account.
         *
         * <p>This gateway never grants it. It is read-only truth from Chatwoot.
         */
        boolean superAdmin,

        Instant createdAt,
        /** Updated on each request; the session expires after this plus the configured TTL. */
        Instant lastSeenAt) {

    public record AccountMembership(long id, String name, String role) {
    }

    public GatewaySession touch() {
        return new GatewaySession(
                id, chatwootAccessToken, pubsubToken, userId, accountId,
                name, email, role, accounts, superAdmin, createdAt, Instant.now());
    }

    public boolean isAdministrator() {
        return "administrator".equals(role);
    }
}
