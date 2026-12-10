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

        /**
         * Non-null only while this session is viewing Chatwoot as somebody else.
         *
         * <p>Kept as one nested value rather than three loose fields so that "is this an
         * impersonation?" is a single null check that cannot be half-answered.
         */
        Impersonation impersonation,

        Instant createdAt,
        /** Updated on each request; the session expires after this plus the configured TTL. */
        Instant lastSeenAt) {

    public record AccountMembership(long id, String name, String role) {
    }

    /**
     * Who started an impersonation, and how to get back out of it.
     *
     * @param byUserId         the super admin who started it, for the audit line
     * @param byEmail          their email, shown in the banner so the operator can see whose
     *                         authority is being used
     * @param returnSessionId  their own still-live session. Ending impersonation swaps the
     *                         cookie back to it rather than forcing a fresh sign-in.
     */
    public record Impersonation(long byUserId, String byEmail, String returnSessionId) {
    }

    /** True while this session is viewing Chatwoot as another user. */
    public boolean isImpersonating() {
        return impersonation != null;
    }

    public GatewaySession touch() {
        return new GatewaySession(
                id, chatwootAccessToken, pubsubToken, userId, accountId,
                name, email, role, accounts, superAdmin, impersonation, createdAt, Instant.now());
    }

    public boolean isAdministrator() {
        return "administrator".equals(role);
    }
}
