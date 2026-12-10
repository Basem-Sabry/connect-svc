package com.example.chatwoot.gateway.session;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Holds live sessions in memory.
 *
 * <p><b>In-memory is a deliberate scope limit, not an oversight.</b> It means sessions are lost
 * on restart and are not shared between instances, so this gateway cannot be horizontally scaled
 * as written. Moving to Redis is a change to this class alone — every caller goes through
 * {@link #find}, {@link #create} and {@link #remove} — and is the first thing to do before
 * running more than one instance.
 */
@Component
public class SessionStore {

    private static final Logger log = LoggerFactory.getLogger(SessionStore.class);

    /** 32 bytes of entropy: large enough that guessing a live session id is not feasible. */
    private static final int ID_BYTES = 32;

    private final SecureRandom random = new SecureRandom();
    private final ConcurrentHashMap<String, GatewaySession> sessions = new ConcurrentHashMap<>();
    private final Duration ttl;

    public SessionStore(GatewayProperties properties) {
        this.ttl = properties.session().ttl();
    }

    /**
     * Creates an ordinary (non super admin) session.
     *
     * <p>This overload exists so that super admin can only ever be granted by passing it
     * EXPLICITLY. A caller that forgets the flag produces a session without the privilege, which
     * is the safe direction to fail in.
     */
    public GatewaySession create(
            String chatwootAccessToken,
            String pubsubToken,
            long userId,
            long accountId,
            String name,
            String email,
            String role,
            java.util.List<GatewaySession.AccountMembership> accounts) {

        return create(chatwootAccessToken, pubsubToken, userId, accountId, name, email, role, accounts, false);
    }

    public GatewaySession create(
            String chatwootAccessToken,
            String pubsubToken,
            long userId,
            long accountId,
            String name,
            String email,
            String role,
            java.util.List<GatewaySession.AccountMembership> accounts,
            boolean superAdmin) {

        String id = newId();
        Instant now = Instant.now();
        GatewaySession session = new GatewaySession(
                id, chatwootAccessToken, pubsubToken, userId, accountId,
                name, email, role, accounts, superAdmin, null, now, now);

        sessions.put(id, session);
        log.debug("Created session for user {} on account {}", userId, accountId);
        return session;
    }

    /**
     * Creates a session that views Chatwoot as somebody else.
     *
     * <p><b>superAdmin is hard-coded false</b>, and must stay that way. An impersonated session
     * carries the target's authority, not the operator's: were the flag carried across, whoever
     * was being impersonated could be used to reach the super admin surface and impersonate
     * again, and the audit trail would no longer say who was really acting.
     *
     * <p>The operator's own session is left in the store, untouched, so ending impersonation
     * can return to it instead of demanding a fresh sign-in.
     */
    public GatewaySession createImpersonated(
            String chatwootAccessToken,
            String pubsubToken,
            long userId,
            long accountId,
            String name,
            String email,
            String role,
            java.util.List<GatewaySession.AccountMembership> accounts,
            GatewaySession.Impersonation impersonation) {

        if (impersonation == null) {
            throw new IllegalArgumentException("An impersonated session must record who started it");
        }

        String id = newId();
        Instant now = Instant.now();
        GatewaySession session = new GatewaySession(
                id, chatwootAccessToken, pubsubToken, userId, accountId,
                name, email, role, accounts, false, impersonation, now, now);

        sessions.put(id, session);
        log.warn("Super admin {} ({}) began impersonating user {} ({})",
                impersonation.byUserId(), impersonation.byEmail(), userId, email);
        return session;
    }

    /** Returns the session if it exists and has not expired, refreshing its last-seen time. */
    public Optional<GatewaySession> find(String id) {
        if (id == null || id.isBlank()) {
            return Optional.empty();
        }
        GatewaySession session = sessions.get(id);
        if (session == null) {
            return Optional.empty();
        }
        if (isExpired(session)) {
            sessions.remove(id);
            log.debug("Session {} expired", abbreviate(id));
            return Optional.empty();
        }
        GatewaySession touched = session.touch();
        sessions.put(id, touched);
        return Optional.of(touched);
    }

    /**
     * Re-points a live session at another account.
     *
     * <p>The role changes together with the id, and must: a user can be an administrator in one
     * account and an agent in another, so carrying the old role across would misauthorise them
     * in both directions — locking an admin out of one account, or granting admin rights in an
     * account where they are only an agent.
     *
     * <p>The session id is deliberately NOT rotated. It is the same authenticated user
     * throughout, and rotating it would invalidate the cookie mid-flight and kill the open
     * websocket before the client had a chance to reconnect on its own terms.
     *
     * <p><b>Membership is not checked here.</b> The caller must do it — see
     * {@code AuthController.switchAccount}, where the check against the session's own membership
     * list is the whole security of the operation.
     *
     * @return the updated session, or empty if it expired or was removed in the meantime
     */
    public Optional<GatewaySession> replaceAccount(String id, long accountId, String role) {
        if (id == null || id.isBlank()) {
            return Optional.empty();
        }
        GatewaySession updated = sessions.computeIfPresent(id, (key, current) -> new GatewaySession(
                current.id(), current.chatwootAccessToken(), current.pubsubToken(),
                current.userId(), accountId, current.name(), current.email(), role,
                // superAdmin is carried through unchanged: Chatwoot models it on the user row,
                // so switching account neither grants nor removes it.
                // Likewise impersonation: switching account does not end it, and dropping it
                // here would strand the operator in the target's session with no way back.
                current.accounts(), current.superAdmin(), current.impersonation(),
                current.createdAt(), Instant.now()));

        if (updated != null) {
            log.debug("Session {} switched to account {}", abbreviate(id), accountId);
        }
        return Optional.ofNullable(updated);
    }

    public void remove(String id) {
        if (id != null && sessions.remove(id) != null) {
            log.debug("Removed session {}", abbreviate(id));
        }
    }

    /** Sweeps expired sessions so an idle gateway does not grow without bound. */
    @Scheduled(fixedDelay = 600_000)
    public void evictExpired() {
        int before = sessions.size();
        sessions.values().removeIf(this::isExpired);
        int removed = before - sessions.size();
        if (removed > 0) {
            log.debug("Evicted {} expired session(s)", removed);
        }
    }

    public int liveSessionCount() {
        return sessions.size();
    }

    private boolean isExpired(GatewaySession session) {
        return session.lastSeenAt().plus(ttl).isBefore(Instant.now());
    }

    private String newId() {
        byte[] bytes = new byte[ID_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Session ids are credentials, so only a prefix is ever logged. */
    private static String abbreviate(String id) {
        return id.length() <= 8 ? "********" : id.substring(0, 6) + "...";
    }
}
