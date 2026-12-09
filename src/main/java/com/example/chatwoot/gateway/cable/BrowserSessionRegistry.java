package com.example.chatwoot.gateway.cable;

import com.example.chatwoot.gateway.session.GatewaySession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.TextMessage;
import org.springframework.web.socket.WebSocketSession;

import java.io.IOException;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks the browser sockets currently attached to the cable relay, grouped by account.
 *
 * <p>The relay on its own is a pipe: frames from Chatwoot go to the browser that asked for them.
 * This registry exists so the gateway can also push frames of its OWN — specifically the
 * webhook deliveries Chatwoot sends it, which arrive over HTTP and have no socket to travel on.
 *
 * <p>Like {@code SessionStore}, this is per-instance. With several gateway instances a browser
 * is attached to exactly one of them, so a webhook landing on another instance would reach
 * nobody. Broadcasting across instances needs a shared bus (Redis pub/sub) — the same change
 * that moves sessions out of memory.
 */
@Component
public class BrowserSessionRegistry {

    private static final Logger log = LoggerFactory.getLogger(BrowserSessionRegistry.class);

    /** accountId -> the live browser sockets for it. */
    private final Map<Long, Set<WebSocketSession>> byAccount = new ConcurrentHashMap<>();

    public void register(GatewaySession gatewaySession, WebSocketSession socket) {
        byAccount.computeIfAbsent(gatewaySession.accountId(), key -> ConcurrentHashMap.newKeySet()).add(socket);
        log.debug("Registered browser socket for account {} ({} total)",
                gatewaySession.accountId(), countFor(gatewaySession.accountId()));
    }

    public void unregister(GatewaySession gatewaySession, WebSocketSession socket) {
        if (gatewaySession == null) {
            return;
        }
        Set<WebSocketSession> sockets = byAccount.get(gatewaySession.accountId());
        if (sockets != null) {
            sockets.remove(socket);
            if (sockets.isEmpty()) {
                byAccount.remove(gatewaySession.accountId());
            }
        }
    }

    public int countFor(long accountId) {
        Set<WebSocketSession> sockets = byAccount.get(accountId);
        return sockets == null ? 0 : sockets.size();
    }

    /**
     * Sends a frame to every browser attached for this account.
     *
     * <p>Failures are swallowed per socket: one dead connection must not stop the others from
     * being notified, and a webhook delivery should not fail because a browser went away.
     */
    public int broadcast(long accountId, String frame) {
        Set<WebSocketSession> sockets = byAccount.get(accountId);
        if (sockets == null || sockets.isEmpty()) {
            return 0;
        }

        int delivered = 0;
        for (WebSocketSession socket : sockets) {
            if (!socket.isOpen()) {
                sockets.remove(socket);
                continue;
            }
            try {
                // Spring's WebSocketSession is not safe for concurrent sends; the relay and a
                // webhook broadcast can both write, so serialise on the socket itself.
                synchronized (socket) {
                    socket.sendMessage(new TextMessage(frame));
                }
                delivered++;
            } catch (IOException | IllegalStateException e) {
                log.debug("Dropping a browser socket that could not be written to: {}", e.getMessage());
                sockets.remove(socket);
            }
        }
        return delivered;
    }
}
