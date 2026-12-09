package com.example.chatwoot.gateway.cable;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;

import java.util.Map;
import java.util.Optional;

/**
 * Authenticates the websocket handshake from the session cookie.
 *
 * <p>The handshake is an ordinary HTTP request, so the HttpOnly cookie is sent with it — which
 * is what lets the gateway authenticate a socket without the browser ever holding a token.
 * Rejecting here means an unauthenticated client never reaches Chatwoot at all.
 */
@Component
public class CableHandshakeInterceptor implements HandshakeInterceptor {

    private static final Logger log = LoggerFactory.getLogger(CableHandshakeInterceptor.class);

    private final SessionStore sessions;
    private final String cookieName;

    public CableHandshakeInterceptor(SessionStore sessions, GatewayProperties properties) {
        this.sessions = sessions;
        this.cookieName = properties.session().cookieName();
    }

    @Override
    public boolean beforeHandshake(
            ServerHttpRequest request,
            ServerHttpResponse response,
            WebSocketHandler handler,
            Map<String, Object> attributes) {

        Optional<GatewaySession> session = readCookie(request).flatMap(sessions::find);

        if (session.isEmpty()) {
            // Returning false makes Spring answer 403 and no socket is opened.
            log.debug("Rejected cable handshake: no valid session cookie");
            return false;
        }

        // Handed to CableRelayHandler, which needs the tokens to rewrite the subscribe frame.
        attributes.put(CableRelayHandler.SESSION_ATTRIBUTE, session.get());
        return true;
    }

    @Override
    public void afterHandshake(
            ServerHttpRequest request,
            ServerHttpResponse response,
            WebSocketHandler handler,
            Exception exception) {
        // Nothing to do.
    }

    private Optional<String> readCookie(ServerHttpRequest request) {
        if (!(request instanceof ServletServerHttpRequest servletRequest)) {
            return Optional.empty();
        }
        HttpServletRequest raw = servletRequest.getServletRequest();
        Cookie[] cookies = raw.getCookies();
        if (cookies == null) {
            return Optional.empty();
        }
        for (Cookie cookie : cookies) {
            if (cookieName.equals(cookie.getName())) {
                return Optional.ofNullable(cookie.getValue());
            }
        }
        return Optional.empty();
    }
}
