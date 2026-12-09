package com.example.chatwoot.gateway.config;

import com.example.chatwoot.gateway.cable.CableHandshakeInterceptor;
import com.example.chatwoot.gateway.cable.CableRelayHandler;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.socket.config.annotation.EnableWebSocket;
import org.springframework.web.socket.config.annotation.WebSocketConfigurer;
import org.springframework.web.socket.config.annotation.WebSocketHandlerRegistry;

import java.util.List;

/**
 * Exposes the cable relay at the SAME path Chatwoot uses, `/cable`, so a frontend switching from
 * Chatwoot to the gateway only changes the host.
 */
@Configuration
@EnableWebSocket
public class WebSocketConfig implements WebSocketConfigurer {

    private final CableRelayHandler relayHandler;
    private final CableHandshakeInterceptor handshakeInterceptor;
    private final List<String> allowedOrigins;

    public WebSocketConfig(
            CableRelayHandler relayHandler,
            CableHandshakeInterceptor handshakeInterceptor,
            GatewayProperties properties) {
        this.relayHandler = relayHandler;
        this.handshakeInterceptor = handshakeInterceptor;
        this.allowedOrigins = properties.cors().allowedOrigins();
    }

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(relayHandler, "/cable")
                .addInterceptors(handshakeInterceptor)
                // Websockets are not subject to CORS, but Spring still enforces an origin
                // allowlist on the handshake. Listing the exact origins keeps a hostile page
                // from opening a socket that rides the user's cookie.
                .setAllowedOrigins(allowedOrigins.toArray(String[]::new));
    }
}
