package com.example.chatwoot.gateway;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * A gateway that fronts Chatwoot and owns authentication.
 *
 * <p>The browser talks only to this service. It signs in here, receives an opaque HttpOnly
 * session cookie, and every REST call and websocket frame is relayed on with Chatwoot's
 * credentials attached server-side. Chatwoot itself needs no browser reachability.
 */
@SpringBootApplication
@EnableConfigurationProperties(GatewayProperties.class)
@EnableScheduling
public class ChatwootGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(ChatwootGatewayApplication.class, args);
    }
}
