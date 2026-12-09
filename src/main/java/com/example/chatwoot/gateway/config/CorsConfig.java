package com.example.chatwoot.gateway.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.lang.NonNull;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * CORS for the browser frontend.
 *
 * <p>`allowCredentials(true)` is required so the browser sends the session cookie, and it
 * forbids a wildcard origin — hence the explicit allowlist from configuration. A wildcard here
 * would be silently rejected by the browser and every call would fail with an opaque CORS error.
 */
@Configuration
public class CorsConfig implements WebMvcConfigurer {

    private final GatewayProperties properties;

    public CorsConfig(GatewayProperties properties) {
        this.properties = properties;
    }

    @Override
    public void addCorsMappings(@NonNull CorsRegistry registry) {
        registry.addMapping("/api/**")
                .allowedOrigins(properties.cors().allowedOrigins().toArray(String[]::new))
                .allowedMethods("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
                .allowedHeaders("*")
                .allowCredentials(true)
                .maxAge(3600);
    }
}
