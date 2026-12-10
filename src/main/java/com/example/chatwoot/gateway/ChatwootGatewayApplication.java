package com.example.chatwoot.gateway;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * A gateway that fronts Chatwoot and owns authentication.
 *
 * <p>The browser talks only to this service. It signs in here, receives an opaque HttpOnly
 * session cookie, and every REST call and websocket frame is relayed on with Chatwoot's
 * credentials attached server-side. Chatwoot itself needs no browser reachability.
 */
/*
 * DataSourceAutoConfiguration is excluded deliberately. The super admin surface needs a JDBC
 * driver on the classpath, and Boot then insists on configuring a DataSource from
 * spring.datasource.* - failing startup outright when there is none. This gateway must start
 * perfectly well with no database at all, so the one optional read-only pool is built by hand in
 * ChatwootDbConfig instead.
 */
@SpringBootApplication(exclude = DataSourceAutoConfiguration.class)
@EnableConfigurationProperties(GatewayProperties.class)
@EnableScheduling
public class ChatwootGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(ChatwootGatewayApplication.class, args);
    }
}
