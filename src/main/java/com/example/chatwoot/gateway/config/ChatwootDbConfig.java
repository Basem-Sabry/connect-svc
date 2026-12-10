package com.example.chatwoot.gateway.config;

import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

import javax.sql.DataSource;

/**
 * A read-only connection to Chatwoot's own Postgres, used by the super admin surface.
 *
 * <p>Boot's {@code DataSourceAutoConfiguration} is deliberately excluded (see
 * {@code ChatwootGatewayApplication}) and the pool is built by hand here. Auto-configuration
 * refuses to start an application that has a JDBC driver on the classpath but no url, and this
 * gateway must keep running perfectly well with no database configured at all - super admin is an
 * optional surface, and the rest of the gateway does not touch a database.
 *
 * <p>The whole configuration is conditional on {@code gateway.chatwoot-db.url} being set to
 * something NON-BLANK. {@code @ConditionalOnProperty} is not enough: an empty value counts as
 * present to it, so {@code url: ""} switched the pool on with no url and every query then failed
 * with "dataSource or jdbcUrl is required" instead of degrading. Not hypothetical - the
 * test-classpath config added for S119 set exactly that, and an unrelated test is what noticed.
 * {@code @ConditionalOnExpression} treats absent and blank alike, which is also what a blank
 * {@code GATEWAY_CHATWOOT_DB_URL} in a deployment ought to mean.
 * Consumers inject {@code ObjectProvider<JdbcTemplate>} and degrade when it is missing.
 *
 * <p>Read-only is enforced in three independent places rather than trusted once:
 * <ul>
 *   <li>{@code setReadOnly(true)} here, so every connection opens read-only and Postgres itself
 *       rejects a write with {@code cannot execute INSERT in a read-only transaction};</li>
 *   <li>the deployment should give this datasource a Postgres role granted only SELECT;</li>
 *   <li>no write path exists in the code - every mutation goes through the Platform API.</li>
 * </ul>
 *
 * <p>The middle one is the only defence that still holds if this class is edited carelessly, so
 * the deployment should not skip it.
 */
@Configuration
@ConditionalOnExpression("!'${gateway.chatwoot-db.url:}'.isBlank()")
public class ChatwootDbConfig {

    private static final Logger log = LoggerFactory.getLogger(ChatwootDbConfig.class);

    @Bean
    public DataSource chatwootReadOnlyDataSource(GatewayProperties properties) {
        GatewayProperties.ChatwootDb db = properties.chatwootDb();

        HikariDataSource ds = new HikariDataSource();
        ds.setJdbcUrl(db.url());
        ds.setUsername(db.username());
        ds.setPassword(db.password());
        ds.setReadOnly(true);
        ds.setPoolName("chatwoot-readonly");
        // Small on purpose: these queries are operator-facing and infrequent, and a large pool
        // against someone else's database is a good way to exhaust THEIR connection limit.
        ds.setMaximumPoolSize(3);
        ds.setMinimumIdle(0);
        // Fail fast rather than hanging an operator's page when the database is unreachable.
        ds.setConnectionTimeout(5_000);
        // Never block startup on the database: the gateway's main job does not need it.
        ds.setInitializationFailTimeout(-1);

        log.info("Chatwoot read-only datasource configured (pool={}, readOnly=true)", ds.getPoolName());
        return ds;
    }

    @Bean
    public JdbcTemplate chatwootReadOnlyJdbcTemplate(DataSource chatwootReadOnlyDataSource) {
        JdbcTemplate template = new JdbcTemplate(chatwootReadOnlyDataSource);
        // A runaway operator query must not tie up a connection indefinitely.
        template.setQueryTimeout(10);
        return template;
    }
}
