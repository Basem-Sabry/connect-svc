package com.example.chatwoot.gateway.config;

import com.example.chatwoot.gateway.audit.AuditLog;
import com.example.chatwoot.gateway.superadmin.AgentBotDirectory;
import com.example.chatwoot.gateway.superadmin.UserDirectory;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The super admin read path must keep working once an audit database is configured.
 *
 * <h2>Why this test exists separately</h2>
 *
 * <p>Enabling the audit log puts a <b>second</b> {@code JdbcTemplate} in the context. Every read
 * consumer injects {@code ObjectProvider<JdbcTemplate>}, and an unqualified provider throws
 * {@code NoUniqueBeanDefinitionException} on every call - so turning the audit log on broke every
 * super admin list, dashboard and settings read. The fix is an explicit
 * {@code @Qualifier("chatwootReadOnlyJdbcTemplate")} at each injection point.
 *
 * <p>The existing suite did catch it, but only by accident and only on a developer machine:
 * {@code application.yml} carries
 * {@code spring.config.import: optional:classpath:application-local.yml}, so tests inherit
 * whatever datasources that gitignored file happens to configure. Where it is absent - CI, a
 * fresh clone - there is one template, the ambiguity never arises, and the suite passes with or
 * without the qualifiers. A test that only fails on one machine is not a test.
 *
 * <p>So this one sets both urls itself. They point nowhere on purpose: the pools are built with
 * {@code minimumIdle(0)} and {@code initializationFailTimeout(-1)}, so neither connects at
 * startup, and resolving a bean needs no connection. The subject is bean wiring, not connectivity.
 */
@SpringBootTest(properties = {
        "gateway.chatwoot-db.url=jdbc:postgresql://127.0.0.1:1/not-used",
        "gateway.chatwoot-db.username=none",
        "gateway.chatwoot-db.password=none",
        "gateway.audit-db.url=jdbc:postgresql://127.0.0.1:1/not-used",
        "gateway.audit-db.username=none",
        "gateway.audit-db.password=none",
})
class TwoDatasourcesTest {

    @Autowired
    private ConfigurableApplicationContext context;

    @Autowired
    private UserDirectory users;

    @Autowired
    private AgentBotDirectory bots;

    @Autowired
    private AuditLog audit;

    @Test
    void configuresTwoSeparateJdbcTemplates() {
        assertThat(context.getBeanNamesForType(JdbcTemplate.class))
                .containsExactlyInAnyOrder("chatwootReadOnlyJdbcTemplate", "auditJdbcTemplate");
    }

    /**
     * The regression itself: these calls resolve the provider, and before the qualifiers they
     * threw {@code NoUniqueBeanDefinitionException} rather than answering.
     */
    @Test
    void readConsumersStillResolveTheirDatasource() {
        assertThat(users.isAvailable()).isTrue();
        assertThat(bots.isAvailable()).isTrue();
    }

    /** With an audit datasource present the durable store is chosen, not the log fallback. */
    @Test
    void usesTheDurableAuditStore() {
        assertThat(audit.durable()).isTrue();
        assertThat(audit.backend()).isEqualTo("postgres");
    }

    /**
     * Neither template is {@code @Primary}, deliberately.
     *
     * <p>An implicit winner means a future injection point that forgets the qualifier silently
     * gets the wrong database instead of failing to start - and "silently writes through the
     * read-only pool" or "silently reads Chatwoot from the audit pool" are both worse than a
     * startup error.
     */
    @Test
    void neitherTemplateIsPrimary() {
        assertThat(context.getBeanFactory().getBeanDefinition("chatwootReadOnlyJdbcTemplate")
                .isPrimary()).isFalse();
        assertThat(context.getBeanFactory().getBeanDefinition("auditJdbcTemplate")
                .isPrimary()).isFalse();
    }
}
