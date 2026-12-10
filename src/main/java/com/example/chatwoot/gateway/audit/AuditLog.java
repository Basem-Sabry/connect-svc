package com.example.chatwoot.gateway.audit;

import java.util.List;

/**
 * Where super admin actions are recorded.
 *
 * <p>Two implementations: {@link JdbcAuditLog}, which writes to a table the gateway owns, and
 * {@link LoggingAuditLog}, which writes to the application log when no audit database is
 * configured. {@link #durable()} is the difference, and it is exposed through the API so that an
 * operator is never looking at an audit page that quietly cannot answer the question.
 */
public interface AuditLog {

    /**
     * Records one event.
     *
     * <p>Must not throw. An audit store being down is a serious problem, but it is not a reason to
     * fail a request whose effect has <b>already happened</b> upstream in Chatwoot - that would
     * report a failure for a change that went through, which is worse than a gap in the log.
     * Implementations log loudly instead, so the record survives in the application log even when
     * the table does not take it.
     */
    void record(AuditEvent event);

    /**
     * Most recent first, optionally narrowed to one outcome.
     *
     * <p>The filter is here rather than in the browser because the list is paged: a client-side
     * filter would narrow only the page already loaded, so "no refusals" on page 1 would read as
     * "no refusals at all". Finding the refusals is the routine check the runbook names, so it
     * has to be trustworthy.
     *
     * @param outcome one of {@code ok}, {@code refused}, {@code failed}, or null for all
     */
    List<AuditEvent> recent(int limit, int offset, String outcome);

    /** Total recorded under the same filter, for paging. -1 when the backend cannot count. */
    long count(String outcome);

    /** False when records are only in the application log and cannot be read back here. */
    boolean durable();

    /** Short name for the API and the startup log, e.g. {@code postgres} or {@code application-log}. */
    String backend();
}
