package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.audit.AuditEvent;
import com.example.chatwoot.gateway.audit.AuditLog;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads back the audit trail.
 *
 * <p>Every response carries {@code durable} and {@code backend}. When no audit database is
 * configured the list is empty and {@code durable} is false - an operator looking at an empty
 * audit page has to be able to tell "nothing happened" from "nothing was kept", and those two
 * render identically otherwise.
 *
 * <p>Reading the audit log is not itself audited. A read that writes a record means opening the
 * page changes what the page shows, and paging through it inflates it - the access log is the
 * right place for that question.
 */
@RestController
@RequestMapping("/api/superadmin/audit")
public class SuperAdminAuditController {

    /** Paging cap, matching the directories. */
    private static final int MAX_PAGE_SIZE = 100;

    private final AuditLog audit;

    public SuperAdminAuditController(AuditLog audit) {
        this.audit = audit;
    }

    @GetMapping
    public Map<String, Object> list(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "50") int pageSize) {

        int size = Math.min(Math.max(pageSize, 1), MAX_PAGE_SIZE);
        int current = Math.max(page, 1);

        List<AuditEvent> events = audit.recent(size, (current - 1) * size);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("events", events.stream().map(SuperAdminAuditController::view).toList());
        body.put("page", current);
        body.put("pageSize", size);
        body.put("total", audit.count());
        body.put("durable", audit.durable());
        body.put("backend", audit.backend());

        if (!audit.durable()) {
            body.put("notice", "No audit database is configured, so records go to the application "
                    + "log only and cannot be read back here. Set gateway.audit-db.* to keep a "
                    + "queryable trail - see the super admin runbook.");
        }

        return body;
    }

    private static Map<String, Object> view(AuditEvent event) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("at", String.valueOf(event.at()));
        out.put("actorUserId", event.actorUserId());
        out.put("actorEmail", event.actorEmail());
        out.put("action", event.action());
        out.put("targetType", event.targetType());
        out.put("targetId", event.targetId());
        out.put("outcome", event.outcome());
        out.put("requestIp", event.requestIp());
        out.put("detail", event.detail());
        return out;
    }
}
