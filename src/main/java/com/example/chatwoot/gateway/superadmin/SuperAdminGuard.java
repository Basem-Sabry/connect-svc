package com.example.chatwoot.gateway.superadmin;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.Optional;

/**
 * The only thing standing between a signed-in agent and platform-wide control.
 *
 * <p>Every request under {@code /api/superadmin/**} passes through here. The check is on the
 * SESSION, which the gateway built from Chatwoot's sign-in response - never on anything the
 * client sends. {@code isSuperAdmin} in the {@code /auth/me} payload exists only so the frontend
 * can decide what to render; forging it client-side changes nothing, because this guard never
 * reads it.
 *
 * <p>Two different refusals on purpose:
 * <ul>
 *   <li>401 when there is no valid session - the caller may simply need to sign in;</li>
 *   <li>403 when there is one and it is not a super admin - signing in again will not help.</li>
 * </ul>
 * Collapsing both into 403 would send an agent whose session merely expired into a dead end.
 *
 * <p>A refused attempt by a REAL signed-in user is logged at WARN with the user id. An agent
 * probing this namespace is worth seeing; an unauthenticated probe is internet noise and is not.
 */
@Component
public class SuperAdminGuard implements HandlerInterceptor {

    private static final Logger log = LoggerFactory.getLogger(SuperAdminGuard.class);

    /** Request attribute holding the resolved session, so controllers need not look it up again. */
    public static final String SESSION_ATTRIBUTE = "gateway.superadmin.session";

    private final SessionStore sessions;
    private final String cookieName;

    public SuperAdminGuard(SessionStore sessions, GatewayProperties properties) {
        this.sessions = sessions;
        this.cookieName = properties.session().cookieName();
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws Exception {

        Optional<GatewaySession> maybeSession = sessions.find(readSessionId(request));

        if (maybeSession.isEmpty()) {
            return refuse(response, HttpStatus.UNAUTHORIZED, "Not signed in");
        }

        GatewaySession session = maybeSession.get();

        // An impersonated session must never reach this surface, even in the impossible case
        // that it carried the super admin flag. SessionStore#createImpersonated hard-codes the
        // flag to false, so this is redundant today - and it is written down anyway, because
        // the consequence of the two ever disagreeing is that an operator's platform-wide
        // authority stays live while the audit trail names the person being impersonated.
        if (session.isImpersonating()) {
            log.warn("Impersonated session (user {}, started by {}) attempted super admin request {} {}",
                    session.userId(), session.impersonation().byEmail(),
                    request.getMethod(), request.getRequestURI());
            return refuse(response, HttpStatus.FORBIDDEN,
                    "Stop impersonating before using the super admin surface");
        }

        if (!session.superAdmin()) {
            log.warn("User {} ({}) attempted super admin request {} {}",
                    session.userId(), session.email(), request.getMethod(), request.getRequestURI());
            return refuse(response, HttpStatus.FORBIDDEN, "Super admin access required");
        }

        request.setAttribute(SESSION_ATTRIBUTE, session);
        return true;
    }

    private String readSessionId(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (cookie.getName().equals(cookieName)) {
                return cookie.getValue();
            }
        }
        return null;
    }

    private static boolean refuse(HttpServletResponse response, HttpStatus status, String message)
            throws java.io.IOException {

        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"message\":\"" + message + "\"}");
        return false;
    }
}
