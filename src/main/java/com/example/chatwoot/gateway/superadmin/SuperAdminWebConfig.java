package com.example.chatwoot.gateway.superadmin;

import org.springframework.context.annotation.Configuration;
import org.springframework.lang.NonNull;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Mounts {@link SuperAdminGuard} across the whole super admin namespace.
 *
 * <p>The guard is registered on the PATH rather than per-controller. A new super admin endpoint
 * added in a later phase is therefore protected the moment it exists, with no annotation to
 * remember - the failure mode of per-method checks is that the one time it is forgotten is the
 * one that matters.
 *
 * <p>The namespace lives under {@code /api/} so that it inherits the CORS mapping in
 * {@code CorsConfig}, which is scoped to {@code /api/**}. A sibling path such as
 * {@code /superadmin/**} would be refused by the browser before the guard ever ran, which looks
 * like a CORS bug rather than the missing mapping it actually is.
 */
@Configuration
public class SuperAdminWebConfig implements WebMvcConfigurer {

    /** Everything below this path requires a super admin session. */
    public static final String PATH_PATTERN = "/api/superadmin/**";

    private final SuperAdminGuard guard;
    private final SuperAdminRateLimiter rateLimiter;

    public SuperAdminWebConfig(SuperAdminGuard guard, SuperAdminRateLimiter rateLimiter) {
        this.guard = guard;
        this.rateLimiter = rateLimiter;
    }

    @Override
    public void addInterceptors(@NonNull InterceptorRegistry registry) {
        // Order is registration order, and it matters: the guard runs first so that the
        // limiter only ever charges a REAL super admin. Reversed, an unauthenticated flood
        // would consume a genuine operator's allowance and create a bucket per forged cookie.
        registry.addInterceptor(guard).addPathPatterns(PATH_PATTERN);
        registry.addInterceptor(rateLimiter).addPathPatterns(PATH_PATTERN);
    }
}
