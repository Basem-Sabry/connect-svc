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

    public SuperAdminWebConfig(SuperAdminGuard guard) {
        this.guard = guard;
    }

    @Override
    public void addInterceptors(@NonNull InterceptorRegistry registry) {
        registry.addInterceptor(guard).addPathPatterns(PATH_PATTERN);
    }
}
