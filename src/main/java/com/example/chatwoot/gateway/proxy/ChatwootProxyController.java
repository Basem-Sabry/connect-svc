package com.example.chatwoot.gateway.proxy;

import com.example.chatwoot.gateway.config.GatewayProperties;
import com.example.chatwoot.gateway.session.GatewaySession;
import com.example.chatwoot.gateway.session.SessionStore;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StreamUtils;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Forwards REST calls to Chatwoot with the session's token attached.
 *
 * <p>Two things happen here that the frontend no longer has to:
 *
 * <ol>
 *   <li><b>Authentication.</b> The {@code api_access_token} header is added server-side from the
 *       session. The browser never holds it.</li>
 *   <li><b>Account scoping.</b> {@code /api/conversations} becomes
 *       {@code /api/v1/accounts/{accountId}/conversations}, with the account taken from the
 *       session. A client cannot reach another tenant's data by changing a path segment,
 *       because it never supplies the account id at all.</li>
 * </ol>
 *
 * <p>Two prefixes are not account-scoped and are mapped explicitly: {@code /api/account} is the
 * account record itself, and {@code /api/profile/**} is the signed-in user.
 */
@RestController
public class ChatwootProxyController {

    private static final Logger log = LoggerFactory.getLogger(ChatwootProxyController.class);

    /**
     * Headers that must NOT be copied from the browser's request to Chatwoot.
     *
     * <p>{@code cookie} is the important one: forwarding the gateway's session cookie would leak
     * it to Chatwoot and could confuse its own Devise session handling. {@code host} and the
     * content-length family are recomputed by the client.
     */
    private static final Set<String> STRIPPED_REQUEST_HEADERS = Set.of(
            "cookie", "host", "content-length", "connection", "authorization",
            "api_access_token", "origin", "referer");

    /** Response headers that belong to the Chatwoot hop and must not be relayed on. */
    private static final Set<String> STRIPPED_RESPONSE_HEADERS = Set.of(
            "set-cookie", "transfer-encoding", "connection", "content-length",
            "access-control-allow-origin", "access-control-allow-credentials",
            // devise_token_auth's rotating credentials. The gateway owns auth; passing these to
            // the browser would hand it a Chatwoot credential by the back door.
            "access-token", "client", "uid", "expiry", "token-type");

    private final RestClient restClient;
    private final SessionStore sessions;
    private final String chatwootBaseUrl;

    public ChatwootProxyController(GatewayProperties properties, SessionStore sessions, RestClient.Builder builder) {
        this.sessions = sessions;
        this.chatwootBaseUrl = properties.chatwoot().baseUrl();
        this.restClient = builder.build();
    }

    @RequestMapping("/api/**")
    public ResponseEntity<?> proxy(
            HttpServletRequest request,
            @CookieValue(name = "${gateway.session.cookie-name}", required = false) String sessionId)
            throws IOException {

        Optional<GatewaySession> maybeSession = sessions.find(sessionId);
        if (maybeSession.isEmpty()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "Not signed in"));
        }
        GatewaySession session = maybeSession.get();

        String path = request.getRequestURI();
        // /api/auth/* is handled by AuthController and must never reach here.
        if (path.startsWith("/api/auth/")) {
            return ResponseEntity.notFound().build();
        }

        URI target = buildTargetUri(path, request.getQueryString(), session.accountId());
        HttpMethod method = HttpMethod.valueOf(request.getMethod());
        byte[] body = StreamUtils.copyToByteArray(request.getInputStream());

        log.debug("{} {} -> {}", method, path, target);

        try {
            RestClient.RequestBodySpec spec = restClient.method(method).uri(target);

            // Copy the caller's headers except those that belong to this hop.
            request.getHeaderNames().asIterator().forEachRemaining(name -> {
                if (!STRIPPED_REQUEST_HEADERS.contains(name.toLowerCase())) {
                    spec.header(name, request.getHeader(name));
                }
            });

            // The credential the browser never sees.
            spec.header("api_access_token", session.chatwootAccessToken());

            if (body.length > 0) {
                spec.body(body);
            }

            ResponseEntity<byte[]> response = spec.retrieve().toEntity(byte[].class);
            return relay(response.getStatusCode().value(), response.getHeaders(), response.getBody());

        } catch (RestClientResponseException e) {
            // Chatwoot's error bodies are meaningful to the frontend, so pass them through
            // unchanged rather than replacing them with a gateway-flavoured message.
            return relay(e.getStatusCode().value(), e.getResponseHeaders(), e.getResponseBodyAsByteArray());

        } catch (ResourceAccessException e) {
            // Deliberately NOT handled here. UpstreamAdvice distinguishes "could not connect"
            // (503) from "answered too slowly" (504) and gives the same answer for every route
            // in the gateway, which this catch block could not - it only sees the proxy.
            throw e;

        } catch (Exception e) {
            // Whatever reaches here is the GATEWAY's fault, not Chatwoot's. The previous version
            // answered "Chatwoot is unreachable" to anything at all, so a bug in relay() or a
            // header-mapping mistake was reported as a dependency outage and investigated in the
            // wrong system entirely.
            log.error("Proxy call to {} failed inside the gateway", target, e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("message", "The gateway failed while proxying this request. "
                            + "The details are in the gateway log."));
        }
    }

    /**
     * Maps a gateway path onto Chatwoot's.
     *
     * <pre>
     *   /api/account              -> /api/v1/accounts/{accountId}
     *   /api/profile/availability -> /api/v1/profile/availability
     *   /api/conversations        -> /api/v1/accounts/{accountId}/conversations
     *   /api/v2/reports/summary   -> /api/v2/accounts/{accountId}/reports/summary
     * </pre>
     */
    private URI buildTargetUri(String path, String query, long accountId) {
        String rest = path.substring("/api".length());
        String mapped;

        if (rest.equals("/account") || rest.startsWith("/account/")) {
            mapped = "/api/v1/accounts/" + accountId + rest.substring("/account".length());
        } else if (rest.startsWith("/profile")) {
            // Profile endpoints live outside the account scope.
            mapped = "/api/v1" + rest;
        } else if (rest.startsWith("/v2/")) {
            // Reporting is the only v2 namespace; it is still account-scoped.
            mapped = "/api/v2/accounts/" + accountId + rest.substring("/v2".length());
        } else {
            mapped = "/api/v1/accounts/" + accountId + rest;
        }

        String suffix = (query == null || query.isBlank()) ? "" : "?" + query;
        return URI.create(chatwootBaseUrl + mapped + suffix);
    }

    private ResponseEntity<byte[]> relay(int status, HttpHeaders upstreamHeaders, byte[] body) {
        HttpHeaders headers = new HttpHeaders();
        if (upstreamHeaders != null) {
            upstreamHeaders.forEach((name, values) -> {
                if (!STRIPPED_RESPONSE_HEADERS.contains(name.toLowerCase())) {
                    headers.addAll(name, values);
                }
            });
        }
        if (!headers.containsHeader(HttpHeaders.CONTENT_TYPE)) {
            headers.setContentType(MediaType.APPLICATION_JSON);
        }
        return ResponseEntity.status(status).headers(headers).body(body == null ? new byte[0] : body);
    }

    /** Only used for log lines; keeps response bodies out of the log by default. */
    @SuppressWarnings("unused")
    private static String preview(byte[] body) {
        if (body == null || body.length == 0) return "";
        String text = new String(body, StandardCharsets.UTF_8);
        return text.length() > 200 ? text.substring(0, 200) + "..." : text;
    }
}
