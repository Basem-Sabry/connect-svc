package com.example.chatwoot.gateway.proxy;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import jakarta.servlet.http.HttpServletRequest;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Serves message attachments from the local Chatwoot instead of its public hostname.
 *
 * <h2>Why this exists</h2>
 *
 * <p>Chatwoot builds every attachment's {@code data_url} from {@code FRONTEND_URL}. When that is
 * a cloudflared quick tunnel, the hostname changes on every tunnel restart, so every image,
 * video and file link in the thread starts pointing at a host that no longer resolves - the
 * browser shows a broken image and the thread looks corrupted. Nothing is actually wrong with
 * the stored file; only the hostname in front of it is stale.
 *
 * <p>Routing attachments through the gateway removes the dependency entirely: the browser asks
 * the gateway, the gateway asks Chatwoot on {@code localhost}, and the bytes come back. It works
 * with no tunnel running at all, survives a tunnel restart, and skips the round trip through
 * Cloudflare.
 *
 * <h2>Why there is no session check</h2>
 *
 * <p>These URLs are loaded by {@code <img>} and {@code <video>} tags against a different origin
 * than the app, and the session cookie is {@code SameSite=Lax}, which browsers do not send on
 * such subresource requests. Requiring a session here would therefore break every image.
 *
 * <p>What makes that acceptable is that the path itself is the credential: ActiveStorage signs
 * these URLs, and the signature is the unguessable part. This is exactly how Chatwoot serves
 * them publicly today. To keep that true, {@link #ALLOWED_PATH} admits <em>only</em> signed
 * ActiveStorage routes - without it this endpoint would be an open proxy to any Chatwoot path,
 * including the authenticated API.
 */
@RestController
public class AttachmentProxyController {

    private static final Logger log = LoggerFactory.getLogger(AttachmentProxyController.class);

    /**
     * The only paths this endpoint will fetch.
     *
     * <p>Deliberately strict. {@code blobs} are originals, {@code representations} are the
     * resized variants Chatwoot generates for thumbnails; both come in {@code redirect} and
     * {@code proxy} flavours depending on the storage service. Anything else is refused.
     */
    private static final Pattern ALLOWED_PATH = Pattern.compile(
            "^rails/active_storage/(blobs|representations)/(redirect|proxy)/[A-Za-z0-9+/=_%.-]+(/[^?]*)?$");

    /** Attachments are immutable once uploaded, so they can be cached hard by the browser. */
    private static final CacheControl CACHE = CacheControl.maxAge(Duration.ofDays(7)).cachePublic();

    private static final int CONNECT_TIMEOUT_MS = 5_000;
    private static final int READ_TIMEOUT_MS = 30_000;

    private final GatewayProperties properties;

    public AttachmentProxyController(GatewayProperties properties) {
        this.properties = properties;
    }

    @GetMapping("/attachments/**")
    public ResponseEntity<StreamingResponseBody> fetch(HttpServletRequest request,
                                                       @RequestParam Map<String, String> query) throws IOException {

        String path = extractPath(request);
        if (!ALLOWED_PATH.matcher(path).matches()) {
            log.warn("Refused attachment path outside ActiveStorage: {}", path);
            return ResponseEntity.badRequest().build();
        }

        URI target = URI.create(properties.chatwoot().baseUrl() + "/" + path + buildQuery(query));

        // HttpURLConnection rather than RestClient: it streams the body without buffering the
        // whole file into memory, and follows ActiveStorage's 302 to the disk service for us.
        // A 100 MB video through a byte[] would be a memory problem, not a correctness one.
        HttpURLConnection connection = (HttpURLConnection) target.toURL().openConnection();
        connection.setInstanceFollowRedirects(true);
        connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
        connection.setReadTimeout(READ_TIMEOUT_MS);

        int status = connection.getResponseCode();
        if (status >= 400) {
            connection.disconnect();
            log.warn("Chatwoot returned {} for attachment {}", status, path);
            return ResponseEntity.status(status).build();
        }

        String contentType = playableContentType(connection.getContentType(), path);
        long length = connection.getContentLengthLong();

        HttpHeaders headers = new HttpHeaders();
        if (contentType != null) {
            headers.set(HttpHeaders.CONTENT_TYPE, contentType);
        }
        if (length >= 0) {
            headers.setContentLength(length);
        }
        headers.setCacheControl(CACHE);
        // Chatwoot sets this on downloads; carrying it over keeps original filenames on save.
        String disposition = connection.getHeaderField(HttpHeaders.CONTENT_DISPOSITION);
        if (disposition != null) {
            headers.set(HttpHeaders.CONTENT_DISPOSITION, disposition);
        }

        StreamingResponseBody body = (OutputStream out) -> {
            try (InputStream in = connection.getInputStream()) {
                in.transferTo(out);
            } finally {
                connection.disconnect();
            }
        };

        return ResponseEntity.status(status).headers(headers).body(body);
    }

    /** Everything after {@code /attachments/}, with the path separators intact. */
    private String extractPath(HttpServletRequest request) {
        String full = (String) request.getAttribute(HandlerMapping.PATH_WITHIN_HANDLER_MAPPING_ATTRIBUTE);
        if (full == null) {
            full = request.getRequestURI();
        }
        int marker = full.indexOf("/attachments/");
        return marker >= 0 ? full.substring(marker + "/attachments/".length()) : "";
    }

    private String buildQuery(Map<String, String> query) {
        if (query.isEmpty()) {
            return "";
        }
        StringBuilder builder = new StringBuilder("?");
        query.forEach((key, value) -> {
            if (builder.length() > 1) {
                builder.append('&');
            }
            builder.append(URLEncoder.encode(key, StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(value, StandardCharsets.UTF_8));
        });
        return builder.toString();
    }

    /**
     * Correct media types that browsers will not decode.
     *
     * <p>WhatsApp voice notes arrive as Opus inside an Ogg container, and Chatwoot stores the
     * blob as {@code audio/opus}. That type names a raw Opus stream, which no browser plays:
     * an Ogg-contained one has to be served as {@code audio/ogg}. Served the stored way, the
     * player renders, reports no duration and silently refuses to start — there is no error to
     * find, which is what makes it worth fixing here rather than in the UI, where the media
     * type cannot be overridden at all.
     *
     * <p>The correction is keyed on the file extension as well as the stored type, so a blob
     * that really is raw Opus (.opus) is left alone.
     */
    static String playableContentType(String contentType, String path) {
        if (contentType == null) {
            return null;
        }
        String base = contentType.split(";", 2)[0].trim().toLowerCase();
        String lowerPath = path == null ? "" : path.toLowerCase();

        if ("audio/opus".equals(base) && (lowerPath.endsWith(".ogg") || lowerPath.endsWith(".oga"))) {
            return "audio/ogg";
        }

        // A .mov holding H.264 and AAC - which is what a phone camera produces - is the same
        // bitstream as an .mp4 and plays when labelled video/mp4, while video/quicktime is
        // refused outright by Chrome and Firefox. One holding ProRes plays under neither, so
        // relabelling never makes things worse.
        if ("video/quicktime".equals(base)) {
            return "video/mp4";
        }

        // Chatwoot also stores some media under the generic binary type, which browsers treat
        // as a download rather than as something to play.
        if ("application/octet-stream".equals(base)) {
            String byExtension = typeForExtension(lowerPath);
            if (byExtension != null) {
                return byExtension;
            }
        }
        return contentType;
    }

    /**
     * The media type an extension implies, or null to leave the stored one alone.
     *
     * <p>Only formats a browser can actually decode are listed. {@code .mkv} and {@code .3gp}
     * are left out on purpose: no relabelling helps there, because the obstacle is the codec
     * rather than the header, and claiming a type the browser cannot play turns a clean
     * "download this" into a player that fails.
     */
    private static String typeForExtension(String lowerPath) {
        if (lowerPath.endsWith(".ogg") || lowerPath.endsWith(".oga")) {
            return "audio/ogg";
        }
        if (lowerPath.endsWith(".m4a")) {
            return "audio/mp4";
        }
        if (lowerPath.endsWith(".mp3")) {
            return "audio/mpeg";
        }
        if (lowerPath.endsWith(".wav")) {
            return "audio/wav";
        }
        if (lowerPath.endsWith(".mp4") || lowerPath.endsWith(".m4v") || lowerPath.endsWith(".mov")) {
            return "video/mp4";
        }
        if (lowerPath.endsWith(".webm")) {
            return "video/webm";
        }
        return null;
    }
}
