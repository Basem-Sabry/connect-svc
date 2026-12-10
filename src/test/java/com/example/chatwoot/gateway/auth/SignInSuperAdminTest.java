package com.example.chatwoot.gateway.auth;

import com.example.chatwoot.gateway.config.GatewayProperties;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import static org.springframework.http.MediaType.APPLICATION_JSON;

/**
 * Covers how {@link ChatwootAuthClient} reads super admin status out of the sign-in payload.
 *
 * <p>This is the one assumption the whole super admin surface rests on, and it is an assumption
 * about SOMEONE ELSE'S response shape. Chatwoot emits {@code json.type resource.type} from
 * {@code app/views/api/v1/models/_user.json.jbuilder} - the single-table inheritance discriminator
 * on the users table. If that field is ever renamed or dropped upstream, the correct outcome is
 * that nobody is a super admin, and these tests are what will notice.
 */
class SignInSuperAdminTest {

    /** A sign-in response shaped like Chatwoot's, with {@code type} filled in by the caller. */
    private static String payload(String typeJson) {
        return """
                {"data":{
                  "id": 1,
                  "name": "Bassem",
                  "email": "ops@example.com",
                  "access_token": "access-token-value",
                  "pubsub_token": "pubsub-token-value",
                  "account_id": 1,
                  "type": %s,
                  "accounts": [{"id": 1, "name": "Acme", "role": "administrator"}]
                }}
                """.formatted(typeJson);
    }

    private record Harness(ChatwootAuthClient client, MockRestServiceServer server) {
    }

    private static Harness harness(String body) {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

        server.expect(requestTo("http://chatwoot.test/auth/sign_in"))
                .andRespond(withSuccess(body, APPLICATION_JSON));

        GatewayProperties properties = new GatewayProperties(
                new GatewayProperties.Chatwoot("http://chatwoot.test", ""),
                new GatewayProperties.Cors(List.of()),
                new GatewayProperties.Session("CWGW_SESSION", Duration.ofHours(12), false, "Lax"),
                new GatewayProperties.Webhook(List.of()),
                new GatewayProperties.Platform("", ""),
                new GatewayProperties.ChatwootDb("", "", ""),
                new GatewayProperties.AuditDb("", "", ""),
                new GatewayProperties.Agents(true));

        return new Harness(new ChatwootAuthClient(properties, builder), server);
    }

    @Test
    void recognisesASuperAdmin() {
        Harness h = harness(payload("\"SuperAdmin\""));

        assertThat(h.client().signIn("ops@example.com", "pw").superAdmin()).isTrue();
        h.server().verify();
    }

    /** An ordinary user has null here - Chatwoot only sets the column for the subclass. */
    @Test
    void treatsANullTypeAsOrdinary() {
        assertThat(harness(payload("null")).client().signIn("ops@example.com", "pw").superAdmin()).isFalse();
    }

    /** The field being absent entirely must also mean "not a super admin", never a crash. */
    @Test
    void treatsAMissingTypeAsOrdinary() {
        String withoutType = """
                {"data":{
                  "id": 1, "name": "Bassem", "email": "ops@example.com",
                  "access_token": "access-token-value", "pubsub_token": "pubsub-token-value",
                  "account_id": 1,
                  "accounts": [{"id": 1, "name": "Acme", "role": "administrator"}]
                }}
                """;

        assertThat(harness(withoutType).client().signIn("ops@example.com", "pw").superAdmin()).isFalse();
    }

    /**
     * Fails closed on anything that is not exactly "SuperAdmin". Chatwoot could add another
     * subclass later; inheriting platform-wide power by default is not an acceptable guess.
     */
    @Test
    void failsClosedOnAnUnknownType() {
        assertThat(harness(payload("\"Agent\"")).client().signIn("ops@example.com", "pw").superAdmin()).isFalse();
        assertThat(harness(payload("\"superadmin\"")).client().signIn("ops@example.com", "pw").superAdmin()).isFalse();
    }
}
