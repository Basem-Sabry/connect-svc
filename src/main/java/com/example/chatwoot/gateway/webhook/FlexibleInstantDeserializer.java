package com.example.chatwoot.gateway.webhook;

import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.ValueDeserializer;

import java.time.Instant;

/**
 * Reads {@code created_at} in either form Chatwoot sends.
 *
 * <p>The two webhook payload families disagree, and both are correct for their own builder:
 * <ul>
 *   <li>{@code Message#webhook_data} emits an ISO-8601 string — {@code "2026-10-24T00:12:56.837Z"};</li>
 *   <li>{@code Conversation#webhook_data} emits epoch SECONDS as a number — {@code 1792800776}.</li>
 * </ul>
 *
 * <p>Without this, one family parses and the other either fails or silently lands in 1970 —
 * Jackson's default for a bare number is milliseconds, which would read 1792800776 as 1970-01-21.
 */
public class FlexibleInstantDeserializer extends ValueDeserializer<Instant> {

    @Override
    public Instant deserialize(JsonParser parser, DeserializationContext context) {
        JsonToken token = parser.currentToken();

        if (token == JsonToken.VALUE_NUMBER_INT) {
            // Seconds, not milliseconds - Chatwoot uses Time#to_i.
            return Instant.ofEpochSecond(parser.getLongValue());
        }

        if (token == JsonToken.VALUE_NUMBER_FLOAT) {
            // `updated_at` on conversations is a float of seconds, e.g. 1792800796.6641998.
            double seconds = parser.getDoubleValue();
            long whole = (long) seconds;
            long nanos = Math.round((seconds - whole) * 1_000_000_000L);
            return Instant.ofEpochSecond(whole, nanos);
        }

        if (token == JsonToken.VALUE_STRING) {
            String text = parser.getString().trim();
            if (text.isEmpty()) {
                return null;
            }
            // A numeric string can arrive if an intermediary re-encodes the payload.
            if (text.matches("\\d+")) {
                return Instant.ofEpochSecond(Long.parseLong(text));
            }
            return Instant.parse(text);
        }

        return null;
    }
}
