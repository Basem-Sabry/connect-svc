package com.example.chatwoot.gateway.webhook;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Chatwoot serialises {@code message_type} as a RAW INTEGER, not a string, in both REST responses
 * and webhook payloads. The Rails side uses {@code message_type_before_type_cast}, so the enum
 * name never reaches the wire.
 *
 * <p>Source of truth: {@code enum message_type: { incoming: 0, outgoing: 1, activity: 2, template: 3 }}.
 */
public enum MessageType {

    /** From the customer, inbound to Chatwoot. For an API inbox, this is what WE push in. */
    INCOMING(0),

    /** From an agent. For an API inbox, this is what Chatwoot pushes OUT to us to deliver. */
    OUTGOING(1),

    /** A system line such as "Conversation was resolved by ...". Never typed by a person. */
    ACTIVITY(2),

    /** An outbound template message, e.g. a WhatsApp template. */
    TEMPLATE(3);

    private final int code;

    MessageType(int code) {
        this.code = code;
    }

    @JsonValue
    public int code() {
        return code;
    }

    /**
     * Accepts BOTH representations, because Chatwoot uses different ones depending on the surface:
     * webhook payloads send the enum NAME ({@code "outgoing"}, via {@code Message#webhook_data}),
     * while REST and websocket payloads send the integer ({@code 1}, via
     * {@code message_type_before_type_cast}).
     *
     * <p>An unrecognised value yields null rather than throwing, so a message type added in a
     * future release degrades to "unknown" instead of failing the whole delivery.
     */
    @JsonCreator
    public static MessageType from(Object raw) {
        return switch (raw) {
            case null -> null;
            case Number number -> fromCode(number.intValue());
            case String text -> fromName(text);
            default -> null;
        };
    }

    private static MessageType fromCode(int code) {
        for (MessageType type : values()) {
            if (type.code == code) {
                return type;
            }
        }
        return null;
    }

    private static MessageType fromName(String text) {
        String trimmed = text.trim();
        // A numeric string can arrive when a payload is re-encoded by an intermediary.
        if (trimmed.matches("\\d+")) {
            return fromCode(Integer.parseInt(trimmed));
        }
        for (MessageType type : values()) {
            if (type.name().equalsIgnoreCase(trimmed)) {
                return type;
            }
        }
        return null;
    }
}
