package com.example.chatwoot.gateway.webhook;

/**
 * Event names Chatwoot can send to a webhook subscription.
 *
 * <p>These use UNDERSCORES ({@code message_created}). The ActionCable websocket emits the same
 * events with DOTS ({@code message.created}) — the two catalogues are similar but not identical,
 * so names cannot be shared between a webhook client and a socket client.
 *
 * <p>An API inbox's own {@code webhook_url} receives the message and conversation events without
 * any subscription; an account-level webhook created through {@code POST /webhooks} chooses its
 * events explicitly.
 */
public final class WebhookEvent {

    /** A message was sent or received. The main event for an API inbox. */
    public static final String MESSAGE_CREATED = "message_created";

    /** Content or delivery status of an existing message changed. */
    public static final String MESSAGE_UPDATED = "message_updated";

    public static final String CONVERSATION_CREATED = "conversation_created";
    public static final String CONVERSATION_UPDATED = "conversation_updated";

    /** Moved between open, resolved, pending and snoozed. */
    public static final String CONVERSATION_STATUS_CHANGED = "conversation_status_changed";

    public static final String CONVERSATION_TYPING_ON = "conversation_typing_on";
    public static final String CONVERSATION_TYPING_OFF = "conversation_typing_off";

    public static final String CONTACT_CREATED = "contact_created";
    public static final String CONTACT_UPDATED = "contact_updated";

    public static final String INBOX_CREATED = "inbox_created";
    public static final String INBOX_UPDATED = "inbox_updated";

    public static final String WEBWIDGET_TRIGGERED = "webwidget_triggered";

    private WebhookEvent() {
    }
}
