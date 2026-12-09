package com.example.chatwoot.gateway.webhook;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import tools.jackson.databind.annotation.JsonDeserialize;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * One webhook delivery from Chatwoot.
 *
 * <p><b>Chatwoot sends two structurally different payload families through the same endpoint</b>,
 * built by two different methods. This record models both, which is why so many fields are
 * nullable: which half is populated depends on the event.
 *
 * <h2>Message family — {@code message_created}, {@code message_updated}</h2>
 * Built by {@code Message#webhook_data}. 14 top-level keys. The message is the subject:
 * {@code id} is the MESSAGE id, the conversation is nested under {@code conversation}, and the
 * inbox under {@code inbox}. {@code created_at} is an ISO-8601 string.
 *
 * <h2>Conversation family — {@code conversation_created}, {@code conversation_updated},
 * {@code conversation_status_changed}</h2>
 * Built by {@code Conversation#webhook_data}. 24–25 top-level keys. The conversation is the
 * subject: {@code id} is the CONVERSATION display id, {@code inbox_id} sits at the top level,
 * and there is no {@code inbox}, {@code sender} or {@code message_type} at all.
 * {@code created_at} is epoch SECONDS as a number.
 *
 * <p>Use {@link #resolveConversationId()} and {@link #resolveInboxId()} rather than reading the
 * raw fields — they pick the right source for whichever family arrived.
 *
 * <p>Verified by capturing real deliveries from a running Chatwoot, not from documentation.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record WebhookPayload(

        /** Event name. Webhooks use UNDERSCORES; the websocket uses dots. */
        String event,

        /** MESSAGE id on the message family, CONVERSATION display id on the conversation family. */
        Long id,

        // ---- message family ------------------------------------------------------------------

        String content,

        /** A string here ({@code "outgoing"}), unlike the integer used by REST and the websocket. */
        @JsonProperty("message_type") MessageType messageType,

        @JsonProperty("content_type") String contentType,

        /** True for an internal note the customer must never see. */
        @JsonProperty("private") Boolean privateNote,

        /** The MESSAGE's own source id. Usually null; the contact's lives on the contact inbox. */
        @JsonProperty("source_id") String sourceId,

        @JsonProperty("content_attributes") ContentAttributes contentAttributes,

        /** The message's sender: an agent (type {@code user}) or the customer (type {@code contact}). */
        Sender sender,

        /** Present only on the message family. */
        Inbox inbox,

        /** Present only on the message family; the conversation this message belongs to. */
        Conversation conversation,

        List<Attachment> attachments,

        // ---- conversation family -------------------------------------------------------------

        /** Top-level only on the conversation family. */
        @JsonProperty("inbox_id") Long inboxId,

        /** Conversation status: open, resolved, pending, snoozed. Conversation family only. */
        String status,

        /** Channel class name, e.g. {@code Channel::Api}. Conversation family only. */
        String channel,

        /** False when the channel's reply window has closed. Conversation family only. */
        @JsonProperty("can_reply") Boolean canReply,

        @JsonProperty("unread_count") Integer unreadCount,

        /** Top-level on the conversation family; nested under conversation on the message family. */
        @JsonProperty("contact_inbox") ContactInbox contactInbox,

        /** Holds the CONTACT under {@code meta.sender}. Conversation family only. */
        Meta meta,

        List<String> labels,

        /**
         * Only on {@code conversation_updated} and {@code conversation_status_changed}; a list of
         * single-entry maps, each {@code {field: {previous_value, current_value}}}. Null when the
         * event carries no diff.
         */
        @JsonProperty("changed_attributes") List<Map<String, ChangedValue>> changedAttributes,

        // ---- both families -------------------------------------------------------------------

        /** ISO-8601 on the message family, epoch seconds on the conversation family. */
        @JsonProperty("created_at") @JsonDeserialize(using = FlexibleInstantDeserializer.class) Instant createdAt,

        Account account) {

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Sender(
            Long id,
            String name,
            String email,
            @JsonProperty("phone_number") String phoneNumber,
            /** {@code user} for an agent, {@code contact} for the customer. */
            String type,
            String identifier,
            String thumbnail) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Conversation(
            /** The conversation DISPLAY id. */
            Long id,
            @JsonProperty("inbox_id") Long inboxId,
            String status,
            String channel,
            @JsonProperty("can_reply") Boolean canReply,
            @JsonProperty("unread_count") Integer unreadCount,
            @JsonProperty("contact_inbox") ContactInbox contactInbox,
            Meta meta,
            List<String> labels) {
    }

    /** Links a contact to an inbox; {@code sourceId} is the channel-side customer id. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ContactInbox(
            Long id,
            @JsonProperty("contact_id") Long contactId,
            @JsonProperty("inbox_id") Long inboxId,
            @JsonProperty("source_id") String sourceId,
            @JsonProperty("hmac_verified") Boolean hmacVerified) {
    }

    /** {@code meta.sender} is the CONTACT — not the same as a message's sender. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Meta(
            Sender sender,
            Sender assignee,
            @JsonProperty("assignee_type") String assigneeType,
            @JsonProperty("hmac_verified") Boolean hmacVerified) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ChangedValue(
            @JsonProperty("previous_value") Object previousValue,
            @JsonProperty("current_value") Object currentValue) {
    }

    /** Carries {@code external_error} when a previous delivery attempt failed. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ContentAttributes(@JsonProperty("external_error") String externalError) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Inbox(Long id, String name) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Account(Long id, String name) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Attachment(
            Long id,
            @JsonProperty("file_type") String fileType,
            @JsonProperty("data_url") String dataUrl,
            @JsonProperty("thumb_url") String thumbUrl) {
    }

    // ---- accessors that work across both families ---------------------------------------------

    /** True when this delivery is about a message rather than a conversation. */
    public boolean isMessageEvent() {
        return messageType != null || conversation != null;
    }

    /** The conversation's display id, from whichever family this payload belongs to. */
    public Long resolveConversationId() {
        if (conversation != null && conversation.id() != null) {
            return conversation.id();
        }
        // On the conversation family the top-level id IS the conversation display id.
        return isMessageEvent() ? null : id;
    }

    /** The inbox id, from whichever field this family carries it in. */
    public Long resolveInboxId() {
        if (inbox != null && inbox.id() != null) {
            return inbox.id();
        }
        if (inboxId != null) {
            return inboxId;
        }
        return conversation == null ? null : conversation.inboxId();
    }

    /**
     * The contact's channel-side id — the value to address a reply to.
     *
     * <p>Deliberately not the top-level {@code source_id}, which belongs to the MESSAGE and is
     * null on agent replies. The contact's id lives on the contact inbox, nested differently in
     * each family.
     */
    public String resolveSourceId() {
        if (contactInbox != null && contactInbox.sourceId() != null) {
            return contactInbox.sourceId();
        }
        if (conversation != null
                && conversation.contactInbox() != null
                && conversation.contactInbox().sourceId() != null) {
            return conversation.contactInbox().sourceId();
        }
        return (sourceId == null || sourceId.isBlank()) ? null : sourceId;
    }

    /** The conversation status, wherever this family carries it. */
    public String resolveStatus() {
        if (status != null) {
            return status;
        }
        return conversation == null ? null : conversation.status();
    }

    /** An agent reply this service is responsible for delivering to the customer. */
    public boolean isAgentReply() {
        return MessageType.OUTGOING == messageType && !Boolean.TRUE.equals(privateNote);
    }
}
