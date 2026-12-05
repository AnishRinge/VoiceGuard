"""Interaction ingestion, validation, and deduplication engine."""

from __future__ import annotations

from typing import Any

from voiceguard.models import (
    Conversation,
    EventType,
    IngestionResult,
    IngestionStats,
    Speaker,
    ValidationErrorDetail,
    ValidationResult,
)


class IngestionEngine:
    """Handles ingestion of conversations with validation and deduplication."""

    def __init__(self) -> None:
        self._seen_conversation_ids: set[str] = set()
        self._seen_event_ids: set[str] = set()
        self._event_to_conversation: dict[str, str] = {}

    def reset(self) -> None:
        """Clear internal state for deterministic reprocessing."""
        self._seen_conversation_ids.clear()
        self._seen_event_ids.clear()
        self._event_to_conversation.clear()

    def validate_conversation(self, conversation: Conversation) -> ValidationResult:
        """Validate a single conversation and its events."""
        result = ValidationResult(valid=True)

        if not conversation.events:
            result.add_warning(f"Conversation {conversation.conversation_id} has no events")

        event_ids_in_conversation: set[str] = set()
        for event in conversation.events:
            if event.event_id in event_ids_in_conversation:
                result.add_error(
                    field="event_id",
                    message=f"Duplicate event_id {event.event_id} within conversation",
                    value=event.event_id,
                )
            event_ids_in_conversation.add(event.event_id)

            if event.conversation_id != conversation.conversation_id:
                result.add_error(
                    field="conversation_id",
                    message=f"Event {event.event_id} has mismatched conversation_id",
                    value=event.conversation_id,
                )

            if (
                event.speaker == Speaker.AGENT
                and event.event_type == EventType.UTTERANCE
                and (not event.content or not event.content.strip())
            ):
                result.add_error(
                    field="content",
                    message="Agent utterance cannot be empty",
                    value=event.content,
                )

        return result

    def check_duplicates(self, conversation: Conversation) -> tuple[bool, list[str], list[str]]:
        """Check for duplicate conversation and event IDs.

        Returns:
            Tuple of (is_duplicate_conversation, duplicate_event_ids, new_event_ids)
        """
        is_dup_conv = conversation.conversation_id in self._seen_conversation_ids
        duplicate_events = []
        new_events = []

        for event in conversation.events:
            if event.event_id in self._seen_event_ids:
                duplicate_events.append(event.event_id)
            else:
                new_events.append(event.event_id)

        return is_dup_conv, duplicate_events, new_events

    def ingest_single(self, conversation_data: dict[str, Any]) -> IngestionResult:
        """Ingest a single conversation from raw data."""
        result = IngestionResult()

        try:
            conversation = Conversation(**conversation_data)
        except Exception as e:
            result.add_rejected(
                conversation_data,
                [ValidationErrorDetail(field="root", message=str(e), value=conversation_data)],
            )
            return result

        validation = self.validate_conversation(conversation)
        if not validation.valid:
            result.add_rejected(conversation_data, validation.errors)
            return result

        is_dup_conv, dup_events, new_events = self.check_duplicates(conversation)
        if is_dup_conv:
            result.add_duplicate(conversation.conversation_id)
            return result

        if dup_events:
            dup_errors = [
                ValidationErrorDetail(
                    field="event_id",
                    message=f"Event ID {eid} already exists in another conversation",
                    value=eid,
                )
                for eid in dup_events
            ]
            result.add_rejected(conversation_data, dup_errors)
            return result

        for event_id in new_events:
            self._seen_event_ids.add(event_id)
            self._event_to_conversation[event_id] = conversation.conversation_id
        self._seen_conversation_ids.add(conversation.conversation_id)

        result.add_accepted(conversation)
        return result

    def ingest_batch(self, conversations_data: list[dict[str, Any]]) -> IngestionResult:
        """Ingest a batch of conversations.

        Processes all conversations, accepting valid ones and rejecting invalid ones.
        Does not stop on first error. Maintains deterministic order.
        """
        result = IngestionResult()

        for _idx, conv_data in enumerate(conversations_data):
            single_result = self.ingest_single(conv_data)

            if single_result.stats.accepted > 0:
                result.accepted_conversations.extend(single_result.accepted_conversations)
                result.stats.accepted += single_result.stats.accepted
            if single_result.stats.rejected > 0:
                result.rejected_conversations.extend(single_result.rejected_conversations)
                result.stats.rejected += single_result.stats.rejected
                result.stats.validation_errors += single_result.stats.validation_errors
            if single_result.stats.duplicates > 0:
                result.duplicate_conversation_ids.extend(single_result.duplicate_conversation_ids)
                result.stats.duplicates += single_result.stats.duplicates

            result.stats.total_received += 1

        return result

    def get_stats(self) -> IngestionStats:
        """Return current ingestion statistics."""
        return IngestionStats(
            total_received=len(self._seen_conversation_ids) + len(self._event_to_conversation),
            accepted=len(self._seen_conversation_ids),
            rejected=0,
            duplicates=0,
            validation_errors=0,
        )


def create_ingestion_engine() -> IngestionEngine:
    """Factory function to create a new ingestion engine."""
    return IngestionEngine()
