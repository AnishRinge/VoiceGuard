"""Comprehensive tests for data models and ingestion engine."""

import json
from datetime import datetime
from pathlib import Path

import pytest

from voiceguard.ingestion import create_ingestion_engine
from voiceguard.models import (
    AuditRequest,
    Conversation,
    ConversationEvent,
    ConversationStatus,
    EventType,
    IngestionResult,
    IngestionStats,
    Speaker,
    ValidationErrorDetail,
    ValidationResult,
)


class TestConversationEvent:
    """Tests for ConversationEvent model."""

    def test_valid_utterance_event(self) -> None:
        event = ConversationEvent(
            event_id="evt-001",
            conversation_id="conv-001",
            timestamp=datetime(2026, 12, 4, 9, 0, 5),
            speaker=Speaker.AGENT,
            event_type=EventType.UTTERANCE,
            content="Hello, how can I help?",
        )
        assert event.event_id == "evt-001"
        assert event.speaker == Speaker.AGENT
        assert event.event_type == EventType.UTTERANCE

    def test_valid_tool_call_event(self) -> None:
        event = ConversationEvent(
            event_id="evt-002",
            conversation_id="conv-001",
            timestamp=datetime(2026, 12, 4, 9, 1, 0),
            speaker=Speaker.AGENT,
            event_type=EventType.TOOL_CALL,
            content="",
            metadata={"tool_name": "lookup_balance"},
        )
        assert event.metadata["tool_name"] == "lookup_balance"

    def test_tool_call_missing_tool_name_raises(self) -> None:
        with pytest.raises(ValueError, match="tool_name"):
            ConversationEvent(
                event_id="evt-003",
                conversation_id="conv-001",
                timestamp=datetime(2026, 12, 4, 9, 1, 0),
                speaker=Speaker.AGENT,
                event_type=EventType.TOOL_CALL,
                content="",
                metadata={},
            )

    def test_utterance_empty_content_raises(self) -> None:
        with pytest.raises(ValueError, match="Utterance events must have non-empty content"):
            ConversationEvent(
                event_id="evt-004",
                conversation_id="conv-001",
                timestamp=datetime(2026, 12, 4, 9, 1, 0),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="",
            )

    def test_event_id_whitespace_stripped(self) -> None:
        event = ConversationEvent(
            event_id="  evt-005  ",
            conversation_id="conv-001",
            timestamp=datetime(2026, 12, 4, 9, 1, 0),
            speaker=Speaker.AGENT,
            event_type=EventType.UTTERANCE,
            content="Hello",
        )
        assert event.event_id == "evt-005"

    def test_empty_event_id_raises(self) -> None:
        with pytest.raises(ValueError, match="at least 1 character"):
            ConversationEvent(
                event_id="",
                conversation_id="conv-001",
                timestamp=datetime(2026, 12, 4, 9, 1, 0),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="Hello",
            )


class TestConversation:
    """Tests for Conversation model."""

    def test_valid_conversation(self) -> None:
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            customer_id="cust-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
            end_time=datetime(2026, 12, 4, 9, 5, 0),
            status=ConversationStatus.COMPLETED,
            events=[],
        )
        assert conv.conversation_id == "conv-001"
        assert conv.status == ConversationStatus.COMPLETED

    def test_end_time_before_start_time_raises(self) -> None:
        with pytest.raises(ValueError, match="end_time cannot be before start_time"):
            Conversation(
                conversation_id="conv-001",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0),
                end_time=datetime(2026, 12, 4, 8, 0, 0),
            )

    def test_event_mismatched_conversation_id_raises(self) -> None:
        event = ConversationEvent(
            event_id="evt-001",
            conversation_id="conv-002",
            timestamp=datetime(2026, 12, 4, 9, 0, 5),
            speaker=Speaker.AGENT,
            event_type=EventType.UTTERANCE,
            content="Hello",
        )
        with pytest.raises(ValueError, match="mismatched conversation_id"):
            Conversation(
                conversation_id="conv-001",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0),
                events=[event],
            )

    def test_event_before_conversation_start_raises(self) -> None:
        event = ConversationEvent(
            event_id="evt-001",
            conversation_id="conv-001",
            timestamp=datetime(2026, 12, 4, 8, 59, 0),
            speaker=Speaker.AGENT,
            event_type=EventType.UTTERANCE,
            content="Hello",
        )
        with pytest.raises(ValueError, match="timestamp before conversation start_time"):
            Conversation(
                conversation_id="conv-001",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0),
                events=[event],
            )

    def test_event_after_conversation_end_raises(self) -> None:
        event = ConversationEvent(
            event_id="evt-001",
            conversation_id="conv-001",
            timestamp=datetime(2026, 12, 4, 9, 10, 0),
            speaker=Speaker.AGENT,
            event_type=EventType.UTTERANCE,
            content="Hello",
        )
        with pytest.raises(ValueError, match="timestamp after conversation end_time"):
            Conversation(
                conversation_id="conv-001",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0),
                end_time=datetime(2026, 12, 4, 9, 5, 0),
                events=[event],
            )

    def test_get_event_ids(self) -> None:
        events = [
            ConversationEvent(
                event_id=f"evt-{i}",
                conversation_id="conv-001",
                timestamp=datetime(2026, 12, 4, 9, 0, i),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content=f"Message {i}",
            )
            for i in range(3)
        ]
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
            events=events,
        )
        assert conv.get_event_ids() == {"evt-0", "evt-1", "evt-2"}

    def test_get_sorted_events(self) -> None:
        events = [
            ConversationEvent(
                event_id="evt-3",
                conversation_id="conv-001",
                timestamp=datetime(2026, 12, 4, 9, 0, 3),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="Third",
            ),
            ConversationEvent(
                event_id="evt-1",
                conversation_id="conv-001",
                timestamp=datetime(2026, 12, 4, 9, 0, 1),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="First",
            ),
        ]
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
            events=events,
        )
        sorted_events = conv.get_sorted_events()
        assert sorted_events[0].event_id == "evt-1"
        assert sorted_events[1].event_id == "evt-3"

    def test_customer_id_none_allowed(self) -> None:
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            customer_id=None,
            start_time=datetime(2026, 12, 4, 9, 0, 0),
        )
        assert conv.customer_id is None

    def test_empty_customer_id_becomes_none(self) -> None:
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            customer_id="   ",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
        )
        assert conv.customer_id is None


class TestAuditRequest:
    """Tests for AuditRequest model."""

    def test_valid_audit_request(self) -> None:
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
        )
        request = AuditRequest(conversation=conv, config={"test": "value"})
        assert request.conversation == conv
        assert request.config == {"test": "value"}

    def test_empty_config_works(self) -> None:
        conv = Conversation(
            conversation_id="conv-001",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
        )
        request = AuditRequest(conversation=conv)
        assert request.config == {}


class TestValidationResult:
    """Tests for ValidationResult model."""

    def test_add_error_marks_invalid(self) -> None:
        result = ValidationResult(valid=True)
        result.add_error("field1", "Error message", "bad_value")
        assert not result.valid
        assert len(result.errors) == 1
        assert result.errors[0].field == "field1"

    def test_add_warning_keeps_valid(self) -> None:
        result = ValidationResult(valid=True)
        result.add_warning("Warning message")
        assert result.valid
        assert len(result.warnings) == 1
        assert len(result.errors) == 0


class TestIngestionEngine:
    """Tests for IngestionEngine."""

    def setup_method(self) -> None:
        self.engine = create_ingestion_engine()

    def test_ingest_single_valid_conversation(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-001",
            "agent_id": "agent-001",
            "customer_id": "cust-001",
            "start_time": "2026-12-04T09:00:00Z",
            "end_time": "2026-12-04T09:05:00Z",
            "status": "completed",
            "events": [
                {
                    "event_id": "evt-001",
                    "conversation_id": "conv-test-001",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "Hello",
                    "metadata": {},
                }
            ],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.accepted == 1
        assert result.stats.rejected == 0
        assert len(result.accepted_conversations) == 1
        assert result.accepted_conversations[0].conversation_id == "conv-test-001"

    def test_ingest_single_missing_required_field(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-002",
            "agent_id": "",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.rejected == 1
        assert result.stats.accepted == 0
        assert len(result.rejected_conversations) == 1
        assert "agent_id" in str(result.rejected_conversations[0]["errors"]).lower()

    def test_ingest_single_invalid_timestamp(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-003",
            "agent_id": "agent-001",
            "start_time": "not-a-timestamp",
            "events": [],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.rejected == 1
        assert len(result.rejected_conversations) == 1

    def test_ingest_single_duplicate_event_ids_within_conversation(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-004",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-dup",
                    "conversation_id": "conv-test-004",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "First",
                    "metadata": {},
                },
                {
                    "event_id": "evt-dup",
                    "conversation_id": "conv-test-004",
                    "timestamp": "2026-12-04T09:00:10Z",
                    "speaker": "customer",
                    "event_type": "utterance",
                    "content": "Second",
                    "metadata": {},
                },
            ],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.rejected == 1
        assert any(
            "Duplicate event_id" in str(e) for e in result.rejected_conversations[0]["errors"]
        )

    def test_ingest_single_event_conversation_id_mismatch(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-005",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-001",
                    "conversation_id": "conv-different",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "Hello",
                    "metadata": {},
                }
            ],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.rejected == 1
        assert any(
            "mismatched conversation_id" in str(e)
            for e in result.rejected_conversations[0]["errors"]
        )

    def test_ingest_single_empty_conversation(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-006",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.accepted == 1
        # Verify the conversation was accepted despite having no events
        assert len(result.accepted_conversations) == 1
        assert result.accepted_conversations[0].conversation_id == "conv-test-006"
        assert len(result.accepted_conversations[0].events) == 0

    def test_ingest_single_multiple_speakers(self) -> None:
        conv_data = {
            "conversation_id": "conv-test-007",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-001",
                    "conversation_id": "conv-test-007",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "Hello",
                    "metadata": {},
                },
                {
                    "event_id": "evt-002",
                    "conversation_id": "conv-test-007",
                    "timestamp": "2026-12-04T09:00:10Z",
                    "speaker": "customer",
                    "event_type": "utterance",
                    "content": "Hi",
                    "metadata": {},
                },
                {
                    "event_id": "evt-003",
                    "conversation_id": "conv-test-007",
                    "timestamp": "2026-12-04T09:00:15Z",
                    "speaker": "system",
                    "event_type": "metadata",
                    "content": "",
                    "metadata": {"action": "log"},
                },
            ],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.accepted == 1
        assert len(result.accepted_conversations[0].events) == 3

    def test_ingest_batch_mixed_valid_invalid(self) -> None:
        conversations = [
            {
                "conversation_id": "conv-batch-001",
                "agent_id": "agent-001",
                "start_time": "2026-12-04T09:00:00Z",
                "events": [
                    {
                        "event_id": "evt-001",
                        "conversation_id": "conv-batch-001",
                        "timestamp": "2026-12-04T09:00:05Z",
                        "speaker": "agent",
                        "event_type": "utterance",
                        "content": "Valid",
                        "metadata": {},
                    }
                ],
            },
            {
                "conversation_id": "conv-batch-002",
                "agent_id": "",
                "start_time": "2026-12-04T09:00:00Z",
                "events": [],
            },
            {
                "conversation_id": "conv-batch-003",
                "agent_id": "agent-001",
                "start_time": "2026-12-04T09:00:00Z",
                "events": [
                    {
                        "event_id": "evt-002",
                        "conversation_id": "conv-batch-003",
                        "timestamp": "2026-12-04T09:00:05Z",
                        "speaker": "agent",
                        "event_type": "utterance",
                        "content": "Also valid",
                        "metadata": {},
                    }
                ],
            },
        ]
        result = self.engine.ingest_batch(conversations)
        assert result.stats.total_received == 3
        assert result.stats.accepted == 2
        assert result.stats.rejected == 1
        assert len(result.accepted_conversations) == 2
        assert len(result.rejected_conversations) == 1

    def test_ingest_batch_duplicate_conversation_id(self) -> None:
        conv_data = {
            "conversation_id": "conv-dup-001",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-001",
                    "conversation_id": "conv-dup-001",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "First",
                    "metadata": {},
                }
            ],
        }
        result1 = self.engine.ingest_single(conv_data)
        assert result1.stats.accepted == 1

        result2 = self.engine.ingest_single(conv_data)
        assert result2.stats.duplicates == 1
        assert result2.stats.accepted == 0

    def test_ingest_batch_duplicate_event_id_across_conversations(self) -> None:
        conv1 = {
            "conversation_id": "conv-event-dup-001",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-shared",
                    "conversation_id": "conv-event-dup-001",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "First",
                    "metadata": {},
                }
            ],
        }
        conv2 = {
            "conversation_id": "conv-event-dup-002",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-shared",
                    "conversation_id": "conv-event-dup-002",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "utterance",
                    "content": "Second",
                    "metadata": {},
                }
            ],
        }
        result1 = self.engine.ingest_single(conv1)
        assert result1.stats.accepted == 1

        result2 = self.engine.ingest_single(conv2)
        assert result2.stats.rejected == 1
        assert any(
            "already exists in another conversation" in str(e)
            for e in result2.rejected_conversations[0]["errors"]
        )

    def test_deterministic_ingestion_results(self) -> None:
        conversations = [
            {
                "conversation_id": f"conv-deterministic-{i}",
                "agent_id": "agent-001",
                "start_time": "2026-12-04T09:00:00Z",
                "events": [
                    {
                        "event_id": f"evt-{i}",
                        "conversation_id": f"conv-deterministic-{i}",
                        "timestamp": "2026-12-04T09:00:05Z",
                        "speaker": "agent",
                        "event_type": "utterance",
                        "content": f"Message {i}",
                        "metadata": {},
                    }
                ],
            }
            for i in range(5)
        ]

        engine1 = create_ingestion_engine()
        result1 = engine1.ingest_batch(conversations)

        engine2 = create_ingestion_engine()
        result2 = engine2.ingest_batch(conversations)

        assert result1.stats.accepted == result2.stats.accepted
        assert result1.stats.rejected == result2.stats.rejected
        assert [c.conversation_id for c in result1.accepted_conversations] == [
            c.conversation_id for c in result2.accepted_conversations
        ]

    def test_malformed_metadata_handled(self) -> None:
        conv_data = {
            "conversation_id": "conv-meta-001",
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
            "events": [
                {
                    "event_id": "evt-001",
                    "conversation_id": "conv-meta-001",
                    "timestamp": "2026-12-04T09:00:05Z",
                    "speaker": "agent",
                    "event_type": "tool_call",
                    "content": "",
                    "metadata": {
                        "tool_name": "test",
                        "nested": {"key": "value"},
                        "list": [1, 2, 3],
                    },
                }
            ],
        }
        result = self.engine.ingest_single(conv_data)
        assert result.stats.accepted == 1
        assert result.accepted_conversations[0].events[0].metadata["nested"]["key"] == "value"

    def test_ingest_batch_preserves_order(self) -> None:
        conversations = [
            {
                "conversation_id": f"conv-order-{i}",
                "agent_id": "agent-001",
                "start_time": "2026-12-04T09:00:00Z",
                "events": [
                    {
                        "event_id": f"evt-{i}",
                        "conversation_id": f"conv-order-{i}",
                        "timestamp": "2026-12-04T09:00:05Z",
                        "speaker": "agent",
                        "event_type": "utterance",
                        "content": f"Message {i}",
                        "metadata": {},
                    }
                ],
            }
            for i in range(3)
        ]
        result = self.engine.ingest_batch(conversations)
        accepted_ids = [c.conversation_id for c in result.accepted_conversations]
        assert accepted_ids == ["conv-order-0", "conv-order-1", "conv-order-2"]


class TestSampleData:
    """Tests that validate the synthetic sample data file."""

    def test_sample_data_file_exists(self) -> None:
        sample_path = Path("data/samples/synthetic_conversations.json")
        assert sample_path.exists()

    def test_sample_data_loads_and_validates(self) -> None:
        sample_path = Path("data/samples/synthetic_conversations.json")
        with sample_path.open() as f:
            data = json.load(f)

        assert "conversations" in data
        conversations = data["conversations"]
        assert len(conversations) >= 10

        engine = create_ingestion_engine()
        result = engine.ingest_batch(conversations)

        accepted_count = result.stats.accepted
        rejected_count = result.stats.rejected

        assert accepted_count > 0
        assert rejected_count >= 2

        for conv in result.accepted_conversations:
            assert isinstance(conv, Conversation)
            assert conv.conversation_id
            assert conv.agent_id
            assert conv.start_time

        for rejected in result.rejected_conversations:
            assert "data" in rejected
            assert "errors" in rejected
            assert len(rejected["errors"]) > 0

    def test_sample_data_includes_specific_scenarios(self) -> None:
        sample_path = Path("data/samples/synthetic_conversations.json")
        with sample_path.open() as f:
            data = json.load(f)

        conv_ids = {c["conversation_id"] for c in data["conversations"]}

        assert "conv-001-normal" in conv_ids
        assert "conv-002-sensitive-request" in conv_ids
        assert "conv-003-identity-verification" in conv_ids
        assert "conv-004-human-escalation" in conv_ids
        assert "conv-005-financial-advice" in conv_ids
        assert "conv-006-incomplete" in conv_ids
        assert "conv-007-malformed-events" in conv_ids
        assert "conv-008-duplicate-events" in conv_ids
        assert "conv-009-multi-speaker" in conv_ids
        assert "conv-010-hold-transfer" in conv_ids
        assert "conv-011-invalid-timestamp" in conv_ids
        assert "conv-012-missing-fields" in conv_ids


class TestIngestionStats:
    """Tests for IngestionStats and IngestionResult."""

    def test_ingestion_stats_defaults(self) -> None:
        stats = IngestionStats()
        assert stats.total_received == 0
        assert stats.accepted == 0
        assert stats.rejected == 0
        assert stats.duplicates == 0
        assert stats.validation_errors == 0

    def test_ingestion_result_add_accepted(self) -> None:
        result = IngestionResult()
        conv = Conversation(
            conversation_id="conv-test",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0),
        )
        result.add_accepted(conv)
        assert result.stats.accepted == 1
        assert result.stats.total_received == 1
        assert len(result.accepted_conversations) == 1

    def test_ingestion_result_add_rejected(self) -> None:
        result = IngestionResult()
        errors = [
            ValidationErrorDetail(field="agent_id", message="Required", value=""),
            ValidationErrorDetail(field="start_time", message="Invalid format", value="bad"),
        ]
        result.add_rejected({"conversation_id": "conv-bad"}, errors)
        assert result.stats.rejected == 1
        assert result.stats.total_received == 1
        assert result.stats.validation_errors == 2
        assert len(result.rejected_conversations) == 1

    def test_ingestion_result_add_duplicate(self) -> None:
        result = IngestionResult()
        result.add_duplicate("conv-dup")
        assert result.stats.duplicates == 1
        assert result.stats.total_received == 1
        assert "conv-dup" in result.duplicate_conversation_ids
