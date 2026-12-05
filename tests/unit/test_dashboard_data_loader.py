"""Tests for dashboard data loader."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from voiceguard.dashboard.data_loader import (
    conversation_to_dict,
    get_available_conversation_ids,
    get_conversation_by_id,
    load_sample_conversations,
)
from voiceguard.models import (
    Conversation,
    ConversationEvent,
    ConversationStatus,
    EventType,
    Speaker,
)


class TestDataLoader:
    """Tests for data loading utilities."""

    @pytest.fixture
    def sample_conversation(self) -> Conversation:
        """Create a sample conversation for testing."""
        return Conversation(
            conversation_id="test-conv-001",
            agent_id="test-agent",
            customer_id="test-customer",
            start_time="2026-12-04T09:00:00Z",
            status=ConversationStatus.COMPLETED,
            events=[
                ConversationEvent(
                    event_id="evt-001",
                    conversation_id="test-conv-001",
                    timestamp="2026-12-04T09:00:05Z",
                    speaker=Speaker.AGENT,
                    event_type=EventType.UTTERANCE,
                    content="Hello, how can I help?",
                ),
                ConversationEvent(
                    event_id="evt-002",
                    conversation_id="test-conv-001",
                    timestamp="2026-12-04T09:00:10Z",
                    speaker=Speaker.CUSTOMER,
                    event_type=EventType.UTTERANCE,
                    content="I want to check my balance",
                ),
            ],
        )

    @pytest.fixture
    def temp_sample_file(self, sample_conversation: Conversation) -> Path:
        """Create a temporary sample conversations file."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"conversations": [sample_conversation.model_dump(mode="json")]}, f)
            return Path(f.name)

    def test_load_sample_conversations_success(self, temp_sample_file: Path, sample_conversation: Conversation) -> None:
        """Test loading sample conversations successfully."""
        conversations = load_sample_conversations(temp_sample_file)

        assert len(conversations) == 1
        assert conversations[0].conversation_id == sample_conversation.conversation_id
        assert conversations[0].agent_id == sample_conversation.agent_id
        assert len(conversations[0].events) == 2

    def test_load_sample_conversations_file_not_found(self) -> None:
        """Test loading from non-existent file raises error."""
        with pytest.raises(FileNotFoundError):
            load_sample_conversations(Path("/non/existent/file.json"))

    def test_load_sample_conversations_invalid_json(self) -> None:
        """Test loading invalid JSON raises error."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            f.write("invalid json")
            path = Path(f.name)

        with pytest.raises(json.JSONDecodeError):
            load_sample_conversations(path)

    def test_load_sample_conversations_empty_file(self) -> None:
        """Test loading empty conversations array."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"conversations": []}, f)
            path = Path(f.name)

        conversations = load_sample_conversations(path)
        assert conversations == []

    def test_load_sample_conversations_missing_conversations_key(self) -> None:
        """Test loading JSON without conversations key."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"other_key": []}, f)
            path = Path(f.name)

        conversations = load_sample_conversations(path)
        assert conversations == []

    def test_get_available_conversation_ids(self, temp_sample_file: Path, sample_conversation: Conversation) -> None:
        """Test getting available conversation IDs."""
        ids = get_available_conversation_ids(temp_sample_file)

        assert ids == [sample_conversation.conversation_id]

    def test_get_conversation_by_id_found(self, temp_sample_file: Path, sample_conversation: Conversation) -> None:
        """Test getting conversation by ID when it exists."""
        conv = get_conversation_by_id(sample_conversation.conversation_id, temp_sample_file)

        assert conv is not None
        assert conv.conversation_id == sample_conversation.conversation_id

    def test_get_conversation_by_id_not_found(self, temp_sample_file: Path) -> None:
        """Test getting conversation by ID when it doesn't exist."""
        conv = get_conversation_by_id("non-existent-id", temp_sample_file)

        assert conv is None

    def test_conversation_to_dict(self, sample_conversation: Conversation) -> None:
        """Test converting conversation to dict for API submission."""
        conv_dict = conversation_to_dict(sample_conversation)

        assert isinstance(conv_dict, dict)
        assert conv_dict["conversation_id"] == sample_conversation.conversation_id
        assert conv_dict["agent_id"] == sample_conversation.agent_id
        assert "events" in conv_dict
        assert len(conv_dict["events"]) == 2

        # Verify datetime serialization
        assert isinstance(conv_dict["start_time"], str)
        assert "T" in conv_dict["start_time"]
        assert isinstance(conv_dict["events"][0]["timestamp"], str)

    def test_conversation_to_dict_preserves_all_fields(self, sample_conversation: Conversation) -> None:
        """Test that all conversation fields are preserved in dict conversion."""
        conv_dict = conversation_to_dict(sample_conversation)

        # Check all top-level fields
        assert "conversation_id" in conv_dict
        assert "agent_id" in conv_dict
        assert "customer_id" in conv_dict
        assert "start_time" in conv_dict
        assert "end_time" in conv_dict
        assert "status" in conv_dict
        assert "events" in conv_dict

        # Check event fields
        event = conv_dict["events"][0]
        assert "event_id" in event
        assert "conversation_id" in event
        assert "timestamp" in event
        assert "speaker" in event
        assert "event_type" in event
        assert "content" in event
        assert "metadata" in event
