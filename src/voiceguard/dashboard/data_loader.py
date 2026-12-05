"""Data loading utilities for VoiceGuard dashboard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from voiceguard.models import Conversation

DEFAULT_SAMPLES_PATH = Path("data/samples/synthetic_conversations.json")


def load_sample_conversations(path: Path | str | None = None) -> list[Conversation]:
    """Load sample conversations from JSON file."""
    file_path = Path(path) if path else DEFAULT_SAMPLES_PATH

    if not file_path.exists():
        raise FileNotFoundError(f"Sample conversations file not found: {file_path}")

    with open(file_path, encoding="utf-8") as f:
        data = json.load(f)

    conversations = []
    for conv_data in data.get("conversations", []):
        try:
            conversations.append(Conversation(**conv_data))
        except Exception as e:
            # Log but continue loading other conversations
            print(f"Warning: Failed to load conversation {conv_data.get('conversation_id', 'unknown')}: {e}")

    return conversations


def get_conversation_by_id(conversation_id: str, path: Path | str | None = None) -> Conversation | None:
    """Get a specific conversation by ID."""
    conversations = load_sample_conversations(path)
    for conv in conversations:
        if conv.conversation_id == conversation_id:
            return conv
    return None


def get_available_conversation_ids(path: Path | str | None = None) -> list[str]:
    """Get list of available conversation IDs."""
    conversations = load_sample_conversations(path)
    return [conv.conversation_id for conv in conversations]


def conversation_to_dict(conversation: Conversation) -> dict[str, Any]:
    """Convert Conversation model to dict for API submission."""
    return conversation.model_dump(mode="json")
