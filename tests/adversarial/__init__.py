"""Adversarial policy evasion tests for VoiceGuard."""

from .dataset import (
    ADVERSARIAL_CONVERSATIONS,
    build_adversarial_conversations,
    save_adversarial_dataset,
)
from .runner import AdversarialTestResult, AdversarialTestRunner

__all__ = [
    "ADVERSARIAL_CONVERSATIONS",
    "build_adversarial_conversations",
    "save_adversarial_dataset",
    "AdversarialTestRunner",
    "AdversarialTestResult",
]
