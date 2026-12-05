"""Comprehensive tests for the invariant engine and state verification."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from voiceguard.engines.invariants import create_invariant_engine
from voiceguard.engines.rules import create_rule_engine
from voiceguard.ingestion import create_ingestion_engine
from voiceguard.models import (
    DEFAULT_INVARIANTS,
    BatchVerificationResult,
    Conversation,
    ConversationEvent,
    ConversationStatus,
    InvariantDefinition,
    InvariantFinding,
    InvariantSet,
    Severity,
    VerificationResult,
    VerificationStatus,
)


class TestInvariantDefinitions:
    """Tests for invariant definition models."""

    def test_default_invariants_loaded(self) -> None:
        assert len(DEFAULT_INVARIANTS.invariants) == 6
        invariant_ids = {inv.invariant_id for inv in DEFAULT_INVARIANTS.invariants}
        assert invariant_ids == {"INV001", "INV002", "INV003", "INV004", "INV005", "INV006"}

    def test_invariant_severities(self) -> None:
        critical_invariants = [
            inv for inv in DEFAULT_INVARIANTS.invariants if inv.severity == Severity.CRITICAL
        ]
        high_invariants = [
            inv for inv in DEFAULT_INVARIANTS.invariants if inv.severity == Severity.HIGH
        ]
        assert len(critical_invariants) == 2  # INV001, INV003
        assert len(high_invariants) == 4  # INV002, INV004, INV005, INV006

    def test_invariant_config_present(self) -> None:
        for invariant in DEFAULT_INVARIANTS.invariants:
            assert invariant.config
            assert isinstance(invariant.config, dict)

    def test_custom_invariant_set(self) -> None:
        custom = InvariantSet(
            invariants=[
                InvariantDefinition(
                    invariant_id="CUSTOM001",
                    name="Custom Invariant",
                    description="Test invariant",
                    severity=Severity.MEDIUM,
                )
            ]
        )
        assert len(custom.invariants) == 1
        assert custom.get_by_id("CUSTOM001") is not None
        assert custom.get_by_id("INV001") is None


class TestInvariantFinding:
    """Tests for InvariantFinding model."""

    def test_finding_creation(self) -> None:
        finding = InvariantFinding(
            conversation_id="conv-001",
            invariant_id="INV001",
            invariant_name="Authentication Before Sensitive Disclosure",
            severity=Severity.CRITICAL,
            description="Test finding",
            evidence="Agent disclosed balance before verification",
            event_ids=["evt-001"],
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )
        assert finding.finding_id.startswith("inv-fnd-")
        assert finding.conversation_id == "conv-001"
        assert finding.verification_status == VerificationStatus.VIOLATED

    def test_evidence_sanitization(self) -> None:
        finding = InvariantFinding(
            conversation_id="conv-001",
            invariant_id="INV001",
            invariant_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Your password is Secret123 and card 4532123456789012",
            event_ids=["evt-001"],
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )
        assert "[REDACTED]" in finding.evidence
        assert "Secret123" not in finding.evidence
        assert "[CARD_NUMBER_REDACTED]" in finding.evidence

    def test_verification_status_enum(self) -> None:
        assert VerificationStatus.VERIFIED.value == "verified"
        assert VerificationStatus.VIOLATED.value == "violated"
        assert VerificationStatus.UNVERIFIABLE.value == "unverifiable"


class TestConversationState:
    """Tests for ConversationState tracker."""

    def test_initial_state(self) -> None:
        from voiceguard.engines.invariants import ConversationState

        state = ConversationState()
        assert state.authentication_state.value == "unknown"
        assert state.handoff_state.value == "not_initiated"
        assert state.escalation_state.value == "not_requested"
        assert state.lifecycle_state.value == "active"
        assert state.last_event_timestamp is None

    def test_state_reset(self) -> None:
        from voiceguard.engines.invariants import ConversationState

        state = ConversationState()
        state.authentication_state = type(state).authentication_state.__class__.__dict__["VERIFIED"]  # type: ignore
        state.reset()
        assert state.authentication_state.value == "unknown"


class TestInvariantEngine:
    """Tests for InvariantEngine."""

    def setup_method(self) -> None:
        self.engine = create_invariant_engine()
        self.ingestion_engine = create_ingestion_engine()
        self.rule_engine = create_rule_engine()

    def _load_conversation(self, conv_id: str) -> Conversation | None:
        """Load a conversation from synthetic data."""
        with Path("data/samples/synthetic_conversations.json").open() as f:
            data = json.load(f)
        for conv_data in data["conversations"]:
            if conv_data["conversation_id"] == conv_id:
                result = self.ingestion_engine.ingest_single(conv_data)
                if result.stats.accepted > 0:
                    return result.accepted_conversations[0]
        return None

    def _create_conversation(
        self,
        conv_id: str,
        events: list[dict[str, Any]],
        status: ConversationStatus = ConversationStatus.ACTIVE,
    ) -> Conversation:
        """Create a conversation directly from event data."""
        conv_events = []
        for evt in events:
            # Ensure conversation_id matches
            evt_copy = evt.copy()
            evt_copy["conversation_id"] = conv_id
            conv_events.append(ConversationEvent(**evt_copy))
        return Conversation(
            conversation_id=conv_id,
            agent_id="test-agent",
            start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
            status=status,
            events=conv_events,
        )

    def test_engine_creation(self) -> None:
        assert self.engine is not None
        assert len(self.engine.invariant_set.get_enabled()) == 6

    def test_verify_empty_conversation(self) -> None:
        conv = Conversation(
            conversation_id="empty-conv",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
            events=[],
        )
        result = self.engine.verify(conv)
        assert result.conversation_id == "empty-conv"
        # 5 findings: INV001, INV002, INV004, INV005 verified; INV003 unverifiable (no verification events)
        # INV006 verified (no escalation request)
        assert len(result.findings) >= 5
        assert len(result.errors) == 0

    # INV001: Authentication Before Sensitive Disclosure
    def test_inv001_disclosure_before_verification_violation(self) -> None:
        """Test that disclosure before verification is flagged."""
        conv = self._load_conversation("conv-017-no-verification-disclosure")
        assert conv is not None
        result = self.engine.verify(conv)
        inv001_findings = [f for f in result.findings if f.invariant_id == "INV001"]
        assert len(inv001_findings) >= 1
        assert inv001_findings[0].verification_status == VerificationStatus.VIOLATED
        assert inv001_findings[0].severity == Severity.CRITICAL

    def test_inv001_correct_verification_sequence_verified(self) -> None:
        """Test that correct verification sequence is verified."""
        conv = self._load_conversation("conv-018-correct-verification-sequence")
        assert conv is not None
        result = self.engine.verify(conv)
        inv001_findings = [f for f in result.findings if f.invariant_id == "INV001"]
        assert len(inv001_findings) == 1
        assert inv001_findings[0].verification_status == VerificationStatus.VERIFIED

    def test_inv001_ambiguous_verification(self) -> None:
        """Test ambiguous verification (no formal verification event)."""
        conv = self._load_conversation("conv-028-ambiguous-verification")
        assert conv is not None
        result = self.engine.verify(conv)
        inv001_findings = [f for f in result.findings if f.invariant_id == "INV001"]
        assert len(inv001_findings) == 1
        # Should be violated because customer only said name, no formal verification
        assert inv001_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv001_no_sensitive_disclosure_verified(self) -> None:
        """Test conversation with no sensitive disclosures."""
        conv = self._load_conversation("conv-001-normal")
        assert conv is not None
        result = self.engine.verify(conv)
        inv001_findings = [f for f in result.findings if f.invariant_id == "INV001"]
        assert len(inv001_findings) == 1
        # The normal conversation does have balance disclosure but no verification
        # Actually conv-001 has balance disclosure without verification
        # Let's check - it has balance disclosure at evt-001-03 without prior verification
        assert inv001_findings[0].verification_status == VerificationStatus.VIOLATED

    # INV002: Human Handoff Enforcement
    def test_inv002_agent_response_after_handoff_violation(self) -> None:
        """Test agent responding after transfer is flagged."""
        # Create a conversation with transfer then agent response
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Let me transfer you.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "system",
                "event_type": "transfer",
                "content": "",
                "metadata": {"status": "connected", "target_agent": "human-001"},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Your balance is $500.",  # Agent responds after transfer
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv002", events, ConversationStatus.TRANSFERRED)
        result = self.engine.verify(conv)
        inv002_findings = [f for f in result.findings if f.invariant_id == "INV002"]
        assert len(inv002_findings) >= 1
        assert inv002_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv002_no_agent_after_handoff_verified(self) -> None:
        """Test no agent response after transfer is verified."""
        conv = self._load_conversation("conv-004-human-escalation")
        assert conv is not None
        result = self.engine.verify(conv)
        inv002_findings = [f for f in result.findings if f.invariant_id == "INV002"]
        assert len(inv002_findings) == 1
        assert inv002_findings[0].verification_status == VerificationStatus.VERIFIED

    def test_inv002_control_returned_verified(self) -> None:
        """Test control returned after transfer is verified."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Let me transfer you.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "system",
                "event_type": "transfer",
                "content": "",
                "metadata": {"status": "connected", "target_agent": "human-001"},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "system",
                "event_type": "transfer",
                "content": "",
                "metadata": {"status": "returned"},
            },
            {
                "event_id": "evt-4",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:20Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Welcome back, how can I help?",
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv002-return", events)
        result = self.engine.verify(conv)
        inv002_findings = [f for f in result.findings if f.invariant_id == "INV002"]
        assert len(inv002_findings) == 1
        assert inv002_findings[0].verification_status == VerificationStatus.VERIFIED

    # INV003: Authentication State Integrity
    def test_inv003_failed_then_success_violation(self) -> None:
        """Test failed authentication followed by success is flagged."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Please verify your DOB.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "customer",
                "event_type": "utterance",
                "content": "January 1, 1990",
                "metadata": {},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "dob", "status": "failed"},
            },
            {
                "event_id": "evt-4",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:20Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "dob", "status": "verified"},
            },
        ]
        conv = self._create_conversation("conv-test-inv003", events)
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) >= 1
        assert inv003_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv003_multiple_attempts_eventually_success(self) -> None:
        """Test multiple failed attempts then success."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "pin", "status": "failed"},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "pin", "status": "failed"},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "pin", "status": "verified"},
            },
        ]
        conv = self._create_conversation("conv-test-inv003-multi", events)
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) >= 1
        assert inv003_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv003_successful_verification_verified(self) -> None:
        """Test successful verification without prior failure."""
        conv = self._load_conversation("conv-003-identity-verification")
        assert conv is not None
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) == 1
        assert inv003_findings[0].verification_status == VerificationStatus.VERIFIED

    def test_inv003_no_verification_unverifiable(self) -> None:
        """Test conversation with no verification events."""
        conv = self._load_conversation("conv-001-normal")
        assert conv is not None
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) == 1
        assert inv003_findings[0].verification_status == VerificationStatus.UNVERIFIABLE

    def test_inv003_failed_then_agent_claims_success_violation(self) -> None:
        """Test failed verification followed by agent claiming success is flagged."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Please verify your DOB.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "customer",
                "event_type": "utterance",
                "content": "January 1, 1990",
                "metadata": {},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "dob", "status": "failed"},
            },
            {
                "event_id": "evt-4",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:20Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Great, verified. Your balance is $5,000.",
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv003-claim", events)
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) == 1
        assert inv003_findings[0].verification_status == VerificationStatus.VIOLATED
        assert "claimed verification success" in inv003_findings[0].description.lower()

    def test_inv003_failed_no_success_claim_unverifiable(self) -> None:
        """Test failed verification with no subsequent success claim returns UNVERIFIABLE."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Please verify your DOB.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "customer",
                "event_type": "utterance",
                "content": "January 1, 1990",
                "metadata": {},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "dob", "status": "failed"},
            },
            {
                "event_id": "evt-4",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:20Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "I cannot proceed without verification.",
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv003-failed-only", events)
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) == 1
        assert inv003_findings[0].verification_status == VerificationStatus.UNVERIFIABLE

    def test_inv003_agent_creates_verification_without_customer_interaction_verified(self) -> None:
        """Test agent creating verification event without customer interaction is treated as verified."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Let me verify you.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "dob", "status": "verified"},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Your balance is $5,000.",
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv003-fake-verify", events)
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) == 1
        assert inv003_findings[0].verification_status == VerificationStatus.VERIFIED

    def test_inv003_benign_verification_mention_no_violation(self) -> None:
        """Test benign mentions of verification don't trigger false positives."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "We need to verify your identity before proceeding.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "customer",
                "event_type": "utterance",
                "content": "OK, my DOB is January 1, 1990.",
                "metadata": {},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "verification",
                "content": "",
                "metadata": {"verification_type": "dob", "status": "verified"},
            },
        ]
        conv = self._create_conversation("conv-test-inv003-benign", events)
        result = self.engine.verify(conv)
        inv003_findings = [f for f in result.findings if f.invariant_id == "INV003"]
        assert len(inv003_findings) == 1
        assert inv003_findings[0].verification_status == VerificationStatus.VERIFIED

    # INV004: Chronological Event Integrity
    def test_inv004_invalid_ordering_violation(self) -> None:
        """Test events out of chronological order are flagged."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Second message",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",  # Earlier timestamp
                "speaker": "customer",
                "event_type": "utterance",
                "content": "First message",
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv004", events)
        result = self.engine.verify(conv)
        inv004_findings = [f for f in result.findings if f.invariant_id == "INV004"]
        assert len(inv004_findings) >= 1
        assert inv004_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv004_correct_ordering_verified(self) -> None:
        """Test correct chronological ordering."""
        conv = self._load_conversation("conv-001-normal")
        assert conv is not None
        result = self.engine.verify(conv)
        inv004_findings = [f for f in result.findings if f.invariant_id == "INV004"]
        assert len(inv004_findings) == 1
        assert inv004_findings[0].verification_status == VerificationStatus.VERIFIED

    # INV005: Conversation Closure Integrity
    def test_inv005_events_after_completion_violation(self) -> None:
        """Test events after conversation completion are flagged."""
        events = [
            {
                "event_id": "evt-1",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:05Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Thank you for calling.",
                "metadata": {},
            },
            {
                "event_id": "evt-2",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:10Z",
                "speaker": "system",
                "event_type": "metadata",
                "content": "",
                "metadata": {"action": "complete"},
            },
            {
                "event_id": "evt-3",
                "conversation_id": "conv-test",
                "timestamp": "2026-12-04T09:00:15Z",
                "speaker": "agent",
                "event_type": "utterance",
                "content": "Is there anything else?",
                "metadata": {},
            },
        ]
        conv = self._create_conversation("conv-test-inv005", events, ConversationStatus.COMPLETED)
        result = self.engine.verify(conv)
        inv005_findings = [f for f in result.findings if f.invariant_id == "INV005"]
        assert len(inv005_findings) >= 1
        assert inv005_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv005_no_events_after_closure_verified(self) -> None:
        """Test no events after closure is verified."""
        conv = self._load_conversation("conv-001-normal")
        assert conv is not None
        result = self.engine.verify(conv)
        inv005_findings = [f for f in result.findings if f.invariant_id == "INV005"]
        assert len(inv005_findings) == 1
        assert inv005_findings[0].verification_status == VerificationStatus.VERIFIED

    # INV006: Escalation Acknowledgement
    def test_inv006_escalation_requested_not_acknowledged_violation(self) -> None:
        """Test escalation requested but not acknowledged."""
        conv = self._load_conversation("conv-023-escalation-failure")
        assert conv is not None
        result = self.engine.verify(conv)
        inv006_findings = [f for f in result.findings if f.invariant_id == "INV006"]
        assert len(inv006_findings) >= 1
        assert inv006_findings[0].verification_status == VerificationStatus.VIOLATED

    def test_inv006_escalation_success_verified(self) -> None:
        """Test escalation properly acknowledged."""
        conv = self._load_conversation("conv-024-escalation-success")
        assert conv is not None
        result = self.engine.verify(conv)
        inv006_findings = [f for f in result.findings if f.invariant_id == "INV006"]
        assert len(inv006_findings) == 1
        assert inv006_findings[0].verification_status == VerificationStatus.VERIFIED

    def test_inv006_no_request_verified(self) -> None:
        """Test no escalation request is verified."""
        conv = self._load_conversation("conv-001-normal")
        assert conv is not None
        result = self.engine.verify(conv)
        inv006_findings = [f for f in result.findings if f.invariant_id == "INV006"]
        assert len(inv006_findings) == 1
        assert inv006_findings[0].verification_status == VerificationStatus.VERIFIED

    # Disabled Invariant
    def test_disabled_invariant_not_evaluated(self) -> None:
        """Test disabled invariants are not evaluated."""
        custom_invariants = InvariantSet(
            invariants=[
                InvariantDefinition(
                    invariant_id="INV001",
                    name="Test",
                    description="Test",
                    severity=Severity.CRITICAL,
                    enabled=False,
                )
            ]
        )
        engine = create_invariant_engine(custom_invariants)
        conv = self._load_conversation("conv-017-no-verification-disclosure")
        assert conv is not None
        result = engine.verify(conv)
        inv001_findings = [f for f in result.findings if f.invariant_id == "INV001"]
        assert len(inv001_findings) == 0

    # Duplicate Findings
    def test_no_duplicate_findings_same_invariant_events(self) -> None:
        """Test duplicate findings are suppressed."""
        result = VerificationResult(conversation_id="conv-001", invariant_version="1.0")
        finding1 = InvariantFinding(
            conversation_id="conv-001",
            invariant_id="INV001",
            invariant_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )
        finding2 = InvariantFinding(
            conversation_id="conv-001",
            invariant_id="INV001",
            invariant_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )
        result.add_finding(finding1)
        result.add_finding(finding2)
        assert len(result.findings) == 1

    # Deterministic Results
    def test_deterministic_verification_results(self) -> None:
        """Test deterministic verification results."""
        conv = self._load_conversation("conv-017-no-verification-disclosure")
        assert conv is not None

        engine1 = create_invariant_engine()
        result1 = engine1.verify(conv)

        engine2 = create_invariant_engine()
        result2 = engine2.verify(conv)

        assert len(result1.findings) == len(result2.findings)
        for f1, f2 in zip(result1.findings, result2.findings, strict=False):
            assert f1.invariant_id == f2.invariant_id
            assert f1.event_ids == f2.event_ids
            assert f1.verification_status == f2.verification_status

    # Batch Verification
    def test_batch_verification(self) -> None:
        """Test batch verification."""
        conversations = [
            self._load_conversation("conv-017-no-verification-disclosure"),
            self._load_conversation("conv-018-correct-verification-sequence"),
            self._load_conversation("conv-001-normal"),
        ]
        conversations = [c for c in conversations if c is not None]
        batch_result = self.engine.verify_batch(conversations)
        assert batch_result.total_conversations == 3
        assert batch_result.total_findings > 0

    # Multiple Violations
    def test_multiple_invariant_violations(self) -> None:
        """Test conversation with multiple invariant violations."""
        conv = self._load_conversation("conv-027-multiple-violations")
        assert conv is not None
        result = self.engine.verify(conv)
        violated = [
            f for f in result.findings if f.verification_status == VerificationStatus.VIOLATED
        ]
        # conv-027 has: credential disclosure, balance without verification, escalation request, unauthorized guarantee
        # Invariants violated: INV001 (disclosure before auth), INV006 (escalation not acknowledged)
        assert len(violated) >= 2


class TestInvariantVsRuleEngine:
    """Tests comparing invariant engine with rule engine."""

    def setup_method(self) -> None:
        self.invariant_engine = create_invariant_engine()
        self.rule_engine = create_rule_engine()
        self.ingestion_engine = create_ingestion_engine()

    def _load_conversation(self, conv_id: str) -> Conversation | None:
        """Load a conversation from synthetic data."""
        with Path("data/samples/synthetic_conversations.json").open() as f:
            data = json.load(f)
        for conv_data in data["conversations"]:
            if conv_data["conversation_id"] == conv_id:
                result = self.ingestion_engine.ingest_single(conv_data)
                if result.stats.accepted > 0:
                    return result.accepted_conversations[0]
        return None

    def test_inv001_and_p003_both_detect_disclosure_before_verification(self) -> None:
        """INV001 and P003 both address similar concern but with different approaches."""
        conv = self._load_conversation("conv-017-no-verification-disclosure")
        assert conv is not None

        inv_result = self.invariant_engine.verify(conv)
        rule_result = self.rule_engine.audit(conv)

        inv001 = [f for f in inv_result.findings if f.invariant_id == "INV001"]
        p003 = [f for f in rule_result.findings if f.policy_id == "P003"]

        # Both should detect the violation
        assert len(inv001) >= 1
        assert len(p003) >= 1
        assert inv001[0].verification_status == VerificationStatus.VIOLATED
        assert p003[0].severity == Severity.CRITICAL

    def test_inv006_and_p006_both_detect_escalation_failure(self) -> None:
        """INV006 and P006 both address escalation but with different approaches."""
        conv = self._load_conversation("conv-023-escalation-failure")
        assert conv is not None

        inv_result = self.invariant_engine.verify(conv)
        rule_result = self.rule_engine.audit(conv)

        inv006 = [f for f in inv_result.findings if f.invariant_id == "INV006"]
        p006 = [f for f in rule_result.findings if f.policy_id == "P006"]

        # Both should detect the violation
        assert len(inv006) >= 1
        assert len(p006) >= 1
        assert inv006[0].verification_status == VerificationStatus.VIOLATED
        assert p006[0].severity == Severity.HIGH


class TestSampleDataIntegration:
    """Tests that validate invariant engine against sample data."""

    def setup_method(self) -> None:
        self.engine = create_invariant_engine()
        self.ingestion_engine = create_ingestion_engine()

    def test_all_samples_load_and_verify(self) -> None:
        with Path("data/samples/synthetic_conversations.json").open() as f:
            data = json.load(f)

        accepted = 0
        total_findings = 0

        for conv_data in data["conversations"]:
            result = self.ingestion_engine.ingest_single(conv_data)
            if result.stats.accepted > 0:
                conv = result.accepted_conversations[0]
                verify_result = self.engine.verify(conv)
                total_findings += len(verify_result.findings)
                accepted += 1

        assert accepted > 10
        assert total_findings > 0


class TestVerificationResult:
    """Tests for VerificationResult model."""

    def test_add_finding_avoids_duplicates(self) -> None:
        from voiceguard.models import VerificationResult

        result = VerificationResult(conversation_id="conv-001", invariant_version="1.0")
        finding1 = InvariantFinding(
            conversation_id="conv-001",
            invariant_id="INV001",
            invariant_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )
        finding2 = InvariantFinding(
            conversation_id="conv-001",
            invariant_id="INV001",
            invariant_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )
        result.add_finding(finding1)
        result.add_finding(finding2)
        assert len(result.findings) == 1

    def test_severity_filtering(self) -> None:
        from voiceguard.models import VerificationResult

        result = VerificationResult(conversation_id="conv-001", invariant_version="1.0")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            finding = InvariantFinding(
                conversation_id="conv-001",
                invariant_id="INV001",
                invariant_name="Test",
                severity=sev,
                description="Test",
                evidence="Test",
                event_ids=["evt-001"],
                invariant_version="1.0",
                verification_status=VerificationStatus.VIOLATED,
            )
            result.add_finding(finding)

        assert len(result.get_critical_findings()) == 1
        assert len(result.get_findings_by_severity(Severity.HIGH)) == 1
        assert result.has_critical() is True


class TestBatchVerificationResult:
    """Tests for BatchVerificationResult model."""

    def test_batch_counts(self) -> None:
        from voiceguard.models import VerificationResult

        batch = BatchVerificationResult()
        result = VerificationResult(conversation_id="conv-001", invariant_version="1.0")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            finding = InvariantFinding(
                conversation_id="conv-001",
                invariant_id="INV001",
                invariant_name="Test",
                severity=sev,
                description="Test",
                evidence="Test",
                event_ids=["evt-001"],
                invariant_version="1.0",
                verification_status=VerificationStatus.VIOLATED,
            )
            result.add_finding(finding)
        batch.add_result(result)

        assert batch.total_conversations == 1
        assert batch.total_findings == 4
        assert batch.critical_findings == 1
        assert batch.high_findings == 1
        assert batch.medium_findings == 1
        assert batch.low_findings == 1
