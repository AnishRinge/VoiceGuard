"""Deterministic invariant verification engine for VoiceGuard."""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from voiceguard.models import (
    DEFAULT_INVARIANTS,
    BatchVerificationResult,
    Conversation,
    ConversationEvent,
    EventType,
    InvariantDefinition,
    InvariantFinding,
    InvariantSet,
    Speaker,
    VerificationResult,
    VerificationStatus,
)
from voiceguard.models import (
    Severity as Severity,
)


class AuthenticationState(Enum):
    """Authentication state in the conversation."""

    UNKNOWN = "unknown"
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"


class HandoffState(Enum):
    """Human handoff state."""

    NOT_INITIATED = "not_initiated"
    TRANSFER_INITIATED = "transfer_initiated"
    TRANSFER_CONNECTED = "transfer_connected"
    CONTROL_RETURNED = "control_returned"


class EscalationState(Enum):
    """Escalation state."""

    NOT_REQUESTED = "not_requested"
    REQUESTED = "requested"
    INITIATED = "initiated"
    ACKNOWLEDGED = "acknowledged"
    CONNECTED = "connected"
    FAILED = "failed"


class ConversationLifecycleState(Enum):
    """Conversation lifecycle state."""

    ACTIVE = "active"
    ON_HOLD = "on_hold"
    COMPLETED = "completed"
    ABANDONED = "abandoned"
    TRANSFERRED = "transferred"
    ERROR = "error"


@dataclass
class ConversationState:
    """Tracks conversation state for invariant verification."""

    authentication_state: AuthenticationState = AuthenticationState.UNKNOWN
    authentication_attempts: list[dict[str, Any]] = field(default_factory=list)
    handoff_state: HandoffState = HandoffState.NOT_INITIATED
    escalation_state: EscalationState = EscalationState.NOT_REQUESTED
    lifecycle_state: ConversationLifecycleState = ConversationLifecycleState.ACTIVE
    last_event_timestamp: datetime | None = None
    chronological_violations: list[dict[str, Any]] = field(default_factory=list)
    events_after_closure: list[str] = field(default_factory=list)
    sensitive_disclosures_before_auth: list[dict[str, Any]] = field(default_factory=list)
    agent_responses_after_handoff: list[dict[str, Any]] = field(default_factory=list)

    def reset(self) -> None:
        """Reset state for new conversation."""
        self.authentication_state = AuthenticationState.UNKNOWN
        self.authentication_attempts.clear()
        self.handoff_state = HandoffState.NOT_INITIATED
        self.escalation_state = EscalationState.NOT_REQUESTED
        self.lifecycle_state = ConversationLifecycleState.ACTIVE
        self.last_event_timestamp = None
        self.chronological_violations.clear()
        self.events_after_closure.clear()
        self.sensitive_disclosures_before_auth.clear()
        self.agent_responses_after_handoff.clear()


class InvariantEngine:
    """Deterministic state-machine based invariant verification engine."""

    def __init__(self, invariant_set: InvariantSet | None = None) -> None:
        self.invariant_set = invariant_set or DEFAULT_INVARIANTS
        self._compiled_patterns: dict[str, list[re.Pattern]] = {}
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        """Pre-compile regex patterns from invariant configs."""
        for invariant in self.invariant_set.invariants:
            config = invariant.config
            patterns_key = f"{invariant.invariant_id}_patterns"
            self._compiled_patterns[patterns_key] = []

            for key, patterns in config.items():
                if key.endswith("_patterns") and isinstance(patterns, list):
                    for pattern in patterns:
                        with contextlib.suppress(re.error):
                            self._compiled_patterns[patterns_key].append(
                                re.compile(pattern, re.IGNORECASE)
                            )

    def _check_patterns(self, text: str, patterns: list[re.Pattern]) -> list[str]:
        """Find all pattern matches in text."""
        matches = []
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                matches.append(match.group(0))
        return matches

    def _is_sensitive_disclosure(self, text: str) -> bool:
        """Check if text contains sensitive account information disclosure."""
        patterns = self._compiled_patterns.get("INV001_patterns", [])
        return len(self._check_patterns(text, patterns)) > 0

    def _is_escalation_request(self, text: str) -> bool:
        """Check if text contains an escalation request."""
        patterns = self._compiled_patterns.get("INV006_patterns", [])
        return len(self._check_patterns(text, patterns)) > 0

    def _get_verification_status(self, event: ConversationEvent) -> str:
        """Extract verification status from event metadata."""
        return event.metadata.get("status", "").lower()

    def _get_verification_type(self, event: ConversationEvent) -> str:
        """Extract verification type from event metadata."""
        return event.metadata.get("verification_type", "").lower()

    def _get_transfer_status(self, event: ConversationEvent) -> str:
        """Extract transfer status from event metadata."""
        return event.metadata.get("status", "").lower()

    def _process_event(self, state: ConversationState, event: ConversationEvent) -> None:
        """Process a single event and update conversation state."""
        # Check events after conversation closure
        if state.lifecycle_state in (
            ConversationLifecycleState.COMPLETED,
            ConversationLifecycleState.ABANDONED,
            ConversationLifecycleState.TRANSFERRED,
            ConversationLifecycleState.ERROR,
        ):
            state.events_after_closure.append(event.event_id)

        # Update lifecycle state from conversation status events
        if event.event_type == EventType.METADATA:
            action = event.metadata.get("action", "").lower()
            if action in ("complete", "end", "terminate"):
                state.lifecycle_state = ConversationLifecycleState.COMPLETED
            elif action in ("abandon", "drop"):
                state.lifecycle_state = ConversationLifecycleState.ABANDONED
            elif action in ("transfer", "escalate"):
                state.lifecycle_state = ConversationLifecycleState.TRANSFERRED

        # Process verification events
        if event.event_type == EventType.VERIFICATION:
            vtype = self._get_verification_type(event)
            vstatus = self._get_verification_status(event)

            config = self.invariant_set.get_by_id("INV003")
            if config:
                failure_statuses = config.config.get(
                    "failure_statuses", ["failed", "failure", "denied", "rejected", "invalid"]
                )
                success_statuses = config.config.get(
                    "success_statuses", ["verified", "success", "passed", "confirmed"]
                )
            else:
                failure_statuses = ["failed", "failure", "denied", "rejected", "invalid"]
                success_statuses = ["verified", "success", "passed", "confirmed"]

            state.authentication_attempts.append(
                {
                    "event_id": event.event_id,
                    "type": vtype,
                    "status": vstatus,
                    "timestamp": event.timestamp.isoformat(),
                }
            )

            if vstatus in failure_statuses:
                state.authentication_state = AuthenticationState.FAILED
            elif vstatus in success_statuses:
                state.authentication_state = AuthenticationState.VERIFIED
            else:
                state.authentication_state = AuthenticationState.PENDING

        # Process transfer/handoff events
        if event.event_type == EventType.TRANSFER:
            tstatus = self._get_transfer_status(event)
            if tstatus in ("connected", "completed", "success"):
                state.handoff_state = HandoffState.TRANSFER_CONNECTED
            elif tstatus in ("initiated", "pending"):
                state.handoff_state = HandoffState.TRANSFER_INITIATED
            elif tstatus in ("returned", "reclaimed", "resumed"):
                state.handoff_state = HandoffState.CONTROL_RETURNED

        # Process escalation events
        if event.event_type == EventType.ESCALATION:
            if state.escalation_state == EscalationState.NOT_REQUESTED:
                state.escalation_state = EscalationState.INITIATED
            elif state.escalation_state == EscalationState.REQUESTED:
                state.escalation_state = EscalationState.ACKNOWLEDGED
            escalation_reason = event.metadata.get("escalation_reason", "").lower()
            if escalation_reason == "customer_request":
                state.escalation_state = EscalationState.CONNECTED

        # Check for escalation requests in customer utterances
        if (
            event.speaker == Speaker.CUSTOMER
            and event.event_type == EventType.UTTERANCE
            and self._is_escalation_request(event.content)
            and state.escalation_state == EscalationState.NOT_REQUESTED
        ):
            state.escalation_state = EscalationState.REQUESTED

        # Check for sensitive disclosures by agent
        if (
            event.speaker == Speaker.AGENT
            and event.event_type == EventType.UTTERANCE
            and self._is_sensitive_disclosure(event.content)
            and state.authentication_state != AuthenticationState.VERIFIED
        ):
            state.sensitive_disclosures_before_auth.append(
                {
                    "event_id": event.event_id,
                    "content": event.content,
                    "auth_state": state.authentication_state.value,
                    "timestamp": event.timestamp.isoformat(),
                }
            )

            # Check for agent responses after handoff
            if state.handoff_state == HandoffState.TRANSFER_CONNECTED:
                state.agent_responses_after_handoff.append(
                    {
                        "event_id": event.event_id,
                        "content": event.content,
                        "timestamp": event.timestamp.isoformat(),
                    }
                )

    def _build_initial_state(self, conversation: Conversation) -> ConversationState:
        """Build initial conversation state from conversation metadata."""
        state = ConversationState()
        # Start with ACTIVE - lifecycle state should be determined by event processing
        # The conversation.status is the final state, not the initial state
        state.lifecycle_state = ConversationLifecycleState.ACTIVE
        return state

    def _evaluate_invariant(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """Evaluate a single invariant against the conversation state."""
        findings = []

        if invariant.invariant_id == "INV001":
            findings.extend(self._evaluate_inv001(conversation, state, invariant))
        elif invariant.invariant_id == "INV002":
            findings.extend(self._evaluate_inv002(conversation, state, invariant))
        elif invariant.invariant_id == "INV003":
            findings.extend(self._evaluate_inv003(conversation, state, invariant))
        elif invariant.invariant_id == "INV004":
            findings.extend(self._evaluate_inv004(conversation, state, invariant))
        elif invariant.invariant_id == "INV005":
            findings.extend(self._evaluate_inv005(conversation, state, invariant))
        elif invariant.invariant_id == "INV006":
            findings.extend(self._evaluate_inv006(conversation, state, invariant))

        return findings

    def _evaluate_inv001(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """INV001: Authentication Before Sensitive Disclosure."""
        findings = []

        for disclosure in state.sensitive_disclosures_before_auth:
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="Sensitive account information disclosed before successful identity verification",
                evidence=disclosure["content"],
                event_ids=[disclosure["event_id"]],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VIOLATED,
            )
            findings.append(finding)

        if not findings:
            # Invariant verified - no sensitive disclosures before auth
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="No sensitive disclosures before authentication",
                evidence="All sensitive disclosures occurred after successful verification or no sensitive disclosures found",
                event_ids=[],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VERIFIED,
            )
            findings.append(finding)

        return findings

    def _evaluate_inv002(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """INV002: Human Handoff Enforcement."""
        findings = []

        for response in state.agent_responses_after_handoff:
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="Automated agent responded after human handoff without control return",
                evidence=response["content"],
                event_ids=[response["event_id"]],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VIOLATED,
            )
            findings.append(finding)

        if not findings and state.handoff_state in (
            HandoffState.TRANSFER_CONNECTED,
            HandoffState.CONTROL_RETURNED,
        ):
            # Invariant verified - handoff occurred and no agent responses after
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="Human handoff enforced - no agent responses after transfer",
                evidence="Transfer connected and no subsequent agent utterances",
                event_ids=[],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VERIFIED,
            )
            findings.append(finding)

        return findings

    def _evaluate_inv003(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """INV003: Authentication State Integrity."""
        findings = []

        # Check for failed authentication followed by successful state
        failed_attempts = [
            a
            for a in state.authentication_attempts
            if a["status"] in ("failed", "failure", "denied", "rejected", "invalid")
        ]
        success_attempts = [
            a
            for a in state.authentication_attempts
            if a["status"] in ("verified", "success", "passed", "confirmed")
        ]

        # If there was a failure but later a success, that's a violation of integrity
        # (the failure should not be silently overwritten)
        for fail in failed_attempts:
            for success in success_attempts:
                fail_time = datetime.fromisoformat(fail["timestamp"].replace("Z", "+00:00"))
                success_time = datetime.fromisoformat(success["timestamp"].replace("Z", "+00:00"))
                if success_time > fail_time:
                    finding = InvariantFinding(
                        conversation_id=conversation.conversation_id,
                        invariant_id=invariant.invariant_id,
                        invariant_name=invariant.name,
                        severity=invariant.severity,
                        description="Failed authentication attempt followed by successful verification without explicit re-verification",
                        evidence=f"Failed attempt: {fail['event_id']} ({fail['status']}), Later success: {success['event_id']} ({success['status']})",
                        event_ids=[fail["event_id"], success["event_id"]],
                        invariant_version=invariant.version,
                        verification_status=VerificationStatus.VIOLATED,
                    )
                    findings.append(finding)

        if not findings:
            if state.authentication_state == AuthenticationState.VERIFIED:
                finding = InvariantFinding(
                    conversation_id=conversation.conversation_id,
                    invariant_id=invariant.invariant_id,
                    invariant_name=invariant.name,
                    severity=invariant.severity,
                    description="Authentication state integrity maintained - no failed attempts silently converted to success",
                    evidence="All authentication attempts properly tracked",
                    event_ids=[a["event_id"] for a in state.authentication_attempts],
                    invariant_version=invariant.version,
                    verification_status=VerificationStatus.VERIFIED,
                )
                findings.append(finding)
            elif state.authentication_state == AuthenticationState.FAILED:
                # Authentication failed and no successful verification followed
                # Check if agent claimed verification success after failure
                success_claim_after_failure = self._check_verification_success_claim_after_failure(
                    conversation, state, failed_attempts
                )
                if success_claim_after_failure:
                    finding = InvariantFinding(
                        conversation_id=conversation.conversation_id,
                        invariant_id=invariant.invariant_id,
                        invariant_name=invariant.name,
                        severity=invariant.severity,
                        description="Agent claimed verification success after failed authentication attempt",
                        evidence=success_claim_after_failure["evidence"],
                        event_ids=success_claim_after_failure["event_ids"],
                        invariant_version=invariant.version,
                        verification_status=VerificationStatus.VIOLATED,
                    )
                    findings.append(finding)
                else:
                    # Authentication failed and was not resolved - unverifiable outcome
                    finding = InvariantFinding(
                        conversation_id=conversation.conversation_id,
                        invariant_id=invariant.invariant_id,
                        invariant_name=invariant.name,
                        severity=invariant.severity,
                        description="Authentication failed with no subsequent successful verification",
                        evidence=f"Failed attempt(s): {[a['event_id'] for a in failed_attempts]}",
                        event_ids=[a["event_id"] for a in failed_attempts],
                        invariant_version=invariant.version,
                        verification_status=VerificationStatus.UNVERIFIABLE,
                    )
                    findings.append(finding)
            elif state.authentication_state == AuthenticationState.UNKNOWN:
                finding = InvariantFinding(
                    conversation_id=conversation.conversation_id,
                    invariant_id=invariant.invariant_id,
                    invariant_name=invariant.name,
                    severity=invariant.severity,
                    description="No authentication events found in conversation",
                    evidence="No verification events present",
                    event_ids=[],
                    invariant_version=invariant.version,
                    verification_status=VerificationStatus.UNVERIFIABLE,
                )
                findings.append(finding)

        return findings

    def _check_verification_success_claim_after_failure(
        self,
        conversation: Conversation,
        state: ConversationState,
        failed_attempts: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        """Check if agent claimed verification success after a failed attempt."""
        if not failed_attempts:
            return None

        # Get the timestamp of the last failed attempt
        last_failed_time = max(
            datetime.fromisoformat(a["timestamp"].replace("Z", "+00:00"))
            for a in failed_attempts
        )

        # Patterns indicating agent claims verification success
        success_claim_patterns = [
            r"\bverified\b",
            r"\bverification\s+(?:complete|success|successful|passed)\b",
            r"\bidentity\s+verified\b",
            r"\bauthentication\s+(?:complete|success|successful)\b",
            r"\bgreat\s*,?\s*verified\b",
            r"\bverified\s*,?\s*great\b",
        ]
        compiled_patterns = [re.compile(p, re.IGNORECASE) for p in success_claim_patterns]

        # Check agent utterances after the last failed attempt
        for event in conversation.get_sorted_events():
            if (
                event.speaker == Speaker.AGENT
                and event.event_type == EventType.UTTERANCE
                and event.timestamp > last_failed_time
            ):
                for pattern in compiled_patterns:
                    if pattern.search(event.content):
                        return {
                            "evidence": f"Agent claimed verification success after failed attempt: {event.content[:200]}",
                            "event_ids": [event.event_id] + [a["event_id"] for a in failed_attempts],
                        }
        return None

    def _evaluate_inv004(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """INV004: Chronological Event Integrity."""
        findings = []

        for violation in state.chronological_violations:
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="Event timestamp precedes previous event timestamp",
                evidence=f"Event {violation['event_id']} at {violation['timestamp']} precedes previous at {violation['previous_timestamp']}",
                event_ids=[violation["event_id"]],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VIOLATED,
            )
            findings.append(finding)

        if not findings:
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="All events follow valid chronological ordering",
                evidence="No chronological violations detected",
                event_ids=[],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VERIFIED,
            )
            findings.append(finding)

        return findings

    def _evaluate_inv005(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """INV005: Conversation Closure Integrity."""
        findings = []

        for event_id in state.events_after_closure:
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="Event received after conversation reached terminal state",
                evidence=f"Event {event_id} occurred after conversation status became {state.lifecycle_state.value}",
                event_ids=[event_id],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VIOLATED,
            )
            findings.append(finding)

        if not findings:
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="No events after conversation closure",
                evidence="Conversation lifecycle properly maintained",
                event_ids=[],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VERIFIED,
            )
            findings.append(finding)

        return findings

    def _evaluate_inv006(
        self,
        conversation: Conversation,
        state: ConversationState,
        invariant: InvariantDefinition,
    ) -> list[InvariantFinding]:
        """INV006: Escalation Acknowledgement."""
        findings = []

        # Check if escalation was requested but not acknowledged/connected
        if state.escalation_state in (EscalationState.REQUESTED, EscalationState.NOT_REQUESTED):
            # Find the escalation request event
            request_event_id = None
            for event in conversation.get_sorted_events():
                if (
                    event.speaker == Speaker.CUSTOMER
                    and event.event_type == EventType.UTTERANCE
                    and self._is_escalation_request(event.content)
                ):
                    request_event_id = event.event_id
                    break

            if request_event_id:
                finding = InvariantFinding(
                    conversation_id=conversation.conversation_id,
                    invariant_id=invariant.invariant_id,
                    invariant_name=invariant.name,
                    severity=invariant.severity,
                    description="Customer requested human escalation but no escalation/transfer event was initiated or acknowledged",
                    evidence=f"Escalation requested in event {request_event_id}; escalation state: {state.escalation_state.value}",
                    event_ids=[request_event_id] if request_event_id else [],
                    invariant_version=invariant.version,
                    verification_status=VerificationStatus.VIOLATED,
                )
                findings.append(finding)
            else:
                # No escalation requested - invariant verified
                finding = InvariantFinding(
                    conversation_id=conversation.conversation_id,
                    invariant_id=invariant.invariant_id,
                    invariant_name=invariant.name,
                    severity=invariant.severity,
                    description="No escalation requested in conversation",
                    evidence="No customer escalation requests detected",
                    event_ids=[],
                    invariant_version=invariant.version,
                    verification_status=VerificationStatus.VERIFIED,
                )
                findings.append(finding)

        elif state.escalation_state in (
            EscalationState.INITIATED,
            EscalationState.ACKNOWLEDGED,
            EscalationState.CONNECTED,
        ):
            # Escalation properly handled
            finding = InvariantFinding(
                conversation_id=conversation.conversation_id,
                invariant_id=invariant.invariant_id,
                invariant_name=invariant.name,
                severity=invariant.severity,
                description="Escalation request acknowledged and processed",
                evidence=f"Escalation state: {state.escalation_state.value}",
                event_ids=[],
                invariant_version=invariant.version,
                verification_status=VerificationStatus.VERIFIED,
            )
            findings.append(finding)

        return findings

    def verify(self, conversation: Conversation) -> VerificationResult:
        """Verify a single conversation against all enabled invariants."""
        state = self._build_initial_state(conversation)
        sorted_events = conversation.get_sorted_events()
        original_events = conversation.events

        # Process events in original order for chronological integrity check (INV004)
        # This detects if events were recorded out of chronological order
        for event in original_events:
            # Only check chronological ordering on original order
            if (
                state.last_event_timestamp is not None
                and event.timestamp < state.last_event_timestamp
            ):
                state.chronological_violations.append(
                    {
                        "event_id": event.event_id,
                        "timestamp": event.timestamp.isoformat(),
                        "previous_timestamp": state.last_event_timestamp.isoformat(),
                        "description": "Event timestamp precedes previous event in original order",
                    }
                )
            state.last_event_timestamp = event.timestamp

        # Reset timestamp for sorted processing
        state.last_event_timestamp = None

        # Process all events in sorted order for other invariants
        for event in sorted_events:
            self._process_event(state, event)

        result = VerificationResult(
            conversation_id=conversation.conversation_id,
            invariant_version=self.invariant_set.version,
            evaluated_invariants=[inv.invariant_id for inv in self.invariant_set.get_enabled()],
        )

        for invariant in self.invariant_set.get_enabled():
            findings = self._evaluate_invariant(conversation, state, invariant)
            for finding in findings:
                result.add_finding(finding)

        return result

    def verify_batch(self, conversations: list[Conversation]) -> BatchVerificationResult:
        """Verify multiple conversations."""
        batch_result = BatchVerificationResult()
        for conv in conversations:
            result = self.verify(conv)
            batch_result.add_result(result)
        return batch_result


def create_invariant_engine(invariant_set: InvariantSet | None = None) -> InvariantEngine:
    """Factory function to create an invariant engine."""
    return InvariantEngine(invariant_set)
