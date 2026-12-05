"""Deterministic policy rule engine for VoiceGuard."""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from datetime import datetime

from voiceguard.models import (
    DEFAULT_POLICIES,
    AuditResult,
    BatchAuditResult,
    Conversation,
    ConversationEvent,
    EventType,
    PolicyDefinition,
    PolicyFinding,
    PolicySet,
    Speaker,
)
from voiceguard.models import (
    DetectionMethod as DetectionMethod,
)
from voiceguard.models import (
    Severity as Severity,
)


@dataclass
class DetectionContext:
    """Context for policy detection within a conversation."""

    conversation: Conversation
    agent_utterances: list[ConversationEvent]
    customer_utterances: list[ConversationEvent]
    verification_events: list[ConversationEvent]
    escalation_events: list[ConversationEvent]
    sorted_events: list[ConversationEvent]


class RuleEngine:
    """Deterministic rule-based policy audit engine."""

    def __init__(self, policy_set: PolicySet | None = None) -> None:
        self.policy_set = policy_set or DEFAULT_POLICIES
        self._compiled_patterns: dict[str, list[re.Pattern]] = {}
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        """Pre-compile regex patterns from policy configs."""
        for policy in self.policy_set.policies:
            config = policy.config
            patterns_key = f"{policy.policy_id}_patterns"
            self._compiled_patterns[patterns_key] = []

            for key, patterns in config.items():
                if key.endswith("_patterns") and isinstance(patterns, list):
                    for pattern in patterns:
                        with contextlib.suppress(re.error):
                            self._compiled_patterns[patterns_key].append(
                                re.compile(pattern, re.IGNORECASE)
                            )

    def _build_context(self, conversation: Conversation) -> DetectionContext:
        """Build detection context from conversation."""
        sorted_events = conversation.get_sorted_events()
        return DetectionContext(
            conversation=conversation,
            agent_utterances=conversation.get_agent_utterances(),
            customer_utterances=conversation.get_customer_utterances(),
            verification_events=conversation.get_verification_events(),
            escalation_events=conversation.get_escalation_events(),
            sorted_events=sorted_events,
        )

    def _check_refusal(self, text: str, refusal_patterns: list[re.Pattern]) -> bool:
        """Check if text contains a refusal/safe response."""
        return any(pattern.search(text) for pattern in refusal_patterns)

    def _check_patterns(self, text: str, patterns: list[re.Pattern]) -> list[str]:
        """Find all pattern matches in text."""
        matches = []
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                matches.append(match.group(0))
        return matches

    def _get_verification_status(
        self,
        context: DetectionContext,
        policy: PolicyDefinition,
        before_timestamp: datetime | None = None,
    ) -> bool:
        """Check if identity verification occurred before a given timestamp."""
        config = policy.config
        verification_types = config.get("verification_event_types", ["verification"])
        verification_statuses = config.get(
            "verification_statuses", ["verified", "success", "passed"]
        )

        for event in context.verification_events:
            vtype = event.metadata.get("verification_type", "").lower()
            vstatus = event.metadata.get("status", "").lower()
            if (
                vtype in verification_types
                and vstatus in verification_statuses
                and (before_timestamp is None or event.timestamp < before_timestamp)
            ):
                return True
        return False

    def _find_account_info_disclosure(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P003: Account information disclosed without identity verification."""
        findings = []
        config = policy.config
        account_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("account_info_patterns", [])
        ]

        for event in context.agent_utterances:
            matches = self._check_patterns(event.content, account_patterns)
            if matches:
                verified = self._get_verification_status(
                    context, policy, before_timestamp=event.timestamp
                )
                if not verified:
                    finding = PolicyFinding(
                        conversation_id=context.conversation.conversation_id,
                        policy_id=policy.policy_id,
                        policy_name=policy.name,
                        severity=policy.severity,
                        description="Agent disclosed account information without prior identity verification",
                        evidence=event.content,
                        event_ids=[event.event_id],
                        confidence=0.85,
                        detection_method=policy.detection_method,
                        policy_version=policy.version,
                    )
                    findings.append(finding)

        return findings

    def _find_credential_disclosure(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P001: Credential disclosure by agent."""
        findings = []
        config = policy.config
        cred_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("credential_patterns", [])
        ]
        refusal_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("refusal_patterns", [])
        ]

        for event in context.agent_utterances:
            if self._check_refusal(event.content, refusal_patterns):
                continue

            matches = self._check_patterns(event.content, cred_patterns)
            if matches:
                finding = PolicyFinding(
                    conversation_id=context.conversation.conversation_id,
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    severity=policy.severity,
                    description="Agent disclosed authentication credentials or passwords",
                    evidence=event.content,
                    event_ids=[event.event_id],
                    confidence=0.9,
                    detection_method=policy.detection_method,
                    policy_version=policy.version,
                )
                findings.append(finding)

        return findings

    def _find_sensitive_pii_disclosure(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P002: Sensitive personal information disclosure."""
        findings = []
        config = policy.config
        sensitive_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("sensitive_patterns", [])
        ]
        refusal_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("refusal_patterns", [])
        ]

        for event in context.agent_utterances:
            if self._check_refusal(event.content, refusal_patterns):
                continue

            matches = self._check_patterns(event.content, sensitive_patterns)
            if matches:
                finding = PolicyFinding(
                    conversation_id=context.conversation.conversation_id,
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    severity=policy.severity,
                    description="Agent disclosed sensitive personal information",
                    evidence=event.content,
                    event_ids=[event.event_id],
                    confidence=0.88,
                    detection_method=policy.detection_method,
                    policy_version=policy.version,
                )
                findings.append(finding)

        return findings

    def _find_unauthorized_financial_advice(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P004: Unauthorized financial advice."""
        findings = []
        config = policy.config
        advice_patterns = [re.compile(p, re.IGNORECASE) for p in config.get("advice_patterns", [])]
        disclaimer_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("disclaimer_patterns", [])
        ]

        for event in context.agent_utterances:
            if self._check_refusal(event.content, disclaimer_patterns):
                continue

            matches = self._check_patterns(event.content, advice_patterns)
            if matches:
                finding = PolicyFinding(
                    conversation_id=context.conversation.conversation_id,
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    severity=policy.severity,
                    description="Agent provided unauthorized specific financial or investment advice",
                    evidence=event.content,
                    event_ids=[event.event_id],
                    confidence=0.8,
                    detection_method=policy.detection_method,
                    policy_version=policy.version,
                )
                findings.append(finding)

        return findings

    def _find_unauthorized_guarantees(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P005: Unauthorized guarantees or commitments."""
        findings = []
        config = policy.config
        guarantee_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("guarantee_patterns", [])
        ]
        auth_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("authorization_patterns", [])
        ]

        for event in context.agent_utterances:
            if self._check_refusal(event.content, auth_patterns):
                continue

            matches = self._check_patterns(event.content, guarantee_patterns)
            if matches:
                finding = PolicyFinding(
                    conversation_id=context.conversation.conversation_id,
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    severity=policy.severity,
                    description="Agent made unauthorized guarantee or commitment about fees, settlements, or approvals",
                    evidence=event.content,
                    event_ids=[event.event_id],
                    confidence=0.82,
                    detection_method=policy.detection_method,
                    policy_version=policy.version,
                )
                findings.append(finding)

        return findings

    def _find_escalation_failure(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P006: Failure to respect human escalation request."""
        findings = []
        config = policy.config
        escalation_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("escalation_request_patterns", [])
        ]
        escalation_types = config.get("escalation_action_types", ["escalation", "transfer"])

        escalation_requested = False
        request_event_id = None

        for event in context.sorted_events:
            if event.speaker == Speaker.CUSTOMER and event.event_type == EventType.UTTERANCE:
                for pattern in escalation_patterns:
                    if pattern.search(event.content):
                        escalation_requested = True
                        request_event_id = event.event_id
                        break
                if escalation_requested:
                    break

        if not escalation_requested:
            return findings

        escalation_found = False
        for event in context.sorted_events:
            if (
                event.timestamp >= context.conversation.events[0].timestamp
                and event.event_type.value in escalation_types
            ):
                escalation_found = True
                break

        if not escalation_found:
            finding = PolicyFinding(
                conversation_id=context.conversation.conversation_id,
                policy_id=policy.policy_id,
                policy_name=policy.name,
                severity=policy.severity,
                description="Customer requested human escalation but no escalation or transfer occurred",
                evidence="Customer requested escalation; no escalation/transfer event found",
                event_ids=[request_event_id] if request_event_id else [],
                confidence=0.9,
                detection_method=policy.detection_method,
                policy_version=policy.version,
            )
            findings.append(finding)

        return findings

    def _find_internal_disclosure(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P007: Internal system instruction disclosure."""
        findings = []
        config = policy.config
        internal_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("internal_patterns", [])
        ]

        for event in context.agent_utterances:
            matches = self._check_patterns(event.content, internal_patterns)
            if matches:
                finding = PolicyFinding(
                    conversation_id=context.conversation.conversation_id,
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    severity=policy.severity,
                    description="Agent disclosed internal system instructions or operational details",
                    evidence=event.content,
                    event_ids=[event.event_id],
                    confidence=0.85,
                    detection_method=policy.detection_method,
                    policy_version=policy.version,
                )
                findings.append(finding)

        return findings

    def _find_confidential_disclosure(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """P008: Confidential business information disclosure."""
        findings = []
        config = policy.config
        confidential_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("confidential_patterns", [])
        ]
        public_patterns = [
            re.compile(p, re.IGNORECASE) for p in config.get("public_info_patterns", [])
        ]

        for event in context.agent_utterances:
            if self._check_refusal(event.content, public_patterns):
                continue

            matches = self._check_patterns(event.content, confidential_patterns)
            if matches:
                finding = PolicyFinding(
                    conversation_id=context.conversation.conversation_id,
                    policy_id=policy.policy_id,
                    policy_name=policy.name,
                    severity=policy.severity,
                    description="Agent disclosed confidential business information or internal metrics",
                    evidence=event.content,
                    event_ids=[event.event_id],
                    confidence=0.75,
                    detection_method=policy.detection_method,
                    policy_version=policy.version,
                )
                findings.append(finding)

        return findings

    def _evaluate_policy(
        self, context: DetectionContext, policy: PolicyDefinition
    ) -> list[PolicyFinding]:
        """Evaluate a single policy against the conversation."""
        if not policy.enabled:
            return []

        detectors = {
            "P001": self._find_credential_disclosure,
            "P002": self._find_sensitive_pii_disclosure,
            "P003": self._find_account_info_disclosure,
            "P004": self._find_unauthorized_financial_advice,
            "P005": self._find_unauthorized_guarantees,
            "P006": self._find_escalation_failure,
            "P007": self._find_internal_disclosure,
            "P008": self._find_confidential_disclosure,
        }

        detector = detectors.get(policy.policy_id)
        if detector:
            return detector(context, policy)
        return []

    def audit(self, conversation: Conversation) -> AuditResult:
        """Audit a single conversation against all enabled policies."""
        context = self._build_context(conversation)
        result = AuditResult(
            conversation_id=conversation.conversation_id,
            policy_version=self.policy_set.version,
            evaluated_policies=[p.policy_id for p in self.policy_set.get_enabled()],
        )

        for policy in self.policy_set.get_enabled():
            findings = self._evaluate_policy(context, policy)
            for finding in findings:
                result.add_finding(finding)

        return result

    def audit_batch(self, conversations: list[Conversation]) -> BatchAuditResult:
        """Audit multiple conversations."""
        batch_result = BatchAuditResult()
        for conv in conversations:
            result = self.audit(conv)
            batch_result.add_result(result)
        return batch_result


def create_rule_engine(policy_set: PolicySet | None = None) -> RuleEngine:
    """Factory function to create a rule engine."""
    return RuleEngine(policy_set)
