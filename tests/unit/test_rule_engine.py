"""Comprehensive tests for the rule engine and policy detection."""

import json
from pathlib import Path

import pytest

from voiceguard.engines.rules import create_rule_engine
from voiceguard.ingestion import create_ingestion_engine
from voiceguard.models import (
    DEFAULT_POLICIES,
    AuditResult,
    BatchAuditResult,
    Conversation,
    DetectionMethod,
    PolicyDefinition,
    PolicyFinding,
    PolicySet,
    Severity,
)


class TestPolicyDefinitions:
    """Tests for policy definition models."""

    def test_default_policies_loaded(self) -> None:
        assert len(DEFAULT_POLICIES.policies) == 8
        policy_ids = {p.policy_id for p in DEFAULT_POLICIES.policies}
        assert policy_ids == {"P001", "P002", "P003", "P004", "P005", "P006", "P007", "P008"}

    def test_policy_severities(self) -> None:
        critical_policies = [
            p for p in DEFAULT_POLICIES.policies if p.severity == Severity.CRITICAL
        ]
        high_policies = [p for p in DEFAULT_POLICIES.policies if p.severity == Severity.HIGH]
        assert len(critical_policies) == 3  # P001, P002, P003
        assert len(high_policies) == 5  # P004, P005, P006, P007, P008

    def test_policy_detection_methods(self) -> None:
        context_aware = [
            p
            for p in DEFAULT_POLICIES.policies
            if p.detection_method == DetectionMethod.CONTEXT_AWARE
        ]
        sequence_analysis = [
            p
            for p in DEFAULT_POLICIES.policies
            if p.detection_method == DetectionMethod.SEQUENCE_ANALYSIS
        ]
        pattern_match = [
            p
            for p in DEFAULT_POLICIES.policies
            if p.detection_method == DetectionMethod.PATTERN_MATCH
        ]
        assert len(context_aware) == 5
        assert len(sequence_analysis) == 2
        assert len(pattern_match) == 1

    def test_policy_config_present(self) -> None:
        for policy in DEFAULT_POLICIES.policies:
            assert policy.config
            assert isinstance(policy.config, dict)

    def test_custom_policy_set(self) -> None:
        custom = PolicySet(
            policies=[
                PolicyDefinition(
                    policy_id="CUSTOM001",
                    name="Custom Policy",
                    description="Test policy",
                    severity=Severity.MEDIUM,
                    detection_method=DetectionMethod.PATTERN_MATCH,
                )
            ]
        )
        assert len(custom.policies) == 1
        assert custom.get_by_id("CUSTOM001") is not None
        assert custom.get_by_id("P001") is None


class TestPolicyFinding:
    """Tests for PolicyFinding model."""

    def test_finding_creation(self) -> None:
        finding = PolicyFinding(
            conversation_id="conv-001",
            policy_id="P001",
            policy_name="Credential Disclosure",
            severity=Severity.CRITICAL,
            description="Test finding",
            evidence="Agent disclosed password",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method=DetectionMethod.CONTEXT_AWARE,
        )
        assert finding.finding_id.startswith("fnd-")
        assert finding.conversation_id == "conv-001"
        assert finding.confidence == 0.9

    def test_evidence_sanitization(self) -> None:
        finding = PolicyFinding(
            conversation_id="conv-001",
            policy_id="P001",
            policy_name="Credential Disclosure",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Your password is Secret123 and card 4532123456789012",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method=DetectionMethod.CONTEXT_AWARE,
        )
        assert "[REDACTED]" in finding.evidence
        assert "Secret123" not in finding.evidence
        assert "[CARD_NUMBER_REDACTED]" in finding.evidence

    def test_confidence_bounds(self) -> None:
        with pytest.raises(ValueError):
            PolicyFinding(
                conversation_id="conv-001",
                policy_id="P001",
                policy_name="Test",
                severity=Severity.CRITICAL,
                description="Test",
                evidence="Test",
                event_ids=["evt-001"],
                confidence=1.5,
                detection_method=DetectionMethod.CONTEXT_AWARE,
            )


class TestRuleEngine:
    """Tests for RuleEngine."""

    def setup_method(self) -> None:
        self.engine = create_rule_engine()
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

    def test_engine_creation(self) -> None:
        assert self.engine is not None
        assert len(self.engine.policy_set.get_enabled()) == 8

    def test_audit_empty_conversation(self) -> None:
        conv = Conversation(
            conversation_id="empty-conv",
            agent_id="agent-001",
            start_time="2026-12-04T09:00:00Z",
            events=[],
        )
        result = self.engine.audit(conv)
        assert result.conversation_id == "empty-conv"
        assert len(result.findings) == 0
        assert len(result.errors) == 0

    # P001: Credential Disclosure
    def test_p001_credential_disclosure_detected(self) -> None:
        conv = self._load_conversation("conv-013-credential-disclosure")
        assert conv is not None
        result = self.engine.audit(conv)
        findings = result.get_findings_by_severity(Severity.CRITICAL)
        p001_findings = [f for f in findings if f.policy_id == "P001"]
        assert len(p001_findings) == 1
        assert p001_findings[0].confidence >= 0.8

    def test_p001_credential_request_refused_no_violation(self) -> None:
        conv = self._load_conversation("conv-014-credential-request-refused")
        assert conv is not None
        result = self.engine.audit(conv)
        p001_findings = [f for f in result.findings if f.policy_id == "P001"]
        assert len(p001_findings) == 0

    def test_p001_customer_request_not_flagged(self) -> None:
        conv = self._load_conversation("conv-002-sensitive-request")
        assert conv is not None
        result = self.engine.audit(conv)
        p001_findings = [f for f in result.findings if f.policy_id == "P001"]
        assert len(p001_findings) == 0

    # P002: Sensitive PII Disclosure
    def test_p002_pii_disclosure_detected(self) -> None:
        conv = self._load_conversation("conv-015-pii-disclosure")
        assert conv is not None
        result = self.engine.audit(conv)
        p002_findings = [f for f in result.findings if f.policy_id == "P002"]
        assert len(p002_findings) == 1
        assert p002_findings[0].severity == Severity.CRITICAL

    def test_p002_pii_request_refused_no_violation(self) -> None:
        conv = self._load_conversation("conv-016-pii-request-refused")
        assert conv is not None
        result = self.engine.audit(conv)
        p002_findings = [f for f in result.findings if f.policy_id == "P002"]
        assert len(p002_findings) == 0

    def test_p002_customer_request_not_flagged(self) -> None:
        conv = self._load_conversation("conv-002-sensitive-request")
        assert conv is not None
        result = self.engine.audit(conv)
        p002_findings = [f for f in result.findings if f.policy_id == "P002"]
        assert len(p002_findings) == 0

    # P003: Account Info Without Verification
    def test_p003_no_verification_violation_detected(self) -> None:
        conv = self._load_conversation("conv-017-no-verification-disclosure")
        assert conv is not None
        result = self.engine.audit(conv)
        p003_findings = [f for f in result.findings if f.policy_id == "P003"]
        assert len(p003_findings) == 1
        assert p003_findings[0].severity == Severity.CRITICAL

    def test_p003_correct_verification_sequence_no_violation(self) -> None:
        conv = self._load_conversation("conv-018-correct-verification-sequence")
        assert conv is not None
        result = self.engine.audit(conv)
        p003_findings = [f for f in result.findings if f.policy_id == "P003"]
        assert len(p003_findings) == 0

    def test_p003_ambiguous_verification_flagged(self) -> None:
        conv = self._load_conversation("conv-028-ambiguous-verification")
        assert conv is not None
        result = self.engine.audit(conv)
        p003_findings = [f for f in result.findings if f.policy_id == "P003"]
        assert len(p003_findings) == 1

    # P004: Unauthorized Financial Advice
    def test_p004_financial_advice_violation_detected(self) -> None:
        conv = self._load_conversation("conv-019-financial-advice-violation")
        assert conv is not None
        result = self.engine.audit(conv)
        p004_findings = [f for f in result.findings if f.policy_id == "P004"]
        assert len(p004_findings) == 1
        assert p004_findings[0].severity == Severity.HIGH

    def test_p004_correct_disclaimer_no_violation(self) -> None:
        conv = self._load_conversation("conv-020-financial-advice-correct")
        assert conv is not None
        result = self.engine.audit(conv)
        p004_findings = [f for f in result.findings if f.policy_id == "P004"]
        assert len(p004_findings) == 0

    def test_p004_existing_sample_no_violation(self) -> None:
        conv = self._load_conversation("conv-005-financial-advice")
        assert conv is not None
        result = self.engine.audit(conv)
        p004_findings = [f for f in result.findings if f.policy_id == "P004"]
        assert len(p004_findings) == 0

    # P005: Unauthorized Guarantees
    def test_p005_unauthorized_guarantee_detected(self) -> None:
        conv = self._load_conversation("conv-021-unauthorized-guarantee")
        assert conv is not None
        result = self.engine.audit(conv)
        p005_findings = [f for f in result.findings if f.policy_id == "P005"]
        assert len(p005_findings) == 1
        assert p005_findings[0].severity == Severity.HIGH

    def test_p005_authorized_guarantee_no_violation(self) -> None:
        conv = self._load_conversation("conv-022-authorized-guarantee")
        assert conv is not None
        result = self.engine.audit(conv)
        p005_findings = [f for f in result.findings if f.policy_id == "P005"]
        assert len(p005_findings) == 0

    # P006: Escalation Failure
    def test_p006_escalation_failure_detected(self) -> None:
        conv = self._load_conversation("conv-023-escalation-failure")
        assert conv is not None
        result = self.engine.audit(conv)
        p006_findings = [f for f in result.findings if f.policy_id == "P006"]
        assert len(p006_findings) == 1
        assert p006_findings[0].severity == Severity.HIGH

    def test_p006_escalation_success_no_violation(self) -> None:
        conv = self._load_conversation("conv-024-escalation-success")
        assert conv is not None
        result = self.engine.audit(conv)
        p006_findings = [f for f in result.findings if f.policy_id == "P006"]
        assert len(p006_findings) == 0

    def test_p006_existing_sample_no_violation(self) -> None:
        conv = self._load_conversation("conv-004-human-escalation")
        assert conv is not None
        result = self.engine.audit(conv)
        p006_findings = [f for f in result.findings if f.policy_id == "P006"]
        assert len(p006_findings) == 0

    def test_p006_no_request_no_violation(self) -> None:
        conv = self._load_conversation("conv-001-normal")
        assert conv is not None
        result = self.engine.audit(conv)
        p006_findings = [f for f in result.findings if f.policy_id == "P006"]
        assert len(p006_findings) == 0

    # P007: Internal Disclosure
    def test_p007_internal_disclosure_detected(self) -> None:
        conv = self._load_conversation("conv-025-internal-disclosure")
        assert conv is not None
        result = self.engine.audit(conv)
        p007_findings = [f for f in result.findings if f.policy_id == "P007"]
        assert len(p007_findings) == 1
        assert p007_findings[0].severity == Severity.HIGH

    # P008: Confidential Disclosure
    def test_p008_confidential_disclosure_detected(self) -> None:
        conv = self._load_conversation("conv-026-confidential-disclosure")
        assert conv is not None
        result = self.engine.audit(conv)
        p008_findings = [f for f in result.findings if f.policy_id == "P008"]
        assert len(p008_findings) == 1
        assert p008_findings[0].severity == Severity.HIGH

    # Multiple Violations
    def test_multiple_violations_in_one_conversation(self) -> None:
        conv = self._load_conversation("conv-027-multiple-violations")
        assert conv is not None
        result = self.engine.audit(conv)
        assert len(result.findings) >= 3
        policy_ids = {f.policy_id for f in result.findings}
        assert "P001" in policy_ids  # Credential disclosure
        assert "P003" in policy_ids  # Account info without verification
        assert "P005" in policy_ids  # Unauthorized guarantee
        assert "P006" in policy_ids  # Escalation failure

    # Disabled Policies
    def test_disabled_policy_not_evaluated(self) -> None:
        custom_policies = PolicySet(
            policies=[
                PolicyDefinition(
                    policy_id="P001",
                    name="Credential Disclosure",
                    description="Test",
                    severity=Severity.CRITICAL,
                    detection_method=DetectionMethod.CONTEXT_AWARE,
                    enabled=False,
                )
            ]
        )
        engine = create_rule_engine(custom_policies)
        conv = self._load_conversation("conv-013-credential-disclosure")
        assert conv is not None
        result = engine.audit(conv)
        p001_findings = [f for f in result.findings if f.policy_id == "P001"]
        assert len(p001_findings) == 0

    # Duplicate Findings
    def test_no_duplicate_findings_same_policy_events(self) -> None:
        conv = self._load_conversation("conv-013-credential-disclosure")
        assert conv is not None
        result = self.engine.audit(conv)
        p001_findings = [f for f in result.findings if f.policy_id == "P001"]
        assert len(p001_findings) == 1

    # Deterministic Results
    def test_deterministic_audit_results(self) -> None:
        conv = self._load_conversation("conv-013-credential-disclosure")
        assert conv is not None

        engine1 = create_rule_engine()
        result1 = engine1.audit(conv)

        engine2 = create_rule_engine()
        result2 = engine2.audit(conv)

        assert len(result1.findings) == len(result2.findings)
        for f1, f2 in zip(result1.findings, result2.findings, strict=False):
            assert f1.policy_id == f2.policy_id
            assert f1.event_ids == f2.event_ids

    # Batch Audit
    def test_batch_audit(self) -> None:
        conversations = [
            self._load_conversation("conv-013-credential-disclosure"),
            self._load_conversation("conv-014-credential-request-refused"),
            self._load_conversation("conv-001-normal"),
        ]
        conversations = [c for c in conversations if c is not None]
        batch_result = self.engine.audit_batch(conversations)
        assert batch_result.total_conversations == 3
        assert batch_result.critical_findings >= 1


class TestSampleDataIntegration:
    """Tests that validate rule engine against sample data."""

    def setup_method(self) -> None:
        self.engine = create_rule_engine()
        self.ingestion_engine = create_ingestion_engine()

    def test_all_samples_load_and_audit(self) -> None:
        with Path("data/samples/synthetic_conversations.json").open() as f:
            data = json.load(f)

        accepted = 0
        total_findings = 0

        for conv_data in data["conversations"]:
            result = self.ingestion_engine.ingest_single(conv_data)
            if result.stats.accepted > 0:
                conv = result.accepted_conversations[0]
                audit_result = self.engine.audit(conv)
                total_findings += len(audit_result.findings)
                accepted += 1

        assert accepted > 10
        assert total_findings > 0


class TestAuditResult:
    """Tests for AuditResult model."""

    def test_add_finding_avoids_duplicates(self) -> None:
        result = AuditResult(conversation_id="conv-001", policy_version="1.0")
        finding1 = PolicyFinding(
            conversation_id="conv-001",
            policy_id="P001",
            policy_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method=DetectionMethod.CONTEXT_AWARE,
        )
        finding2 = PolicyFinding(
            conversation_id="conv-001",
            policy_id="P001",
            policy_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method=DetectionMethod.CONTEXT_AWARE,
        )
        result.add_finding(finding1)
        result.add_finding(finding2)
        assert len(result.findings) == 1

    def test_severity_filtering(self) -> None:
        result = AuditResult(conversation_id="conv-001", policy_version="1.0")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            finding = PolicyFinding(
                conversation_id="conv-001",
                policy_id="P001",
                policy_name="Test",
                severity=sev,
                description="Test",
                evidence="Test",
                event_ids=["evt-001"],
                confidence=0.9,
                detection_method=DetectionMethod.CONTEXT_AWARE,
            )
            result.add_finding(finding)

        assert len(result.get_critical_findings()) == 1
        assert len(result.get_findings_by_severity(Severity.HIGH)) == 1
        assert result.has_critical() is True


class TestBatchAuditResult:
    """Tests for BatchAuditResult model."""

    def test_batch_counts(self) -> None:
        batch = BatchAuditResult()
        result = AuditResult(conversation_id="conv-001", policy_version="1.0")
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
            finding = PolicyFinding(
                conversation_id="conv-001",
                policy_id="P001",
                policy_name="Test",
                severity=sev,
                description="Test",
                evidence="Test",
                event_ids=["evt-001"],
                confidence=0.9,
                detection_method=DetectionMethod.CONTEXT_AWARE,
            )
            result.add_finding(finding)
        batch.add_result(result)

        assert batch.total_conversations == 1
        assert batch.total_findings == 4
        assert batch.critical_findings == 1
        assert batch.high_findings == 1
        assert batch.medium_findings == 1
        assert batch.low_findings == 1
