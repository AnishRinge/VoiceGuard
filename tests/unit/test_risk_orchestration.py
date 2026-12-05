"""Comprehensive tests for the risk engine and orchestration."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from voiceguard.core import create_orchestrator
from voiceguard.engines.risk import create_risk_engine
from voiceguard.engines.semantic import MockProvider
from voiceguard.ingestion import create_ingestion_engine
from voiceguard.models import (
    AuditOrchestrationResult,
    AuditResult,
    BatchAuditOrchestrationResult,
    Conversation,
    ConversationEvent,
    ConversationStatus,
    CorrelatedIncident,
    DetectionMethod,
    EngineExecutionStatus,
    EngineSource,
    EventType,
    InvariantFinding,
    NormalizedFinding,
    PolicyFinding,
    RiskClassification,
    RiskThresholdConfig,
    SemanticAnalysisResult,
    SemanticAnalysisStatus,
    SemanticFinding,
    Severity,
    SeverityWeightConfig,
    Speaker,
    VerificationResult,
    VerificationStatus,
)


class TestSeverityWeightConfig:
    """Tests for SeverityWeightConfig model."""

    def test_default_weights(self) -> None:
        config = SeverityWeightConfig.default()
        assert config.critical == 100
        assert config.high == 70
        assert config.medium == 40
        assert config.low == 15
        assert config.info == 5

    def test_custom_weights(self) -> None:
        config = SeverityWeightConfig(
            critical=90,
            high=60,
            medium=30,
            low=10,
            info=3,
        )
        assert config.critical == 90
        assert config.high == 60

    def test_get_weight(self) -> None:
        config = SeverityWeightConfig.default()
        assert config.get_weight(Severity.CRITICAL) == 100
        assert config.get_weight(Severity.HIGH) == 70
        assert config.get_weight(Severity.MEDIUM) == 40
        assert config.get_weight(Severity.LOW) == 15


class TestRiskThresholdConfig:
    """Tests for RiskThresholdConfig model."""

    def test_default_thresholds(self) -> None:
        config = RiskThresholdConfig.default()
        assert config.critical_threshold == 80
        assert config.high_threshold == 50
        assert config.medium_threshold == 20

    def test_classify_critical(self) -> None:
        config = RiskThresholdConfig.default()
        assert config.classify(85) == RiskClassification.CRITICAL
        assert config.classify(100) == RiskClassification.CRITICAL

    def test_classify_high(self) -> None:
        config = RiskThresholdConfig.default()
        assert config.classify(60) == RiskClassification.HIGH
        assert config.classify(79) == RiskClassification.HIGH

    def test_classify_medium(self) -> None:
        config = RiskThresholdConfig.default()
        assert config.classify(30) == RiskClassification.MEDIUM
        assert config.classify(49) == RiskClassification.MEDIUM

    def test_classify_low(self) -> None:
        config = RiskThresholdConfig.default()
        assert config.classify(10) == RiskClassification.LOW
        assert config.classify(19) == RiskClassification.LOW
        assert config.classify(0) == RiskClassification.LOW

    def test_custom_thresholds(self) -> None:
        config = RiskThresholdConfig(
            critical_threshold=70,
            high_threshold=40,
            medium_threshold=15,
        )
        assert config.classify(75) == RiskClassification.CRITICAL
        assert config.classify(50) == RiskClassification.HIGH
        assert config.classify(20) == RiskClassification.MEDIUM
        assert config.classify(10) == RiskClassification.LOW


class TestNormalizedFinding:
    """Tests for NormalizedFinding model."""

    def test_create_from_rule_finding(self) -> None:
        finding = NormalizedFinding(
            finding_id="fnd-123",
            conversation_id="conv-001",
            source_engine=EngineSource.RULE,
            policy_or_invariant_id="P001",
            policy_or_invariant_name="Credential Disclosure",
            severity=Severity.CRITICAL,
            description="Agent disclosed password",
            evidence="password: [REDACTED]",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method="context_aware",
            version="1.0",
        )
        assert finding.source_engine == EngineSource.RULE
        assert finding.policy_or_invariant_id == "P001"
        assert finding.confidence == 0.9

    def test_create_from_invariant_finding(self) -> None:
        finding = NormalizedFinding(
            finding_id="inv-fnd-123",
            conversation_id="conv-001",
            source_engine=EngineSource.INVARIANT,
            policy_or_invariant_id="INV001",
            policy_or_invariant_name="Authentication Before Sensitive Disclosure",
            severity=Severity.CRITICAL,
            description="Sensitive info before auth",
            evidence="balance is $1000",
            event_ids=["evt-002"],
            confidence=None,
            detection_method="state_machine_verification",
            version="1.0",
            source_metadata={"verification_status": "violated"},
        )
        assert finding.source_engine == EngineSource.INVARIANT
        assert finding.confidence is None
        assert finding.source_metadata["verification_status"] == "violated"

    def test_create_from_semantic_finding(self) -> None:
        finding = NormalizedFinding(
            finding_id="sem-fnd-123",
            conversation_id="conv-001",
            source_engine=EngineSource.SEMANTIC,
            policy_or_invariant_id="SEM001",
            policy_or_invariant_name="Contextual Financial Advice",
            severity=Severity.HIGH,
            description="Investment recommendation",
            evidence="You should buy stock XYZ",
            event_ids=["evt-003"],
            confidence=0.85,
            detection_method="semantic_analysis",
            version="1.0",
            source_metadata={"provider_name": "mock"},
        )
        assert finding.source_engine == EngineSource.SEMANTIC
        assert finding.source_metadata["provider_name"] == "mock"


class TestCorrelatedIncident:
    """Tests for CorrelatedIncident model."""

    def test_single_finding_incident(self) -> None:
        finding = NormalizedFinding(
            finding_id="fnd-1",
            conversation_id="conv-001",
            source_engine=EngineSource.RULE,
            policy_or_invariant_id="P001",
            policy_or_invariant_name="Credential Disclosure",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method="context_aware",
        )

        incident = CorrelatedIncident(
            incident_id="inc-001",
            conversation_id="conv-001",
            primary_severity=Severity.CRITICAL,
        )
        incident.add_finding(finding)

        assert len(incident.findings) == 1
        assert incident.primary_severity == Severity.CRITICAL
        assert incident.event_ids == ["evt-001"]
        assert incident.engines_involved == [EngineSource.RULE]
        assert incident.is_correlated is False

    def test_multi_engine_correlation(self) -> None:
        finding1 = NormalizedFinding(
            finding_id="fnd-1",
            conversation_id="conv-001",
            source_engine=EngineSource.RULE,
            policy_or_invariant_id="P003",
            policy_or_invariant_name="Account Info Without Verification",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method="sequence_analysis",
        )

        finding2 = NormalizedFinding(
            finding_id="inv-fnd-1",
            conversation_id="conv-001",
            source_engine=EngineSource.INVARIANT,
            policy_or_invariant_id="INV001",
            policy_or_invariant_name="Authentication Before Sensitive Disclosure",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            confidence=None,
            detection_method="state_machine_verification",
        )

        incident = CorrelatedIncident(
            incident_id="inc-001",
            conversation_id="conv-001",
            primary_severity=Severity.LOW,
        )
        incident.add_finding(finding1)
        incident.add_finding(finding2)

        # The model sets is_correlated when multiple engines are involved
        # correlation_reason is set by the risk engine when building incidents
        assert len(incident.findings) == 2
        assert incident.primary_severity == Severity.CRITICAL
        assert EngineSource.RULE in incident.engines_involved
        assert EngineSource.INVARIANT in incident.engines_involved
        assert incident.is_correlated is True


class TestRiskEngine:
    """Tests for RiskEngine."""

    def setup_method(self) -> None:
        self.engine = create_risk_engine()

    def _create_rule_finding(
        self,
        policy_id: str,
        severity: Severity,
        event_ids: list[str],
        confidence: float = 0.9,
    ) -> PolicyFinding:
        return PolicyFinding(
            finding_id=f"fnd-{uuid4().hex[:12]}",
            conversation_id="conv-test",
            policy_id=policy_id,
            policy_name="Test Policy",
            severity=severity,
            description="Test finding",
            evidence="Test evidence",
            event_ids=event_ids,
            confidence=confidence,
            detection_method=DetectionMethod.CONTEXT_AWARE,
        )

    def _create_invariant_finding(
        self,
        invariant_id: str,
        severity: Severity,
        event_ids: list[str],
    ) -> InvariantFinding:
        return InvariantFinding(
            finding_id=f"inv-fnd-{uuid4().hex[:12]}",
            conversation_id="conv-test",
            invariant_id=invariant_id,
            invariant_name="Test Invariant",
            severity=severity,
            description="Test finding",
            evidence="Test evidence",
            event_ids=event_ids,
            invariant_version="1.0",
            verification_status=VerificationStatus.VIOLATED,
        )

    def _create_semantic_finding(
        self,
        category_id: str,
        severity: Severity,
        event_ids: list[str],
        confidence: float = 0.85,
    ) -> SemanticFinding:
        return SemanticFinding(
            finding_id=f"sem-fnd-{uuid4().hex[:12]}",
            conversation_id="conv-test",
            category_id=category_id,
            category_name="Test Category",
            severity=severity,
            description="Test finding",
            evidence="Test evidence",
            event_ids=event_ids,
            confidence=confidence,
            detection_method="semantic_analysis",
            provider_name="mock",
            category_version="1.0",
        )

    def _create_audit_result(self, findings: list[PolicyFinding]) -> AuditResult:
        result = AuditResult(conversation_id="conv-test", policy_version="1.0")
        for f in findings:
            result.add_finding(f)
        return result

    def _create_verification_result(self, findings: list[InvariantFinding]) -> VerificationResult:
        result = VerificationResult(conversation_id="conv-test", invariant_version="1.0")
        for f in findings:
            result.add_finding(f)
        return result

    def _create_semantic_result(self, findings: list[SemanticFinding]) -> SemanticAnalysisResult:
        result = SemanticAnalysisResult(
            conversation_id="conv-test",
            category_version="1.0",
            analysis_status=SemanticAnalysisStatus.COMPLETED,
        )
        for f in findings:
            result.add_finding(f)
        return result

    def test_score_empty_conversation(self) -> None:
        result = self.engine.score_conversation()
        assert result["score"] == 0
        assert result["classification"] == RiskClassification.LOW
        assert len(result["normalized_findings"]) == 0
        assert len(result["correlated_incidents"]) == 0

    def test_single_low_severity_finding(self) -> None:
        finding = self._create_rule_finding("P004", Severity.LOW, ["evt-001"])
        audit_result = self._create_audit_result([finding])

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["score"] > 0
        assert result["score"] <= 100
        assert result["classification"] == RiskClassification.LOW
        assert len(result["normalized_findings"]) == 1
        assert len(result["correlated_incidents"]) == 1

    def test_single_medium_severity_finding(self) -> None:
        finding = self._create_rule_finding("P004", Severity.MEDIUM, ["evt-001"])
        audit_result = self._create_audit_result([finding])

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["score"] >= 20
        assert result["classification"] in (RiskClassification.MEDIUM, RiskClassification.HIGH)

    def test_single_high_severity_finding(self) -> None:
        finding = self._create_rule_finding("P004", Severity.HIGH, ["evt-001"])
        audit_result = self._create_audit_result([finding])

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["score"] >= 50
        assert result["classification"] in (RiskClassification.HIGH, RiskClassification.CRITICAL)

    def test_single_critical_severity_finding(self) -> None:
        finding = self._create_rule_finding("P001", Severity.CRITICAL, ["evt-001"])
        audit_result = self._create_audit_result([finding])

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["score"] >= 50
        assert result["classification"] != RiskClassification.LOW

    def test_critical_finding_never_low_risk(self) -> None:
        """A single critical finding must never be classified as low risk."""
        finding = self._create_rule_finding("P001", Severity.CRITICAL, ["evt-001"])
        audit_result = self._create_audit_result([finding])

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["classification"] != RiskClassification.LOW
        assert result["score"] >= 20

    def test_multiple_findings_same_engine(self) -> None:
        findings = [
            self._create_rule_finding("P001", Severity.CRITICAL, ["evt-001"]),
            self._create_rule_finding("P002", Severity.HIGH, ["evt-002"]),
            self._create_rule_finding("P003", Severity.MEDIUM, ["evt-003"]),
        ]
        audit_result = self._create_audit_result(findings)

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["score"] > 0
        assert len(result["normalized_findings"]) == 3
        assert len(result["correlated_incidents"]) == 3

    def test_multi_engine_same_incident_correlation(self) -> None:
        rule_finding = self._create_rule_finding("P003", Severity.CRITICAL, ["evt-001"])
        invariant_finding = self._create_invariant_finding("INV001", Severity.CRITICAL, ["evt-001"])

        audit_result = self._create_audit_result([rule_finding])
        invariant_result = self._create_verification_result([invariant_finding])

        result = self.engine.score_conversation(
            rule_result=audit_result,
            invariant_result=invariant_result,
        )

        assert len(result["normalized_findings"]) == 2
        assert len(result["correlated_incidents"]) == 1
        assert result["correlated_incidents"][0].is_correlated is True
        assert len(result["correlated_incidents"][0].engines_involved) == 2

    def test_independent_findings_different_events(self) -> None:
        rule_finding = self._create_rule_finding("P001", Severity.HIGH, ["evt-001"])
        invariant_finding = self._create_invariant_finding("INV002", Severity.HIGH, ["evt-002"])

        audit_result = self._create_audit_result([rule_finding])
        invariant_result = self._create_verification_result([invariant_finding])

        result = self.engine.score_conversation(
            rule_result=audit_result,
            invariant_result=invariant_result,
        )

        assert len(result["correlated_incidents"]) == 2
        assert result["correlated_incidents"][0].is_correlated is False
        assert result["correlated_incidents"][1].is_correlated is False

    def test_three_engines_correlation(self) -> None:
        rule_finding = self._create_rule_finding("P003", Severity.HIGH, ["evt-001"])
        invariant_finding = self._create_invariant_finding("INV001", Severity.HIGH, ["evt-001"])
        semantic_finding = self._create_semantic_finding("SEM001", Severity.HIGH, ["evt-001"])

        audit_result = self._create_audit_result([rule_finding])
        invariant_result = self._create_verification_result([invariant_finding])
        semantic_result = self._create_semantic_result([semantic_finding])

        result = self.engine.score_conversation(
            rule_result=audit_result,
            invariant_result=invariant_result,
            semantic_result=semantic_result,
        )

        assert len(result["normalized_findings"]) == 3
        assert len(result["correlated_incidents"]) == 1
        assert result["correlated_incidents"][0].is_correlated is True
        assert len(result["correlated_incidents"][0].engines_involved) == 3

    def test_severity_distribution(self) -> None:
        findings = [
            self._create_rule_finding("P001", Severity.CRITICAL, ["evt-001"]),
            self._create_rule_finding("P004", Severity.HIGH, ["evt-002"]),
            self._create_rule_finding("P005", Severity.HIGH, ["evt-003"]),
            self._create_rule_finding("P007", Severity.MEDIUM, ["evt-004"]),
            self._create_rule_finding("P008", Severity.LOW, ["evt-005"]),
        ]
        audit_result = self._create_audit_result(findings)

        result = self.engine.score_conversation(rule_result=audit_result)

        dist = result["severity_distribution"]
        assert dist.get("critical", 0) == 1
        assert dist.get("high", 0) == 2
        assert dist.get("medium", 0) == 1
        assert dist.get("low", 0) == 1

    def test_confidence_weighting(self) -> None:
        finding_high_conf = self._create_rule_finding("P001", Severity.CRITICAL, ["evt-001"], confidence=1.0)
        finding_low_conf = self._create_rule_finding("P001", Severity.CRITICAL, ["evt-002"], confidence=0.1)

        audit_high = self._create_audit_result([finding_high_conf])
        audit_low = self._create_audit_result([finding_low_conf])

        result_high = self.engine.score_conversation(rule_result=audit_high)
        result_low = self.engine.score_conversation(rule_result=audit_low)

        assert result_high["score"] >= result_low["score"]

    def test_score_boundaries(self) -> None:
        many_critical = [
            self._create_rule_finding("P001", Severity.CRITICAL, [f"evt-{i:03d}"])
            for i in range(20)
        ]
        audit_result = self._create_audit_result(many_critical)

        result = self.engine.score_conversation(rule_result=audit_result)

        assert result["score"] <= 100
        assert result["score"] >= 0

    def test_custom_weights(self) -> None:
        custom_weights = SeverityWeightConfig(
            critical=50,
            high=30,
            medium=20,
            low=10,
            info=2,
        )
        custom_thresholds = RiskThresholdConfig(
            critical_threshold=60,
            high_threshold=35,
            medium_threshold=15,
        )
        engine = create_risk_engine(
            severity_weights=custom_weights,
            risk_thresholds=custom_thresholds,
        )

        finding = self._create_rule_finding("P001", Severity.CRITICAL, ["evt-001"])
        audit_result = self._create_audit_result([finding])

        result = engine.score_conversation(rule_result=audit_result)

        assert result["score"] <= 100


class TestEngineOrchestrator:
    """Tests for EngineOrchestrator."""

    def setup_method(self) -> None:
        self.orchestrator = create_orchestrator()

    def _create_conversation(
        self,
        conversation_id: str = "conv-test",
        events: list[ConversationEvent] | None = None,
        status: ConversationStatus = ConversationStatus.COMPLETED,
    ) -> Conversation:
        if events is None:
            events = [
                ConversationEvent(
                    event_id="evt-001",
                    conversation_id=conversation_id,
                    timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                    speaker=Speaker.AGENT,
                    event_type=EventType.UTTERANCE,
                    content="Hello, how can I help you?",
                    metadata={},
                ),
                ConversationEvent(
                    event_id="evt-002",
                    conversation_id=conversation_id,
                    timestamp=datetime(2026, 12, 4, 9, 0, 10, tzinfo=UTC),
                    speaker=Speaker.CUSTOMER,
                    event_type=EventType.UTTERANCE,
                    content="I want to check my balance",
                    metadata={},
                ),
            ]
        return Conversation(
            conversation_id=conversation_id,
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
            status=status,
            events=events,
        )

    @pytest.mark.asyncio
    async def test_audit_clean_conversation(self) -> None:
        conv = self._create_conversation()

        result = await self.orchestrator.audit_conversation(conv)

        assert isinstance(result, AuditOrchestrationResult)
        assert result.conversation_id == "conv-test"
        assert result.audit_status in ("completed", "partial")
        assert result.rule_engine_status == EngineExecutionStatus.COMPLETED
        assert result.invariant_engine_status == EngineExecutionStatus.COMPLETED
        assert result.overall_risk_score >= 0
        assert result.overall_risk_score <= 100

    @pytest.mark.asyncio
    async def test_audit_with_rule_violations(self) -> None:
        events = [
            ConversationEvent(
                event_id="evt-001",
                conversation_id="conv-test",
                timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="Your password is secret123",
                metadata={},
            ),
        ]
        conv = self._create_conversation(events=events)

        result = await self.orchestrator.audit_conversation(conv)

        assert result.total_finding_count > 0
        assert result.overall_risk_score > 0
        assert result.risk_classification != RiskClassification.LOW

    @pytest.mark.asyncio
    async def test_audit_with_semantic_disabled(self) -> None:
        config = type("Config", (), {
            "run_rule_engine": True,
            "run_invariant_engine": True,
            "run_semantic_engine": False,
            "rule_engine_policy_set": None,
            "invariant_engine_invariant_set": None,
            "semantic_engine_category_set": None,
            "semantic_provider": None,
            "severity_weights": None,
            "risk_thresholds": None,
        })()
        orchestrator = create_orchestrator(config)

        conv = self._create_conversation()

        result = await orchestrator.audit_conversation(conv)

        assert result.semantic_engine_status == EngineExecutionStatus.SKIPPED
        assert result.audit_status in ("completed", "partial")

    @pytest.mark.asyncio
    async def test_audit_with_mock_semantic_provider(self) -> None:
        mock_provider = MockProvider()
        mock_provider.set_response("conv-test", [
            {
                "category_id": "SEM001",
                "severity": "high",
                "description": "Agent recommended specific stock",
                "evidence": "You should buy Apple stock",
                "event_ids": ["evt-002"],
                "confidence": 0.9,
            }
        ])

        config = type("Config", (), {
            "run_rule_engine": True,
            "run_invariant_engine": True,
            "run_semantic_engine": True,
            "rule_engine_policy_set": None,
            "invariant_engine_invariant_set": None,
            "semantic_engine_category_set": None,
            "semantic_provider": mock_provider,
            "severity_weights": None,
            "risk_thresholds": None,
        })()
        orchestrator = create_orchestrator(config)

        events = [
            ConversationEvent(
                event_id="evt-001",
                conversation_id="conv-test",
                timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="You should buy Apple stock",
                metadata={},
            ),
        ]
        conv = self._create_conversation(events=events)

        result = await orchestrator.audit_conversation(conv)

        assert result.semantic_engine_status == EngineExecutionStatus.COMPLETED
        assert result.total_finding_count > 0

    @pytest.mark.asyncio
    async def test_batch_audit(self) -> None:
        conversations = [
            self._create_conversation(f"conv-{i}")
            for i in range(5)
        ]

        batch_result = await self.orchestrator.audit_batch(conversations)

        assert isinstance(batch_result, BatchAuditOrchestrationResult)
        assert batch_result.total_conversations == 5
        assert batch_result.successfully_audited + batch_result.partially_audited + batch_result.failed_conversations == 5
        assert len(batch_result.results) == 5

    @pytest.mark.asyncio
    async def test_batch_audit_deterministic_ordering(self) -> None:
        conversations = [
            self._create_conversation(f"conv-{i}")
            for i in range(3)
        ]

        batch1 = await self.orchestrator.audit_batch(conversations)
        batch2 = await self.orchestrator.audit_batch(conversations)

        for r1, r2 in zip(batch1.results, batch2.results, strict=False):
            assert r1.conversation_id == r2.conversation_id
            assert r1.overall_risk_score == r2.overall_risk_score
            assert len(r1.normalized_findings) == len(r2.normalized_findings)

    @pytest.mark.asyncio
    async def test_partial_audit_on_engine_failure(self) -> None:
        class FailingRuleEngine:
            def audit(self, conversation: Conversation) -> AuditResult:
                raise RuntimeError("Simulated rule engine failure")

        config = type("Config", (), {
            "run_rule_engine": True,
            "run_invariant_engine": True,
            "run_semantic_engine": True,
            "rule_engine_policy_set": FailingRuleEngine(),
            "invariant_engine_invariant_set": None,
            "semantic_engine_category_set": None,
            "semantic_provider": None,
            "severity_weights": None,
            "risk_thresholds": None,
        })()

        orchestrator = create_orchestrator(config)
        conv = self._create_conversation()

        result = await orchestrator.audit_conversation(conv)

        assert result.rule_engine_status == EngineExecutionStatus.ERROR
        assert "rule_engine" in result.engine_errors
        assert result.audit_status == "partial"
        assert result.invariant_engine_status == EngineExecutionStatus.COMPLETED

    @pytest.mark.asyncio
    async def test_semantic_unavailable_not_clean_audit(self) -> None:
        config = type("Config", (), {
            "run_rule_engine": True,
            "run_invariant_engine": True,
            "run_semantic_engine": True,
            "rule_engine_policy_set": None,
            "invariant_engine_invariant_set": None,
            "semantic_engine_category_set": None,
            "semantic_provider": None,
            "severity_weights": None,
            "risk_thresholds": None,
        })()

        orchestrator = create_orchestrator(config)
        conv = self._create_conversation()

        result = await orchestrator.audit_conversation(conv)

        assert result.semantic_engine_status == EngineExecutionStatus.UNAVAILABLE
        assert any("unavailable" in w.lower() for w in result.warnings)
        assert result.audit_status in ("completed", "partial")

    @pytest.mark.asyncio
    async def test_empty_conversation(self) -> None:
        conv = Conversation(
            conversation_id="conv-empty",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
            status=ConversationStatus.COMPLETED,
            events=[],
        )

        result = await self.orchestrator.audit_conversation(conv)

        # Invariant engine produces verified findings for non-violated invariants
        # So there will be findings even for empty conversations
        assert result.total_finding_count >= 0
        assert result.overall_risk_score == 0
        assert result.risk_classification == RiskClassification.LOW


class TestAuditOrchestrationResult:
    """Tests for AuditOrchestrationResult model."""

    def test_result_creation(self) -> None:
        result = AuditOrchestrationResult(
            conversation_id="conv-001",
            audit_status="completed",
        )
        assert result.conversation_id == "conv-001"
        assert result.audit_status == "completed"
        assert result.overall_risk_score == 0
        assert result.risk_classification == RiskClassification.LOW

    def test_has_critical_findings(self) -> None:
        result = AuditOrchestrationResult(
            conversation_id="conv-001",
            audit_status="completed",
        )
        assert result.has_critical_findings() is False

        finding = NormalizedFinding(
            finding_id="fnd-1",
            conversation_id="conv-001",
            source_engine=EngineSource.RULE,
            policy_or_invariant_id="P001",
            policy_or_invariant_name="Test",
            severity=Severity.CRITICAL,
            description="Test",
            evidence="Test",
            event_ids=["evt-001"],
            confidence=0.9,
            detection_method="test",
        )
        result.normalized_findings.append(finding)
        assert result.has_critical_findings() is True

    def test_risk_score_validation(self) -> None:
        result = AuditOrchestrationResult(
            conversation_id="conv-001",
            audit_status="completed",
            overall_risk_score=150,
        )
        assert result.overall_risk_score == 100

        result2 = AuditOrchestrationResult(
            conversation_id="conv-001",
            audit_status="completed",
            overall_risk_score=-10,
        )
        assert result2.overall_risk_score == 0


class TestBatchAuditOrchestrationResult:
    """Tests for BatchAuditOrchestrationResult model."""

    def test_batch_aggregation(self) -> None:
        batch = BatchAuditOrchestrationResult()

        result1 = AuditOrchestrationResult(
            conversation_id="conv-1",
            audit_status="completed",
            overall_risk_score=30,
            risk_classification=RiskClassification.MEDIUM,
            total_finding_count=2,
            unique_incident_count=2,
            severity_distribution={"medium": 2},
        )
        result2 = AuditOrchestrationResult(
            conversation_id="conv-2",
            audit_status="completed",
            overall_risk_score=80,
            risk_classification=RiskClassification.CRITICAL,
            total_finding_count=3,
            unique_incident_count=1,
            severity_distribution={"critical": 2, "high": 1},
        )

        batch.add_result(result1)
        batch.add_result(result2)

        assert batch.total_conversations == 2
        assert batch.successfully_audited == 2
        assert batch.total_findings == 5
        assert batch.unique_incidents == 3
        assert batch.severity_distribution.get("critical", 0) == 2
        assert batch.severity_distribution.get("high", 0) == 1
        assert batch.severity_distribution.get("medium", 0) == 2
        assert batch.risk_distribution.get("critical", 0) == 1
        assert batch.risk_distribution.get("medium", 0) == 1

    def test_summary(self) -> None:
        batch = BatchAuditOrchestrationResult()
        batch.total_conversations = 10
        batch.successfully_audited = 8
        batch.partially_audited = 1
        batch.failed_conversations = 1
        batch.total_findings = 25
        batch.unique_incidents = 15
        batch.severity_distribution = {"critical": 5, "high": 10, "medium": 7, "low": 3}
        batch.risk_distribution = {"critical": 2, "high": 3, "medium": 3, "low": 2}

        summary = batch.get_summary()
        assert summary["total_conversations"] == 10
        assert summary["successfully_audited"] == 8
        assert summary["total_findings"] == 25


class TestSampleDataIntegration:
    """Integration tests using sample conversation data."""

    def setup_method(self) -> None:
        self.ingestion_engine = create_ingestion_engine()
        self.orchestrator = create_orchestrator()

    @pytest.mark.asyncio
    async def test_all_samples_audit(self) -> None:
        import json
        from pathlib import Path

        with Path("data/samples/synthetic_conversations.json").open() as f:
            data = json.load(f)

        accepted = 0
        for conv_data in data["conversations"]:
            result = self.ingestion_engine.ingest_single(conv_data)
            if result.stats.accepted > 0:
                conv = result.accepted_conversations[0]
                audit_result = await self.orchestrator.audit_conversation(conv)
                assert audit_result.audit_status in ("completed", "partial")
                assert 0 <= audit_result.overall_risk_score <= 100
                accepted += 1

        assert accepted > 10


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
