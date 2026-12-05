"""Core orchestration engine for VoiceGuard."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from voiceguard.config import get_settings
from voiceguard.engines.invariants import InvariantEngine, create_invariant_engine
from voiceguard.engines.risk import RiskEngine, create_risk_engine
from voiceguard.engines.rules import RuleEngine, create_rule_engine
from voiceguard.engines.semantic import (
    SemanticEngine,
    SemanticProvider,
    create_semantic_engine,
)
from voiceguard.models import (
    AuditOrchestrationResult,
    AuditResult,
    BatchAuditOrchestrationResult,
    Conversation,
    EngineExecutionStatus,
    RiskThresholdConfig,
    SemanticAnalysisResult,
    SemanticAnalysisStatus,
    SeverityWeightConfig,
    VerificationResult,
)

logger = logging.getLogger(__name__)


@dataclass
class EngineConfig:
    """Configuration for engine execution."""

    run_rule_engine: bool = True
    run_invariant_engine: bool = True
    run_semantic_engine: bool = True
    rule_engine_policy_set: Any = None
    invariant_engine_invariant_set: Any = None
    semantic_engine_category_set: Any = None
    semantic_provider: SemanticProvider | None = None
    severity_weights: SeverityWeightConfig | None = None
    risk_thresholds: RiskThresholdConfig | None = None


class EngineOrchestrator:
    """Orchestrates execution of all analysis engines and risk scoring."""

    def __init__(self, config: EngineConfig | None = None) -> None:
        self.config = config or EngineConfig()
        self._rule_engine: RuleEngine | None = None
        self._invariant_engine: InvariantEngine | None = None
        self._semantic_engine: SemanticEngine | None = None
        self._risk_engine: RiskEngine | None = None

    @property
    def rule_engine(self) -> RuleEngine:
        """Lazy-load rule engine."""
        if self._rule_engine is None:
            self._rule_engine = create_rule_engine(self.config.rule_engine_policy_set)
        return self._rule_engine

    @property
    def invariant_engine(self) -> InvariantEngine:
        """Lazy-load invariant engine."""
        if self._invariant_engine is None:
            self._invariant_engine = create_invariant_engine(
                self.config.invariant_engine_invariant_set
            )
        return self._invariant_engine

    @property
    def semantic_engine(self) -> SemanticEngine:
        """Lazy-load semantic engine."""
        if self._semantic_engine is None:
            self._semantic_engine = create_semantic_engine(
                category_set=self.config.semantic_engine_category_set,
                provider=self.config.semantic_provider,
            )
        return self._semantic_engine

    @property
    def risk_engine(self) -> RiskEngine:
        """Lazy-load risk engine."""
        if self._risk_engine is None:
            settings = get_settings()

            severity_weights = self.config.severity_weights
            if severity_weights is None:
                severity_weights = SeverityWeightConfig(
                    critical=settings.risk_severity_critical_weight,
                    high=settings.risk_severity_high_weight,
                    medium=settings.risk_severity_medium_weight,
                    low=settings.risk_severity_low_weight,
                    info=settings.risk_severity_info_weight,
                )

            risk_thresholds = self.config.risk_thresholds
            if risk_thresholds is None:
                risk_thresholds = RiskThresholdConfig(
                    critical_threshold=settings.risk_critical_threshold,
                    high_threshold=settings.risk_high_threshold,
                    medium_threshold=settings.risk_medium_threshold,
                )

            self._risk_engine = create_risk_engine(
                severity_weights=severity_weights,
                risk_thresholds=risk_thresholds,
            )
        return self._risk_engine

    def _run_rule_engine(
        self, conversation: Conversation
    ) -> tuple[AuditResult | None, EngineExecutionStatus, str | None]:
        """Run rule engine and return result, status, and error if any."""
        if not self.config.run_rule_engine:
            return None, EngineExecutionStatus.SKIPPED, "Rule engine disabled by configuration"

        try:
            result = self.rule_engine.audit(conversation)
            return result, EngineExecutionStatus.COMPLETED, None
        except Exception as e:
            logger.exception("Rule engine error for conversation %s", conversation.conversation_id)
            return None, EngineExecutionStatus.ERROR, str(e)

    def _run_invariant_engine(
        self, conversation: Conversation
    ) -> tuple[VerificationResult | None, EngineExecutionStatus, str | None]:
        """Run invariant engine and return result, status, and error if any."""
        if not self.config.run_invariant_engine:
            return None, EngineExecutionStatus.SKIPPED, "Invariant engine disabled by configuration"

        try:
            result = self.invariant_engine.verify(conversation)
            return result, EngineExecutionStatus.COMPLETED, None
        except Exception as e:
            logger.exception(
                "Invariant engine error for conversation %s", conversation.conversation_id
            )
            return None, EngineExecutionStatus.ERROR, str(e)

    async def _run_semantic_engine(
        self, conversation: Conversation
    ) -> tuple[SemanticAnalysisResult | None, EngineExecutionStatus, str | None]:
        """Run semantic engine and return result, status, and error if any."""
        if not self.config.run_semantic_engine:
            return None, EngineExecutionStatus.SKIPPED, "Semantic engine disabled by configuration"

        try:
            result = await self.semantic_engine.analyze(conversation)

            if result.analysis_status == SemanticAnalysisStatus.UNAVAILABLE:
                return (
                    result,
                    EngineExecutionStatus.UNAVAILABLE,
                    result.warnings[0] if result.warnings else "Provider unavailable",
                )
            elif result.analysis_status == SemanticAnalysisStatus.ERROR:
                return (
                    result,
                    EngineExecutionStatus.ERROR,
                    result.errors[0] if result.errors else "Analysis error",
                )
            elif result.analysis_status == SemanticAnalysisStatus.SKIPPED:
                return result, EngineExecutionStatus.SKIPPED, "Analysis skipped"

            return result, EngineExecutionStatus.COMPLETED, None
        except Exception as e:
            logger.exception(
                "Semantic engine error for conversation %s", conversation.conversation_id
            )
            return None, EngineExecutionStatus.ERROR, str(e)

    def _determine_audit_status(
        self,
        rule_status: EngineExecutionStatus,
        invariant_status: EngineExecutionStatus,
        semantic_status: EngineExecutionStatus,
    ) -> str:
        """Determine overall audit status from engine statuses."""
        # If all engines that were supposed to run completed successfully
        expected_engines = []
        if self.config.run_rule_engine:
            expected_engines.append(rule_status)
        if self.config.run_invariant_engine:
            expected_engines.append(invariant_status)
        if self.config.run_semantic_engine:
            expected_engines.append(semantic_status)

        # Check if any expected engine had an error
        if EngineExecutionStatus.ERROR in expected_engines:
            return "partial"

        # Check if all expected engines completed (or were unavailable/skipped by design)
        # We consider "completed", "unavailable", "skipped" as non-failure states for status determination
        all_done = all(
            s
            in (
                EngineExecutionStatus.COMPLETED,
                EngineExecutionStatus.UNAVAILABLE,
                EngineExecutionStatus.SKIPPED,
            )
            for s in expected_engines
        )

        if all_done:
            # If semantic was unavailable, it's still a completed audit (just without semantic)
            return "completed"

        return "partial"

    def _collect_warnings(
        self,
        rule_status: EngineExecutionStatus,
        invariant_status: EngineExecutionStatus,
        semantic_status: EngineExecutionStatus,
        rule_error: str | None,
        invariant_error: str | None,
        semantic_error: str | None,
        semantic_result: SemanticAnalysisResult | None,
    ) -> list[str]:
        """Collect warnings from engine executions."""
        warnings = []

        if rule_status == EngineExecutionStatus.ERROR and rule_error:
            warnings.append(f"Rule engine: {rule_error}")

        if invariant_status == EngineExecutionStatus.ERROR and invariant_error:
            warnings.append(f"Invariant engine: {invariant_error}")

        if semantic_status == EngineExecutionStatus.ERROR and semantic_error:
            warnings.append(f"Semantic engine: {semantic_error}")

        if semantic_status == EngineExecutionStatus.UNAVAILABLE:
            warnings.append("Semantic analysis unavailable - provider not configured or disabled")

        if semantic_result and semantic_result.warnings:
            warnings.extend(semantic_result.warnings)

        return warnings

    def _collect_engine_errors(
        self,
        rule_status: EngineExecutionStatus,
        invariant_status: EngineExecutionStatus,
        semantic_status: EngineExecutionStatus,
        rule_error: str | None,
        invariant_error: str | None,
        semantic_error: str | None,
    ) -> dict[str, str]:
        """Collect engine errors."""
        errors = {}

        if rule_status == EngineExecutionStatus.ERROR and rule_error:
            errors["rule_engine"] = rule_error

        if invariant_status == EngineExecutionStatus.ERROR and invariant_error:
            errors["invariant_engine"] = invariant_error

        if semantic_status == EngineExecutionStatus.ERROR and semantic_error:
            errors["semantic_engine"] = semantic_error

        return errors

    async def audit_conversation(self, conversation: Conversation) -> AuditOrchestrationResult:
        """
        Audit a single conversation using all configured engines.

        Returns an AuditOrchestrationResult with aggregated findings,
        risk score, and engine execution statuses.
        """
        # Run all engines
        engine_execution_times_ms: dict[str, float] = {}

        rule_start = time.perf_counter()
        rule_result, rule_status, rule_error = self._run_rule_engine(conversation)
        engine_execution_times_ms["rule"] = (time.perf_counter() - rule_start) * 1000

        invariant_start = time.perf_counter()
        invariant_result, invariant_status, invariant_error = self._run_invariant_engine(
            conversation
        )
        engine_execution_times_ms["invariant"] = (time.perf_counter() - invariant_start) * 1000

        semantic_start = time.perf_counter()
        semantic_result, semantic_status, semantic_error = await self._run_semantic_engine(
            conversation
        )
        engine_execution_times_ms["semantic"] = (time.perf_counter() - semantic_start) * 1000

        # Score using risk engine
        risk_start = time.perf_counter()
        risk_result = self.risk_engine.score_conversation(
            rule_result=rule_result,
            invariant_result=invariant_result,
            semantic_result=semantic_result,
        )
        engine_execution_times_ms["risk"] = (time.perf_counter() - risk_start) * 1000

        # Determine overall audit status
        audit_status = self._determine_audit_status(rule_status, invariant_status, semantic_status)

        # Collect warnings and errors
        warnings = self._collect_warnings(
            rule_status,
            invariant_status,
            semantic_status,
            rule_error,
            invariant_error,
            semantic_error,
            semantic_result,
        )
        engine_errors = self._collect_engine_errors(
            rule_status,
            invariant_status,
            semantic_status,
            rule_error,
            invariant_error,
            semantic_error,
        )

        # Build final result
        result = AuditOrchestrationResult(
            conversation_id=conversation.conversation_id,
            audit_status=audit_status,
            normalized_findings=risk_result["normalized_findings"],
            correlated_incidents=risk_result["correlated_incidents"],
            total_finding_count=len(risk_result["normalized_findings"]),
            unique_incident_count=len(risk_result["correlated_incidents"]),
            severity_distribution=risk_result["severity_distribution"],
            overall_risk_score=risk_result["score"],
            risk_classification=risk_result["classification"],
            rule_engine_status=rule_status,
            invariant_engine_status=invariant_status,
            semantic_engine_status=semantic_status,
            engine_errors=engine_errors,
            warnings=warnings,
            engine_execution_times_ms=engine_execution_times_ms,
        )

        return result

    async def audit_batch(self, conversations: list[Conversation]) -> BatchAuditOrchestrationResult:
        """Audit multiple conversations."""
        batch_result = BatchAuditOrchestrationResult()

        for conv in conversations:
            result = await self.audit_conversation(conv)
            batch_result.add_result(result)

        return batch_result

    async def close(self) -> None:
        """Close engine connections (e.g., semantic provider HTTP client)."""
        if isinstance(self._semantic_engine, SemanticEngine):
            await self._semantic_engine.close()


def create_orchestrator(config: EngineConfig | None = None) -> EngineOrchestrator:
    """Factory function to create an engine orchestrator."""
    return EngineOrchestrator(config)
