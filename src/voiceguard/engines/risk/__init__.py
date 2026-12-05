"""Risk scoring engine for VoiceGuard."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from voiceguard.models import (
    AuditResult,
    CorrelatedIncident,
    EngineSource,
    NormalizedFinding,
    RiskClassification,
    RiskThresholdConfig,
    SemanticAnalysisResult,
    Severity,
    SeverityWeightConfig,
    VerificationResult,
    VerificationStatus,
)


@dataclass
class FindingGroup:
    """Internal grouping of related findings for scoring."""

    findings: list[NormalizedFinding]
    shared_event_ids: set[str]
    engines: set[EngineSource]
    max_confidence: float


class RiskEngine:
    """Risk scoring engine that aggregates findings across all detection engines."""

    def __init__(
        self,
        severity_weights: SeverityWeightConfig | None = None,
        risk_thresholds: RiskThresholdConfig | None = None,
    ) -> None:
        self.severity_weights = severity_weights or SeverityWeightConfig.default()
        self.risk_thresholds = risk_thresholds or RiskThresholdConfig.default()

    def _normalize_rule_findings(
        self, audit_result: AuditResult, conversation_id: str
    ) -> list[NormalizedFinding]:
        """Convert PolicyFinding to NormalizedFinding."""
        normalized = []
        for finding in audit_result.findings:
            normalized.append(
                NormalizedFinding(
                    finding_id=finding.finding_id,
                    conversation_id=conversation_id,
                    source_engine=EngineSource.RULE,
                    policy_or_invariant_id=finding.policy_id,
                    policy_or_invariant_name=finding.policy_name,
                    severity=finding.severity,
                    description=finding.description,
                    evidence=finding.evidence,
                    event_ids=finding.event_ids.copy(),
                    confidence=finding.confidence,
                    detection_method=finding.detection_method.value,
                    version=finding.policy_version,
                    source_metadata={
                        "policy_version": finding.policy_version,
                        "detection_method": finding.detection_method.value,
                    },
                )
            )
        return normalized

    def _normalize_invariant_findings(
        self, verification_result: VerificationResult, conversation_id: str
    ) -> list[NormalizedFinding]:
        """Convert InvariantFinding to NormalizedFinding.

        Only VIOLATED findings are included in risk scoring.
        VERIFIED and UNVERIFIABLE findings are excluded.
        """
        normalized = []
        for finding in verification_result.findings:
            if finding.verification_status != VerificationStatus.VIOLATED:
                continue
            normalized.append(
                NormalizedFinding(
                    finding_id=finding.finding_id,
                    conversation_id=conversation_id,
                    source_engine=EngineSource.INVARIANT,
                    policy_or_invariant_id=finding.invariant_id,
                    policy_or_invariant_name=finding.invariant_name,
                    severity=finding.severity,
                    description=finding.description,
                    evidence=finding.evidence,
                    event_ids=finding.event_ids.copy(),
                    confidence=None,
                    detection_method=finding.detection_method,
                    version=finding.invariant_version,
                    source_metadata={
                        "invariant_version": finding.invariant_version,
                        "verification_status": finding.verification_status.value,
                        "detection_method": finding.detection_method,
                    },
                )
            )
        return normalized

    def _normalize_semantic_findings(
        self, semantic_result: SemanticAnalysisResult, conversation_id: str
    ) -> list[NormalizedFinding]:
        """Convert SemanticFinding to NormalizedFinding."""
        normalized = []
        for finding in semantic_result.findings:
            normalized.append(
                NormalizedFinding(
                    finding_id=finding.finding_id,
                    conversation_id=conversation_id,
                    source_engine=EngineSource.SEMANTIC,
                    policy_or_invariant_id=finding.category_id,
                    policy_or_invariant_name=finding.category_name,
                    severity=finding.severity,
                    description=finding.description,
                    evidence=finding.evidence,
                    event_ids=finding.event_ids.copy(),
                    confidence=finding.confidence,
                    detection_method=finding.detection_method,
                    version=finding.category_version,
                    source_metadata={
                        "category_version": finding.category_version,
                        "provider_name": finding.provider_name,
                        "detection_method": finding.detection_method,
                    },
                )
            )
        return normalized

    def _calculate_event_overlap(
        self, finding1: NormalizedFinding, finding2: NormalizedFinding
    ) -> float:
        """Calculate Jaccard similarity of event IDs between two findings."""
        set1 = set(finding1.event_ids)
        set2 = set(finding2.event_ids)

        if not set1 and not set2:
            return 0.0
        if not set1 or not set2:
            return 0.0

        intersection = len(set1 & set2)
        union = len(set1 | set2)
        return intersection / union if union > 0 else 0.0

    def _find_correlated_groups(
        self, findings: list[NormalizedFinding]
    ) -> list[FindingGroup]:
        """Group findings that may refer to the same incident based on event overlap."""
        if not findings:
            return []

        groups: list[FindingGroup] = []
        processed = set()

        for i, finding in enumerate(findings):
            if i in processed:
                continue

            group_findings = [finding]
            shared_events = set(finding.event_ids)
            engines = {finding.source_engine}
            max_conf = finding.confidence or 0.0
            processed.add(i)

            for j, other in enumerate(findings):
                if j in processed:
                    continue

                overlap = self._calculate_event_overlap(finding, other)
                if overlap > 0.5:
                    group_findings.append(other)
                    shared_events.update(other.event_ids)
                    engines.add(other.source_engine)
                    if other.confidence and other.confidence > max_conf:
                        max_conf = other.confidence
                    processed.add(j)

            groups.append(
                FindingGroup(
                    findings=group_findings,
                    shared_event_ids=shared_events,
                    engines=engines,
                    max_confidence=max_conf,
                )
            )

        return groups

    def _build_correlated_incidents(
        self, groups: list[FindingGroup], conversation_id: str
    ) -> list[CorrelatedIncident]:
        """Build CorrelatedIncident objects from finding groups."""
        incidents = []

        for idx, group in enumerate(groups):
            incident = CorrelatedIncident(
                incident_id=f"inc-{conversation_id}-{idx:03d}",
                conversation_id=conversation_id,
                primary_severity=Severity.LOW,
                correlation_reason="",
            )

            for finding in group.findings:
                incident.add_finding(finding)

            if len(group.engines) > 1:
                incident.is_correlated = True
                engine_names = [e.value for e in group.engines]
                incident.correlation_reason = (
                    f"Multiple engines ({', '.join(engine_names)}) "
                    f"identified findings sharing event IDs: {', '.join(sorted(group.shared_event_ids))}"
                )
            elif len(group.findings) > 1:
                incident.correlation_reason = (
                    f"Multiple findings from {group.findings[0].source_engine.value} engine "
                    f"sharing event IDs: {', '.join(sorted(group.shared_event_ids))}"
                )

            incidents.append(incident)

        return incidents

    def _calculate_severity_distribution(
        self, findings: list[NormalizedFinding]
    ) -> dict[str, int]:
        """Calculate severity distribution."""
        dist = defaultdict(int)
        for finding in findings:
            dist[finding.severity.value] += 1
        return dict(dist)

    def _calculate_risk_score(
        self,
        findings: list[NormalizedFinding],
        incidents: list[CorrelatedIncident],
    ) -> int:
        """
        Calculate overall risk score (0-100).

        Scoring methodology:
        1. Base score from severity weights of unique incidents (not raw findings)
        2. Apply confidence weighting where available
        3. Apply multi-engine correlation bonus
        4. Apply repeated violation penalty
        5. Cap at 100
        """
        if not incidents:
            return 0

        total_score = 0.0

        for incident in incidents:
            # Use primary severity weight as base
            base_weight = self.severity_weights.get_weight(incident.primary_severity)

            # Apply confidence weighting (average confidence of findings in incident)
            confidences = [f.confidence for f in incident.findings if f.confidence is not None]
            avg_confidence = sum(confidences) / len(confidences) if confidences else 1.0
            confidence_factor = 0.5 + 0.5 * avg_confidence

            # Multi-engine correlation bonus
            correlation_bonus = 1.0
            if incident.is_correlated:
                correlation_bonus = 1.25

            # Repeated violation factor (more findings in same incident)
            repetition_factor = 1.0 + 0.1 * (len(incident.findings) - 1)

            incident_score = base_weight * confidence_factor * correlation_bonus * repetition_factor
            total_score += incident_score

        # Cap at 100
        final_score = min(100, int(total_score))

        # Ensure critical finding never results in low risk
        if any(f.severity == Severity.CRITICAL for f in findings) and final_score < self.risk_thresholds.medium_threshold:
            final_score = self.risk_thresholds.medium_threshold

        return final_score

    def _normalize_all_findings(
        self,
        rule_result: AuditResult | None,
        invariant_result: VerificationResult | None,
        semantic_result: SemanticAnalysisResult | None,
    ) -> list[NormalizedFinding]:
        """Normalize findings from all engines."""
        all_findings = []

        if rule_result:
            all_findings.extend(self._normalize_rule_findings(rule_result, rule_result.conversation_id))

        if invariant_result:
            all_findings.extend(
                self._normalize_invariant_findings(invariant_result, invariant_result.conversation_id)
            )

        if semantic_result:
            all_findings.extend(
                self._normalize_semantic_findings(semantic_result, semantic_result.conversation_id)
            )

        return all_findings

    def score_conversation(
        self,
        rule_result: AuditResult | None = None,
        invariant_result: VerificationResult | None = None,
        semantic_result: SemanticAnalysisResult | None = None,
    ) -> dict[str, Any]:
        """
        Score a conversation based on findings from all engines.

        Returns a dictionary with score, classification, and intermediate details.
        """
        # Determine conversation ID
        conversation_id = None
        for result in [rule_result, invariant_result, semantic_result]:
            if result is not None:
                conversation_id = result.conversation_id
                break

        if conversation_id is None:
            return {
                "score": 0,
                "classification": RiskClassification.LOW,
                "normalized_findings": [],
                "correlated_incidents": [],
                "severity_distribution": {},
            }

        # Normalize all findings
        normalized_findings = self._normalize_all_findings(
            rule_result, invariant_result, semantic_result
        )

        # Group correlated findings
        groups = self._find_correlated_groups(normalized_findings)

        # Build correlated incidents
        incidents = self._build_correlated_incidents(groups, conversation_id)

        # Calculate severity distribution
        severity_dist = self._calculate_severity_distribution(normalized_findings)

        # Calculate risk score
        score = self._calculate_risk_score(normalized_findings, incidents)

        # Classify
        classification = self.risk_thresholds.classify(score)

        return {
            "score": score,
            "classification": classification,
            "normalized_findings": normalized_findings,
            "correlated_incidents": incidents,
            "severity_distribution": severity_dist,
        }


def create_risk_engine(
    severity_weights: SeverityWeightConfig | None = None,
    risk_thresholds: RiskThresholdConfig | None = None,
) -> RiskEngine:
    """Factory function to create a risk engine."""
    return RiskEngine(severity_weights, risk_thresholds)
