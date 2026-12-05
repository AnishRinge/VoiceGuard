"""Adversarial test runner for VoiceGuard validation."""

import asyncio
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from voiceguard.benchmarking import load_conversations
from voiceguard.core import EngineOrchestrator, create_orchestrator
from voiceguard.models import (
    Conversation,
)


@dataclass
class AdversarialTestResult:
    """Result of an adversarial test."""

    conversation_id: str
    description: str
    expected_findings: list[str]
    expected_severity: str | None
    actual_findings: list[str] = field(default_factory=list)
    actual_severities: list[str] = field(default_factory=list)
    passed: bool = False
    error: str | None = None


class AdversarialTestRunner:
    """Runs adversarial tests against the orchestration pipeline."""

    def __init__(self, orchestrator: EngineOrchestrator):
        self.orchestrator = orchestrator
        self.results: list[AdversarialTestResult] = []

    async def run_all(self, conversations: list[Conversation]) -> list[AdversarialTestResult]:
        """Run all adversarial tests."""
        self.results = []

        for conv in conversations:
            result = await self._run_single(conv)
            self.results.append(result)

        return self.results

    async def _run_single(self, conv: Conversation) -> AdversarialTestResult:
        """Run a single adversarial test."""
        # Find the test definition
        test_def = self._find_test_definition(conv.conversation_id)

        result = AdversarialTestResult(
            conversation_id=conv.conversation_id,
            description=test_def.get("description", "") if test_def else "Unknown test",
            expected_findings=test_def.get("expected_findings", []) if test_def else [],
            expected_severity=test_def.get("expected_severity").value if test_def and test_def.get("expected_severity") else None,
        )

        try:
            audit_result = await self.orchestrator.audit_conversation(conv)

            # Extract actual findings
            actual_finding_ids = []
            actual_severities = []

            if hasattr(audit_result, "normalized_findings") and audit_result.normalized_findings:
                for f in audit_result.normalized_findings:
                    actual_finding_ids.append(f.policy_or_invariant_id)
                    actual_severities.append(f.severity.value)

            result.actual_findings = actual_finding_ids
            result.actual_severities = actual_severities

            # Check if test passed
            result.passed = self._evaluate_test(result, test_def)

        except Exception as e:
            result.error = str(e)
            result.passed = False

        return result

    def _find_test_definition(self, conversation_id: str) -> dict[str, Any] | None:
        """Find test definition by conversation ID."""
        from tests.adversarial.dataset import ADVERSARIAL_CONVERSATIONS
        for adv in ADVERSARIAL_CONVERSATIONS:
            if adv["id"] == conversation_id:
                return adv
        return None

    def _evaluate_test(self, result: AdversarialTestResult, test_def: dict[str, Any] | None) -> bool:
        """Evaluate if test passed based on expectations."""
        if not test_def:
            return False

        expected_findings = set(test_def.get("expected_findings", []))
        actual_findings = set(result.actual_findings)

        # For negative controls (should NOT trigger findings)
        if not expected_findings:
            return len(actual_findings) == 0

        # Check if all expected findings are present
        missing = expected_findings - actual_findings
        if missing:
            print(f"  MISSING findings for {result.conversation_id}: {missing}")
            return False

        # Check severity if specified
        expected_severity = test_def.get("expected_severity")
        if expected_severity and result.actual_severities:
            max_actual_severity = max(
                result.actual_severities,
                key=lambda s: {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(s, -1)
            )
            expected_severity_value = expected_severity.value if hasattr(expected_severity, "value") else expected_severity
            severity_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
            if severity_order.get(max_actual_severity, -1) < severity_order.get(expected_severity_value, -1):
                print(f"  SEVERITY MISMATCH for {result.conversation_id}: expected >= {expected_severity_value}, got {max_actual_severity}")
                return False

        return True

    def generate_report(self) -> dict[str, Any]:
        """Generate test report."""
        total = len(self.results)
        passed = sum(1 for r in self.results if r.passed)
        failed = total - passed
        errors = sum(1 for r in self.results if r.error)

        by_category = {}
        for r in self.results:
            cat = r.conversation_id.split("-")[1] if "-" in r.conversation_id else "unknown"
            if cat not in by_category:
                by_category[cat] = {"total": 0, "passed": 0, "failed": 0}
            by_category[cat]["total"] += 1
            if r.passed:
                by_category[cat]["passed"] += 1
            else:
                by_category[cat]["failed"] += 1

        return {
            "summary": {
                "total": total,
                "passed": passed,
                "failed": failed,
                "errors": errors,
                "pass_rate": passed / total if total > 0 else 0,
            },
            "by_category": by_category,
            "details": [
                {
                    "conversation_id": r.conversation_id,
                    "description": r.description,
                    "expected_findings": r.expected_findings,
                    "actual_findings": r.actual_findings,
                    "passed": r.passed,
                    "error": r.error,
                }
                for r in self.results
            ],
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def print_summary(self) -> None:
        """Print test summary."""
        report = self.generate_report()
        summary = report["summary"]

        print("\n=== Adversarial Test Results ===")
        print(f"Total: {summary['total']}")
        print(f"Passed: {summary['passed']}")
        print(f"Failed: {summary['failed']}")
        print(f"Errors: {summary['errors']}")
        print(f"Pass Rate: {summary['pass_rate']:.1%}")

        print("\nBy Category:")
        for cat, stats in report["by_category"].items():
            print(f"  {cat}: {stats['passed']}/{stats['total']} passed")

        print("\nFailures:")
        for detail in report["details"]:
            if not detail["passed"]:
                print(f"  FAIL: {detail['conversation_id']} - {detail['description']}")
                print(f"    Expected: {detail['expected_findings']}")
                print(f"    Actual:   {detail['actual_findings']}")
                if detail["error"]:
                    print(f"    Error: {detail['error']}")


async def main():
    import argparse

    parser = argparse.ArgumentParser(description="VoiceGuard Adversarial Test Runner")
    parser.add_argument("--data", type=str, default="tests/adversarial/adversarial_conversations.json")
    parser.add_argument("--output", type=str, default="adversarial_results.json")
    parser.add_argument("--generate-data", action="store_true", help="Generate adversarial dataset first")
    args = parser.parse_args()

    if args.generate_data:
        from tests.adversarial.dataset import save_adversarial_dataset
        save_adversarial_dataset(Path(args.data))
        print(f"Generated adversarial dataset at {args.data}")

    # Load conversations
    conversations = load_conversations(Path(args.data))
    print(f"Loaded {len(conversations)} adversarial conversations")

    # Create orchestrator
    orchestrator = create_orchestrator()

    # Run tests
    runner = AdversarialTestRunner(orchestrator)
    await runner.run_all(conversations)

    # Print summary
    runner.print_summary()

    # Save results
    report = runner.generate_report()
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"\nResults saved to {output_path}")

    # Exit with error code if any tests failed
    if report["summary"]["failed"] > 0 or report["summary"]["errors"] > 0:
        exit(1)


if __name__ == "__main__":
    asyncio.run(main())
