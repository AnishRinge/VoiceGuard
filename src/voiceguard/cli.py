"""Command-line interface for the VoiceGuard audit pipeline."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from voiceguard.core import EngineOrchestrator
from voiceguard.models import Conversation

DEFAULT_INPUT = Path("data/samples/synthetic_conversations.json")


def _load_conversations(path: Path) -> list[Conversation]:
    """Load conversations from a JSON sample file, skipping invalid records."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    conversations: list[Conversation] = []
    skipped = 0
    for conv_data in data.get("conversations", []):
        try:
            conversations.append(Conversation(**conv_data))
        except Exception:
            skipped += 1

    if skipped:
        print(f"Warning: skipped {skipped} invalid conversation record(s).")
    return conversations


def _summarize(result: Any) -> dict[str, Any]:
    return {
        "conversation_id": result.conversation_id,
        "audit_status": result.audit_status,
        "risk_classification": result.risk_classification,
        "risk_score": result.overall_risk_score,
        "total_findings": result.total_finding_count,
        "unique_incidents": result.unique_incident_count,
        "rule_engine": str(result.rule_engine_status),
        "invariant_engine": str(result.invariant_engine_status),
        "semantic_engine": str(result.semantic_engine_status),
    }


async def _run_audit(input_path: Path) -> list[dict[str, Any]]:
    conversations = _load_conversations(input_path)
    if not conversations:
        print("No conversations loaded.", file=sys.stderr)
        return []

    orchestrator = EngineOrchestrator()
    results: list[dict[str, Any]] = []
    try:
        for conv in conversations:
            result = await orchestrator.audit_conversation(conv)
            results.append(_summarize(result))
    finally:
        await orchestrator.close()
    return results


def main(argv: list[str] | None = None) -> int:
    """Run the VoiceGuard audit pipeline on sample data and print results."""
    parser = argparse.ArgumentParser(
        description="VoiceGuard: audit AI voice agent conversations for safety and policy violations.",
    )
    parser.add_argument(
        "--input",
        default=str(DEFAULT_INPUT),
        help="Path to a JSON file with a top-level 'conversations' list (default: data/samples/synthetic_conversations.json).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write detailed per-conversation results as JSON.",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Input file not found: {input_path}", file=sys.stderr)
        return 1

    results = asyncio.run(_run_audit(input_path))

    print(f"VoiceGuard audit complete: {len(results)} conversation(s) audited from {input_path}")
    print(
        f"{'Conversation ID':<30} {'Status':<12} {'Risk':<12} {'Score':<6} {'Findings':<9} {'Incidents':<10}"
    )
    for r in results:
        print(
            f"{r['conversation_id']:<30} {r['audit_status']:<12} {r['risk_classification']:<12} "
            f"{r['risk_score']:<6} {r['total_findings']:<9} {r['unique_incidents']:<10}"
        )

    total_findings = sum(r["total_findings"] for r in results)
    print(f"\nTotal conversations audited: {len(results)}")
    print(f"Total findings: {total_findings}")

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(results, indent=2))
        print(f"Detailed results written to {out_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
