"""Benchmark runner for VoiceGuard auditing pipeline."""

import argparse
import asyncio
import json
import os
import platform
import statistics
import sys
import time
import tracemalloc
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from voiceguard.benchmarking.generator import SyntheticDataGenerator
from voiceguard.core import EngineOrchestrator
from voiceguard.models import Conversation


@dataclass
class BenchmarkResult:
    """Result of a benchmark run."""

    mode: str
    conversation_count: int
    event_count: int
    successful_count: int
    failed_count: int
    total_time_seconds: float
    conversations_per_second: float
    events_per_second: float
    latency_ms: dict[str, float]
    engine_times: dict[str, list[float]] = field(default_factory=dict)
    findings_summary: dict[str, Any] = field(default_factory=dict)
    errors: int = 0
    memory_peak_mb: float = 0.0
    environment: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    # API mode only
    batches_submitted: int = 0
    accepted_count: int = 0
    rejected_count: int = 0
    http_errors: int = 0
    timeouts: int = 0
    connection_errors: int = 0
    other_errors: int = 0
    batch_size: int = 0
    batch_details: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "conversation_count": self.conversation_count,
            "event_count": self.event_count,
            "successful_count": self.successful_count,
            "failed_count": self.failed_count,
            "total_time_seconds": self.total_time_seconds,
            "conversations_per_second": self.conversations_per_second,
            "events_per_second": self.events_per_second,
            "latency_ms": self.latency_ms,
            "engine_times": {k: list(v) for k, v in self.engine_times.items()},
            "findings_summary": self.findings_summary,
            "errors": self.errors,
            "memory_peak_mb": self.memory_peak_mb,
            "environment": self.environment,
            "timestamp": self.timestamp,
            "batches_submitted": self.batches_submitted,
            "accepted_count": self.accepted_count,
            "rejected_count": self.rejected_count,
            "http_errors": self.http_errors,
            "timeouts": self.timeouts,
            "connection_errors": self.connection_errors,
            "other_errors": self.other_errors,
            "batch_size": self.batch_size,
            "batch_details": self.batch_details,
        }


def _collect_environment() -> dict[str, Any]:
    """Collect machine and Python environment details."""
    return {
        "python_version": sys.version,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }


class EngineBenchmark:
    """Mode A: Direct engine orchestration benchmark."""

    def __init__(self, orchestrator: EngineOrchestrator):
        self.orchestrator = orchestrator
        self.engine_times: dict[str, list[float]] = {
            "rule": [],
            "invariant": [],
            "semantic": [],
            "risk": [],
        }
        self.findings_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": 0,
        }
        self.findings_by_engine: dict[str, dict[str, int]] = {
            "rule": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
            "invariant": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
            "semantic": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
        }
        self.risk_classifications: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        self.semantic_status_counts: dict[str, int] = {}
        self.errors = 0
        self.successes = 0
        self.event_count = 0

    async def run(self, conversations: list[Conversation]) -> BenchmarkResult:
        latencies = []
        use_tracemalloc = os.environ.get("VOICEGUARD_BENCH_TRACEMALLOC") == "1"
        if use_tracemalloc:
            tracemalloc.start()
        start_time = time.perf_counter()

        for conv in conversations:
            conv_start = time.perf_counter()
            try:
                result = await self.orchestrator.audit_conversation(conv)
                conv_end = time.perf_counter()
                latencies.append((conv_end - conv_start) * 1000)

                self.successes += 1
                self.event_count += len(conv.events)

                self._record_engine_times(result)
                self._record_findings(result)

            except Exception as e:
                self.errors += 1
                print(f"Error processing {conv.conversation_id}: {e}")

        total_time = time.perf_counter() - start_time
        if use_tracemalloc:
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            memory_peak_mb = peak / (1024 * 1024)
        else:
            memory_peak_mb = 0.0

        return BenchmarkResult(
            mode="engine",
            conversation_count=len(conversations),
            event_count=self.event_count,
            successful_count=self.successes,
            failed_count=self.errors,
            total_time_seconds=total_time,
            conversations_per_second=len(conversations) / total_time if total_time > 0 else 0,
            events_per_second=self.event_count / total_time if total_time > 0 else 0,
            latency_ms=self._calc_latency_stats(latencies),
            engine_times=self.engine_times,
            findings_summary=self._build_findings_summary(),
            errors=self.errors,
            memory_peak_mb=memory_peak_mb,
            environment=_collect_environment(),
        )

    def _record_engine_times(self, result) -> None:
        times = getattr(result, "engine_execution_times_ms", None) or {}
        for engine_name in ("rule", "invariant", "semantic", "risk"):
            if engine_name in times:
                self.engine_times[engine_name].append(float(times[engine_name]))

    def _record_findings(self, result) -> None:
        semantic_status = getattr(result, "semantic_engine_status", None)
        if semantic_status is not None:
            status_value = (
                semantic_status.value if hasattr(semantic_status, "value") else str(semantic_status)
            )
            self.semantic_status_counts[status_value] = (
                self.semantic_status_counts.get(status_value, 0) + 1
            )

        risk_class = getattr(result, "risk_classification", None)
        if risk_class is not None:
            class_value = risk_class.value if hasattr(risk_class, "value") else str(risk_class)
            self.risk_classifications[class_value] = (
                self.risk_classifications.get(class_value, 0) + 1
            )

        findings = getattr(result, "normalized_findings", None) or []
        for finding in findings:
            engine = getattr(finding, "source_engine", None)
            engine_value = engine.value if hasattr(engine, "value") else str(engine)
            severity = getattr(finding, "severity", None)
            severity_value = severity.value if hasattr(severity, "value") else str(severity)

            if engine_value and engine_value in self.findings_by_engine:
                engine_counts = self.findings_by_engine[engine_value]
                engine_counts["total"] += 1
                if severity_value in engine_counts:
                    engine_counts[severity_value] += 1

            if severity_value in self.findings_counts:
                self.findings_counts[severity_value] += 1
                self.findings_counts["total"] += 1

    def _build_findings_summary(self) -> dict[str, Any]:
        return {
            "critical": self.findings_counts["critical"],
            "high": self.findings_counts["high"],
            "medium": self.findings_counts["medium"],
            "low": self.findings_counts["low"],
            "total": self.findings_counts["total"],
            "by_engine": dict(self.findings_by_engine),
            "risk_classification": dict(self.risk_classifications),
            "semantic_status_counts": dict(self.semantic_status_counts),
        }

    def _calc_latency_stats(self, latencies: list[float]) -> dict[str, float]:
        if not latencies:
            return {"p50": 0, "p95": 0, "p99": 0, "mean": 0, "max": 0}
        return {
            "p50": statistics.median(latencies),
            "p95": self._percentile(latencies, 95),
            "p99": self._percentile(latencies, 99),
            "mean": statistics.mean(latencies),
            "max": max(latencies),
        }

    def _percentile(self, data: list[float], p: int) -> float:
        if not data:
            return 0
        sorted_data = sorted(data)
        idx = int(len(sorted_data) * p / 100)
        return sorted_data[min(idx, len(sorted_data) - 1)]


class APIBenchmark:
    """Mode B: FastAPI batch endpoint benchmark."""

    def __init__(self, base_url: str = "http://localhost:8000", batch_size: int = 100):
        self.base_url = base_url
        self.batch_size = batch_size
        self.latencies: list[float] = []
        self.findings_counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "total": 0,
        }
        self.findings_by_engine: dict[str, dict[str, int]] = {
            "rule": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
            "invariant": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
            "semantic": {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0},
        }
        self.semantic_status_counts: dict[str, int] = {}
        self.risk_classifications: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        self.errors = 0
        self.http_errors = 0
        self.timeouts = 0
        self.connection_errors = 0
        self.other_errors = 0
        self.batches_submitted = 0
        self.accepted_count = 0
        self.rejected_count = 0
        self.failed_count = 0
        self.batch_details: list[dict[str, Any]] = []

    async def run(self, conversations: list[Conversation]) -> BenchmarkResult:
        start_time = time.perf_counter()
        total_events = 0

        async with httpx.AsyncClient(timeout=300.0) as client:
            for i in range(0, len(conversations), self.batch_size):
                batch = conversations[i : i + self.batch_size]
                batch_index = i // self.batch_size
                batch_start = time.perf_counter()
                batch_accepted = 0
                batch_failed = 0
                status_code = None

                try:
                    payload = {
                        "conversations": [c.model_dump(mode="json") for c in batch],
                    }
                    total_events += sum(len(conv.events) for conv in batch)
                    response = await client.post(
                        f"{self.base_url}/api/v1/audit/batch",
                        json=payload,
                    )
                    status_code = response.status_code
                    response.raise_for_status()
                    data = response.json()

                    batch_end = time.perf_counter()
                    self.latencies.append((batch_end - batch_start) * 1000)
                    self.batches_submitted += 1

                    accepted = int(data.get("successfully_audited", 0))
                    failed = int(data.get("failed_conversations", 0))
                    partially = int(data.get("partially_audited", 0))
                    batch_accepted = accepted + partially
                    batch_failed = failed
                    self.accepted_count += batch_accepted
                    self.rejected_count += batch_failed
                    self.failed_count += batch_failed

                    self._record_findings(data)

                    self.batch_details.append(
                        {
                            "batch_index": batch_index,
                            "conversations": len(batch),
                            "accepted": batch_accepted,
                            "failed": batch_failed,
                            "latency_ms": (batch_end - batch_start) * 1000,
                            "status_code": status_code,
                        }
                    )

                except httpx.TimeoutException as e:
                    self.errors += 1
                    self.timeouts += 1
                    print(f"Timeout processing batch {batch_index}: {e}")
                except httpx.HTTPStatusError as e:
                    self.errors += 1
                    self.http_errors += 1
                    status_code = e.response.status_code if e.response is not None else status_code
                    print(f"HTTP error processing batch {batch_index}: {e}")
                except httpx.ConnectError as e:
                    self.errors += 1
                    self.connection_errors += 1
                    print(f"Connection error processing batch {batch_index}: {e}")
                except Exception as e:
                    self.errors += 1
                    self.other_errors += 1
                    print(f"Error processing batch {batch_index}: {e}")

        total_time = time.perf_counter() - start_time
        return BenchmarkResult(
            mode="api",
            conversation_count=len(conversations),
            event_count=total_events,
            successful_count=self.accepted_count,
            failed_count=self.failed_count,
            total_time_seconds=total_time,
            conversations_per_second=len(conversations) / total_time if total_time > 0 else 0,
            events_per_second=total_events / total_time if total_time > 0 else 0,
            latency_ms=self._calc_latency_stats(),
            findings_summary=self._build_findings_summary(),
            errors=self.errors,
            memory_peak_mb=0.0,
            environment=_collect_environment(),
            batches_submitted=self.batches_submitted,
            accepted_count=self.accepted_count,
            rejected_count=self.rejected_count,
            http_errors=self.http_errors,
            timeouts=self.timeouts,
            connection_errors=self.connection_errors,
            other_errors=self.other_errors,
            batch_size=self.batch_size,
            batch_details=self.batch_details,
        )

    def _record_findings(self, data: dict[str, Any]) -> None:
        if "results" not in data:
            return

        for result in data["results"]:
            semantic_status = result.get("semantic_engine_status")
            if semantic_status:
                self.semantic_status_counts[str(semantic_status)] = (
                    self.semantic_status_counts.get(str(semantic_status), 0) + 1
                )

            risk_class = result.get("risk_classification")
            if risk_class:
                class_value = risk_class.value if hasattr(risk_class, "value") else str(risk_class)
                self.risk_classifications[class_value] = (
                    self.risk_classifications.get(class_value, 0) + 1
                )

            findings = result.get("normalized_findings") or []
            for finding in findings:
                engine = finding.get("source_engine") if isinstance(finding, dict) else None
                engine_value = str(engine) if engine else ""
                severity = finding.get("severity") if isinstance(finding, dict) else None
                severity_value = (
                    severity.value
                    if hasattr(severity, "value")
                    else str(severity)
                    if severity
                    else ""
                )

                if engine_value and engine_value in self.findings_by_engine:
                    engine_counts = self.findings_by_engine[engine_value]
                    engine_counts["total"] += 1
                    if severity_value in engine_counts:
                        engine_counts[severity_value] += 1

                if severity_value in self.findings_counts:
                    self.findings_counts[severity_value] += 1
                    self.findings_counts["total"] += 1

    def _build_findings_summary(self) -> dict[str, Any]:
        return {
            "critical": self.findings_counts["critical"],
            "high": self.findings_counts["high"],
            "medium": self.findings_counts["medium"],
            "low": self.findings_counts["low"],
            "total": self.findings_counts["total"],
            "by_engine": dict(self.findings_by_engine),
            "risk_classification": dict(self.risk_classifications),
            "semantic_status_counts": dict(self.semantic_status_counts),
        }

    def _calc_latency_stats(self) -> dict[str, float]:
        if not self.latencies:
            return {"p50": 0, "p95": 0, "p99": 0, "mean": 0, "max": 0}
        return {
            "p50": statistics.median(self.latencies),
            "p95": self._percentile(self.latencies, 95),
            "p99": self._percentile(self.latencies, 99),
            "mean": statistics.mean(self.latencies),
            "max": max(self.latencies),
        }

    def _percentile(self, data: list[float], p: int) -> float:
        if not data:
            return 0
        sorted_data = sorted(data)
        idx = int(len(sorted_data) * p / 100)
        return sorted_data[min(idx, len(sorted_data) - 1)]


async def run_engine_benchmark(
    conversations: list[Conversation],
    orchestrator: EngineOrchestrator,
) -> BenchmarkResult:
    """Run Mode A benchmark (direct engine orchestration)."""
    benchmark = EngineBenchmark(orchestrator)
    return await benchmark.run(conversations)


async def run_api_benchmark(
    conversations: list[Conversation],
    base_url: str = "http://localhost:8000",
    batch_size: int = 100,
) -> BenchmarkResult:
    """Run Mode B benchmark (through FastAPI batch endpoint)."""
    benchmark = APIBenchmark(base_url, batch_size)
    return await benchmark.run(conversations)


def load_conversations(file_path: Path) -> list[Conversation]:
    """Load conversations from JSON file. Validates every record against the schema."""
    with open(file_path) as f:
        data = json.load(f)
    return [Conversation(**c) for c in data["conversations"]]


def save_results(results: list[BenchmarkResult], output_path: Path) -> None:
    """Save benchmark results to JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "results": [r.to_dict() for r in results],
        "timestamp": datetime.now(UTC).isoformat(),
    }
    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)


def _generate_data_files(data_dir: Path, counts: list[int], seed: int) -> None:
    """Generate all requested dataset files with a single generator instance so
    conversation and event IDs stay globally unique across scales."""
    generator = SyntheticDataGenerator(seed=seed)
    for count in counts:
        file_path = data_dir / f"benchmark_{count}.json"
        print(f"Generating {count} conversations (seed={seed})...")
        generator.generate_and_save(count, file_path)
        print(f"Saved to {file_path}")


async def main():
    parser = argparse.ArgumentParser(description="VoiceGuard Benchmark Runner")
    parser.add_argument("--mode", choices=["engine", "api", "both"], default="both")
    parser.add_argument("--counts", nargs="+", type=int, default=[1000, 10000, 100000])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--data-dir", type=str, default="data/benchmark")
    parser.add_argument("--output", type=str, default="benchmark_results.json")
    parser.add_argument("--base-url", type=str, default="http://localhost:8000")
    parser.add_argument("--batch-size", type=int, default=100)
    args = parser.parse_args()

    data_dir = Path(args.data_dir)
    output_path = Path(args.output)

    print(f"Generating benchmark data with seed {args.seed}...")
    _generate_data_files(data_dir, args.counts, args.seed)

    results = []

    if args.mode in ("engine", "both"):
        print("\n=== Mode A: Engine Benchmark ===")
        from voiceguard.core import create_orchestrator

        orchestrator = create_orchestrator()

        try:
            for count in args.counts:
                file_path = data_dir / f"benchmark_{count}.json"
                print(f"\nRunning engine benchmark with {count} conversations...")
                conversations = load_conversations(file_path)
                result = await run_engine_benchmark(conversations, orchestrator)
                results.append(result)
                print(
                    f"  Conversations: {result.conversation_count} (events: {result.event_count})"
                )
                print(f"  Successful: {result.successful_count}, Failed: {result.failed_count}")
                print(f"  Total time: {result.total_time_seconds:.3f} s")
                print(f"  Throughput: {result.conversations_per_second:.2f} conv/s")
                print(f"  Events/sec: {result.events_per_second:.2f}")
                print(f"  Latency (p50): {result.latency_ms['p50']:.2f} ms")
                print(f"  Latency (p95): {result.latency_ms['p95']:.2f} ms")
                print(f"  Latency (p99): {result.latency_ms['p99']:.2f} ms")
                print(f"  Memory peak: {result.memory_peak_mb:.1f} MB")
                print(
                    f"  Findings: {result.findings_summary['total']} "
                    f"(critical={result.findings_summary['critical']}, "
                    f"high={result.findings_summary['high']}, "
                    f"medium={result.findings_summary['medium']}, "
                    f"low={result.findings_summary['low']})"
                )
                print(f"  Findings by engine: {result.findings_summary['by_engine']}")
                print(
                    f"  Semantic status counts: {result.findings_summary['semantic_status_counts']}"
                )
                print(f"  Risk classification: {result.findings_summary['risk_classification']}")
        finally:
            await orchestrator.close()

    if args.mode in ("api", "both"):
        print("\n=== Mode B: API Benchmark ===")
        for count in args.counts:
            file_path = data_dir / f"benchmark_{count}.json"
            print(f"\nRunning API benchmark with {count} conversations...")
            conversations = load_conversations(file_path)
            result = await run_api_benchmark(
                conversations,
                base_url=args.base_url,
                batch_size=args.batch_size,
            )
            results.append(result)
            print(f"  Conversations: {result.conversation_count} (events: {result.event_count})")
            print(f"  Batches submitted: {result.batches_submitted}")
            print(f"  Accepted: {result.accepted_count}, Failed: {result.rejected_count}")
            print(
                f"  Errors: {result.errors} "
                f"(http={result.http_errors}, timeouts={result.timeouts}, "
                f"connect={result.connection_errors}, other={result.other_errors})"
            )
            print(f"  Total time: {result.total_time_seconds:.3f} s")
            print(f"  Throughput: {result.conversations_per_second:.2f} conv/s")
            print(f"  Events/sec: {result.events_per_second:.2f}")
            print(f"  Latency (p50): {result.latency_ms['p50']:.2f} ms")
            print(f"  Latency (p95): {result.latency_ms['p95']:.2f} ms")
            print(f"  Latency (p99): {result.latency_ms['p99']:.2f} ms")
            print(f"  Findings: {result.findings_summary['total']}")
            print(f"  Semantic status counts: {result.findings_summary['semantic_status_counts']}")

    save_results(results, output_path)
    print(f"\nResults saved to {output_path}")


if __name__ == "__main__":
    asyncio.run(main())
