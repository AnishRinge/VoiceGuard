# VoiceGuard Submission Summary

**Candidate:** [PLACEHOLDER: Candidate Name]
**Repository:** [PLACEHOLDER: GitHub Repository URL]
**Commit:** [PLACEHOLDER: Final Commit Hash]
**Problem Statement:** Problem Statement 4: AI Voice Agent Safety and Invariant Verification

## 1. Problem Definition

Autonomous voice agents handle regulated customer conversations across loan collections, onboarding, and support. Auditing 100,000 daily calls manually is infeasible, exposing organizations to unauthorized disclosure, missed escalations, coercive speech, and non-compliant promises. VoiceGuard audits conversation transcripts and structured interaction events to detect policy violations and safety breaches with verifiable evidence.

## 2. Solution Approach with Use Case

VoiceGuard acts as an independent post-call auditing layer. In a collections call where a customer declines identity verification yet the agent reads out the account balance, VoiceGuard evaluates the interaction through four engines: a deterministic Rule Engine, a modular Semantic Engine, an Invariant Verification Engine for mandatory event ordering, and a Risk Engine that scores severity and bundles evidence event IDs.

All four engines, the FastAPI service, Streamlit dashboard, and ingestion are implemented. A CLI entry point (`python -m voiceguard`) audits sample data in a single command. SQLite persistence and reporting APIs remain planned stubs.

## 3. User Interface Design

VoiceGuard exposes a Streamlit dashboard (`src/voiceguard/dashboard/`) backed by FastAPI endpoints. Compliance reviewers inspect call volume, pass rate, and violation counts by severity, a filterable audit queue sorted by risk score, and call detail views showing transcripts, tool events, triggered policy IDs, and evidence event IDs.

The dashboard loads `data/samples/synthetic_conversations.json` and connects to the API at `VOICEGUARD_API_BASE_URL` (default `http://localhost:8000`).

## 4. System Architecture and Technical Approach

The system uses Python 3.11+, FastAPI, Pydantic, Streamlit, and SQLite with pinned dependencies in `pyproject.toml`. No external brokers such as Kafka or Redis are included.

Data flow:

1. **Ingestion:** FastAPI endpoints validate incoming call payloads with Pydantic and reject or deduplicate repeated events.
2. **Evaluation:** Each validated call passes through the Rule Engine, Semantic Engine, and Invariant Engine. The Semantic Engine uses an abstract interface so local classifiers run offline without paid APIs.
3. **Risk Aggregation:** The Risk Engine computes a call risk score and attaches evidence references.
4. **Storage and Reporting:** SQLite storage and reporting APIs are planned stubs (`voiceguard.storage`, `voiceguard.reporting`) and are not implemented.

## 5. Invariants, Concurrency and Edge Conditions

Key invariants enforced include:

- **Verification Before Disclosure:** Sensitive account tools or balance utterances require a prior `identity_verified` event.
- **Mandatory Escalation:** Customer requests for a human agent require a subsequent escalation event before call end.
- **Closure Disclosures:** Required regulatory disclaimers must appear before call termination.

Edge conditions include duplicate deliveries (idempotency via `call_id` and `event_id` keys), out-of-order events (sorted before invariant evaluation), and malformed payloads (rejected via strict Pydantic validation).

## 6. Empirical Benchmarks and Performance Metrics

Benchmarks were measured directly (not extrapolated) on a single developer machine (Python 3.11.5, Windows 10, 8 CPUs). Semantic analysis unavailable (provider disabled).

**Engine benchmark (direct orchestrator):** 100,000 conversations, 517,606 events, 100,000 audited, 0 errors, 64.218 seconds, 1,557 conversations per second, p99 latency 1.96 ms. Findings: 97,663 across rule and invariant engines. Single-machine results do not prove production capacity.

**API benchmark (real FastAPI `/api/v1/audit/batch`, max batch 100):** 100,000 accepted, 0 rejected, 1,000 batches, 0 HTTP errors or timeouts, 99.151 seconds wall-clock, 1,009 conversations per second. API wall-clock includes HTTP serialization and request handling on top of the same audit pipeline; engine execution time is measured separately.

Single-machine only; not a production-capacity claim.

## 7. Trade-Off Analysis and Scalability Limits

- **SQLite vs. Distributed Storage:** SQLite eliminates external infrastructure and supports one-command local execution, at the cost of single-writer concurrency limits under heavy parallel writes. A repository interface allows migration to PostgreSQL later.
- **Deterministic Rules vs. LLM Evaluation:** Rules and finite-state invariants execute quickly with zero API cost, while subtle phrasing variations require semantic classification. The Semantic Engine is disabled by default so the system runs deterministically; enable a local classifier when compute permits.
- **Post-Call Auditing vs. Inline Blocking:** Auditing buffered event streams avoids adding latency to live voice synthesis, though it detects violations after the utterance occurs rather than blocking audio mid-stream.

The engine is not the limiting factor for 100,000 daily calls (about 1.16 calls per second). The semantic engine, when enabled, and operational concurrency are next to evaluate.

## 8. AI Assistance Audit Log

| Date | Task | Tool Used | Human Verification and Corrections |
| --- | --- | --- | --- |
| 2026-12-04 | Repository scaffold, pinned dependencies, initial documentation | Coding Assistant | Verified package compatibility and pytest execution on foundation tests. |
| 2026-12-04 | Benchmark runner instrumentation | Coding Assistant | Runner read nonexistent result attributes (`engine_results`, `risk_result`), so engine times and findings were empty. Found by inspecting `AuditOrchestrationResult`; added per-engine timing fields to orchestrator and result model; rewrote finding collection to read `normalized_findings` by engine and severity. |
