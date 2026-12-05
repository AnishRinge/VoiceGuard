# VoiceGuard Architecture

This document describes the module boundaries, data contracts, processing pipeline, and operational design of VoiceGuard.

## Implementation Status

- **Implemented:** `voiceguard.config` (Pydantic settings), `voiceguard.api.app` (FastAPI `/health`, `/api/v1/policies`, `/api/v1/audit`, `/api/v1/audit/batch` endpoints), `voiceguard.models` (Pydantic v2 domain models), `voiceguard.ingestion` (conversation ingestion and deduplication), `voiceguard.engines.rules` (deterministic Rule Engine with 8 policies P001-P008), `voiceguard.engines.invariants` (deterministic Invariant Engine with 6 invariants INV001-INV006), `voiceguard.engines.semantic` (Semantic Engine with provider abstraction), `voiceguard.engines.risk` (Risk Engine with scoring and correlation), `voiceguard.core` (Engine Orchestrator), `voiceguard.dashboard` (Streamlit UI with Overview, Single Audit, Batch Audit, Configuration pages).
- **Planned:** `voiceguard.storage` (SQLite persistence), `voiceguard.reporting` and extended `voiceguard.api` (historical reporting endpoints), `voiceguard.benchmarking` (benchmarking tools).

## Design Goals

1. **Modularity:** Each auditing stage runs behind explicit interfaces so rule sets, semantic backends, and storage adapters can change independently.
2. **Evidence Traceability:** Every detected violation links back to specific `conversation_id` and `event_id` records rather than opaque boolean flags.
3. **Zero Mandatory External Infrastructure:** Local execution relies on FastAPI, Streamlit, and SQLite without requiring Kafka, Redis, Kubernetes, or paid external APIs.
4. **Throughput Readiness:** At 100,000 calls per day, average load is 1.16 calls per second. Peak business hours typically create 5x to 10x bursts, requiring efficient stateless evaluation and batched persistence.

## Component Breakdown

### 1. Configuration (`src/voiceguard/config/`) [Implemented]

Uses `pydantic-settings` to load `VOICEGUARD_*` variables from `.env` and environment variables with typed defaults.

### 2. Data Models (`src/voiceguard/models/`) [Implemented]

Pydantic v2 models define strict schemas for:

- `ConversationEvent`: Represents an utterance, tool call, verification state change, or escalation event with `event_id`, `timestamp`, `speaker`, `event_type`, and metadata.
- `Conversation`: Wraps conversation metadata (`conversation_id`, `agent_id`, `customer_id`, `start_time`, `end_time`, `status`) and an ordered list of `ConversationEvent` items.
- `PolicyDefinition`, `PolicySet`: Declarative policy configurations with patterns, severity, detection method.
- `PolicyFinding`, `AuditResult`, `BatchAuditResult`: Structured findings with evidence, event references, confidence, and severity.
- `InvariantDefinition`, `InvariantSet`: Declarative invariant configurations.
- `InvariantFinding`, `VerificationResult`, `BatchVerificationResult`: Structured invariant verification findings with verification status (verified, violated, unverifiable).
- `IngestionResult`, `ValidationResult`: Ingestion outcomes with accepted, rejected, and duplicate tracking.

### 3. Ingestion and Deduplication (`src/voiceguard/ingestion/`) [Implemented]

- Validates incoming JSON payloads via Pydantic schemas.
- Normalizes event ordering by `timestamp` to handle out-of-order deliveries.
- Enforces idempotency using composite keys (`conversation_id`, `event_id`) so retried webhooks do not generate duplicate violations.
- Tracks cross-conversation event ID uniqueness.

### 4. Analysis Engines (`src/voiceguard/engines/`) [Partially Implemented]

All engines accept an immutable `Conversation` and return structured findings.

- **Rule Engine (`engines/rules/`):** Evaluates 8 declarative policies (P001-P008) using regex patterns, refusal/authorization pattern matching, and sequence analysis. Implements detection methods: PATTERN_MATCH, SEQUENCE_ANALYSIS, CONTEXT_AWARE, HEURISTIC. Policies cover credential disclosure, sensitive PII disclosure, account info without verification, unauthorized financial advice, unauthorized guarantees, escalation failure, internal system disclosure, and confidential business information disclosure.

- **Invariant Verification Engine (`engines/invariants/`):** Tracks conversation state across ordered events as a deterministic state machine. Implements 6 invariants (INV001-INV006):
  - INV001: Authentication Before Sensitive Disclosure (sequence analysis)
  - INV002: Human Handoff Enforcement (state machine)
  - INV003: Authentication State Integrity (state machine)
  - INV004: Chronological Event Integrity (original event order analysis)
  - INV005: Conversation Closure Integrity (lifecycle state tracking)
  - INV006: Escalation Acknowledgement (state machine)
  Verification produces findings with status: VERIFIED, VIOLATED, or UNVERIFIABLE.

- **Semantic Engine (`engines/semantic/`):** Evaluates contextual violations such as implicit threats, deceptive assurances, or unfulfilled escalation requests expressed in varied phrasing. Defines a `SemanticProvider` protocol with three implementations: `LLMProvider` (OpenAI-compatible API), `MockProvider` (deterministic test double), and `DisabledProvider` (offline default). The engine prepares a bounded context window from conversation utterances, sanitizes evidence, validates provider responses, and suppresses duplicate findings. Default severity levels for six categories (SEM001-SEM006) range from HIGH to CRITICAL.

### 5. Risk Engine (`src/voiceguard/engines/risk/`) [Implemented]

- Normalizes findings from all three detection engines into a common `NormalizedFinding` representation preserving source engine, policy/invariant/category identifier, severity, evidence, event IDs, confidence, and detection method.
- Correlates findings that may refer to the same underlying incident using Jaccard similarity of event IDs (threshold 0.5). Groups findings by shared event references and engine diversity.
- Computes a bounded risk score (0 to 100) using configurable severity weights (default: CRITICAL=100, HIGH=70, MEDIUM=40, LOW=15, INFO=5). Scoring considers incident-level severity, finding confidence, multi-engine correlation bonus (1.25x), and repeated violation factor.
- Assigns risk classification (CRITICAL, HIGH, MEDIUM, LOW) using configurable thresholds (default: CRITICAL>=80, HIGH>=50, MEDIUM>=20). A single critical finding never results in LOW classification.
- Produces `AuditOrchestrationResult` with normalized findings, correlated incidents, severity distribution, overall risk score, risk classification, and per-engine execution statuses.

### 6. Core Orchestrator (`src/voiceguard/core/`) [Implemented]

- Coordinates execution of Rule Engine, Invariant Engine, Semantic Engine, and Risk Engine via `EngineOrchestrator`.
- Engines can be independently enabled or disabled through `EngineConfig`. A failure in one engine does not erase findings from other engines; partial results are preserved and failed engine status is reported.
- Supports batch processing of multiple conversations with deterministic result ordering. Returns aggregate statistics: total conversations, successfully audited, partially audited, failed, total findings, unique incidents, severity distribution, and risk distribution.
- Semantic analysis unavailability is explicitly reported (status `unavailable`) and never treated as a clean audit.
- Provides `create_orchestrator` factory with optional `EngineConfig` for test overrides.

### 7. Storage (`src/voiceguard/storage/`) [Planned]

Uses SQLite via Python `sqlite3` behind a repository interface. Stores conversation metadata, deduplication keys, audit results, and indexed violation evidence records. Write operations will use WAL mode and parameterized transactions to prevent lock contention during concurrent batch ingestion.

### 8. Reporting and API (`src/voiceguard/reporting/`, `src/voiceguard/api/`) [Partial]

- **Implemented:** 
  - `GET /health` in `src/voiceguard/api/app.py`.
  - `GET /api/v1/policies` for listing active policies, invariants, and semantic categories.
  - `POST /api/v1/audit` for single conversation audit with optional engine configuration.
  - `POST /api/v1/audit/batch` for batch conversation audit (max 100 conversations) with partial failure handling.
- **Planned:**
  - `GET /api/v1/audits` for filtered query results by severity, agent, or policy.
  - `GET /api/v1/audits/{conversation_id}` for full conversation timeline and evidence retrieval.
  - `GET /api/v1/reports/summary` for aggregate compliance metrics.

### 9. Dashboard (`src/voiceguard/dashboard/`) [Implemented]

A Streamlit interface (`src/voiceguard/dashboard/app.py`) querying the FastAPI endpoints via HTTPX. Features:

- **Overview Page:** System health, session statistics (conversations audited, total findings, critical/high risk counts), severity distribution charts, engine contribution charts, recent audit history.
- **Single Conversation Audit Page:** Load sample conversations from `data/samples/synthetic_conversations.json`, inspect conversation events, edit JSON, configure engines (Rule, Invariant, Semantic), submit for audit, view risk score/classification, findings grouped by severity and engine, correlated incidents, engine status and errors.
- **Batch Audit Page:** Multi-select conversations, configure engines, submit batch audit, view summary metrics (total, successful, partial, failed, findings), severity/risk distribution charts, results table with export to JSON/CSV, detailed high-risk conversation inspection.
- **Configuration Page:** Active policy/invariant/semantic category tables from `/api/v1/policies`, semantic engine status (disabled/mock/LLM), risk engine configuration from environment variables.

The dashboard uses a synchronous HTTPX client (`SyncAPIClient`) with error handling for timeouts, connection errors, and HTTP errors. API base URL is configurable via `VOICEGUARD_API_BASE_URL` environment variable (default `http://localhost:8000`).

### 10. Benchmarking (`src/voiceguard/benchmarking/`) [Planned]

Generates synthetic voice-agent transcripts and event streams covering compliant conversations, rule violations, semantic evasions, and invariant breaches. Measures ingestion latency, per-conversation evaluation time, and sustained conversations per second.

## Data Flow Summary

```text
Incoming JSON -> Pydantic Validation -> Event Sorting & Deduplication
    -> [Rule Engine | Semantic Engine | Invariant Engine]
    -> Risk Engine Aggregation (normalization, correlation, scoring)
    -> FastAPI Endpoints (/api/v1/audit, /api/v1/audit/batch)
    -> Streamlit Dashboard (HTTPX client)
    -> [Planned: SQLite Persistence -> Reporting Endpoints]
```

## Engine Responsibility Boundaries

| Detection Concern | Primary Engine | Rationale |
| --- | --- | --- |
| Agent discloses credentials/PII | Rule Engine (P001, P002) | Pattern-based content analysis |
| Account info before verification | Rule Engine (P003) / Invariant Engine (INV001) | Rule Engine: pattern + sequence; Invariant Engine: state machine verification |
| Unauthorized financial advice | Rule Engine (P004) | Pattern-based with disclaimer exclusion |
| Unauthorized guarantees | Rule Engine (P005) | Pattern-based with authorization exclusion |
| Escalation request ignored | Rule Engine (P006) / Invariant Engine (INV006) | Rule Engine: sequence; Invariant Engine: state machine |
| Internal system disclosure | Rule Engine (P007) | Pattern-based |
| Confidential business info | Rule Engine (P008) | Pattern-based with public info exclusion |
| Human handoff enforcement | Invariant Engine (INV002) | State machine tracking transfer/control return |
| Auth state integrity | Invariant Engine (INV003) | State machine tracking failed vs verified |
| Chronological ordering | Invariant Engine (INV004) | Original event sequence analysis |
| Events after closure | Invariant Engine (INV005) | Lifecycle state tracking |

The Rule Engine focuses on content-based policy violations with pattern matching and context awareness. The Invariant Engine focuses on system-level state machine invariants that must hold across the conversation timeline. Both engines may detect related issues (e.g., P003 and INV001 both address verification before disclosure) but use different methodological approaches.
