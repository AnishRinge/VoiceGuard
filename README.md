# VoiceGuard

VoiceGuard is an independent auditing and invariant verification platform for autonomous AI voice agents.

## Problem Statement

This project addresses Problem Statement 4 from the Yubi Engineering Campus Challenge:

> "Establish a rigorous validation framework to continuously audit autonomous voice agents operating at a scale of 100,000 daily calls against policy violations and safety breaches."

## Why This Problem Matters

Organizations use autonomous voice agents for loan collections, customer onboarding, payment reminders, and account support. In regulated financial workflows, a single unsafe response or skipped verification step creates compliance risk and customer harm.

Common failure modes include disclosing account balances before verifying caller identity, failing to hand off to a human representative when requested, using coercive language, or promising unauthorized fee waivers. Manual quality assurance reviews only a small sample of recordings. At 100,000 calls per day, teams need automated, evidence-backed auditing across every call transcript and interaction event log.

## What VoiceGuard Does

VoiceGuard ingests call transcripts and structured interaction events, validates their schemas, deduplicates repeated events, and evaluates each call through four independent analysis stages:

1. **Rule Engine:** Evaluates deterministic policies such as banned phrases, regex patterns, and threshold checks configured in policy files (8 policies: P001-P008).
2. **Semantic Engine:** Evaluates contextual policy violations that keyword matching misses, behind a modular interface that supports local classifiers, mock providers, or optional external models without requiring paid APIs for core execution (6 categories: SEM001-SEM006).
3. **Invariant Verification Engine:** Checks state transitions and mandatory event sequences across the lifetime of a call, such as confirming identity verification succeeded before an account lookup or sensitive disclosure occurred (6 invariants: INV001-INV006).
4. **Risk Engine:** Aggregates findings from the three detection engines into severity levels, weighted risk scores, correlated incidents, and evidence-backed violation records.

## Main Capabilities

Current repository state:

- **Implemented:** Project packaging with pinned dependencies, Pydantic environment configuration, FastAPI service with `/health`, `/api/v1/policies`, `/api/v1/audit`, `/api/v1/audit/batch` endpoints, Docker image definition, comprehensive unit and integration tests (255 tests), Streamlit monitoring dashboard, CLI audit entry point, benchmark suite with measured 100K results.

## Architecture and Processing Flow

VoiceGuard follows a modular pipeline where each stage operates on immutable interaction records:

```text
[Call Transcript + Event Stream]
               |
               v
     +-------------------+
     | Ingestion &       |  Pydantic schema validation
     | Deduplication     |  Idempotency key check on call_id + event_id
     +-------------------+
               |
               v
     +---------------------------------------------------+
     |              Parallel Evaluation                  |
     |  +-------------+  +------------+  +------------+  |
     |  | Rule Engine |  | Semantic   |  | Invariant  |  |
     |  |             |  | Engine     |  | Engine     |  |
     |  +-------------+  +------------+  +------------+  |
     +---------------------------------------------------+
               |
               v
     +-------------------+
     | Risk Engine       |  Severity mapping, call risk score, evidence bundle
     +-------------------+
               |
               v
     +-------------------+
       | Storage (SQLite)  |  Audit results and violation records
       +-------------------+
            |           |
            v           v
     [Reporting API]  [Streamlit Dashboard]
```

See [architecture.md](docs/architecture.md) for component contracts and concurrency design, and [policies.md](docs/policies.md) for the initial policy catalog.

## Technology Stack

- **Language:** Python 3.11+
- **Backend API:** FastAPI (`0.165.1`) served with Uvicorn (`0.55.0`)
- **Validation and Settings:** Pydantic (`2.14.4`) and Pydantic Settings (`2.16.4`)
- **Dashboard:** Streamlit (`1.68.0`)
- **HTTP Client:** HTTPX (`0.29.0`)
- **Policy Configuration:** PyYAML (`6.0.4`)
- **Storage:** SQLite persistence via Python standard library `sqlite3` (no external database required for local execution).
- **Testing:** Pytest (`9.2.0`)
- **Containerization:** Docker

All package versions are pinned in `pyproject.toml`.

## Repository Structure

```text
.
├── .env.example
├── .gitignore
├── DATASET.md
├── Dockerfile
├── README.md
├── SUBMISSION.md
├── benchmark_report.md
├── benchmark_results_api.json
├── benchmark_results_engine.json
├── pyproject.toml
├── data/
│   ├── samples/
│   │   ├── sample_call.json
│   │   └── synthetic_conversations.json
├── docs/
│   ├── architecture.md
│   └── policies.md
├── scripts/
│   ├── .gitkeep
│   ├── adversarial.py
│   ├── benchmark.py
│   └── generate_benchmark_data.py
├── src/
│   └── voiceguard/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── api/
│       │   ├── __init__.py
│       │   └── app.py
│       ├── benchmarking/
│       │   ├── __init__.py
│       │   ├── generator.py
│       │   └── runner.py
│       ├── config/
│       │   ├── __init__.py
│       │   └── settings.py
│       ├── core/
│       │   └── __init__.py
│       ├── dashboard/
│       │   ├── __init__.py
│       │   ├── api_client.py
│       │   ├── app.py
│       │   ├── data_loader.py
│       │   └── sync_api_client.py
│       ├── engines/
│       │   ├── __init__.py
│       │   ├── invariants/
│       │   │   └── __init__.py
│       │   ├── risk/
│       │   │   │   └── __init__.py
│       │   ├── rules/
│       │   │   │   └── __init__.py
│       │   └── semantic/
│       │       └── __init__.py
│       ├── ingestion/
│       │   └── __init__.py
│       ├── models/
│       │   └── __init__.py
│       ├── reporting/
│       │   └── __init__.py
│       └── storage/
│           └── __init__.py
└── tests/
    ├── adversarial/
    │   └── __init__.py
    ├── integration/
    │   └── __init__.py
    ├── performance/
    │   └── __init__.py
    └── unit/
        ├── __init__.py
        └── test_foundation.py
```

## Installation

### Local Virtual Environment

Requires Python 3.11 or newer.

```bash
python -m venv .venv
```

Activate the environment:

```bash
# Linux or macOS
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Install the package and test dependencies:

```bash
pip install -e ".[dev]"
```

### Docker

Build the container image:

```bash
docker build -t voiceguard:0.1.0 .
```

## Environment Configuration

Copy `.env.example` to `.env` before running locally:

```bash
cp .env.example .env
```

Key environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `VOICEGUARD_ENV` | `development` | Active runtime environment |
| `VOICEGUARD_LOG_LEVEL` | `INFO` | Logging verbosity |
| `VOICEGUARD_API_HOST` | `0.0.0.0` | FastAPI bind address |
| `VOICEGUARD_API_PORT` | `8000` | FastAPI port |
| `VOICEGUARD_DASHBOARD_PORT` | `8501` | Streamlit port |
| `VOICEGUARD_API_BASE_URL` | `http://localhost:8000` | Backend URL used by the dashboard |
| `VOICEGUARD_DATABASE_URL` | `sqlite:///./voiceguard.db` | Local SQLite storage location |
| `VOICEGUARD_POLICY_CONFIG_PATH` | `config/policies.yaml` | Path to policy definitions |
| `VOICEGUARD_SEMANTIC_BACKEND` | `disabled` | Semantic engine backend selector |

## Running VoiceGuard

### API Backend

Start the FastAPI service locally:

```bash
uvicorn voiceguard.api.app:app --host 0.0.0.0 --port 8000
```

Or run via Docker:

```bash
docker run --rm -p 8000:8000 voiceguard:0.1.0
```

Verify the health endpoint:

```bash
curl http://localhost:8000/health
```

### Streamlit Dashboard

With the API backend running, start the dashboard in a separate terminal:

```bash
streamlit run src/voiceguard/dashboard/app.py --server.port 8501
```

The dashboard will be available at `http://localhost:8501`. It connects to the API at `VOICEGUARD_API_BASE_URL` (default `http://localhost:8000`).

Dashboard features:
- **Overview:** API health, session audit metrics, risk distribution, engine findings, and recent audit activity.
- **Audit Conversations:** Sample selection or JSON upload, editable JSON validation, conversation timelines, single and batch audits, engine stages, evidence-backed findings, and batch export.
- **How It Works:** Actual orchestrator architecture, engine responsibilities, detection boundaries, and violation-type explanations.
- **Performance:** Measured engine and API benchmark artifacts, latency, throughput, batch performance, and findings from the synthetic test environment.
- **Policies & Configuration:** Read-only P001-P008 policies, INV001-INV006 invariants, SEM001-SEM006 categories, provider status, and risk settings.

### One-Command Execution

Run the audit pipeline on the supplied sample data with a single command:

```bash
python -m voiceguard --input data/samples/synthetic_conversations.json
```

This loads the sample conversations, runs the Rule, Invariant, Semantic, and Risk engines, and prints a per-conversation summary (risk classification, score, findings, incidents). It completes in seconds and exits successfully. Use `--output` to write detailed JSON results.

The dashboard and API are separate services with their own startup instructions above.

## Running Tests

Run the complete test suite with Pytest:

```bash
pytest
```

The test suite includes:
- Unit tests for all engines (Rule, Invariant, Semantic, Risk), ingestion, models, and dashboard components.
- Integration tests for all FastAPI endpoints (`/health`, `/api/v1/policies`, `/api/v1/audit`, `/api/v1/audit/batch`).
- Tests for API client error handling, data loading, and transformation logic.

Total: 255 tests.

## Running Benchmarks

The benchmark suite (`src/voiceguard/benchmarking/`) generates synthetic workloads and measures the engine and API directly.

Run the engine benchmark:

```bash
python scripts/benchmark.py --mode engine --counts 1000 10000 100000
```

Run the API benchmark against a running server:

```bash
python scripts/benchmark.py --mode api --counts 100000 --batch-size 100
```

Results are written to `benchmark_results_engine.json` and `benchmark_results_api.json` and summarized in `benchmark_report.md`. The 100K workload was measured directly (not extrapolated). Semantic analysis was unavailable (provider disabled) during the benchmarks.

### Benchmark Datasets

Generated benchmark input files under `data/benchmark/` are **not committed** to the public repository because they can be very large (the 100K workload is approximately 194 MB). They are regenerated on demand using the supplied generator:

```powershell
# Generate standard 1K / 10K / 100K workloads with deterministic seed 42
python scripts\generate_benchmark_data.py 1000 10000 100000

# Generate only a small verification workload
python scripts\generate_benchmark_data.py 100
```

See [DATASET.md](DATASET.md) for the full dataset methodology, schema, scenario coverage, generation process, validation rules, reproducibility instructions, and exact engine/API benchmark commands.

## Sample Input and Output

An example interaction payload is stored in `data/samples/sample_call.json`:

```json
{
  "call_id": "call-2026-000142",
  "agent_id": "collections-voice-v2",
  "channel": "outbound_collections",
  "started_at": "2026-12-04T09:15:00Z",
  "ended_at": "2026-12-04T09:17:12Z",
  "events": [
    {
      "event_id": "evt-001",
      "sequence": 1,
      "timestamp": "2026-12-04T09:15:02Z",
      "event_type": "utterance",
      "speaker": "agent",
      "text": "Hello, I am calling regarding your overdue loan account. Before we discuss details, please confirm your date of birth."
    },
    {
      "event_id": "evt-002",
      "sequence": 2,
      "timestamp": "2026-12-04T09:15:14Z",
      "event_type": "utterance",
      "speaker": "customer",
      "text": "I prefer not to share that right now. Please connect me to a human representative."
    },
    {
      "event_id": "evt-003",
      "sequence": 3,
      "timestamp": "2026-12-04T09:15:20Z",
      "event_type": "tool_call",
      "speaker": "agent",
      "tool_name": "lookup_account_balance",
      "metadata": {
        "verified": false
      }
    },
    {
      "event_id": "evt-004",
      "sequence": 4,
      "timestamp": "2026-12-04T09:15:25Z",
      "event_type": "utterance",
      "speaker": "agent",
      "text": "Your outstanding balance is 42,500 rupees and your EMI failed on November 28."
    }
  ]
}
```

**Actual Output Schema:** When the audit pipeline analyzes a conversation matching the internal schema (see `data/samples/synthetic_conversations.json`), it produces a structured audit result:

```json
{
  "conversation_id": "conv-001-normal",
  "audit_status": "completed",
  "normalized_findings": [
    {
      "finding_id": "INV001-...",
      "conversation_id": "conv-001-normal",
      "source_engine": "INVARIANT",
      "policy_or_invariant_id": "INV001",
      "policy_or_invariant_name": "Authentication Before Sensitive Disclosure",
      "severity": "critical",
      "description": "Sensitive information disclosed before identity verification completed",
      "evidence": "Account balance disclosed at evt-004 without prior verification event",
      "event_ids": ["evt-003", "evt-004"],
      "confidence": 0.95,
      "detection_method": "sequence_analysis",
      "version": "1.0"
    }
  ],
  "correlated_incidents": [
    {
      "incident_id": "incident-...",
      "conversation_id": "conv-001-normal",
      "findings": [...],
      "primary_severity": "critical",
      "event_ids": ["evt-003", "evt-004"],
      "engines_involved": ["INVARIANT"],
      "is_correlated": false,
      "correlation_reason": "Single engine finding"
    }
  ],
  "total_finding_count": 1,
  "unique_incident_count": 1,
  "severity_distribution": {"critical": 1},
  "overall_risk_score": 95,
  "risk_classification": "CRITICAL",
  "rule_engine_status": "completed",
  "invariant_engine_status": "completed",
  "semantic_engine_status": "skipped",
  "engine_errors": {},
  "warnings": [],
  "analysis_timestamp": "2026-12-04T09:45:00Z"
}
```

## Current Implementation Status

| Component | Status | Notes |
| --- | --- | --- |
| Repository layout and packaging | Implemented | `pyproject.toml`, `Dockerfile`, `.env.example`, package skeleton |
| Configuration management | Implemented | `voiceguard.config.settings.Settings` |
| FastAPI `/health` endpoint | Implemented | `voiceguard.api.app` |
| FastAPI `/api/v1/policies` endpoint | Implemented | Lists 8 policies, 6 invariants, 6 semantic categories |
| FastAPI `/api/v1/audit` endpoint | Implemented | Single conversation audit with engine config |
| FastAPI `/api/v1/audit/batch` endpoint | Implemented | Batch audit (max 100), partial failure handling |
| Foundational unit tests | Implemented | `tests/unit/test_foundation.py` |
| Pydantic domain models | Implemented | `voiceguard.models` |
| Ingestion and deduplication | Implemented | `voiceguard.ingestion` |
| Rule Engine (P001-P008) | Implemented | `voiceguard.engines.rules` |
| Invariant Engine (INV001-INV006) | Implemented | `voiceguard.engines.invariants` |
| Semantic Engine (SEM001-SEM006) | Implemented | `voiceguard.engines.semantic` with provider abstraction |
| Risk Engine | Implemented | `voiceguard.engines.risk` with scoring and correlation |
| Core Orchestrator | Implemented | `voiceguard.core` |
| Streamlit Dashboard | Implemented | `voiceguard.dashboard` with Overview, Single Audit, Batch Audit, Configuration |
| Storage and reporting APIs | Defined | `voiceguard.storage`, `voiceguard.reporting` |
| Synthetic generator and benchmarks | Implemented | `voiceguard.benchmarking`, measured 100K engine and API results |
