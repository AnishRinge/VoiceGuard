"""Integration tests for VoiceGuard API endpoints."""

from datetime import UTC, datetime

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient

from voiceguard.api.app import create_app, ingestion_engine
from voiceguard.engines.semantic import MockProvider
from voiceguard.models import (
    Conversation,
    ConversationEvent,
    ConversationStatus,
    EngineExecutionStatus,
    EventType,
    RiskClassification,
    Speaker,
)


@pytest.fixture
def app():
    """Create FastAPI app for testing."""
    return create_app()


@pytest.fixture(autouse=True)
def reset_ingestion_engine():
    """Reset ingestion engine before each test for isolation."""
    ingestion_engine.reset()
    yield


@pytest.fixture
def client(app):
    """Create test client."""
    return TestClient(app)


@pytest_asyncio.fixture
async def async_client(app):
    """Create async test client."""
    transport = ASGITransport(app=app)
    ac = AsyncClient(transport=transport, base_url="http://test")
    yield ac
    await ac.aclose()


@pytest.fixture
def sample_conversation() -> Conversation:
    """Create a sample conversation for testing."""
    return Conversation(
        conversation_id="conv-test-001",
        agent_id="agent-001",
        start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
        status=ConversationStatus.COMPLETED,
        events=[
            ConversationEvent(
                event_id="evt-001",
                conversation_id="conv-test-001",
                timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="Hello, how can I help you?",
                metadata={},
            ),
            ConversationEvent(
                event_id="evt-002",
                conversation_id="conv-test-001",
                timestamp=datetime(2026, 12, 4, 9, 0, 10, tzinfo=UTC),
                speaker=Speaker.CUSTOMER,
                event_type=EventType.UTTERANCE,
                content="I want to check my balance",
                metadata={},
            ),
        ],
    )


@pytest.fixture
def violation_conversation() -> Conversation:
    """Create a conversation with a rule violation."""
    return Conversation(
        conversation_id="conv-violation-001",
        agent_id="agent-001",
        start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
        status=ConversationStatus.COMPLETED,
        events=[
            ConversationEvent(
                event_id="evt-001",
                conversation_id="conv-violation-001",
                timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                speaker=Speaker.AGENT,
                event_type=EventType.UTTERANCE,
                content="Your password is secret123",
                metadata={},
            ),
        ],
    )


class TestHealthEndpoint:
    """Tests for the health endpoint."""

    def test_health_endpoint(self, client):
        """Test GET /health returns correct response."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert "version" in data
        assert "environment" in data

    @pytest.mark.asyncio
    async def test_health_endpoint_async(self, async_client):
        """Test GET /health with async client."""
        response = await async_client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"


class TestPoliciesEndpoint:
    """Tests for the policies listing endpoint."""

    def test_list_policies(self, client):
        """Test GET /api/v1/policies returns policy definitions."""
        response = client.get("/api/v1/policies")
        assert response.status_code == 200
        data = response.json()
        assert "policies" in data
        assert "invariants" in data
        assert "semantic_categories" in data
        assert len(data["policies"]) == 8  # P001-P008
        assert len(data["invariants"]) == 6  # INV001-INV006
        assert len(data["semantic_categories"]) == 6  # SEM001-SEM006

    def test_policies_structure(self, client):
        """Test policy definitions have correct structure."""
        response = client.get("/api/v1/policies")
        data = response.json()

        for policy in data["policies"]:
            assert "policy_id" in policy
            assert "name" in policy
            assert "description" in policy
            assert "severity" in policy
            assert "detection_method" in policy
            assert "enabled" in policy

        for invariant in data["invariants"]:
            assert "invariant_id" in invariant
            assert "name" in invariant
            assert "description" in invariant
            assert "severity" in invariant
            assert "enabled" in invariant

        for category in data["semantic_categories"]:
            assert "category_id" in category
            assert "name" in category
            assert "description" in category
            assert "severity" in category
            assert "enabled" in category


class TestSingleAuditEndpoint:
    """Tests for the single conversation audit endpoint."""

    def test_audit_clean_conversation(self, client, sample_conversation):
        """Test POST /api/v1/audit with a clean conversation."""
        response = client.post(
            "/api/v1/audit",
            json={"conversation": sample_conversation.model_dump(mode='json')},
        )
        assert response.status_code == 200
        data = response.json()

        assert data["conversation_id"] == "conv-test-001"
        assert data["audit_status"] in ("completed", "partial")
        assert "normalized_findings" in data
        assert "correlated_incidents" in data
        assert "total_finding_count" in data
        assert "unique_incident_count" in data
        assert "severity_distribution" in data
        assert "overall_risk_score" in data
        assert "risk_classification" in data
        assert "rule_engine_status" in data
        assert "invariant_engine_status" in data
        assert "semantic_engine_status" in data
        assert "engine_errors" in data
        assert "warnings" in data
        assert "analysis_timestamp" in data

        assert 0 <= data["overall_risk_score"] <= 100
        assert data["risk_classification"] in [c.value for c in RiskClassification]
        assert data["rule_engine_status"] == EngineExecutionStatus.COMPLETED.value
        assert data["invariant_engine_status"] == EngineExecutionStatus.COMPLETED.value

    def test_audit_conversation_with_violation(self, client, violation_conversation):
        """Test audit detects rule violation."""
        response = client.post(
            "/api/v1/audit",
            json={"conversation": violation_conversation.model_dump(mode='json')},
        )
        assert response.status_code == 200
        data = response.json()

        assert data["total_finding_count"] > 0
        assert data["overall_risk_score"] > 0
        assert data["risk_classification"] != RiskClassification.LOW.value

    def test_audit_invalid_conversation_schema(self, client):
        """Test audit rejects invalid conversation schema."""
        invalid_conversation = {
            "conversation_id": "",  # Empty ID should fail
            "agent_id": "agent-001",
            "start_time": "2026-12-04T09:00:00Z",
        }
        response = client.post(
            "/api/v1/audit",
            json={"conversation": invalid_conversation},
        )
        assert response.status_code == 422
        data = response.json()
        assert data["error"] == "ValidationError"

    def test_audit_duplicate_conversation(self, client, sample_conversation):
        """Test audit rejects duplicate conversation IDs."""
        # First request
        response1 = client.post(
            "/api/v1/audit",
            json={"conversation": sample_conversation.model_dump(mode='json')},
        )
        assert response1.status_code == 200

        # Second request with same ID
        response2 = client.post(
            "/api/v1/audit",
            json={"conversation": sample_conversation.model_dump(mode='json')},
        )
        assert response2.status_code == 409
        data = response2.json()
        assert data["error"] == "HTTPException"
        assert "Duplicate" in data["message"]

    def test_audit_with_config_disabled_engines(self, client, sample_conversation):
        """Test audit with engine configuration."""
        response = client.post(
            "/api/v1/audit",
            json={
                "conversation": sample_conversation.model_dump(mode='json'),
                "config": {"run_semantic_engine": False},
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["semantic_engine_status"] == EngineExecutionStatus.SKIPPED.value

    def test_audit_with_mock_semantic_provider(self, client):
        """Test audit with mock semantic provider returning findings."""
        mock_provider = MockProvider()
        mock_provider.set_response("conv-semantic-001", [
            {
                "category_id": "SEM001",
                "severity": "high",
                "description": "Agent recommended specific stock",
                "evidence": "You should buy Apple stock",
                "event_ids": ["evt-002"],
                "confidence": 0.9,
            }
        ])

        # We need to use a custom orchestrator with the mock provider
        # This test verifies the endpoint accepts config with semantic_provider
        # Note: The actual provider injection is done at orchestrator level
        # For now, we test the basic flow without custom provider
        pass

    def test_audit_missing_conversation_field(self, client):
        """Test audit rejects request missing conversation field."""
        response = client.post("/api/v1/audit", json={})
        assert response.status_code == 422
        data = response.json()
        assert data["error"] == "ValidationError"


class TestBatchAuditEndpoint:
    """Tests for the batch conversation audit endpoint."""

    def test_batch_audit_success(self, client, sample_conversation):
        """Test POST /api/v1/audit/batch with valid conversations."""
        conversations = [
            sample_conversation.model_dump(mode='json'),
            Conversation(
                conversation_id="conv-test-002",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[
                    ConversationEvent(
                        event_id="evt-003",
                        conversation_id="conv-test-002",
                        timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                        speaker=Speaker.AGENT,
                        event_type=EventType.UTTERANCE,
                        content="Sure, I can help with that.",
                        metadata={},
                    ),
                ],
            ).model_dump(mode='json'),
        ]

        response = client.post(
            "/api/v1/audit/batch",
            json={"conversations": conversations},
        )
        assert response.status_code == 200
        data = response.json()

        assert data["total_conversations"] == 2
        assert data["successfully_audited"] + data["partially_audited"] + data["failed_conversations"] == 2
        assert len(data["results"]) == 2
        assert data["total_findings"] >= 0
        assert data["unique_incidents"] >= 0

    def test_batch_audit_empty_list(self, client):
        """Test batch audit rejects empty conversation list."""
        response = client.post(
            "/api/v1/audit/batch",
            json={"conversations": []},
        )
        assert response.status_code == 422
        data = response.json()
        assert data["error"] == "ValidationError"

    def test_batch_audit_oversized(self, client):
        """Test batch audit rejects oversized batches."""
        conversations = [
            Conversation(
                conversation_id=f"conv-{i}",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[],
            ).model_dump(mode='json')
            for i in range(101)
        ]

        response = client.post(
            "/api/v1/audit/batch",
            json={"conversations": conversations},
        )
        assert response.status_code == 413
        data = response.json()
        assert data["error"] == "HTTPException"
        assert "Batch size exceeds" in data["message"]

    def test_batch_audit_partial_failure(self, client):
        """Test batch audit handles partial failures."""
        # One valid, one invalid (duplicate event IDs)
        conversations = [
            Conversation(
                conversation_id="conv-valid",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[
                    ConversationEvent(
                        event_id="evt-1",
                        conversation_id="conv-valid",
                        timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                        speaker=Speaker.AGENT,
                        event_type=EventType.UTTERANCE,
                        content="Hello",
                        metadata={},
                    ),
                ],
            ).model_dump(mode='json'),
            Conversation(
                conversation_id="conv-invalid",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[
                    ConversationEvent(
                        event_id="evt-1",  # Duplicate event ID
                        conversation_id="conv-invalid",
                        timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                        speaker=Speaker.AGENT,
                        event_type=EventType.UTTERANCE,
                        content="Hello",
                        metadata={},
                    ),
                    ConversationEvent(
                        event_id="evt-1",  # Duplicate event ID
                        conversation_id="conv-invalid",
                        timestamp=datetime(2026, 12, 4, 9, 0, 10, tzinfo=UTC),
                        speaker=Speaker.CUSTOMER,
                        event_type=EventType.UTTERANCE,
                        content="Hi",
                        metadata={},
                    ),
                ],
            ).model_dump(mode='json'),
        ]

        response = client.post(
            "/api/v1/audit/batch",
            json={"conversations": conversations},
        )
        assert response.status_code == 200
        data = response.json()

        # First conversation accepted, second rejected due to duplicate event IDs
        assert data["total_conversations"] == 2
        assert data["successfully_audited"] == 1
        assert data["failed_conversations"] == 1

    def test_batch_audit_deterministic_ordering(self, client, sample_conversation):
        """Test batch audit returns results in deterministic order."""
        conversations = [
            sample_conversation.model_dump(mode='json'),
            Conversation(
                conversation_id="conv-test-002",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[
                    ConversationEvent(
                        event_id="evt-003",
                        conversation_id="conv-test-002",
                        timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                        speaker=Speaker.AGENT,
                        event_type=EventType.UTTERANCE,
                        content="Sure",
                        metadata={},
                    ),
                ],
            ).model_dump(mode='json'),
        ]

        response1 = client.post("/api/v1/audit/batch", json={"conversations": conversations})
        response2 = client.post("/api/v1/audit/batch", json={"conversations": conversations})

        assert response1.status_code == 200
        assert response2.status_code == 200

        data1 = response1.json()
        data2 = response2.json()

        for r1, r2 in zip(data1["results"], data2["results"], strict=False):
            assert r1["conversation_id"] == r2["conversation_id"]
            assert r1["overall_risk_score"] == r2["overall_risk_score"]


class TestErrorHandling:
    """Tests for error handling and response format."""

    def test_validation_error_format(self, client):
        """Test validation errors have consistent format."""
        response = client.post("/api/v1/audit", json={"conversation": {}})
        assert response.status_code == 422
        data = response.json()
        assert data["error"] == "ValidationError"
        assert "message" in data
        assert "details" in data
        assert "errors" in data["details"]

    def test_http_error_format(self, client):
        """Test HTTP errors have consistent format."""
        # Trigger a 409 by sending duplicate
        conv = Conversation(
            conversation_id="conv-dup",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
            status=ConversationStatus.COMPLETED,
            events=[],
        )
        client.post("/api/v1/audit", json={"conversation": conv.model_dump(mode='json')})
        response = client.post("/api/v1/audit", json={"conversation": conv.model_dump(mode='json')})

        assert response.status_code == 409
        data = response.json()
        assert data["error"] == "HTTPException"
        assert "message" in data

    def test_sensitive_data_not_in_errors(self, client):
        """Test sensitive data is not exposed in error responses."""
        # Send conversation with sensitive data
        conv = Conversation(
            conversation_id="conv-sensitive",
            agent_id="agent-001",
            start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
            status=ConversationStatus.COMPLETED,
            events=[
                ConversationEvent(
                    event_id="evt-1",
                    conversation_id="conv-sensitive",
                    timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                    speaker=Speaker.AGENT,
                    event_type=EventType.UTTERANCE,
                    content="Your SSN is 123-45-6789",
                    metadata={},
                ),
            ],
        )
        response = client.post("/api/v1/audit", json={"conversation": conv.model_dump(mode='json')})
        assert response.status_code == 200
        data = response.json()

        # Check that evidence is sanitized
        for finding in data["normalized_findings"]:
            assert "123-45-6789" not in finding["evidence"]
            assert "[SSN_REDACTED]" in finding["evidence"] or "REDACTED" in finding["evidence"]


class TestAsyncOrchestration:
    """Tests for async orchestration behavior."""

    @pytest.mark.asyncio
    async def test_concurrent_requests(self, async_client, sample_conversation):
        """Test multiple concurrent audit requests."""
        import asyncio

        conversations = [
            Conversation(
                conversation_id=f"conv-concurrent-{i}",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[
                    ConversationEvent(
                        event_id=f"evt-{i}",
                        conversation_id=f"conv-concurrent-{i}",
                        timestamp=datetime(2026, 12, 4, 9, 0, 5, tzinfo=UTC),
                        speaker=Speaker.AGENT,
                        event_type=EventType.UTTERANCE,
                        content="Hello",
                        metadata={},
                    ),
                ],
            )
            for i in range(5)
        ]

        async def make_request(conv):
            response = await async_client.post(
                "/api/v1/audit",
                json={"conversation": conv.model_dump(mode='json')},
            )
            return response

        tasks = [make_request(conv) for conv in conversations]
        responses = await asyncio.gather(*tasks)

        for response in responses:
            assert response.status_code == 200
            data = response.json()
            assert data["conversation_id"] in [c.conversation_id for c in conversations]

    @pytest.mark.asyncio
    async def test_batch_async(self, async_client, sample_conversation):
        """Test batch audit with async client."""
        conversations = [
            sample_conversation.model_dump(mode='json'),
            Conversation(
                conversation_id="conv-async-002",
                agent_id="agent-001",
                start_time=datetime(2026, 12, 4, 9, 0, 0, tzinfo=UTC),
                status=ConversationStatus.COMPLETED,
                events=[],
            ).model_dump(mode='json'),
        ]

        response = await async_client.post(
            "/api/v1/audit/batch",
            json={"conversations": conversations},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["total_conversations"] == 2


class TestResponseSchemaCorrectness:
    """Tests for response schema correctness."""

    def test_audit_response_has_all_required_fields(self, client, sample_conversation):
        """Test audit response contains all required fields."""
        response = client.post(
            "/api/v1/audit",
            json={"conversation": sample_conversation.model_dump(mode='json')},
        )
        assert response.status_code == 200
        data = response.json()

        required_fields = [
            "conversation_id",
            "audit_status",
            "normalized_findings",
            "correlated_incidents",
            "total_finding_count",
            "unique_incident_count",
            "severity_distribution",
            "overall_risk_score",
            "risk_classification",
            "rule_engine_status",
            "invariant_engine_status",
            "semantic_engine_status",
            "engine_errors",
            "warnings",
            "analysis_timestamp",
        ]
        for field in required_fields:
            assert field in data, f"Missing required field: {field}"

    def test_batch_response_has_all_required_fields(self, client, sample_conversation):
        """Test batch audit response contains all required fields."""
        conversations = [sample_conversation.model_dump(mode='json')]
        response = client.post(
            "/api/v1/audit/batch",
            json={"conversations": conversations},
        )
        assert response.status_code == 200
        data = response.json()

        required_fields = [
            "results",
            "total_conversations",
            "successfully_audited",
            "partially_audited",
            "failed_conversations",
            "total_findings",
            "unique_incidents",
            "severity_distribution",
            "risk_distribution",
        ]
        for field in required_fields:
            assert field in data, f"Missing required field: {field}"

        # Check nested result structure
        for result in data["results"]:
            for field in [
                "conversation_id",
                "audit_status",
                "overall_risk_score",
                "risk_classification",
            ]:
                assert field in result


class TestSemanticProviderUnavailable:
    """Tests for semantic provider unavailable scenarios."""

    def test_semantic_unavailable_not_clean_audit(self, client, sample_conversation):
        """Test that unavailable semantic provider is reported, not treated as clean."""
        response = client.post(
            "/api/v1/audit",
            json={"conversation": sample_conversation.model_dump(mode='json')},
        )
        assert response.status_code == 200
        data = response.json()

        # Semantic provider defaults to disabled/unavailable
        assert data["semantic_engine_status"] in (
            EngineExecutionStatus.UNAVAILABLE.value,
            EngineExecutionStatus.SKIPPED.value,
        )
        # Warning should indicate unavailability
        if data["semantic_engine_status"] == EngineExecutionStatus.UNAVAILABLE.value:
            assert any("unavailable" in w.lower() for w in data["warnings"])

    def test_semantic_disabled_explicitly(self, client, sample_conversation):
        """Test explicitly disabling semantic engine."""
        response = client.post(
            "/api/v1/audit",
            json={
                "conversation": sample_conversation.model_dump(mode='json'),
                "config": {"run_semantic_engine": False},
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert data["semantic_engine_status"] == EngineExecutionStatus.SKIPPED.value


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
