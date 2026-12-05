"""Tests for dashboard API clients."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from voiceguard.dashboard.api_client import APIClient, APIClientError, create_api_client
from voiceguard.dashboard.sync_api_client import (
    SyncAPIClient,
    SyncAPIClientError,
    create_sync_api_client,
)


class TestAsyncAPIClient:
    """Tests for the asynchronous API client."""

    @pytest.fixture
    def client(self) -> APIClient:
        return APIClient(base_url="http://test-api", timeout=10.0)

    @pytest.mark.asyncio
    async def test_health_check_success(self, client: APIClient) -> None:
        """Test successful health check."""
        mock_response = {"status": "ok", "version": "0.1.0", "environment": "test"}

        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = await client.health_check()

            assert result == mock_response
            mock_client.request.assert_called_once_with("GET", "/health")

    @pytest.mark.asyncio
    async def test_health_check_http_error(self, client: APIClient) -> None:
        """Test health check with HTTP error."""
        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_response.json.return_value = {"message": "Internal Server Error"}
        mock_response.text = "Internal Server Error"

        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(side_effect=httpx.HTTPStatusError(
                "Server Error", request=MagicMock(), response=mock_response
            ))

            with pytest.raises(APIClientError) as exc_info:
                await client.health_check()

            assert exc_info.value.status_code == 500
            assert "Internal Server Error" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_health_check_timeout(self, client: APIClient) -> None:
        """Test health check with timeout."""
        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(side_effect=httpx.TimeoutException("Timeout"))

            with pytest.raises(APIClientError) as exc_info:
                await client.health_check()

            assert "timeout" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_health_check_connection_error(self, client: APIClient) -> None:
        """Test health check with connection error."""
        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(side_effect=httpx.ConnectError("Connection refused"))

            with pytest.raises(APIClientError) as exc_info:
                await client.health_check()

            assert "cannot connect" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_list_policies_success(self, client: APIClient) -> None:
        """Test successful policies listing."""
        mock_response = {
            "policies": [{"policy_id": "P001", "name": "Test Policy"}],
            "invariants": [{"invariant_id": "INV001", "name": "Test Invariant"}],
            "semantic_categories": [{"category_id": "SEM001", "name": "Test Category"}],
        }

        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = await client.list_policies()

            assert result == mock_response
            mock_client.request.assert_called_once_with("GET", "/api/v1/policies")

    @pytest.mark.asyncio
    async def test_audit_conversation_success(self, client: APIClient) -> None:
        """Test successful single conversation audit."""
        conversation = {"conversation_id": "test-001", "agent_id": "agent-1", "events": []}
        mock_response = {"conversation_id": "test-001", "overall_risk_score": 0, "risk_classification": "LOW"}

        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = await client.audit_conversation(conversation, config={"run_rule_engine": True})

            assert result == mock_response
            mock_client.request.assert_called_once()
            call_args = mock_client.request.call_args
            assert call_args[0][0] == "POST"
            assert call_args[0][1] == "/api/v1/audit"
            assert call_args[1]["json"]["conversation"] == conversation
            assert call_args[1]["json"]["config"] == {"run_rule_engine": True}

    @pytest.mark.asyncio
    async def test_audit_batch_success(self, client: APIClient) -> None:
        """Test successful batch audit."""
        conversations = [
            {"conversation_id": "test-001", "agent_id": "agent-1", "events": []},
            {"conversation_id": "test-002", "agent_id": "agent-1", "events": []},
        ]
        mock_response = {"total_conversations": 2, "successfully_audited": 2, "results": []}

        with patch.object(client, "_client", new_callable=AsyncMock) as mock_client:
            mock_client.request = AsyncMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = await client.audit_batch(conversations)

            assert result == mock_response
            mock_client.request.assert_called_once()
            call_args = mock_client.request.call_args
            assert call_args[0][0] == "POST"
            assert call_args[0][1] == "/api/v1/audit/batch"
            assert call_args[1]["json"]["conversations"] == conversations


class TestSyncAPIClient:
    """Tests for the synchronous API client."""

    @pytest.fixture
    def client(self) -> SyncAPIClient:
        return SyncAPIClient(base_url="http://test-api", timeout=10.0)

    def test_health_check_success(self, client: SyncAPIClient) -> None:
        """Test successful health check."""
        mock_response = {"status": "ok", "version": "0.1.0", "environment": "test"}

        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = client.health_check()

            assert result == mock_response
            mock_client.request.assert_called_once_with("GET", "/health")

    def test_health_check_http_error(self, client: SyncAPIClient) -> None:
        """Test health check with HTTP error."""
        mock_response = MagicMock()
        mock_response.status_code = 500
        mock_response.json.return_value = {"message": "Internal Server Error"}
        mock_response.text = "Internal Server Error"

        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(side_effect=httpx.HTTPStatusError(
                "Server Error", request=MagicMock(), response=mock_response
            ))

            with pytest.raises(SyncAPIClientError) as exc_info:
                client.health_check()

            assert exc_info.value.status_code == 500
            assert "Internal Server Error" in str(exc_info.value)

    def test_health_check_timeout(self, client: SyncAPIClient) -> None:
        """Test health check with timeout."""
        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(side_effect=httpx.TimeoutException("Timeout"))

            with pytest.raises(SyncAPIClientError) as exc_info:
                client.health_check()

            assert "timeout" in str(exc_info.value).lower()

    def test_health_check_connection_error(self, client: SyncAPIClient) -> None:
        """Test health check with connection error."""
        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(side_effect=httpx.ConnectError("Connection refused"))

            with pytest.raises(SyncAPIClientError) as exc_info:
                client.health_check()

            assert "cannot connect" in str(exc_info.value).lower()

    def test_list_policies_success(self, client: SyncAPIClient) -> None:
        """Test successful policies listing."""
        mock_response = {
            "policies": [{"policy_id": "P001", "name": "Test Policy"}],
            "invariants": [{"invariant_id": "INV001", "name": "Test Invariant"}],
            "semantic_categories": [{"category_id": "SEM001", "name": "Test Category"}],
        }

        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = client.list_policies()

            assert result == mock_response
            mock_client.request.assert_called_once_with("GET", "/api/v1/policies")

    def test_audit_conversation_success(self, client: SyncAPIClient) -> None:
        """Test successful single conversation audit."""
        conversation = {"conversation_id": "test-001", "agent_id": "agent-1", "events": []}
        mock_response = {"conversation_id": "test-001", "overall_risk_score": 0, "risk_classification": "LOW"}

        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = client.audit_conversation(conversation, config={"run_rule_engine": True})

            assert result == mock_response
            mock_client.request.assert_called_once()
            call_args = mock_client.request.call_args
            assert call_args[0][0] == "POST"
            assert call_args[0][1] == "/api/v1/audit"
            assert call_args[1]["json"]["conversation"] == conversation
            assert call_args[1]["json"]["config"] == {"run_rule_engine": True}

    def test_audit_batch_success(self, client: SyncAPIClient) -> None:
        """Test successful batch audit."""
        conversations = [
            {"conversation_id": "test-001", "agent_id": "agent-1", "events": []},
            {"conversation_id": "test-002", "agent_id": "agent-1", "events": []},
        ]
        mock_response = {"total_conversations": 2, "successfully_audited": 2, "results": []}

        with patch.object(client, "_client", new_callable=MagicMock) as mock_client:
            mock_client.request = MagicMock(return_value=MagicMock(
                raise_for_status=MagicMock(),
                json=MagicMock(return_value=mock_response)
            ))

            result = client.audit_batch(conversations)

            assert result == mock_response
            mock_client.request.assert_called_once()
            call_args = mock_client.request.call_args
            assert call_args[0][0] == "POST"
            assert call_args[0][1] == "/api/v1/audit/batch"
            assert call_args[1]["json"]["conversations"] == conversations


class TestClientFactory:
    """Tests for client factory functions."""

    def test_create_async_client(self) -> None:
        """Test async client factory."""
        client = create_api_client(base_url="http://custom-api", timeout=5.0)
        assert isinstance(client, APIClient)
        assert client.base_url == "http://custom-api"
        assert client.timeout == 5.0

    def test_create_sync_client(self) -> None:
        """Test sync client factory."""
        client = create_sync_api_client(base_url="http://custom-api", timeout=5.0)
        assert isinstance(client, SyncAPIClient)
        assert client.base_url == "http://custom-api"
        assert client.timeout == 5.0


class TestAPIClientError:
    """Tests for API client error classes."""

    def test_async_error_attributes(self) -> None:
        """Test async error has correct attributes."""
        error = APIClientError("Test error", status_code=400, details={"field": "value"})
        assert str(error) == "Test error"
        assert error.status_code == 400
        assert error.details == {"field": "value"}

    def test_sync_error_attributes(self) -> None:
        """Test sync error has correct attributes."""
        error = SyncAPIClientError("Test error", status_code=400, details={"field": "value"})
        assert str(error) == "Test error"
        assert error.status_code == 400
        assert error.details == {"field": "value"}
