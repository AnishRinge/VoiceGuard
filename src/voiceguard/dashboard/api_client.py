"""API client for VoiceGuard dashboard to communicate with FastAPI backend."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from voiceguard.config import get_settings

logger = logging.getLogger(__name__)


class APIClientError(Exception):
    """Base exception for API client errors."""

    def __init__(self, message: str, status_code: int | None = None, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.details = details


class APIClient:
    """HTTP client for VoiceGuard FastAPI backend."""

    def __init__(self, base_url: str | None = None, timeout: float = 30.0):
        self.base_url = base_url or get_settings().api_base_url
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> APIClient:
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout)
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    async def _request(self, method: str, path: str, **kwargs) -> dict[str, Any]:
        """Make an HTTP request and handle errors."""
        if not self._client:
            self._client = httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout)

        try:
            response = await self._client.request(method, path, **kwargs)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as e:
            error_detail = {}
            try:
                error_detail = e.response.json()
            except Exception:
                error_detail = {"message": e.response.text}

            message = error_detail.get("message", str(e))
            if isinstance(message, dict):
                message = message.get("message", str(e))

            raise APIClientError(
                message=f"API error: {message}",
                status_code=e.response.status_code,
                details=error_detail.get("details"),
            ) from e
        except httpx.TimeoutException as e:
            raise APIClientError(f"Request timeout after {self.timeout}s") from e
        except httpx.ConnectError as e:
            raise APIClientError(f"Cannot connect to API at {self.base_url}: {e}") from e
        except Exception as e:
            raise APIClientError(f"Unexpected error: {e}") from e

    async def health_check(self) -> dict[str, Any]:
        """Check API health."""
        return await self._request("GET", "/health")

    async def list_policies(self) -> dict[str, Any]:
        """Get list of active policies, invariants, and semantic categories."""
        return await self._request("GET", "/api/v1/policies")

    async def audit_conversation(
        self,
        conversation: dict[str, Any],
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a single conversation for audit."""
        payload = {"conversation": conversation}
        if config:
            payload["config"] = config
        return await self._request("POST", "/api/v1/audit", json=payload)

    async def audit_batch(
        self,
        conversations: list[dict[str, Any]],
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a batch of conversations for audit."""
        payload = {"conversations": conversations}
        if config:
            payload["config"] = config
        return await self._request("POST", "/api/v1/audit/batch", json=payload)


def create_api_client(base_url: str | None = None, timeout: float = 30.0) -> APIClient:
    """Factory function to create an API client."""
    return APIClient(base_url=base_url, timeout=timeout)
