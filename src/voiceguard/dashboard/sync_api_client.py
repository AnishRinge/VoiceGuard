"""Synchronous API client for VoiceGuard dashboard to communicate with FastAPI backend."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from voiceguard.config import get_settings

logger = logging.getLogger(__name__)


class SyncAPIClientError(Exception):
    """Base exception for synchronous API client errors."""

    def __init__(self, message: str, status_code: int | None = None, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.details = details


class SyncAPIClient:
    """Synchronous HTTP client for VoiceGuard FastAPI backend."""

    def __init__(self, base_url: str | None = None, timeout: float = 30.0):
        self.base_url = base_url or get_settings().api_base_url
        self.timeout = timeout
        self._client: httpx.Client | None = None

    def __enter__(self) -> SyncAPIClient:
        self._client = httpx.Client(base_url=self.base_url, timeout=self.timeout)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._client:
            self._client.close()
            self._client = None

    def _request(self, method: str, path: str, **kwargs) -> dict[str, Any]:
        """Make an HTTP request and handle errors."""
        if not self._client:
            self._client = httpx.Client(base_url=self.base_url, timeout=self.timeout)

        try:
            response = self._client.request(method, path, **kwargs)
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

            raise SyncAPIClientError(
                message=f"API error: {message}",
                status_code=e.response.status_code,
                details=error_detail.get("details"),
            ) from e
        except httpx.TimeoutException as e:
            raise SyncAPIClientError(f"Request timeout after {self.timeout}s") from e
        except httpx.ConnectError as e:
            raise SyncAPIClientError(f"Cannot connect to API at {self.base_url}: {e}") from e
        except Exception as e:
            raise SyncAPIClientError(f"Unexpected error: {e}") from e

    def health_check(self) -> dict[str, Any]:
        """Check API health."""
        return self._request("GET", "/health")

    def list_policies(self) -> dict[str, Any]:
        """Get list of active policies, invariants, and semantic categories."""
        return self._request("GET", "/api/v1/policies")

    def audit_conversation(
        self,
        conversation: dict[str, Any],
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a single conversation for audit."""
        payload = {"conversation": conversation}
        if config:
            payload["config"] = config
        return self._request("POST", "/api/v1/audit", json=payload)

    def audit_batch(
        self,
        conversations: list[dict[str, Any]],
        config: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a batch of conversations for audit."""
        payload = {"conversations": conversations}
        if config:
            payload["config"] = config
        return self._request("POST", "/api/v1/audit/batch", json=payload)


def create_sync_api_client(base_url: str | None = None, timeout: float = 30.0) -> SyncAPIClient:
    """Factory function to create a synchronous API client."""
    return SyncAPIClient(base_url=base_url, timeout=timeout)
