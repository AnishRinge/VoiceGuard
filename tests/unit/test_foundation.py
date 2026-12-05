"""Foundational smoke tests for configuration and API health check."""

from fastapi.testclient import TestClient

from voiceguard import __version__
from voiceguard.api.app import create_app
from voiceguard.config import Settings, get_settings


def test_package_version() -> None:
    """Verify the package exposes a semantic version string."""
    assert __version__ == "0.1.0"


def test_settings_defaults(monkeypatch) -> None:
    """Verify default settings and environment variable overrides."""
    monkeypatch.setenv("VOICEGUARD_ENV", "testing")
    monkeypatch.setenv("VOICEGUARD_API_PORT", "9001")
    settings = get_settings()
    assert isinstance(settings, Settings)
    assert settings.env == "testing"
    assert settings.api_port == 9001


def test_health_endpoint() -> None:
    """Verify the FastAPI /health route responds with service status."""
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["version"] == __version__
