"""Application configuration loaded from environment variables."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for the VoiceGuard service."""

    env: str = "development"
    log_level: str = "INFO"
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    dashboard_port: int = 8501
    api_base_url: str = "http://localhost:8000"
    database_url: str = "sqlite:///./voiceguard.db"
    policy_config_path: str = "config/policies.yaml"
    semantic_backend: str = "disabled"

    # Semantic provider configuration
    semantic_provider: str = "disabled"  # disabled, mock, openai
    semantic_api_endpoint: str | None = None
    semantic_api_key: str | None = None
    semantic_model: str | None = None
    semantic_request_timeout: float = 30.0
    semantic_max_response_tokens: int = 2048
    semantic_max_context_tokens: int = 8192

    # Risk engine configuration
    risk_severity_critical_weight: int = 100
    risk_severity_high_weight: int = 70
    risk_severity_medium_weight: int = 40
    risk_severity_low_weight: int = 15
    risk_severity_info_weight: int = 5
    risk_critical_threshold: int = 80
    risk_high_threshold: int = 50
    risk_medium_threshold: int = 20

    model_config = SettingsConfigDict(
        env_prefix="VOICEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


def get_settings() -> Settings:
    """Return a configured Settings instance."""
    return Settings()
