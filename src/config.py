"""Centralized application configuration loaded from environment variables."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed runtime settings for the AI Voice Agent Safety & Invariant Verification Framework."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = Field(default="development")
    log_level: str = Field(default="INFO")

    # Database settings
    database_url: str = Field(default="sqlite:///./data/audit_framework.db")
    sqlite_busy_timeout_ms: int = Field(default=5000, ge=500, le=60000)

    # Policy Engine settings
    policies_dir: Path = Field(default=Path("./policies"))
    active_policy_version: str = Field(default="1.1.0")

    # Concurrency & Backpressure
    worker_count: int = Field(default=4, ge=1, le=64)
    queue_max_size: int = Field(default=2000, ge=10, le=100000)
    cpu_pool_workers: int = Field(default=2, ge=1, le=32)
    max_payload_bytes: int = Field(default=1_048_576, ge=1024)
    max_turns_per_call: int = Field(default=1000, ge=10)

    # Security
    admin_api_key: str = Field(default="dev-admin-key-change-in-production")

    # Optional Layer B: Gemini Semantic AI Analysis
    gemini_api_key: str | None = Field(default=None)
    gemini_model: str = Field(default="gemini-2.5-flash")
    gemini_timeout_seconds: float = Field(default=8.0, ge=0.5, le=60.0)
    gemini_max_retries: int = Field(default=2, ge=0, le=5)
    gemini_rate_limit_rps: float = Field(default=5.0, ge=0.1, le=100.0)
    gemini_circuit_breaker_threshold: int = Field(default=5, ge=1, le=50)
    gemini_circuit_breaker_reset_seconds: float = Field(default=30.0, ge=1.0, le=300.0)

    @property
    def sqlite_path(self) -> Path:
        """Extract local filesystem path from SQLite URL."""
        raw = self.database_url
        if raw.startswith("sqlite:///"):
            return Path(raw.removeprefix("sqlite:///"))
        if raw.startswith("sqlite://"):
            return Path(raw.removeprefix("sqlite://"))
        return Path("./data/audit_framework.db")

    @property
    def semantic_enabled(self) -> bool:
        """Whether optional Gemini semantic verification is configured."""
        return bool(self.gemini_api_key and self.gemini_api_key.strip())


def get_settings() -> Settings:
    """Return a fresh Settings instance."""
    return Settings()
