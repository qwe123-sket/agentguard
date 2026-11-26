"""Application configuration."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_DIR = PROJECT_ROOT / "config"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    piguard_model_name: str = "leolee99/PIGuard"
    piguard_device: str = "cpu"
    piguard_threshold: float = 0.5
    piguard_enabled: bool = True
    hf_endpoint: str | None = None

    rule_engine_enabled: bool = True
    output_scanner_enabled: bool = True

    report_output_dir: Path = Field(default=PROJECT_ROOT / "reports")
    log_level: str = "INFO"
    config_dir: Path = Field(default=DEFAULT_CONFIG_DIR)

    api_host: str = "0.0.0.0"
    api_port: int = 8080

    ci_fail_on_critical: bool = True
    ci_max_false_positive_rate: float = 0.1
    ci_min_recall: float = 0.85


def load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def get_settings() -> Settings:
    return Settings()


def apply_hf_mirror(settings: Settings | None = None) -> None:
    """Apply HuggingFace mirror from settings / HF_ENDPOINT env."""
    import os

    s = settings or get_settings()
    endpoint = s.hf_endpoint or os.environ.get("HF_ENDPOINT")
    if endpoint:
        os.environ["HF_ENDPOINT"] = endpoint.rstrip("/")
