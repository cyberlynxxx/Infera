"""Configuration loader for `.infera.yml` governance settings."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError

from infera.models.finding import Severity


class ConfigError(ValueError):
    """Raised when `.infera.yml` is malformed or fails schema validation."""


class SuppressionEntry(BaseModel):
    """A time-bounded suppression entry loaded from `.infera.yml`."""

    rule_id: str
    path: str | None = None
    resource: str | None = None
    reason: str
    expires: date | None = None


class InferaConfig(BaseModel):
    """Top-level configuration loaded from `.infera.yml`."""

    fail_on: Severity | None = Severity.HIGH
    exclude_paths: list[str] = Field(default_factory=list)
    disabled_rules: list[str] = Field(default_factory=list)
    custom_rules_dirs: list[str] = Field(default_factory=list)
    strict_suppressions: bool = True
    suppressions: list[SuppressionEntry] = Field(default_factory=list)


def default_config_yaml() -> str:
    """Return a documented starter `.infera.yml` configuration."""
    return (
        "# Infera configuration — offline Cloud AI & LLM security scanner\n"
        "fail_on: high\n"
        "strict_suppressions: true\n"
        "\n"
        "exclude_paths:\n"
        "  - \"**/.terraform/**\"\n"
        "  - \"**/node_modules/**\"\n"
        "  - \"**/.venv/**\"\n"
        "\n"
        "disabled_rules: []\n"
        "\n"
        "custom_rules_dirs: []\n"
        "  # - policies/infera-rules\n"
        "\n"
        "suppressions: []\n"
        "  # - rule_id: INF-AWS-002\n"
        "  #   resource: aws_sagemaker_notebook_instance.sandbox\n"
        "  #   reason: \"Ephemeral isolated research sandbox\"\n"
        "  #   expires: 2027-06-30\n"
    )


def _parse_fail_on(raw: Any) -> Severity | None:
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if text in {"none", "off", "false", ""}:
        return None
    try:
        return Severity(text)
    except ValueError as exc:
        raise ConfigError(
            f"Invalid fail_on severity '{raw}'. Expected low, medium, high, critical, or none."
        ) from exc


def load_config(config_path: Path | None = None, start_dir: Path | None = None) -> InferaConfig:
    """Load `.infera.yml` from an explicit path or discover it in `start_dir`."""
    target: Path | None = config_path
    if target is None and start_dir is not None:
        base = start_dir if start_dir.is_dir() else start_dir.parent
        candidate = base / ".infera.yml"
        if candidate.is_file():
            target = candidate
    if target is None:
        return InferaConfig()
    if not target.is_file():
        raise ConfigError(f"Configuration file not found: {target}")

    try:
        raw_text = target.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Failed to parse configuration file {target}: {exc}") from exc

    if raw_data is None:
        return InferaConfig()
    if not isinstance(raw_data, dict):
        raise ConfigError(f"Configuration root in {target} must be a YAML mapping.")

    payload = dict(raw_data)
    if "fail_on" in payload:
        payload["fail_on"] = _parse_fail_on(payload["fail_on"])

    # Validate suppressions explicitly so missing reason/path/resource gives clear errors.
    raw_suppressions = payload.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        raise ConfigError("'suppressions' must be a list of suppression entries.")
    for idx, entry in enumerate(raw_suppressions):
        if not isinstance(entry, dict):
            raise ConfigError(f"suppressions[{idx}] must be a mapping.")
        if not str(entry.get("rule_id", "")).strip():
            raise ConfigError(f"suppressions[{idx}] is missing required 'rule_id'.")
        if not str(entry.get("reason", "")).strip():
            raise ConfigError(f"suppressions[{idx}] is missing required 'reason'.")
        if not entry.get("path") and not entry.get("resource"):
            raise ConfigError(
                f"suppressions[{idx}] must specify 'path' or 'resource'."
            )

    try:
        return InferaConfig.model_validate(payload)
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration in {target}: {exc}") from exc
