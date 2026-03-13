"""
reconGuru Config Loader — Loads and validates config.yaml,
auto-disables sources that require API keys when those keys are missing.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

from src import logger


_REQUIRED_KEYS: dict[str, str] = {
    "urlscan": "urlscan",
    "securitytrails": "securitytrails",
    "virustotal": "virustotal",
    "shodan": "shodan",
}

_API_KEY_SOURCES: dict[str, str] = {
    # source_name -> api_keys field
    "urlscan": "urlscan",
    "securitytrails": "securitytrails",
    "virustotal": "virustotal",
    "shodan": "shodan",
    "censys": "censys_id",
}


def load_config(config_path: str | Path) -> dict[str, Any]:
    """
    Load config.yaml, validate required structure, and auto-disable
    any source or enrichment that requires an API key but has none set.

    Returns the fully resolved config dict.
    """
    config_path = Path(config_path)
    if not config_path.exists():
        logger.error(f"Config file not found: {config_path}")
        sys.exit(1)

    with open(config_path, "r", encoding="utf-8") as fh:
        try:
            cfg: dict[str, Any] = yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            logger.error(f"Failed to parse config.yaml: {exc}")
            sys.exit(1)

    _validate_config(cfg)
    _auto_disable_sources(cfg)
    return cfg


def _validate_config(cfg: dict[str, Any]) -> None:
    """Ensure mandatory top-level sections exist."""
    required_sections = [
        "api_keys",
        "subdomain_sources",
        "port_scanning",
        "exploit_sources",
        "enrichment",
        "behaviour",
        "output",
    ]
    for section in required_sections:
        if section not in cfg:
            logger.error(f"Config is missing required section: '{section}'")
            sys.exit(1)


def _auto_disable_sources(cfg: dict[str, Any]) -> None:
    """
    Auto-disable any source that has requires_api_key: true but the
    corresponding api_keys entry is empty or missing.
    """
    api_keys: dict[str, str] = cfg.get("api_keys", {})

    # Check subdomain sources
    for source_name, source_cfg in cfg.get("subdomain_sources", {}).items():
        if not isinstance(source_cfg, dict):
            continue
        if source_cfg.get("requires_api_key", False):
            key_field = _API_KEY_SOURCES.get(source_name, source_name)
            key_value = api_keys.get(key_field, "").strip()
            if not key_value:
                if source_cfg.get("enabled", False):
                    logger.warning(f"{source_name} disabled — no API key configured")
                source_cfg["enabled"] = False

    # Check enrichment sources
    for enrich_name, enrich_cfg in cfg.get("enrichment", {}).items():
        if not isinstance(enrich_cfg, dict):
            continue
        if enrich_cfg.get("requires_api_key", False):
            key_field = _API_KEY_SOURCES.get(enrich_name, enrich_name)
            key_value = api_keys.get(key_field, "").strip()
            if not key_value:
                if enrich_cfg.get("enabled", False):
                    logger.warning(f"{enrich_name} disabled — no API key configured")
                enrich_cfg["enabled"] = False


def get_api_key(cfg: dict[str, Any], key_name: str) -> str:
    """Return an API key value from config, or empty string if not set."""
    return cfg.get("api_keys", {}).get(key_name, "").strip()


def get_output_dir(cfg: dict[str, Any]) -> Path:
    """Return the configured output base directory as a Path."""
    return Path(cfg.get("output", {}).get("base_dir", "./outputs"))


def is_stealth(cfg: dict[str, Any]) -> bool:
    """Return True if stealth mode is enabled in config."""
    return bool(cfg.get("behaviour", {}).get("stealth_mode", False))


def get_concurrency(cfg: dict[str, Any], stealth_override: bool = False) -> int:
    """Return concurrency cap — 10 in stealth mode, config value otherwise."""
    if stealth_override or is_stealth(cfg):
        return 10
    return int(cfg.get("behaviour", {}).get("max_concurrent_requests", 50))


def get_timeout(cfg: dict[str, Any]) -> int:
    """Return request timeout in seconds."""
    return int(cfg.get("behaviour", {}).get("timeout_seconds", 10))


def get_user_agent(cfg: dict[str, Any]) -> str:
    """Return configured user agent string."""
    return cfg.get("behaviour", {}).get("user_agent", "reconGuru/1.0")
