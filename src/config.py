"""Configuration loading for the CTI Advisory Surveillance pipeline.

Resolution order (later wins):
    1. Built-in defaults (below)
    2. workspace_dir / config.json (deep-merged)
    3. Environment variables (Windows User Environment Variables)
    4. Explicit in-memory ``secrets`` passed to ``Config(..., secrets=...)``

Secrets are never hardcoded or written by ``save_non_secret_config`` / ``save_settings``.
``config.json`` is git-ignored.
"""
from __future__ import annotations

import copy
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Union


def get_bundle_dir() -> Path:
    """Return the read-only application root (PyInstaller _MEIPASS or repo root)."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS).resolve()
    return Path(__file__).resolve().parent.parent


def get_default_app_data_dir() -> Path:
    """Return the per-user writable application data directory on Windows."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
    return base / "CTIAdvisoryStudio"


BASE_DIR = get_bundle_dir()

logger = logging.getLogger(__name__)


def _default_inventory_path() -> str:
    preferred = BASE_DIR.parent / "Unique Application Names.xlsx"
    if preferred.exists():
        return str(preferred)
    return str(BASE_DIR / "inventory.xlsx")


def _build_defaults(workspace_mode: bool = False) -> Dict[str, Any]:
    return {
        "inoreader": {
            "email": "",
            "password": "",
            "app_id": "",
            "app_key": "",
            "token": "",
            "stream_id": "user/-/state/com.google/reading-list",
            "fetch_full_web": True,
            "verify_ssl": True,
            "use_mock_if_missing": False,
        },
        "gemini": {
            "api_key": "",
            "model": "gemini-3.5-flash-lite",
            "triage_model": "",
            "report_model": "",
            "triage_batch_size": 5,
            "requests_per_minute": 12,
            "verify_ssl": True,
            "use_fallback_if_missing": True,
            "isolated_worker": False,
            "ai_gateway_url": "",
        },
        "openai": {
            "api_key": "",
            "model": "gpt-4o-mini",
            "enabled": False,
        },
        "nvd": {"api_key": ""},
        "tenable": {
            "access_key": "",
            "secret_key": "",
            "base_url": "https://cloud.tenable.com",
        },
        "time_window_hours": 24,
        "paths": {
            "inventory_excel": "inventory.xlsx" if workspace_mode else _default_inventory_path(),
            "master_excel": "reports/Master_Advisories.xlsx",
            "daily_reports_dir": "reports/daily",
            "cache_db": "data/advisory_cache.db",
            "log_dir": "logs",
            "telecom_list_excel": "Global Telecom List.xlsx",
            "vendor_list_excel": "Vendor List.xlsx",
            "team_mapping_excel": "Team Mapping.xlsx",
            "master_telecom_excel": "reports/Master_Telecom_Advisories.xlsx",
            "master_vendor_excel": "reports/Master_Vendor_Advisories.xlsx",
            "master_miscellaneous_excel": "reports/Master_Miscellaneous_Advisories.xlsx",
            "master_published_excel": "reports/Master_Published_Advisories.xlsx",
            "advisory_formats_excel": "Advisory Formats.xlsx",
            "detailed_report_template": "Detailed Advisory Report Format.docx",
        },
        "matching": {"case_sensitive": False, "min_word_length": 3},
        "deduplication": {
            "pending_days": 7,
            "same_event_confidence_threshold": 0.85,
            "candidate_similarity_threshold": 0.18,
        },
        "report_tab_templates": {
            "Actionable": "Actionable7",
            "Patching": "Patching4",
            "Information": "Information1",
        },
        "review": {
            "require_approval_for_publication": False,
        },
    }


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


# env var -> (section, key)
_ENV_MAP = {
    "INOREADER_TOKEN": ("inoreader", "token"),
    "INOREADER_APP_ID": ("inoreader", "app_id"),
    "INOREADER_APP_KEY": ("inoreader", "app_key"),
    "INOREADER_EMAIL": ("inoreader", "email"),
    "INOREADER_PASSWORD": ("inoreader", "password"),
    "NVD_API_KEY": ("nvd", "api_key"),
    "TENABLE_ACCESS_KEY": ("tenable", "access_key"),
    "TENABLE_SECRET_KEY": ("tenable", "secret_key"),
    "TENABLE_BASE_URL": ("tenable", "base_url"),
    "OPENAI_API_KEY": ("openai", "api_key"),
}


SECRET_CONFIG_PATHS = (
    ("inoreader", "email"),
    ("inoreader", "password"),
    ("inoreader", "app_id"),
    ("inoreader", "app_key"),
    ("inoreader", "token"),
    ("gemini", "api_key"),
    ("openai", "api_key"),
    ("nvd", "api_key"),
    ("tenable", "access_key"),
    ("tenable", "secret_key"),
)


_SECRET_KEY_TO_PATH = {
    "INOREADER_TOKEN": ("inoreader", "token"),
    "INOREADER_APP_ID": ("inoreader", "app_id"),
    "INOREADER_APP_KEY": ("inoreader", "app_key"),
    "INOREADER_EMAIL": ("inoreader", "email"),
    "INOREADER_PASSWORD": ("inoreader", "password"),
    "GEMINI_API_KEY": ("gemini", "api_key"),
    "NVD_API_KEY": ("nvd", "api_key"),
    "TENABLE_ACCESS_KEY": ("tenable", "access_key"),
    "TENABLE_SECRET_KEY": ("tenable", "secret_key"),
    "OPENAI_API_KEY": ("openai", "api_key"),
}


class Config:
    """Typed-ish accessor around the merged configuration dictionary."""

    def __init__(
        self,
        config_file: str = "config.json",
        workspace_dir: Optional[Union[str, Path]] = None,
        apply_env: bool = True,
        secrets: Optional[Dict[str, str]] = None,
        org_id: Optional[str] = None,
    ):
        self.bundle_dir = BASE_DIR
        self.org_id = org_id
        if self.org_id is not None:
            import re as _re
            if not _re.fullmatch(r"^[a-z0-9][a-z0-9_-]{1,40}$", str(self.org_id)):
                raise ValueError("Invalid org_id: %s" % self.org_id)
        self.workspace_dir = Path(workspace_dir).resolve() if workspace_dir is not None else BASE_DIR
        self.base_dir = self.workspace_dir
        cfg_path = Path(config_file)
        self.config_path = cfg_path if cfg_path.is_absolute() else (self.workspace_dir / cfg_path)
        self.data: Dict[str, Any] = _build_defaults(workspace_mode=(workspace_dir is not None))
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as handle:
                    _deep_merge(self.data, json.load(handle))
            except (OSError, json.JSONDecodeError) as exc:
                logger.error("Could not read %s: %s", self.config_path, exc)
        if apply_env:
            self._apply_env_overrides()
        if secrets:
            self.apply_secrets(secrets)

    def _apply_env_overrides(self) -> None:
        for env_name, (section, key) in _ENV_MAP.items():
            value = os.environ.get(env_name)
            if value:
                self.data.setdefault(section, {})[key] = value
        gemini_env = os.environ.get("GEMINI_API_KEY")
        current = str(self.data.get("gemini", {}).get("api_key") or "").strip()
        if gemini_env and not current:
            self.data.setdefault("gemini", {})["api_key"] = gemini_env

    def apply_secrets(self, secrets: Dict[str, Optional[str]]) -> None:
        """Inject a flat dict of secret keys into memory only (never persisted to config.json)."""
        for key, value in (secrets or {}).items():
            if not value:
                continue
            mapping = _SECRET_KEY_TO_PATH.get(key)
            if mapping:
                section, field = mapping
                self.data.setdefault(section, {})[field] = str(value).strip()

    def all_secret_values(self) -> list[str]:
        vals = []
        for section, key in SECRET_CONFIG_PATHS:
            v = str(self.get(section, key, default="") or "").strip()
            if v:
                vals.append(v)
        return vals

    def ai_only_config(self):
        """Return an isolated AIConfigView with ONLY LLM settings and ZERO workspace/inventory paths."""
        from .ai_gateway import AIConfigView

        return AIConfigView.from_config(self)

    def get(self, *keys: Union[str, Iterable[str]], default: Any = None) -> Any:
        """``get("paths", "master_excel")`` or ``get("paths.master_excel")``."""
        if len(keys) == 1 and isinstance(keys[0], str) and "." in keys[0]:
            keys = tuple(keys[0].split("."))
        node: Any = self.data
        for key in keys:
            if isinstance(node, dict) and key in node:
                node = node[key]
            else:
                return default
        return node

    def resolve_path(self, *keys: str) -> Path:
        """Resolve a configured path relative to workspace_dir (enforces org containment when org_id is set)."""
        raw = self.get(*keys)
        if not raw:
            raise KeyError("Path not configured: %s" % ".".join(keys))
        path = Path(raw)
        if self.org_id is not None:
            if path.is_absolute() or ".." in path.parts:
                raise PermissionError("Path '%s' violates org '%s' isolation" % (raw, self.org_id))
            resolved = (self.workspace_dir / path).resolve()
            try:
                resolved.relative_to(self.workspace_dir)
            except ValueError:
                raise PermissionError("Resolved path '%s' escaped org '%s' root" % (resolved, self.org_id))
            return resolved
        return path if path.is_absolute() else (self.workspace_dir / path)

    def save_non_secret_config(self, path: Union[str, Path, None] = None) -> Path:
        """Persist non-secret configuration settings to disk, stripping all credentials."""
        target = Path(path) if path else self.config_path
        sanitized = copy.deepcopy(self.data)
        for section, key in SECRET_CONFIG_PATHS:
            if isinstance(sanitized.get(section), dict) and key in sanitized[section]:
                sanitized[section][key] = ""
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(".tmp_%s_%s" % (os.getpid(), target.name))
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(sanitized, handle, indent=2)
        os.replace(tmp, target)
        return target

    def save_settings(self, path: Union[str, Path, None] = None) -> Path:
        """Alias for ``save_non_secret_config`` (strips all credentials)."""
        return self.save_non_secret_config(path=path)

    def save_template(self, path: Union[str, Path, None] = None) -> Path:
        """Write a credential-free template of the default configuration."""
        target = Path(path) if path else self.workspace_dir / "config.example.json"
        template = copy.deepcopy(_build_defaults(workspace_mode=True))
        template["inoreader"]["verify_ssl"] = True
        template["gemini"]["verify_ssl"] = True
        template["paths"]["inventory_excel"] = "inventory.xlsx"
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(template, handle, indent=2)
        return target
