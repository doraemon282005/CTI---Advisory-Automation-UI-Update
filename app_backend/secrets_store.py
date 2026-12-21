"""Windows Credential Manager secret vault via keyring, namespaced per workspace profile."""
from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

import keyring
from keyring.errors import KeyringError, PasswordDeleteError

from src.config import Config
from src.db_backend import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

SECRET_KEYS: Dict[str, Tuple[str, str]] = {
    "INOREADER_APP_ID": ("inoreader", "app_id"),
    "INOREADER_APP_KEY": ("inoreader", "app_key"),
    "INOREADER_TOKEN": ("inoreader", "token"),
    "INOREADER_EMAIL": ("inoreader", "email"),
    "INOREADER_PASSWORD": ("inoreader", "password"),
    "GEMINI_API_KEY": ("gemini", "api_key"),
    "NVD_API_KEY": ("nvd", "api_key"),
    "TENABLE_ACCESS_KEY": ("tenable", "access_key"),
    "TENABLE_SECRET_KEY": ("tenable", "secret_key"),
    "OPENAI_API_KEY": ("openai", "api_key"),
}


def mask_secret(value: Optional[str]) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if len(raw) <= 4:
        return "\u2022\u2022\u2022\u2022"
    return "\u2022\u2022\u2022\u2022" + raw[-4:]


def is_masked_placeholder(value: Optional[str]) -> bool:
    return str(value or "").strip().startswith("\u2022\u2022\u2022\u2022")


class SecretsStore:
    """Stores and retrieves sensitive API credentials in Windows Credential Manager."""

    def __init__(
        self,
        workspace_dir: Union[str, Path],
        service_prefix: str = "CTIAdvisoryStudio",
        org_id: Optional[str] = None,
    ):
        self.workspace_dir = Path(workspace_dir).resolve()
        self.org_id = org_id
        if org_id:
            from src.org_manager import validate_org_id

            clean_org = validate_org_id(org_id)
            self.service_name = "cti/%s" % clean_org
            self._legacy_service_name: Optional[str] = None
        else:
            ws_key = str(self.workspace_dir).casefold().encode("utf-8")
            ws_hash = hashlib.sha256(ws_key).hexdigest()[:12]
            legacy_hash = hashlib.sha1(ws_key, usedforsecurity=False).hexdigest()[:12]
            self.service_name = "%s:%s" % (service_prefix, ws_hash)
            self._legacy_service_name = "%s:%s" % (service_prefix, legacy_hash)

    def get_secret(self, key: str) -> str:
        if key not in SECRET_KEYS:
            raise KeyError("Unknown secret key: %s" % key)
        try:
            val = keyring.get_password(self.service_name, key)
            if not val and self._legacy_service_name:
                val = keyring.get_password(self._legacy_service_name, key)
            return str(val or "")
        except KeyringError as exc:
            logger.warning("Keyring read failed for %s: %s", key, exc)
            return ""

    def set_secret(self, key: str, value: Optional[str]) -> None:
        if key not in SECRET_KEYS:
            raise KeyError("Unknown secret key: %s" % key)
        text = str(value or "").strip()
        if is_masked_placeholder(text):
            return
        if not text:
            self.delete_secret(key)
            return
        keyring.set_password(self.service_name, key, text)

    def delete_secret(self, key: str) -> None:
        if key not in SECRET_KEYS:
            raise KeyError("Unknown secret key: %s" % key)
        try:
            keyring.delete_password(self.service_name, key)
        except PasswordDeleteError:
            pass
        except KeyringError as exc:
            logger.warning("Keyring delete failed for %s: %s", key, exc)

    def get_all_secrets(self) -> Dict[str, str]:
        return {k: self.get_secret(k) for k in SECRET_KEYS}

    def get_masked_secrets(self) -> Dict[str, Dict[str, object]]:
        out: Dict[str, Dict[str, object]] = {}
        for k in SECRET_KEYS:
            val = self.get_secret(k)
            out[k] = {"configured": bool(val), "masked": mask_secret(val)}
        return out

    def update_secrets(self, updates: Dict[str, Optional[str]]) -> None:
        for key, value in (updates or {}).items():
            if key not in SECRET_KEYS:
                continue
            if value is None or is_masked_placeholder(value):
                continue
            self.set_secret(key, value)

    def inject_into_config(self, cfg: Config) -> Config:
        """Inject stored secrets into Config.data in memory without writing them to config.json."""
        for key, (section, field) in SECRET_KEYS.items():
            val = self.get_secret(key)
            if val:
                cfg.data.setdefault(section, {})[field] = val
        return cfg


class SyncSecretsStore(SecretsStore):
    """Multi-user shared encrypted secrets vault backed by PostgreSQL/SQLite ``org_secrets``."""

    def __init__(
        self,
        workspace_dir: Union[str, Path],
        sync_db,
        *,
        org_id: Optional[str] = None,
        master_key: Optional[str] = None,
    ):
        self.workspace_dir = Path(workspace_dir).resolve()
        self.org_id = org_id or "vil"
        self.sync_db = sync_db
        self.service_name = "cti/%s" % self.org_id
        env_key = str(master_key or os.environ.get("CTI_SECRETS_MASTER_KEY") or "").strip()
        is_prod = (
            os.environ.get("CTI_ENV", "").strip().lower() in ("prod", "production")
            or bool(getattr(sync_db, "is_pg", False))
        )
        if is_prod and (not env_key or env_key.lower().startswith(("change_me", "dev-synchronized"))):
            raise RuntimeError(
                "CTI_SECRETS_MASTER_KEY must be set to a strong secret in production / PostgreSQL mode."
            )
        if not env_key:
            logger.warning("CTI_SECRETS_MASTER_KEY not set; using insecure local development fallback.")
            env_key = "dev-synchronized-master-key-change-in-prod"
        self.master_key = env_key

    def get_secret(self, key: str) -> str:
        if key not in SECRET_KEYS:
            raise KeyError("Unknown secret key: %s" % key)
        row = self.sync_db.fetchone(
            "SELECT ciphertext FROM org_secrets WHERE org_id = ? AND secret_key = ?",
            (self.org_id, key),
        )
        if not row or not row.get("ciphertext"):
            return ""
        try:
            return decrypt_secret(row["ciphertext"], self.master_key)
        except Exception as exc:
            logger.warning("Failed to decrypt org secret %s/%s: %s", self.org_id, key, exc)
            return ""

    def set_secret(self, key: str, value: Optional[str]) -> None:
        if key not in SECRET_KEYS:
            raise KeyError("Unknown secret key: %s" % key)
        text = str(value or "").strip()
        if is_masked_placeholder(text):
            return
        if not text:
            self.delete_secret(key)
            return
        ct = encrypt_secret(text, self.master_key)
        self.sync_db.execute(
            "INSERT INTO org_secrets (org_id, secret_key, ciphertext, updated_by) VALUES (?,?,?,?) "
            "ON CONFLICT(org_id, secret_key) DO UPDATE SET ciphertext=excluded.ciphertext, "
            "updated_at=CURRENT_TIMESTAMP",
            (self.org_id, key, ct, "server"),
        )

    def delete_secret(self, key: str) -> None:
        if key not in SECRET_KEYS:
            raise KeyError("Unknown secret key: %s" % key)
        self.sync_db.execute(
            "DELETE FROM org_secrets WHERE org_id = ? AND secret_key = ?",
            (self.org_id, key),
        )
