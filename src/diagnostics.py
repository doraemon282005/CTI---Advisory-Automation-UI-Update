"""Preflight diagnostics (--check) for runtime, files, SQLite, secrets, and providers."""
from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any, Dict, List, Optional

import requests

from .cache_db import AdvisoryCacheDB
from .config import BASE_DIR, Config
from .inoreader_client import InoreaderClient
from .intel_fetcher import CISA_KEV_URL, EPSS_URL, NVD_URL
from .net import configure_tls, redact_secrets
from .rust_bridge import rust_status
from .tenable_client import TenableClient
from .workspace_validator import validate_workspace_file


def _check_imports() -> Dict[str, Any]:
    mods = ["requests", "urllib3", "openpyxl", "docx", "lxml", "truststore", "reportlab"]
    missing = []
    for m in mods:
        try:
            importlib.import_module(m)
        except Exception:
            missing.append(m)
    return {"ok": not missing, "missing": missing}


def run_check(
    config: Config,
    *,
    check_network: bool = True,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    """Verify runtime imports, workspace files, DB, secret presence (never values), and providers."""
    configure_tls()
    sess = session or requests.Session()
    secrets_list = config.all_secret_values()

    def safe_msg(text: str) -> str:
        return redact_secrets(text, extra_secrets=secrets_list)

    imports_info = _check_imports()

    # Workspace folders
    writable_ok = True
    folder_errors: List[str] = []
    for key in ("daily_reports_dir", "log_dir"):
        try:
            p = config.resolve_path("paths", key)
            p.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            writable_ok = False
            folder_errors.append(safe_msg(str(exc)))

    # Input files
    file_checks: Dict[str, Dict[str, Any]] = {}
    file_map = {
        "inventory": "inventory_excel",
        "telecom_list": "telecom_list_excel",
        "vendor_list": "vendor_list_excel",
        "team_mapping": "team_mapping_excel",
        "advisory_formats": "advisory_formats_excel",
        "detailed_report_template": "detailed_report_template",
    }
    for fkey, cfg_key in file_map.items():
        try:
            path = config.resolve_path("paths", cfg_key)
            file_checks[fkey] = validate_workspace_file(fkey, path)
        except Exception as exc:
            file_checks[fkey] = {"valid": False, "file_key": fkey, "errors": [safe_msg(str(exc))]}

    # SQLite check
    sqlite_ok = False
    sqlite_err = ""
    try:
        db_path = config.resolve_path("paths", "cache_db")
        db = AdvisoryCacheDB(str(db_path))
        db.get_stats()
        db.close()
        sqlite_ok = True
    except Exception as exc:
        sqlite_err = safe_msg(str(exc))

    # Credentials presence (never reveal values)
    ino_cfg = config.get("inoreader", default={}) or {}
    inoreader_creds = bool(
        (ino_cfg.get("app_id") and ino_cfg.get("app_key"))
        and (ino_cfg.get("token") or (ino_cfg.get("email") and ino_cfg.get("password")))
    )
    gemini_key = str(config.get("gemini", "api_key", default="") or "").strip()
    gemini_model = str(config.get("gemini", "model", default="gemini-3.5-flash-lite") or "gemini-3.5-flash-lite").strip()
    nvd_key = str(config.get("nvd", "api_key", default="") or "").strip()
    tenable = TenableClient.from_config(config)

    providers: Dict[str, Dict[str, Any]] = {
        "inoreader": {"configured": inoreader_creds, "ok": None, "message": "Configured" if inoreader_creds else "Credentials missing"},
        "gemini": {"configured": bool(gemini_key), "model": gemini_model, "ok": None, "message": "Configured" if gemini_key else "API key missing (rules fallback active)"},
        "nvd": {"configured": bool(nvd_key), "ok": None, "message": "API key set" if nvd_key else "No API key (6.5s pacing)"},
        "kev": {"configured": True, "ok": None, "message": "Not checked"},
        "epss": {"configured": True, "ok": None, "message": "Not checked"},
        "tenable": {"configured": tenable.is_configured(), "ok": None, "message": "Configured" if tenable.is_configured() else "Not configured"},
    }

    if check_network:
        # Inoreader
        if inoreader_creds:
            try:
                client = InoreaderClient(config, session=sess)
                authed = client.authenticate(force=bool(client.email and client.password and not client.token))
                if authed:
                    r = sess.get("%s/user-info" % client.BASE_URL, headers=client._headers(), timeout=10, verify=client.verify_ssl)
                    providers["inoreader"].update(ok=(r.status_code == 200), message="HTTP %s" % r.status_code)
                else:
                    providers["inoreader"].update(ok=False, message="Authentication failed")
            except Exception as exc:
                providers["inoreader"].update(ok=False, message=safe_msg(str(exc)))
        else:
            providers["inoreader"]["ok"] = False

        # Gemini (including model existence)
        if gemini_key:
            try:
                r = sess.get(
                    "https://generativelanguage.googleapis.com/v1beta/models/%s" % gemini_model,
                    params={"key": gemini_key},
                    timeout=10,
                    verify=bool(config.get("gemini", "verify_ssl", default=True)),
                )
                providers["gemini"].update(
                    ok=(r.status_code == 200),
                    message=("Model '%s' available" % gemini_model) if r.status_code == 200 else ("HTTP %s" % r.status_code),
                )
            except Exception as exc:
                providers["gemini"].update(ok=False, message=safe_msg(str(exc)))
        else:
            providers["gemini"]["ok"] = True  # optional (rules fallback)

        # NVD
        try:
            headers = {"apiKey": nvd_key} if nvd_key else {}
            r = sess.get(NVD_URL, params={"cveId": "CVE-2021-44228"}, headers=headers, timeout=10)
            providers["nvd"].update(ok=(r.status_code == 200), message="HTTP %s" % r.status_code)
        except Exception as exc:
            providers["nvd"].update(ok=False, message=safe_msg(str(exc)))

        # CISA KEV
        try:
            r = sess.get(CISA_KEV_URL, timeout=10)
            providers["kev"].update(ok=(r.status_code == 200), message="HTTP %s" % r.status_code)
        except Exception as exc:
            providers["kev"].update(ok=False, message=safe_msg(str(exc)))

        # FIRST EPSS
        try:
            r = sess.get(EPSS_URL, params={"cve": "CVE-2021-44228"}, timeout=10)
            providers["epss"].update(ok=(r.status_code == 200), message="HTTP %s" % r.status_code)
        except Exception as exc:
            providers["epss"].update(ok=False, message=safe_msg(str(exc)))

        # Tenable
        if tenable.is_configured():
            try:
                r = sess.get("%s/server/properties" % tenable.base_url, headers=tenable._headers(), timeout=10, verify=tenable.verify_ssl)
                providers["tenable"].update(ok=(r.status_code == 200), message="HTTP %s" % r.status_code)
            except Exception as exc:
                providers["tenable"].update(ok=False, message=safe_msg(str(exc)))
        else:
            providers["tenable"]["ok"] = True  # optional

    ui_dist = (BASE_DIR / "app_ui" / "dist").is_dir()
    files_ok = all(v.get("valid") for v in file_checks.values())
    overall_ok = imports_info["ok"] and writable_ok and sqlite_ok and files_ok

    return {
        "ok": overall_ok,
        "workspace_dir": str(config.workspace_dir),
        "imports": imports_info,
        "folders": {"ok": writable_ok, "errors": folder_errors},
        "sqlite": {"ok": sqlite_ok, "error": sqlite_err},
        "files": file_checks,
        "ui_built": ui_dist,
        "rust_acceleration": rust_status(),
        "providers": providers,
    }
