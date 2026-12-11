"""Writable user workspace initialization, predefined asset seeding, and profile state."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .config import BASE_DIR, Config, get_default_app_data_dir
from .workspace_validator import WorkspaceValidationError, assert_valid_workspace_file, validate_workspace_file

logger = logging.getLogger(__name__)

PREDEFINED_FILES: Dict[str, Dict[str, str]] = {
    "inventory": {
        "filename": "inventory.xlsx",
        "config_path_key": "inventory_excel",
        "title": "Application Inventory",
        "description": "Operated applications & components matched against incoming CTI advisories.",
        "accept_ext": ".xlsx",
        "required_structure": "Sheet 'Application_Inventory' with application / vendor columns",
    },
    "telecom_list": {
        "filename": "Global Telecom List.xlsx",
        "config_path_key": "telecom_list_excel",
        "title": "Global Telecom Watchlist",
        "description": "Telecom operators & carriers used for priority Telecom routing.",
        "accept_ext": ".xlsx",
        "required_structure": "Sheet 'CTI Watchlist' with 'Priority' & 'Company / Operator' columns",
    },
    "vendor_list": {
        "filename": "Vendor List.xlsx",
        "config_path_key": "vendor_list_excel",
        "title": "Vendor Watchlist",
        "description": "Strategic vendors & suppliers used for Vendor routing.",
        "accept_ext": ".xlsx",
        "required_structure": "Sheet 'Sheet1' with vendor names",
    },
    "team_mapping": {
        "filename": "Team Mapping.xlsx",
        "config_path_key": "team_mapping_excel",
        "title": "Team Mapping Workbook",
        "description": "Maps advisory types, triggers, and keywords to recipient teams & Email Ask text.",
        "accept_ext": ".xlsx",
        "required_structure": "Sheet 'Team Mapping' with Team Name, Advisory Types, Triggers, Keywords, Email Ask",
    },
    "advisory_formats": {
        "filename": "Advisory Formats.xlsx",
        "config_path_key": "advisory_formats_excel",
        "title": "Excel Advisory Report Formats",
        "description": "Template tabs embedded into daily workbooks for Selected non-LOW advisories.",
        "accept_ext": ".xlsx",
        "required_structure": "Tabs 'Actionable7', 'Patching4', and 'Information1'",
    },
    "detailed_report_template": {
        "filename": "Detailed Advisory Report Format.docx",
        "config_path_key": "detailed_report_template",
        "title": "Word Detailed Report Template",
        "description": "Branded Word report template with styles and structured advisory tables.",
        "accept_ext": ".docx",
        "required_structure": "Valid .docx containing 7 structured template tables",
    },
}


def get_defaults_dir() -> Path:
    """Locate bundled read-only predefined template/background files."""
    bundled = BASE_DIR / "defaults"
    if bundled.is_dir():
        return bundled
    return BASE_DIR


def get_default_workspace_dir() -> Path:
    return get_default_app_data_dir() / "workspaces" / "default"


def _app_state_path() -> Path:
    return get_default_app_data_dir() / "app_state.json"


def _load_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(".tmp_%s_%s" % (os.getpid(), path.name))
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
    os.replace(tmp, path)


def get_active_workspace_dir() -> Path:
    env_ws = os.environ.get("CTI_STUDIO_WORKSPACE")
    if env_ws:
        return Path(env_ws).expanduser().resolve()
    state = _load_json(_app_state_path())
    raw = str(state.get("active_workspace") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return get_default_workspace_dir().resolve()


def set_active_workspace_dir(workspace_dir: Union[str, Path]) -> Path:
    target = Path(workspace_dir).expanduser().resolve()
    state = _load_json(_app_state_path())
    state["active_workspace"] = str(target)
    recent = [p for p in state.get("recent_workspaces", []) if p != str(target)]
    recent.insert(0, str(target))
    state["recent_workspaces"] = recent[:8]
    _save_json_atomic(_app_state_path(), state)
    return target


def get_recent_workspaces() -> List[str]:
    state = _load_json(_app_state_path())
    active = str(get_active_workspace_dir())
    items = [active] + [p for p in state.get("recent_workspaces", []) if p != active]
    return items[:8]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _copy_atomic(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix=".tmp_", suffix=dst.suffix)
    os.close(fd)
    try:
        shutil.copyfile(src, tmp_name)
        os.replace(tmp_name, dst)
    except Exception:
        try:
            os.remove(tmp_name)
        except OSError:
            pass
        raise


def _workspace_meta_path(workspace_dir: Path) -> Path:
    return Path(workspace_dir) / ".workspace_meta.json"


def _resolve_workspace_file_path(workspace_dir: Path, file_key: str, cfg: Optional[Config] = None) -> Path:
    spec = PREDEFINED_FILES[file_key]
    if cfg is not None:
        try:
            return cfg.resolve_path("paths", spec["config_path_key"])
        except KeyError:
            pass
    return Path(workspace_dir) / spec["filename"]


def bootstrap_workspace(
    workspace_dir: Union[str, Path],
    defaults_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Ensure writable workspace folders, credential-free config.json, and missing predefined assets."""
    ws = Path(workspace_dir).resolve()
    defs = Path(defaults_dir).resolve() if defaults_dir is not None else get_defaults_dir()

    for rel in ("", "data", "reports", "reports/daily", "logs"):
        (ws / rel).mkdir(parents=True, exist_ok=True)

    meta = _load_json(_workspace_meta_path(ws))
    files_meta: Dict[str, Any] = meta.setdefault("files", {})

    cfg_path = ws / "config.json"
    if not cfg_path.exists():
        cfg = Config(workspace_dir=ws, apply_env=False)
        cfg.save_non_secret_config(cfg_path)
    else:
        cfg = Config(workspace_dir=ws, apply_env=False)

    seeded: List[str] = []
    missing_defaults: List[str] = []

    for file_key, spec in PREDEFINED_FILES.items():
        target = _resolve_workspace_file_path(ws, file_key, cfg)
        default_src = defs / spec["filename"]
        if not target.exists():
            if default_src.exists():
                _copy_atomic(default_src, target)
                seeded.append(file_key)
                files_meta[file_key] = {
                    "source": "default",
                    "original_filename": spec["filename"],
                    "sha256": _sha256_file(target),
                    "updated_at": datetime.now().isoformat(timespec="seconds"),
                }
            else:
                missing_defaults.append(spec["filename"])
        elif file_key not in files_meta:
            is_default = default_src.exists() and (_sha256_file(target) == _sha256_file(default_src))
            files_meta[file_key] = {
                "source": "default" if is_default else "custom",
                "original_filename": target.name,
                "sha256": _sha256_file(target),
                "updated_at": datetime.fromtimestamp(target.stat().st_mtime).isoformat(timespec="seconds"),
            }

    meta["workspace_dir"] = str(ws)
    meta.setdefault("created_at", datetime.now().isoformat(timespec="seconds"))
    _save_json_atomic(_workspace_meta_path(ws), meta)

    return {
        "workspace_dir": str(ws),
        "defaults_dir": str(defs),
        "seeded": seeded,
        "missing_defaults": missing_defaults,
    }


def get_file_status(
    workspace_dir: Union[str, Path],
    file_key: str,
    defaults_dir: Optional[Union[str, Path]] = None,
    cfg: Optional[Config] = None,
) -> Dict[str, Any]:
    if file_key not in PREDEFINED_FILES:
        raise KeyError("Unknown file_key: %s" % file_key)
    ws = Path(workspace_dir).resolve()
    defs = Path(defaults_dir).resolve() if defaults_dir is not None else get_defaults_dir()
    spec = PREDEFINED_FILES[file_key]
    cfg = cfg or Config(workspace_dir=ws, apply_env=False)
    target = _resolve_workspace_file_path(ws, file_key, cfg)
    default_src = defs / spec["filename"]

    meta = _load_json(_workspace_meta_path(ws)).get("files", {}).get(file_key, {})
    exists = target.exists()
    source = "missing"
    size_bytes = 0
    modified_at = None
    if exists:
        stat = target.stat()
        size_bytes = stat.st_size
        modified_at = datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds")
        if default_src.exists() and _sha256_file(target) == _sha256_file(default_src):
            source = "default"
        else:
            source = meta.get("source") or "custom"
            if source == "default" and default_src.exists():
                source = "custom"

    validation = validate_workspace_file(file_key, target) if exists else {
        "valid": False,
        "file_key": file_key,
        "entry_count": 0,
        "sheets": [],
        "summary": "File missing",
        "errors": ["%s not found in workspace" % spec["filename"]],
    }
    return {
        "file_key": file_key,
        "filename": spec["filename"],
        "title": spec["title"],
        "description": spec["description"],
        "accept_ext": spec["accept_ext"],
        "required_structure": spec["required_structure"],
        "path": str(target),
        "exists": exists,
        "source": source,
        "original_filename": meta.get("original_filename") or (target.name if exists else spec["filename"]),
        "size_bytes": size_bytes,
        "modified_at": modified_at,
        "has_default_asset": default_src.exists(),
        "validation": validation,
    }


def get_all_files_status(
    workspace_dir: Union[str, Path],
    defaults_dir: Optional[Union[str, Path]] = None,
) -> List[Dict[str, Any]]:
    ws = Path(workspace_dir).resolve()
    cfg = Config(workspace_dir=ws, apply_env=False)
    return [get_file_status(ws, key, defaults_dir=defaults_dir, cfg=cfg) for key in PREDEFINED_FILES]


def replace_workspace_file(
    workspace_dir: Union[str, Path],
    file_key: str,
    content: bytes,
    original_filename: Optional[str] = None,
    defaults_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Validate uploaded bytes against the file schema and atomically replace it in the workspace."""
    if file_key not in PREDEFINED_FILES:
        raise KeyError("Unknown file_key: %s" % file_key)
    ws = Path(workspace_dir).resolve()
    spec = PREDEFINED_FILES[file_key]
    expected_ext = spec["accept_ext"].lower()
    if original_filename and not original_filename.lower().endswith(expected_ext):
        raise WorkspaceValidationError(
            "Invalid file extension for %s: expected %s" % (spec["title"], expected_ext)
        )

    ws.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(ws), prefix=".upload_", suffix=expected_ext)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        tmp_path = Path(tmp_name)
        assert_valid_workspace_file(file_key, tmp_path)

        cfg = Config(workspace_dir=ws, apply_env=False)
        target = ws / spec["filename"]
        # Ensure config points to the standard workspace-relative filename
        if cfg.get("paths", spec["config_path_key"]) != spec["filename"]:
            cfg.data.setdefault("paths", {})[spec["config_path_key"]] = spec["filename"]
            cfg.save_non_secret_config()

        # Backup previous file before replacement
        if target.exists():
            backup_dir = ws / "data" / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            _copy_atomic(target, backup_dir / ("%s.%s.bak" % (target.name, stamp)))

        os.replace(tmp_path, target)
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)
        except OSError:
            pass
        raise

    meta = _load_json(_workspace_meta_path(ws))
    files_meta = meta.setdefault("files", {})
    files_meta[file_key] = {
        "source": "custom",
        "original_filename": original_filename or spec["filename"],
        "sha256": _sha256_file(target),
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    }
    _save_json_atomic(_workspace_meta_path(ws), meta)
    return get_file_status(ws, file_key, defaults_dir=defaults_dir)


def reset_file_to_default(
    workspace_dir: Union[str, Path],
    file_key: str,
    defaults_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    if file_key not in PREDEFINED_FILES:
        raise KeyError("Unknown file_key: %s" % file_key)
    ws = Path(workspace_dir).resolve()
    defs = Path(defaults_dir).resolve() if defaults_dir is not None else get_defaults_dir()
    spec = PREDEFINED_FILES[file_key]
    default_src = defs / spec["filename"]
    if not default_src.exists():
        raise FileNotFoundError("Bundled default asset missing: %s" % default_src)

    cfg = Config(workspace_dir=ws, apply_env=False)
    target = ws / spec["filename"]
    if cfg.get("paths", spec["config_path_key"]) != spec["filename"]:
        cfg.data.setdefault("paths", {})[spec["config_path_key"]] = spec["filename"]
        cfg.save_non_secret_config()

    _copy_atomic(default_src, target)

    meta = _load_json(_workspace_meta_path(ws))
    files_meta = meta.setdefault("files", {})
    files_meta[file_key] = {
        "source": "default",
        "original_filename": spec["filename"],
        "sha256": _sha256_file(target),
        "updated_at": datetime.now().isoformat(timespec="seconds"),
    }
    _save_json_atomic(_workspace_meta_path(ws), meta)
    return get_file_status(ws, file_key, defaults_dir=defs)
