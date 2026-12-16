"""Multi-organization workspace isolation, strict path guardrails, and reversible VIL migration."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

from .config import BASE_DIR, Config, get_default_app_data_dir
from .workspace_manager import (
    PREDEFINED_FILES,
    bootstrap_workspace,
    get_all_files_status,
    get_default_workspace_dir,
    get_defaults_dir,
)

ORG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
DEFAULT_ORG_ID = "vil"
DEFAULT_ORG_NAME = "VIL"

# Files/folders migrated between workspaces/default and orgs/vil
_MIGRATABLE_ENTRIES = (
    "config.json",
    ".workspace_meta.json",
    "inventory.xlsx",
    "Global Telecom List.xlsx",
    "Vendor List.xlsx",
    "Team Mapping.xlsx",
    "Advisory Formats.xlsx",
    "Detailed Advisory Report Format.docx",
    "data",
    "reports",
    "logs",
)


class OrgValidationError(ValueError):
    """Raised when an org_id or org-scoped path violates isolation guardrails."""


def validate_org_id(org_id: str) -> str:
    candidate = str(org_id or "").strip()
    if not ORG_ID_RE.fullmatch(candidate):
        raise OrgValidationError(
            "Invalid org_id '%s': must match ^[a-z0-9][a-z0-9_-]{1,40}$" % candidate
        )
    return candidate


def get_orgs_root_dir(app_data_dir: Optional[Union[str, Path]] = None) -> Path:
    base = Path(app_data_dir).resolve() if app_data_dir is not None else get_default_app_data_dir().resolve()
    return base / "orgs"


def get_org_dir(org_id: str, app_data_dir: Optional[Union[str, Path]] = None) -> Path:
    clean_id = validate_org_id(org_id)
    orgs_root = get_orgs_root_dir(app_data_dir).resolve()
    target = (orgs_root / clean_id).resolve()
    try:
        target.relative_to(orgs_root)
    except ValueError:
        raise OrgValidationError("Org directory escaped orgs root: %s" % target)
    return target


def resolve_within_org_root(org_root: Union[str, Path], raw_path: Union[str, Path]) -> Path:
    """Strictly resolve a relative path inside ``org_root``, rejecting absolute paths, ``..``, and symlinks out."""
    root = Path(org_root).resolve()
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        raise PermissionError("Empty path is not allowed")
    candidate = Path(raw_str)
    if candidate.is_absolute():
        raise PermissionError("Absolute paths are forbidden inside org workspace: %s" % raw_str)
    if ".." in candidate.parts:
        raise PermissionError("Path traversal ('..') is forbidden: %s" % raw_str)

    # Walk each path segment without following symlinks outside root
    cur = root
    for part in candidate.parts:
        if part in ("", "."):
            continue
        cur = cur / part
        if cur.is_symlink():
            real_target = cur.resolve()
            try:
                real_target.relative_to(root)
            except ValueError:
                raise PermissionError("Symlink escaping org root is forbidden: %s" % raw_str)
    resolved = cur.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise PermissionError("Resolved path is outside org root: %s" % raw_str)
    return resolved


def validate_org_config_paths(cfg: Config, org_root: Union[str, Path]) -> None:
    """Verify every configured file/folder path in ``cfg`` stays strictly inside ``org_root``."""
    root = Path(org_root).resolve()
    paths_dict = cfg.get("paths", default={}) or {}
    for key, val in paths_dict.items():
        if not val:
            continue
        resolve_within_org_root(root, str(val))


def _load_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    os.close(fd)
    try:
        Path(tmp_name).write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.remove(tmp_name)
        except OSError:
            pass
        raise


def migrate_default_workspace_to_vil(
    app_data_dir: Optional[Union[str, Path]] = None,
    legacy_workspace_dir: Optional[Union[str, Path]] = None,
    defaults_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Safely & reversibly migrate ``workspaces/default`` into ``orgs/vil``.

    Copies entries into ``orgs/vil`` with a ``.migration_manifest.json`` snapshot and leaves
    a reversible backup copy of the legacy workspace at ``workspaces/default.pre_vil_backup``
    (or preserves ``workspaces/default`` untouched) so rollback is one step.
    """
    base = Path(app_data_dir).resolve() if app_data_dir is not None else get_default_app_data_dir().resolve()
    legacy = Path(legacy_workspace_dir).resolve() if legacy_workspace_dir is not None else (base / "workspaces" / "default")
    vil_dir = get_org_dir(DEFAULT_ORG_ID, app_data_dir=base)
    manifest_path = vil_dir / ".migration_manifest.json"

    if manifest_path.exists():
        return {"migrated": False, "already_migrated": True, "vil_dir": str(vil_dir)}

    vil_dir.mkdir(parents=True, exist_ok=True)
    copied: List[str] = []

    if legacy.exists() and any(legacy.iterdir()):
        backup_dir = legacy.parent / (legacy.name + ".pre_vil_backup")
        if not backup_dir.exists():
            shutil.copytree(legacy, backup_dir)
        for name in _MIGRATABLE_ENTRIES:
            src = legacy / name
            dst = vil_dir / name
            if not src.exists():
                continue
            if src.is_dir():
                shutil.copytree(src, dst, dirs_exist_ok=True)
            else:
                if not dst.exists():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
            copied.append(name)

    bootstrap_workspace(vil_dir, defaults_dir=defaults_dir)
    manifest = {
        "org_id": DEFAULT_ORG_ID,
        "source_workspace": str(legacy),
        "migrated_at": datetime.now().isoformat(timespec="seconds"),
        "copied_entries": copied,
        "reversible": True,
    }
    _save_json_atomic(manifest_path, manifest)
    return {"migrated": True, "copied": copied, "vil_dir": str(vil_dir), "manifest": str(manifest_path)}


def rollback_vil_migration(
    app_data_dir: Optional[Union[str, Path]] = None,
    legacy_workspace_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Reverse ``migrate_default_workspace_to_vil`` by restoring ``workspaces/default`` from backup."""
    base = Path(app_data_dir).resolve() if app_data_dir is not None else get_default_app_data_dir().resolve()
    legacy = Path(legacy_workspace_dir).resolve() if legacy_workspace_dir is not None else (base / "workspaces" / "default")
    backup_dir = legacy.parent / (legacy.name + ".pre_vil_backup")
    vil_dir = get_org_dir(DEFAULT_ORG_ID, app_data_dir=base)
    manifest_path = vil_dir / ".migration_manifest.json"

    if not backup_dir.exists():
        return {"rolled_back": False, "reason": "No pre-migration backup found"}
    if legacy.exists():
        shutil.rmtree(legacy, ignore_errors=True)
    shutil.copytree(backup_dir, legacy)
    if manifest_path.exists():
        manifest_path.unlink()
    return {"rolled_back": True, "restored_workspace": str(legacy)}


def bootstrap_org_workspace(
    org_id: str,
    org_dir: Union[str, Path],
    *,
    display_name: str = "",
    defaults_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Initialize an isolated organization workspace.

    - ``vil`` seeds predefined VIL assets/templates when missing.
    - All other organizations start EMPTY: no VIL inventory, watchlists, team mapping, or
      templates are seeded or fallen back to.
    """
    clean_id = validate_org_id(org_id)
    ws = Path(org_dir).resolve()
    is_vil = clean_id == DEFAULT_ORG_ID

    with acquire_org_write_lock(ws):
        if is_vil:
            info = bootstrap_workspace(ws, defaults_dir=defaults_dir)
        else:
            for rel in ("", "data", "reports", "reports/daily", "logs"):
                (ws / rel).mkdir(parents=True, exist_ok=True)
            cfg_path = ws / "config.json"
            cfg = Config(workspace_dir=ws, apply_env=False, org_id=clean_id)
            if not cfg_path.exists():
                cfg.save_non_secret_config(cfg_path)
            info = {
                "workspace_dir": str(ws),
                "defaults_dir": "",
                "seeded": [],
                "missing_defaults": [spec["filename"] for spec in PREDEFINED_FILES.values()],
            }

        meta_path = ws / ".org_meta.json"
        meta = _load_json(meta_path)
        meta["org_id"] = clean_id
        meta["display_name"] = display_name or meta.get("display_name") or (DEFAULT_ORG_NAME if is_vil else clean_id.upper())
        meta["is_vil"] = is_vil
        meta.setdefault("created_at", datetime.now().isoformat(timespec="seconds"))
        _save_json_atomic(meta_path, meta)
        info["org_id"] = clean_id
        info["is_vil"] = is_vil
        return info


def get_org_onboarding_status(org_id: str, org_dir: Union[str, Path], defaults_dir: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Check whether all required org files exist and pass ``workspace_validator``."""
    clean_id = validate_org_id(org_id)
    ws = Path(org_dir).resolve()
    effective_defaults = defaults_dir if clean_id == DEFAULT_ORG_ID else (ws / "__no_vil_defaults__")
    files = get_all_files_status(ws, defaults_dir=effective_defaults)
    missing_or_invalid = [f["file_key"] for f in files if not (f["exists"] and f["validation"]["valid"])]
    return {
        "org_id": clean_id,
        "is_vil": clean_id == DEFAULT_ORG_ID,
        "onboarding_complete": len(missing_or_invalid) == 0,
        "missing_or_invalid": missing_or_invalid,
        "files": files,
    }


_ORG_THREAD_LOCKS_GUARD = threading.Lock()
_ORG_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_ORG_LOCK_DEPTH = threading.local()


def _get_org_thread_lock(key: str) -> threading.RLock:
    with _ORG_THREAD_LOCKS_GUARD:
        lock = _ORG_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _ORG_THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def acquire_org_write_lock(org_dir: Union[str, Path], timeout_seconds: float = 30.0) -> Iterator[None]:
    """Serialize all mutations to an organization's workbooks and files across threads & processes."""
    ws = Path(org_dir).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    key = str(ws)
    t_lock = _get_org_thread_lock(key)
    lock_path = ws / ".org_write.lock"
    deadline = time.monotonic() + max(1.0, float(timeout_seconds))

    if not t_lock.acquire(timeout=max(1.0, float(timeout_seconds))):
        raise TimeoutError("Timed out waiting for in-process organization lock: %s" % ws.name)

    depths: Dict[str, int] = getattr(_ORG_LOCK_DEPTH, "depths", None)
    if depths is None:
        depths = {}
        _ORG_LOCK_DEPTH.depths = depths
    current_depth = depths.get(key, 0)
    depths[key] = current_depth + 1
    if current_depth > 0:
        # Same thread already holds the OS file lock; avoid self-blocking on a duplicate handle
        try:
            yield
        finally:
            depths[key] = current_depth
            t_lock.release()
        return

    fh = None
    locked_os = False
    try:
        fh = open(lock_path, "a+b")
        # Ensure at least 1 byte exists for msvcrt byte-range locking on Windows
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write(b"0")
            fh.flush()
        while True:
            try:
                if sys.platform.startswith("win"):
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked_os = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for cross-process lock on organization '%s'" % ws.name)
                time.sleep(0.025)
        yield
    finally:
        depths[key] = current_depth
        if fh is not None:
            try:
                if locked_os:
                    if sys.platform.startswith("win"):
                        import msvcrt

                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass
        t_lock.release()
