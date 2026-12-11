"""Path containment helpers for desktop HTTP/file endpoints."""
from __future__ import annotations

from pathlib import Path

from src.org_manager import resolve_within_org_root


def resolve_within_root(root_dir: Path, raw_path: str) -> Path:
    """Resolve ``raw_path`` inside ``root_dir``, rejecting traversal outside ``root_dir``.

    Note: ``raw_path`` may be an absolute path *already* inside ``root_dir`` (e.g., returned by
    ``list_reports_for_date``) or a relative path; symlinks escaping ``root_dir`` and ``..``
    traversal outside ``root_dir`` are always blocked.
    """
    root = Path(root_dir).resolve()
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        raise PermissionError("Access denied: empty path")
    candidate = Path(raw_str)
    if candidate.is_absolute():
        resolved = candidate.resolve()
        try:
            rel = resolved.relative_to(root)
        except ValueError:
            raise PermissionError("Access denied: path is outside the active workspace directory")
        return resolve_within_org_root(root, rel)
    return resolve_within_org_root(root, candidate)
