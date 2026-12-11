"""Manual advisory intake via Manual_Advisory_Links_YYYY-MM-DD.xlsx and direct UI/CLI text/URL."""
from __future__ import annotations

import hashlib
import logging
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill

from .ai_evaluator import normalize_advisory_type
from .net import validate_safe_url

logger = logging.getLogger(__name__)

MANUAL_LINKS_HEADERS = ["URL", "Notes", "Type Override", "Status", "Error"]


def manual_links_path(day_dir: Path, date_str: str) -> Path:
    return Path(day_dir) / ("Manual_Advisory_Links_%s.xlsx" % date_str)


def ensure_manual_links_workbook(day_dir: Path, date_str: str) -> Path:
    """Create Manual_Advisory_Links_YYYY-MM-DD.xlsx if missing; never overwrite an existing file."""
    path = manual_links_path(day_dir, date_str)
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Manual Links"
    ws.append(MANUAL_LINKS_HEADERS)
    fill = PatternFill("solid", fgColor="1B365D")
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF", name="Arial")
        cell.fill = fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
    for col, width in zip("ABCDE", (54, 42, 18, 16, 42)):
        ws.column_dimensions[col].width = width
    ws.freeze_panes = "A2"
    tmp = path.with_name("~tmp_%d_%s" % (os.getpid(), path.name))
    wb.save(tmp)
    os.replace(tmp, path)
    return path


def read_pending_manual_links(path: Path) -> List[Dict]:
    """Return manual link rows whose Status is not 'Processed' (so blank/Pending/Failed rows retry)."""
    path = Path(path)
    if not path.exists():
        return []
    wb = openpyxl.load_workbook(path, data_only=True)
    try:
        ws = wb.active
        out: List[Dict] = []
        for idx, row in enumerate(ws.iter_rows(min_row=2, values_only=True), start=2):
            if not row:
                continue
            url = str(row[0] or "").strip() if len(row) > 0 else ""
            notes = str(row[1] or "").strip() if len(row) > 1 else ""
            type_override = str(row[2] or "").strip() if len(row) > 2 else ""
            status = str(row[3] or "").strip() if len(row) > 3 else ""
            if not url and not notes:
                continue
            if status.casefold() == "processed":
                continue
            out.append({
                "row": idx,
                "url": url,
                "notes": notes,
                "type_override": type_override,
                "status": status or "Pending",
            })
        return out
    finally:
        wb.close()


def mark_manual_links_status(path: Path, results_by_row: Dict[int, Tuple[str, str]]) -> None:
    """Update Status (col D) and Error (col E) for processed/failed rows."""
    path = Path(path)
    if not path.exists() or not results_by_row:
        return
    wb = openpyxl.load_workbook(path)
    try:
        ws = wb.active
        for row_idx, (status, err) in results_by_row.items():
            ws.cell(row=row_idx, column=4, value=status)
            ws.cell(row=row_idx, column=5, value=(err or "")[:500])
        tmp = path.with_name("~tmp_%d_%s" % (os.getpid(), path.name))
        wb.save(tmp)
        os.replace(tmp, path)
    finally:
        wb.close()


def build_manual_article(
    url: str = "",
    text: str = "",
    notes: str = "",
    type_override: str = "",
    intel_fetcher=None,
    title: str = "",
    source_name: str = "Manual Intake",
    published_ts: Optional[int] = None,
) -> Dict:
    """Normalize a manual URL and/or pasted text into a pipeline article dictionary."""
    clean_url = str(url or "").strip()
    clean_text = str(text or "").strip()
    clean_notes = str(notes or "").strip()
    if not clean_url and not clean_text:
        raise ValueError("Manual intake requires a URL or article text")

    page: Dict = {}
    if clean_url:
        ok, reason = validate_safe_url(clean_url)
        if not ok:
            raise ValueError("Unsafe manual URL rejected: %s" % reason)
        if intel_fetcher is not None:
            page = intel_fetcher.fetch_url_article(clean_url, timeout=8)
            if not page.get("ok") and not clean_text:
                raise RuntimeError("Failed to fetch manual URL %s: %s" % (clean_url, page.get("error") or "empty body"))

    fetched_text = str(page.get("text") or "").strip()
    combined_parts = [p for p in (clean_text, fetched_text, ("Analyst Notes: %s" % clean_notes) if clean_notes else "") if p]
    combined_content = "\n\n".join(combined_parts)
    resolved_title = (
        str(title or "").strip()
        or str(page.get("title") or "").strip()
        or (clean_notes[:120] if clean_notes else "")
        or (combined_content.splitlines()[0][:120] if combined_content else "")
        or clean_url
    )
    resolved_source = str(page.get("site_name") or "").strip() or source_name
    ts = int(published_ts or time.time())
    anchor = clean_url or ("%s|%s" % (resolved_title, hashlib.sha256(combined_content.encode("utf-8")).hexdigest()[:16]))
    article_id = "manual-" + hashlib.sha256(anchor.encode("utf-8")).hexdigest()[:20]

    article = {
        "article_id": article_id,
        "title": resolved_title,
        "link": clean_url,
        "source_name": resolved_source,
        "content": combined_content,
        "published_timestamp": ts,
        "scan_timestamp": ts,
        "manual_notes": clean_notes,
        "manual_intake": True,
    }
    if type_override and str(type_override).strip():
        article["manual_type_override"] = normalize_advisory_type(type_override, "Patching")
    return article
