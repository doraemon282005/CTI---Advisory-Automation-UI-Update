"""Schema validation for CTI Advisory Studio workspace input and template files."""
from __future__ import annotations

import logging
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_OOXML_ENTRIES = 500
MAX_OOXML_UNCOMPRESSED_BYTES = 150 * 1024 * 1024  # 150 MB
MAX_OOXML_RATIO = 100.0

import openpyxl
from docx import Document

from .inventory_manager import ApplicationInventory, NameListMatcher, _cell_text, _safe_open_workbook

logger = logging.getLogger(__name__)

TELECOM_HEADER_ALIASES = ["Company / Operator", "Company", "Operator", "Telecom Operator", "Name"]
VENDOR_HEADER_ALIASES = ["Vendor", "Vendor Name", "Company", "Manufacturer", "Name"]
REQUIRED_FORMAT_TABS = ("Actionable7", "Patching4", "Information1")
REQUIRED_TEAM_HEADERS = ("team name", "advisory types", "triggers", "keywords", "email ask")
MIN_DOCX_TABLES = 7


class WorkspaceValidationError(ValueError):
    """Raised when an uploaded or workspace file fails schema validation."""

    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.details = details or {}


def _norm_header(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", " ", _cell_text(value).casefold()).strip()


def _safe_close_wb(wb: Any) -> None:
    if wb is None:
        return
    try:
        wb.close()
    except Exception as exc:
        logger.debug("Workbook close warning: %s", exc)


def validate_inventory(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {"valid": False, "file_key": "inventory", "entry_count": 0, "sheets": [],
                "summary": "File missing", "errors": ["inventory.xlsx not found"]}
    wb = None
    try:
        wb = _safe_open_workbook(path)
        sheets = list(wb.sheetnames)
        if "Application_Inventory" not in sheets:
            return {
                "valid": False,
                "file_key": "inventory",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Missing required sheet 'Application_Inventory'",
                "errors": ["Workbook must contain a sheet named 'Application_Inventory'."],
            }
        ws = wb["Application_Inventory"]
        rows = ws.iter_rows(values_only=True)
        first_row = next(rows, None) or ()
        header_norms = [_norm_header(c) for c in first_row]
        has_app_or_vendor_col = any(
            any(k in h for k in ("application", "app name", "software", "product", "system", "vendor", "manufacturer"))
            for h in header_norms if h
        )
        # Starter inventory.xlsx has a blank row 1 and application names starting in column A row 2+
        has_col_a_data = any(_cell_text(r[0]) for r in rows if r)
        if not has_app_or_vendor_col and not has_col_a_data:
            return {
                "valid": False,
                "file_key": "inventory",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "No application or vendor columns/entries found",
                "errors": ["Sheet 'Application_Inventory' has no recognized application/vendor columns or entries."],
            }
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "inventory",
            "entry_count": 0,
            "sheets": [],
            "summary": "Invalid Excel workbook",
            "errors": ["Could not read Excel file: %s" % exc],
        }
    finally:
        _safe_close_wb(wb)

    try:
        inv = ApplicationInventory(path)
        count = len(inv.applications)
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "inventory",
            "entry_count": 0,
            "sheets": sheets,
            "summary": "Failed to parse inventory",
            "errors": [str(exc)],
        }
    if count == 0:
        return {
            "valid": False,
            "file_key": "inventory",
            "entry_count": 0,
            "sheets": sheets,
            "summary": "Inventory contains 0 applications",
            "errors": ["Sheet 'Application_Inventory' contains no valid application rows."],
        }
    return {
        "valid": True,
        "file_key": "inventory",
        "entry_count": count,
        "sheets": sheets,
        "summary": "Application_Inventory · %d applications" % count,
        "errors": [],
    }


def validate_telecom_list(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {"valid": False, "file_key": "telecom_list", "entry_count": 0, "sheets": [],
                "summary": "File missing", "errors": ["Global Telecom List.xlsx not found"]}
    wb = None
    try:
        wb = _safe_open_workbook(path)
        sheets = list(wb.sheetnames)
        if "CTI Watchlist" not in sheets:
            return {
                "valid": False,
                "file_key": "telecom_list",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Missing required sheet 'CTI Watchlist'",
                "errors": ["Workbook must contain a sheet named 'CTI Watchlist'."],
            }
        ws = wb["CTI Watchlist"]
        first_row = next(ws.iter_rows(values_only=True), None) or ()
        norms = {_norm_header(c) for c in first_row if _cell_text(c)}
        alias_norms = {_norm_header(a) for a in TELECOM_HEADER_ALIASES}
        if not (norms & alias_norms) and "priority" not in norms:
            return {
                "valid": False,
                "file_key": "telecom_list",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Missing required columns in 'CTI Watchlist'",
                "errors": ["Sheet 'CTI Watchlist' must include 'Company / Operator' (or alias) / 'Priority' column."],
            }
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "telecom_list",
            "entry_count": 0,
            "sheets": [],
            "summary": "Invalid Excel workbook",
            "errors": ["Could not read Excel file: %s" % exc],
        }
    finally:
        _safe_close_wb(wb)

    try:
        matcher = NameListMatcher(path, TELECOM_HEADER_ALIASES)
        count = len(matcher.names)
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "telecom_list",
            "entry_count": 0,
            "sheets": sheets,
            "summary": "Failed to parse telecom watchlist",
            "errors": [str(exc)],
        }
    if count == 0:
        return {
            "valid": False,
            "file_key": "telecom_list",
            "entry_count": 0,
            "sheets": sheets,
            "summary": "Watchlist contains 0 entries",
            "errors": ["Sheet 'CTI Watchlist' contains no valid entries."],
        }
    return {
        "valid": True,
        "file_key": "telecom_list",
        "entry_count": count,
        "sheets": sheets,
        "summary": "CTI Watchlist · %d operators" % count,
        "errors": [],
    }


def validate_vendor_list(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {"valid": False, "file_key": "vendor_list", "entry_count": 0, "sheets": [],
                "summary": "File missing", "errors": ["Vendor List.xlsx not found"]}
    wb = None
    try:
        wb = _safe_open_workbook(path)
        sheets = list(wb.sheetnames)
        if "Sheet1" not in sheets:
            return {
                "valid": False,
                "file_key": "vendor_list",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Missing required sheet 'Sheet1'",
                "errors": ["Workbook must contain a sheet named 'Sheet1'."],
            }
        ws = wb["Sheet1"]
        rows = list(ws.iter_rows(max_row=5, values_only=True))
        if not rows or not any(_cell_text(r[0]) for r in rows if r):
            return {
                "valid": False,
                "file_key": "vendor_list",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Sheet1 has no vendor entries",
                "errors": ["Sheet 'Sheet1' must contain a vendor column or vendor names."],
            }
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "vendor_list",
            "entry_count": 0,
            "sheets": [],
            "summary": "Invalid Excel workbook",
            "errors": ["Could not read Excel file: %s" % exc],
        }
    finally:
        _safe_close_wb(wb)

    try:
        matcher = NameListMatcher(path, VENDOR_HEADER_ALIASES)
        count = len(matcher.names)
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "vendor_list",
            "entry_count": 0,
            "sheets": sheets,
            "summary": "Failed to parse vendor watchlist",
            "errors": [str(exc)],
        }
    if count == 0:
        return {
            "valid": False,
            "file_key": "vendor_list",
            "entry_count": 0,
            "sheets": sheets,
            "summary": "Vendor watchlist contains 0 entries",
            "errors": ["Sheet 'Sheet1' contains no valid vendor entries."],
        }
    return {
        "valid": True,
        "file_key": "vendor_list",
        "entry_count": count,
        "sheets": sheets,
        "summary": "Sheet1 · %d vendors" % count,
        "errors": [],
    }


def validate_advisory_formats(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {"valid": False, "file_key": "advisory_formats", "entry_count": 0, "sheets": [],
                "summary": "File missing", "errors": ["Advisory Formats.xlsx not found"]}
    wb = None
    try:
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        sheets = list(wb.sheetnames)
        missing = [tab for tab in REQUIRED_FORMAT_TABS if tab not in sheets]
        if missing:
            return {
                "valid": False,
                "file_key": "advisory_formats",
                "entry_count": len(sheets),
                "sheets": sheets,
                "summary": "Missing template tab(s): %s" % ", ".join(missing),
                "errors": ["Workbook must contain tabs: %s (missing: %s)." % (
                    ", ".join(REQUIRED_FORMAT_TABS), ", ".join(missing)
                )],
            }
        return {
            "valid": True,
            "file_key": "advisory_formats",
            "entry_count": len(sheets),
            "sheets": sheets,
            "summary": "%d tabs (%s present)" % (len(sheets), ", ".join(REQUIRED_FORMAT_TABS)),
            "errors": [],
        }
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "advisory_formats",
            "entry_count": 0,
            "sheets": [],
            "summary": "Invalid Excel workbook",
            "errors": ["Could not read Advisory Formats.xlsx: %s" % exc],
        }
    finally:
        _safe_close_wb(wb)


def validate_detailed_report_template(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {"valid": False, "file_key": "detailed_report_template", "entry_count": 0, "sheets": [],
                "summary": "File missing", "errors": ["Detailed Advisory Report Format.docx not found"]}
    try:
        doc = Document(str(path))
        table_count = len(doc.tables)
        para_count = len(doc.paragraphs)
        if table_count < MIN_DOCX_TABLES:
            return {
                "valid": False,
                "file_key": "detailed_report_template",
                "entry_count": table_count,
                "sheets": [],
                "summary": "Found %d table(s); expected at least %d" % (table_count, MIN_DOCX_TABLES),
                "errors": ["Word template must contain at least %d structured tables (found %d)." % (
                    MIN_DOCX_TABLES, table_count
                )],
            }
        return {
            "valid": True,
            "file_key": "detailed_report_template",
            "entry_count": table_count,
            "sheets": [],
            "summary": "%d tables · %d paragraphs" % (table_count, para_count),
            "errors": [],
        }
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "detailed_report_template",
            "entry_count": 0,
            "sheets": [],
            "summary": "Invalid Word document",
            "errors": ["Could not read .docx template: %s" % exc],
        }


def validate_team_mapping(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.exists():
        return {"valid": False, "file_key": "team_mapping", "entry_count": 0, "sheets": [],
                "summary": "File missing", "errors": ["Team Mapping.xlsx not found"]}
    wb = None
    try:
        wb = _safe_open_workbook(path)
        sheets = list(wb.sheetnames)
        if "Team Mapping" not in sheets:
            return {
                "valid": False,
                "file_key": "team_mapping",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Missing required sheet 'Team Mapping'",
                "errors": ["Workbook must contain a sheet named 'Team Mapping'."],
            }
        ws = wb["Team Mapping"]
        rows = list(ws.iter_rows(values_only=True))
        first_row = rows[0] if rows else ()
        norms = {_norm_header(c) for c in first_row if _cell_text(c)}
        missing = [h for h in REQUIRED_TEAM_HEADERS if h not in norms]
        if missing:
            return {
                "valid": False,
                "file_key": "team_mapping",
                "entry_count": 0,
                "sheets": sheets,
                "summary": "Missing column(s) in 'Team Mapping': %s" % ", ".join(missing),
                "errors": ["Sheet 'Team Mapping' missing required header(s): %s." % ", ".join(missing)],
            }
        team_count = sum(1 for r in rows[1:] if r and _cell_text(r[0]))
        return {
            "valid": team_count > 0,
            "file_key": "team_mapping",
            "entry_count": team_count,
            "sheets": sheets,
            "summary": "Team Mapping · %d teams" % team_count,
            "errors": [] if team_count > 0 else ["Sheet 'Team Mapping' contains 0 team rows."],
        }
    except Exception as exc:
        return {
            "valid": False,
            "file_key": "team_mapping",
            "entry_count": 0,
            "sheets": [],
            "summary": "Invalid Excel workbook",
            "errors": ["Could not read Team Mapping.xlsx: %s" % exc],
        }
    finally:
        _safe_close_wb(wb)


_VALIDATORS = {
    "inventory": validate_inventory,
    "telecom_list": validate_telecom_list,
    "vendor_list": validate_vendor_list,
    "team_mapping": validate_team_mapping,
    "advisory_formats": validate_advisory_formats,
    "detailed_report_template": validate_detailed_report_template,
}


def validate_ooxml_safety(path: Path) -> Optional[str]:
    """Screen .xlsx/.docx ZIP containers for zip-bombs, traversal entries, and embedded macros."""
    path = Path(path)
    if not zipfile.is_zipfile(path):
        return "File is not a valid OOXML (.xlsx/.docx) ZIP archive."
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_ENTRIES:
                return "Archive contains too many entries (%d > %d)." % (len(infos), MAX_OOXML_ENTRIES)
            total_uncomp = 0
            total_comp = 0
            for info in infos:
                name = info.filename or ""
                norm_name = name.replace("\\", "/")
                if norm_name.startswith("/") or ".." in norm_name.split("/"):
                    return "Archive contains unsafe path entry: %s" % name
                if norm_name.lower().endswith("vbaproject.bin"):
                    return "Macro-enabled OOXML files (vbaProject.bin) are not permitted."
                total_uncomp += max(0, int(info.file_size))
                total_comp += max(0, int(info.compress_size))
            if total_uncomp > MAX_OOXML_UNCOMPRESSED_BYTES:
                return "Archive uncompressed size exceeds safety limit (%d MB)." % (
                    MAX_OOXML_UNCOMPRESSED_BYTES // (1024 * 1024)
                )
            if total_comp > 0 and (total_uncomp / total_comp) > MAX_OOXML_RATIO:
                return "Suspicious compression ratio detected (possible zip bomb)."
    except zipfile.BadZipFile:
        return "Corrupted OOXML ZIP archive."
    return None


def validate_workspace_file(file_key: str, path: Path) -> Dict[str, Any]:
    validator = _VALIDATORS.get(file_key)
    if validator is None:
        raise KeyError("Unknown workspace file_key: %s" % file_key)
    target = Path(path)
    if target.exists():
        safety_err = validate_ooxml_safety(target)
        if safety_err:
            return {
                "valid": False,
                "file_key": file_key,
                "entry_count": 0,
                "sheets": [],
                "summary": "Rejected unsafe archive",
                "errors": [safety_err],
            }
    return validator(target)


def assert_valid_workspace_file(file_key: str, path: Path) -> Dict[str, Any]:
    result = validate_workspace_file(file_key, path)
    if not result.get("valid"):
        errors: List[str] = result.get("errors") or [result.get("summary") or "Validation failed"]
        raise WorkspaceValidationError("; ".join(errors), details=result)
    return result
