"""Main orchestrator: daily scan, review processing, report refresh and merge dry-runs.

Usage (from Codebase/):
    python -m src.pipeline                      # daily scan of the previous local calendar day
    python -m src.pipeline --hours 72 --force   # wider window, ignore the seen-article cache
    python -m src.pipeline --dry-run-merges     # show dedup decisions without writing anything
    python -m src.pipeline --process-reviewed   # build report tabs + Word reports, update masters
    python -m src.pipeline --refresh-reports    # re-enrich existing workbooks (no Inoreader fetch)
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .advisory_deduplicator import (
    ADVISORY_TYPE_PRIORITY,
    PENDING_DECISION,
    PREVIOUSLY_REPORTED,
    ROUTE_PRIORITY,
    SELECTED_DECISION,
    AdvisoryDeduplicator,
    _lifecycle_stages,
    _merge_unique_sentences,
    _snapshot,
    ensure_source_references,
    make_advisory_id,
    record_members,
    split_advisory_cluster,
)
from .advisory_editor import approve_advisory_record, compute_source_set_hash, is_approval_valid, validate_advisory_patch
from .ai_evaluator import SecurityAIEvaluator, normalize_advisory_type
from .ai_gateway import IsolatedAIGatewayClient
from .cache_db import AdvisoryCacheDB
from .config import BASE_DIR, Config
from .create_sample_inventory import generate_inventory
from .detailed_report_generator import DetailedAdvisoryReportGenerator
from .diagnostics import run_check
from .excel_exporter import INFORMATIONAL_SHEET, SUMMARY_SHEET, ExcelExporter, is_informational
from .inoreader_client import InoreaderClient
from .intel_fetcher import AdvisoryIntelFetcher
from .inventory_manager import ApplicationInventory, NameListMatcher, _copy_locked_file_windows, has_security_signal
from .manual_intake import (
    build_manual_article,
    ensure_manual_links_workbook,
    manual_links_path,
    mark_manual_links_status,
    read_pending_manual_links,
)
from .net import configure_tls
from .org_manager import acquire_org_write_lock
from .pdf_exporter import PDFExporter
from .relevance_model import RelevanceModel, normalize_decision
from .continuous_learner import ContinuousLearner
from .ai_gateway import enforce_severity_guardrail
from .team_router import TeamRouter
from .template_builder import ensure_templates
from .tenable_client import TenableClient
from .text_utils import canonical_url, cve_list, extract_cves, extract_iocs, hamming, sha256_text, simhash, split_links, tokenize

logger = logging.getLogger("cti_pipeline")

CATEGORIES = ("telecom", "vendor", "miscellaneous")
CATEGORY_FILES = {"telecom": "Daily_Telecom_Advisories", "vendor": "Daily_Vendor_Advisories",
                  "miscellaneous": "Daily_Miscellaneous_Advisories"}
INFORMATIONAL_FILE = "Daily_Informational_Advisories"
PUBLISHED_FILE = "Daily_Published_Advisories"
ROUTE_LABELS = {"telecom": "Telecom Watchlist", "vendor": "Vendor Watchlist", "miscellaneous": "Miscellaneous"}
TELECOM_HEADER_ALIASES = ["Company / Operator", "Company", "Operator", "Telecom Operator", "Name"]
VENDOR_HEADER_ALIASES = ["Vendor", "Vendor Name", "Company", "Manufacturer", "Name"]
ARCHIVE_LOOKBACK_DAYS = 30

_RELATED_RE = re.compile(
    r"\b(?:related\s+(?:posts?|stories|articles?)|follow me on (?:twitter|x|facebook|mastodon))\b", re.I)


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested)
# ---------------------------------------------------------------------------
def calculate_scan_window(hours: int = 24, now: Optional[datetime] = None, end_at_now: bool = False) -> Tuple[datetime, datetime]:
    now = now or datetime.now()
    window_end = now if end_at_now else now.replace(hour=0, minute=0, second=0, microsecond=0)
    window_start = window_end - timedelta(hours=int(hours))
    return window_start, window_end


def filter_articles_to_window(
    articles: Sequence[Dict],
    window_start: datetime,
    window_end: datetime,
    inclusive_end: bool = False,
) -> List[Dict]:
    start, end = window_start.timestamp(), window_end.timestamp()
    out = []
    for a in articles:
        ts = a.get("scan_timestamp") or a.get("published_timestamp") or 0
        val = float(ts)
        if inclusive_end:
            if start <= val <= end:
                out.append(a)
        elif start <= val < end:
            out.append(a)
    return out


def _primary_advisory_content(content: str) -> str:
    m = _RELATED_RE.search(content or "")
    return (content[: m.start()] if m else (content or "")).strip()


def compute_content_hash(record: Dict) -> str:
    payload = {
        "heading": record.get("advisory_heading", ""),
        "severity": record.get("severity", ""),
        "cves": sorted(cve_list(record.get("cve_details"))),
        "impact": record.get("impact_summary", ""),
        "versions": record.get("affected_versions", ""),
        "recommendation": record.get("recommendation", ""),
        "links": sorted(split_links(record.get("link"))),
        "type": record.get("advisory_type", ""),
    }
    return sha256_text(json.dumps(payload, sort_keys=True))[:32]


def _excel_is_running() -> bool:
    if not sys.platform.startswith("win"):
        return False
    tasklist_exe = shutil.which("tasklist") or os.path.join(
        os.environ.get("WINDIR", r"C:\Windows"), "System32", "tasklist.exe"
    )
    try:
        out = subprocess.run([tasklist_exe, "/FI", "IMAGENAME eq EXCEL.EXE", "/NH"], capture_output=True, text=True, timeout=10)
        return "excel.exe" in (out.stdout or "").lower()
    except (OSError, subprocess.SubprocessError):
        return True  # unknown -> let the PowerShell probe decide


def _close_excel_workbook_if_open(path) -> bool:
    """On Windows, ask a running Excel instance to save & close the workbook before we modify it."""
    if not sys.platform.startswith("win"):
        return False
    target = str(Path(path).resolve()).replace("'", "''")
    script = (
        "$ErrorActionPreference='SilentlyContinue'\n"
        "try { $excel = [Runtime.InteropServices.Marshal]::GetActiveObject('Excel.Application') } catch { exit 0 }\n"
        "foreach ($workbook in @($excel.Workbooks)) {\n"
        "  if ($workbook.FullName -ieq '%s') { $workbook.Close($true); Write-Output 'closed' }\n"
        "}\n" % target
    )
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    powershell_exe = shutil.which("powershell") or os.path.join(
        os.environ.get("WINDIR", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    try:
        result = subprocess.run([powershell_exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                                capture_output=True, text=True, timeout=30)
        closed = "closed" in (result.stdout or "")
        if closed:
            logger.info("Closed open Excel workbook %s (changes saved)", path)
            time.sleep(1.0)
        return closed
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Excel auto-close unavailable: %s", exc)
        return False


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------
class PipelineCancelled(Exception):
    """Raised when a pipeline run is cancelled by the desktop user."""


class _StageProfiler:
    """Lightweight stage timer writing per-stage timings to ``logs/profile.json``."""

    def __init__(self, enabled: bool, mode: str, log_dir: Path, org_id: Optional[str] = None):
        self.enabled = bool(enabled)
        self.mode = mode
        self.log_dir = Path(log_dir)
        self.org_id = org_id or "default"
        self._run_start = time.perf_counter() if self.enabled else 0.0
        self._current_stage: Optional[str] = None
        self._stage_start = 0.0
        self._stages: List[Tuple[str, float]] = []

    def begin(self, stage_name: str) -> None:
        if not self.enabled:
            return
        now = time.perf_counter()
        if self._current_stage is not None:
            self._stages.append((self._current_stage, now - self._stage_start))
        self._current_stage = stage_name
        self._stage_start = now

    def end(self) -> None:
        if not self.enabled or self._current_stage is None:
            return
        now = time.perf_counter()
        self._stages.append((self._current_stage, now - self._stage_start))
        self._current_stage = None

    def finalize(self, counts: Optional[Dict] = None) -> Dict:
        if not self.enabled:
            return {}
        self.end()
        total = max(time.perf_counter() - self._run_start, 1e-9)
        merged: Dict[str, float] = {}
        order: List[str] = []
        for name, elapsed in self._stages:
            if name not in merged:
                order.append(name)
                merged[name] = 0.0
            merged[name] += float(elapsed)
        stages = []
        accounted = 0.0
        for name in order:
            sec = merged[name]
            accounted += sec
            stages.append({
                "stage": name,
                "seconds": round(sec, 6),
                "pct": round((sec / total) * 100.0, 2),
            })
        top_hotspots = sorted(stages, key=lambda item: item["seconds"], reverse=True)
        payload = {
            "mode": self.mode,
            "org_id": self.org_id,
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "total_seconds": round(total, 6),
            "accounted_seconds": round(accounted, 6),
            "counts": dict(counts or {}),
            "stages": stages,
            "top_hotspots": top_hotspots,
        }
        self.log_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.log_dir / "profile.json"
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        payload["profile_path"] = str(out_path)
        return payload


def _emit_progress(
    progress_callback: Optional[Callable[[str, int, int, str], None]],
    stage: str,
    current: int,
    total: int,
    message: str,
) -> None:
    if progress_callback is not None:
        try:
            progress_callback(stage, int(current), int(total), str(message))
        except Exception:  # pragma: no cover - defensive against UI callback glitches
            pass


def _check_cancelled(cancel_event: Optional[threading.Event]) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise PipelineCancelled("Pipeline execution cancelled by user.")


class AdvisoryPipeline:
    def __init__(self, config: Optional[Config] = None, inoreader=None, evaluator=None, intel_fetcher=None,
                 tenable=None, exporter=None, cache_db=None, report_generator=None, inventory=None,
                 telecom_matcher=None, vendor_matcher=None, now: Optional[datetime] = None, offline: bool = False,
                 close_excel: bool = True, team_router=None, pdf_exporter=None, sync_db=None):
        configure_tls()
        self.config = config or Config()
        self.now = now
        self.offline = offline
        self.close_excel = close_excel
        self.sync_db = sync_db
        cfg = self.config
        self.daily_dir = cfg.resolve_path("paths", "daily_reports_dir")
        self.log_dir = cfg.resolve_path("paths", "log_dir")
        self.pending_days = int(cfg.get("deduplication", "pending_days", default=7))
        self.cache_db = cache_db or AdvisoryCacheDB(str(cfg.resolve_path("paths", "cache_db")))
        self.inoreader = inoreader
        if evaluator is not None:
            self.evaluator = evaluator
            if getattr(self.evaluator, "cache_db", None) is None:
                self.evaluator.cache_db = self.cache_db
        else:
            ai_cfg = cfg.ai_only_config()
            use_iso = bool(ai_cfg.get("gemini", "isolated_worker", default=False)) or bool(
                str(ai_cfg.get("gemini", "ai_gateway_url", default="") or "").strip()
                or os.environ.get("CTI_AI_GATEWAY_URL", "").strip()
            )
            if use_iso:
                self.evaluator = IsolatedAIGatewayClient(ai_cfg, cache_db=self.cache_db)
            else:
                self.evaluator = SecurityAIEvaluator(ai_cfg, cache_db=self.cache_db)
        data_dir = Path(str(cfg.resolve_path("paths", "cache_db"))).parent
        self.intel_fetcher = intel_fetcher or AdvisoryIntelFetcher(
            cache_dir=data_dir / "intel_cache", nvd_api_key=cfg.get("nvd", "api_key", default=""), offline=offline)
        self.tenable = tenable or TenableClient.from_config(cfg)
        self.formats_path, self.docx_template = self._resolve_templates()
        self.exporter = exporter or ExcelExporter(
            formats_path=self.formats_path, nvd_api_key=cfg.get("nvd", "api_key", default=""),
            tenable_client=self.tenable, intel_fetcher=self.intel_fetcher,
            nvd_cache_path=data_dir / "nvd_cve_cache.json", offline=offline,
            report_tab_templates=cfg.get("report_tab_templates", default={}) or {})
        self.continuous_learner = ContinuousLearner(
            data_dir / "continuous_learning.json",
            sync_db=self.sync_db,
            org_id=self._org_id(),
        )
        self._report_generator = report_generator
        self._team_router = team_router
        self._pdf_exporter = pdf_exporter
        self.inventory = inventory
        self.telecom_matcher = telecom_matcher
        self.vendor_matcher = vendor_matcher
        self._matchers_loaded = inventory is not None
        self._excel_check = None

    # -- setup -------------------------------------------------------------
    @property
    def today(self) -> datetime:
        return self.now or datetime.now()

    def _is_non_vil_org(self) -> bool:
        return bool(getattr(self.config, "org_id", None) and self.config.org_id != "vil")

    @contextmanager
    def _org_write_lock(self):
        with acquire_org_write_lock(self.config.workspace_dir):
            if self.sync_db is not None and hasattr(self.sync_db, "org_advisory_lock"):
                with self.sync_db.org_advisory_lock(self._org_id()):
                    yield
            else:
                yield

    def _org_id(self) -> str:
        return str(getattr(self.config, "org_id", None) or "vil")

    def _resolve_templates(self) -> Tuple[Path, Path]:
        formats = self.config.resolve_path("paths", "advisory_formats_excel")
        docx = self.config.resolve_path("paths", "detailed_report_template")
        if self._is_non_vil_org():
            return formats, docx
        standin_dir = Path(str(self.config.resolve_path("paths", "cache_db"))).parent / "templates"
        if not formats.exists():
            formats = standin_dir / "Advisory Formats (stand-in).xlsx"
            if ensure_templates(formats, None)["formats"]:
                logger.warning("Advisory Formats.xlsx not found — using generated stand-in %s", formats)
        if not docx.exists():
            docx = standin_dir / "Detailed Advisory Report Format (stand-in).docx"
            if ensure_templates(None, docx)["docx"]:
                logger.warning("Detailed Advisory Report Format.docx not found — using generated stand-in %s", docx)
        return formats, docx

    @property
    def report_generator(self):
        if self._report_generator is None:
            if self._is_non_vil_org() and not Path(self.docx_template).exists():
                raise FileNotFoundError(
                    "Organization '%s' onboarding incomplete: missing Detailed Advisory Report Format.docx" % self.config.org_id
                )
            self._report_generator = DetailedAdvisoryReportGenerator(
                self.docx_template, ai_evaluator=self.evaluator, intel_fetcher=self.intel_fetcher)
        return self._report_generator

    @property
    def team_router(self):
        if self._team_router is None:
            try:
                tm_path = self.config.resolve_path("paths", "team_mapping_excel")
            except KeyError:
                tm_path = self.config.workspace_dir / "Team Mapping.xlsx"
            if self._is_non_vil_org() and not tm_path.exists():
                raise FileNotFoundError(
                    "Organization '%s' onboarding incomplete: missing Team Mapping.xlsx" % self.config.org_id
                )
            self._team_router = TeamRouter(tm_path)
        return self._team_router

    @property
    def pdf_exporter(self):
        if self._pdf_exporter is None:
            self._pdf_exporter = PDFExporter()
        return self._pdf_exporter

    def _load_matchers(self) -> None:
        if self._matchers_loaded:
            return
        inv_path = self.config.resolve_path("paths", "inventory_excel")
        if not inv_path.exists():
            if self._is_non_vil_org():
                raise FileNotFoundError(
                    "Organization '%s' onboarding incomplete: missing inventory.xlsx" % self.config.org_id
                )
            logger.warning("No inventory at %s — generating starter sample inventory", inv_path)
            generate_inventory(inv_path)
        self.inventory = ApplicationInventory(inv_path, int(self.config.get("matching", "min_word_length", default=3)))
        for attr, key, aliases in (("telecom_matcher", "telecom_list_excel", TELECOM_HEADER_ALIASES),
                                   ("vendor_matcher", "vendor_list_excel", VENDOR_HEADER_ALIASES)):
            path = self.config.resolve_path("paths", key)
            if self._is_non_vil_org() and not path.exists():
                raise FileNotFoundError(
                    "Organization '%s' onboarding incomplete: missing %s" % (self.config.org_id, path.name)
                )
            try:
                setattr(self, attr, NameListMatcher(path, aliases))
            except (FileNotFoundError, ValueError) as exc:
                logger.warning("%s — routing will skip this watchlist", exc)
                setattr(self, attr, None)
        self._matchers_loaded = True

    def _get_inoreader(self):
        if self.inoreader is None:
            self.inoreader = InoreaderClient(self.config)
        return self.inoreader

    # -- paths ---------------------------------------------------------------
    def day_dir(self, day: datetime) -> Path:
        return self.daily_dir / day.strftime("%Y-%m-%d")

    def category_path(self, category: str, day: datetime) -> Path:
        stamp = day.strftime("%Y-%m-%d")
        return self.day_dir(day) / ("%s_%s.xlsx" % (CATEGORY_FILES[category], stamp))

    def informational_path(self, day: datetime) -> Path:
        stamp = day.strftime("%Y-%m-%d")
        return self.day_dir(day) / ("%s_%s.xlsx" % (INFORMATIONAL_FILE, stamp))

    def published_daily_path(self, day: datetime) -> Path:
        stamp = day.strftime("%Y-%m-%d")
        return self.day_dir(day) / ("%s_%s.xlsx" % (PUBLISHED_FILE, stamp))

    def master_path(self, category: Optional[str]) -> Path:
        key = {"telecom": "master_telecom_excel", "vendor": "master_vendor_excel",
               "miscellaneous": "master_miscellaneous_excel", None: "master_excel"}[category]
        return self.config.resolve_path("paths", key)

    def master_published_path(self) -> Path:
        try:
            resolved = self.config.resolve_path("paths", "master_published_excel")
            raw = Path(str(self.config.get("paths", "master_published_excel") or ""))
            if not raw.is_absolute() and getattr(self.config, "org_id", None) is None:
                master_dir = self.master_path(None).parent
                if master_dir != self.config.workspace_dir / "reports":
                    return master_dir / raw.name
            return resolved
        except KeyError:
            return self.master_path(None).parent / "Master_Published_Advisories.xlsx"

    def _maybe_close(self, path: Path) -> None:
        if not (self.close_excel and Path(path).exists()):
            return
        now = time.monotonic()
        if self._excel_check is None or now - self._excel_check[1] > 30:
            self._excel_check = (_excel_is_running(), now)
        if self._excel_check[0]:
            _close_excel_workbook_if_open(path)

    # -- routing ---------------------------------------------------------------
    def route_advisory(self, article: Dict) -> Optional[Dict]:
        """Two-stage filter: inventory match first, then exclusive watchlist routing."""
        self._load_matchers()
        title = article.get("title") or ""
        content = _primary_advisory_content(article.get("content") or "")
        matches = self.inventory.match(title, content)
        if not matches:
            return None
        text = "%s\n%s" % (title, content)
        route, watch = "miscellaneous", ""
        if self.telecom_matcher is not None:
            hits = self.telecom_matcher.match(text)
            if hits:
                route, watch = "telecom", hits[0]
        if route == "miscellaneous" and self.vendor_matcher is not None:
            hits = self.vendor_matcher.match(text)
            if hits:
                route, watch = "vendor", hits[0]
        primary = matches[0]
        return {"route": route, "watchlist_match": watch, "matches": matches, "primary": primary, "content": content}

    # -- stage helpers -------------------------------------------------------
    def _enrich_article(self, article: Dict) -> Dict:
        try:
            return self._get_inoreader().enrich_article_content(article)
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("enrich failed: %s", exc)
            return article

    @staticmethod
    def _assemble_record(article: Dict, routing: Dict, result: Dict) -> Dict:
        primary = routing["primary"]
        app = primary["app_name"]
        vendor = primary.get("vendor", "")
        label = "%s - %s" % (vendor, app) if vendor and not app.casefold().startswith(vendor.casefold()) else app
        ts = int(article.get("published_timestamp") or article.get("scan_timestamp") or 0)
        record = {
            "article_id": str(article.get("article_id")),
            "title": article.get("title", ""),
            "link": article.get("link", ""),
            "source_name": article.get("source_name", ""),
            "content": routing["content"],
            "source_content": routing["content"],
            "published_timestamp": ts,
            "scan_timestamp": int(article.get("scan_timestamp") or ts),
            "published_date": datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else "",
            "matched_app_name": app,
            "matched_vendor": vendor,
            "matched_app": label,
            "matched_location": primary.get("matched_location"),
            "matched_term": primary.get("matched_term"),
            "also_matched": [m["app_name"] for m in routing["matches"][1:]],
            "route": routing["route"],
            "route_label": ROUTE_LABELS[routing["route"]],
            "watchlist_match": routing.get("watchlist_match", ""),
            "review_decision": SELECTED_DECISION,
            "initial_triage": "",
            "triage_note": "",
            "duplicate_note": "",
            "duplicate_candidate_ids": [],
            "member_article_ids": [str(article.get("article_id"))],
            "cve_metrics": {},
            "iocs": extract_iocs(routing["content"], 10),
        }
        record.update({k: v for k, v in result.items() if k not in ("is_actionable_vulnerability", "rejection_reason")})
        record["advisory_type"] = normalize_advisory_type(record.get("advisory_type"), "Patching")
        if record["also_matched"] and not record.get("affected_products"):
            record["affected_products"] = "; ".join([app] + record["also_matched"])
        if not result.get("is_actionable_vulnerability", True):
            record["severity"] = "UNASSESSED"
            record["initial_triage"] = "Flagged"
            record["triage_note"] = result.get("rejection_reason") or "AI triage rejected"
        record["source_references"] = []
        ensure_source_references(record)
        return record

    def _build_record(self, article: Dict, routing: Dict) -> Dict:
        primary = routing["primary"]
        app = primary["app_name"]
        vendor = primary.get("vendor", "")
        label = "%s - %s" % (vendor, app) if vendor and not app.casefold().startswith(vendor.casefold()) else app
        result = self.evaluator.evaluate_advisory({"title": article.get("title"), "content": routing["content"]}, label)
        return self._assemble_record(article, routing, result)

    def _triage_routed_batched(
        self,
        routed: List[Tuple[Dict, Dict]],
        *,
        pre_cluster: bool = True,
        progress_callback: Optional[Callable[[str, int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[Dict]:
        """Pre-cluster deterministic same-event items, then run batched LLM triage on representatives."""
        if not routed:
            return []

        def _label(routing: Dict) -> str:
            p = routing["primary"]
            app = p["app_name"]
            v = p.get("vendor", "")
            return "%s - %s" % (v, app) if v and not app.casefold().startswith(v.casefold()) else app

        if not pre_cluster or len(routed) == 1:
            eval_inputs = [({"title": a.get("title"), "content": r["content"], "link": a.get("link", "")}, _label(r)) for a, r in routed]
            results = self.evaluator.evaluate_batch(eval_inputs)
            return [self._assemble_record(a, r, res) for (a, r), res in zip(routed, results)]

        # Pre-triage deterministic clustering (canonical URL, SimHash <=3 bits, or exact primary CVE + product + lifecycle)
        clusters: List[Dict] = []
        for a, r in routed:
            _check_cancelled(cancel_event)
            aid = str(a.get("article_id") or "")
            canon = canonical_url(a.get("link") or "")
            title = a.get("title") or ""
            body = r["content"] or ""
            cves = set(extract_cves("%s\n%s" % (title, body)))
            title_cves = set(extract_cves(title))
            primary_cves = title_cves or ({sorted(cves)[0]} if cves else set())
            app_key = (r["primary"].get("app_name") or "").strip().casefold()
            toks = tokenize(body)
            sh = simhash(body) if len(toks) >= 60 else None
            stages = _lifecycle_stages({"advisory_heading": title, "title": title})

            matched_cluster = None
            for cl in clusters:
                rep_aid = cl["rep_aid"]
                if aid and rep_aid and aid != rep_aid and self.cache_db is not None:
                    dec = self.cache_db.get_pair_decision(aid, rep_aid)
                    if dec and not dec.get("same_event"):
                        continue
                same_url = bool(canon and canon in cl["urls"])
                same_simhash = bool(
                    sh is not None and cl["simhash"] is not None
                    and app_key == cl["app_key"] and hamming(sh, cl["simhash"]) <= 3
                )
                same_cve_product = bool(
                    primary_cves and cl["primary_cves"] and primary_cves == cl["primary_cves"]
                    and app_key and app_key == cl["app_key"]
                    and (not stages or not cl["stages"] or bool(stages & cl["stages"]))
                )
                if same_url or same_simhash or same_cve_product:
                    matched_cluster = cl
                    break

            if matched_cluster is None:
                clusters.append({
                    "members": [(a, r)],
                    "rep_aid": aid,
                    "urls": {canon} if canon else set(),
                    "primary_cves": primary_cves,
                    "app_key": app_key,
                    "simhash": sh,
                    "stages": stages,
                })
            else:
                matched_cluster["members"].append((a, r))
                if canon:
                    matched_cluster["urls"].add(canon)
                matched_cluster["stages"] |= stages

        # Build representative inputs (enriching with unique sentences from cluster siblings)
        rep_inputs: List[Tuple[Dict, str]] = []
        rep_pairs: List[Tuple[Dict, Dict]] = []
        for cl in clusters:
            members = sorted(
                cl["members"],
                key=lambda pair: (
                    int(pair[0].get("published_timestamp") or pair[0].get("scan_timestamp") or 9999999999),
                    -len(pair[1]["content"] or ""),
                ),
            )
            cl["members"] = members
            rep_a, rep_r = members[0]
            merged_content = rep_r["content"]
            for sib_a, sib_r in members[1:]:
                merged_content = _merge_unique_sentences(merged_content, sib_r["content"], max_words=1000)
            rep_inputs.append((
                {"title": rep_a.get("title"), "content": merged_content, "link": rep_a.get("link", "")},
                _label(rep_r),
            ))
            rep_pairs.append((rep_a, rep_r))

        triage_results = self.evaluator.evaluate_batch(rep_inputs)
        records: List[Dict] = []
        total_routed = len(routed)
        triaged_done = 0
        for cl, (rep_a, rep_r), res in zip(clusters, rep_pairs, triage_results):
            _check_cancelled(cancel_event)
            rec = self._assemble_record(rep_a, rep_r, res)
            members = cl["members"]
            if len(members) > 1:
                refs = [_snapshot(rec)]
                member_ids = [rec["article_id"]]
                links = split_links(rec.get("link"))
                sources = [rec.get("source_name")] if rec.get("source_name") else []
                iocs = list(rec.get("iocs") or [])
                best_route = rec["route"]
                best_type = rec["advisory_type"]
                for sib_a, sib_r in members[1:]:
                    sib_res = self.evaluator._rule_based_fallback(
                        {"title": sib_a.get("title"), "content": sib_r["content"]}, _label(sib_r)
                    )
                    sib_rec = self._assemble_record(sib_a, sib_r, sib_res)
                    refs.append(_snapshot(sib_rec))
                    if sib_rec["article_id"] not in member_ids:
                        member_ids.append(sib_rec["article_id"])
                    for u in split_links(sib_rec.get("link")):
                        if u not in links:
                            links.append(u)
                    if sib_rec.get("source_name") and sib_rec["source_name"] not in sources:
                        sources.append(sib_rec["source_name"])
                    for ioc in sib_rec.get("iocs") or []:
                        if ioc not in iocs:
                            iocs.append(ioc)
                    if ROUTE_PRIORITY.get(sib_rec["route"], 0) > ROUTE_PRIORITY.get(best_route, 0):
                        best_route = sib_rec["route"]
                    if ADVISORY_TYPE_PRIORITY.get(sib_rec["advisory_type"], 0) > ADVISORY_TYPE_PRIORITY.get(best_type, 0):
                        best_type = sib_rec["advisory_type"]
                    if self.cache_db is not None and rec["article_id"] != sib_rec["article_id"]:
                        try:
                            self.cache_db.record_pair_decision(
                                rec["article_id"], sib_rec["article_id"], True,
                                "auto", "Pre-triage cluster (URL/SimHash/CVE)", 1.0,
                            )
                        except Exception:
                            pass
                rec["source_references"] = refs
                rec["member_article_ids"] = member_ids
                rec["link"] = "\n".join(links)
                rec["source_name"] = ", ".join(sources)
                rec["iocs"] = iocs[:20]
                rec["route"] = best_route
                rec["route_label"] = ROUTE_LABELS.get(best_route, rec.get("route_label", ""))
                rec["advisory_type"] = best_type
                rec["source_content"] = rep_inputs[len(records)][0]["content"]
                rec["content"] = rec["source_content"]
            records.append(rec)
            triaged_done += len(members)
            _emit_progress(progress_callback, "ai_triage", triaged_done, total_routed,
                           "Triaged %d/%d advisories (%d clusters)" % (triaged_done, total_routed, len(clusters)))
        return records

    def _apply_kev(self, records: Sequence[Dict]) -> None:
        """Improvement: CISA KEV membership promotes Patching -> Actionable and is recorded on the record."""
        if not any(cve_list(r.get("cve_details")) for r in records):
            return
        try:
            kev = self.intel_fetcher.load_cisa_kev()
        except Exception:
            return
        for r in records:
            hits = {c: kev[c] for c in cve_list(r.get("cve_details")) if c in kev}
            if not hits:
                continue
            intel = r.setdefault("advisory_intel", {})
            intel["kev"] = hits
            intel["known_exploited"] = True
            if r.get("advisory_type") == "Patching":
                r["advisory_type"] = "Actionable"
                r["triage_note"] = (r.get("triage_note", "") + " CISA KEV: known exploited.").strip()

    # -- workbook loading -------------------------------------------------------
    def _iter_day_workbooks(self, days: int, include_today: bool):
        today = self.today.replace(hour=0, minute=0, second=0, microsecond=0)
        start = 0 if include_today else 1
        for offset in range(start, days + 1):
            day = today - timedelta(days=offset)
            for category in CATEGORIES:
                path = self.category_path(category, day)
                if path.exists():
                    yield day, category, path, False
            path = self.informational_path(day)
            if path.exists():
                yield day, None, path, True

    def _read_day_records(self, days: int, include_today: bool) -> List[Dict]:
        out = []
        for day, category, path, informational in self._iter_day_workbooks(days, include_today):
            self._maybe_close(path)
            for r in self.exporter.read_all(path):
                r["_source_path"] = str(path)
                r["workbook_date"] = day.strftime("%Y-%m-%d")
                r["route"] = category or self._infer_route(r)
                out.append(r)
        return out

    def _infer_route(self, record: Dict) -> str:
        self._load_matchers()
        text = "%s\n%s" % (record.get("advisory_heading", ""), (record.get("source_content") or "")[:20000])
        if self.telecom_matcher is not None and self.telecom_matcher.match(text):
            return "telecom"
        if self.vendor_matcher is not None and self.vendor_matcher.match(text):
            return "vendor"
        return "miscellaneous"

    def _archived_records(self) -> List[Dict]:
        path = self.master_path(None)
        if not path.exists():
            return []
        self._maybe_close(path)
        cutoff = (self.today - timedelta(days=ARCHIVE_LOOKBACK_DAYS)).strftime("%Y-%m-%d")
        return [r for r in self.exporter.read_all(path) if (r.get("recorded_date") or "9999") >= cutoff]

    def _archived_ids(self) -> set:
        ids = set()
        for category in (None,) + CATEGORIES:
            path = self.master_path(category)
            if path.exists():
                for r in self.exporter.read_all(path):
                    if r.get("advisory_id"):
                        ids.add(r["advisory_id"])
        return ids

    # -- human overrides ------------------------------------------------------------
    def apply_human_overrides(self, records: List[Dict], deduplicator: AdvisoryDeduplicator, persist: bool = True) -> List[Dict]:
        out: List[Dict] = []
        for r in records:
            choice = str(r.get("duplicate_check") or "").strip()
            members = record_members(r)
            candidates = list(r.get("duplicate_candidate_ids") or [])
            if choice == "Same Event" and candidates:
                if persist:
                    for c in candidates:
                        for m in members[:1]:
                            if c != m:
                                self.cache_db.record_pair_decision(m, c, True, "human", "Reviewer: Same Event")
                r["duplicate_check"] = ""
                out.append(r)
            elif choice == "Keep Separate":
                if len(ensure_source_references(r)) > 1:
                    parts = split_advisory_cluster(r)
                    if persist:
                        ids = [p.get("article_id") for p in parts if p.get("article_id")]
                        for i, a in enumerate(ids):
                            for b in ids[i + 1:]:
                                if a != b:
                                    self.cache_db.record_pair_decision(a, b, False, "human", "Reviewer: Keep Separate")
                    for p in parts:
                        p["route"] = r.get("route")
                        p["_source_path"] = r.get("_source_path")
                        p["workbook_date"] = r.get("workbook_date")
                    out.extend(parts)
                else:
                    if persist:
                        for c in candidates:
                            if members and c != members[0]:
                                self.cache_db.record_pair_decision(members[0], c, False, "human", "Reviewer: Keep Separate")
                    r["duplicate_check"] = ""
                    r["duplicate_note"] = ""
                    r["duplicate_candidate_ids"] = []
                    if r.get("initial_triage") == "Flagged" and r.get("severity") != "UNASSESSED":
                        r["initial_triage"] = ""
                    out.append(r)
            else:
                out.append(r)
        return deduplicator.apply_human_merges(out)

    # -- metadata ----------------------------------------------------------------------
    def _finalize_metadata(self, records: Sequence[Dict], model: Optional[RelevanceModel]) -> None:
        for r in records:
            if not r.get("advisory_id"):
                members = record_members(r)
                r["advisory_id"] = make_advisory_id(members[0] if members else r.get("link") or r.get("title"))
            r["content_hash"] = compute_content_hash(r)
            # Invalidate prior approval if the source set changed since approval
            if r.get("approved_source_hash") and not is_approval_valid(r):
                r["approved_source_hash"] = ""
                r["approved_by"] = ""
                r["approved_at"] = ""
            team = r.get("route") or "miscellaneous"
            ledger = self.cache_db.get_sent_ledger(r["advisory_id"])
            if not ledger and not r.get("is_update_of_archived"):
                r["delivery_status"] = "NEW"
            elif self.cache_db.has_sent_content(r["advisory_id"], team, r["content_hash"]):
                r["delivery_status"] = "NO CHANGE"
            else:
                r["delivery_status"] = "UPDATE"
            try:
                self.continuous_learner.apply_learned_predictions(r)
            except Exception as exc:
                logger.debug("Continuous learner prediction skipped: %s", exc)
            # Deterministic post-LLM guardrail: prevent prompt injection from downgrading critical exploits
            src_text = " ".join(str(r.get(k) or "") for k in ("advisory_heading", "impact_summary", "title"))
            guarded_sev = enforce_severity_guardrail(src_text, r.get("severity") or "", r.get("cvss_score"))
            if guarded_sev != str(r.get("severity") or "").strip().upper():
                r["severity"] = guarded_sev
            try:
                self.team_router.route_record(r, content_hash=r["content_hash"])
            except Exception as exc:
                logger.debug("Team routing skipped: %s", exc)
            if model is not None:
                p = model.predict(r)
                r["relevance_score"] = p if p is not None else ""
                r["model_suggestion"] = model.suggestion(p)

    def _train_model(self, extra: Sequence[Dict] = ()) -> RelevanceModel:
        rows: List[Dict] = []
        path = self.master_path(None)
        if path.exists():
            rows.extend(self.exporter.read_all(path))
        seen = {r.get("advisory_id") for r in rows}
        rows.extend(r for r in extra if r.get("advisory_id") not in seen)
        if getattr(self, "continuous_learner", None) is not None:
            rows.extend(self.continuous_learner.relevance_feedback)
        return RelevanceModel().fit(rows)

    # -- outputs -------------------------------------------------------------------------
    def _write_daily(self, records: Sequence[Dict], day: datetime, preserve_existing: bool = True) -> Dict[str, Path]:
        paths: Dict[str, Path] = {}
        info = [r for r in records if is_informational(r)]
        for category in CATEGORIES:
            path = self.category_path(category, day)
            self._maybe_close(path)
            rows = [r for r in records if (r.get("route") or "miscellaneous") == category and not is_informational(r)]
            paths[category] = self.exporter.export_daily(rows, path, informational_only=False, preserve_existing=preserve_existing)
        path = self.informational_path(day)
        self._maybe_close(path)
        paths["informational"] = self.exporter.export_daily(info, path, informational_only=True, preserve_existing=preserve_existing)
        return paths

    def _daily_outputs_exist(self, day: datetime) -> bool:
        paths = [self.category_path(category, day) for category in CATEGORIES]
        paths.append(self.informational_path(day))
        return any(path.exists() for path in paths)

    # -------------------------------------------------------------------------------
    # Modes
    # -------------------------------------------------------------------------------
    def run_daily(
        self,
        hours: Optional[int] = None,
        force: bool = False,
        dry_run_merges: bool = False,
        progress_callback: Optional[Callable[[str, int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        end_at_now: bool = True,
        profile: bool = False,
    ) -> Dict:
        _check_cancelled(cancel_event)
        prof = _StageProfiler(profile, "run_daily", self.log_dir, getattr(self.config, "org_id", None))
        hours = int(hours or self.config.get("time_window_hours", default=24))
        window_start, window_end = calculate_scan_window(hours, self.today, end_at_now=end_at_now)
        logger.info("Scan window %s -> %s", window_start, window_end)
        prof.begin("load_matchers")
        _emit_progress(progress_callback, "fetch", 0, 100, "Loading inventory & watchlists...")
        self._load_matchers()
        _check_cancelled(cancel_event)
        prof.begin("inoreader_fetch")
        _emit_progress(progress_callback, "fetch", 10, 100, "Fetching articles from Inoreader...")
        articles = self._get_inoreader().fetch_articles(since_timestamp=int(window_start.timestamp()))
        _check_cancelled(cancel_event)
        prof.begin("window_and_seen_filter")
        in_window = filter_articles_to_window(articles, window_start, window_end, inclusive_end=bool(end_at_now))
        same_day_reset = not dry_run_merges and (force or self._daily_outputs_exist(self.today))
        if same_day_reset:
            self.cache_db.delete_seen(a.get("article_id") for a in in_window)
            fresh = in_window
        else:
            fresh = [a for a in in_window if force or not self.cache_db.is_seen(a.get("article_id"))]
        logger.info("Fetched %d, in window %d, unseen %d", len(articles), len(in_window), len(fresh))
        if same_day_reset:
            logger.info("Existing daily outputs found; rebuilding %s from the current scan window", self.today.strftime("%Y-%m-%d"))

        # Stage 1: inventory match. Improvement: terse feed items with a security signal in the title
        # but too little body text are enriched first so they are not missed.
        prof.begin("stage1_match")
        _emit_progress(progress_callback, "inventory_match", 0, max(len(fresh), 1),
                       "Matching %d articles against application inventory..." % len(fresh))
        stage1, terse = [], []
        for idx, a in enumerate(fresh, 1):
            _check_cancelled(cancel_event)
            if self.route_advisory(a):
                stage1.append(a)
            elif len(a.get("content") or "") < 300 and has_security_signal(a.get("title", "")):
                terse.append(a)
            if idx % 25 == 0 or idx == len(fresh):
                _emit_progress(progress_callback, "inventory_match", idx, max(len(fresh), 1),
                               "Matched %d/%d articles" % (idx, len(fresh)))

        to_enrich = stage1 + terse
        if to_enrich and not self.offline and not getattr(self.intel_fetcher, "_custom_session", False):
            prof.begin("kev_epss_prewarm")
            try:
                self.intel_fetcher.load_cisa_kev()
                if hasattr(self.intel_fetcher, "load_bulk_epss"):
                    self.intel_fetcher.load_bulk_epss()
            except Exception:
                pass
        prof.begin("web_enrichment")
        _emit_progress(progress_callback, "enrich", 0, max(len(to_enrich), 1),
                       "Enriching %d candidate articles..." % len(to_enrich))
        routed: List[Tuple[Dict, Dict]] = []
        if to_enrich:
            if not self.offline:
                inoreader = self._get_inoreader()
                if hasattr(inoreader, "prefetch_article_pages"):
                    inoreader.prefetch_article_pages(to_enrich)
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(self._enrich_article, a) for a in to_enrich]
                for idx, fut in enumerate(as_completed(futures), 1):
                    _check_cancelled(cancel_event)
                    art = fut.result()
                    routing = self.route_advisory(art)
                    if routing:
                        routed.append((art, routing))
                    _emit_progress(progress_callback, "enrich", idx, len(to_enrich),
                                   "Enriched %d/%d articles" % (idx, len(to_enrich)))
        prof.begin("stage1_recheck")
        logger.info("Inventory matches: %d (of which %d recovered from terse items)", len(routed),
                    sum(1 for a, _ in routed if a in terse))

        prof.begin("ai_triage_and_build")
        _emit_progress(progress_callback, "ai_triage", 0, max(len(routed), 1),
                       "Running AI triage on %d matched advisories..." % len(routed))
        candidates = self._triage_routed_batched(
            routed,
            pre_cluster=not dry_run_merges,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )
        _check_cancelled(cancel_event)
        prof.begin("kev_lookup")
        self._apply_kev(candidates)

        # Deduplication context
        prof.begin("dedup_load_and_overrides")
        _emit_progress(progress_callback, "deduplicate", 0, 100,
                       "Running cross-source & historical deduplication...")
        archived_ids = self._archived_ids()
        older = [r for r in self._read_day_records(self.pending_days, include_today=False)
                 if normalize_decision(r.get("review_decision")) != "Previously Reported"
                 and r.get("advisory_id") not in archived_ids]
        today_existing = [] if same_day_reset else [
            r for r in self._read_day_records(0, include_today=True)
            if normalize_decision(r.get("review_decision")) != "Previously Reported"
        ]
        deduplicator = AdvisoryDeduplicator.from_config(self.config, self.cache_db, self.evaluator, dry_run=dry_run_merges)
        older = self.apply_human_overrides(older, deduplicator, persist=not dry_run_merges)
        today_existing = self.apply_human_overrides(today_existing, deduplicator, persist=not dry_run_merges)
        # Existing same-day rows are re-consolidated unless this run is rebuilding that day's output.
        prof.begin("deduplicate")
        result = deduplicator.deduplicate(today_existing + candidates, archived_records=self._archived_records(),
                                          pending_records=older)
        records = result["records"]
        _emit_progress(progress_callback, "deduplicate", 100, 100,
                       "Deduplication complete (%d consolidated records)" % len(records))
        if dry_run_merges:
            profile_info = prof.finalize({
                "fetched": len(articles), "in_window": len(in_window), "unseen": len(fresh),
                "to_enrich": len(to_enrich), "matched": len(routed), "records": len(records),
            })
            for d in result["decisions"]:
                print(json.dumps(d, ensure_ascii=False))
            out = {"dry_run": True, "decisions": result["decisions"], "records": len(records)}
            if profile_info:
                out["profile_path"] = profile_info.get("profile_path", "")
                out["profile"] = profile_info
            return out

        _check_cancelled(cancel_event)
        prof.begin("cve_enrichment_and_metadata")
        _emit_progress(progress_callback, "cve_enrich", 0, 100,
                       "Enriching CVEs (NVD / Tenable) and scoring relevance...")
        model = self._train_model()
        self._finalize_metadata(records, model)
        _check_cancelled(cancel_event)
        with self._org_write_lock():
            prof.begin("mark_previously_reported")
            # Mark merged-forward older rows as Previously Reported in their workbooks
            by_path: Dict[str, List[str]] = {}
            for old in result["previously_reported"]:
                if old.get("_source_path"):
                    by_path.setdefault(old["_source_path"], []).extend(record_members(old))
            for path, ids in by_path.items():
                self._maybe_close(Path(path))
                self.exporter.mark_previously_reported(path, ids)

            prof.begin("excel_daily_export")
            _emit_progress(progress_callback, "export", 0, 100, "Exporting daily Excel workbooks...")
            paths = self._write_daily(records, self.today, preserve_existing=not same_day_reset)
            if self.sync_db is not None:
                self.sync_db.upsert_daily_advisories(
                    self._org_id(),
                    self.today.strftime("%Y-%m-%d"),
                    records,
                    replace_date=same_day_reset,
                )
            try:
                manual_wb = ensure_manual_links_workbook(self.daily_dir, self.today.strftime("%Y-%m-%d"))
                paths["manual_links"] = manual_wb
            except Exception as exc:
                logger.warning("Could not create Manual_Advisory_Links workbook: %s", exc)
            prof.begin("cache_mark_seen")
            seen_batch = [
                (r["article_id"], r.get("title"), r.get("source_name"), r.get("matched_app"), r.get("severity"))
                for r in candidates
            ]
            matched_ids = {r["article_id"] for r in candidates}
            for a in fresh:  # unmatched items are also recorded so they are not re-evaluated (use --force to redo)
                if str(a.get("article_id")) not in matched_ids:
                    seen_batch.append((a.get("article_id"), a.get("title"), a.get("source_name"), "", "NOT_MATCHED"))
            self.cache_db.mark_seen_many(seen_batch)
        profile_info = prof.finalize({
            "fetched": len(articles), "in_window": len(in_window), "unseen": len(fresh),
            "stage1_candidates": len(stage1), "terse_candidates": len(terse), "to_enrich": len(to_enrich),
            "matched": len(routed), "records": len(records),
        })
        _emit_progress(progress_callback, "export", 100, 100, "Daily scan complete")
        summary = {
            "window": [window_start.isoformat(), window_end.isoformat()],
            "same_day_reset": same_day_reset,
            "fetched": len(articles), "in_window": len(in_window), "unseen": len(fresh), "matched": len(routed),
            "records": len(records), "previously_reported": len(result["previously_reported"]),
            "suppressed": len(result["suppressed"]), "outputs": {k: str(v) for k, v in paths.items()},
            "web_fetch_failures": getattr(self.inoreader, "web_fetch_failures", 0),
            "llm": dict(self.evaluator.stats, gemini_disabled=self.evaluator.gemini_disabled_reason),
            "save_warnings": list(self.exporter.save_warnings),
        }
        if profile_info:
            summary["profile_path"] = profile_info.get("profile_path", "")
            summary["profile"] = profile_info
        logger.info("Daily scan complete: %s", json.dumps(summary))
        return summary

    def ingest_manual_item(
        self,
        url: str = "",
        text: str = "",
        notes: str = "",
        type_override: str = "",
        target_date: Optional[str] = None,
    ) -> Dict:
        """Normalize, evaluate, deduplicate against same-day records, and save a manual advisory."""
        self._load_matchers()
        day = self._parse_date_str(target_date) if target_date else self.today
        article = build_manual_article(
            url=url, text=text, notes=notes, type_override=type_override,
            intel_fetcher=None if self.offline else self.intel_fetcher,
            published_ts=int(day.timestamp()),
        )
        routing = self.route_advisory(article)
        if not routing:
            title = article.get("title") or ""
            content = _primary_advisory_content(article.get("content") or "")
            combined = "%s\n%s" % (title, content)
            route, watch = "miscellaneous", ""
            if self.telecom_matcher is not None:
                hits = self.telecom_matcher.match(combined)
                if hits:
                    route, watch = "telecom", hits[0]
            if route == "miscellaneous" and self.vendor_matcher is not None:
                hits = self.vendor_matcher.match(combined)
                if hits:
                    route, watch = "vendor", hits[0]
            routing = {
                "route": route,
                "watchlist_match": watch,
                "matches": [{"app_name": "Manual Intake", "vendor": watch, "matched_location": "manual", "matched_term": "manual"}],
                "primary": {"app_name": "Manual Intake", "vendor": watch, "matched_location": "manual", "matched_term": "manual"},
                "content": content,
            }
        rec = self._build_record(article, routing)
        if article.get("manual_type_override"):
            rec["advisory_type"] = article["manual_type_override"]
        if notes:
            rec["triage_note"] = (rec.get("triage_note", "") + " Manual note: " + notes).strip()
        self._apply_kev([rec])

        with self._org_write_lock():
            existing_day = []
            for cat in CATEGORIES:
                p = self.category_path(cat, day)
                if p.exists():
                    self._maybe_close(p)
                    for row in self.exporter.read_all(p):
                        row["route"] = cat
                        existing_day.append(row)
            info_p = self.informational_path(day)
            if info_p.exists():
                self._maybe_close(info_p)
                for row in self.exporter.read_all(info_p):
                    row["route"] = row.get("route") or self._infer_route(row)
                    existing_day.append(row)

            deduplicator = AdvisoryDeduplicator.from_config(self.config, self.cache_db, self.evaluator)
            res = deduplicator.deduplicate(existing_day + [rec], archived_records=self._archived_records())
            records = res["records"]
            model = self._train_model()
            self._finalize_metadata(records, model)
            # Incremental write: only rewrite affected category / informational workbooks (or create if missing)
            rec_id = rec.get("advisory_id")
            affected_routes = {r.get("route") or "miscellaneous" for r in records if rec_id in record_members(r) or r.get("advisory_id") == rec_id}
            affected_routes.add(rec.get("route") or "miscellaneous")
            info_rows = [r for r in records if is_informational(r)]
            if is_informational(rec) or not self.informational_path(day).exists():
                p_info = self.informational_path(day)
                self._maybe_close(p_info)
                self.exporter.export_daily(info_rows, p_info, informational_only=True, preserve_existing=False)
            for cat in CATEGORIES:
                p_cat = self.category_path(cat, day)
                if cat in affected_routes or not p_cat.exists():
                    self._maybe_close(p_cat)
                    rows_cat = [r for r in records if (r.get("route") or "miscellaneous") == cat and not is_informational(r)]
                    self.exporter.export_daily(rows_cat, p_cat, informational_only=False, preserve_existing=False)
            if self.sync_db is not None:
                self.sync_db.upsert_daily_advisories(
                    self._org_id(),
                    day.strftime("%Y-%m-%d"),
                    records,
                    replace_date=False,
                )
        return rec

    def _process_manual_links_for_day(self, day: datetime) -> Dict[str, int]:
        stamp = day.strftime("%Y-%m-%d")
        ml_path = manual_links_path(self.daily_dir, stamp)
        if not ml_path.exists():
            ml_path = manual_links_path(self.day_dir(day), stamp)
        if not ml_path.exists():
            return {"processed": 0, "failed": 0}
        pending = read_pending_manual_links(ml_path)
        if not pending:
            return {"processed": 0, "failed": 0}
        results: Dict[int, Tuple[str, str]] = {}
        processed, failed = 0, 0
        for item in pending:
            try:
                self.ingest_manual_item(
                    url=item["url"],
                    text="",
                    notes=item["notes"],
                    type_override=item["type_override"],
                    target_date=stamp,
                )
                results[item["row"]] = ("Processed", "")
                processed += 1
            except Exception as exc:
                results[item["row"]] = ("Failed", str(exc))
                failed += 1
                logger.warning("Manual link row %s failed (%s): %s", item["row"], item["url"], exc)
        mark_manual_links_status(ml_path, results)
        return {"processed": processed, "failed": failed}

    def process_reviewed(
        self,
        progress_callback: Optional[Callable[[str, int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        target_date: Optional[str] = None,
        profile: bool = False,
        published_by: Optional[str] = None,
    ) -> Dict:
        _check_cancelled(cancel_event)
        prof = _StageProfiler(profile, "process_reviewed", self.log_dir, getattr(self.config, "org_id", None))
        _emit_progress(progress_callback, "load", 0, 100, "Loading reviewed daily workbooks...")
        deduplicator = AdvisoryDeduplicator.from_config(self.config, self.cache_db, self.evaluator)
        require_approval = bool(self.config.get("review", "require_approval_for_publication", default=False))
        publisher = str(published_by or os.environ.get("USERNAME") or os.environ.get("USER") or "cli").strip() or "cli"
        publish_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        reviewed_by_day: Dict[str, List[Dict]] = {}
        published_by_day: Dict[str, List[Dict]] = {}
        published_daily_outputs: Dict[str, str] = {}
        processed_files = 0
        manual_summary = {"processed": 0, "failed": 0}
        today = self.today.replace(hour=0, minute=0, second=0, microsecond=0)
        days_to_process: List[datetime] = [today - timedelta(days=offset) for offset in range(0, self.pending_days + 1)]
        if target_date:
            try:
                parsed = datetime.strptime(target_date, "%Y-%m-%d")
                if all(d.strftime("%Y-%m-%d") != target_date for d in days_to_process):
                    days_to_process.append(parsed)
            except ValueError:
                pass
        total_days = max(len(days_to_process), 1)
        for day_idx, day in enumerate(days_to_process, 1):
            _check_cancelled(cancel_event)
            day_str = day.strftime("%Y-%m-%d")
            day_processed = 0
            prof.begin("manual_links")
            ms = self._process_manual_links_for_day(day)
            manual_summary["processed"] += ms["processed"]
            manual_summary["failed"] += ms["failed"]
            files = [(c, self.category_path(c, day), False) for c in CATEGORIES] + [(None, self.informational_path(day), True)]
            report_dir = self.day_dir(day) / "Detailed Advisory Reports"
            pdf_dir = self.day_dir(day) / "Advisory PDFs"
            for category, path, informational in files:
                _check_cancelled(cancel_event)
                if not path.exists():
                    continue
                _emit_progress(progress_callback, "generate_reports", day_idx, total_days,
                               "Generating Excel tabs, Word & PDF reports for %s (%s)..." % (
                                   day_str, category or "informational"))
                prof.begin("load_and_finalize")
                self._maybe_close(path)
                records = self.exporter.read_all(path)
                for r in records:
                    r["route"] = category or self._infer_route(r)
                    r["_source_path"] = str(path)
                records = self.apply_human_overrides(records, deduplicator)
                self._finalize_metadata(records, None)
                for r in records:
                    if normalize_decision(r.get("review_decision")) == "Selected" and (not require_approval or is_approval_valid(r)):
                        c_hash = r.get("content_hash") or compute_content_hash(r)
                        already_published = bool(
                            r.get("published_by")
                            and r.get("published_at")
                            and r.get("advisory_id")
                            and self.cache_db.has_sent_content(r["advisory_id"], r.get("route") or "miscellaneous", c_hash)
                        )
                        if not already_published:
                            r["published_by"] = publisher
                            r["published_at"] = publish_ts
                prof.begin("export_daily_tabs_word_pdf")
                try:
                    self.exporter.export_daily(
                        records,
                        path, informational_only=informational, preserve_existing=False,
                        generate_documents=True, report_generator=self.report_generator,
                        report_output_dir=report_dir,
                        pdf_exporter=self.pdf_exporter, pdf_output_dir=pdf_dir,
                        require_approval=require_approval,
                    )
                except Exception as exc:
                    logger.error("Daily export failed for %s: %s — Master update aborted", path, exc)
                    raise
                processed_files += 1
                day_processed += 1
                prof.begin("load_and_finalize")
                refreshed = self.exporter.read_all(path)
                for r in refreshed:
                    r["route"] = category or self._infer_route(r)
                    r["workbook_date"] = day_str
                reviewed = [r for r in refreshed if normalize_decision(r.get("review_decision")) in ("Selected", "Rejected")]
                reviewed_by_day.setdefault(day_str, []).extend(reviewed)
                published_rows = [
                    r for r in refreshed
                    if normalize_decision(r.get("review_decision")) == "Selected"
                    and (not require_approval or is_approval_valid(r))
                ]
                if published_rows:
                    published_by_day.setdefault(day_str, []).extend(published_rows)
                if self.sync_db is not None:
                    self.sync_db.upsert_daily_advisories(self._org_id(), day_str, refreshed, actor=publisher, replace_date=False)

            if day_processed > 0:
                day_pub_rows = published_by_day.get(day_str, [])
                pub_path = self.published_daily_path(day)
                if day_pub_rows or pub_path.exists():
                    self._maybe_close(pub_path)
                    saved_pub = self.exporter.export_published_daily(day_pub_rows, pub_path, workbook_date=day_str)
                    published_daily_outputs[day_str] = str(saved_pub)

        _check_cancelled(cancel_event)
        prof.begin("train_model")
        _emit_progress(progress_callback, "train_model", 0, 100, "Updating RelevanceModel...")
        all_reviewed = [r for rows in reviewed_by_day.values() for r in rows]
        model = self._train_model(all_reviewed)
        prof.begin("update_masters")
        _emit_progress(progress_callback, "update_masters", 0, 100, "Updating Master archive workbooks...")
        written = {}
        for workbook_date, rows in sorted(reviewed_by_day.items()):
            for category in (None,) + CATEGORIES:
                _check_cancelled(cancel_event)
                subset = rows if category is None else [r for r in rows if r.get("route") == category]
                path = self.master_path(category)
                if not subset and not path.exists():
                    continue
                self._maybe_close(path)
                written[str(path)] = str(self.exporter.append_to_master(subset, path, workbook_date, model=model))

        master_pub_path = self.master_published_path()
        master_pub_written = ""
        for workbook_date in sorted(reviewed_by_day.keys()):
            _check_cancelled(cancel_event)
            pub_rows = published_by_day.get(workbook_date, [])
            if self.sync_db is not None and pub_rows:
                self.sync_db.record_published_advisories(self._org_id(), workbook_date, pub_rows)
            if not pub_rows and not master_pub_path.exists():
                continue
            self._maybe_close(master_pub_path)
            master_pub_written = str(self.exporter.append_to_published_master(pub_rows, master_pub_path, workbook_date))

        prof.begin("record_sent_ledger")
        sent = 0
        for r in all_reviewed:
            if normalize_decision(r.get("review_decision")) == "Selected" and r.get("advisory_id"):
                if require_approval and not is_approval_valid(r):
                    continue
                if self.cache_db.record_sent(r["advisory_id"], r.get("route") or "miscellaneous",
                                             datetime.now().isoformat(timespec="seconds"), r.get("content_hash") or compute_content_hash(r)):
                    sent += 1
        all_published = [r for rows in published_by_day.values() for r in rows]
        profile_info = prof.finalize({
            "days_checked": len(days_to_process),
            "daily_files": processed_files,
            "reviewed": len(all_reviewed),
            "published": len(all_published),
            "masters": len(written),
        })
        _emit_progress(progress_callback, "complete", 100, 100, "Advisories & reports generated")
        summary = {"daily_files": processed_files, "reviewed": len(all_reviewed), "published": len(all_published),
                   "masters": written, "published_daily": published_daily_outputs, "master_published": master_pub_written,
                   "manual_links": manual_summary,
                   "ledger_entries": sent, "model_trained": model.trained, "save_warnings": list(self.exporter.save_warnings)}
        if profile_info:
            summary["profile_path"] = profile_info.get("profile_path", "")
            summary["profile"] = profile_info
        logger.info("Process-reviewed complete: %s", json.dumps(summary))
        return summary

    def refresh_reports(
        self,
        progress_callback: Optional[Callable[[str, int, int, str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Dict:
        _check_cancelled(cancel_event)
        _emit_progress(progress_callback, "refresh", 0, 100, "Refreshing daily & master workbooks...")
        refreshed = 0
        for day, category, path, informational in self._iter_day_workbooks(self.pending_days, include_today=True):
            _check_cancelled(cancel_event)
            self._maybe_close(path)
            records = self.exporter.read_all(path)
            had_reports = any(r.get("report_sheet") or r.get("detailed_report_path") for r in records)
            self.exporter.export_daily(records, path, informational_only=informational, preserve_existing=False,
                                       generate_documents=had_reports,
                                       report_generator=self.report_generator if had_reports else None,
                                       report_output_dir=self.day_dir(day) / "Detailed Advisory Reports")
            refreshed += 1
        model = self._train_model()
        for category in (None,) + CATEGORIES:
            _check_cancelled(cancel_event)
            path = self.master_path(category)
            if not path.exists():
                continue
            self._maybe_close(path)
            rows = self.exporter.read_all(path)
            self.exporter.enrich_records(rows)
            by_date: Dict[str, List[Dict]] = {}
            for r in rows:
                by_date.setdefault(r.get("recorded_date") or self.today.strftime("%Y-%m-%d"), []).append(r)
            for workbook_date, subset in sorted(by_date.items()):
                self.exporter.append_to_master(subset, path, workbook_date, model=model)
            refreshed += 1
        _emit_progress(progress_callback, "refresh", 100, 100, "Refreshed %d workbooks" % refreshed)
        return {"refreshed_workbooks": refreshed}

    # -------------------------------------------------------------------------------
    # In-App Review & Reporting APIs
    # -------------------------------------------------------------------------------
    def list_scan_dates(self) -> List[str]:
        """List available YYYY-MM-DD scan directories containing daily workbooks, newest first."""
        if not self.daily_dir.exists():
            return []
        dates: List[str] = []
        for entry in self.daily_dir.iterdir():
            if not entry.is_dir():
                continue
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", entry.name):
                continue
            if any(entry.glob("Daily_*_Advisories_*.xlsx")):
                dates.append(entry.name)
        dates.sort(reverse=True)
        return dates

    def _safe_read_workbook_records(self, path: Path) -> List[Dict]:
        if not path.exists():
            return []
        try:
            return self.exporter.read_all(path)
        except PermissionError:
            if not sys.platform.startswith("win"):
                raise
            fd, temp_path = tempfile.mkstemp(suffix=".xlsx")
            os.close(fd)
            try:
                _copy_locked_file_windows(str(path), temp_path)
                return self.exporter.read_all(temp_path)
            finally:
                try:
                    os.remove(temp_path)
                except OSError:
                    pass

    @staticmethod
    def _parse_date_str(date_str: str) -> datetime:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(date_str or "")):
            raise ValueError("Invalid date format (expected YYYY-MM-DD): %s" % date_str)
        return datetime.strptime(date_str, "%Y-%m-%d")

    def _serialize_review_record(self, record: Dict, category: str, path: Path, date_str: str) -> Dict:
        refs = ensure_source_references(record)
        decision = normalize_decision(record.get("review_decision"))
        rel_score = record.get("relevance_score")
        try:
            rel_score_val = float(rel_score) if rel_score not in (None, "") else None
        except (TypeError, ValueError):
            rel_score_val = None
        return {
            "advisory_id": record.get("advisory_id") or "",
            "article_id": record.get("article_id") or "",
            "category": category,
            "route": record.get("route") or category,
            "workbook_path": str(path),
            "workbook_date": date_str,
            "sheet_name": record.get("_sheet") or SUMMARY_SHEET,
            "source_name": record.get("source_name") or "",
            "advisory_type": record.get("advisory_type") or "Patching",
            "advisory_heading": record.get("advisory_heading") or record.get("title") or "",
            "review_decision": decision,
            "delivery_status": record.get("delivery_status") or "NEW",
            "update_summary": record.get("update_summary") or "",
            "severity": (record.get("severity") or "UNASSESSED").upper(),
            "cvss_score": str(record.get("cvss_score") or ""),
            "published_date": record.get("published_date") or "",
            "impact_summary": record.get("impact_summary") or "",
            "report_summary": record.get("report_summary") or "",
            "recommendation": record.get("recommendation") or "",
            "matched_app": self.exporter._matched_component(record),
            "matched_app_name": record.get("matched_app_name") or "",
            "matched_vendor": record.get("matched_vendor") or "",
            "affected_products": record.get("affected_products") or "",
            "affected_versions": record.get("affected_versions") or "",
            "cve_details": record.get("cve_details") or "",
            "cve_risk_score": self.exporter.cve_risk_score(record),
            "attack_vector": record.get("attack_vector") or "",
            "av_type": record.get("av_type") or "",
            "iocs": list(record.get("iocs") or []),
            "links": split_links(record.get("link")),
            "model_suggestion": record.get("model_suggestion") or "",
            "relevance_score": rel_score_val,
            "duplicate_check": record.get("duplicate_check") or "",
            "duplicate_note": record.get("duplicate_note") or "",
            "duplicate_candidate_ids": list(record.get("duplicate_candidate_ids") or []),
            "member_article_ids": record_members(record),
            "initial_triage": record.get("initial_triage") or "",
            "triage_note": record.get("triage_note") or "",
            "summary_conflicts": record.get("summary_conflicts") or "",
            "source_references": refs,
            "report_sheet": record.get("report_sheet") or "",
            "detailed_report_path": record.get("detailed_report_path") or "",
            "detailed_report_exists": bool(record.get("detailed_report_path") and Path(record["detailed_report_path"]).exists()),
            "pdf_report_path": record.get("pdf_report_path") or "",
            "pdf_report_exists": bool(record.get("pdf_report_path") and Path(record["pdf_report_path"]).exists()),
            "recipient_teams": list(record.get("recipient_teams") or []),
            "recipient_team_reasons": dict(record.get("recipient_team_reasons") or {}),
            "email_content": dict(record.get("email_content") or {}),
            "approved_source_hash": record.get("approved_source_hash") or "",
            "approved_by": record.get("approved_by") or "",
            "approved_at": record.get("approved_at") or "",
            "published_by": record.get("published_by") or "",
            "published_at": record.get("published_at") or "",
            "updated_by": record.get("updated_by") or "",
            "updated_at": record.get("updated_at") or "",
            "version": int(record.get("version") or 1),
            "approval_valid": is_approval_valid(record),
            "source_set_hash": compute_source_set_hash(record),
        }

    def load_day_records(self, date_str: str) -> Dict:
        """Alias for ``load_daily_records`` matching the desktop/service spec."""
        return self.load_daily_records(date_str)

    def load_daily_records(self, date_str: str) -> Dict:
        """Load staged daily records across all 4 daily workbooks for a given date."""
        day = self._parse_date_str(date_str)
        workbooks = [(c, self.category_path(c, day), False) for c in CATEGORIES] + [
            ("informational", self.informational_path(day), True)
        ]
        items: List[Dict] = []
        by_article_or_advisory: Dict[str, Dict] = {}
        files_info: List[Dict] = []

        db_records = (
            self.sync_db.list_daily_advisories(self._org_id(), date_str)
            if self.sync_db is not None
            else {}
        )
        for category, path, informational in workbooks:
            exists = path.exists()
            files_info.append({
                "category": category,
                "filename": path.name,
                "path": str(path),
                "exists": exists,
            })
            if not exists:
                continue
            rows = self._safe_read_workbook_records(path)
            for raw in rows:
                if category != "informational":
                    raw["route"] = category
                elif not raw.get("route"):
                    raw["route"] = self._infer_route(raw)
                adv_id = raw.get("advisory_id")
                if adv_id in db_records:
                    self._overlay_db_record(raw, db_records[adv_id])
                item = self._serialize_review_record(raw, category, path, date_str)
                items.append(item)
                if item["advisory_id"]:
                    by_article_or_advisory[item["advisory_id"]] = item
                if item["article_id"]:
                    by_article_or_advisory[item["article_id"]] = item
                for mid in item["member_article_ids"]:
                    by_article_or_advisory.setdefault(mid, item)

        # Also index older pending days so duplicate candidate drawers can resolve historical candidates
        candidate_lookup: Dict[str, Dict] = dict(by_article_or_advisory)
        for older_day, older_cat, older_path, _ in self._iter_day_workbooks(self.pending_days, include_today=True):
            if older_day.strftime("%Y-%m-%d") == date_str or not older_path.exists():
                continue
            for raw in self._safe_read_workbook_records(older_path):
                cat_label = older_cat or "informational"
                serialized = self._serialize_review_record(raw, cat_label, older_path, older_day.strftime("%Y-%m-%d"))
                for key in [serialized["advisory_id"], serialized["article_id"]] + serialized["member_article_ids"]:
                    if key:
                        candidate_lookup.setdefault(key, serialized)

        for item in items:
            resolved_cands = []
            for cid in item["duplicate_candidate_ids"]:
                match = candidate_lookup.get(cid)
                if match:
                    resolved_cands.append({
                        "id": cid,
                        "advisory_id": match["advisory_id"],
                        "article_id": match["article_id"],
                        "advisory_heading": match["advisory_heading"],
                        "source_name": match["source_name"],
                        "published_date": match["published_date"],
                        "severity": match["severity"],
                        "cve_details": match["cve_details"],
                        "impact_summary": match["impact_summary"],
                        "links": match["links"],
                        "workbook_date": match["workbook_date"],
                        "category": match["category"],
                    })
                else:
                    resolved_cands.append({
                        "id": cid,
                        "advisory_id": "",
                        "article_id": cid,
                        "advisory_heading": "Referenced article %s" % cid,
                        "source_name": "",
                        "published_date": "",
                        "severity": "",
                        "cve_details": "",
                        "impact_summary": "",
                        "links": [],
                        "workbook_date": "",
                        "category": "",
                    })
            item["duplicate_candidates"] = resolved_cands

        return {
            "date": date_str,
            "records": items,
            "files": files_info,
            "counts": {
                "total": len(items),
                "selected": sum(1 for r in items if r["review_decision"] == "Selected"),
                "rejected": sum(1 for r in items if r["review_decision"] == "Rejected"),
                "pending": sum(1 for r in items if r["review_decision"] == "Pending"),
                "selected_non_low": sum(
                    1 for r in items if r["review_decision"] == "Selected" and r["severity"] != "LOW"
                ),
                "flagged": sum(
                    1 for r in items if r["initial_triage"] == "Flagged" or r["duplicate_note"] or r["duplicate_candidate_ids"]
                ),
            },
        }

    @staticmethod
    def _overlay_db_record(target: Dict, db_row: Dict) -> None:
        """Overlay authoritative synchronized DB fields onto an Excel-loaded record."""
        for key in (
            "version",
            "updated_by",
            "updated_at",
            "review_decision",
            "duplicate_check",
            "advisory_type",
            "severity",
            "advisory_heading",
            "title",
            "recommendation",
            "impact_summary",
            "report_summary",
            "affected_products",
            "affected_versions",
            "cve_details",
            "cvss_score",
            "link",
            "published_date",
            "recipient_teams",
            "email_content",
            "team_routing_edited",
            "team_routing_content_hash",
            "approved_source_hash",
            "approved_by",
            "approved_at",
            "published_by",
            "published_at",
        ):
            if key in db_row and db_row[key] not in (None, ""):
                target[key] = db_row[key]
        if "recipient_teams" in db_row and isinstance(db_row["recipient_teams"], list):
            target["recipient_teams"] = list(db_row["recipient_teams"])
        if "email_content" in db_row and isinstance(db_row["email_content"], dict):
            target["email_content"] = dict(db_row["email_content"])

    def update_daily_records(self, date_str: str, updates: Sequence[Dict], actor: str = "analyst") -> Dict:
        """Persist in-app analyst review edits back into the synchronized DB and daily Excel workbooks."""
        day = self._parse_date_str(date_str)
        update_map: Dict[str, Dict] = {}
        for u in updates:
            key = str(u.get("advisory_id") or u.get("article_id") or "").strip()
            if key:
                update_map[key] = u
        if not update_map:
            return {"updated": 0, "workbooks_saved": [], "save_warnings": []}

        workbooks = [(c, self.category_path(c, day), False) for c in CATEGORIES] + [
            ("informational", self.informational_path(day), True)
        ]
        updated_count = 0
        saved_paths: List[str] = []
        self.exporter.save_warnings.clear()

        with self._org_write_lock():
            db_records = (
                self.sync_db.list_daily_advisories(self._org_id(), date_str)
                if self.sync_db is not None
                else {}
            )
            for category, path, informational in workbooks:
                if not path.exists():
                    continue
                self._maybe_close(path)
                records = self.exporter.read_all(path)
                for r in records:
                    adv_id = r.get("advisory_id")
                    if adv_id in db_records:
                        self._overlay_db_record(r, db_records[adv_id])
                modified = False
                for r in records:
                    patch = update_map.get(str(r.get("advisory_id") or "")) or update_map.get(str(r.get("article_id") or ""))
                    if not patch:
                        continue
                    before = dict(r)
                    expected_ver = patch.get("version")
                    patch = validate_advisory_patch(patch)
                    if "review_decision" in patch and patch["review_decision"] is not None:
                        r["review_decision"] = normalize_decision(patch["review_decision"])
                    if "duplicate_check" in patch and patch["duplicate_check"] is not None:
                        choice = str(patch["duplicate_check"]).strip()
                        if choice in ("", "Same Event", "Keep Separate"):
                            r["duplicate_check"] = choice
                    if "advisory_type" in patch and patch["advisory_type"]:
                        r["advisory_type"] = normalize_advisory_type(patch["advisory_type"], r.get("advisory_type") or "Patching")
                    if "severity" in patch and patch["severity"]:
                        r["severity"] = str(patch["severity"]).strip().upper()
                    if "advisory_heading" in patch and patch["advisory_heading"] is not None:
                        heading = str(patch["advisory_heading"]).strip()
                        if heading:
                            r["advisory_heading"] = heading
                            r["title"] = heading
                    if "recommendation" in patch and patch["recommendation"] is not None:
                        r["recommendation"] = str(patch["recommendation"])
                    if "impact_summary" in patch and patch["impact_summary"] is not None:
                        r["impact_summary"] = str(patch["impact_summary"])
                    for extra_field in ("attack_scenarios", "report_summary", "affected_products", "affected_versions", "cve_details", "cvss_score", "link", "published_date"):
                        if extra_field in patch and patch[extra_field] is not None:
                            r[extra_field] = patch[extra_field]
                    if "recipient_teams" in patch and patch["recipient_teams"] is not None:
                        r["recipient_teams"] = list(patch["recipient_teams"])
                        r["team_routing_edited"] = True
                        r["team_routing_content_hash"] = r.get("content_hash") or compute_content_hash(r)
                    if "email_content" in patch and patch["email_content"] is not None:
                        r["email_content"] = dict(patch["email_content"])
                        r["team_routing_edited"] = True
                        r["team_routing_content_hash"] = r.get("content_hash") or compute_content_hash(r)
                    if self.sync_db is not None and r.get("advisory_id"):
                        r["version"] = self.sync_db.update_advisory_optimistic(
                            self._org_id(),
                            date_str,
                            r["advisory_id"],
                            r,
                            expected_version=int(expected_ver) if expected_ver is not None else None,
                            actor=actor,
                        )
                    r["updated_by"] = actor
                    r["updated_at"] = datetime.now().isoformat(timespec="seconds")
                    try:
                        self.continuous_learner.learn_from_edit(before, r, actor=actor)
                    except Exception as exc:
                        logger.debug("Continuous learner update skipped: %s", exc)
                    modified = True
                    updated_count += 1
                if modified:
                    saved = self.exporter.export_daily(
                        records, path, informational_only=informational, preserve_existing=False, enrich=False,
                        preserve_report_tabs=True,
                    )
                    saved_paths.append(str(saved))

        return {
            "updated": updated_count,
            "workbooks_saved": saved_paths,
            "save_warnings": list(self.exporter.save_warnings),
        }

    def save_review_updates(self, date_str: str, updates: Sequence[Dict], actor: str = "analyst") -> Dict:
        """Alias for ``update_daily_records`` with structured validation and optimistic locking."""
        return self.update_daily_records(date_str, updates, actor=actor)

    def approve_advisory(
        self, date_str: str, advisory_id: str, username: str = "analyst", expected_version: Optional[int] = None
    ) -> Dict:
        """Approve a single advisory tied to its current source set and persist atomically."""
        day = self._parse_date_str(date_str)
        workbooks = [(c, self.category_path(c, day), False) for c in CATEGORIES] + [
            ("informational", self.informational_path(day), True)
        ]
        target_id = str(advisory_id or "").strip()
        with self._org_write_lock():
            db_records = (
                self.sync_db.list_daily_advisories(self._org_id(), date_str)
                if self.sync_db is not None
                else {}
            )
            for category, path, informational in workbooks:
                if not path.exists():
                    continue
                self._maybe_close(path)
                records = self.exporter.read_all(path)
                for r in records:
                    adv_id = r.get("advisory_id")
                    if adv_id in db_records:
                        self._overlay_db_record(r, db_records[adv_id])
                for r in records:
                    if target_id in (str(r.get("advisory_id") or ""), str(r.get("article_id") or "")):
                        approve_advisory_record(r, username=username)
                        if self.sync_db is not None and r.get("advisory_id"):
                            r["version"] = self.sync_db.update_advisory_optimistic(
                                self._org_id(),
                                date_str,
                                r["advisory_id"],
                                r,
                                expected_version=int(expected_version) if expected_version is not None else None,
                                actor=username,
                            )
                        r["updated_by"] = username
                        r["updated_at"] = datetime.now().isoformat(timespec="seconds")
                        self.exporter.export_daily(
                            records, path, informational_only=informational, preserve_existing=False, enrich=False,
                            preserve_report_tabs=True,
                        )
                        return self._serialize_review_record(r, category, path, date_str)
        raise KeyError("Advisory not found for %s: %s" % (date_str, advisory_id))

    def list_reports_for_date(self, date_str: str) -> Dict:
        """List generated daily Excel workbooks, Word .docx reports, and Master archives."""
        day = self._parse_date_str(date_str)
        day_dir = self.day_dir(day)
        daily_excels = []
        for cat in CATEGORIES:
            p = self.category_path(cat, day)
            if p.exists():
                daily_excels.append({"category": cat, "name": p.name, "path": str(p), "size_bytes": p.stat().st_size})
        info_p = self.informational_path(day)
        if info_p.exists():
            daily_excels.append({"category": "informational", "name": info_p.name, "path": str(info_p), "size_bytes": info_p.stat().st_size})
        pub_p = self.published_daily_path(day)
        if pub_p.exists():
            daily_excels.append({"category": "published", "name": pub_p.name, "path": str(pub_p), "size_bytes": pub_p.stat().st_size})

        word_dir = day_dir / "Detailed Advisory Reports"
        word_reports = []
        if word_dir.exists():
            for wp in sorted(word_dir.glob("*.docx")):
                word_reports.append({"name": wp.name, "path": str(wp), "size_bytes": wp.stat().st_size})

        pdf_dir = day_dir / "Advisory PDFs"
        pdf_reports = []
        if pdf_dir.exists():
            for pp in sorted(pdf_dir.glob("*.pdf")):
                pdf_reports.append({"name": pp.name, "path": str(pp), "size_bytes": pp.stat().st_size})

        masters = []
        for cat in (None,) + CATEGORIES:
            mp = self.master_path(cat)
            if mp.exists():
                masters.append({
                    "category": cat or "combined",
                    "name": mp.name,
                    "path": str(mp),
                    "size_bytes": mp.stat().st_size,
                })
        mp_pub = self.master_published_path()
        if mp_pub.exists():
            masters.append({
                "category": "published",
                "name": mp_pub.name,
                "path": str(mp_pub),
                "size_bytes": mp_pub.stat().st_size,
            })

        return {
            "date": date_str,
            "day_dir": str(day_dir),
            "word_dir": str(word_dir),
            "pdf_dir": str(pdf_dir),
            "daily_workbooks": daily_excels,
            "word_reports": word_reports,
            "pdf_reports": pdf_reports,
            "masters": masters,
        }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _setup_logging(log_dir: Path) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    fh = logging.FileHandler(log_dir / ("pipeline_%s.log" % datetime.now().strftime("%Y-%m-%d")), encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    root.handlers = [fh, sh]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Infrastructure Security Advisory & Vulnerability Automated Surveillance")
    parser.add_argument("--org", default="vil", help="Organization ID (default: vil)")
    parser.add_argument("--hours", type=int, default=None, help="Rolling scan window in hours back from now (default 24)")
    parser.add_argument("--now", action="store_true", help="Scan the last 24 hours ending at the current time (default behavior)")
    parser.add_argument("--midnight", action="store_true", help="End window at today 00:00 local midnight instead of the current moment")
    parser.add_argument("--force", action="store_true", help="Reprocess cached articles and rebuild today's daily outputs")
    parser.add_argument("--profile", action="store_true", help="Write per-stage timings to logs/profile.json")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Verify runtime, input files, DB, and provider connectivity (redacts secrets)")
    group.add_argument("--dry-run-merges", action="store_true", help="Print dedup decisions without writing anything")
    group.add_argument("--process-reviewed", action="store_true", help="Generate report tabs/Word/PDF reports and update Master archives")
    group.add_argument("--refresh-reports", action="store_true", help="Re-enrich existing daily & master workbooks (no Inoreader)")
    parser.add_argument("--config", default="config.json", help="Config file name relative to organization workspace")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    from .org_manager import (
        DEFAULT_ORG_ID,
        bootstrap_org_workspace,
        get_org_dir,
        migrate_default_workspace_to_vil,
        validate_org_id,
    )

    configure_tls()
    args = build_arg_parser().parse_args(argv)
    org_id = validate_org_id(args.org)
    if org_id == DEFAULT_ORG_ID:
        migrate_default_workspace_to_vil()
    org_dir = get_org_dir(org_id)
    bootstrap_org_workspace(org_id, org_dir)
    config = Config(args.config, workspace_dir=org_dir, org_id=org_id)
    if args.check:
        report = run_check(config, check_network=True)
        print(json.dumps(report, indent=2, default=str))
        return 0 if report.get("ok") else 1
    _setup_logging(config.resolve_path("paths", "log_dir"))
    try:
        pipeline = AdvisoryPipeline(config)
        if args.process_reviewed:
            result = pipeline.process_reviewed(profile=args.profile)
        elif args.refresh_reports:
            result = pipeline.refresh_reports()
        else:
            result = pipeline.run_daily(
                hours=args.hours,
                force=args.force,
                dry_run_merges=args.dry_run_merges,
                end_at_now=(False if args.midnight else True),
                profile=args.profile,
            )
        print(json.dumps(result, indent=2, default=str))
        return 0
    except Exception as exc:
        logger.exception("Pipeline failed: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
