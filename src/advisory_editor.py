"""Structured advisory editor validation and source-set-tied approval tracking."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from .advisory_deduplicator import SELECTED_DECISION, ensure_source_references, record_members
from .ai_evaluator import VALID_SEVERITIES, normalize_advisory_type
from .net import validate_safe_url
from .text_utils import CVE_RE, split_links

ALLOWED_DECISIONS = ("Pending", "Selected", "Rejected", "Previously Reported")


def compute_source_set_hash(record: Dict) -> str:
    """Compute a deterministic hash over the cluster's current source members and links."""
    members = sorted(set(str(m).strip() for m in record_members(record) if str(m).strip()))
    refs = ensure_source_references(record)
    ref_keys = sorted(
        "%s|%s" % (str(r.get("article_id") or "").strip(), str(r.get("link") or "").strip())
        for r in refs if isinstance(r, dict)
    )
    payload = json.dumps({"members": members, "refs": ref_keys}, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def is_approval_valid(record: Dict) -> bool:
    """Return True iff the advisory has an approval matching its current source set."""
    approved_hash = str(record.get("approved_source_hash") or "").strip()
    if not approved_hash:
        return False
    return approved_hash == compute_source_set_hash(record)


def approve_advisory_record(record: Dict, username: str = "analyst") -> Dict:
    """Mark an advisory approved against its current source set."""
    record["approved_source_hash"] = compute_source_set_hash(record)
    record["approved_by"] = str(username or "analyst")
    record["approved_at"] = datetime.now().isoformat(timespec="seconds")
    record["review_decision"] = SELECTED_DECISION
    return record


def validate_advisory_patch(patch: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize structured editor edits before persisting."""
    errors: List[str] = []
    cleaned = dict(patch or {})

    if "severity" in cleaned and cleaned["severity"] not in (None, ""):
        sev = str(cleaned["severity"]).strip().upper()
        if sev not in VALID_SEVERITIES and sev != "UNASSESSED":
            errors.append("Invalid severity '%s'" % sev)
        else:
            cleaned["severity"] = sev

    if "advisory_type" in cleaned and cleaned["advisory_type"] not in (None, ""):
        raw_type = str(cleaned["advisory_type"]).strip()
        norm_type = normalize_advisory_type(raw_type, "")
        if not norm_type:
            errors.append("Invalid advisory_type '%s'" % raw_type)
        else:
            cleaned["advisory_type"] = norm_type

    if "cvss_score" in cleaned and cleaned["cvss_score"] not in (None, ""):
        raw_score = str(cleaned["cvss_score"]).replace("(Base)", "").strip()
        try:
            score = float(raw_score)
            if not (0.0 <= score <= 10.0):
                errors.append("CVSS score must be between 0.0 and 10.0")
        except ValueError:
            errors.append("CVSS score must be numeric")

    if "cve_details" in cleaned and cleaned["cve_details"] not in (None, ""):
        tokens = [t.strip() for t in re.split(r"[,;\n]+", str(cleaned["cve_details"])) if t.strip()]
        bad_cves = [t for t in tokens if not CVE_RE.fullmatch(t)]
        if bad_cves:
            errors.append("Invalid CVE ID(s): %s" % ", ".join(bad_cves))
        else:
            cleaned["cve_details"] = ", ".join("CVE-%s-%s" % CVE_RE.fullmatch(t).groups() for t in tokens)

    if "link" in cleaned and cleaned["link"] not in (None, ""):
        bad_urls = []
        for u in split_links(cleaned["link"]):
            ok, reason = validate_safe_url(u, allow_private=True)
            if not ok:
                bad_urls.append("%s (%s)" % (u, reason))
        if bad_urls:
            errors.append("Invalid reference URL(s): %s" % "; ".join(bad_urls))

    if "published_date" in cleaned and cleaned["published_date"] not in (None, ""):
        val = str(cleaned["published_date"]).strip()
        parsed = False
        for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                datetime.strptime(val, fmt)
                parsed = True
                break
            except ValueError:
                continue
        if not parsed:
            errors.append("Invalid published_date '%s' (expected YYYY-MM-DD or YYYY-MM-DD HH:MM)" % val)

    if errors:
        raise ValueError("; ".join(errors))
    return cleaned
