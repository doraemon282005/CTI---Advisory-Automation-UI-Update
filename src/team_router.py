"""Internal team routing & Vi Threat Intel email drafting from Team Mapping.xlsx."""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .inventory_manager import _cell_text, _safe_open_workbook
from .template_builder import build_team_mapping
from .text_utils import IPV4_RE, MD5_RE, SHA256_RE, cve_list, defang, split_links

logger = logging.getLogger(__name__)

FALLBACK_TEAM = "Cyber Defence Center (CDC)"

_COUNT_QUALIFIER_RE = re.compile(r"^(.+?)\s*(>=|>|=)\s*(\d+)$")
_TYPE_QUALIFIER_RE = re.compile(r"^(Actionable|Patching|Information|Informational)\s*:\s*(.+)$", re.IGNORECASE)


def _split_tokens(raw: Any) -> List[str]:
    if not raw:
        return []
    parts = re.split(r"[,;|\n]+", str(raw))
    return [p.strip() for p in parts if p.strip()]


def _norm_type(value: str) -> str:
    low = (value or "").strip().casefold()
    if low in ("info", "information", "informational"):
        return "information"
    if low in ("patch", "patching"):
        return "patching"
    if low in ("action", "actionable"):
        return "actionable"
    return low


def _extract_structured_iocs(record: Dict) -> Dict[str, List[str]]:
    raw = record.get("iocs") or []
    if isinstance(raw, str):
        raw = [x.strip() for x in re.split(r"[\n,;]+", raw) if x.strip()]
    buckets: Dict[str, List[str]] = {"ips": [], "domains": [], "urls": [], "hashes": []}
    for item in raw:
        val = str(item or "").strip()
        if not val:
            continue
        clean = val.replace("hxxp", "http").replace("[.]", ".").replace("[:]", ":")
        if SHA256_RE.fullmatch(clean) or MD5_RE.fullmatch(clean):
            buckets["hashes"].append(clean)
        elif IPV4_RE.fullmatch(clean):
            buckets["ips"].append(clean)
        elif clean.lower().startswith(("http://", "https://")):
            buckets["urls"].append(clean)
        elif re.search(r"[a-z0-9-]+\.[a-z]{2,}$", clean, re.IGNORECASE):
            buckets["domains"].append(clean)
    return buckets


class TeamRouter:
    """Loads Team Mapping.xlsx and resolves recipient teams, reasons, and email drafts."""

    def __init__(self, mapping_path):
        self.mapping_path = Path(mapping_path)
        self.rows: List[Dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not self.mapping_path.exists():
            logger.warning("Team Mapping.xlsx not found at %s — generating starter workbook", self.mapping_path)
            build_team_mapping(self.mapping_path)
        wb = _safe_open_workbook(self.mapping_path)
        try:
            ws = wb["Team Mapping"] if "Team Mapping" in wb.sheetnames else wb.worksheets[0]
            it = ws.iter_rows(values_only=True)
            header = next(it, None) or ()
            col_map = self._map_headers(header)
            for row in it:
                if not row:
                    continue
                name = _cell_text(row[col_map["team_name"]]) if col_map["team_name"] is not None and col_map["team_name"] < len(row) else ""
                if not name:
                    continue
                def _get(key: str) -> str:
                    idx = col_map.get(key)
                    return _cell_text(row[idx]) if idx is not None and idx < len(row) else ""
                self.rows.append({
                    "team_name": name,
                    "team_understanding": _get("team_understanding"),
                    "advisory_types": [_norm_type(t) for t in _split_tokens(_get("advisory_types"))],
                    "triggers": _split_tokens(_get("triggers")),
                    "keywords": _split_tokens(_get("keywords")),
                    "email_ask": _get("email_ask"),
                })
        finally:
            try:
                wb.close()
            except Exception:
                pass

    @staticmethod
    def _map_headers(header: Sequence[Any]) -> Dict[str, Optional[int]]:
        mapping: Dict[str, Optional[int]] = {
            "team_name": None,
            "team_understanding": None,
            "advisory_types": None,
            "triggers": None,
            "keywords": None,
            "email_ask": None,
        }
        for idx, cell in enumerate(header):
            norm = re.sub(r"[^a-z0-9]+", " ", _cell_text(cell).casefold()).strip()
            if not norm:
                continue
            if "team name" in norm or norm == "team":
                mapping["team_name"] = idx
            elif "understanding" in norm or "description" in norm:
                mapping["team_understanding"] = idx
            elif "advisory type" in norm or norm == "types":
                mapping["advisory_types"] = idx
            elif "trigger" in norm:
                mapping["triggers"] = idx
            elif "keyword" in norm:
                mapping["keywords"] = idx
            elif "email ask" in norm or norm == "ask":
                mapping["email_ask"] = idx
        if mapping["team_name"] is None:
            mapping["team_name"] = 0
        return mapping

    # -- trigger & keyword evaluation --------------------------------------
    @staticmethod
    def _corpus(record: Dict) -> str:
        parts = [
            record.get("advisory_heading"),
            record.get("title"),
            record.get("translated_title"),
            record.get("impact_summary"),
            record.get("report_summary"),
            record.get("affected_products"),
            record.get("affected_versions"),
            record.get("matched_app"),
            record.get("matched_app_name"),
            record.get("matched_vendor"),
            record.get("matched_domain"),
            record.get("route"),
            record.get("cve_details"),
            record.get("recommendation"),
            record.get("source_content"),
        ]
        return "\n".join(str(p) for p in parts if p)

    @staticmethod
    def _eval_single_trigger(trigger_expr: str, record: Dict, adv_type_norm: str, corpus: str, iocs: Dict[str, List[str]]) -> Tuple[bool, str]:
        expr = trigger_expr.strip()
        if not expr:
            return False, ""
        m_type = _TYPE_QUALIFIER_RE.match(expr)
        if m_type:
            req_type = _norm_type(m_type.group(1))
            if adv_type_norm != req_type:
                return False, ""
            expr = m_type.group(2).strip()

        min_count = 1
        op = ">="
        m_cnt = _COUNT_QUALIFIER_RE.match(expr)
        if m_cnt:
            expr = m_cnt.group(1).strip()
            op = m_cnt.group(2)
            min_count = int(m_cnt.group(3))

        key = re.sub(r"[\s_-]+", " ", expr.casefold()).strip()
        cves = cve_list(record.get("cve_details"))
        intel = record.get("advisory_intel") or {}
        kev = bool(intel.get("known_exploited") or intel.get("kev") or record.get("active_exploitation"))
        all_iocs_count = sum(len(v) for v in iocs.values())
        sev = str(record.get("severity") or "").upper()
        route = str(record.get("route") or "").casefold()

        def count_ok(val: int) -> bool:
            if op == ">":
                return val > min_count
            if op == "=":
                return val == min_count
            return val >= min_count

        if key in ("cve", "cves"):
            ok = count_ok(len(cves))
            return ok, ("%s (%d)" % (trigger_expr, len(cves)) if ok else "")
        if key == "critical":
            ok = sev == "CRITICAL"
            return ok, ("Critical severity" if ok else "")
        if key in ("ioc", "iocs"):
            ok = count_ok(all_iocs_count)
            return ok, ("%s (%d)" % (trigger_expr, all_iocs_count) if ok else "")
        if key in ("ip", "ips"):
            ok = count_ok(len(iocs["ips"]))
            return ok, ("IP IOC (%d)" % len(iocs["ips"]) if ok else "")
        if key in ("domain", "domains"):
            ok = count_ok(len(iocs["domains"]))
            return ok, ("Domain IOC (%d)" % len(iocs["domains"]) if ok else "")
        if key in ("url", "urls"):
            ok = count_ok(len(iocs["urls"]))
            return ok, ("URL IOC (%d)" % len(iocs["urls"]) if ok else "")
        if key in ("hash", "hashes"):
            ok = count_ok(len(iocs["hashes"]))
            return ok, ("Hash IOC (%d)" % len(iocs["hashes"]) if ok else "")
        if key in ("exploited", "active exploitation", "kev"):
            ok = kev or bool(re.search(r"\b(?:actively exploited|exploited in the wild|cisa kev|known exploited|zero-day)\b", corpus, re.I))
            return ok, ("Active exploitation / KEV" if ok else "")
        if key in ("campaign", "threat actor", "apt"):
            ok = bool(record.get("threat_actors") or record.get("malware_families") or re.search(r"\b(?:campaign|apt\d*|threat actor|ransomware|malware|botnet)\b", corpus, re.I))
            return ok, ("Campaign / Threat activity" if ok else "")
        if key in ("data leak", "breach", "leak"):
            ok = bool(re.search(r"\b(?:data leak|data breach|exfiltrat\w*|dark web|leaked data|stolen data)\b", corpus, re.I))
            return ok, ("Data leak / breach signal" if ok else "")
        if key in ("credential", "credentials", "credential exposure"):
            ok = bool(re.search(r"\b(?:credential|password|token leak|secret exposure|hard-?coded (?:password|credential|key)|api key)\b", corpus, re.I))
            return ok, ("Credential exposure" if ok else "")
        if key in ("telecom", "signaling", "telco"):
            ok = route == "telecom" or bool(re.search(r"\b(?:ss7|diameter|gtp|sigtran|sip trunk|telecom|carrier)\b", corpus, re.I))
            return ok, ("Telecom context" if ok else "")
        if key in ("web app", "webapp", "web"):
            ok = bool(re.search(r"\b(?:web app\w*|web application|portal|api|website|web interface|http server)\b", corpus, re.I))
            return ok, ("Web application context" if ok else "")
        if key in ("third party", "third-party", "vendor", "supply chain"):
            ok = route == "vendor" or bool(re.search(r"\b(?:third[- ]party|vendor|supplier|partner|managed service|supply[- ]chain)\b", corpus, re.I))
            return ok, ("Third-party / vendor context" if ok else "")
        if key == "yara":
            ok = bool(re.search(r"\byara\b|rule\s+\w+\s*\{", corpus, re.I))
            return ok, ("YARA rule available" if ok else "")
        return False, ""

    @staticmethod
    def _match_keyword(keyword: str, corpus: str) -> bool:
        alts = [k.strip() for k in keyword.split("/") if k.strip()] if "/" in keyword else [keyword.strip()]
        for alt in alts:
            if not alt:
                continue
            if " " in alt:
                if alt.casefold() in corpus.casefold():
                    return True
            else:
                if re.search(r"(?<!\w)%s(?!\w)" % re.escape(alt), corpus, re.IGNORECASE):
                    return True
        return False

    # -- email drafting ----------------------------------------------------
    @staticmethod
    def _select_email_template(record: Dict, team_row: Dict, reasons: Sequence[str]) -> str:
        adv_type = _norm_type(record.get("advisory_type") or "Patching")
        joined = " ".join(reasons).casefold()
        if adv_type == "information":
            return "informational"
        if "credential" in joined:
            return "credential-exposure"
        if "data leak" in joined or "third-party" in joined or "vendor" in joined and "breach" in str(record.get("impact_summary") or "").casefold():
            return "vendor-breach"
        if "cve" in joined or adv_type == "patching":
            return "va-scan"
        return "compensatory-control"

    def _draft_email(self, record: Dict, team_row: Dict, reasons: Sequence[str], iocs: Dict[str, List[str]]) -> Dict[str, str]:
        template_kind = self._select_email_template(record, team_row, reasons)
        sev = str(record.get("severity") or "UNASSESSED").upper()
        heading = str(record.get("advisory_heading") or record.get("title") or "Security Advisory")
        cves_found = cve_list(record.get("cve_details"))
        cves_line = ("CVE Details: %s | " % ", ".join(cves_found)) if cves_found else ""
        cvss = str(record.get("cvss_score") or "N/A")
        component = str(record.get("matched_app") or record.get("affected_products") or "See summary")
        versions = str(record.get("affected_versions") or "Not specified by source")
        impact_txt = str(record.get("impact_summary") or record.get("report_summary") or "").strip()
        scenario_txt = str(record.get("attack_scenarios") or "").strip()
        reco = str(record.get("recommendation") or "").strip()
        ask = team_row.get("email_ask") or "Please review applicability and advise on remediation status."
        intel = record.get("advisory_intel") or {}
        kev_flag = "Yes (CISA KEV / Active Exploitation)" if (intel.get("known_exploited") or intel.get("kev")) else "Not reported in CISA KEV"
        links = split_links(record.get("link"))

        flat_iocs = [defang(x) for k in ("ips", "domains", "urls", "hashes") for x in iocs.get(k, [])]
        ioc_block = ("\nIndicators of Compromise (defanged):\n" + "\n".join("- " + x for x in flat_iocs[:15])) if flat_iocs else ""
        ref_block = ("\nReferences:\n" + "\n".join("- " + u for u in links[:8])) if links else ""

        subject = "[%s][%s] %s" % (sev, record.get("advisory_type") or "Advisory", heading)
        scenario_block = ("\nAttack Scenarios:\n%s\n" % scenario_txt) if scenario_txt else ""
        body = (
            "Hello %s Team,\n\n"
            "Threat Impact:\n%s\n"
            "%s\n"
            "Why your team is included: %s\n"
            "Template profile: %s\n"
            "Affected Application / Product / Vendor: %s (Affected Versions: %s)\n"
            "%sSeverity: %s (CVSS %s)\n"
            "Exploitation / KEV Status: %s\n\n"
            "Required Action:\n%s\n"
            "%s"
            "%s\n"
            "%s\n\n"
            "Regards,\n"
            "Vi Threat Intel"
        ) % (
            team_row["team_name"],
            impact_txt or heading,
            scenario_block,
            "; ".join(reasons) or "Advisory type match",
            template_kind,
            component,
            versions,
            cves_line,
            sev,
            cvss,
            kev_flag,
            ask,
            ("\nRecommendations:\n%s" % reco) if reco else "",
            ioc_block,
            ref_block,
        )
        return {"team": team_row["team_name"], "template": template_kind, "subject": subject, "body": body.strip()}

    # -- public API --------------------------------------------------------
    def route_record(self, record: Dict, content_hash: str = "") -> Dict:
        """Compute recipient_teams, recipient_team_reasons, and email_content.

        Preserves existing reviewer edits when ``team_routing_edited`` is True and
        ``team_routing_content_hash`` matches ``content_hash``.
        """
        if (
            record.get("team_routing_edited")
            and content_hash
            and record.get("team_routing_content_hash") == content_hash
            and record.get("recipient_teams")
        ):
            return record

        adv_type_norm = _norm_type(record.get("advisory_type") or "Patching")
        corpus = self._corpus(record)
        iocs = _extract_structured_iocs(record)

        matched_teams: List[str] = []
        reasons_map: Dict[str, List[str]] = {}
        emails: Dict[str, Dict[str, str]] = {}

        for row in self.rows:
            team = row["team_name"]
            if team in matched_teams:
                continue
            allowed_types = row["advisory_types"]
            if allowed_types and adv_type_norm not in allowed_types:
                continue

            hit_reasons: List[str] = []
            for trig in row["triggers"]:
                ok, reason = self._eval_single_trigger(trig, record, adv_type_norm, corpus, iocs)
                if ok:
                    hit_reasons.append(reason)
            for kw in row["keywords"]:
                if self._match_keyword(kw, corpus):
                    hit_reasons.append("Keyword: %s" % kw)

            if not row["triggers"] and not row["keywords"]:
                if team == FALLBACK_TEAM:
                    # Fallback CDC only applies if nothing else matched (checked after loop)
                    continue
                hit_reasons.append("Advisory type: %s" % (record.get("advisory_type") or "Patching"))

            if hit_reasons:
                matched_teams.append(team)
                reasons_map[team] = hit_reasons
                emails[team] = self._draft_email(record, row, hit_reasons, iocs)

        if not matched_teams:
            fallback_row = next((r for r in self.rows if r["team_name"] == FALLBACK_TEAM), None) or {
                "team_name": FALLBACK_TEAM,
                "email_ask": "Review advisory applicability and coordinate remediation with asset owners.",
            }
            matched_teams = [fallback_row["team_name"]]
            reasons_map[fallback_row["team_name"]] = ["Default fallback team (no specific rule matched)"]
            emails[fallback_row["team_name"]] = self._draft_email(record, fallback_row, reasons_map[fallback_row["team_name"]], iocs)

        record["recipient_teams"] = matched_teams
        record["recipient_team_reasons"] = reasons_map
        record["email_content"] = emails
        if content_hash:
            record["team_routing_content_hash"] = content_hash
        return record
