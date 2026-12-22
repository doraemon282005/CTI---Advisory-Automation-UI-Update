"""Grounded baseline content builder for detailed Word & PDF advisory reports.

Ensures products, versions, CVEs, IOCs, references, and CVSS-based severity are strictly
grounded in source evidence and never overwritten by speculative LLM output.
"""
from __future__ import annotations

import re
from typing import Dict, List, Sequence

from .ai_evaluator import _extract_attack_scenarios, is_newsletter_digest, parse_score
from .text_utils import IPV4_RE, MD5_RE, SHA256_RE, cve_list, defang, split_links, split_sentences

PREPARED_BY = "VI Threat Intel"

_CVSS_VECTOR_ATTACK_MAP = {
    "AV:N": "Network-accessible (remotely exploitable over the network)",
    "AV:A": "Adjacent network access required",
    "AV:L": "Local access required",
    "AV:P": "Physical access required",
    "PR:N": "No authentication / privileges required (unauthenticated)",
    "PR:L": "Low-privilege authenticated user required",
    "PR:H": "High-privilege / administrator access required",
    "UI:N": "No user interaction required",
    "UI:R": "Requires user interaction (e.g., opening a crafted file or link)",
}


def safe_filename(text: str, limit: int = 60) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", text or "Advisory").strip("_")
    return cleaned[:limit].rstrip("_") or "Advisory"


def is_digest_record(record: Dict) -> bool:
    title = str(record.get("advisory_heading") or record.get("title") or "")
    body = str(record.get("source_content") or record.get("content") or record.get("report_summary") or "")
    return is_newsletter_digest(title, body)


def source_evidence(record: Dict) -> str:
    intel = record.get("advisory_intel") or {}
    return str(intel.get("full_evidence_text") or record.get("source_content") or record.get("content") or "")


def is_source_supported(value, evidence: str) -> bool:
    candidate = re.sub(r"\s+", " ", str(value or "")).strip().casefold()
    norm_evidence = re.sub(r"\s+", " ", str(evidence or "")).strip().casefold()
    return bool(candidate and candidate in norm_evidence)


def grounded_values(values, evidence: str) -> List[str]:
    if isinstance(values, str):
        values = re.split(r";|\n", values)
    if not isinstance(values, (list, tuple)):
        return []
    result: List[str] = []
    for value in values:
        candidate = str(value or "").strip()
        if candidate and is_source_supported(candidate, evidence) and candidate not in result:
            result.append(candidate)
    return result


def classify_iocs(iocs: Sequence[str]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for ioc in iocs:
        value = str(ioc).strip()
        if not value:
            continue
        if SHA256_RE.fullmatch(value):
            kind = "SHA-256"
        elif MD5_RE.fullmatch(value):
            kind = "MD5"
        elif IPV4_RE.fullmatch(value):
            kind = "IPv4"
        elif value.lower().startswith(("http", "hxxp")):
            kind = "URL"
        else:
            kind = "Domain / Other"
        out.append({"type": kind, "value": defang(value), "context": "Reported by source(s)"})
    return out


def verified_ttp_rows(ttps, evidence: str) -> List[Dict[str, str]]:
    evidence_text = re.sub(r"\s+", " ", str(evidence or "")).strip().casefold()
    verified: List[Dict[str, str]] = []
    seen_ids = set()
    if not isinstance(ttps, list) or not evidence_text:
        return verified
    for item in ttps:
        if not isinstance(item, dict):
            continue
        tactic = str(item.get("tactic") or "").strip()
        technique = str(item.get("technique") or "").strip()
        observation = str(item.get("observation") or "").strip()
        quote = str(item.get("evidence") or "").strip()
        normalized_quote = re.sub(r"\s+", " ", quote).strip().casefold()
        normalized_tactic = re.sub(r"\s+", " ", tactic).strip().casefold()
        normalized_technique = re.sub(r"\s+", " ", technique).strip().casefold()
        normalized_observation = re.sub(r"\s+", " ", observation).strip().casefold()
        technique_id = re.search(r"\bT\d{4}(?:\.\d{3})?\b", technique, re.IGNORECASE)
        if (
            not technique_id
            or not normalized_tactic
            or not normalized_technique
            or not normalized_observation
            or len(normalized_quote) < 20
            or normalized_quote not in evidence_text
            or normalized_tactic not in normalized_quote
            or normalized_technique not in normalized_quote
            or normalized_observation not in normalized_quote
            or technique_id.group(0).casefold() in seen_ids
        ):
            continue
        seen_ids.add(technique_id.group(0).casefold())
        verified.append({"tactic": tactic, "technique": technique, "observation": observation})
    return verified[:12]


def ordered_references(record: Dict, cves: Sequence[str]) -> List[str]:
    """Place official vendor-advisory links first, followed by source links and NVD links."""
    intel = record.get("advisory_intel") or {}
    links: List[str] = []
    for url in intel.get("official_vendor_links") or []:
        for u in split_links(url):
            if u not in links:
                links.append(u)
    for u in split_links(record.get("link")):
        if u not in links:
            links.append(u)
    for ref in record.get("source_references") or []:
        if isinstance(ref, dict):
            for u in split_links(ref.get("link")):
                if u not in links:
                    links.append(u)
    for cve in list(cves)[:6]:
        nvd_url = "https://nvd.nist.gov/vuln/detail/%s" % cve
        if nvd_url not in links:
            links.append(nvd_url)
    return list(dict.fromkeys(links))


def _build_cve_details_rows(record: Dict, cves: Sequence[str]) -> List[Dict[str, str]]:
    """Return structured per-CVE details strictly from verified NVD/KEV/EPSS/record data."""
    if not cves:
        return []
    intel = record.get("advisory_intel") or {}
    nvd = intel.get("nvd") or {}
    kev = intel.get("kev") or {}
    epss = intel.get("epss") or {}
    metrics = record.get("cve_metrics") or {}
    rows: List[Dict[str, str]] = []
    for cve in cves:
        n_info = nvd.get(cve) or {}
        m_info = metrics.get(cve) or {}
        k_info = kev.get(cve) or {}
        e_info = epss.get(cve) or {}
        score = parse_score(n_info.get("cvss_score") if n_info.get("cvss_score") is not None else m_info.get("score"))
        vector = str(n_info.get("cvss_vector") or m_info.get("vector") or "").strip()
        sev = str(n_info.get("severity") or m_info.get("severity") or "").strip().upper()
        cvss_str = ("%.1f" % score) if score is not None else "Not published"
        if sev:
            cvss_str = "%s (%s)" % (cvss_str, sev)
        if vector:
            cvss_str = "%s · %s" % (cvss_str, vector)
        epss_str = ""
        if e_info.get("epss") is not None:
            epss_str = "%.2f%% (percentile %.1f%%)" % (
                float(e_info["epss"]) * 100.0,
                float(e_info.get("percentile") or 0.0) * 100.0,
            )
        kev_str = "Yes — CISA KEV (Due %s)" % (k_info.get("dueDate") or "N/A") if (k_info or m_info.get("kev")) else "No"
        desc = str(n_info.get("description") or "").strip()
        affected_ver = str(n_info.get("affected_versions") or "").strip()
        rows.append({
            "cve": cve,
            "cvss": cvss_str,
            "epss": epss_str or "N/A",
            "kev": kev_str,
            "affected_versions": affected_ver,
            "description": desc,
        })
    return rows


def build_report_content(record: Dict) -> Dict:
    """Build deterministic, source-grounded baseline fields for Word and PDF reports."""
    intel = record.get("advisory_intel") or {}
    heading = record.get("advisory_heading") or record.get("title") or "Security Advisory"
    evidence = source_evidence(record)
    source_cves = cve_list(evidence)
    cves = [cve for cve in cve_list(record.get("cve_details")) if cve in source_cves]
    if not cves and source_cves:
        cves = source_cves
    products = grounded_values(record.get("affected_products"), evidence)
    versions = grounded_values(record.get("affected_versions"), evidence)
    nvd = intel.get("nvd") or {}
    for cve in cves:
        nvd_ver = str((nvd.get(cve) or {}).get("affected_versions") or "").strip()
        if nvd_ver and nvd_ver not in versions and is_source_supported(nvd_ver, evidence):
            versions.append(nvd_ver)
    iocs = record.get("iocs") or intel.get("iocs") or []
    if isinstance(iocs, str):
        iocs = [ioc for ioc in iocs.splitlines() if ioc.strip()]
    iocs = [ioc for ioc in iocs if is_source_supported(ioc, evidence)]
    ioc_rows = classify_iocs(iocs)
    hashes = [ioc["value"] for ioc in ioc_rows if ioc["type"] in ("SHA-256", "MD5")]

    summary_points: List[str] = []
    candidates = split_sentences(record.get("impact_summary") or "") + split_sentences(record.get("report_summary") or "")
    for candidate in candidates:
        if is_source_supported(candidate, evidence) and candidate not in summary_points:
            summary_points.append(candidate)
    sentences = [s.strip() for s in split_sentences(evidence) if s.strip()]
    if not summary_points:
        for sentence in sentences:
            if re.search(r"\b(CVE-\d{4}-\d+|vulnerab|exploit|security|patch|affected|attack)\b", sentence, re.I):
                summary_points.append(sentence)
            if len(summary_points) >= 5:
                break

    # Separate Threat Details: Impact vs. Attack Scenarios (strictly source-grounded)
    impact_details: List[str] = []
    for candidate in split_sentences(record.get("impact_summary") or ""):
        if is_source_supported(candidate, evidence) and candidate not in impact_details:
            impact_details.append(candidate)
    for sentence in sentences:
        if re.search(r"\b(impact|allow\w*\s+attackers|remote code execution|denial of service|privilege escalation|data|exfiltrat|compromise|disclos)\b", sentence, re.I):
            if sentence not in impact_details:
                impact_details.append(sentence)
        if len(impact_details) >= 5:
            break

    attack_scenarios: List[str] = []
    for candidate in split_sentences(record.get("attack_scenarios") or ""):
        if is_source_supported(candidate, evidence) and candidate not in attack_scenarios:
            attack_scenarios.append(candidate)
    for sentence in _extract_attack_scenarios(evidence, limit=5):
        if sentence not in attack_scenarios:
            attack_scenarios.append(sentence)
    metrics = record.get("cve_metrics") or {}
    for cve in cves[:3]:
        vec = str((nvd.get(cve) or {}).get("cvss_vector") or (metrics.get(cve) or {}).get("vector") or "")
        if vec:
            traits = [desc for tok, desc in _CVSS_VECTOR_ATTACK_MAP.items() if tok in vec]
            if traits:
                line = "%s exploitation profile (%s): %s." % (cve, vec, "; ".join(traits))
                if line not in attack_scenarios:
                    attack_scenarios.append(line)

    # Pair affected applications with their affected versions
    affected_entries: List[str] = []
    ver_str = "; ".join(versions) if versions else "Not specified in source reporting"
    if products:
        for prod in products:
            affected_entries.append("%s — Affected Versions: %s" % (prod, ver_str))
    elif versions:
        affected_entries.append("Affected Versions: %s" % ver_str)

    yara = ""
    if hashes:
        conditions = []
        for value in hashes[:10]:
            function = "sha256" if len(value) == 64 else "md5"
            conditions.append('hash.%s(0, filesize) == "%s"' % (function, value.lower()))
        yara = (
            'import "hash"\n\nrule VI_%s_Hashes\n{\n  meta:\n    description: "%s"\n    author: "%s"\n'
            '  condition:\n    %s\n}'
        ) % (safe_filename(heading, 30), heading.replace('"', "'")[:100], PREPARED_BY, "\n    or ".join(conditions))

    recommendations: List[str] = []
    for sentence in sentences:
        if re.search(r"\b(recommend|patch|update|upgrade|install|apply|mitigat|workaround|disable|remove|restrict|monitor|block)\w*\b", sentence, re.I):
            clean = re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", sentence).strip()
            if clean and clean not in recommendations:
                recommendations.append(clean)
    for raw_line in re.split(r"\n+", str(record.get("recommendation") or "")):
        for candidate in split_sentences(raw_line):
            clean = re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", candidate).strip()
            if clean and is_source_supported(clean, evidence) and clean not in recommendations:
                recommendations.append(clean)

    if products and versions:
        why_it_matters = "The source identifies %s (%s); compare these versions with deployed assets to establish exposure." % (
            ", ".join(products), ", ".join(versions))
    elif products:
        why_it_matters = "The source identifies %s; verify whether it is deployed before assessing exposure." % ", ".join(products)
    else:
        why_it_matters = "The affected product could not be confirmed from source text. Verify the source details before assessing applicability."

    return {
        "is_digest": is_digest_record(record),
        "threat_actors": "Not stated in source reporting.",
        "summary_points": summary_points or ["No relevant info found."],
        "impact_details": impact_details or ["No relevant info found."],
        "attack_scenarios": attack_scenarios or ["No relevant info found."],
        "why_it_matters": why_it_matters,
        "scope_note": ". ".join(
            ([("Products: %s" % ", ".join(products))] if products else [])
            + ([("Versions: %s" % ", ".join(versions))] if versions else [])
        ),
        "products": products,
        "versions": versions,
        "affected_entries": affected_entries,
        "cves": cves,
        "cve_details_rows": _build_cve_details_rows(record, cves),
        "severity": record.get("severity") or "UNASSESSED",
        "confidence": "Not independently assessed",
        "ioc_limitations": "Source-reported indicators should be validated before blocking." if ioc_rows else "No relevant info found.",
        "iocs": ioc_rows,
        "ttps": [],
        "hunt_enterprise": ["No relevant info found."],
        "hunt_technical": ["No relevant info found."],
        "detection_summary": "No relevant info found.",
        "yara_content": yara or "No relevant info found.",
        "sigma_content": "No relevant info found.",
        "tooling_notes": "No relevant info found.",
        "immediate_actions": recommendations[:8] or ["No relevant info found."],
        "short_term_actions": ["No relevant info found."],
        "references": ordered_references(record, cves),
    }
