"""Detailed Word advisory report built by cloning XML prototypes from the branded template."""
from __future__ import annotations

import copy
import io
import logging
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Sequence

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

from .ai_evaluator import parse_score
from .report_content import (
    PREPARED_BY,
    build_report_content,
    classify_iocs,
    grounded_values,
    is_digest_record,
    is_source_supported,
    ordered_references,
    safe_filename,
    source_evidence,
    verified_ttp_rows,
)
from .text_utils import cve_list, split_links

logger = logging.getLogger(__name__)

HYPERLINK_COLOR = "0563C1"


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _safe_filename(text: str, limit: int = 60) -> str:
    return safe_filename(text, limit)


class DetailedAdvisoryReportGenerator:
    def __init__(self, template_path, ai_evaluator=None, intel_fetcher=None, tlp: str = "TLP:AMBER"):
        self.template_path = Path(template_path)
        if not self.template_path.exists():
            raise FileNotFoundError("Detailed report template not found: %s" % self.template_path)
        self.ai_evaluator = ai_evaluator
        self.intel_fetcher = intel_fetcher
        self.tlp = tlp
        self._cache_lock = threading.Lock()
        self._template_bytes: bytes | None = None
        self._base_protos: Dict | None = None

    # ------------------------------------------------------------------
    # Template prototypes
    # ------------------------------------------------------------------
    def _ensure_template_cache(self) -> tuple[bytes, Dict]:
        with self._cache_lock:
            if self._template_bytes is not None and self._base_protos is not None:
                return self._template_bytes, self._base_protos
            raw = self.template_path.read_bytes()
            doc = Document(io.BytesIO(raw))
            protos: Dict = {"named_headings": {}}
            for p in doc.paragraphs:
                style = p.style.name if p.style is not None else ""
                text = p.text.strip()
                if text.startswith('import "hash"') and "code" not in protos:
                    protos["code"] = copy.deepcopy(p._p)
                    continue
                if style == "Title" and "title" not in protos:
                    protos["title"] = copy.deepcopy(p._p)
                elif style == "Heading 1":
                    protos.setdefault("heading1", copy.deepcopy(p._p))
                    protos["named_headings"].setdefault(_norm(text), copy.deepcopy(p._p))
                elif style == "Heading 2":
                    protos.setdefault("heading2", copy.deepcopy(p._p))
                    protos["named_headings"].setdefault(_norm(text), copy.deepcopy(p._p))
                elif style == "List Paragraph" and "list" not in protos:
                    protos["list"] = copy.deepcopy(p._p)
                elif style == "Normal" and "normal" not in protos and text:
                    protos["normal"] = copy.deepcopy(p._p)
            protos["tables"] = [copy.deepcopy(t._tbl) for t in doc.tables[:7]]
            if "normal" not in protos:
                p_tmp = doc.add_paragraph("x")._p
                protos["normal"] = copy.deepcopy(p_tmp)
            for key in ("title", "heading1", "heading2", "list", "code"):
                protos.setdefault(key, copy.deepcopy(protos["normal"]))
            self._template_bytes = raw
            self._base_protos = protos
            return raw, protos

    def _load(self):
        raw, base_protos = self._ensure_template_cache()
        doc = Document(io.BytesIO(raw))
        body = doc.element.body
        for child in list(body):
            if child.tag != qn("w:sectPr"):
                body.remove(child)
        protos = {
            "named_headings": {k: copy.deepcopy(v) for k, v in base_protos["named_headings"].items()},
            "tables": [copy.deepcopy(t) for t in base_protos["tables"]],
        }
        for key in ("title", "heading1", "heading2", "list", "code", "normal"):
            protos[key] = copy.deepcopy(base_protos[key])
        return doc, protos

    # ------------------------------------------------------------------
    # XML helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _set_paragraph_text(p, text: str, bold: bool = False, preserve_run_format: bool = False) -> None:
        runs = p.findall(qn("w:r"))
        rpr = None
        if preserve_run_format and runs:
            first_rpr = runs[0].find(qn("w:rPr"))
            rpr = copy.deepcopy(first_rpr) if first_rpr is not None else None
        for child in list(p):
            if child.tag != qn("w:pPr"):
                p.remove(child)
        lines = str(text or "").split("\n")
        run = OxmlElement("w:r")
        if rpr is not None:
            run.append(rpr)
        if bold:
            rp = run.find(qn("w:rPr"))
            if rp is None:
                rp = OxmlElement("w:rPr")
                run.insert(0, rp)
            if rp.find(qn("w:b")) is None:
                rp.append(OxmlElement("w:b"))
        for i, line in enumerate(lines):
            if i:
                run.append(OxmlElement("w:br"))
            t = OxmlElement("w:t")
            t.set(qn("xml:space"), "preserve")
            t.text = line
            run.append(t)
        p.append(run)

    def _append(self, doc, element) -> None:
        body = doc.element.body
        sect = body.find(qn("w:sectPr"))
        if sect is not None:
            sect.addprevious(element)
        else:
            body.append(element)

    def _para(self, doc, protos, kind: str, text: str, bold: bool = False):
        p = copy.deepcopy(protos[kind])
        self._set_paragraph_text(p, text, bold, preserve_run_format=kind == "code")
        self._append(doc, p)
        return p

    def _heading(self, doc, protos, text: str, level: int = 1):
        proto = protos["named_headings"].get(_norm(text))
        if proto is None:
            proto = protos["heading1" if level == 1 else "heading2"]
        p = copy.deepcopy(proto)
        self._set_paragraph_text(p, text)
        self._append(doc, p)

    def _bullets(self, doc, protos, items: Sequence[str]):
        proto = protos["list"]
        p_pr = proto.find(qn("w:pPr"))
        has_numbering = p_pr is not None and p_pr.find(qn("w:numPr")) is not None
        for item in items:
            if not str(item).strip():
                continue
            self._para(doc, protos, "list", str(item) if has_numbering else "\u2022 " + str(item))

    def _numbered_bullets(self, doc, protos, items: Sequence[str]):
        clean = [re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", str(i)).strip() for i in items if str(i).strip()]
        if not clean or clean == ["No relevant info found."]:
            self._para(doc, protos, "normal", "No relevant info found.")
            return
        for idx, item in enumerate(clean, start=1):
            self._para(doc, protos, "list", "%d. %s" % (idx, item))

    @staticmethod
    def _set_cell_text(tc, text: str) -> None:
        paragraphs = tc.findall(qn("w:p"))
        if not paragraphs:
            p = OxmlElement("w:p")
            tc.append(p)
            paragraphs = [p]
        for extra in paragraphs[1:]:
            tc.remove(extra)
        DetailedAdvisoryReportGenerator._set_paragraph_text(paragraphs[0], text)

    @staticmethod
    def _read_template_table_rows(protos, index: int) -> List[List[str]]:
        if index >= len(protos["tables"]):
            return []
        tbl = protos["tables"][index]
        trs = tbl.findall(qn("w:tr"))
        if len(trs) <= 1:
            return []
        rows: List[List[str]] = []
        for tr in trs[1:]:
            vals = ["".join(t.text or "" for t in tc.iter(qn("w:t"))).strip() for tc in tr.findall(qn("w:tc"))]
            if any(v and not (v.startswith("{") and v.endswith("}")) for v in vals):
                rows.append(vals)
        return rows

    def _table(self, doc, protos, index: int, rows: Sequence[Sequence[str]], has_header: bool = True,
               header_labels: Sequence[str] = ()):
        if index >= len(protos["tables"]):
            for row in rows:
                self._para(doc, protos, "list", " — ".join(str(c) for c in row if c))
            return
        tbl = copy.deepcopy(protos["tables"][index])
        trs = tbl.findall(qn("w:tr"))
        header = trs[0] if (has_header and len(trs) >= 1) else None
        template_row = trs[-1] if len(trs) > 1 or not has_header else copy.deepcopy(trs[0])
        for tr in trs:
            if tr is not header:
                tbl.remove(tr)
        if header is not None and header_labels:
            for i, tc in enumerate(header.findall(qn("w:tc"))):
                if i < len(header_labels):
                    self._set_cell_text(tc, header_labels[i])
        for values in rows:
            tr = copy.deepcopy(template_row)
            tcs = tr.findall(qn("w:tc"))
            for i, tc in enumerate(tcs):
                self._set_cell_text(tc, str(values[i]) if i < len(values) else "")
            tbl.append(tr)
        self._append(doc, tbl)

    def _metadata_table(self, doc, protos, values: Dict[str, str]):
        if not protos["tables"]:
            for k, v in values.items():
                self._para(doc, protos, "normal", "%s: %s" % (k, v))
            return
        tbl = copy.deepcopy(protos["tables"][0])
        normalized_values = {_norm(key): value for key, value in values.items()}
        for tr in tbl.findall(qn("w:tr")):
            tcs = tr.findall(qn("w:tc"))
            if len(tcs) < 2:
                continue
            label = _norm("".join(t.text or "" for t in tcs[0].iter(qn("w:t"))))
            self._set_cell_text(tcs[1], normalized_values.get(label, ""))
        self._append(doc, tbl)

    def _scope_box(self, doc, protos, text: str):
        if len(protos["tables"]) < 2:
            self._para(doc, protos, "normal", text)
            return
        tbl = copy.deepcopy(protos["tables"][1])
        tcs = tbl.findall(".//" + qn("w:tc"))
        if tcs:
            self._set_cell_text(tcs[0], text)
            for tc in tcs[1:]:
                self._set_cell_text(tc, "")
        self._append(doc, tbl)

    def _hyperlink(self, doc, protos, url: str):
        p = copy.deepcopy(protos["list"])
        for child in list(p):
            if child.tag != qn("w:pPr"):
                p.remove(child)
        r_id = doc.part.relate_to(url, RT.HYPERLINK, is_external=True)
        link = OxmlElement("w:hyperlink")
        link.set(qn("r:id"), r_id)
        run = OxmlElement("w:r")
        rpr = OxmlElement("w:rPr")
        color = OxmlElement("w:color")
        color.set(qn("w:val"), HYPERLINK_COLOR)
        underline = OxmlElement("w:u")
        underline.set(qn("w:val"), "single")
        rpr.append(color)
        rpr.append(underline)
        run.append(rpr)
        t = OxmlElement("w:t")
        t.set(qn("xml:space"), "preserve")
        t.text = url
        run.append(t)
        link.append(run)
        p.append(link)
        self._append(doc, p)

    def _header_footer(self, doc):
        """Preserve existing template header (logos/TLP) and footer when present; populate only if missing."""
        for section in doc.sections:
            header = section.header
            header_xml = header._element.xml
            has_header_content = bool(
                "w:drawing" in header_xml
                or "w:pict" in header_xml
                or any((p.text or "").strip() for p in header.paragraphs)
            )
            if not has_header_content:
                hp = header.paragraphs[0] if header.paragraphs else header.add_paragraph()
                hp.text = "THREAT ADVISORY | %s" % self.tlp if self.tlp else "THREAT ADVISORY"

            footer = section.footer
            footer_xml = footer._element.xml
            has_page_field = 'w:instr="PAGE"' in footer_xml or "PAGE" in footer_xml
            has_custom_footer = bool(
                "w:drawing" in footer_xml
                or "w:pict" in footer_xml
                or (any((p.text or "").strip() for p in footer.paragraphs) and has_page_field)
            )
            if not has_custom_footer and not has_page_field:
                fp = footer.paragraphs[0] if footer.paragraphs else footer.add_paragraph()
                for child in list(fp._p):
                    if child.tag != qn("w:pPr"):
                        fp._p.remove(child)
                fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
                fp.add_run("Page ")
                fld = OxmlElement("w:fldSimple")
                fld.set(qn("w:instr"), "PAGE")
                r = OxmlElement("w:r")
                t = OxmlElement("w:t")
                t.text = "1"
                r.append(t)
                fld.append(r)
                fp._p.append(fld)

    # ------------------------------------------------------------------
    # Backwards-compatible helpers delegating to report_content
    # ------------------------------------------------------------------
    @staticmethod
    def _classify_iocs(iocs: Sequence[str]) -> List[Dict]:
        return classify_iocs(iocs)

    @staticmethod
    def _source_evidence(record: Dict) -> str:
        return source_evidence(record)

    @staticmethod
    def _is_source_supported(value, evidence: str) -> bool:
        return is_source_supported(value, evidence)

    @classmethod
    def _grounded_values(cls, values, evidence: str) -> List[str]:
        return grounded_values(values, evidence)

    def _build_fallback(self, record: Dict) -> Dict:
        return build_report_content(record)

    @staticmethod
    def _verified_ttp_rows(ttps, evidence: str) -> List[Dict[str, str]]:
        return verified_ttp_rows(ttps, evidence)

    def _merge_ai(self, fallback: Dict, ai: Dict) -> Dict:
        merged = dict(fallback)
        if isinstance(ai, dict) and isinstance(ai.get("ttps"), list):
            merged["ttps"] = ai["ttps"]
        return merged

    @staticmethod
    def _collect_sources(record: Dict) -> List[str]:
        sources: List[str] = []
        for name in str(record.get("source_name") or "").split(","):
            name = name.strip()
            if name and name.casefold() not in {s.casefold() for s in sources}:
                sources.append(name)
        for ref in record.get("source_references") or []:
            if not isinstance(ref, dict):
                continue
            name = str(ref.get("source_name") or "").strip()
            if name and name.casefold() not in {s.casefold() for s in sources}:
                sources.append(name)
        return sources

    # ------------------------------------------------------------------
    # Digest-mode report
    # ------------------------------------------------------------------
    def _render_digest(self, doc, protos, record: Dict, content: Dict, heading: str, sources: Sequence[str], severity: str) -> None:
        self._para(doc, protos, "title", "Threat Intel Digest: %s" % heading)
        self._metadata_table(doc, protos, {
            "Date": datetime.now().strftime("%Y-%m-%d"),
            "Classification": self.tlp,
            "Severity": severity,
            "Confidence": content["confidence"],
            "Sources": "; ".join(sources),
            "Prepared by": PREPARED_BY,
        })
        self._heading(doc, protos, "1. Digest Overview")
        self._bullets(doc, protos, content["summary_points"])
        self._heading(doc, protos, "2. Affected Applications & Details")
        if content.get("affected_entries"):
            self._bullets(doc, protos, content["affected_entries"])
        elif content["products"]:
            self._para(doc, protos, "normal", "Affected products: %s" % "; ".join(content["products"]))
        if content["cves"]:
            self._heading(doc, protos, "CVE Details", 2)
            self._bullets(
                doc, protos,
                [
                    "%s — CVSS: %s | EPSS: %s | KEV: %s%s" % (
                        row["cve"], row["cvss"], row["epss"], row["kev"],
                        (" — %s" % row["description"]) if row.get("description") else "",
                    )
                    for row in content.get("cve_details_rows") or []
                ] or [", ".join(content["cves"])],
            )
        elif not content["products"]:
            self._para(doc, protos, "normal", "See source digest links below for individual items.")
        self._heading(doc, protos, "3. Recommended Actions")
        self._numbered_bullets(doc, protos, content["immediate_actions"])
        self._heading(doc, protos, "4. References")
        for url in content["references"]:
            self._hyperlink(doc, protos, url)

    # ------------------------------------------------------------------
    # Public
    # ------------------------------------------------------------------
    def generate(self, record: Dict, output_directory) -> Path:
        if not record.get("advisory_intel") and self.intel_fetcher is not None:
            try:
                self.intel_fetcher.enrich_record_with_intel(record)
            except Exception as exc:
                logger.warning("Intel enrichment failed: %s", exc)
        content = self._build_fallback(record)
        if self.ai_evaluator is not None and not content.get("is_digest"):
            try:
                ai_content = self.ai_evaluator.generate_detailed_advisory_report(record)
                content = self._merge_ai(content, ai_content)
            except Exception as exc:
                logger.warning("AI detailed report failed: %s", exc)
        evidence = self._source_evidence(record)
        content["ttps"] = self._verified_ttp_rows(content.get("ttps"), evidence)

        doc, protos = self._load()
        heading = record.get("advisory_heading") or record.get("title") or "Security Advisory"
        sources = self._collect_sources(record)
        score = parse_score(record.get("cvss_score"))
        severity = str(record.get("severity") or "UNASSESSED")
        if score is not None:
            severity += " (CVSS %.1f)" % score

        if content.get("is_digest") or is_digest_record(record):
            self._render_digest(doc, protos, record, content, heading, sources, severity)
            self._header_footer(doc)
        else:
            self._para(doc, protos, "title", "Threat Intel Advisory: %s" % heading)
            self._para(doc, protos, "normal", "Threat actors: %s" % content["threat_actors"])
            self._metadata_table(doc, protos, {
                "Date": datetime.now().strftime("%Y-%m-%d"),
                "Classification": self.tlp,
                "Severity": severity,
                "Confidence": content["confidence"],
                "Sources": "; ".join(sources),
                "Prepared by": PREPARED_BY,
            })
            scope_parts = []
            if content["products"]:
                scope_parts.append("Products: %s" % ", ".join(content["products"]))
            if content["versions"]:
                scope_parts.append("Versions: %s" % ", ".join(content["versions"]))
            self._scope_box(doc, protos, ". ".join(scope_parts))

            self._heading(doc, protos, "1. Summary")
            self._bullets(doc, protos, content["summary_points"])
            self._heading(doc, protos, "2. Why this matters to us")
            self._para(doc, protos, "normal", content["why_it_matters"])
            self._heading(doc, protos, "Threat Details — Impact", 2)
            self._bullets(doc, protos, content.get("impact_details") or ["No relevant info found."])
            self._heading(doc, protos, "Threat Details — Attack Scenarios", 2)
            self._bullets(doc, protos, content.get("attack_scenarios") or ["No relevant info found."])
            if content.get("affected_entries"):
                self._heading(doc, protos, "Affected Applications & Versions", 2)
                self._bullets(doc, protos, content["affected_entries"])
            elif content["products"] or content["versions"]:
                self._heading(doc, protos, "Affected Applications & Versions", 2)
                if content["products"]:
                    self._para(doc, protos, "normal", "Affected products: %s" % "; ".join(content["products"]))
                if content["versions"]:
                    self._para(doc, protos, "normal", "Affected versions: %s" % "; ".join(content["versions"]))
            if content["cves"]:
                self._heading(doc, protos, "CVE Details", 2)
                cve_bullets = []
                for row in content.get("cve_details_rows") or []:
                    line = "%s — CVSS: %s | EPSS: %s | KEV: %s" % (row["cve"], row["cvss"], row["epss"], row["kev"])
                    if row.get("affected_versions"):
                        line += " | Affected Versions: %s" % row["affected_versions"]
                    if row.get("description"):
                        line += " — %s" % row["description"]
                    cve_bullets.append(line)
                self._bullets(doc, protos, cve_bullets or [", ".join(content["cves"])])

            self._heading(doc, protos, "3. Indicators of Compromise")
            ioc_rows = [[ioc["type"], ioc["value"], ioc["context"]] for ioc in content["iocs"]]
            self._table(doc, protos, 2, ioc_rows, header_labels=("Type", "Value", "Note"))
            self._para(doc, protos, "normal", "Limitations: %s" % content["ioc_limitations"])

            self._heading(doc, protos, "4. Tactics, Techniques and Procedures")
            ttp_rows = [[row["tactic"], row["technique"], row["observation"]] for row in content["ttps"]]
            self._table(doc, protos, 3, ttp_rows, header_labels=("Tactic", "Technique", "Detail"))
            if not content["ttps"]:
                self._para(doc, protos, "normal", "No relevant info found.")

            self._heading(doc, protos, "5. Threat Hunt Direction")
            self._heading(doc, protos, "A. All organisations: identity and VIP exposure", 2)
            self._bullets(doc, protos, content["hunt_enterprise"])
            self._heading(doc, protos, "B. Telecom, CPaaS, hosting or signaling-adjacent environments", 2)
            self._bullets(doc, protos, content["hunt_technical"])

            self._heading(doc, protos, "6. Detection Content")
            self._para(doc, protos, "normal", content["detection_summary"])
            self._heading(doc, protos, "YARA", 2)
            self._para(doc, protos, "code", content["yara_content"])
            self._heading(doc, protos, "Sigma", 2)
            self._para(doc, protos, "code", content["sigma_content"])

            self._heading(doc, protos, "7. Compensating Control Check Required")
            self._heading(doc, protos, "A. Security tooling check", 2)
            self._para(doc, protos, "normal", content["tooling_notes"])
            template_tool_rows = self._read_template_table_rows(protos, 4)
            tool_rows = template_tool_rows or [["", "No relevant info found.", "", "", ""]]
            self._table(doc, protos, 4, tool_rows,
                        header_labels=("Technology", "Tool", "Signature Status", "Remarks", "Applicability"))
            self._heading(doc, protos, "B. Identity, carrier and process controls", 2)
            self._table(doc, protos, 5, [["", "No relevant info found.", "", ""]],
                        header_labels=("#", "Control", "What to verify", "Status"))
            self._heading(doc, protos, "SecOps instructions", 2)
            self._table(doc, protos, 6, [["", "", "No relevant info found."]],
                        header_labels=("#", "Control", "Instruction for SecOps"))

            self._heading(doc, protos, "8. Recommended Actions")
            self._heading(doc, protos, "Immediate (24 to 72 hours)", 2)
            self._numbered_bullets(doc, protos, content["immediate_actions"])
            self._heading(doc, protos, "Short term", 2)
            self._numbered_bullets(doc, protos, content["short_term_actions"])

            self._heading(doc, protos, "9. References")
            for url in ordered_references(record, content["cves"]):
                self._hyperlink(doc, protos, url)
            self._header_footer(doc)

        out_dir = Path(output_directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        stable = str(record.get("advisory_id") or record.get("article_id") or "ADV")
        filename = "%s_%s.docx" % (_safe_filename(heading), re.sub(r"[^A-Za-z0-9]", "", stable)[-12:])
        path = out_dir / filename
        doc.save(str(path))
        return path
