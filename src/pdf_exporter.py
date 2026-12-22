"""PDF advisory report exporter using ReportLab, placed in Advisory PDFs/."""
from __future__ import annotations

import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from .ai_evaluator import parse_score
from .report_content import PREPARED_BY, build_report_content, safe_filename

logger = logging.getLogger(__name__)


class PDFExporter:
    """Generates branded PDF advisory reports for Selected non-LOW advisories."""

    def __init__(self, tlp: str = "TLP:AMBER"):
        self.tlp = tlp

    def generate(self, record: Dict, output_directory) -> Path:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        content = build_report_content(record)
        heading = str(record.get("advisory_heading") or record.get("title") or "Security Advisory")
        out_dir = Path(output_directory)
        out_dir.mkdir(parents=True, exist_ok=True)
        stable = str(record.get("advisory_id") or record.get("article_id") or "ADV")
        filename = "%s_%s.pdf" % (safe_filename(heading), re.sub(r"[^A-Za-z0-9]", "", stable)[-12:])
        path = out_dir / filename

        doc = SimpleDocTemplate(
            str(path),
            pagesize=A4,
            leftMargin=16 * mm,
            rightMargin=16 * mm,
            topMargin=16 * mm,
            bottomMargin=16 * mm,
            title="Threat Intel Advisory: %s" % heading,
            author=PREPARED_BY,
        )
        styles = getSampleStyleSheet()
        navy = colors.HexColor("#1B365D")
        light = colors.HexColor("#EAF0F8")
        title_style = ParagraphStyle("CTITitle", parent=styles["Title"], textColor=navy, fontSize=16, leading=20, alignment=0)
        h_style = ParagraphStyle("CTIH1", parent=styles["Heading2"], textColor=navy, fontSize=12, leading=15, spaceBefore=10, spaceAfter=4)
        body_style = ParagraphStyle("CTIBody", parent=styles["Normal"], fontSize=9.5, leading=13)

        def esc(val: str) -> str:
            return (
                str(val or "")
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
            )

        story: List = []
        story.append(Paragraph(esc("THREAT ADVISORY | %s" % self.tlp), ParagraphStyle("TLP", parent=styles["Normal"], textColor=colors.HexColor("#7F2704"), fontSize=8.5, leading=11)))
        story.append(Spacer(1, 4))
        story.append(Paragraph(esc("Threat Intel Advisory: %s" % heading), title_style))
        story.append(Spacer(1, 6))

        score = parse_score(record.get("cvss_score"))
        sev = str(record.get("severity") or "UNASSESSED")
        if score is not None:
            sev += " (CVSS %.1f)" % score
        meta_rows = [
            ["Date", esc(datetime.now().strftime("%Y-%m-%d"))],
            ["Classification", esc(self.tlp)],
            ["Severity", esc(sev)],
            ["Advisory Type", esc(record.get("advisory_type") or "Patching")],
            ["Sources", esc(record.get("source_name") or "")],
            ["Prepared by", esc(PREPARED_BY)],
        ]
        meta_table = Table(meta_rows, colWidths=[38 * mm, 138 * mm])
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), light),
            ("TEXTCOLOR", (0, 0), (0, -1), navy),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#B7C3D6")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 8))

        story.append(Paragraph("1. Summary", h_style))
        for pt in content["summary_points"]:
            story.append(Paragraph("&#8226; " + esc(pt), body_style))

        sub_style = ParagraphStyle("CTIH2", parent=styles["Heading3"], textColor=navy, fontSize=10.5, leading=13, spaceBefore=6, spaceAfter=3)

        story.append(Paragraph("2. Threat Details", h_style))
        story.append(Paragraph(esc(content["why_it_matters"]), body_style))

        story.append(Paragraph("Impact", sub_style))
        for pt in content.get("impact_details") or ["No relevant info found."]:
            story.append(Paragraph("&#8226; " + esc(pt), body_style))

        story.append(Paragraph("Attack Scenarios", sub_style))
        for pt in content.get("attack_scenarios") or ["No relevant info found."]:
            story.append(Paragraph("&#8226; " + esc(pt), body_style))

        if content.get("affected_entries") or content["products"] or content["versions"]:
            story.append(Paragraph("Affected Applications & Versions", sub_style))
            entries = content.get("affected_entries") or []
            for entry in entries:
                story.append(Paragraph("&#8226; " + esc(entry), body_style))
            if not entries:
                if content["products"]:
                    story.append(Paragraph(esc("Affected products: %s" % "; ".join(content["products"])), body_style))
                if content["versions"]:
                    story.append(Paragraph(esc("Affected versions: %s" % "; ".join(content["versions"])), body_style))

        if content["cves"]:
            story.append(Paragraph("CVE Details", sub_style))
            cve_rows = content.get("cve_details_rows") or []
            if cve_rows:
                cve_tbl_data = [["CVE ID", "CVSS / Vector", "EPSS", "KEV", "Details"]]
                for row in cve_rows:
                    detail_txt = row.get("description") or ""
                    if row.get("affected_versions"):
                        detail_txt = ("Versions: %s. " % row["affected_versions"]) + detail_txt
                    cve_tbl_data.append([
                        esc(row["cve"]),
                        esc(row["cvss"]),
                        esc(row["epss"]),
                        esc(row["kev"]),
                        esc(detail_txt or "Reported in source."),
                    ])
                cve_tbl = Table(cve_tbl_data, colWidths=[28 * mm, 42 * mm, 24 * mm, 24 * mm, 58 * mm], repeatRows=1)
                cve_tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#B7C3D6")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]))
                story.append(cve_tbl)
            else:
                story.append(Paragraph(esc("CVEs: %s" % ", ".join(content["cves"])), body_style))

        story.append(Paragraph("3. Indicators of Compromise", h_style))
        if content["iocs"]:
            ioc_data = [["Type", "Value", "Context"]] + [[esc(i["type"]), esc(i["value"]), esc(i["context"])] for i in content["iocs"][:30]]
            ioc_tbl = Table(ioc_data, colWidths=[28 * mm, 96 * mm, 52 * mm], repeatRows=1)
            ioc_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#B7C3D6")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story.append(ioc_tbl)
        else:
            story.append(Paragraph("No relevant info found.", body_style))

        story.append(Paragraph("4. Recommended Actions", h_style))
        clean_actions = [re.sub(r"^\s*(?:\d+[.)]\s*|[-*\u2022]\s*)", "", str(a)).strip() for a in content["immediate_actions"] if str(a).strip()]
        if not clean_actions or clean_actions == ["No relevant info found."]:
            story.append(Paragraph("No relevant info found.", body_style))
        else:
            for idx, act in enumerate(clean_actions, start=1):
                story.append(Paragraph("%d. %s" % (idx, esc(act)), body_style))

        teams = record.get("recipient_teams") or []
        if teams:
            story.append(Paragraph("5. Distribution", h_style))
            story.append(Paragraph(esc("Recipient Teams: %s" % ", ".join(teams)), body_style))

        story.append(Paragraph("6. References", h_style))
        for url in content["references"][:15]:
            story.append(Paragraph("&#8226; " + esc(url), body_style))

        doc.build(story)
        return path
