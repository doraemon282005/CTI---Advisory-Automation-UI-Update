"""Builds structurally compatible stand-in templates and starter mapping workbooks so
the pipeline, workspace manager, and tests run cleanly when proprietary templates are absent.

Real templates always take precedence: stand-ins carry a ``standin-template`` property
marker and can be replaced via the UI or by dropping files into the workspace root.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

NAVY = "1B365D"
LIGHT = "EAF0F8"

ACTIONABLE_LAYOUT = {
    3: "Summary", 4: "Classification", 5: "§Attack Profile", 6: "Attack Vector", 7: "§Risk", 8: "Severity",
    9: "§Technical Analysis", 10: "Details", 11: "§Narrative", 12: "Summary", 13: "§Detection", 14: "Toolkit",
    15: "§Exposure", 16: "Affected Products", 17: "§Indicators", 18: "Indicator Notes", 19: "IOCs",
    20: "Recommendation", 21: "Links",
}
INFORMATION_LAYOUT = {
    3: "Summary", 4: "Classification", 5: "§Context", 6: "Toolkit", 7: "Severity",
    8: "Affected Products / Details", 9: "Recommendation", 10: "Links",
}

DEFAULT_TELECOM_OPERATORS = [
    ("P1", "Vodafone"),
    ("P1", "Vodafone Idea"),
    ("P1", "Etisalat"),
    ("P1", "e&"),
    ("P1", "du"),
    ("P2", "AT&T"),
    ("P2", "Verizon"),
    ("P2", "T-Mobile"),
    ("P2", "BT"),
    ("P2", "Telefonica"),
    ("P2", "Orange"),
    ("P2", "Deutsche Telekom"),
    ("P2", "Bharti Airtel"),
    ("P2", "Reliance Jio"),
    ("P3", "Singtel"),
    ("P3", "STC"),
]

DEFAULT_VENDORS = [
    "Cisco",
    "F5",
    "Juniper",
    "Palo Alto Networks",
    "Fortinet",
    "VMware",
    "Broadcom",
    "Microsoft",
    "Oracle",
    "Red Hat",
    "Ericsson",
    "Nokia",
    "Huawei",
    "Check Point",
    "Ivanti",
]

TEAM_MAPPING_HEADERS = [
    "Team Name",
    "Team Understanding",
    "Advisory Types",
    "Triggers",
    "Keywords",
    "Email Ask",
]

DEFAULT_TEAM_MAPPING_ROWS = [
    [
        "Vulnerability Management (VA)",
        "Tracks CVEs, CVSS scores, and patch compliance across servers and network assets.",
        "Patching, Actionable",
        "CVE, Critical",
        "patch, upgrade, cvss, cve",
        "Run targeted vulnerability scan for the listed CVEs/products and report exposure counts within 24 hours.",
    ],
    [
        "Network & Telecom Core Security",
        "Manages firewalls, load balancers, routers, and telecom core / signaling infrastructure.",
        "Actionable, Patching",
        "Telecom, Critical",
        "cisco, juniper, f5, fortinet, palo alto, ss7, diameter, sip, bgp, ios xr, junos, big-ip, pan-os",
        "Confirm whether exposed management planes or telecom core appliances are affected and apply vendor fixes or ACL mitigations.",
    ],
    [
        "Identity & Access Management (IAM)",
        "Owns directory services, SSO, MFA, VPN authentication, and credential hygiene.",
        "Actionable, Patching",
        "Credential",
        "credential, password, token, secret, mfa, sso, oauth, ldap, active directory, authentication bypass",
        "Verify whether exposed credentials, tokens, or authentication bypass paths affect corporate or customer identity stores and rotate impacted secrets.",
    ],
    [
        "Third-Party & Vendor Risk",
        "Monitors OEM, supplier, managed-service, and supply-chain security incidents.",
        "Actionable, Patching, Information",
        "Third party, Data leak",
        "supply chain, vendor breach, third-party, supplier, data leak, breach, ransomware",
        "Assess vendor exposure, confirm data-sharing boundaries with the affected OEM/supplier, and initiate vendor assurance follow-up.",
    ],
    [
        "SOC / Threat Hunting",
        "Performs SIEM/EDR sweeps, IOC blocking, and YARA/Sigma rule deployment.",
        "Actionable",
        "IOC, Exploited, Campaign, YARA, IP, Domain, URL",
        "actively exploited, kev, ioc, yara, sigma, malware, ransomware, campaign, threat actor",
        "Ingest and block the defanged IOCs, sweep the last 30 days of telemetry, and deploy provided detection signatures.",
    ],
    [
        "Cyber Defence Center (CDC)",
        "Default fallback triage & coordination team for infrastructure advisories.",
        "Actionable, Patching, Information",
        "",
        "",
        "Review the advisory summary and coordinate with asset owners on applicability and remediation.",
    ],
]


def _style_sheet(ws, layout, title):
    thin = Side(style="thin", color="B7C3D6")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    ws.column_dimensions["A"].width = 26
    ws.column_dimensions["B"].width = 90
    ws.sheet_view.showGridLines = False
    ws["A1"] = title
    ws["A1"].font = Font(bold=True, color="FFFFFF", size=14, name="Arial")
    ws["A1"].fill = PatternFill("solid", fgColor=NAVY)
    ws.merge_cells("A1:B1")
    ws["A2"] = "{Advisory Heading}"
    ws["A2"].font = Font(bold=True, size=12, color=NAVY, name="Arial")
    ws.merge_cells("A2:B2")
    for row, label in layout.items():
        a = ws.cell(row=row, column=1)
        b = ws.cell(row=row, column=2)
        if label.startswith("§"):
            a.value = label[1:]
            a.font = Font(bold=True, color="FFFFFF", name="Arial")
            a.fill = PatternFill("solid", fgColor="3C5A80")
            ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=2)
            continue
        a.value = label
        a.font = Font(bold=True, name="Arial", color=NAVY)
        a.fill = PatternFill("solid", fgColor=LIGHT)
        b.font = Font(name="Arial")
        for c in (a, b):
            c.alignment = Alignment(wrap_text=True, vertical="top")
            c.border = border


def _build_patching_sheet(ws, title: str = "PATCHING ADVISORY") -> None:
    thin = Side(style="thin", color="B7C3D6")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    ws.sheet_view.showGridLines = False
    for col, width in zip("ABCDEF", (24, 22, 12, 14, 14, 30)):
        ws.column_dimensions[col].width = width
    ws["A1"] = title
    ws["A1"].font = Font(bold=True, color="FFFFFF", size=14, name="Arial")
    ws["A1"].fill = PatternFill("solid", fgColor=NAVY)
    ws.merge_cells("A1:F1")
    ws["A2"] = "{Advisory Heading}"
    ws["A2"].font = Font(bold=True, size=12, color=NAVY, name="Arial")
    ws.merge_cells("A2:F2")
    for row, label in {3: "Summary", 4: "Classification", 5: None, 6: "Severity", 7: "Affected Products", 8: "Details"}.items():
        if label is None:
            ws.cell(row=row, column=1, value="Risk Profile").font = Font(bold=True, color="FFFFFF", name="Arial")
            ws.cell(row=row, column=1).fill = PatternFill("solid", fgColor="3C5A80")
            ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=6)
            continue
        ws.cell(row=row, column=1, value=label).font = Font(bold=True, name="Arial", color=NAVY)
        ws.cell(row=row, column=1).fill = PatternFill("solid", fgColor=LIGHT)
        ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=6)
        for c in range(1, 7):
            ws.cell(row=row, column=c).alignment = Alignment(wrap_text=True, vertical="top")
            ws.cell(row=row, column=c).border = border
    ws["A9"] = "CVE Details"
    for col, label in zip("BCDE", ("CVE ID", "CVSS", "AV Type", "Risk Score")):
        cell = ws["%s9" % col]
        cell.value = label
        cell.font = Font(bold=True, color="FFFFFF", name="Arial")
        cell.fill = PatternFill("solid", fgColor=NAVY)
        cell.alignment = Alignment(horizontal="center")
    ws["F9"] = "Notes"
    for r in range(9, 13):
        for c in range(1, 7):
            ws.cell(row=r, column=c).border = border
            if r > 9:
                ws.cell(row=r, column=c).alignment = Alignment(horizontal="center", vertical="top", wrap_text=True)
    ws["A9"].font = Font(bold=True, name="Arial", color=NAVY)
    ws["A9"].fill = PatternFill("solid", fgColor=LIGHT)
    ws["A9"].alignment = Alignment(vertical="center", wrap_text=True)
    ws.merge_cells("A9:A12")
    ws.merge_cells("F9:F12")
    for row, label in ((13, "Recommendation"), (14, "References")):
        ws.cell(row=row, column=1, value=label).font = Font(bold=True, name="Arial", color=NAVY)
        ws.cell(row=row, column=1).fill = PatternFill("solid", fgColor=LIGHT)
        ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=5)
        for c in range(1, 7):
            ws.cell(row=row, column=c).alignment = Alignment(wrap_text=True, vertical="top")
            ws.cell(row=row, column=c).border = border


def build_advisory_formats(path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "Actionable7"
    _style_sheet(ws, ACTIONABLE_LAYOUT, "THREAT ADVISORY — ACTIONABLE")
    for idx in range(1, 7):
        _style_sheet(wb.create_sheet("Actionable%d" % idx), ACTIONABLE_LAYOUT, "THREAT ADVISORY — ACTIONABLE (%d)" % idx)

    _build_patching_sheet(wb.create_sheet("Patching4"), "PATCHING ADVISORY")
    for idx in range(1, 4):
        _build_patching_sheet(wb.create_sheet("Patching%d" % idx), "PATCHING ADVISORY (%d)" % idx)

    _style_sheet(wb.create_sheet("Information1"), INFORMATION_LAYOUT, "INFORMATIONAL ADVISORY")
    wb.properties.keywords = "standin-template"
    wb.save(path)
    return path


def build_detailed_report_template(path) -> Path:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = Document()
    doc.core_properties.keywords = "standin-template"
    styles = doc.styles
    styles["Normal"].font.name = "Arial"
    styles["Normal"].font.size = Pt(10)
    for name, size in (("Title", 20), ("Heading 1", 14), ("Heading 2", 12)):
        styles[name].font.name = "Arial"
        styles[name].font.size = Pt(size)
        styles[name].font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    def shade(cell, color):
        tc_pr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), color)
        tc_pr.append(shd)

    def table(headers, rows=1, cols=None):
        cols = cols or len(headers)
        t = doc.add_table(rows=(1 if headers else 0) + rows, cols=cols)
        t.style = "Table Grid"
        if headers:
            for i, h in enumerate(headers):
                cell = t.rows[0].cells[i]
                cell.text = h
                shade(cell, NAVY)
                for run in cell.paragraphs[0].runs:
                    run.font.bold = True
                    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        return t

    doc.add_paragraph("Threat Intel Advisory: {Heading}", style="Title")
    doc.add_paragraph("Threat actors: {Threat actors}", style="Normal")
    meta = table(None, rows=6, cols=2)
    for i, label in enumerate(("Date", "Classification", "Severity", "Confidence", "Sources", "Prepared by")):
        meta.rows[i].cells[0].text = label
        shade(meta.rows[i].cells[0], LIGHT)
        meta.rows[i].cells[1].text = "VI Threat Intel" if label == "Prepared by" else "{value}"
    scope = table(None, rows=1, cols=1)
    scope.rows[0].cells[0].text = "Scope: {scope}"
    shade(scope.rows[0].cells[0], LIGHT)

    doc.add_paragraph("1. Summary", style="Heading 1")
    bullet = doc.add_paragraph("{summary}", style="List Paragraph")
    if bullet.runs:
        bullet.runs[0].bold = True
    doc.add_paragraph("2. Why this matters to us", style="Heading 1")
    doc.add_paragraph("{text}", style="Normal")
    doc.add_paragraph("3. Indicators of Compromise", style="Heading 1")
    table(["Type", "Value", "Note"])
    doc.add_paragraph("4. Tactics, Techniques and Procedures", style="Heading 1")
    table(["Tactic", "Technique", "Detail"])
    doc.add_paragraph("5. Threat Hunt Direction", style="Heading 1")
    doc.add_paragraph("A. Enterprise hunt", style="Heading 2")
    doc.add_paragraph("{hunt}", style="List Paragraph")
    doc.add_paragraph("B. Technical hunt", style="Heading 2")
    doc.add_paragraph("{hunt}", style="List Paragraph")
    doc.add_paragraph("6. Detection Content", style="Heading 1")
    doc.add_paragraph("YARA", style="Heading 2")
    code = doc.add_paragraph('import "hash"', style="Normal")
    for run in code.runs:
        run.font.name = "Consolas"
        run.font.size = Pt(8)
    p_pr = code._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:fill"), "F2F2F2")
    p_pr.append(shd)
    doc.add_paragraph("Sigma", style="Heading 2")
    doc.add_paragraph("# No relevant info found.", style="Normal")
    doc.add_paragraph("7. Compensating Control Check Required", style="Heading 1")
    doc.add_paragraph("A. Security tooling check", style="Heading 2")
    table(["Technology", "Tool", "Signature Status", "Remarks", "Applicability"])
    doc.add_paragraph("B. Compensating control checks", style="Heading 2")
    table(["#", "Control", "What to verify", "Status"])
    doc.add_paragraph("SecOps instructions", style="Heading 2")
    table(["#", "Control", "Instruction for SecOps"])
    doc.add_paragraph("8. Recommended Actions", style="Heading 1")
    doc.add_paragraph("Immediate (24 to 72 hours)", style="Heading 2")
    doc.add_paragraph("{action}", style="List Paragraph")
    doc.add_paragraph("Short term", style="Heading 2")
    doc.add_paragraph("{action}", style="List Paragraph")
    doc.add_paragraph("9. References", style="Heading 1")

    header = doc.sections[0].header
    hp = header.paragraphs[0] if header.paragraphs else header.add_paragraph()
    hp.text = "THREAT ADVISORY | TLP:AMBER"
    footer = doc.sections[0].footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    footer.text = "VI Threat Intel"
    doc.save(path)
    return path


def build_telecom_list(path, rows: Optional[Sequence[Sequence[str]]] = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "CTI Watchlist"
    ws.append(["Priority", "Company / Operator"])
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF", name="Arial")
        cell.fill = PatternFill("solid", fgColor=NAVY)
    for row in (rows or DEFAULT_TELECOM_OPERATORS):
        ws.append(list(row))
    ws.column_dimensions["A"].width = 14
    ws.column_dimensions["B"].width = 36
    ws.freeze_panes = "A2"
    wb.save(path)
    return path


def build_vendor_list(path, vendors: Optional[Iterable[str]] = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    ws.append(["Vendor"])
    ws["A1"].font = Font(bold=True, color="FFFFFF", name="Arial")
    ws["A1"].fill = PatternFill("solid", fgColor=NAVY)
    for vendor in (vendors or DEFAULT_VENDORS):
        ws.append([vendor])
    ws.column_dimensions["A"].width = 36
    ws.freeze_panes = "A2"
    wb.save(path)
    return path


def build_team_mapping(path, rows: Optional[Sequence[Sequence[str]]] = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    wb = Workbook()
    ws = wb.active
    ws.title = "Team Mapping"
    ws.append(TEAM_MAPPING_HEADERS)
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF", name="Arial")
        cell.fill = PatternFill("solid", fgColor=NAVY)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    for row in (rows or DEFAULT_TEAM_MAPPING_ROWS):
        ws.append(list(row))
    for col, width in zip("ABCDEF", (30, 42, 24, 30, 38, 52)):
        ws.column_dimensions[col].width = width
    for r in range(2, ws.max_row + 1):
        for c in range(1, 7):
            ws.cell(row=r, column=c).alignment = Alignment(wrap_text=True, vertical="top")
    ws.freeze_panes = "A2"
    wb.save(path)
    return path


def ensure_templates(formats_path, docx_path, team_mapping_path=None) -> dict:
    """Create stand-ins only where real templates are missing. Returns which were created."""
    created = {"formats": False, "docx": False, "team_mapping": False}
    if formats_path and not Path(formats_path).exists():
        build_advisory_formats(formats_path)
        created["formats"] = True
    if docx_path and not Path(docx_path).exists():
        build_detailed_report_template(docx_path)
        created["docx"] = True
    if team_mapping_path and not Path(team_mapping_path).exists():
        build_team_mapping(team_mapping_path)
        created["team_mapping"] = True
    return created
