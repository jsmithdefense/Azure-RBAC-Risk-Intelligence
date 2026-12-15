from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .risk_model import scoring_label
from .scope_utils import extract_scope_display_name


def _severity_color(severity: str) -> str:
    mapping = {
        "Critical": "#B00020",
        "High": "#D35400",
        "Medium": "#B7950B",
        "Low": "#1E8449",
    }
    return mapping.get(severity, "#111111")


def _footer(canvas, doc, timestamp: str) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#666666"))
    canvas.drawString(doc.leftMargin, 0.35 * inch, f"Generated: {timestamp}")
    canvas.drawRightString(letter[0] - doc.rightMargin, 0.35 * inch, f"Page {canvas.getPageNumber()}")
    canvas.restoreState()


# Rule: each string from the report goes into a Paragraph only through _p or
# through escape(). A Paragraph reads its text as markup. Thus a name such as
# <a href="..."> would otherwise make a link, and <img> would stop the export.


def _p(text: str, style: ParagraphStyle) -> Paragraph:
    parts = re.split(r'\*\*(.+?)\*\*', str(text))
    xml = "".join(
        f"<b>{escape(p)}</b>" if i % 2 else escape(p)
        for i, p in enumerate(parts)
    )
    return Paragraph(xml, style)


# The headings of the AI text (see engine._render_summary_text and
# engine._render_insight_text). "If Compromised:" comes from the insight
# mode of the GUI (CR-15, I6).
_AI_HEADINGS = {
    "Capability Summary:": "cap",
    "If Compromised:": "comp",
    "Recommended Actions:": "rec",
}


def _split_ai_sections(summary_text: str) -> tuple[list[str], list[str], list[str]]:
    """
    Divide the AI text at its headings. Return (capability lines,
    if-compromised lines, recommended-action lines). Empty lines and the
    heading lines are not in the result.
    """
    parts: dict[str, list[str]] = {"cap": [], "comp": [], "rec": []}
    section = ""
    for line in summary_text.splitlines():
        stripped = line.strip()
        if stripped in _AI_HEADINGS:
            section = _AI_HEADINGS[stripped]
            continue
        if not stripped:
            continue
        if section:
            parts[section].append(stripped)
    return parts["cap"], parts["comp"], parts["rec"]


def generate_pdf_report(report_path: str) -> str:
    """
    Make a PDF from one report JSON file. Return the path of the PDF.

    The function reads only the report file. The report has all the data:
    the metadata, the subscription ranking, the role classifications with
    their subscriptions, the principals and the AI summaries. The CLI and the
    MCP server both call this function.

    The PDF goes in the folder of the report, with the same name and .pdf.
    The return value has the same form as report_path (relative or absolute).
    """
    # A relative path is relative to the working directory. report_writer
    # gives that path.
    json_report_path = Path(report_path)

    stem = json_report_path.stem
    timestamp_suffix = stem.removeprefix("rbac_risk_")
    pdf_name = f"rbac_risk_{timestamp_suffix}.pdf"
    pdf_report_path = json_report_path.with_name(pdf_name)

    json_payload = json.loads(json_report_path.read_text(encoding="utf-8"))
    metadata = json_payload.get("metadata", {})
    selected_subs = metadata.get("subscriptions_analyzed", [])
    subscription_risks = json_payload.get("subscription_risk_ranking", [])
    role_classifications = json_payload.get("role_classifications", [])
    principals_from_json = json_payload.get("principals", [])

    doc = SimpleDocTemplate(
        str(pdf_report_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("Title", parent=styles["Title"], fontSize=24, leading=30, spaceAfter=20)
    h_style = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=14, leading=18, spaceBefore=8, spaceAfter=6)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=10, leading=13)
    mono = ParagraphStyle("Mono", parent=body, fontName="Courier", fontSize=8.5, leading=11)
    note_style = ParagraphStyle("Note", parent=body, fontSize=8.5, leading=11, textColor=colors.HexColor("#444444"))
    tbl_hdr = ParagraphStyle("TblHdr", parent=body, fontName="Helvetica-Bold", fontSize=9, leading=11, spaceBefore=0, spaceAfter=0)
    tbl_cell = ParagraphStyle("TblCell", parent=body, fontSize=8.5, leading=11, spaceBefore=0, spaceAfter=0)
    tbl_cell_right = ParagraphStyle("TblCellR", parent=tbl_cell, alignment=TA_RIGHT)
    tbl_cell_mono = ParagraphStyle("TblCellMono", parent=tbl_cell, fontName="Courier", fontSize=8, leading=10)

    story = []

    tenant_name = "Multi-Subscription Analysis" if len(selected_subs) != 1 else selected_subs[0]["name"]
    generated_iso = metadata.get("generated_timestamp", datetime.now().isoformat(timespec="seconds"))

    # Title page
    story.append(_p("Azure RBAC Risk Report", title_style))
    story.append(Paragraph(f"<b>{escape(str(tenant_name))}</b>", styles["Heading3"]))
    story.append(Spacer(1, 0.18 * inch))
    story.append(_p(f"Generated: {generated_iso}", body))
    story.append(Spacer(1, 0.08 * inch))
    story.append(_p("Subscriptions analyzed:", body))
    for sub in selected_subs:
        story.append(
            Paragraph(
                f"- {escape(str(sub.get('name', '')))} "
                f"(<font name='Courier'>{escape(str(sub.get('id', '')))}</font>)",
                body,
            )
        )
    story.append(PageBreak())

    # Section 1
    story.append(_p("Section 1: Tenant-Level Risk Summary", h_style))
    summary_table = Table(
        [
            ["Subscriptions analyzed", str(len(selected_subs))],
            ["Total assignments", str(metadata.get("total_assignments", 0))],
            ["Unique roles", str(metadata.get("unique_roles", len(role_classifications)))],
        ],
        colWidths=[2.4 * inch, 1.2 * inch],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.whitesmoke),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("ALIGN", (1, 0), (1, -1), "RIGHT"),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 0.16 * inch))

    # The scoring note. It comes from metadata.scoring of the report file
    # only, not from the configuration of this run. A report from before
    # stage 3b has no such block, and then the PDF has no note.
    scoring = metadata.get("scoring")
    if isinstance(scoring, dict):
        story.append(_p(scoring_label(scoring), note_style))
        for note in scoring.get("notes") or []:
            story.append(_p(f"- {note}", note_style))
        story.append(Spacer(1, 0.16 * inch))

    # Section 2
    story.append(_p("Section 2: Subscription Risk Ranking", h_style))
    ranking_rows = [
        [
            _p("Rank", tbl_hdr),
            _p("Subscription", tbl_hdr),
            _p("Risk Score", tbl_hdr),
            _p("Assignments", tbl_hdr),
            _p("Principals", tbl_hdr),
        ]
    ]
    for i, sub in enumerate(subscription_risks, 1):
        ranking_rows.append(
            [
                _p(str(i), tbl_cell_right),
                _p(sub["name"], tbl_cell),
                _p(str(sub["total_score"]), tbl_cell_right),
                _p(str(sub["assignment_count"]), tbl_cell_right),
                _p(str(sub["principal_count"]), tbl_cell_right),
            ]
        )
    ranking_table = Table(
        ranking_rows,
        colWidths=[
            0.58 * inch,
            3.36 * inch,
            0.88 * inch,
            1.20 * inch,
            0.88 * inch,
        ],
    )
    ranking_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF8")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(ranking_table)
    story.append(Spacer(1, 0.16 * inch))

    # Section 3
    story.append(_p("Section 3: Assigned Role Classifications", h_style))
    role_rows = [
        [
            _p("Role", tbl_hdr),
            _p("Classification", tbl_hdr),
            _p("Triggering Action", tbl_hdr),
            _p("Subscriptions", tbl_hdr),
        ]
    ]
    # report_writer sorts the roles by name. A report from before stage 3a
    # has no "subscriptions" field. Then the cell shows N/A.
    for role in sorted(role_classifications, key=lambda r: str(r.get("role", "")).lower()):
        subs = sorted(role.get("subscriptions") or [])
        role_rows.append(
            [
                _p(role.get("role", ""), tbl_cell),
                _p(role.get("bucket") or "custom_or_unknown", tbl_cell),
                _p(role.get("triggering_action") or "N/A", tbl_cell),
                _p(", ".join(subs) if subs else "N/A", tbl_cell),
            ]
        )
    role_table = Table(
        role_rows,
        colWidths=[1.70 * inch, 1.30 * inch, 1.20 * inch, 2.90 * inch],
        repeatRows=1,
    )
    role_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF8")),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(role_table)
    story.append(PageBreak())

    # Section 4
    story.append(_p("Section 4: Principal Risk Analysis", h_style))
    sub_id_to_name = {s["id"]: s["name"] for s in selected_subs}
    for principal in principals_from_json:
        p_name = principal.get("name") or principal.get("id", "")
        sev = principal.get("severity", "")
        sev_color = _severity_color(sev)
        story.append(
            Paragraph(
                f"<b>{escape(str(p_name))}</b> | Type: {escape(str(principal.get('type', '')))} | "
                f"Severity: <font color='{sev_color}'><b>{escape(str(sev))}</b></font> | "
                f"Score: <b>{escape(str(principal.get('cumulative_score', '')))}</b> | "
                f"Riskiest Role: {escape(str(principal.get('riskiest_role', '')))}",
                body,
            )
        )
        story.append(Paragraph(f"ID: <font name='Courier'>{escape(str(principal.get('id', '')))}</font>", mono))
        assign_rows = [
            [
                _p("Severity", tbl_hdr),
                _p("Score", tbl_hdr),
                _p("Role", tbl_hdr),
                _p("Classification", tbl_hdr),
                _p("Action", tbl_hdr),
                _p("Scope", tbl_hdr),
                _p("Subscription", tbl_hdr),
            ]
        ]
        for a in principal.get("assignments", []):
            scope_disp = extract_scope_display_name(a["scope"], a["scope_type"])
            sev_color = _severity_color(a.get("severity", ""))
            sub_nm = sub_id_to_name.get(a["subscription_id"], a["subscription_id"])
            assign_rows.append(
                [
                    Paragraph(
                        f"<font color='{sev_color}'><b>{escape(str(a.get('severity', '')))}</b></font>",
                        tbl_cell,
                    ),
                    _p(str(a.get("score", "")), tbl_cell_right),
                    _p(a.get("role", ""), tbl_cell),
                    _p(a.get("classification", ""), tbl_cell),
                    _p(a.get("triggering_action") or "N/A", tbl_cell),
                    Paragraph(
                        f"<font name='Courier'>{escape(str(scope_disp))} ({escape(str(a['scope_type']))})</font>",
                        tbl_cell_mono,
                    ),
                    _p(sub_nm, tbl_cell),
                ]
            )
        assign_table = Table(
            assign_rows,
            colWidths=[0.72 * inch, 0.52 * inch, 1.05 * inch, 1.05 * inch, 0.95 * inch, 1.45 * inch, 1.21 * inch],
            repeatRows=1,
        )
        assign_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF8")),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(assign_table)
        story.append(Spacer(1, 0.12 * inch))

    # Section 5 (optional)
    enriched = [p for p in principals_from_json if p.get("capability_summary")]
    if enriched:
        story.append(PageBreak())
        story.append(_p("Section 5: AI Enrichment Summary", h_style))
        # The text of this section comes from a model, not from Microsoft
        # data. Tell the reader so before the first principal.
        story.append(_p("This section is AI output. Check it before you act.", body))
        story.append(Spacer(1, 0.06 * inch))
        for principal in enriched:
            p_name = principal.get("name") or principal.get("id", "")
            story.append(Paragraph(f"<b>{escape(str(p_name))}</b>", styles["Heading4"]))
            # A report from before v0.2.0 has no ai_model. Then show no line.
            model = principal.get("ai_model")
            if isinstance(model, str) and model.strip():
                story.append(_p(f"Model: {model.strip()}", body))
            cap_lines, comp_lines, rec_lines = _split_ai_sections(principal["capability_summary"])
            # Print a sub-heading only when it has lines, in this fixed
            # order (CR-15, I6).
            parts = [
                ("Capability Summary", cap_lines),
                ("If Compromised", comp_lines),
                ("Recommended Actions", rec_lines),
            ]
            parts = [(head, lines) for head, lines in parts if lines]
            for n, (head, lines) in enumerate(parts):
                if n:
                    story.append(Spacer(1, 0.06 * inch))
                story.append(Paragraph(f"<b>{head}</b>", body))
                for line in lines:
                    story.append(_p(line, body))
            story.append(Spacer(1, 0.10 * inch))

    doc.build(story, onFirstPage=lambda c, d: _footer(c, d, generated_iso), onLaterPages=lambda c, d: _footer(c, d, generated_iso))
    return str(pdf_report_path)
