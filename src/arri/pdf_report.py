from __future__ import annotations

import json
import re
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .engine import replace_private_file, shown_principals
from .report_writer import check_report_format
from .risk_model import (
    DEFAULT_BUCKET,
    DIRECT_USER_NOTE,
    DIRECT_USER_SOURCE,
    EQUAL_RANK_TEXT,
    NO_OWNER_TEXT,
    NOT_CLASSIFIED_TEXT,
    ORPHAN_HEADING,
    ORPHAN_SOURCE,
    OWNER_COUNT_NOTE,
    OWNER_POLICY_SOURCE,
    POLICY_SINGLE_OWNER,
    POLICY_TOO_MANY_OWNERS,
    RANKING_BASIS_TEXT,
    TENANT_ID_IN_REPORT_TEXT,
    TIER_LABELS,
    UNSAFE_ASSIGNMENT_ID_TEXT,
    display_orphan,
    member_count_text,
    orphan_lines,
    report_tenant_ids,
    resolution_label,
    shown_line,
)
from .scope_utils import TENANT_MASK, extract_scope_display_name, mask_value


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


# The headings of the AI text (see engine._render_insight_text, CR-15 I6).
# A report of an earlier ARRI build can also have an action part. The PDF
# shows no action (CR-18 K7). Thus the lines of that part go into "skip".
_AI_HEADINGS = {
    "Capability Summary:": "cap",
    "If Compromised:": "comp",
    "Recommended Actions:": "skip",
}


def _split_ai_sections(summary_text: str) -> tuple[list[str], list[str]]:
    """
    Divide the AI text at its headings. Return (capability lines,
    if-compromised lines). Empty lines, the heading lines and the lines of
    an old action part are not in the result (CR-18 K7).
    """
    parts: dict[str, list[str]] = {"cap": [], "comp": [], "skip": []}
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
    return parts["cap"], parts["comp"]


_HEADER_BG = colors.HexColor("#E8EEF8")


def _table(rows: list, widths: list[float], repeat: bool = True, split_rows: bool = False) -> Table:
    table = Table(
        rows,
        colWidths=[w * inch for w in widths],
        repeatRows=1 if repeat else 0,
        splitInRow=1 if split_rows else 0,
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), _HEADER_BG),
                ("GRID", (0, 0), (-1, -1), 0.3, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def _flag_text(sub: dict) -> str:
    flags = [f for f in sub.get("owner_flags") or [] if isinstance(f, dict)]
    if not flags:
        return "none"
    return "; ".join(f"{str(f.get('flag', '')).replace('_', ' ')}: {f.get('policy', '')}" for f in flags)


# The text of a missing or null text field of the report (CR-17 J22).
UNKNOWN_TEXT = "unknown"


# The line before the principals that Section 4 shows only because they have
# an AI summary (CR-22 S6).
WITH_AI_TEXT = "The report also shows these principals, because they have an AI summary:"


def _text(value: Any) -> str:
    """Give a report value as text. A missing, null or empty value is "unknown" (J22)."""
    if value is None:
        return UNKNOWN_TEXT
    text = str(value)
    return text if text.strip() else UNKNOWN_TEXT


def _items(value: Any) -> list:
    """Give the dict items of a report list. A missing or null list is empty (J22)."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _scope_text(item: dict) -> str:
    """The scope of an assignment for a person: the display name and the level."""
    scope_type = item.get("scope_type")
    name = item.get("scope_display_name")
    if not isinstance(name, str) or not name:
        scope = item.get("scope")
        if not isinstance(scope, str) or not scope or not isinstance(scope_type, str) or not scope_type:
            name = UNKNOWN_TEXT
        else:
            name = extract_scope_display_name(scope, scope_type)
    return f"{name} ({_text(scope_type)})"


def _tier_cell(assignment: dict, cell: ParagraphStyle) -> list:
    """The tier cell of one assignment: the label, then the text of its condition (CR-20 N14)."""
    tier = assignment.get("access_tier")
    out = [_p(TIER_LABELS.get(tier, str(tier or "")), cell)]
    condition = assignment.get("condition")
    if isinstance(condition, dict) and condition.get("text"):
        out.append(_p(condition["text"], cell))
    return out


def _orphan_scope_cell(orphan: dict, cell: ParagraphStyle, mono: ParagraphStyle) -> Any:
    """
    The scope cell of one orphan row.

    When the scope holds "<tenant-id>" (the tenant root group), the cell
    also shows that scope. Thus the reader can find the assignment in the
    report file (CR-17 J12).
    """
    text = _scope_text(orphan)
    scope = str(orphan.get("scope") or "")
    if TENANT_MASK not in scope:
        return _p(text, cell)
    return [_p(text, cell), Paragraph(f"<font name='Courier'>{escape(scope)}</font>", mono)]


def _orphan_command_cell(orphan: dict, cell: ParagraphStyle, mono: ParagraphStyle) -> Paragraph:
    """The command cell of one orphan row. A sentence in place of the command is normal text, not code."""
    command = str(orphan.get("remove_command", ""))
    if command in (TENANT_ID_IN_REPORT_TEXT, UNSAFE_ASSIGNMENT_ID_TEXT):
        return _p(command, cell)
    return Paragraph(f"<font name='Courier'>{escape(command)}</font>", mono)


def generate_pdf_report(report_path: str) -> str:
    """
    Make a PDF from one report JSON file. Return the path of the PDF.

    The function reads only the report file. The report has all the data:
    the metadata, the subscriptions, the role classifications, the
    principals, the orphaned assignments and the AI summaries. The CLI, the
    GUI and the MCP server all call this function.

    A report of an older ARRI version (report_format is not 2) stops the
    export with OldReportError. The function then makes no PDF (CR-17 R6).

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
    check_report_format(json_payload)
    # The PDF shows "<tenant-id>" in place of the tenant ID in each text,
    # also in the AI text and the names. The report file keeps the full
    # values (CR-17 J12, J18, J23). display_orphan reads the full assignment
    # ID. Thus it runs before the mask of the other data.
    tenant_ids = report_tenant_ids(json_payload)
    orphans = [display_orphan(o, tenant_ids) for o in _items(json_payload.get("orphaned_assignments"))]
    json_payload = mask_value(json_payload, tenant_ids)
    metadata = json_payload.get("metadata") if isinstance(json_payload.get("metadata"), dict) else {}
    selected_subs = _items(metadata.get("subscriptions_analyzed"))
    subscriptions = _items(json_payload.get("subscriptions"))
    role_classifications = _items(json_payload.get("role_classifications"))
    principals_from_json = _items(json_payload.get("principals"))
    unresolved_count = metadata.get("unresolved_principal_count", 0)
    if isinstance(unresolved_count, bool) or not isinstance(unresolved_count, int):
        unresolved_count = 0

    # reportlab makes the PDF in memory, because it would open the file with
    # the umask of the user. replace_private_file then writes it (CR-21 Q2).
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.6 * inch,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("Title", parent=styles["Title"], fontSize=24, leading=30, spaceAfter=20)
    h_style = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=14, leading=18, spaceBefore=8, spaceAfter=6)
    sub_h_style = ParagraphStyle("H3", parent=styles["Heading3"], fontSize=12, leading=15, spaceBefore=8, spaceAfter=4)
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=10, leading=13)
    mono = ParagraphStyle("Mono", parent=body, fontName="Courier", fontSize=8.5, leading=11)
    note_style = ParagraphStyle("Note", parent=body, fontSize=8.5, leading=11, textColor=colors.HexColor("#444444"))
    tbl_hdr = ParagraphStyle("TblHdr", parent=body, fontName="Helvetica-Bold", fontSize=9, leading=11, spaceBefore=0, spaceAfter=0)
    tbl_cell = ParagraphStyle("TblCell", parent=body, fontSize=8.5, leading=11, spaceBefore=0, spaceAfter=0)
    tbl_cell_right = ParagraphStyle("TblCellR", parent=tbl_cell, alignment=TA_RIGHT)
    tbl_cell_mono = ParagraphStyle("TblCellMono", parent=tbl_cell, fontName="Courier", fontSize=7.5, leading=9.5, wordWrap="CJK")

    def header(*names: str) -> list:
        return [_p(n, tbl_hdr) for n in names]

    story = []

    tenant_name = "Multi-Subscription Analysis" if len(selected_subs) != 1 else _text(selected_subs[0].get("name"))
    generated_iso = metadata.get("generated_timestamp", datetime.now().isoformat(timespec="seconds"))

    # Title page
    story.append(_p("Azure RBAC Access Report", title_style))
    story.append(Paragraph(f"<b>{escape(str(tenant_name))}</b>", styles["Heading3"]))
    story.append(Spacer(1, 0.18 * inch))
    story.append(_p(f"Generated: {generated_iso}", body))
    story.append(Spacer(1, 0.08 * inch))
    story.append(_p("Subscriptions analyzed:", body))
    for sub in selected_subs:
        story.append(
            Paragraph(
                f"- {escape(_text(sub.get('name')))} "
                f"(<font name='Courier'>{escape(str(sub.get('id', '')))}</font>)",
                body,
            )
        )
    story.append(PageBreak())

    # Section 1
    story.append(_p("Section 1: Tenant Summary", h_style))
    summary_table = Table(
        [
            ["Subscriptions analyzed", str(len(selected_subs))],
            ["Total assignments", str(metadata.get("total_assignments", 0))],
            ["Unique roles", str(metadata.get("unique_roles", len(role_classifications)))],
            ["Principals", str(metadata.get("principals_found", len(principals_from_json)))],
            ["Orphaned assignments", str(len(orphans))],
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
    # The ranking basis comes from the report file (CR-17 A9).
    ranking = metadata.get("ranking") if isinstance(metadata.get("ranking"), dict) else {}
    story.append(_p(str(ranking.get("basis_text") or RANKING_BASIS_TEXT), note_style))
    if metadata.get("condition_note"):
        story.append(_p(metadata["condition_note"], note_style))
    story.append(_p(EQUAL_RANK_TEXT, note_style))
    story.append(Spacer(1, 0.16 * inch))

    # Section 2
    story.append(_p("Section 2: Subscriptions", h_style))
    sub_rows = [header("Subscription", "Assignments", "Principals", "Change access", "Full control", "Owners", "Direct user", "Owner flags")]
    for sub in subscriptions:
        sub_rows.append(
            [
                _p(_text(sub.get("name")), tbl_cell),
                _p(str(sub.get("assignment_count", "")), tbl_cell_right),
                _p(str(sub.get("principal_count", "")), tbl_cell_right),
                _p(str(sub.get("change_access_principals", "")), tbl_cell_right),
                _p(str(sub.get("full_control_principals", "")), tbl_cell_right),
                _p(str(sub.get("owner_count", "")), tbl_cell_right),
                _p(str(sub.get("direct_user_assignments", "")), tbl_cell_right),
                _p(_flag_text(sub), tbl_cell),
            ]
        )
    story.append(_table(sub_rows, [1.45, 0.78, 0.7, 0.72, 0.68, 0.55, 0.6, 1.62]))
    story.append(Spacer(1, 0.08 * inch))
    story.append(_p(OWNER_COUNT_NOTE, note_style))
    story.append(
        _p(
            f"Owner flags come from Azure Policy: '{POLICY_TOO_MANY_OWNERS}' (more than 3 owners) "
            f"and '{POLICY_SINGLE_OWNER}' (1 owner).",
            note_style,
        )
    )
    story.append(_p(f"Source: {OWNER_POLICY_SOURCE}", note_style))
    if any(sub.get("owner_count") == 0 for sub in subscriptions):
        story.append(_p(f"Owners 0: {NO_OWNER_TEXT}", note_style))
    story.append(_p(DIRECT_USER_NOTE, note_style))
    story.append(_p(f"Source: {DIRECT_USER_SOURCE}", note_style))
    story.append(Spacer(1, 0.16 * inch))

    # Section 3
    story.append(_p("Section 3: Assigned Role Classifications", h_style))
    role_rows = [header("Role", "Classification", "Triggering Action", "Subscriptions")]
    for role in sorted(role_classifications, key=lambda r: str(r.get("role", "")).lower()):
        subs = sorted(role.get("subscriptions") or [])
        role_rows.append(
            [
                _p(role.get("role", ""), tbl_cell),
                _p(role.get("bucket") or DEFAULT_BUCKET, tbl_cell),
                _p(role.get("triggering_action") or "N/A", tbl_cell),
                _p(", ".join(subs) if subs else "N/A", tbl_cell),
            ]
        )
    story.append(_table(role_rows, [1.70, 1.30, 1.20, 2.90]))
    story.append(PageBreak())

    # Section 4
    story.append(_p("Section 4: Principals With the Most Access", h_style))
    story.append(_p(EQUAL_RANK_TEXT, note_style))
    story.append(Spacer(1, 0.06 * inch))
    sub_id_to_name = {s.get("id"): _text(s.get("name")) for s in selected_subs}
    # The first principals of the report, then each other principal with an AI
    # summary, so that its assignments are visible too (CR-22 S6).
    first = shown_principals({"metadata": metadata, "principals": principals_from_json})
    others = [p for p in principals_from_json[len(first):] if p.get("capability_summary")]
    found = metadata.get("principals_found")
    if isinstance(found, bool) or not isinstance(found, int):
        found = len(principals_from_json)
    # A report without principals_shown has no list of all the principals.
    count_line = shown_line(len(first), found, in_report="principals_shown" in metadata)
    for position, principal in enumerate(first + others):
        if position == len(first):
            story.append(_p(count_line, body))
            story.append(Spacer(1, 0.12 * inch))
            story.append(_p(WITH_AI_TEXT, body))
            story.append(Spacer(1, 0.06 * inch))
        p_name = principal.get("name") or principal.get("id", "")
        story.append(
            Paragraph(
                f"<b>Rank {escape(str(principal.get('rank', '')))}</b> | <b>{escape(str(p_name))}</b> | "
                f"Type: {escape(str(principal.get('type', '')))} | "
                f"{escape(resolution_label(principal.get('resolution')))}",
                body,
            )
        )
        story.append(_p(f"Access: {principal.get('access_summary', '')}", body))
        caps = principal.get("capabilities") or []
        story.append(_p(f"Other capabilities: {', '.join(caps) if caps else 'none'}", body))
        if principal.get("type") == "Group":
            story.append(_p(f"Members: {member_count_text(principal.get('member_count'))}", body))
        story.append(Paragraph(f"ID: <font name='Courier'>{escape(str(principal.get('id', '')))}</font>", mono))
        assign_rows = [header("Role", "Classification", "Tier", "Action", "Scope", "Subscription")]
        for a in _items(principal.get("assignments")):
            sub_nm = _text(sub_id_to_name.get(a.get("subscription_id"), a.get("subscription_id")))
            classification = a.get("classification", "")
            if classification == DEFAULT_BUCKET:
                classification = f"{classification}. {NOT_CLASSIFIED_TEXT}"
            assign_rows.append(
                [
                    _p(a.get("role", ""), tbl_cell),
                    _p(classification, tbl_cell),
                    _tier_cell(a, tbl_cell),
                    _p(a.get("triggering_action") or "N/A", tbl_cell),
                    Paragraph(f"<font name='Courier'>{escape(_scope_text(a))}</font>", tbl_cell_mono),
                    _p(sub_nm, tbl_cell),
                ]
            )
        # A condition can list many roles (CR-20 N14). Without split_rows, a
        # row that is higher than one page stops the export.
        story.append(_table(assign_rows, [1.05, 1.25, 1.25, 1.0, 1.45, 1.0], split_rows=True))
        story.append(Spacer(1, 0.12 * inch))
    if count_line and not others:
        story.append(_p(count_line, body))

    # The deleted principals are part of Section 4 (CR-17 O3). Section 5
    # stays the AI section.
    story.append(Spacer(1, 0.10 * inch))
    story.append(_p(ORPHAN_HEADING, sub_h_style))
    for line in orphan_lines(orphans, unresolved_count):
        story.append(_p(line, body))
    if orphans:
        story.append(_p(f"Source: {ORPHAN_SOURCE}", note_style))
        story.append(
            _p("Run each command yourself to remove the assignment. ARRI does not run it.", note_style)
        )
        orphan_rows = [header("Role", "Scope", "Principal", "Command")]
        for o in orphans:
            orphan_rows.append(
                [
                    _p(_text(o.get("role")), tbl_cell),
                    _orphan_scope_cell(o, tbl_cell, tbl_cell_mono),
                    Paragraph(f"<font name='Courier'>{escape(_text(o.get('principal_id')))}</font>", tbl_cell_mono),
                    _orphan_command_cell(o, tbl_cell, tbl_cell_mono),
                ]
            )
        story.append(_table(orphan_rows, [1.1, 1.5, 1.5, 2.9]))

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
            cap_lines, comp_lines = _split_ai_sections(principal["capability_summary"])
            # Print a sub-heading only when it has lines, in this fixed
            # order (CR-15, I6).
            parts = [
                ("Capability Summary", cap_lines),
                ("If Compromised", comp_lines),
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
    replace_private_file(pdf_report_path, buffer.getvalue())
    return str(pdf_report_path)
