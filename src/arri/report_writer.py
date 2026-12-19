from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from . import engine
from .risk_model import ranking_metadata
from .scope_utils import extract_scope_display_name

# The format of the report file (CR-17 R1). Format 2 is the access ranking of
# v0.3.0. An older file has no report_format, and the PDF export, the GUI and
# the MCP export refuse it (R6).
REPORT_FORMAT = 2
OLD_REPORT_TEXT = "This report was made by an older ARRI version. Run a new scan."


class OldReportError(ValueError):
    """The report file does not have report_format 2 (CR-17 R6)."""

    def __init__(self) -> None:
        super().__init__(OLD_REPORT_TEXT)


def check_report_format(report: Any) -> None:
    """Raise OldReportError when the report is not of format 2. Convert nothing."""
    metadata = report.get("metadata") if isinstance(report, dict) else None
    value = metadata.get("report_format") if isinstance(metadata, dict) else None
    if isinstance(value, bool) or not isinstance(value, int) or value != REPORT_FORMAT:
        raise OldReportError()


def report_assignment(a: Any, tenant_id: Optional[str] = None) -> dict[str, Any]:
    """Make the R4 item of one classified assignment."""
    record = a.record
    return {
        "assignment_id": record.assignment_id,
        "role": record.role_name,
        "classification": a.bucket,
        "access_tier": a.access_tier,
        # None, or the result of the check (CR-20 N12). Never the raw text.
        "condition": a.condition,
        "triggering_action": a.triggering_action or "N/A",
        "basis": a.basis,
        "source": a.source,
        "scope": record.scope,
        "scope_type": record.scope_type,
        # The display name is made at scan time. Thus the PDF can show
        # "Tenant root group" without the tenant ID (CR-17 S2).
        "scope_display_name": extract_scope_display_name(record.scope, record.scope_type, tenant_id),
        "subscription_id": record.subscription_id,
        "found_in_subscriptions": list(record.found_in_subscriptions),
        "direct_user": a.direct_user,
    }


# The keys of one item of all_principals (CR-22 S2).
_SHORT_KEYS = (
    "rank",
    "name",
    "type",
    "id",
    "resolution",
    "access_tier",
    "breadth",
    "spread",
    "assignment_count",
    "access_summary",
)


def report_principal(scan: Any, principal: Any) -> dict[str, Any]:
    """Make the R3 item of one principal."""
    pid = principal.principal_id
    return {
        "rank": principal.rank,
        "name": scan.name(pid),
        "type": principal.principal_type,
        "id": pid,
        "resolution": scan.resolution(pid),
        # A group without a known count gets None: the count is not known.
        # It is not 0 members (CR-17 P5).
        "member_count": scan.member_count(pid) if principal.principal_type == "Group" else None,
        "access_tier": principal.access_tier,
        "breadth": principal.breadth,
        "spread": principal.spread,
        "assignment_count": principal.assignment_count,
        "access_summary": scan.access_summary(principal),
        "capabilities": list(principal.capabilities),
        "assignments": [report_assignment(a, scan.tenant_id) for a in principal.assignments],
    }


def report_principal_short(scan: Any, principal: Any) -> dict[str, Any]:
    """Make the short item of one principal for all_principals (CR-22 S2)."""
    item = report_principal(scan, principal)
    return {key: item[key] for key in _SHORT_KEYS}


def _role_subscriptions(
    selected_subs: list[dict[str, str]],
    all_records: list[Any],
) -> dict[str, list[str]]:
    """
    Give role name -> the sorted names of the subscriptions where it is assigned.

    All records count, not only the records of the top principals.
    """
    sub_id_to_name = {sub["id"]: sub["name"] for sub in selected_subs}
    found: dict[str, set[str]] = {}
    for record in all_records:
        for sid in record.found_in_subscriptions or (record.subscription_id,):
            found.setdefault(record.role_name, set()).add(sub_id_to_name.get(sid, sid))
    return {role: sorted(names) for role, names in found.items()}


def write_report(scan: Any, top_principals: list[Any], shown: Optional[int] = None) -> str:
    """
    Write a timestamped JSON report and return its path.

    scan is the main.ScanResult of the run. top_principals are the principals
    of the report with the full detail, in the final order. all_principals
    has a short item of each principal of the scan (CR-22 S2). The orphan list
    holds each orphan of the scan, also outside top_principals (CR-17 P4).

    shown is the number of principals that the PDF shows and that the AI step
    selects when the caller names none. None means all of top_principals.

    The folder is engine.reports_dir(): ARRI_REPORTS_DIR, or reports/ in the
    working directory. It is not in the package, because an installed package
    folder is not a place for user data.

    The file name is rbac_risk_YYYYMMDD_HHMMSS.json. If that file exists, the
    name gets _1, then _2, and so on. The function never writes over a report.
    metadata.report_id is the file name without .json.

    When ARRI_REPORTS_DIR is not set, the return value is the relative path
    reports/<file>, as before. Otherwise it is the path in that folder.
    """
    now = datetime.now()
    generated_at = now.isoformat(timespec="seconds")
    selected_subs = scan.selected_subs

    metadata = {
        "generated_timestamp": generated_at,
        "report_format": REPORT_FORMAT,
        "subscriptions_analyzed": [
            {"name": sub["name"], "id": sub["id"]} for sub in selected_subs
        ],
        # The visible subscriptions that are not Enabled (CR-22 F3).
        "subscriptions_skipped": getattr(scan, "subscriptions_skipped", 0),
        "total_assignments": len(scan.records),
        "unique_roles": len(scan.taxonomies),
        "principals_found": len(scan.principals),
        "principals_shown": len(top_principals) if shown is None else min(shown, len(top_principals)),
        "unresolved_principal_count": scan.unresolved_count,
        "ranking": ranking_metadata(),
        # The notice of CR-20 N5, or None.
        "condition_note": scan.condition_note,
        # The tenant of the sign-in, or None (demo mode, or not known). The
        # CLI, the PDF, the GUI and the model payloads show "<tenant-id>" in
        # place of it (CR-17 J33). Only the report file keeps it.
        "tenant_id": getattr(scan, "tenant_id", None),
    }

    role_subscriptions = _role_subscriptions(selected_subs, scan.records)
    role_classifications = []
    for role_name in sorted(scan.taxonomies.keys(), key=str.lower):
        role_classifications.append(
            {
                "role": role_name,
                "bucket": scan.taxonomies.get(role_name, "custom_or_unknown"),
                # From the role definition alone (CR-20 N13).
                "access_tier": scan.role_tier(role_name)[0],
                "condition": scan.role_tier(role_name)[1],
                "triggering_action": scan.actions.get(role_name, "") or "N/A",
                "subscriptions": role_subscriptions.get(role_name, []),
            }
        )

    payload = {
        "metadata": metadata,
        "subscriptions": [dict(s) for s in scan.subscriptions],
        "principals": [report_principal(scan, p) for p in top_principals],
        "all_principals": [report_principal_short(scan, p) for p in scan.principals],
        "role_classifications": role_classifications,
        "orphaned_assignments": [dict(o) for o in scan.orphans],
    }

    reports_dir = engine.reports_dir()
    reports_dir.mkdir(parents=True, exist_ok=True)

    base = f"rbac_risk_{now.strftime('%Y%m%d_%H%M%S')}"
    suffix = 0
    while True:
        report_id = base if suffix == 0 else f"{base}_{suffix}"
        output_path = reports_dir / f"{report_id}.json"
        metadata["report_id"] = report_id
        try:
            # Mode "x" makes the file only if it does not exist. Thus two
            # reports in the same second cannot write the same file. The
            # opener makes the file private from the start (CR-21 Q2).
            handle = open(output_path, "x", encoding="utf-8", opener=engine.private_opener)
        except FileExistsError:
            suffix += 1
            continue
        try:
            with handle:
                handle.write(json.dumps(payload, indent=2))
        except BaseException:
            # This call made the file. An empty or partial report must not
            # stay (CR-21 Q4).
            output_path.unlink(missing_ok=True)
            raise
        break

    if os.environ.get(engine.REPORTS_DIR_ENV, "").strip():
        return str(output_path)
    return str(Path("reports") / output_path.name)
