from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from . import engine
from .risk_model import scoring_metadata


def _build_report_principal(
    principal: Any,
    principal_name: str,
    member_count: int | None,
) -> dict[str, Any]:
    assignments = []
    for sa in principal.risky_assignments:
        record = sa.record
        assignments.append(
            {
                "severity": sa.severity,
                "score": sa.score,
                "role": record.role_name,
                "classification": sa.bucket,
                "triggering_action": sa.triggering_action or "N/A",
                "basis": sa.basis,
                "source": sa.source,
                "scope": record.scope,
                "scope_type": record.scope_type,
                "subscription_id": record.subscription_id,
            }
        )

    return {
        "name": principal_name,
        "type": principal.principal_type,
        "id": principal.principal_id,
        "member_count": member_count,
        "severity": principal.cumulative_severity,
        "cumulative_score": principal.cumulative_score,
        "riskiest_role": principal.highest_assignment.record.role_name,
        "assignments": assignments,
    }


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
        found.setdefault(record.role_name, set()).add(
            sub_id_to_name.get(record.subscription_id, record.subscription_id)
        )
    return {role: sorted(names) for role, names in found.items()}


def write_report(
    selected_subs: list[dict[str, str]],
    all_records: list[Any],
    all_taxonomies: dict[str, str],
    all_actions: dict[str, str],
    subscription_risks: list[dict[str, Any]],
    top_principals: list[Any],
    principal_names: dict[tuple[str, str], str],
    group_member_counts: dict[str, int | None],
    custom_weights: bool = False,
) -> str:
    """
    Write a timestamped JSON report and return its path.

    The folder is engine.reports_dir(): ARRI_REPORTS_DIR, or reports/ in the
    working directory. It is not in the package, because an installed package
    folder is not a place for user data.

    The file name is rbac_risk_YYYYMMDD_HHMMSS.json. If that file exists, the
    name gets _1, then _2, and so on. The function never writes over a report.
    metadata.report_id is the file name without .json.

    When ARRI_REPORTS_DIR is not set, the return value is the relative path
    reports/<file>, as before. Otherwise it is the path in that folder.

    custom_weights is RiskConfig.custom_weights of the run. It goes into
    metadata.scoring. The path of a custom weights file is never written.
    """
    now = datetime.now()
    generated_at = now.isoformat(timespec="seconds")

    metadata = {
        "generated_timestamp": generated_at,
        "subscriptions_analyzed": [
            {"name": sub["name"], "id": sub["id"]} for sub in selected_subs
        ],
        "total_assignments": len(all_records),
        "unique_roles": len(all_taxonomies),
        "scoring": scoring_metadata(custom_weights),
    }

    principals = []
    for principal in top_principals:
        cache_key = (principal.principal_id, principal.principal_type)
        principal_name = principal_names.get(cache_key, principal.principal_id)
        # A group without a count in group_member_counts gets None: the
        # count is not known. It is not 0 members.
        member_count = (
            group_member_counts.get(principal.principal_id)
            if principal.principal_type == "Group"
            else None
        )
        principals.append(_build_report_principal(principal, principal_name, member_count))

    role_subscriptions = _role_subscriptions(selected_subs, all_records)
    role_classifications = []
    for role_name in sorted(all_taxonomies.keys(), key=str.lower):
        role_classifications.append(
            {
                "role": role_name,
                "bucket": all_taxonomies.get(role_name, "custom_or_unknown"),
                "triggering_action": all_actions.get(role_name, "") or "N/A",
                "subscriptions": role_subscriptions.get(role_name, []),
            }
        )

    payload = {
        "metadata": metadata,
        "subscription_risk_ranking": subscription_risks,
        "principals": principals,
        "role_classifications": role_classifications,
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
            # reports in the same second cannot write the same file.
            with output_path.open("x", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, indent=2))
            break
        except FileExistsError:
            suffix += 1

    if os.environ.get(engine.REPORTS_DIR_ENV, "").strip():
        return str(output_path)
    return str(Path("reports") / output_path.name)
