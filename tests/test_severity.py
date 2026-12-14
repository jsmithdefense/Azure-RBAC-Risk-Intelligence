"""
This test examines severity. It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_severity

It builds its own records. Role buckets come from config/role_taxonomy.json,
so the taxonomy must contain Owner and Reader.
"""

from __future__ import annotations

import json
from pathlib import Path

from arri.config_loader import load_risk_config
from arri.models import RoleAssignmentRecord
from arri.risk_model import score_records, severity_from_score, summarize_principal_risk

_ROOT = Path(__file__).resolve().parent.parent


def _record(role_name: str, scope_type: str, principal_type: str,
            principal_id: str, scope_suffix: str = "") -> RoleAssignmentRecord:
    scope = "/subscriptions/sub123"
    if scope_type in ("resource_group", "resource"):
        scope += "/resourceGroups/rg1"
    if scope_type == "resource":
        scope += f"/providers/Microsoft.Storage/storageAccounts/acct{scope_suffix}"
    return RoleAssignmentRecord(
        subscription_id="sub123",
        scope=scope,
        scope_type=scope_type,
        principal_id=principal_id,
        principal_type=principal_type,
        role_definition_id=(
            "/subscriptions/sub123/providers/Microsoft.Authorization"
            f"/roleDefinitions/{role_name.lower()}-guid"
        ),
        role_name=role_name,
    )


def test_cumulative_thresholds_exist_in_config() -> None:
    raw = json.loads((_ROOT / "src" / "arri" / "config" / "risk_weights.json").read_text(encoding="utf-8"))
    cumulative = raw.get("cumulative_severity_thresholds")
    assert isinstance(cumulative, dict), (
        f"config/risk_weights.json needs cumulative_severity_thresholds, got {cumulative!r}"
    )
    assert set(cumulative) == set(raw["severity_thresholds"]), (
        f"cumulative_severity_thresholds keys {sorted(cumulative)} must match "
        f"severity_thresholds keys {sorted(raw['severity_thresholds'])}"
    )


def test_owner_user_subscription_is_critical() -> None:
    cfg = load_risk_config()
    scored = score_records([_record("Owner", "subscription", "User", "u1")], cfg)
    assert len(scored) == 1, f"expected 1 scored assignment, got {len(scored)}"
    item = scored[0]
    assert item.severity == "Critical", (
        f"Owner to a User at subscription scope must be Critical, got "
        f"{item.severity} (score {item.score}, bucket {item.bucket})"
    )
    direct = severity_from_score(item.score, cfg)
    assert direct == "Critical", (
        f"severity_from_score({item.score}) must be Critical, got {direct}"
    )


def test_five_reader_assignments_stay_below_high() -> None:
    cfg = load_risk_config()
    records = [
        _record("Reader", "resource", "User", "u2", scope_suffix=str(i)) for i in range(5)
    ]
    summaries = summarize_principal_risk(score_records(records, cfg), cfg)
    assert len(summaries) == 1, f"expected 1 principal summary, got {len(summaries)}"
    s = summaries[0]
    assert s.cumulative_severity not in ("Critical", "High"), (
        f"five Reader assignments at resource scope must not reach Critical or "
        f"High, got {s.cumulative_severity} (cumulative score {s.cumulative_score})"
    )


if __name__ == "__main__":
    test_cumulative_thresholds_exist_in_config()
    test_owner_user_subscription_is_critical()
    test_five_reader_assignments_stay_below_high()
    print("ok - severity assertions passed")
