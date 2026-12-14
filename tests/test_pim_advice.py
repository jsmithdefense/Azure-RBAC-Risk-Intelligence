"""
This test examines sanitize_remediation_actions (contract rule 12). It does
not call Azure.

Start the test from the root of the repository:

    python -m tests.test_pim_advice

Learn source: https://learn.microsoft.com/azure/role-based-access-control/pim-integration
- "you can't create eligible role assignments for applications, service
  principals, or managed identities"
- "Users with eligible and/or time-bound assignments must have a valid license"
"""

from __future__ import annotations

from arri.ai_enrichment import sanitize_remediation_actions

_LICENSE = "Microsoft Entra ID P2 or Microsoft Entra ID Governance license"


def _pim(**extra) -> dict:
    return {"action_type": "convert_to_pim_eligible", "description": "Make it eligible.", **extra}


def test_service_principal_pim_becomes_manual_review() -> None:
    out = sanitize_remediation_actions([_pim()], "ServicePrincipal")
    assert len(out) == 1
    assert out[0]["action_type"] == "manual_review_required", f"got {out[0]['action_type']}"
    text = out[0]["description"].lower()
    assert "service principal" in text and "managed identit" in text, (
        f"description must name service principals and managed identities: {out[0]['description']!r}"
    )
    assert "eligible" in text


def test_user_pim_is_kept_with_license_requirement() -> None:
    for principal in ("User", "Group"):
        out = sanitize_remediation_actions([_pim()], principal)
        assert out[0]["action_type"] == "convert_to_pim_eligible", f"{principal}: got {out[0]['action_type']}"
        assert out[0]["requires"] == _LICENSE, f"{principal}: got {out[0].get('requires')!r}"


def test_other_actions_pass_unchanged() -> None:
    items = [
        {"action_type": "remove_role_assignment", "description": "Remove it."},
        {"action_type": "manual_review_required", "description": "Look at it."},
    ]
    for principal in ("User", "ServicePrincipal"):
        out = sanitize_remediation_actions([dict(i) for i in items], principal)
        assert out == items, f"{principal}: other actions must pass unchanged, got {out}"


def test_non_dict_items_are_dropped() -> None:
    items = ["convert_to_pim_eligible", None, 5, {"action_type": "remove_role_assignment", "description": "x"}]
    out = sanitize_remediation_actions(items, "User")
    assert out == [{"action_type": "remove_role_assignment", "description": "x"}], f"got {out}"


def test_mixed_list_for_service_principal() -> None:
    out = sanitize_remediation_actions(
        [_pim(), {"action_type": "remove_role_assignment", "description": "Remove."}], "ServicePrincipal"
    )
    assert [a["action_type"] for a in out] == ["manual_review_required", "remove_role_assignment"]


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
    print("ok - PIM advice assertions passed")
