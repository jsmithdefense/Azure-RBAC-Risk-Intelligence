"""
This test examines the bucket rules of contract rule 8. It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_bucket_rules

Source of the escalation rule: Microsoft Learn, "Privileged administrator role
definition":
https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition

The rule says that these effective permissions make a role privileged:
roleAssignments/write, roleDefinitions/write, denyAssignments/write and
elevateAccess/action. A /delete permission is not in the list.

Learn does not show a built-in role that holds only roleAssignments/delete.
(Learn has no "Access Review Operator Service Role" page. No built-in role in
the Learn category pages holds the delete form without the write form.) So
the delete-only roles in this file are synthetic.
"""

from __future__ import annotations

import json
from pathlib import Path

from arri.config_loader import load_risk_config
from arri.risk_model import CAPABILITY_BUCKETS
from arri.role_taxonomy_generator import classify_role_definition

_FIXTURE = Path(__file__).parent / "fixtures" / "learn_builtin_roles.json"
ROLES = {r["roleName"]: r for r in json.loads(_FIXTURE.read_text(encoding="utf-8"))}


def _syn(actions=(), not_actions=(), data_actions=()) -> dict:
    return {
        "roleName": "Synthetic Role",
        "permissions": [
            {
                "actions": list(actions),
                "notActions": list(not_actions),
                "dataActions": list(data_actions),
                "notDataActions": [],
            }
        ],
    }


def _cls(role: dict) -> str:
    return classify_role_definition(role)


# --- Escalation -------------------------------------------------------------

def test_escalation_for_each_privileged_action() -> None:
    for action in (
        "Microsoft.Authorization/roleAssignments/write",
        "Microsoft.Authorization/roleDefinitions/write",
        "Microsoft.Authorization/denyAssignments/write",
        "Microsoft.Authorization/elevateAccess/action",
        "microsoft.authorization/denyassignments/write",
    ):
        got = _cls(_syn(actions=[action]))
        assert got == "privilege_escalation", f"{action}: expected privilege_escalation, got {got}"


def test_escalation_through_wildcards() -> None:
    for action in ("Microsoft.Authorization/*", "Microsoft.Authorization/*/write", "*/write"):
        got = _cls(_syn(actions=[action]))
        # "*/write" also grants Authorization write, so it is escalation too.
        assert got == "privilege_escalation", f"{action}: expected privilege_escalation, got {got}"


def test_delete_only_is_not_escalation() -> None:
    for action in (
        "Microsoft.Authorization/roleAssignments/delete",
        "Microsoft.Authorization/*/delete",
        "Microsoft.Authorization/denyAssignments/delete",
    ):
        got = _cls(_syn(actions=[action]))
        assert got != "privilege_escalation", f"{action}: delete forms are not escalation, got {got}"
        assert got in CAPABILITY_BUCKETS


def test_rbac_administrator_is_escalation() -> None:
    # Learn: it holds roleAssignments/write and roleAssignments/delete.
    got = _cls(ROLES["Role Based Access Control Administrator"])
    assert got == "privilege_escalation", f"got {got}"


def test_not_actions_remove_escalation() -> None:
    # Contributor shape: all actions minus the Authorization write forms.
    got = _cls(_syn(actions=["*"], not_actions=["Microsoft.Authorization/*/write",
                                               "Microsoft.Authorization/elevateAccess/action"]))
    assert got == "resource_control_broad", f"got {got}"


def test_one_not_action_does_not_remove_other_escalation_paths() -> None:
    # Only roleAssignments/write is removed. roleDefinitions/write remains.
    got = _cls(_syn(actions=["*"], not_actions=["Microsoft.Authorization/roleAssignments/write"]))
    assert got == "privilege_escalation", f"roleDefinitions/write is still granted; got {got}"


# --- Broad and narrow -------------------------------------------------------

def test_star_write_is_broad() -> None:
    got = _cls(_syn(actions=["*/write", "*/read"]))
    # "*/write" includes Authorization/roleAssignments/write, so build a role
    # that removes the Authorization writes to test the broad rule alone.
    role = _syn(actions=["*/write"], not_actions=["Microsoft.Authorization/*/write",
                                                   "Microsoft.Authorization/elevateAccess/action"])
    assert _cls(role) == "resource_control_broad", f"got {_cls(role)}"
    assert got == "privilege_escalation"


def test_star_delete_is_broad() -> None:
    role = _syn(actions=["*/delete"])
    assert _cls(role) == "resource_control_broad", f"got {_cls(role)}"


def test_contributor_is_broad() -> None:
    got = _cls(ROLES["Contributor"])
    assert got == "resource_control_broad", f"got {got}"


def test_several_provider_wildcards_are_not_broad() -> None:
    # Rule 8: provider count does not make a role broad. Rule 15: this role
    # grants storage listKeys, so it is credential_access.
    role = _syn(actions=["Microsoft.Compute/*", "Microsoft.Network/*", "Microsoft.Storage/*"])
    got = _cls(role)
    assert got not in ("resource_control_broad", "privilege_escalation"), f"got {got}"
    narrow = _cls(_syn(actions=["Microsoft.Network/*", "Microsoft.Web/serverfarms/*"]))
    assert narrow == "resource_control_narrow", f"got {narrow}"


# --- credential_access (contract rule 15) ----------------------------------

_LISTKEYS = "Microsoft.Storage/storageAccounts/listKeys/action"


def test_credential_wildcard_grants() -> None:
    assert _cls(_syn(actions=["Microsoft.Storage/storageAccounts/*"])) == "credential_access"
    assert _cls(_syn(actions=[_LISTKEYS])) == "credential_access"
    assert _cls(_syn(data_actions=["Microsoft.KeyVault/vaults/*"])) == "credential_access"


def test_credential_removed_by_not_actions() -> None:
    # The notAction removes every storage account action. This tests the
    # notAction mechanism. (A single listKeys notAction would leave
    # regenerateKey and the SAS operations.)
    role = _syn(actions=["Microsoft.Storage/storageAccounts/*"],
                not_actions=["Microsoft.Storage/storageAccounts/*/action"])
    got = _cls(role)
    assert got != "credential_access", f"all storage actions are removed; got {got}"
    assert got in CAPABILITY_BUCKETS


def test_key_vault_control_plane_is_not_credential_access() -> None:
    got = _cls(_syn(actions=["Microsoft.KeyVault/vaults/write"]))
    assert got != "credential_access", f"got {got}"


def test_credential_precedence_and_neighbours() -> None:
    assert _cls(ROLES["Owner"]) == "privilege_escalation"
    assert _cls(ROLES["Contributor"]) == "resource_control_broad"
    assert _cls(ROLES["Storage Blob Data Contributor"]) == "data_write"
    assert _cls(ROLES["Key Vault Reader"]) == "data_read"


def test_credential_weight_equals_broad() -> None:
    w = load_risk_config().role_weights
    assert w["credential_access"] == 35 == w["resource_control_broad"]


def test_secrets_user_scores_between_blob_contributor_and_contributor() -> None:
    # Same scope and principal means the scope and principal terms are equal.
    # So the order of the scores is the order of the bucket weights.
    w = load_risk_config().role_weights
    secrets = w[_cls(ROLES["Key Vault Secrets User"])]
    blob = w[_cls(ROLES["Storage Blob Data Contributor"])]
    contrib = w[_cls(ROLES["Contributor"])]
    assert secrets > blob, f"Secrets User {secrets} must exceed Blob Data Contributor {blob}"
    assert secrets <= contrib, f"Secrets User {secrets} must not exceed Contributor {contrib}"


# --- security_visibility is gone; Learn roles ------------------------------

def test_monitoring_and_security_reader_are_read_only() -> None:
    for name in ("Monitoring Reader", "Security Reader"):
        got = _cls(ROLES[name])
        assert got == "read_only", f"{name}: expected read_only, got {got}"


def test_security_visibility_removed_from_code() -> None:
    assert "security_visibility" not in CAPABILITY_BUCKETS
    assert "security_visibility" not in load_risk_config().role_weights


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
    print("ok - bucket rule assertions passed")
