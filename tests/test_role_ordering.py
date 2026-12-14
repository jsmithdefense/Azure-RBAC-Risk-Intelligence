"""
This test examines the role classifier. It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_role_ordering

The test uses role definitions that come from Microsoft Learn. They are in
tests/fixtures/learn_builtin_roles.json. Each entry has a source_url. The test
does not read the builtin export in data/, and it does not read the taxonomy.
It calls the classifier on the permissions only.

The test compares roles by weight, not by bucket name, except where the
contract names a bucket. Thus it does not fix exact weights.

Tests marked "added by judge" are extra properties. Each has a reason.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from arri.config_loader import load_risk_config
from arri.risk_model import CAPABILITY_BUCKETS
from arri.role_taxonomy_generator import classify_role_definition

_FIXTURE = Path(__file__).parent / "fixtures" / "learn_builtin_roles.json"

_WRITE_BUCKETS = (
    "privilege_escalation",
    "resource_control_broad",
    "resource_control_narrow",
    "data_write",
)


def _load_roles() -> dict:
    roles = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    return {r["roleName"]: r for r in roles}


ROLES = _load_roles()
WEIGHTS = load_risk_config().role_weights


def _bucket(role_name: str) -> str:
    bucket = classify_role_definition(ROLES[role_name])
    assert bucket in CAPABILITY_BUCKETS, (
        f"{role_name}: classifier returned {bucket!r}, which is not a key of "
        f"CAPABILITY_BUCKETS {sorted(CAPABILITY_BUCKETS)}"
    )
    return bucket


def _weight(role_name: str) -> int:
    return WEIGHTS[_bucket(role_name)]


def _synthetic(actions=(), not_actions=(), data_actions=(), not_data_actions=()) -> dict:
    return {
        "roleName": "Synthetic Role",
        "permissions": [
            {
                "actions": list(actions),
                "notActions": list(not_actions),
                "dataActions": list(data_actions),
                "notDataActions": list(not_data_actions),
            }
        ],
    }


def _renamed(role_name: str) -> dict:
    role = copy.deepcopy(ROLES[role_name])
    role["roleName"] = "Renamed Role X"
    return role


def _lowercased(role_name: str) -> dict:
    role = copy.deepcopy(ROLES[role_name])
    for perm in role["permissions"]:
        for key in ("actions", "notActions", "dataActions", "notDataActions"):
            perm[key] = [a.lower() for a in perm[key]]
    return role


# --- A. Order by weight ----------------------------------------------------

def test_a_owner_contributor_reader_order() -> None:
    owner, contrib, reader = _weight("Owner"), _weight("Contributor"), _weight("Reader")
    assert owner > contrib > reader, (
        f"expected Owner > Contributor > Reader by weight, got "
        f"Owner={owner} ({_bucket('Owner')}), Contributor={contrib} "
        f"({_bucket('Contributor')}), Reader={reader} ({_bucket('Reader')})"
    )


def test_a_tag_contributor_below_contributor() -> None:
    tag, contrib = _weight("Tag Contributor"), _weight("Contributor")
    assert tag < contrib, (
        f"expected Tag Contributor < Contributor by weight, got "
        f"Tag Contributor={tag} ({_bucket('Tag Contributor')}), "
        f"Contributor={contrib} ({_bucket('Contributor')})"
    )


def test_a_access_admin_roles_are_privilege_escalation() -> None:
    for name in ("User Access Administrator", "Role Based Access Control Administrator"):
        assert _bucket(name) == "privilege_escalation", (
            f"{name} must be privilege_escalation, got {_bucket(name)}"
        )


# --- B. No name lookup -----------------------------------------------------

def test_b_classification_does_not_use_role_name() -> None:
    for name in ("Owner", "Contributor", "Reader", "User Access Administrator"):
        expected = _bucket(name)
        got = classify_role_definition(_renamed(name))
        assert got == expected, (
            f"{name} renamed to 'Renamed Role X' must keep bucket {expected}, got {got}"
        )


# --- C. Wildcard -----------------------------------------------------------

def test_c_star_without_not_actions_is_privilege_escalation() -> None:
    got = classify_role_definition(_synthetic(actions=["*"]))
    assert got == "privilege_escalation", (
        f"actions ['*'] with no notActions can write role assignments; "
        f"expected privilege_escalation, got {got}"
    )
    # Owner has the same permissions as this role.
    assert _bucket("Owner") == "privilege_escalation", (
        f"Owner must be privilege_escalation, got {_bucket('Owner')}"
    )


def test_c_contributor_is_broad_not_escalation() -> None:
    got = _bucket("Contributor")
    assert got == "resource_control_broad", (
        f"Contributor (* minus Authorization write/delete) must be "
        f"resource_control_broad, got {got}"
    )


# --- D. Read-only IAM ------------------------------------------------------

def test_d_iam_read_is_not_privilege_escalation() -> None:
    for actions in (
        ["Microsoft.Authorization/roleAssignments/read"],
        ["Microsoft.Authorization/*/read"],
    ):
        got = classify_role_definition(_synthetic(actions=actions))
        assert got != "privilege_escalation", (
            f"a role with only {actions} can only read IAM; got {got}"
        )


# --- E. Monitoring Reader and Support --------------------------------------

def test_e_monitoring_reader_is_not_a_write_bucket() -> None:
    got = _bucket("Monitoring Reader")
    assert got not in _WRITE_BUCKETS, (
        f"Monitoring Reader must not be a write bucket {_WRITE_BUCKETS}, got {got}"
    )


def test_e_reader_with_support_stays_read_style() -> None:
    # Learn: Monitoring Reader holds */read and Support/*. It has no dataActions.
    # So it is read_only.
    got = _bucket("Monitoring Reader")
    assert got == "read_only", f"Monitoring Reader must be read_only, got {got}"
    # Learn: Log Analytics Reader has the dataAction
    # workspaces/jobs/export/action. A dataAction is data plane (rule 9).
    # So it is data_read. It is not a write bucket.
    got = _bucket("Log Analytics Reader")
    assert got == "data_read", f"Log Analytics Reader must be data_read, got {got}"
    assert got not in _WRITE_BUCKETS
    synthetic = classify_role_definition(
        _synthetic(actions=["*/read", "Microsoft.Support/*"])
    )
    assert synthetic == "read_only", (
        f"actions ['*/read','Microsoft.Support/*'] must be read_only, got {synthetic}"
    )


# --- F. Data plane split ---------------------------------------------------

def test_f_blob_data_split() -> None:
    reader, contrib = _bucket("Storage Blob Data Reader"), _bucket("Storage Blob Data Contributor")
    assert reader == "data_read", f"Storage Blob Data Reader must be data_read, got {reader}"
    assert contrib == "data_write", f"Storage Blob Data Contributor must be data_write, got {contrib}"
    assert WEIGHTS["data_read"] < WEIGHTS["data_write"], (
        f"weight(data_read)={WEIGHTS['data_read']} must be below "
        f"weight(data_write)={WEIGHTS['data_write']}"
    )


def test_f_queue_data_split() -> None:
    reader, contrib = _bucket("Storage Queue Data Reader"), _bucket("Storage Queue Data Contributor")
    assert reader == "data_read", f"Storage Queue Data Reader must be data_read, got {reader}"
    assert contrib == "data_write", f"Storage Queue Data Contributor must be data_write, got {contrib}"


def test_f_table_data_split() -> None:
    # added by judge: a third pair guards against a Blob-only rule.
    reader, contrib = _bucket("Storage Table Data Reader"), _bucket("Storage Table Data Contributor")
    assert reader == "data_read", f"Storage Table Data Reader must be data_read, got {reader}"
    assert contrib == "data_write", f"Storage Table Data Contributor must be data_write, got {contrib}"


# --- G. "/action" is not always a write ------------------------------------

def test_g_search_style_action_is_not_a_write() -> None:
    # Learn: Monitoring Reader holds */read plus
    # Microsoft.OperationalInsights/workspaces/search/action. That action runs
    # a log query. It does not change a resource. Log Analytics Reader also
    # holds analytics/query/action. Neither role may be resource_control_*.
    for name in ("Monitoring Reader", "Log Analytics Reader"):
        got = _bucket(name)
        assert got not in ("resource_control_broad", "resource_control_narrow"), (
            f"{name} has only read and query-style /action permissions; "
            f"it must not be resource_control_*, got {got}"
        )


def test_g_list_keys_is_not_below_narrow_control() -> None:
    # Learn: Storage Account Key Operator Service Role holds only
    # storageAccounts/listkeys/action and regeneratekey/action. A key gives
    # full data access to the account. So its weight must not be lower than
    # resource_control_narrow.
    name = "Storage Account Key Operator Service Role"
    weight, narrow = _weight(name), WEIGHTS["resource_control_narrow"]
    assert weight >= narrow, (
        f"{name} (bucket {_bucket(name)}, weight {weight}) must not weigh "
        f"less than resource_control_narrow ({narrow})"
    )


# --- H. Provider count is not power ----------------------------------------

def test_h_tag_contributor_is_not_broad() -> None:
    # Learn: Tag Contributor writes only Resources/tags, Resources/deployments,
    # Insights/alertRules and Support. Four providers do not make it broad.
    got = _bucket("Tag Contributor")
    assert got != "resource_control_broad", (
        f"Tag Contributor must not be resource_control_broad, got {got}"
    )


# --- Added by judge --------------------------------------------------------

def test_x_star_with_unrelated_not_actions_is_escalation() -> None:
    # added by judge: a notAction that does not cover Authorization must not
    # remove the escalation. Only a notAction on role assignments does.
    got = classify_role_definition(
        _synthetic(actions=["*"], not_actions=["Microsoft.Compute/virtualMachines/delete"])
    )
    assert got == "privilege_escalation", (
        f"['*'] minus a Compute delete can still write role assignments; got {got}"
    )


def test_x_reservations_administrator_is_escalation() -> None:
    # added by judge: Learn shows it holds Authorization/roleAssignments/write.
    # An explicit write action (not a wildcard) must also count.
    got = _bucket("Reservations Administrator")
    assert got == "privilege_escalation", (
        f"Reservations Administrator holds roleAssignments/write; got {got}"
    )


def test_x_rename_does_not_change_other_roles() -> None:
    # added by judge: B for more roles, including data roles and RBAC Admin.
    for name in (
        "Role Based Access Control Administrator",
        "Storage Blob Data Reader",
        "Storage Blob Data Contributor",
        "Tag Contributor",
        "Monitoring Reader",
    ):
        expected = _bucket(name)
        got = classify_role_definition(_renamed(name))
        assert got == expected, f"{name} renamed must keep bucket {expected}, got {got}"


def test_x_action_case_does_not_matter() -> None:
    # added by judge: the contract says action case may vary.
    for name in ("Owner", "Contributor", "Reader", "User Access Administrator",
                 "Storage Blob Data Contributor"):
        expected = _bucket(name)
        got = classify_role_definition(_lowercased(name))
        assert got == expected, (
            f"{name} with lower-case actions must keep bucket {expected}, got {got}"
        )


def test_x_missing_keys_do_not_crash() -> None:
    # added by judge: the contract says keys may be missing.
    for role in ({}, {"roleName": "X"}, {"permissions": []}, {"permissions": [{}]}):
        got = classify_role_definition(role)
        assert got in CAPABILITY_BUCKETS, f"role {role!r}: got {got!r}, not a bucket"


def test_x_read_style_learn_roles_are_not_writes() -> None:
    # added by judge: these Learn roles hold only read actions (and Support
    # or alert rules). None may land in a write bucket.
    for name in ("Reader", "Security Reader", "Cost Management Reader",
                 "Key Vault Reader", "Log Analytics Reader"):
        got = _bucket(name)
        assert got not in _WRITE_BUCKETS, (
            f"{name} must not be a write bucket {_WRITE_BUCKETS}, got {got}"
        )


def test_x_data_write_below_resource_control_broad() -> None:
    # added by judge: Blob Data Contributor changes data in one service.
    # Contributor changes every resource. Contributor must weigh more.
    contrib, blob = _weight("Contributor"), _weight("Storage Blob Data Contributor")
    assert contrib > blob, (
        f"Contributor ({contrib}) must weigh more than "
        f"Storage Blob Data Contributor ({blob})"
    )


def test_x_data_write_with_only_data_actions_read_is_data_read() -> None:
    # added by judge: only dataActions decide the data plane. A role with a
    # blob read dataAction and no write is data_read.
    got = classify_role_definition(
        _synthetic(data_actions=["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"])
    )
    assert got == "data_read", f"a role with only a blob read dataAction must be data_read, got {got}"


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
    print("ok - role ordering assertions passed")
