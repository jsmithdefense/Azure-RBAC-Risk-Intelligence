"""
Judge tests for v0.3.0, CR-22, section "Credential list" (C1 to C6).

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- C2 names the operations `list` and `assign`. The tests use other providers
  only. The class "before C1" is a value that the judge took from the code
  before CR-22.
- C3: the digest of config/role_taxonomy.json is in
  tests/test_v030_cr20_outputs.py (test_n18_nothing_else_changes). This file
  compares the packaged file with the classifier, role by role.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

cs, js, pid = c22.cs, c22.js, c22.pid

_PERMISSIONS = "https://learn.microsoft.com/azure/role-based-access-control/permissions/"
_IDENTITY = "https://learn.microsoft.com/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities"
_MI = "microsoft.managedidentity/userassignedidentities/"
NEW_OPERATIONS = {
    "microsoft.web/sites/config/list/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    "microsoft.web/sites/slots/config/list/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    "microsoft.apimanagement/service/namedvalues/listvalue/action": _PERMISSIONS + "integration#microsoftapimanagement",
    "microsoft.eventhub/namespaces/authorizationrules/listkeys/action": _PERMISSIONS + "integration#microsofteventhub",
    "microsoft.servicebus/namespaces/authorizationrules/listkeys/action": _PERMISSIONS + "integration#microsoftservicebus",
    "microsoft.relay/namespaces/authorizationrules/listkeys/action": _PERMISSIONS + "integration#microsoftrelay",
    _MI + "federatedidentitycredentials/write": _IDENTITY,
    _MI + "assign/action": _IDENTITY,
    _MI + "*/assign/action": _IDENTITY,
}
# The classes before CR-22.
C3_ROLES = {
    "API Management Service Contributor": "resource_control_narrow",
    "Azure Event Hubs Data Owner": "data_write",
    "Azure Red Hat OpenShift Federated Credential": "resource_control_narrow",
    "Azure Red Hat OpenShift Machine API Operator": "resource_control_narrow",
    "Azure Relay Owner": "data_write",
    "Azure Service Bus Data Owner": "data_write",
    "Defender Serverless Scanner": "resource_control_narrow",
    "Logic Apps Standard Developer": "resource_control_narrow",
    "Managed Identity Contributor": "resource_control_narrow",
    "Managed Identity Federated Identity Credential Contributor": "resource_control_narrow",
    "Managed Identity Operator": "resource_control_narrow",
}


def _explain(actions, but=(), data=()):
    from arri.role_taxonomy_generator import explain_role_basis

    return explain_role_basis(cs.custom("judge-role", {"actions": list(actions), "notActions": list(but), "dataActions": list(data)}))


# ===========================================================================
# C1. The nine operations
# ===========================================================================


def test_c1_the_nine_keys_and_their_sources() -> None:
    from arri.role_taxonomy_generator import CREDENTIAL_OPERATIONS

    got = {op: CREDENTIAL_OPERATIONS.get(op) for op in NEW_OPERATIONS}
    assert got == NEW_OPERATIONS, f"C1: {({k: v for k, v in got.items() if v != NEW_OPERATIONS[k]})}"


@pytest.mark.parametrize("op", sorted(NEW_OPERATIONS))
def test_c1_a_role_with_one_operation(op) -> None:
    for text in (op, op.upper(), op.replace("microsoft.", "Microsoft.")):
        out = _explain(["*/read", text])
        assert out["bucket"] == "credential_access", f"C1: {text}: {out}"
        assert out["trigger"].lower() == op, f"C1: the trigger of {text} is {out['trigger']!r}"
        assert (out["basis"], out["source"]) == ("microsoft_documented", NEW_OPERATIONS[op]), f"C1: {text}: {out}"


def test_c1_a_wildcard_and_a_not_action() -> None:
    """A wildcard can hold the operation, and a NotActions entry can remove it."""
    assert _explain(["Microsoft.ManagedIdentity/userAssignedIdentities/*"])["bucket"] == "credential_access"
    out = _explain(["Microsoft.Web/sites/write", "Microsoft.Web/sites/config/list/action"], but=["Microsoft.Web/sites/config/list/action"])
    assert out["bucket"] == "resource_control_narrow", f"C1: the NotActions entry has no effect: {out}"


def test_c1_the_identity_itself_is_not_a_credential() -> None:
    """Only the two operations that let the holder act as the identity count."""
    out = _explain(["Microsoft.ManagedIdentity/userAssignedIdentities/read", "Microsoft.ManagedIdentity/userAssignedIdentities/write"])
    assert out["bucket"] == "resource_control_narrow", f"C1: {out}"
    out = _explain(["Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read"])
    assert out["bucket"] == "read_only", f"C1: {out}"


# ===========================================================================
# C2. Generic names of other providers
# ===========================================================================


@pytest.mark.parametrize(
    ("op", "bucket"),
    [
        ("Microsoft.JudgeProvider/things/list/action", "read_only"),
        ("Microsoft.JudgeProvider/things/parts/config/list/action", "read_only"),
        ("Microsoft.JudgeProvider/things/assign/action", "resource_control_narrow"),
        ("Microsoft.JudgeProvider/things/parts/assign/action", "resource_control_narrow"),
        ("Microsoft.JudgeProvider/*/assign/action", "resource_control_narrow"),
    ],
)
def test_c2_generic_names_of_other_providers(op, bucket) -> None:
    out = _explain(["*/read", op])
    assert out["bucket"] == bucket, f"C2: {op} gives {out}"
    assert out["basis"] == "tool_judgment" or bucket != "read_only", f"C2: {op} gives {out}"


def test_c2_a_role_of_an_other_provider_does_not_get_the_last_tier() -> None:
    """A generic `list` action is ARRI's judgment. Thus R2 keeps the tier "other"."""
    from arri import risk_model as rm

    out = _explain(["*/read", "Microsoft.JudgeProvider/things/list/action"])
    assert rm.checked_tier(out["bucket"], None, out["basis"]) == "other", out


# ===========================================================================
# C3. The packaged roles
# ===========================================================================


def test_c3_exactly_11_packaged_roles_change() -> None:
    from arri import risk_model as rm
    from arri.role_taxonomy_generator import build_role_taxonomy_from_definitions

    packaged = json.loads((c22.SRC / "config" / "role_taxonomy.json").read_text(encoding="utf-8"))
    made = build_role_taxonomy_from_definitions(js.builtin_roles().values())
    differ = sorted(name for name in set(made) | set(packaged) if made.get(name) != packaged.get(name))
    assert not differ, f"C3: role_taxonomy.json is not the result of the classifier for {differ}"
    for name, old in C3_ROLES.items():
        assert made[name] == "credential_access", f"C3: {name} is {made[name]}"
        assert rm.access_tier(made[name]) == rm.access_tier(old) == "other", f"C3: the tier of {name} changed"


def test_c3_a_scan_shows_the_operation(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(c22.S1, "judge-sub-one")])
    t.add(c22.P(1), "User", "Managed Identity Operator", js.sub_scope(c22.S1))
    run = cs.scan(monkeypatch, tmp_path, t)
    a = cs.first_assignment(run, c22.P(1))
    assert (a["classification"], a["access_tier"], a["basis"]) == ("credential_access", "other", "microsoft_documented"), a
    assert a["triggering_action"].lower() == _MI + "*/assign/action", a
    assert run.principal(c22.P(1))["capabilities"] == ["credential_access"]


# ===========================================================================
# C4. The meaning of the class
# ===========================================================================


def test_c4_meaning_of_credential_access() -> None:
    from arri import risk_model as rm

    text = c22.flat(rm.CAPABILITY_BUCKETS["credential_access"])
    for label, pattern in {
        "attaching a managed identity": r"attach\w*\b.{0,40}managed identity",
        "adding a federated credential": r"federated (identity )?credential",
        "why": r"act as (that|the) identity",
        "attaching also needs a compute resource": r"attach[^.]{0,80}compute resource|compute resource[^.]{0,80}attach",
    }.items():
        assert re.search(pattern, text, re.I), f"C4: the text does not say {label}: {text}"


# ===========================================================================
# C5. Two operations that are not in the list
# ===========================================================================


def test_c5_two_operations_stay_out_of_the_list() -> None:
    """The list is ARRI's own. The approved change has nine operations."""
    from arri.role_taxonomy_generator import CREDENTIAL_OPERATIONS

    assert set(NEW_OPERATIONS) <= set(CREDENTIAL_OPERATIONS), "C1: the nine operations are not in the list"
    for op in (
        "microsoft.apimanagement/service/workspaces/namedvalues/listvalue/action",
        "microsoft.notificationhubs/namespaces/authorizationrules/listkeys/action",
    ):
        assert op not in CREDENTIAL_OPERATIONS, f"C5: {op}"


# ===========================================================================
# C6. A NotActions entry for the assign operation
# ===========================================================================

_STAR = "Microsoft.ManagedIdentity/userAssignedIdentities/*/assign/action"


@pytest.mark.parametrize(
    "entry",
    ["Microsoft.ManagedIdentity/userAssignedIdentities/assign/action", "microsoft.managedidentity/*/ASSIGN/action", "Microsoft.ManagedIdentity/*", _STAR],
)
def test_c6_a_not_action_removes_the_two_spellings(entry) -> None:
    out = _explain(["*/read", _STAR], but=[entry])
    assert out["bucket"] != "credential_access", f"C6: the NotActions entry {entry} has no effect: {out}"


def test_c6_an_other_not_action_removes_nothing() -> None:
    for entry in ("Microsoft.ManagedIdentity/userAssignedIdentities/write", "Microsoft.JudgeProvider/*"):
        out = _explain(["*/read", _STAR], but=[entry])
        assert (out["bucket"], out["trigger"].lower()) == ("credential_access", _STAR.lower()), f"C6: {entry}: {out}"
    # The other way to act as the identity stays.
    out = _explain(
        ["Microsoft.ManagedIdentity/userAssignedIdentities/*"],
        but=["Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"],
    )
    assert out["bucket"] == "credential_access", f"C6: the federated credential: {out}"


def test_c6_a_not_action_of_an_other_block_removes_nothing() -> None:
    """Azure applies NotActions in one permission block only."""
    from arri.role_taxonomy_generator import explain_role_basis

    role = cs.custom("judge-role", {"actions": [_STAR]})
    other = cs.custom("judge-role", {"actions": ["*/read"], "notActions": [_STAR]})
    role["permissions"] = role["permissions"] + other["permissions"]
    assert explain_role_basis(role)["bucket"] == "credential_access"
