"""
Judge tests for v0.3.0, CR-20: the lead rulings N22 to N25, N27 to N29 and N31.
N27 replaces N9, and N28 replaces N21.

N26 (brackets around each clause) is in tests/test_v030_cr20_conditions.py.

No test calls Azure, Microsoft Graph or a model.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "cr20" / "judge_support.py"
_NAME = "_arri_judge_cr20_support"
if _NAME in sys.modules:
    cs = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _SUPPORT)
    cs = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = cs
    _spec.loader.exec_module(cs)

js, pid, gid, allow = cs.js, cs.pid, cs.gid, cs.allow
S1, S2 = cs.S1, cs.S2
USER, BLOB, READER = cs.SECRETS_USER, cs.BLOB_READER, cs.READER
U1, U2, U3 = pid("21"), pid("22"), pid("23")
_RA_WRITE = "Microsoft.Authorization/roleAssignments/write"
_NO_ADMIN = ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action"]
_ONLY_RA_WRITE = [
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/denyAssignments/write",
    "Microsoft.Authorization/elevateAccess/action",
]


def _block(condition=None, *actions, not_actions=()) -> dict:
    out = {"actions": list(actions or (_RA_WRITE,)), "notActions": list(not_actions)}
    if condition is not None:
        out.update(condition=condition, conditionVersion="2.0")
    return out


def _kv_names() -> list[str]:
    return cs.listed_names(cs.LEARN[gid(cs.KV_ADMIN)]["conditions"][0]["condition"])


def _one_tenant(roles=None, **kwargs) -> cs.CondTenant:
    return cs.CondTenant([(S1, "judge-sub-one")], roles, **kwargs)


# ===========================================================================
# N27, N29, N31. Each action that touches access control
# ===========================================================================

_AUTH = "Microsoft.Authorization/"
_GOOD = _block(allow(USER))
# N27: a pattern that can match an operation in Microsoft.Authorization/ that
# is not a read, and that is not one of the four permitted operations.
# N29: only the text before the first * counts.
# N31: Microsoft.Management/ and Microsoft.ManagedServices/ count too.
TOUCHES = [
    "*",
    "*/write",
    "*/delete",
    "*/action",
    "Microsoft.*",
    "Microsoft.*/write",
    "Microsoft.Auth*",
    "*/roleAssignments/write",
    "*/locks/write",
    _AUTH + "*",
    _AUTH + "*/write",
    _AUTH + "*/action",
    _AUTH + "roleAssignments/*",
    _AUTH + "locks/*",
    _AUTH + "policyAssignments/*",
    # The PIM operations.
    _AUTH + "roleAssignmentScheduleRequests/write",
    _AUTH + "roleEligibilityScheduleRequests/write",
    _AUTH + "roleManagementPolicies/write",
    _AUTH + "policyAssignments/write",
    # The case does not count.
    "MICROSOFT.authorization/RoleAssignmentScheduleRequests/WRITE",
    "microsoft.AUTHORIZATION/*",
    "*/WRITE",
    # N29.
    "Microsoft.*/deployments/write",
    "*/deployments/write",
    "Microsoft.Authorization*/deployments/write",
    # N31.
    "Microsoft.Management/managementGroups/subscriptions/write",
    "Microsoft.Management/managementGroups/write",
    "Microsoft.Management/locks/write",
    "Microsoft.Management/managementGroups/*",
    "Microsoft.Management/*",
    "Microsoft.Management*",
    "microsoft.MANAGEMENT/managementgroups/subscriptions/WRITE",
    "Microsoft.ManagedServices/registrationAssignments/write",
    "Microsoft.ManagedServices/registrationDefinitions/write",
    "Microsoft.ManagedServices/registrationAssignments/*",
    "Microsoft.ManagedServices/*",
    "Microsoft.Managed*",
    "MICROSOFT.managedservices/RegistrationAssignments/Write",
]
PERMITTED = [
    _AUTH + "roleAssignments/write",
    _AUTH + "roleAssignments/delete",
    _AUTH + "locks/write",
    _AUTH + "locks/delete",
    "MICROSOFT.authorization/ROLEASSIGNMENTS/Write",
    "microsoft.AUTHORIZATION/RoleAssignments/DELETE",
    "microsoft.authorization/LOCKS/Write",
    # A read never counts.
    "*/read",
    "*/READ",
    _AUTH + "*/read",
    _AUTH + "roleAssignmentScheduleRequests/read",
    # An other resource provider.
    "Microsoft.Compute/*",
    "Microsoft.Storage/*/write",
    # N31: reads, and providers with a similar name.
    "Microsoft.Management/managementGroups/read",
    "Microsoft.Management/*/read",
    "Microsoft.ManagedServices/registrationAssignments/READ",
    "Microsoft.ManagedIdentity/userAssignedIdentities/write",
    "Microsoft.ManagedIdentity/*",
    "Microsoft.ManagementPartner/partners/write",
]


def _places(action: str) -> dict[str, tuple]:
    """Give the places of one action in a role: name -> (the blocks, the condition of the assignment)."""
    return {
        "same_block": ((_block(allow(USER), _RA_WRITE, action),), None),
        "second_block": ((_GOOD, _block(None, action)), None),
        "second_block_with_the_condition": ((_GOOD, _block(allow(USER), action)), None),
        "condition_on_the_assignment": ((_block(), _block(None, action)), allow(USER)),
        # The notActions leave only roleAssignments/write, or nothing.
        "not_actions_in_the_same_block": ((_block(allow(USER), _RA_WRITE, action, not_actions=_ONLY_RA_WRITE),), None),
        "not_actions_in_the_second_block": ((_GOOD, _block(None, action, not_actions=[_AUTH + "*"])), None),
        "not_actions_with_the_same_text": ((_GOOD, _block(None, action, not_actions=[action])), None),
    }


def _scan_places(monkeypatch, tmp_path, places: dict[str, tuple]) -> dict[str, tuple]:
    roles, t = {}, None
    for i, (name, (blocks, _)) in enumerate(places.items()):
        roles[pid(f"c{i}")] = cs.custom(f"judge-{name}", *blocks)
    t = _one_tenant(roles)
    for i, (name, (_, condition)) in enumerate(places.items()):
        t.add(pid(f"6{i}"), "User", f"judge-{name}", js.sub_scope(S1), role_guid=pid(f"c{i}"), condition=condition)
    run = cs.scan(monkeypatch, tmp_path, t)
    out = {}
    for i, name in enumerate(places):
        a = cs.first_assignment(run, pid(f"6{i}"))
        assert a["classification"] == "privilege_escalation", f"judge: {name}: {a}"
        out[name] = (a["access_tier"], a["condition"])
    return out


@pytest.mark.parametrize("action", TOUCHES)
def test_n27_an_action_that_touches_access_control_keeps_change_access(monkeypatch, tmp_path, action) -> None:
    for name, got in _scan_places(monkeypatch, tmp_path, _places(action)).items():
        on = "assignment" if name == "condition_on_the_assignment" else "role_definition"
        assert got == ("change_access", cs.not_evaluated(on)), f"N27: {action}: {name}: {got}"


@pytest.mark.parametrize("action", PERMITTED)
def test_n27_permitted_operations_and_reads(monkeypatch, tmp_path, action) -> None:
    places = _places(action)
    if action.lower() == _RA_WRITE.lower():
        del places["second_block"]  # N7: this block has no condition.
    for name, got in _scan_places(monkeypatch, tmp_path, places).items():
        on = "assignment" if name == "condition_on_the_assignment" else "role_definition"
        assert got == (cs.LIMITED, cs.limited([on], [USER])), f"N27: {action}: {name}: {got}"


def test_n27_the_role_alone(monkeypatch, tmp_path) -> None:
    """The reported hole: Microsoft.Authorization/* without the three other escalation operations."""
    blocks = _block(allow(USER), _AUTH + "*", not_actions=_ONLY_RA_WRITE)
    roles = {pid("c0"): cs.custom("judge-hidden-pim", blocks)}
    out = cs.explain(monkeypatch, _one_tenant(roles), "judge-hidden-pim")
    assert (out["access_tier"], out["condition"]) == ("change_access", cs.not_evaluated("role_definition")), out


# ===========================================================================
# N28. The actions of a listed role
# ===========================================================================

_STORAGE = "Microsoft.Storage/storageAccounts/write"
LISTED_FAILS = {
    "pim_write": (_block(None, _STORAGE, _AUTH + "roleAssignmentScheduleRequests/write"),),
    "pim_write_in_an_other_case": (_block(None, _STORAGE, "microsoft.AUTHORIZATION/roleassignmentSCHEDULErequests/Write"),),
    "pim_write_in_a_second_block": (_block(None, _STORAGE), _block(None, _AUTH + "roleEligibilityScheduleRequests/write")),
    "policy_write": (_block(None, _STORAGE, _AUTH + "policyAssignments/write"),),
    "all_actions": (_block(None, _STORAGE, "*/action"),),
    "all_actions_and_not_actions": (_block(None, _STORAGE, "*/action", not_actions=[_AUTH + "*"]),),
    "locks_wildcard": (_block(None, _STORAGE, _AUTH + "locks/*"),),
    # The role has a list of roles, but also a wildcard or a PIM write.
    "limited_and_pim_write": (_GOOD, _block(None, _AUTH + "roleAssignmentScheduleRequests/write")),
    "limited_and_star": (_GOOD, _block(None, "*", not_actions=_NO_ADMIN)),
    "limited_star": (_block(allow(USER), "*", not_actions=_ONLY_RA_WRITE),),
    "limited_and_all_write": (_GOOD, _block(None, "*/write", not_actions=_NO_ADMIN)),
    "limited_and_all_delete": (_GOOD, _block(None, "*/delete", not_actions=_NO_ADMIN)),
    # N29 and N31.
    "deployments_wildcard": (_block(None, _STORAGE, "Microsoft.*/deployments/write"),),
    "move_of_a_subscription": (_block(None, _STORAGE, "Microsoft.Management/managementGroups/subscriptions/write"),),
    "management_wildcard": (_block(None, _STORAGE, "Microsoft.Management/*"),),
    "lighthouse": (_block(None, _STORAGE, "Microsoft.ManagedServices/registrationAssignments/write"),),
    "lighthouse_wildcard": (_block(None, _STORAGE, "Microsoft.ManagedServices/*"),),
    "limited_and_move_of_a_subscription": (_GOOD, _block(None, "Microsoft.Management/managementGroups/subscriptions/write")),
    "limited_and_lighthouse": (_GOOD, _block(None, "Microsoft.ManagedServices/registrationAssignments/write")),
}
LISTED_PASSES = {
    "locks": (_block(None, _STORAGE, _AUTH + "locks/write", _AUTH + "locks/delete"),),
    "locks_in_an_other_case": (_block(None, _STORAGE, "microsoft.AUTHORIZATION/Locks/WRITE"),),
    "delete_of_role_assignments": (_block(None, _STORAGE, _AUTH + "roleAssignments/delete"),),
    "reads": (_block(None, _STORAGE, "*/read", _AUTH + "*/read"),),
    "limited": (_GOOD,),
    "limited_and_locks": (_GOOD, _block(None, _AUTH + "locks/write", _AUTH + "locks/delete", "*/read")),
    "limited_and_a_narrow_second_block": (_GOOD, _block(None, "Microsoft.Compute/*")),
    "limited_and_a_narrow_write": (_GOOD, _block(None, "Microsoft.Storage/*/write", "*/read")),
    "reads_of_the_two_namespaces": (_block(None, _STORAGE, "Microsoft.Management/*/read", "Microsoft.ManagedServices/*/read"),),
    "managed_identity": (_block(None, _STORAGE, "Microsoft.ManagedIdentity/*"),),
}


def _listed(monkeypatch, tmp_path, blocks) -> dict:
    """
    U1 has the listed role. U2 can assign only that role and USER. U3 can
    assign only a role that can assign only the listed role.
    """
    roles = {
        pid("c0"): cs.custom("judge-listed", *blocks),
        pid("c1"): cs.custom("judge-step", _block(allow(pid("c0")))),
    }
    t = _one_tenant(roles)
    t.add(U1, "User", "judge-listed", js.sub_scope(S1), role_guid=pid("c0"))
    t.add(U2, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(USER, pid("c0")))
    t.add(U3, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(pid("c1")))
    run = cs.scan(monkeypatch, tmp_path, t)
    return {u: cs.first_assignment(run, u) for u in (U1, U2, U3)}


@pytest.mark.parametrize("name", list(LISTED_FAILS))
def test_n28_a_listed_role_that_touches_access_control_makes_the_list_fail(monkeypatch, tmp_path, name) -> None:
    got = _listed(monkeypatch, tmp_path, LISTED_FAILS[name])
    # The bucket must not be the cause, thus the test looks only at N28.
    assert got[U1]["classification"] not in ("resource_control_broad", "custom_or_unknown"), f"judge: {name}: {got[U1]}"
    for who in (U2, U3):
        a = got[who]
        assert (a["access_tier"], a["condition"]) == ("change_access", cs.not_evaluated("assignment")), f"N28: {name}: {who}: {a}"


@pytest.mark.parametrize("name", list(LISTED_PASSES))
def test_n28_an_ordinary_listed_role_passes(monkeypatch, tmp_path, name) -> None:
    got = _listed(monkeypatch, tmp_path, LISTED_PASSES[name])
    for who, names in ((U2, [USER, "judge-listed"]), (U3, ["judge-step"])):
        a = got[who]
        assert (a["access_tier"], a["condition"]) == (cs.LIMITED, cs.limited(["assignment"], names)), f"N28: {name}: {who}: {a}"


def test_n28_n31_built_in_roles_that_touch_access_control(monkeypatch, tmp_path) -> None:
    t = _one_tenant()
    for who, role in ((U1, "Resource Policy Contributor"), (U2, "Security Admin"), (U3, "Management Group Contributor")):
        t.add(who, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(USER, role))
    run = cs.scan(monkeypatch, tmp_path, t)
    for who in (U1, U2, U3):
        a = cs.first_assignment(run, who)
        assert (a["access_tier"], a["condition"]) == ("change_access", cs.not_evaluated("assignment")), f"N28/N31: {a}"


@pytest.mark.parametrize("role", ["Azure Migrate Owner", "Azure Local Migrate Owner"])
def test_n28_the_migrate_owner_roles_stay_limited(monkeypatch, tmp_path, role) -> None:
    (texts,) = [[i["condition"] for i in r["conditions"]] for r in cs.LEARN_LIMITED.values() if r["roleName"] == role]
    t = _one_tenant()
    t.add(U1, "User", role, js.sub_scope(S1))
    t.add(U2, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(role))
    run = cs.scan(monkeypatch, tmp_path, t)
    names = sorted({n for text in texts for n in cs.listed_names(text)})
    want = {U1: cs.limited(["role_definition"], names), U2: cs.limited(["assignment"], [role])}
    for who, condition in want.items():
        a = cs.first_assignment(run, who)
        assert (a["access_tier"], a["condition"]) == (cs.LIMITED, condition), f"N28: {role}: {a}"


# ===========================================================================
# N22. One assignment from two subscriptions
# ===========================================================================


@pytest.mark.parametrize("order", [(S1, S2), (S2, S1)], ids=["s1_first", "s2_first"])
@pytest.mark.parametrize("bad", [S1, S2], ids=["s1_fails", "s2_fails"])
@pytest.mark.parametrize("scope", [js.mg_scope("judge-mg"), js.mg_scope(js.TENANT)], ids=["management_group", "root"])
def test_n22_the_higher_tier_and_its_condition_win(monkeypatch, tmp_path, scope, bad, order) -> None:
    names = {S1: "judge-sub-one", S2: "judge-sub-two"}
    good = S2 if bad == S1 else S1
    t = cs.CondTenant([(s, names[s]) for s in order], fail={bad: "call"})
    t.add(U1, "User", cs.KV_ADMIN, scope, visible_in=list(order))
    # In the subscription with the failed read, the condition of the listed
    # role is not known. Thus the list fails there, and passes in the other.
    t.add(U2, "User", cs.RBAC_ADMIN, scope, visible_in=list(order), condition=allow(cs.KV_ADMIN))
    # The same access, seen only in the subscription with the good read.
    t.add(U3, "User", cs.RBAC_ADMIN, scope, visible_in=[good], condition=allow(cs.KV_ADMIN))
    run = cs.scan(monkeypatch, tmp_path, t)
    want = {
        U1: ("change_access", None),
        U2: ("change_access", cs.not_evaluated("assignment")),
        U3: (cs.LIMITED, cs.limited(["assignment"], [cs.KV_ADMIN])),
    }
    for who, (tier, condition) in want.items():
        for source, principal in (("result", run.principal(who)), ("report", run.rp(who))):
            (a,) = principal["assignments"]
            assert (a["access_tier"], a["condition"]) == (tier, condition), f"N22: {source}: {who}: {a}"
            assert principal["access_tier"] == tier, f"N22: {source}: {who}: {principal['access_tier']}"


# ===========================================================================
# N23. The block and the assignment give a list
# ===========================================================================


def test_n23_assignable_roles_is_the_union(monkeypatch, tmp_path) -> None:
    roles = {pid("c0"): cs.custom("judge-role", _block(allow(BLOB, READER)))}
    t = _one_tenant(roles)
    # The two lists share one role, then no role.
    t.add(U1, "User", "judge-role", js.sub_scope(S1), role_guid=pid("c0"), condition=allow(USER, BLOB))
    t.add(U2, "User", "judge-role", js.sub_scope(S1), role_guid=pid("c0"), condition=allow(USER))
    t.add(U3, "User", cs.KV_ADMIN, js.sub_scope(S1), condition=allow(BLOB))
    run = cs.scan(monkeypatch, tmp_path, t)
    both = ["assignment", "role_definition"]
    want = {U1: [USER, BLOB, READER], U2: [USER, BLOB, READER], U3: sorted({*_kv_names(), BLOB})}
    for who, names in want.items():
        a = cs.first_assignment(run, who)
        assert (a["access_tier"], a["condition"]) == (cs.LIMITED, cs.limited(both, names)), f"N23: {who}: {a}"


def test_n23_a_list_that_fails_adds_no_role(monkeypatch, tmp_path) -> None:
    roles = {
        pid("c0"): cs.custom("judge-bad-block", _block(allow(BLOB, cs.OWNER))),
        pid("c1"): cs.custom("judge-good-block", _block(allow(BLOB))),
    }
    t = _one_tenant(roles)
    t.add(U1, "User", "judge-bad-block", js.sub_scope(S1), role_guid=pid("c0"), condition=allow(USER))
    t.add(U2, "User", "judge-good-block", js.sub_scope(S1), role_guid=pid("c1"), condition=allow(USER, cs.OWNER))
    run = cs.scan(monkeypatch, tmp_path, t)
    both = ["assignment", "role_definition"]
    for who, names in ((U1, [USER]), (U2, [BLOB])):
        a = cs.first_assignment(run, who)
        assert (a["access_tier"], a["condition"]) == (cs.LIMITED, cs.limited(both, names)), f"N23: {who}: {a}"


# ===========================================================================
# N24. The condition of a role when the subscriptions differ
# ===========================================================================

_LOW = (_block(allow(USER)),)
HIGHER = {
    "no_condition": ((_block(),), "change_access", None),
    "deny_list": ((_block(cs.deny(cs.OWNER)),), "change_access", cs.not_evaluated("role_definition")),
    "pim_write": (
        (_block(allow(BLOB)), _block(None, "Microsoft.Authorization/roleAssignmentScheduleRequests/write")),
        "change_access",
        cs.not_evaluated("role_definition"),
    ),
}


def _role_items(run, role: str) -> list[tuple[str, str, object]]:
    out = []
    for source, data, key in (("result", run.result, "role_name"), ("report", run.report, "role")):
        (item,) = [r for r in data["role_classifications"] if r[key] == role]
        out.append((source, item["access_tier"], item["condition"]))
    return out


@pytest.mark.parametrize("high_sub", [S1, S2], ids=["s1_higher", "s2_higher"])
@pytest.mark.parametrize("name", list(HIGHER))
def test_n24_two_definitions_of_one_role_name(monkeypatch, tmp_path, name, high_sub) -> None:
    blocks, tier, condition = HIGHER[name]
    roles = {pid("c0"): cs.custom("judge-same-name", *blocks), pid("c1"): cs.custom("judge-same-name", *_LOW)}
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], roles)
    low_sub = S2 if high_sub == S1 else S1
    t.add(U1, "User", "judge-same-name", js.sub_scope(high_sub), role_guid=pid("c0"))
    t.add(U2, "User", "judge-same-name", js.sub_scope(low_sub), role_guid=pid("c1"))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U2)["access_tier"] == cs.LIMITED
    for source, got_tier, got_condition in _role_items(run, "judge-same-name"):
        assert (got_tier, got_condition) == (tier, condition), f"N24: {source}: {name}: {got_tier}, {got_condition}"


@pytest.mark.parametrize("bad", [S1, S2], ids=["s1_fails", "s2_fails"])
def test_n24_a_failed_read_in_one_subscription(monkeypatch, tmp_path, bad) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], fail={bad: "call"})
    for who, sub in ((U1, S1), (U2, S2)):
        t.add(who, "User", cs.KV_ADMIN, js.sub_scope(sub))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U1 if bad == S2 else U2)["access_tier"] == cs.LIMITED
    for source, tier, condition in _role_items(run, cs.KV_ADMIN):
        assert (tier, condition) == ("change_access", None), f"N24: {source}: {tier}, {condition}"


# ===========================================================================
# N25. The notice of explain_role
# ===========================================================================


def _note(data: dict, want) -> None:
    assert "condition_note" in data, f"N25: no key condition_note: {sorted(data)}"
    assert data["condition_note"] == want, f"N25: {data['condition_note']!r}"
    assert json.dumps(data).count(cs.NOTE) == (1 if want else 0), "N25: the notice is there more than one time"


@pytest.mark.parametrize("role", [cs.KV_ADMIN, cs.OWNER, READER])
def test_n25_explain_role_good_read(monkeypatch, role) -> None:
    _note(cs.explain(monkeypatch, _one_tenant(), role), None)


@pytest.mark.parametrize("mode", cs.PREVIEW_FAILURES)
def test_n25_explain_role_failed_read(monkeypatch, mode) -> None:
    for role in (cs.KV_ADMIN, READER):
        _note(cs.explain(monkeypatch, _one_tenant(fail={S1: mode}), role), cs.NOTE)


def test_n25_only_the_subscription_of_the_role_counts(monkeypatch) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], fail={S1: "call"})
    _note(cs.explain(monkeypatch, t, cs.KV_ADMIN, S2), None)
    _note(cs.explain(monkeypatch, t, cs.KV_ADMIN, S1), cs.NOTE)


@pytest.mark.parametrize("fail, want", [({}, None), ({S1: "call"}, cs.NOTE)], ids=["good", "failed"])
def test_n25_mcp_tool(monkeypatch, tmp_path, fail, want) -> None:
    cs.seams(monkeypatch, tmp_path, _one_tenant(fail=fail))
    data, _ = cs.mcp_tool("azure_rbac_explain_role", role_name=cs.KV_ADMIN)
    _note(data, want)
