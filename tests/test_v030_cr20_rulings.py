"""
Judge tests for v0.3.0, CR-20: the lead rulings N21 to N25.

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
# N21. A listed role that keeps full control
# ===========================================================================

_GOOD = _block(allow(USER))
FULL_CONTROL = {
    "star_block": (_block(None, "*", not_actions=_NO_ADMIN), _GOOD),
    "star_in_the_limited_block": (_block(allow(USER), "*", not_actions=_ONLY_RA_WRITE),),
    "all_write": (_GOOD, _block(None, "*/write", not_actions=_NO_ADMIN)),
    "all_delete": (_GOOD, _block(None, "*/delete", not_actions=_NO_ADMIN)),
}
ORDINARY = {
    "one_block": (_GOOD,),
    "a_narrow_second_block": (_GOOD, _block(None, "Microsoft.Compute/*")),
    "a_narrow_write": (_GOOD, _block(None, "Microsoft.Storage/*/write", "*/read")),
}


def _listed(monkeypatch, tmp_path, blocks) -> dict:
    """
    U1 has the listed role. U2 can assign only that role. U3 can assign only a
    role that can assign only the listed role.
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
    return {u: (a["access_tier"], a["condition"]) for u in (U1, U2, U3) for a in [cs.first_assignment(run, u)]}


@pytest.mark.parametrize("name", list(FULL_CONTROL))
def test_n21_a_limited_role_with_full_control_makes_the_list_fail(monkeypatch, tmp_path, name) -> None:
    got = _listed(monkeypatch, tmp_path, FULL_CONTROL[name])
    # The role is limited (N7), but its tier is full_control (N9).
    assert got[U1] == ("full_control", cs.limited(["role_definition"], [USER])), f"N9: {name}: {got[U1]}"
    assert got[U2] == ("change_access", cs.not_evaluated("assignment")), f"N21: {name}: {got[U2]}"
    assert got[U3] == ("change_access", cs.not_evaluated("assignment")), f"N21: {name}, two steps: {got[U3]}"


@pytest.mark.parametrize("name", list(ORDINARY))
def test_n21_an_ordinary_limited_role_passes(monkeypatch, tmp_path, name) -> None:
    got = _listed(monkeypatch, tmp_path, ORDINARY[name])
    assert got[U1] == (cs.LIMITED, cs.limited(["role_definition"], [USER])), f"{name}: {got[U1]}"
    assert got[U2] == (cs.LIMITED, cs.limited(["assignment"], [USER, "judge-listed"])), f"N21: {name}: {got[U2]}"
    assert got[U3] == (cs.LIMITED, cs.limited(["assignment"], ["judge-step"])), f"N21: {name}, two steps: {got[U3]}"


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
    "full_control": (
        (_block(allow(BLOB)), _block(None, "*", not_actions=_NO_ADMIN)),
        "full_control",
        cs.limited(["role_definition"], [BLOB]),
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
