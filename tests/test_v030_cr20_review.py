"""
Judge tests for v0.3.0, CR-20: the lead rulings after the verifier and the code
review, N30 and N36 to N38 (an incomplete preview reply), N32 and N36 (a known role
wins) and N33 (a ScanResult without role-level data).

N29 and N31 are in tests/test_v030_cr20_rulings.py. N34 and N35 are in
tests/test_v030_cr20_outputs.py. Q4 is in tests/test_v030_cr21_safety.py.

No test calls Azure, Microsoft Graph or a model.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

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
U1, U2, U3, U4 = pid("21"), pid("22"), pid("23"), pid("24")


def _guid(definition) -> str:
    return definition.name


# ===========================================================================
# N30. An incomplete preview reply is a failed read
# ===========================================================================

_GONE = object()
# N38: a block with None for its four lists, as a dict and as an SDK object.
_NONE_BLOCK = {"actions": None, "notActions": None, "dataActions": None, "notDataActions": None}
_NONE_OBJECT = SimpleNamespace(
    actions=None, not_actions=None, data_actions=None, not_data_actions=None, condition=None, condition_version=None
)
_GOOD_BLOCK = {"actions": ["*/read"], "notActions": [], "dataActions": [], "notDataActions": []}
BAD_FIELDS = {
    "id_none": ("id", None),
    "id_empty": ("id", ""),
    "id_absent": ("id", _GONE),
    "role_name_none": ("role_name", None),
    "role_name_empty": ("role_name", ""),
    "role_name_absent": ("role_name", _GONE),
    "permissions_none": ("permissions", None),
    "permissions_empty": ("permissions", []),
    "permissions_absent": ("permissions", _GONE),
    "none_block": ("permissions", [_NONE_BLOCK]),
    "none_block_of_the_sdk": ("permissions", [_NONE_OBJECT]),
    "none_block_after_a_good_block": ("permissions", [_GOOD_BLOCK, _NONE_BLOCK]),
    "none_block_before_a_good_block": ("permissions", [_NONE_BLOCK, _GOOD_BLOCK]),
}


def _break(field: str, value, role: str, subs=(S1,)):
    """Change one definition of the preview reply. The other definitions stay good."""

    def edit(sub, preview, items):
        if preview and sub in subs:
            (item,) = [d for d in items if _guid(d) == gid(role)]
            if value is _GONE:
                delattr(item, field)
            else:
                setattr(item, field, value)
            # Put it in the middle of the good definitions.
            items.remove(item)
            items.insert(len(items) // 2, item)
        return items

    return edit


def _without(role: str, *, default: bool = False, subs=(S1,)):
    """Remove one definition from the preview reply, and also from the default reply."""

    def edit(sub, preview, items):
        if sub in subs and (preview or default):
            return [d for d in items if _guid(d) != gid(role)]
        return items

    return edit


def _tenant(subs=((S1, "judge-sub-one"),)) -> cs.CondTenant:
    t = cs.CondTenant(list(subs))
    t.add(U1, "User", cs.OWNER, js.sub_scope(S1))
    t.add(U2, "User", cs.KV_ADMIN, js.sub_scope(S1))
    t.add(U3, "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    return t


# The result with the default definitions: no condition of a definition.
_FALLBACK = {
    U1: (cs.OWNER, "change_access", None),
    U2: (cs.KV_ADMIN, "change_access", None),
    U3: (cs.CONTRIBUTOR, "full_control", None),
}


def _facts(run, users=(U1, U2, U3)) -> dict:
    return {u: (a["role_name"], a["access_tier"], a["condition"]) for u in users for a in [cs.first_assignment(run, u)]}


def _notice(run, want) -> None:
    assert run.result["summary"]["condition_note"] == want, f"N30: {run.result['summary']}"
    assert run.report["metadata"]["condition_note"] == want, f"N30: {run.report['metadata']}"


@pytest.mark.parametrize("role", [cs.OWNER, cs.KV_ADMIN, cs.READER], ids=["owner", "key_vault", "not_assigned"])
@pytest.mark.parametrize("name", list(BAD_FIELDS))
def test_n30_one_incomplete_definition(monkeypatch, tmp_path, name, role) -> None:
    t = _tenant()
    t.edit = _break(*BAD_FIELDS[name], role)
    run = cs.scan(monkeypatch, tmp_path, t)
    assert _facts(run) == _FALLBACK, f"N30: {name} of {role}"
    _notice(run, cs.NOTE)


@pytest.mark.parametrize("role", [cs.OWNER, cs.KV_ADMIN])
def test_n30_an_assigned_role_is_absent_from_the_preview_reply(monkeypatch, tmp_path, role) -> None:
    t = _tenant()
    t.edit = _without(role)
    run = cs.scan(monkeypatch, tmp_path, t)
    assert _facts(run) == _FALLBACK, f"N30: {role} is absent"
    _notice(run, cs.NOTE)


def test_n30_a_role_that_is_absent_from_both_replies_stays_unknown(monkeypatch, tmp_path) -> None:
    for role in (None, cs.READER):
        t = _tenant()
        t.add(U4, "User", role or "UNKNOWN", js.sub_scope(S1))
        if role:
            t.edit = _without(role, default=True)
        run = cs.scan(monkeypatch, tmp_path / str(role), t)
        got = _facts(run)
        assert got[U1] == _FALLBACK[U1] and got[U3] == _FALLBACK[U3], got
        assert got[U2][1] == cs.LIMITED, f"N30: the preview reply is good: {got[U2]}"
        a = cs.first_assignment(run, U4)
        assert (a["classification"], a["access_tier"]) == ("custom_or_unknown", "other"), a
        _notice(run, None)


def test_n30_a_role_without_an_assignment_can_be_absent(monkeypatch, tmp_path) -> None:
    t = _tenant()
    t.edit = _without(cs.READER)
    run = cs.scan(monkeypatch, tmp_path, t)
    assert _facts(run)[U2][1] == cs.LIMITED
    _notice(run, None)


def test_n30_the_case_of_the_guid_does_not_count(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(U1, "User", cs.OWNER, js.sub_scope(S1), role_guid=gid(cs.OWNER).upper())
    t.add(U2, "User", cs.RBAC_ADMIN, js.sub_scope(S1), role_guid=gid(cs.RBAC_ADMIN).upper(), condition=allow(cs.KV_ADMIN))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U1)["access_tier"] == "change_access"
    assert cs.first_assignment(run, U2)["access_tier"] == cs.LIMITED, "N30: ARRI did not use the preview reply"
    _notice(run, None)


@pytest.mark.parametrize("kind", ["incomplete", "absent"])
@pytest.mark.parametrize("bad, good", [(S1, S2), (S2, S1)])
def test_n30_only_the_subscription_with_the_bad_reply(monkeypatch, tmp_path, bad, good, kind) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    t.add(U1, "User", cs.KV_ADMIN, js.sub_scope(bad))
    t.add(U2, "User", cs.KV_ADMIN, js.sub_scope(good))
    t.edit = _break("permissions", None, cs.KV_ADMIN, (bad,)) if kind == "incomplete" else _without(cs.KV_ADMIN, subs=(bad,))
    run = cs.scan(monkeypatch, tmp_path, t)
    got = _facts(run, (U1, U2))
    assert got[U1] == (cs.KV_ADMIN, "change_access", None), got
    assert got[U2][:2] == (cs.KV_ADMIN, cs.LIMITED), got
    _notice(run, cs.NOTE)


@pytest.mark.parametrize("name", list(BAD_FIELDS))
def test_n30_explain_role(monkeypatch, name) -> None:
    for broken in (cs.KV_ADMIN, cs.READER):
        t = _tenant()
        t.edit = _break(*BAD_FIELDS[name], broken)
        out = cs.explain(monkeypatch, t, cs.KV_ADMIN)
        assert (out["access_tier"], out["condition"], out["condition_note"]) == ("change_access", None, cs.NOTE), f"N30: {out}"


_EMPTY = {"actions": [], "notActions": [], "dataActions": [], "notDataActions": []}
VALID_BLOCKS = {
    "empty_lists": [_EMPTY],
    "empty_lists_of_the_sdk": [SimpleNamespace(actions=[], not_actions=[], data_actions=[], not_data_actions=[])],
    "empty_lists_after_a_good_block": [_GOOD_BLOCK, _EMPTY],
    "only_actions": [{**_NONE_BLOCK, "actions": ["*/read"]}],
    "only_data_actions": [{**_NONE_BLOCK, "dataActions": ["Microsoft.Storage/*/read"]}],
}


@pytest.mark.parametrize("name", list(VALID_BLOCKS))
def test_n38_a_block_with_a_list_is_valid(monkeypatch, tmp_path, name) -> None:
    t = _tenant()
    t.edit = _break("permissions", VALID_BLOCKS[name], cs.READER)
    run = cs.scan(monkeypatch, tmp_path, t)
    got = _facts(run)
    assert (got[U1], got[U2][1], got[U3]) == (_FALLBACK[U1], cs.LIMITED, _FALLBACK[U3]), f"N38: {name}: {got}"
    _notice(run, None)
    out = cs.explain(monkeypatch, t, cs.KV_ADMIN)
    assert (out["access_tier"], out["condition_note"]) == (cs.LIMITED, None), f"N38: {name}: {out}"


# ===========================================================================
# N36. The role of explain_role, and a default read that fails
# ===========================================================================


@pytest.mark.parametrize("role", [cs.OWNER, cs.KV_ADMIN])
def test_n36_explain_role_that_is_absent_from_the_preview_reply(monkeypatch, role) -> None:
    t = _tenant()
    t.edit = _without(role)
    out = cs.explain(monkeypatch, t, role.lower())
    assert (out["role_name"], out["access_tier"], out["condition"]) == (role, "change_access", None), f"N36: {out}"
    assert out["condition_note"] == cs.NOTE, f"N36: {out}"


def test_n36_explain_role_when_only_an_other_role_is_absent(monkeypatch) -> None:
    t = _tenant()
    t.edit = _without(cs.READER)
    out = cs.explain(monkeypatch, t, cs.KV_ADMIN)
    assert (out["access_tier"], out["condition_note"]) == (cs.LIMITED, None), out


def test_n36_explain_role_that_is_absent_from_both_replies(monkeypatch) -> None:
    t = _tenant()
    t.edit = _without(cs.KV_ADMIN, default=True)
    with pytest.raises(ValueError, match="was not found"):
        cs.explain(monkeypatch, t, cs.KV_ADMIN)


_DEFAULT_FAILS = "judge: the default read failed"
NEEDS_DEFAULT = {
    "preview_failed": None,
    "incomplete": _break("permissions", None, cs.READER),
    "absent": _without(cs.KV_ADMIN),
}


def _default_fails(edit):
    def out(sub, preview, items):
        if not preview:
            raise RuntimeError(_DEFAULT_FAILS)
        return edit(sub, preview, items) if edit else items

    return out


@pytest.mark.parametrize("name", list(NEEDS_DEFAULT))
def test_n36_a_failed_default_read_surfaces(monkeypatch, tmp_path, name) -> None:
    t = _tenant()
    t.edit = _default_fails(NEEDS_DEFAULT[name])
    if name == "preview_failed":
        t.fail = {S1: "call"}
    with pytest.raises(RuntimeError, match=_DEFAULT_FAILS):
        cs.scan(monkeypatch, tmp_path, t)
    with pytest.raises(RuntimeError, match=_DEFAULT_FAILS):
        cs.explain(monkeypatch, t, cs.KV_ADMIN)


# ===========================================================================
# N37. The fallback keeps the roles that only the preview reply has
# ===========================================================================

_ONLY = pid("c0")
_RA_WRITE = "Microsoft.Authorization/roleAssignments/write"
_PLAIN_BLOCK = {"actions": [_RA_WRITE]}


def _fallback_tenant(*blocks, trigger: str, also=None, broken=None) -> cs.CondTenant:
    """
    A tenant that gets the N30 fallback. Only the preview reply has the role
    judge-only-preview.

    trigger: "incomplete" (Reader has no permissions in the preview reply) or
    "absent" (the preview reply has no Owner).
    broken: a (field, value) of judge-only-preview in the preview reply.
    also: an other change of a reply.
    """
    t = cs.CondTenant([(S1, "judge-sub-one")], {_ONLY: cs.custom("judge-only-preview", *blocks)})
    t.add(U1, "User", cs.OWNER, js.sub_scope(S1))
    t.add(U2, "User", cs.KV_ADMIN, js.sub_scope(S1))
    t.add(U3, "User", "judge-only-preview", js.sub_scope(S1), role_guid=_ONLY)
    first = _break("permissions", None, cs.READER) if trigger == "incomplete" else _without(cs.OWNER)

    def edit(sub, preview, items):
        items = first(sub, preview, items)
        if also:
            items = also(sub, preview, items)
        if not preview:
            return [d for d in items if _guid(d) != _ONLY]
        if broken:
            items = _break(*broken, _ONLY)(sub, preview, items)
        return items

    t.edit = edit
    return t


TRIGGERS = ["incomplete", "absent"]


@pytest.mark.parametrize("trigger", TRIGGERS)
def test_n37_a_role_that_only_the_preview_reply_has_stays_known(monkeypatch, tmp_path, trigger) -> None:
    run = cs.scan(monkeypatch, tmp_path, _fallback_tenant(_PLAIN_BLOCK, trigger=trigger))
    assert _facts(run) == {
        U1: (cs.OWNER, "change_access", None),
        # The default definition wins: it has no condition.
        U2: (cs.KV_ADMIN, "change_access", None),
        U3: ("judge-only-preview", "change_access", None),
    }, f"N37: {trigger}"
    _notice(run, cs.NOTE)


@pytest.mark.parametrize("trigger", TRIGGERS)
def test_n37_the_added_definition_keeps_its_condition(monkeypatch, tmp_path, trigger) -> None:
    for listed, tier in ((cs.BLOB_READER, cs.LIMITED), (cs.KV_ADMIN, "change_access")):
        # The default definition of Key Vault Data Access Administrator has no
        # condition. Thus a list that holds it fails (N8).
        block = {**_PLAIN_BLOCK, "condition": allow(listed), "conditionVersion": "2.0"}
        run = cs.scan(monkeypatch, tmp_path / listed, _fallback_tenant(block, trigger=trigger))
        want = cs.limited(["role_definition"], [listed]) if tier == cs.LIMITED else cs.not_evaluated("role_definition")
        assert _facts(run)[U3] == ("judge-only-preview", tier, want), f"N37: {trigger}: {listed}"
        _notice(run, cs.NOTE)


@pytest.mark.parametrize("trigger", TRIGGERS)
@pytest.mark.parametrize("name", list(BAD_FIELDS))
def test_n37_an_incomplete_definition_is_not_added(monkeypatch, tmp_path, name, trigger) -> None:
    run = cs.scan(monkeypatch, tmp_path, _fallback_tenant(_PLAIN_BLOCK, trigger=trigger, broken=BAD_FIELDS[name]))
    got = _facts(run)
    assert (got[U1], got[U2]) == (_FALLBACK[U1], _FALLBACK[U2]), got
    a = cs.first_assignment(run, U3)
    assert (a["classification"], a["access_tier"]) == ("custom_or_unknown", "other"), f"N37: {name}: {a}"
    _notice(run, cs.NOTE)


@pytest.mark.parametrize("trigger", TRIGGERS)
def test_n37_the_case_of_the_guid_does_not_count(monkeypatch, tmp_path, trigger) -> None:
    def upper(sub, preview, items):
        for d in items:
            if not preview and _guid(d) == gid(cs.KV_ADMIN):
                d.id = d.id.replace(d.name, d.name.upper())
        return items

    run = cs.scan(monkeypatch, tmp_path, _fallback_tenant(_PLAIN_BLOCK, trigger=trigger, also=upper))
    assert _facts(run)[U2] == (cs.KV_ADMIN, "change_access", None), "N37: the default reply has this role"


def test_n37_explain_role(monkeypatch) -> None:
    out = cs.explain(monkeypatch, _fallback_tenant(_PLAIN_BLOCK, trigger="incomplete"), "judge-only-preview")
    assert (out["classification"], out["access_tier"], out["condition_note"]) == ("privilege_escalation", "change_access", cs.NOTE), out
    for name, field in BAD_FIELDS.items():
        t = _fallback_tenant(_PLAIN_BLOCK, trigger="incomplete", broken=field)
        with pytest.raises(ValueError, match="was not found"):
            cs.explain(monkeypatch, t, "judge-only-preview")


# ===========================================================================
# N32. A known role wins over an unknown role
# ===========================================================================

_MG = js.mg_scope("judge-mg")
# user -> (the role, the condition of the assignment).
MG_ROLES = {U1: (cs.OWNER, None), U2: (cs.KV_ADMIN, None), U3: (cs.RBAC_ADMIN, allow(cs.BLOB_READER)), U4: (cs.READER, None)}


def _mg_scan(monkeypatch, folder: Path, order, unknown_in=None):
    """Scan assignments at a management group. One subscription can know none of their roles."""
    names = {S1: "judge-sub-one", S2: "judge-sub-two"}
    t = cs.CondTenant([(s, names[s]) for s in order])
    for user, (role, condition) in MG_ROLES.items():
        t.add(user, "User", role, _MG, visible_in=[S1, S2], condition=condition)
    # This principal has a lower tier than Owner.
    t.add(pid("25"), "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    hidden = {gid(role) for role, _ in MG_ROLES.values()}
    if unknown_in:
        t.edit = lambda sub, preview, items: [d for d in items if sub != unknown_in or _guid(d) not in hidden]
    return cs.scan(monkeypatch, folder, t)


def _principals(items: list[dict]) -> list[dict]:
    """Give the principals without the subscription of the record: N32 does not say which one it is."""
    out = json.loads(json.dumps(items))
    for p in out:
        for a in p["assignments"]:
            del a["subscription_id"]
    return out


@pytest.mark.parametrize("order", [(S1, S2), (S2, S1)], ids=["s1_first", "s2_first"])
@pytest.mark.parametrize("unknown_in", [S1, S2], ids=["s1_unknown", "s2_unknown"])
def test_n32_a_known_role_wins(monkeypatch, tmp_path, unknown_in, order) -> None:
    want = _mg_scan(monkeypatch, tmp_path / "known", order)
    got = _mg_scan(monkeypatch, tmp_path / "unknown", order, unknown_in)
    tiers = {U1: "change_access", U2: cs.LIMITED, U3: cs.LIMITED, U4: "read_only"}  # CR-22 R2
    for user, tier in tiers.items():
        (a,) = got.principal(user)["assignments"]
        assert (a["role_name"], a["access_tier"]) == (MG_ROLES[user][0], tier), f"N32: {a}"
        assert a["classification"] != "custom_or_unknown", f"N32: {a}"
    assert got.principal(U1)["rank"] == 1, f"N32: the Owner has rank {got.principal(U1)['rank']}"
    # The unknown role in one subscription changes no other value.
    assert _principals(got.result["principals"]) == _principals(want.result["principals"])
    assert _principals(got.report["principals"]) == _principals(want.report["principals"])
    assert got.result["subscriptions"] == want.result["subscriptions"], "N32: the subscription columns"
    for sub in got.result["subscriptions"]:
        assert (sub["change_access_principals"], sub["owner_count"]) == (1, 1), f"N32: {sub}"
    assert got.result["summary"]["condition_note"] is None, "N30: the role is absent from both replies"
    # N36: no item for the unknown role, because no assignment uses it.
    for source, left, right in (("result", got.result, want.result), ("report", got.report, want.report)):
        assert left["role_classifications"] == right["role_classifications"], f"N36: {source}: {left['role_classifications']}"
    assert got.result["summary"]["unique_roles_assigned"] == want.result["summary"]["unique_roles_assigned"] == 5
    assert got.report["metadata"]["unique_roles"] == 5


def test_n36_an_unknown_role_with_an_assignment_stays_in_the_list(monkeypatch, tmp_path) -> None:
    t = _tenant()
    t.add(U4, "User", "UNKNOWN", js.sub_scope(S1))
    run = cs.scan(monkeypatch, tmp_path, t)
    name = cs.first_assignment(run, U4)["role_name"]
    for data, key in ((run.result, "role_name"), (run.report, "role")):
        (item,) = [r for r in data["role_classifications"] if r[key] == name]
        assert (item["access_tier"], item["condition"]) == ("other", None), item


# ===========================================================================
# N33. A ScanResult without the role-level data
# ===========================================================================

# The fields of main.ScanResult before CR-20.
_OLD_FIELDS = (
    "selected_subs", "records", "taxonomies", "actions", "classifications", "classified",
    "principals", "facts", "subscriptions", "orphans", "unresolved_count", "tenant_id",
)


def test_n33_scan_result_without_role_level_data(monkeypatch, tmp_path) -> None:
    from arri import analysis_api, main

    real = main.run_scan

    def old_scan(*args, **kwargs):
        scan = real(*args, **kwargs)
        return main.ScanResult(**{name: getattr(scan, name) for name in _OLD_FIELDS})

    monkeypatch.setattr(analysis_api, "run_scan", old_scan)
    t = _tenant()
    t.add(U4, "User", cs.READER, js.sub_scope(S1))
    run = cs.scan(monkeypatch, tmp_path, t)
    want = {
        cs.OWNER: ("change_access", None),
        cs.KV_ADMIN: ("change_access", None),
        cs.CONTRIBUTOR: ("full_control", None),
        cs.READER: ("read_only", None),  # CR-22 R3
    }
    for source, data, key in (("result", run.result, "role_name"), ("report", run.report, "role")):
        got = {r[key]: (r["access_tier"], r["condition"]) for r in data["role_classifications"]}
        assert got == want, f"N33: {source}: {got}"
    _notice(run, None)
