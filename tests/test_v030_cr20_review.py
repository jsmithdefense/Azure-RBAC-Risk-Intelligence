"""
Judge tests for v0.3.0, CR-20: the lead rulings after the verifier and the code
review, N30 (an incomplete preview reply), N32 (a known role wins) and N33 (a
ScanResult without role-level data).

N29 and N31 are in tests/test_v030_cr20_rulings.py. N34 and N35 are in
tests/test_v030_cr20_outputs.py. Q4 is in tests/test_v030_cr21_safety.py.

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
U1, U2, U3, U4 = pid("21"), pid("22"), pid("23"), pid("24")


def _guid(definition) -> str:
    return definition.name


# ===========================================================================
# N30. An incomplete preview reply is a failed read
# ===========================================================================

_GONE = object()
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
    tiers = {U1: "change_access", U2: cs.LIMITED, U3: cs.LIMITED, U4: "other"}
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
        cs.READER: ("other", None),
    }
    for source, data, key in (("result", run.result, "role_name"), ("report", run.report, "role")):
        got = {r[key]: (r["access_tier"], r["condition"]) for r in data["role_classifications"]}
        assert got == want, f"N33: {source}: {got}"
    _notice(run, None)
