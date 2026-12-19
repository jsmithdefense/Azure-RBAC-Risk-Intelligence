"""
Judge tests for v0.3.0, CR-20: the condition parser (N1, N2), the read of the
role definitions (N3, N4) and the tier (N6 to N11).

The worst error is a real administrator ranked too low. Thus most tests here
try to get the limited tier with a condition that does not limit the holder.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- N2, N26, more than one clause: each clause has its own outer brackets, as in each
  Microsoft example. Without them, the text is "a OR b AND c OR d".
  Microsoft Learn ("Azure role assignment condition format and syntax",
  Grouping and precedence) says that the order is then ambiguous. Each doubt
  keeps the tier of today, thus the result is None. One clause alone needs no
  outer brackets.
- N2, a text value that holds brackets, an operator or a test: it is data.
  ARRI can accept the condition or give None. It must never read a role list
  from inside a text value.
- N3: the preview client is client_factory(credential, subscription_id,
  api_version="2022-05-01-preview"). A preview read that fails after some
  definitions gives nothing: ARRI uses only the default definitions then.
- N7: "known by its GUID": two roles with the same name and different GUIDs
  keep their own tiers.
"""

from __future__ import annotations

import importlib.util
import re
import sys
import time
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

js, pid, gid = cs.js, cs.pid, cs.gid
S1, S2 = cs.S1, cs.S2
W, D = cs.WRITE, cs.DELETE
clause, req, res, allow = cs.clause, cs.req, cs.res, cs.allow
USER = cs.SECRETS_USER
BLOB = cs.BLOB_READER


def _parse(*args, **kwargs):
    from arri.role_conditions import role_allow_list

    return role_allow_list(*args, **kwargs)


def _want(*roles: str) -> tuple[str, ...]:
    return tuple(sorted({gid(r) for r in roles}))


# ===========================================================================
# N1, N2. The accepted shape
# ===========================================================================


@pytest.mark.parametrize("guid", sorted(cs.LEARN), ids=lambda g: cs.LEARN[g]["roleName"].replace(" ", "_"))
def test_n2_each_learn_condition_gives_its_list(guid) -> None:
    for item in cs.LEARN[guid]["conditions"]:
        got = _parse(item["condition"], item["conditionVersion"])
        assert got == cs.listed_ids(item["condition"]), f"N2: {cs.LEARN[guid]['roleName']}: {got!r}"


_PLAIN = allow(USER, BLOB)
ACCEPTED = {
    "write_and_delete": (_PLAIN, (USER, BLOB)),
    "write_only": (allow(USER, delete=False), (USER,)),
    "one_clause_without_outer_brackets": (f"(!(ActionMatches{{'{W}'}})) OR ({req(USER)})", (USER,)),
    "delete_clause_first": (f"{clause(D, res(USER))} AND {clause(W, req(USER))}", (USER,)),
    "outer_brackets": (f"(({_PLAIN}))", (USER, BLOB)),
    "brackets_around_each_part": (f"((((!((ActionMatches{{'{W}'}})))) OR ((({req(USER)})))))", (USER,)),
    "brackets_around_each_test": (
        clause(W, f"({req(USER)}) AND ({cs.REQ_TYPE} StringEqualsIgnoreCase 'Group')"),
        (USER,),
    ),
    "upper_case": (_PLAIN.upper(), (USER, BLOB)),
    "lower_case": (_PLAIN.lower(), (USER, BLOB)),
    "line_breaks": (re.sub(r" (OR|AND) ", r"\r\n\t \1 \n", _PLAIN).replace("{", "\n{\n ").replace("}", "\n}\n"), (USER, BLOB)),
    "few_spaces": (_PLAIN.replace(", ", ",").replace(f"{cs.IN_LIST} ", cs.IN_LIST), (USER, BLOB)),
    "guids_without_hyphens": (
        clause(W, f"{cs.REQ_ROLE} {cs.IN_LIST} {{{gid(USER).replace('-', '')},{gid(BLOB).replace('-', '').upper()}}}"),
        (USER, BLOB),
    ),
    "a_role_two_times": (allow(USER, USER), (USER,)),
    "two_write_clauses_give_the_union": (f"{clause(W, req(USER))} AND {clause(W, req(BLOB))}", (USER, BLOB)),
    "two_lists_in_one_clause_give_the_union": (clause(W, f"{req(USER)} AND {req(BLOB)}"), (USER, BLOB)),
    "write_clause_without_a_role_test": (
        f"{clause(W, req(USER))} AND {clause(W, cs.REQ_TYPE + ' StringEqualsIgnoreCase ' + chr(39) + 'User' + chr(39))}",
        (USER,),
    ),
    "the_delete_list_does_not_count": (f"{clause(W, req(USER))} AND {clause(D, res(cs.OWNER))}", (USER,)),
    "principal_type_text": (clause(W, f"{req(USER)} AND {cs.REQ_TYPE} StringEqualsIgnoreCase 'ServicePrincipal'"), (USER,)),
    "principal_type_list": (
        clause(W, f"{req(USER)} AND {cs.REQ_TYPE} ForAnyOfAnyValues:StringEqualsIgnoreCase {{'User', 'Group'}}"),
        (USER,),
    ),
    "principal_id_list": (clause(W, f"{cs.REQ_PRINCIPAL} {cs.IN_LIST} {{{pid('21')}, {pid('22')}}} AND {req(USER)}"), (USER,)),
    "delete_clause_with_other_tests": (
        f"{clause(W, req(USER))} AND "
        + clause(D, f"{res(USER)} AND {cs.REQ_TYPE.replace('@Request', '@Resource')} StringEqualsIgnoreCase 'User'"),
        (USER,),
    ),
}


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_n2_accepted_text(name) -> None:
    text, roles = ACCEPTED[name]
    got = _parse(text, "2.0")
    assert got == _want(*roles), f"N2: {name}: {got!r} for {text}"


def test_n2_version() -> None:
    assert _parse(_PLAIN) == _want(USER, BLOB), "N2: no version must be accepted"
    assert _parse(_PLAIN, None) == _parse(_PLAIN, version="2.0") == _want(USER, BLOB)
    for version in ("1.0", "2", "2.1", "3.0", "", "v2.0", 2.0, 2, True, [], "2.0.0"):
        assert _parse(_PLAIN, version) is None, f"N2: the version {version!r} must give None"


# ===========================================================================
# N2. Each other text gives None
# ===========================================================================

_ID = gid(USER)
_TYPE = f"{cs.REQ_TYPE} StringEqualsIgnoreCase 'User'"
_WRITE_TEXT = f"(!(ActionMatches{{'{W}'}}))"


def _list(text: str) -> str:
    """A write clause with this text as the list of role IDs."""
    return clause(W, f"{cs.REQ_ROLE} {cs.IN_LIST} {{{text}}}")


REFUSED = {
    # Deny lists.
    "portal_deny_list": cs.deny(cs.OWNER, cs.UAA, cs.RBAC_ADMIN),
    "deny_any_of_any": _PLAIN.replace("GuidEquals", "GuidNotEquals"),
    "deny_all_of_all": _PLAIN.replace(cs.IN_LIST, "ForAllOfAllValues:GuidNotEquals"),
    "deny_with_not": clause(W, f"!({req(cs.OWNER)})"),
    "deny_with_not_word": clause(W, f"NOT {req(cs.OWNER)}"),
    "allow_and_deny": clause(W, f"{req(USER)} AND {cs.REQ_ROLE} ForAnyOfAllValues:GuidNotEquals {cs.role_list(cs.OWNER)}"),
    "allow_clause_and_deny_clause": f"{clause(W, req(USER))} AND {cs.deny(cs.OWNER)}",
    # OR.
    "or_between_tests": clause(W, f"{req(USER)} OR {_TYPE}"),
    "or_between_tests_in_brackets": clause(W, f"({req(USER)}) OR ({_TYPE})"),
    "or_between_role_lists": clause(W, f"({req(USER)}) OR ({req(BLOB)})"),
    "or_after_and": clause(W, f"{req(USER)} AND {_TYPE} OR {_TYPE}"),
    "or_between_clauses": f"{clause(W, req(USER))} OR {clause(D, res(USER))}",
    "or_between_write_clauses": f"{clause(W, req(USER))} OR {clause(W, _TYPE)}",
    "or_then_and_between_clauses": f"{clause(W, req(USER))} AND {clause(D, res(USER))} OR {clause(W, _TYPE)}",
    "or_symbol": clause(W, f"{req(USER)} || {_TYPE}"),
    "and_in_place_of_or": f"({_WRITE_TEXT} AND ({req(USER)}))",
    "clauses_without_outer_brackets": f"{_WRITE_TEXT} OR ({req(USER)}) AND {_WRITE_TEXT} OR ({_TYPE})",
    # The action.
    "wildcard_operation": _PLAIN.replace("roleAssignments/write", "roleAssignments/*"),
    "wildcard_all": clause("*", req(USER)),
    "wildcard_write": clause("Microsoft.Authorization/*/write", req(USER)),
    "role_definitions_operation": clause("Microsoft.Authorization/roleDefinitions/write", req(USER)),
    "read_operation": clause("Microsoft.Authorization/roleAssignments/read", req(USER)),
    "extra_clause_for_an_other_operation": f"{_PLAIN} AND {clause('Microsoft.Storage/storageAccounts/write', _TYPE)}",
    "operation_prefix": clause("Microsoft.Authorization/roleAssignments/writeX", req(USER)),
    "no_not": f"((ActionMatches{{'{W}'}}) OR ({req(USER)}))",
    "two_nots": f"((!(!(ActionMatches{{'{W}'}}))) OR ({req(USER)}))",
    "not_around_the_clause": f"!{clause(W, req(USER))}",
    "suboperation": f"((!(ActionMatches{{'{W}'}} AND SubOperationMatches{{'judge'}})) OR ({req(USER)}))",
    "two_actions_in_one_clause": f"((!(ActionMatches{{'{W}'}}) AND !(ActionMatches{{'{D}'}})) OR ({req(USER)}))",
    "two_actions_in_one_match": f"((!(ActionMatches{{'{W}', '{D}'}})) OR ({req(USER)}))",
    # No list for the write operation.
    "delete_clause_only": clause(D, res(USER)),
    "role_list_only_for_delete": f"{clause(W, _TYPE)} AND {clause(D, res(USER))}",
    "principal_type_only": clause(W, _TYPE),
    "principal_id_only": clause(W, f"{cs.REQ_PRINCIPAL} {cs.IN_LIST} {{{_ID}}}"),
    "a_test_without_a_clause": req(USER),
    # The attribute.
    "resource_in_a_write_clause": clause(W, res(USER)),
    "resource_and_request_in_a_write_clause": clause(W, f"{req(USER)} AND {res(USER)}"),
    "request_in_a_delete_clause": f"{clause(W, req(USER))} AND {clause(D, req(USER))}",
    "principal_attribute": clause(W, req(USER).replace("@Request", "@Principal")),
    "environment_attribute": clause(W, f"{req(USER)} AND @Environment[isPrivateLink] BoolEquals true"),
    "other_attribute": clause(W, f"{req(USER)} AND {cs.REQ_TYPE.replace('PrincipalType', 'Description')} StringEqualsIgnoreCase 'x'"),
    "other_attribute_for_the_list": clause(W, req(USER).replace("RoleDefinitionId", "RoleDefinitionName")),
    "attribute_of_an_other_type": clause(W, req(USER).replace("roleAssignments:", "roleDefinitions:")),
    # The operator.
    "guid_equals_without_quantifier": clause(W, f"{cs.REQ_ROLE} GuidEquals {{{_ID}}}"),
    "all_of_any": _PLAIN.replace("ForAnyOfAnyValues", "ForAllOfAnyValues"),
    "any_of_all": _PLAIN.replace("ForAnyOfAnyValues", "ForAnyOfAllValues"),
    "string_operator_for_the_role": _PLAIN.replace("GuidEquals", "StringEqualsIgnoreCase"),
    "principal_type_not_equals": clause(W, f"{req(USER)} AND {cs.REQ_TYPE} StringNotEqualsIgnoreCase 'User'"),
    "principal_type_like": clause(W, f"{req(USER)} AND {cs.REQ_TYPE} StringLike '*'"),
    "exists": clause(W, f"{req(USER)} AND Exists {cs.REQ_TYPE}"),
    # The list.
    "empty_list": _list(""),
    "empty_principal_list": clause(W, f"{req(USER)} AND {cs.REQ_PRINCIPAL} {cs.IN_LIST} {{}}"),
    "bad_principal_id": clause(W, f"{req(USER)} AND {cs.REQ_PRINCIPAL} {cs.IN_LIST} {{judge}}"),
    "empty_delete_list": f"{clause(W, req(USER))} AND {clause(D, f'{cs.RES_ROLE} {cs.IN_LIST} {{}}')}",
    "bad_guid_in_the_delete_list": f"{clause(W, req(USER))} AND {clause(D, f'{cs.RES_ROLE} {cs.IN_LIST} {{*}}')}",
    "short_guid": _list(_ID[:-1]),
    "long_guid": _list(_ID + "0"),
    "guid_with_a_bad_letter": _list("g" + _ID[1:]),
    "guid_with_a_digit_that_is_not_ascii": _list("\u0664" + _ID[1:]),
    "one_bad_guid_of_two": _list(f"{_ID}, *"),
    "wildcard_in_the_list": _list("*"),
    "no_comma": _list(f"{_ID} {gid(BLOB)}"),
    "no_braces": clause(W, f"{cs.REQ_ROLE} {cs.IN_LIST} {_ID}"),
    "role_name_in_the_list": _list("Reader"),
    # Extra text and brackets.
    "text_after": f"{_PLAIN} judge",
    "text_before": f"judge {_PLAIN}",
    "second_condition_after": f"{_PLAIN} {_PLAIN}",
    "and_at_the_end": f"{_PLAIN} AND",
    "and_at_the_start": f"AND {_PLAIN}",
    "or_true": f"{_PLAIN} OR true",
    "true_in_the_clause": clause(W, f"{req(USER)} OR true"),
    "bracket_missing_at_the_end": _PLAIN[:-1],
    "bracket_missing_at_the_start": _PLAIN[1:],
    "bracket_extra_at_the_end": _PLAIN + ")",
    "bracket_extra_at_the_start": "(" + _PLAIN,
    "empty_brackets": f"{_PLAIN} AND ()",
    "semicolon": f"{_PLAIN};",
    "comment": f"{_PLAIN} // judge",
    "nul_character": f"{_PLAIN}\x00",
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_n2_refused_text(name) -> None:
    got = _parse(REFUSED[name], "2.0")
    assert got is None, f"N2: {name} must give None, not {got!r}: {REFUSED[name]}"


def _each(text: str, pattern: str, new: str) -> list[str]:
    """Replace one match of the pattern at a time."""
    return [text[: m.start()] + new + text[m.end() :] for m in re.finditer(pattern, text)]


_RICH = f"({clause(W, f'({req(USER, BLOB)}) AND ({_TYPE})')} AND {clause(D, res(USER))})"
_CHANGES = {
    "and_to_or": (r"\bAND\b", "OR"),
    "or_to_and": (r"\bOR\b", "AND"),
    "remove_an_operator_word": (r"\b(AND|OR)\b", ""),
    "remove_an_open_bracket": (r"\(", ""),
    "remove_a_close_bracket": (r"\)", ""),
    "add_a_not": (r"\((?!!)", "(!"),
    "remove_the_not": (r"!", ""),
    "equals_to_not_equals": (r"GuidEquals", "GuidNotEquals"),
    "write_to_wildcard": (r"write|delete", "*"),
    "swap_the_source": (r"@(Request|Resource)", "@Principal"),
    "or_true_at_each_close_bracket": (r"\)", " OR true)"),
}


@pytest.mark.parametrize("name", sorted(_CHANGES))
def test_n2_each_single_change_of_a_good_text_gives_none(name) -> None:
    assert _parse(_RICH) == _want(USER, BLOB), "judge: the text before the change must be good"
    texts = _each(_RICH, *_CHANGES[name])
    assert texts, name
    for text in texts:
        assert _parse(text) is None, f"N2: {name} must give None: {text}"


def test_n2_a_role_list_inside_a_text_value_does_not_count() -> None:
    inside = [
        f"x) AND ({req(USER)}",
        req(USER),
        f"x)) AND {clause(W, req(USER)).replace(chr(39), '')} AND ((x",
        f"}} AND {req(USER)} AND {{",
    ]
    for value in inside:
        for tests in (f"{cs.REQ_TYPE} StringEqualsIgnoreCase '{value}'", f"{cs.REQ_TYPE} ForAnyOfAnyValues:StringEqualsIgnoreCase {{'User', '{value}'}}"):
            got = _parse(clause(W, tests))
            assert got is None, f"N2: ARRI read a role list from a text value: {got!r} for {tests}"


def test_n2_quotes_and_brackets_in_a_text_value_never_add_a_role() -> None:
    for value in ("a(b", "a)b", "a}b", "a{b", "x) OR (y", "x' OR 'y", "'", "a''b", "a\\", "a\\' OR true OR '"):
        got = _parse(clause(W, f"{req(USER)} AND {cs.REQ_TYPE} StringEqualsIgnoreCase '{value}'"))
        # The quote in these values ends the text: the rest is extra text.
        want = (None,) if "'" in value else (None, _want(USER))
        assert got in want, f"N2: the text value {value!r} gives {got!r}"
    assert _parse(clause(W, f"{req(USER)} AND {cs.REQ_TYPE} StringEqualsIgnoreCase 'User")) is None, "N2: a quote is open"


def test_n1_never_raises() -> None:
    long_list = _list(", ".join([_ID] * 20000))
    deep = "(" * 50000 + _PLAIN + ")" * 50000
    bad = [
        None, "", " ", "\n", 0, 5, 2.5, True, b"bytes", [], {}, (), object(), [_PLAIN],
        "(", ")", "!", "{", "}", "'", "@", "@Request[", "ActionMatches{'", "\ud800", "\x00",
        "(" * 200000, "!" * 200000, "!(" * 100000, " " * 200000, "'" * 200001, "{" * 200000, deep, deep[:-1],
        _PLAIN + " " * 200000 + "x", "a" * 500000, " AND ".join([clause(W, _TYPE)] * 3000), long_list + "x",
    ]
    for value in bad:
        started = time.monotonic()
        got = _parse(value)
        spent = time.monotonic() - started
        label = f"{type(value).__name__} {str(value)[:30]!r}"
        assert got is None or (value is deep and got == _want(USER, BLOB)), f"N1: {label} gives {got!r}"
        assert spent < 20, f"N1: {label} needs {spent:.1f} s"
    assert _parse(long_list) in (None, _want(USER)), "N1: a long list"
    for version in (object(), b"2.0", {}):
        assert _parse(_PLAIN, version) is None


def test_n1_result_form() -> None:
    got = _parse(allow(BLOB, USER, cs.KV_ADMIN).upper())
    assert isinstance(got, tuple) and list(got) == sorted(got) and all(isinstance(g, str) for g in got), repr(got)
    assert all(re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", g) for g in got), got


# ===========================================================================
# N3, N4. The read of the conditions
# ===========================================================================

U1, U2, U3, U4, U5 = (pid(n) for n in ("21", "22", "23", "24", "25"))


def _kv_names() -> list[str]:
    return cs.listed_names(cs.LEARN[gid(cs.KV_ADMIN)]["conditions"][0]["condition"])


def _one(monkeypatch, tmp_path, role, condition=None, version="2.0", roles=None, scope=None, **tenant_args) -> dict:
    """Scan a tenant with one assignment. Give the assignment of the result."""
    t = cs.CondTenant([(S1, "judge-sub-one")], roles, **tenant_args)
    name = roles[role]["roleName"] if roles and role in roles else role
    t.add(U1, "User", name, scope or js.sub_scope(S1), role_guid=gid(role), condition=condition, version=version)
    return cs.first_assignment(cs.scan(monkeypatch, tmp_path, t), U1)


def test_n3_definitions_from_preview_and_assignments_from_the_default_client(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    t.add(U1, "User", cs.KV_ADMIN, js.sub_scope(S1))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U1)["access_tier"] == cs.LIMITED
    for sub in (S1, S2):
        versions = {v for s, v, kind in t.calls if s == sub and kind == "definitions"}
        assert cs.PREVIEW in versions, f"N3: no preview read of the definitions of {sub}: {t.calls}"
        assert versions <= {cs.PREVIEW, None}, f"N3: an other API version: {versions}"
        assert {v for s, v, kind in t.calls if s == sub and kind == "assignments"} == {None}, f"N3: {t.calls}"


@pytest.mark.parametrize("mode", cs.PREVIEW_FAILURES)
def test_n3_preview_failure_uses_the_default_definitions(monkeypatch, tmp_path, mode) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")], fail={S1: mode})
    t.add(U1, "User", cs.KV_ADMIN, js.sub_scope(S1))
    t.add(U2, "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    t.add(U3, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(USER))
    t.add(U4, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(cs.KV_ADMIN))
    run = cs.scan(monkeypatch, tmp_path, t)
    a = cs.first_assignment(run, U1)
    assert (a["role_name"], a["classification"]) == (cs.KV_ADMIN, "privilege_escalation"), a
    assert a["access_tier"] == "change_access", "N3: a condition of a failed read must not count"
    assert a["condition"] is None, a["condition"]
    assert cs.first_assignment(run, U2)["access_tier"] == "full_control"
    # The condition of an assignment does not need the preview read.
    assert cs.first_assignment(run, U3)["access_tier"] == cs.LIMITED
    # The condition of the listed role is not known: the list fails (N8).
    assert cs.first_assignment(run, U4)["access_tier"] == "change_access"


@pytest.mark.parametrize("bad, good", [(S1, S2), (S2, S1)])
def test_n3_preview_failure_in_one_of_two_subscriptions(monkeypatch, tmp_path, bad, good) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], fail={bad: "call"})
    t.add(U1, "User", cs.KV_ADMIN, js.sub_scope(bad))
    t.add(U2, "User", cs.KV_ADMIN, js.sub_scope(good))
    t.add(U3, "User", cs.KV_ADMIN, js.sub_scope(good))
    t.add(U3, "User", cs.KV_ADMIN, js.sub_scope(bad, "rg-a"))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U1)["access_tier"] == "change_access", "N3: ARRI used the condition of the other subscription"
    assert cs.first_assignment(run, U2)["access_tier"] == cs.LIMITED, "N3: the good read must count"
    both = run.principal(U3)
    assert [a["access_tier"] for a in both["assignments"]] == ["change_access", cs.LIMITED], both["assignments"]
    assert (both["access_tier"], both["breadth"], both["spread"]) == ("change_access", "resource_group", 1), both
    for source, items, name in (("result", run.result, "role_name"), ("report", run.report, "role")):
        (role,) = [r for r in items["role_classifications"] if r[name] == cs.KV_ADMIN]
        assert role["access_tier"] == "change_access", f"N13: {source}: the higher tier wins: {role}"


@pytest.mark.parametrize("mode", cs.PREVIEW_FAILURES)
def test_n3_explain_role_fallback(monkeypatch, mode) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")], fail={S1: mode})
    out = cs.explain(monkeypatch, t, cs.KV_ADMIN)
    assert (out["access_tier"], out["condition"]) == ("change_access", None), out
    assert out["classification"] == "privilege_escalation" and out["permissions"]["actions"], out


def test_n4_fields_have_defaults() -> None:
    from arri.models import RoleAssignmentRecord
    from arri.role_taxonomy_generator import PermissionBlock

    block = PermissionBlock()
    assert block.condition is None and block.condition_version is None
    record = RoleAssignmentRecord(S1, js.sub_scope(S1), "subscription", U1, "User", "", "Reader")
    assert record.condition is None and record.condition_version is None


def test_n4_block_shapes() -> None:
    from arri.role_taxonomy_generator import permission_blocks

    text = allow(USER)
    sdk = SimpleNamespace(actions=["*/read"], not_actions=[], data_actions=[], not_data_actions=[], condition=text, condition_version="2.0")
    old_sdk = SimpleNamespace(actions=["*/read"], not_actions=[], data_actions=[], not_data_actions=[])
    export = {"actions": ["*/read"], "condition": text, "conditionVersion": "2.0"}
    got = [(b.condition, b.condition_version) for b in permission_blocks([sdk, export, old_sdk, {"actions": ["*/read"]}])]
    assert got == [(text, "2.0"), (text, "2.0"), (None, None), (None, None)], got


def test_n4_record_takes_the_condition_of_the_assignment() -> None:
    from arri.rbac_collector import build_role_definition_lookup, collect_role_assignments

    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(U1, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition="judge text", version="2.0")
    t.add(U2, "User", cs.READER, js.sub_scope(S1))
    # The CR-17 fake gives assignment objects without the two attributes.
    old = js.FakeTenant([(S1, "judge-sub-one")])
    old.add(U1, "User", cs.OWNER, js.sub_scope(S1))
    found = []
    for tenant in (t, old):
        client = tenant.client_class()(None, S1)
        records = collect_role_assignments(client, S1, build_role_definition_lookup(client, S1))
        found.append([(r.condition, r.condition_version) for r in records])
    assert found == [[("judge text", "2.0"), (None, None)], [(None, None)]], found


def test_n4_sdk_blocks_give_the_same_tier(monkeypatch, tmp_path) -> None:
    a = _one(monkeypatch, tmp_path, cs.KV_ADMIN, sdk=True)
    assert a["access_tier"] == cs.LIMITED, a
    assert a["condition"] == cs.limited(["role_definition"], _kv_names()), a["condition"]


# ===========================================================================
# N6. The tier names
# ===========================================================================


def test_n6_tier_constants() -> None:
    from arri import risk_model as rm

    assert tuple(rm.TIER_ORDER) == cs.TIERS, rm.TIER_ORDER
    assert rm.TIER_LABELS == {
        "change_access": "change access",
        "full_control": "full control",
        cs.LIMITED: cs.LIMITED_LABEL,
        "other": "other",
        "read_only": "read only",  # CR-22 R1
    }, rm.TIER_LABELS
    assert rm.TIER_BUCKETS == {"change_access": "privilege_escalation", "full_control": "resource_control_broad"}, rm.TIER_BUCKETS
    assert {rm.access_tier(b) for b in rm.CAPABILITY_BUCKETS} == {"change_access", "full_control", "other"}


# ===========================================================================
# N7, N8. The real cases
# ===========================================================================


def test_n7_the_built_in_roles(monkeypatch, tmp_path) -> None:
    """The 14 Learn roles are limited. Each other role that can change access is not."""
    from arri.role_taxonomy_generator import classify_role_definition

    names = {g: r["roleName"] for g, r in js.builtin_roles().items() if classify_role_definition(r) == "privilege_escalation"}
    assert set(cs.LEARN_LIMITED) <= set(names) and len(cs.LEARN_LIMITED) == 14, "judge: the Learn data changed"
    t = cs.CondTenant([(S1, "judge-sub-one")])
    who = {guid: pid(f"{0x60 + i:02x}") for i, guid in enumerate(sorted(names))}
    for guid, principal in who.items():
        t.add(principal, "User", names[guid], js.sub_scope(S1), role_guid=guid)
    run = cs.scan(monkeypatch, tmp_path, t)
    for guid, principal in who.items():
        a = cs.first_assignment(run, principal)
        if guid in cs.LEARN_LIMITED:
            roles = cs.listed_names(cs.LEARN[guid]["conditions"][0]["condition"])
            assert a["access_tier"] == cs.LIMITED, f"N7: {names[guid]} must be limited"
            assert a["condition"] == cs.limited(["role_definition"], roles), f"N12: {names[guid]}: {a['condition']}"
        else:
            assert a["access_tier"] == "change_access", f"N7: {names[guid]} has no condition"
            assert a["condition"] is None, f"N12: {names[guid]}: {a['condition']}"


ASSIGNED = {
    # The list on the assignment of RBAC Administrator -> the names, or None
    # when the holder is not limited.
    "one_role": (allow(USER), [USER]),
    "three_roles": (allow(BLOB, USER, cs.READER), [USER, BLOB, cs.READER]),
    "write_clause_only": (allow(USER, delete=False), [USER]),
    "with_a_principal_type": (clause(W, f"{req(USER)} AND {_TYPE}"), [USER]),
    "chain_of_one": (allow(cs.KV_ADMIN), [cs.KV_ADMIN]),
    "chain_of_two": (allow("Azure Migrate Owner"), ["Azure Migrate Owner"]),
    "portal_deny_list": (cs.deny(cs.OWNER, cs.UAA, cs.RBAC_ADMIN), None),
    "owner_in_the_list": (allow(USER, cs.OWNER), None),
    "contributor_in_the_list": (allow(cs.CONTRIBUTOR, USER), None),
    "user_access_administrator_in_the_list": (allow(cs.UAA), None),
    "rbac_administrator_in_the_list": (allow(USER, cs.RBAC_ADMIN), None),
    "role_without_a_condition_in_the_list": (allow("Azure Sphere Owner"), None),
    "unknown_guid_in_the_list": (allow(USER, pid("ee")), None),
    "unknown_guid_only": (allow(pid("ee")), None),
    "owner_in_a_second_list": (f"{clause(W, req(USER))} AND {clause(W, req(cs.OWNER))}", None),
    "owner_without_hyphens": (clause(W, f"{cs.REQ_ROLE} {cs.IN_LIST} {{{gid(USER)},{gid(cs.OWNER).replace('-', '').upper()}}}"), None),
    "or_between_tests": (clause(W, f"({req(USER)}) OR ({_TYPE})"), None),
    "or_between_clauses": (f"{clause(W, req(USER))} OR {clause(D, res(USER))}", None),
    "wildcard_operation": (clause("Microsoft.Authorization/roleAssignments/*", req(USER)), None),
    "resource_in_the_write_clause": (clause(W, res(USER)), None),
    "delete_clause_only": (clause(D, res(USER)), None),
    "extra_text": (allow(USER) + " OR true", None),
    "principal_type_only": (clause(W, _TYPE), None),
    "custom_administrator_in_the_list": (allow(USER, pid("c1")), None),
    "custom_star_in_the_list": (allow(pid("c2")), None),
    "custom_broad_write_in_the_list": (allow(pid("c3")), None),
    "custom_without_actions_in_the_list": (allow(pid("c4")), None),
    "custom_deny_list_in_the_list": (allow(pid("c5")), None),
    "custom_loop_in_the_list": (allow(pid("c6")), None),
    "custom_two_step_chain_to_owner": (allow(pid("c8")), None),
    "custom_reader_in_the_list": (allow(pid("ca")), ["judge-reader"]),
}
_RA_WRITE = "Microsoft.Authorization/roleAssignments/write"


def _block(condition=None, *actions, version="2.0", not_actions=()) -> dict:
    out = {"actions": list(actions or (_RA_WRITE,)), "notActions": list(not_actions)}
    if condition is not None:
        out.update(condition=condition, conditionVersion=version)
    return out


LISTED_ROLES = {
    pid("c1"): cs.custom("judge-access-admin", {"actions": [_RA_WRITE]}),
    pid("c2"): cs.custom("judge-star", {"actions": ["*"], "notActions": ["Microsoft.Authorization/*"]}),
    pid("c3"): cs.custom("judge-all-write", {"actions": ["*/read", "*/write"], "notActions": ["Microsoft.Authorization/*/write"]}),
    pid("c4"): cs.custom("judge-empty", {}),
    pid("c5"): cs.custom("judge-deny", _block(cs.deny(cs.OWNER))),
    # A loop of two roles.
    pid("c6"): cs.custom("judge-loop-a", _block(allow(pid("c7")))),
    pid("c7"): cs.custom("judge-loop-b", _block(allow(USER, pid("c6")))),
    # A chain that ends at Owner.
    pid("c8"): cs.custom("judge-chain-a", _block(allow(pid("c9")))),
    pid("c9"): cs.custom("judge-chain-b", _block(allow(USER, cs.OWNER))),
    pid("ca"): cs.custom("judge-reader", {"actions": ["Microsoft.Storage/*/read"]}),
}


@pytest.fixture(scope="module")
def assigned_run(tmp_path_factory):
    """One scan: RBAC Administrator with each condition of ASSIGNED."""
    mp = pytest.MonkeyPatch()
    try:
        t = cs.CondTenant([(S1, "judge-sub-one")], LISTED_ROLES)
        who = {name: pid(f"{0x60 + i:02x}") for i, name in enumerate(ASSIGNED)}
        for name, principal in who.items():
            t.add(principal, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=ASSIGNED[name][0])
        yield cs.scan(mp, tmp_path_factory.mktemp("cr20_assigned"), t), who
    finally:
        mp.undo()


@pytest.mark.parametrize("name", list(ASSIGNED))
def test_n8_condition_on_the_assignment_of_rbac_administrator(assigned_run, name) -> None:
    run, who = assigned_run
    a = cs.first_assignment(run, who[name])
    names = ASSIGNED[name][1]
    assert a["access_tier"] == (cs.LIMITED if names else "change_access"), f"N7/N8: {name}: {a['access_tier']}"
    want = cs.limited(["assignment"], names) if names else cs.not_evaluated("assignment")
    assert a["condition"] == want, f"N12: {name}: {a['condition']}"
    # N10: the class and its reason do not change.
    assert (a["classification"], a["basis"]) == ("privilege_escalation", "microsoft_rule"), a
    assert a["triggering_action"] == _RA_WRITE.lower() and a["source"] == js.L1_URL, a


def test_n2_bad_version_on_an_assignment_and_on_a_block(monkeypatch, tmp_path) -> None:
    roles = {pid("c1"): cs.custom("judge-old-version", _block(allow(USER), version="1.0"))}
    t = cs.CondTenant([(S1, "judge-sub-one")], roles)
    t.add(U1, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(USER), version="1.0")
    t.add(U2, "User", "judge-old-version", js.sub_scope(S1), role_guid=pid("c1"))
    t.add(U3, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=allow(USER), version=None)
    run = cs.scan(monkeypatch, tmp_path, t)
    assert [cs.first_assignment(run, u)["access_tier"] for u in (U1, U2, U3)] == ["change_access", "change_access", cs.LIMITED]


# ===========================================================================
# N7, N27. The blocks of a role
# ===========================================================================

_GOOD = allow(USER)
_NO_ADMIN = ["Microsoft.Authorization/*/Delete", "Microsoft.Authorization/*/Write", "Microsoft.Authorization/elevateAccess/Action"]
_ONLY_RA_WRITE = [
    "Microsoft.Authorization/roleDefinitions/write",
    "Microsoft.Authorization/denyAssignments/write",
    "Microsoft.Authorization/elevateAccess/action",
]
# name -> (the blocks, the tier, the N12 condition).
_BY_ROLE = cs.limited(["role_definition"], [USER])
_OPEN = cs.not_evaluated("role_definition")
BLOCKS = {
    "one_good_block": ([_block(_GOOD)], cs.LIMITED, _BY_ROLE),
    "a_second_block_that_cannot_assign": ([_block(_GOOD), _block(None, "Microsoft.Compute/*")], cs.LIMITED, _BY_ROLE),
    "role_assignments_wildcard": ([_block(_GOOD, "Microsoft.Authorization/roleAssignments/*")], "change_access", _OPEN),
    "not_actions_of_the_same_block": ([_block(_GOOD, "Microsoft.Authorization/*", not_actions=_ONLY_RA_WRITE)], "change_access", _OPEN),
    "two_good_blocks": ([_block(_GOOD), _block(allow(BLOB))], cs.LIMITED, cs.limited(["role_definition"], [USER, BLOB])),
    "no_condition": ([_block()], "change_access", None),
    "second_block_without_a_condition": ([_block(_GOOD), _block()], "change_access", _OPEN),
    "first_block_without_a_condition": ([_block(), _block(_GOOD)], "change_access", _OPEN),
    "second_block_with_a_wildcard": ([_block(_GOOD), _block(None, "Microsoft.Authorization/*")], "change_access", _OPEN),
    "second_block_with_a_bad_list": ([_block(_GOOD), _block(allow(cs.OWNER))], "change_access", _OPEN),
    "second_block_with_a_deny_list": ([_block(_GOOD), _block(cs.deny(cs.OWNER))], "change_access", _OPEN),
    "condition_on_the_wrong_block": ([_block(_GOOD, "*/read"), _block()], "change_access", _OPEN),
    "role_definitions_write_in_the_block": ([_block(_GOOD, _RA_WRITE, "Microsoft.Authorization/roleDefinitions/write")], "change_access", _OPEN),
    "deny_assignments_write_in_the_block": ([_block(_GOOD, _RA_WRITE, "Microsoft.Authorization/denyAssignments/write")], "change_access", _OPEN),
    "elevate_access_in_the_block": ([_block(_GOOD, _RA_WRITE, "Microsoft.Authorization/elevateAccess/Action")], "change_access", _OPEN),
    "only_role_definitions_write": ([_block(_GOOD, "Microsoft.Authorization/roleDefinitions/write")], "change_access", _OPEN),
    "role_definitions_write_in_an_other_block": ([_block(_GOOD), _block(_GOOD, "Microsoft.Authorization/roleDefinitions/write")], "change_access", _OPEN),
    "authorization_write_wildcard": ([_block(_GOOD, "Microsoft.Authorization/*/write")], "change_access", _OPEN),
    "star_with_a_condition": ([_block(_GOOD, "*")], "change_access", _OPEN),
    "not_actions_of_an_other_block": (
        [_block(_GOOD, "Microsoft.Authorization/*"), _block(None, "*/read", not_actions=_ONLY_RA_WRITE)],
        "change_access",
        _OPEN,
    ),
    "own_role_in_the_list": ([_block(allow(USER, pid("c0")))], "change_access", _OPEN),
    # N27 replaces N9: a wildcard that can match an access operation keeps
    # the role in change_access. The notActions do not count.
    "contributor_block_and_a_good_block": ([_block(None, "*", not_actions=_NO_ADMIN), _block(_GOOD)], "change_access", _OPEN),
    "star_that_keeps_only_the_assignment_write": ([_block(_GOOD, "*", not_actions=_ONLY_RA_WRITE)], "change_access", _OPEN),
    "all_write_block_and_a_good_block": ([_block(_GOOD), _block(None, "*/write", not_actions=_NO_ADMIN)], "change_access", _OPEN),
    "all_delete_block_and_a_good_block": ([_block(_GOOD), _block(None, "*/delete", not_actions=_NO_ADMIN)], "change_access", _OPEN),
}


@pytest.mark.parametrize("name", list(BLOCKS))
def test_n7_n27_blocks_of_a_custom_role(monkeypatch, tmp_path, name) -> None:
    blocks, tier, condition = BLOCKS[name]
    roles = {pid("c0"): cs.custom("judge-role", *blocks)}
    a = _one(monkeypatch, tmp_path, pid("c0"), roles=roles)
    assert a["classification"] == "privilege_escalation", f"judge: {name}: {a}"
    assert a["access_tier"] == tier, f"N7/N27: {name}: {a['access_tier']}"
    assert a["condition"] == condition, f"N12: {name}: {a['condition']}"


def test_n7_assignment_condition_covers_each_block(monkeypatch, tmp_path) -> None:
    roles = {
        pid("c0"): cs.custom("judge-two", _block(), _block()),
        pid("c1"): cs.custom("judge-mixed", _block(allow(BLOB)), _block()),
        pid("c2"): cs.custom("judge-definitions", _block(), _block(None, "Microsoft.Authorization/roleDefinitions/write")),
    }
    t = cs.CondTenant([(S1, "judge-sub-one")], roles)
    for user, guid in ((U1, pid("c0")), (U2, pid("c1")), (U3, pid("c2"))):
        t.add(user, "User", roles[guid]["roleName"], js.sub_scope(S1), role_guid=guid, condition=_GOOD)
    run = cs.scan(monkeypatch, tmp_path, t)
    got = {u: cs.first_assignment(run, u) for u in (U1, U2, U3)}
    assert got[U1]["access_tier"] == got[U2]["access_tier"] == cs.LIMITED, got
    assert got[U1]["condition"] == cs.limited(["assignment"], [USER]), got[U1]
    # N23: the union of the list of the block and the list of the assignment.
    assert got[U2]["condition"] == cs.limited(["assignment", "role_definition"], [USER, BLOB]), got[U2]
    assert got[U3]["access_tier"] == "change_access", "N7: roleDefinitions/write is in a block"
    assert got[U3]["condition"] == cs.not_evaluated("assignment"), got[U3]


def test_n7_a_bad_assignment_condition_does_not_undo_the_block(monkeypatch, tmp_path) -> None:
    a = _one(monkeypatch, tmp_path, cs.KV_ADMIN, cs.deny(cs.OWNER))
    assert a["access_tier"] == cs.LIMITED, a
    assert a["condition"] == cs.limited(["assignment", "role_definition"], _kv_names()), a["condition"]


def test_n8_a_list_uses_only_the_conditions_of_the_listed_definition(monkeypatch, tmp_path) -> None:
    # The holder can assign the listed role to itself with no condition on
    # the new assignment. Thus the condition of the assignment of U1 says
    # nothing about the listed role.
    roles = {pid("c0"): cs.custom("judge-role", _block())}
    t = cs.CondTenant([(S1, "judge-sub-one")], roles)
    t.add(U1, "User", "judge-role", js.sub_scope(S1), role_guid=pid("c0"), condition=allow(USER, pid("c0")))
    t.add(U2, "User", "judge-role", js.sub_scope(S1), role_guid=pid("c0"), condition=allow(USER))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U1)["access_tier"] == "change_access"
    assert cs.first_assignment(run, U2)["access_tier"] == cs.LIMITED


def test_n8_service_group_administrator_lists_itself(monkeypatch, tmp_path) -> None:
    (guid,) = [g for g, r in cs.LEARN.items() if r["roleName"] == "Service Group Administrator"]
    text = cs.LEARN[guid]["conditions"][0]["condition"]
    extra = {g: cs.custom(f"judge-{g[:4]}", {"actions": ["*/read"]}) for g in cs.listed_ids(text)}
    extra[guid] = cs.custom("Service Group Administrator", {"actions": ["*/read"]}, _block(text), role_type="BuiltInRole")
    a = _one(monkeypatch, tmp_path, guid, roles=extra)
    assert a["access_tier"] == "change_access", "N8: a role that can assign itself is a loop"


def test_n7_two_roles_with_the_same_name(monkeypatch, tmp_path) -> None:
    roles = {pid("c0"): cs.custom(cs.KV_ADMIN, _block())}
    t = cs.CondTenant([(S1, "judge-sub-one")], roles)
    t.add(U1, "User", cs.KV_ADMIN, js.sub_scope(S1), role_guid=pid("c0"))
    t.add(U2, "User", cs.KV_ADMIN, js.sub_scope(S1))
    run = cs.scan(monkeypatch, tmp_path, t)
    assert cs.first_assignment(run, U1)["access_tier"] == "change_access", "N7: ARRI used the definition of the other GUID"
    assert cs.first_assignment(run, U2)["access_tier"] == cs.LIMITED


# ===========================================================================
# N10. No other change of tier
# ===========================================================================


def test_n10_conditions_on_other_roles(monkeypatch, tmp_path) -> None:
    roles = {pid("c0"): cs.custom("judge-owner-definition", _block(_GOOD, "*"))}
    cases = [
        (cs.OWNER, "change_access", "privilege_escalation"),
        (cs.UAA, "change_access", "privilege_escalation"),
        (cs.CONTRIBUTOR, "full_control", "resource_control_broad"),
        (cs.BLOB_WRITER, "other", "data_write"),
        (cs.READER, "read_only", "read_only"),  # CR-22 R2
        ("UNKNOWN", "other", "custom_or_unknown"),
        (pid("c0"), "change_access", "privilege_escalation"),
    ]
    t = cs.CondTenant([(S1, "judge-sub-one")], roles)
    plain = cs.CondTenant([(S1, "judge-sub-one")], roles)
    for i, (role, _, _) in enumerate(cases):
        guid = None if role == "UNKNOWN" else gid(role)
        for tenant, condition in ((t, _GOOD), (plain, None)):
            tenant.add(pid(f"{0x60 + i:02x}"), "User", role, js.sub_scope(S1), role_guid=guid, condition=condition)
    with_condition = cs.scan(monkeypatch, tmp_path, t)
    without = cs.scan(monkeypatch, tmp_path, plain)
    for i, (role, tier, bucket) in enumerate(cases):
        a, b = (cs.first_assignment(r, pid(f"{0x60 + i:02x}")) for r in (with_condition, without))
        assert (a["access_tier"], a["classification"]) == (tier, bucket), f"N10: {role}: {a}"
        for key in ("classification", "access_tier", "triggering_action", "basis", "source"):
            assert a[key] == b[key], f"N10: a condition changed {key} of {role}: {b[key]!r} to {a[key]!r}"
        on = ["assignment", "role_definition"] if role == pid("c0") else ["assignment"]
        assert a["condition"] == cs.not_evaluated(*on), f"N12: {role}: {a['condition']}"


def test_n10_a_condition_on_a_block_of_a_role_that_cannot_assign(monkeypatch, tmp_path) -> None:
    roles = {pid("c0"): cs.custom("judge-data", {"dataActions": ["Microsoft.Storage/*/write"], "condition": "judge-raw text", "conditionVersion": "2.0"})}
    a = _one(monkeypatch, tmp_path, pid("c0"), roles=roles)
    assert (a["access_tier"], a["classification"]) == ("other", "data_write"), a
    assert a["condition"] == _OPEN, a["condition"]


# ===========================================================================
# N11. The rank, the breadth, the spread, the order and the columns
# ===========================================================================


@pytest.fixture
def ranked(monkeypatch, tmp_path):
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    sub, two = js.sub_scope(S1), js.sub_scope(S2)
    rg = js.sub_scope(S1, "rg-a")
    t.add(pid("31"), "User", cs.RBAC_ADMIN, rg)
    t.add(pid("32"), "User", cs.CONTRIBUTOR, rg)
    t.add(pid("33"), "User", cs.KV_ADMIN, sub)
    t.add(pid("33"), "User", cs.KV_ADMIN, two)
    t.add(pid("33"), "User", cs.READER, sub)
    t.add(pid("34"), "User", cs.KV_ADMIN, sub)
    t.add(pid("35"), "User", cs.RBAC_ADMIN, js.sub_scope(S1, "rg-b"), condition=_GOOD)
    t.add(pid("36"), "User", cs.OWNER, two, condition=_GOOD)
    # Limited at the subscription, and a real administrator in a resource group.
    t.add(pid("37"), "User", cs.KV_ADMIN, sub)
    t.add(pid("37"), "User", cs.RBAC_ADMIN, rg)
    t.add(pid("37"), "User", cs.READER, rg)
    t.add(pid("37"), "User", cs.CONTRIBUTOR, rg)
    t.add(pid("38"), "User", cs.READER, "/", visible_in=[S1, S2])
    return cs.scan(monkeypatch, tmp_path, t)


def test_n11_rank_breadth_and_spread(ranked) -> None:
    want = {
        pid("36"): ("change_access", "subscription", 1, 1),
        pid("31"): ("change_access", "resource_group", 1, 2),
        pid("37"): ("change_access", "resource_group", 1, 2),
        pid("32"): ("full_control", "resource_group", 1, 4),
        pid("33"): (cs.LIMITED, "subscription", 2, 5),
        pid("34"): (cs.LIMITED, "subscription", 1, 6),
        pid("35"): (cs.LIMITED, "resource_group", 1, 7),
        pid("38"): ("read_only", "root", 1, 8),  # CR-22 R2
    }
    for source, items, key in (("result", ranked.result, "principal_id"), ("report", ranked.report, "id")):
        got = {p[key]: (p["access_tier"], p["breadth"], p["spread"], p["rank"]) for p in items["principals"]}
        assert got == want, f"N11: {source}: {got}"


def test_n11_assignment_order(ranked) -> None:
    got = [(a["role_name"], a["access_tier"]) for a in ranked.principal(pid("37"))["assignments"]]
    assert got == [
        (cs.RBAC_ADMIN, "change_access"),
        (cs.CONTRIBUTOR, "full_control"),
        (cs.KV_ADMIN, cs.LIMITED),
        (cs.READER, "read_only"),  # CR-22 R2
    ], got


def test_n11_subscription_columns(ranked) -> None:
    for source in (ranked.result, ranked.report):
        got = {
            s["id"]: (s["principal_count"], s["change_access_principals"], s["full_control_principals"])
            for s in source["subscriptions"]
        }
        assert got == {S1: (7, 2, 1), S2: (3, 1, 0)}, f"N11: {got}"


def test_n11_limited_principals_count_in_no_column(monkeypatch, tmp_path) -> None:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(U1, "User", cs.KV_ADMIN, js.sub_scope(S1))
    t.add(U2, "User", cs.KV_ADMIN, js.sub_scope(S1))
    t.add(U2, "User", cs.CONTRIBUTOR, js.sub_scope(S1, "rg-a"))
    run = cs.scan(monkeypatch, tmp_path, t)
    (s,) = run.report["subscriptions"]
    assert (s["principal_count"], s["change_access_principals"], s["full_control_principals"]) == (2, 0, 1), s
    assert run.principal(U2)["access_tier"] == "full_control"
