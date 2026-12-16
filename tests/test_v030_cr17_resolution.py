"""
Judge tests for v0.3.0, CR-17 section P (principal resolution status).

A fake Microsoft Graph answers per endpoint and per principal ID: 200, 404,
401, 403, 429, 500, a time-out, a network error and a reply that is not
JSON. No test opens a network connection.

How the judge reads the contract (judge choices, for the builder):
- The lookup is arri.main.resolve_principal(credential, principal_id,
  principal_type). It gives a dict with "resolution" ("resolved",
  "not_found" or "unresolved") and "name". For resolved, name follows the
  name rule of today (displayName, then userPrincipalName, then appId, then
  the ID). For not_found, name is "Identity not found" (P6). For
  unresolved, name is the principal ID.
- arri.main.get_group_member_count(credential, group_id) gives an int, or
  None when the count is not known (P5).
- The endpoint of the type: User -> /users, Group -> /groups,
  ServicePrincipal and ManagedIdentity -> /servicePrincipals. Lead ruling
  J3: after the endpoint of the type, ARRI tries the other endpoints in the
  fixed order users, groups, servicePrincipals. The first HTTP 200 gives
  resolved, whatever came before. Without a 200, the result is not_found
  only if all three answered 404; otherwise unresolved.
- Lead ruling J17 replaces the J3 rule for a type without an endpoint:
  each type other than User, Group, ServicePrincipal and ManagedIdentity
  (ForeignGroup, Device, Unknown, an empty text, None or a new value) is
  unresolved, with no Graph request.
- Lead ruling J21: HTTP 429 gives one retry of the same request. Thus a
  fixed 429 answer gives two requests to that endpoint.
- run_analysis gives "resolution" for each principal, and display_name per
  P6. The report principal has "resolution" and "name".
- P4 progress: the progress callback of run_analysis gets the message
  "Checking principals (n of N)" for each n from 1 to N, N = the number of
  distinct principals of the scan.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "cr17" / "judge_support.py"
_NAME = "_arri_judge_cr17_support"
if _NAME in sys.modules:
    js = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _SUPPORT)
    js = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = js
    _spec.loader.exec_module(js)

from arri import main as main_mod  # noqa: E402

pid = js.pid
P = pid("21")
_ROOT = Path(__file__).resolve().parent.parent
_ALL = set(js.GRAPH_KINDS)


def _resolve(monkeypatch, graph, principal_type="User", credential=None, principal_id=P):
    js.install_graph(monkeypatch, graph)
    fn = getattr(main_mod, "resolve_principal", None)
    assert callable(fn), "P1: arri.main.resolve_principal(credential, principal_id, principal_type) does not exist"
    out = fn(credential or js.FakeCredential(), principal_id, principal_type)
    assert isinstance(out, dict) and "resolution" in out and "name" in out, f"P1: resolve_principal gave {out!r}"
    return out


# ===========================================================================
# P2. resolved: the endpoint of the type first
# ===========================================================================


@pytest.mark.parametrize(
    "ptype, kind",
    [("User", "users"), ("Group", "groups"), ("ServicePrincipal", "servicePrincipals"), ("ManagedIdentity", "servicePrincipals")],
)
def test_p2_resolved_on_the_endpoint_of_the_type(monkeypatch, ptype, kind) -> None:
    g = js.FakeGraph().set(kind, P, ("json", {"id": P, "displayName": "judge-name"}))
    out = _resolve(monkeypatch, g, ptype)
    assert out["resolution"] == "resolved" and out["name"] == "judge-name", out
    assert g.kinds_for(P) == [kind], f"P2: requests {g.kinds_for(P)}; one request to {kind} expected"


def test_p2_name_rule_is_as_now(monkeypatch) -> None:
    g = js.FakeGraph().set("users", P, ("json", {"id": P, "userPrincipalName": "judge-upn"}))
    assert _resolve(monkeypatch, g)["name"] == "judge-upn"
    g = js.FakeGraph().set("servicePrincipals", P, ("json", {"id": P, "appId": pid("a9")}))
    assert _resolve(monkeypatch, g, "ServicePrincipal")["name"] == pid("a9")
    g = js.FakeGraph().set("users", P, ("json", {"id": P}))
    out = _resolve(monkeypatch, g)
    assert out["resolution"] == "resolved" and out["name"] == P, out


def test_p2_requests_use_graph_v1_and_the_delegated_token(monkeypatch) -> None:
    g = js.FakeGraph().user(P, "judge-name")
    cred = js.FakeCredential()
    _resolve(monkeypatch, g, credential=cred)
    (req,) = g.object_requests(P)
    assert req["url"].startswith(f"https://graph.microsoft.com/v1.0/users/{P}"), req["url"]
    auth = {k.lower(): v for k, v in req["headers"].items()}.get("authorization", "")
    assert auth == "Bearer judge-graph-token", f"P2: the request has no Graph token: {sorted(req['headers'])}"
    assert any("graph.microsoft.com" in s for scopes in cred.token_requests for s in scopes), cred.token_requests


# ===========================================================================
# P2. 404 on the first endpoint, then the other two
# ===========================================================================


def test_p2_404_on_all_three_is_not_found(monkeypatch) -> None:
    g = js.FakeGraph()  # Each endpoint gives 404.
    out = _resolve(monkeypatch, g)
    assert out["resolution"] == "not_found", out
    kinds = g.kinds_for(P)
    assert kinds[0] == "users" and sorted(kinds) == sorted(js.GRAPH_KINDS), f"P2: requests {kinds}"
    assert out["name"] == js.NOT_FOUND_NAME, f"P6: name {out['name']!r}"


def test_p2_404_then_200_on_another_endpoint_is_resolved(monkeypatch) -> None:
    g = js.FakeGraph().sp(P, "judge-app")
    out = _resolve(monkeypatch, g, "User")
    assert out["resolution"] == "resolved" and out["name"] == "judge-app", out
    assert g.kinds_for(P) == ["users", "groups", "servicePrincipals"], f"J3: requests {g.kinds_for(P)}"


def test_p2_stop_at_the_first_200(monkeypatch) -> None:
    g = js.FakeGraph().group(P, "judge-group").sp(P, "judge-app")
    out = _resolve(monkeypatch, g, "User")
    assert out["resolution"] == "resolved", out
    assert g.kinds_for(P) == ["users", "groups"], f"J3: ARRI did not stop at the first 200: {g.kinds_for(P)}"


@pytest.mark.parametrize("ptype", ["ForeignGroup", "Device", "Unknown", "", None, "JudgeNewType"], ids=repr)
def test_j17_other_type_is_unresolved_with_no_request(monkeypatch, ptype) -> None:
    # Each endpoint has a 200 answer. ARRI must not ask.
    g = js.FakeGraph().user(P, "judge-user").group(P, "judge-group").sp(P, "judge-app")
    out = _resolve(monkeypatch, g, ptype)
    assert out["resolution"] == "unresolved", f"J17: the type {ptype!r} gave {out}"
    assert out["name"] == P, f"P6: an unresolved principal shows its ID: {out}"
    assert not g.requests, f"J17: the type {ptype!r} made Graph requests {g.kinds_for(P)}"


@pytest.mark.parametrize("ptype", ["ForeignGroup", "Device", "Unknown", None])
def test_j17_other_type_is_never_not_found(monkeypatch, ptype) -> None:
    # Each endpoint gives 404. Before J17 this gave not_found.
    g = js.FakeGraph()
    out = _resolve(monkeypatch, g, ptype)
    assert out["resolution"] == "unresolved", f"J17: the type {ptype!r} gave {out}"
    assert not g.requests, f"J17: the type {ptype!r} made Graph requests {g.kinds_for(P)}"


def test_j17_other_types_are_not_orphans(monkeypatch, tmp_path) -> None:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    foreign, device = pid("36"), pid("37")
    t.add(foreign, "ForeignGroup", "Contributor", js.sub_scope(S1, "rg-f"))
    t.add(device, "Device", "Reader", js.sub_scope(S1, "rg-g"))
    run = js.run_fake(monkeypatch, tmp_path, t, js.FakeGraph())
    for p in (foreign, device):
        assert run.rp(p)["resolution"] == "unresolved", run.rp(p)
        assert not run.graph.object_requests(p), f"J17: Graph requests for {p}"
    orphans = [o["principal_id"].lower() for o in run.report["orphaned_assignments"]]
    assert foreign not in orphans and device not in orphans, f"J17: a false orphan: {orphans}"
    assert run.report["metadata"]["unresolved_principal_count"] == 2, run.report["metadata"]


@pytest.mark.parametrize(
    "ptype, order",
    [
        ("User", ["users", "groups", "servicePrincipals"]),
        ("Group", ["groups", "users", "servicePrincipals"]),
        ("ServicePrincipal", ["servicePrincipals", "users", "groups"]),
        ("ManagedIdentity", ["servicePrincipals", "users", "groups"]),
    ],
)
def test_j3_fixed_endpoint_order(monkeypatch, ptype, order) -> None:
    g = js.FakeGraph()  # Each endpoint gives 404.
    out = _resolve(monkeypatch, g, ptype)
    assert out["resolution"] == "not_found", out
    assert g.kinds_for(P) == order, f"J3: {ptype} requests {g.kinds_for(P)}, expected {order}"


@pytest.mark.parametrize("first", [("http", 403), ("http", 429), ("http", 500), ("timeout",), ("bad_json",)], ids=lambda a: "-".join(map(str, a)))
def test_j3_a_later_200_after_an_error_is_resolved(monkeypatch, first) -> None:
    g = js.FakeGraph().set("users", P, first).group(P, "judge-group")
    out = _resolve(monkeypatch, g, "User")
    assert out["resolution"] == "resolved" and out["name"] == "judge-group", f"J3: {first} then 200 gave {out}"
    # J21: a 429 gives one retry of the same request.
    expected = ["users", "users", "groups"] if first == ("http", 429) else ["users", "groups"]
    assert g.kinds_for(P) == expected, f"J3: requests {g.kinds_for(P)}"


def test_j3_error_then_404_then_200_is_resolved(monkeypatch) -> None:
    g = js.FakeGraph().set("groups", P, ("http", 403)).sp(P, "judge-app")
    out = _resolve(monkeypatch, g, "Group")
    assert out["resolution"] == "resolved" and out["name"] == "judge-app", f"J3: {out}"
    assert g.kinds_for(P) == ["groups", "users", "servicePrincipals"], f"J3: requests {g.kinds_for(P)}"


def test_j3_no_200_and_one_error_is_unresolved(monkeypatch) -> None:
    g = js.FakeGraph().set("servicePrincipals", P, ("timeout",))
    out = _resolve(monkeypatch, g, "User")
    assert out["resolution"] == "unresolved", f"J3: 404, 404 and a time-out gave {out}"
    assert g.kinds_for(P) == ["users", "groups", "servicePrincipals"], f"J3: requests {g.kinds_for(P)}"


# ===========================================================================
# P2. unresolved: each other outcome
# ===========================================================================

_FAILS = [
    ("http", 401),
    ("http", 403),
    ("http", 429),
    ("http", 500),
    ("http", 503),
    ("timeout",),
    ("urlerror",),
    ("bad_json",),
    ("json", ["not", "an", "object"]),
]


@pytest.mark.parametrize("answer", _FAILS, ids=lambda a: "-".join(map(str, a)))
def test_p2_other_outcome_on_all_endpoints_is_unresolved(monkeypatch, answer) -> None:
    g = js.FakeGraph().everywhere(P, answer)
    out = _resolve(monkeypatch, g)
    assert out["resolution"] == "unresolved", f"P2: {answer} gave {out}"
    assert out["name"] == P, f"P6: an unresolved principal shows its ID: {out}"


@pytest.mark.parametrize("answer", _FAILS, ids=lambda a: "-".join(map(str, a)))
def test_p2_404_then_other_outcome_is_unresolved(monkeypatch, answer) -> None:
    g = js.FakeGraph().set("groups", P, answer).set("servicePrincipals", P, answer)
    out = _resolve(monkeypatch, g)
    assert out["resolution"] == "unresolved", f"P2/P3: 404 and then {answer} gave {out}"


def test_p2_one_404_then_403_then_404_is_unresolved(monkeypatch) -> None:
    g = js.FakeGraph().set("groups", P, ("http", 403))
    out = _resolve(monkeypatch, g)
    assert out["resolution"] == "unresolved", f"P2: not all three answered 404: {out}"


def test_p2_no_graph_token_is_unresolved(monkeypatch) -> None:
    g = js.FakeGraph()
    out = _resolve(monkeypatch, g, credential=js.NoTokenCredential())
    assert out["resolution"] == "unresolved", f"P2/P3: no Graph token gave {out}"
    assert not g.object_requests(), "P2: a request without a token"


def test_p3_an_error_in_the_lookup_is_not_not_found(monkeypatch) -> None:
    class Broken(js.FakeGraph):
        def urlopen(self, *args, **kwargs):
            raise RuntimeError("judge: a broken transport")

    out = _resolve(monkeypatch, Broken())
    assert out["resolution"] == "unresolved", f"P3: an exception gave {out}"


def test_p3_an_empty_name_is_not_not_found(monkeypatch) -> None:
    g = js.FakeGraph().set("users", P, ("json", {"id": P, "displayName": ""}))
    out = _resolve(monkeypatch, g)
    assert out["resolution"] == "resolved", f"P3: an empty name gave {out}"


# ===========================================================================
# P5. The group member count
# ===========================================================================


def _count(monkeypatch, answer):
    g = js.FakeGraph()
    g.count_answers[P.lower()] = answer
    js.install_graph(monkeypatch, g)
    return main_mod.get_group_member_count(js.FakeCredential(), P), g


def test_p5_count_is_direct_members(monkeypatch) -> None:
    value, g = _count(monkeypatch, ("text", "7"))
    assert value == 7 and not isinstance(value, bool)
    (req,) = g.count_requests(P)
    assert "/members/$count" in req["url"], req["url"]


@pytest.mark.parametrize("answer", [("http", 403), ("http", 404), ("http", 429), ("timeout",), ("urlerror",), ("text", "judge")])
def test_p5_failed_count_is_none_not_zero(monkeypatch, answer) -> None:
    value, _ = _count(monkeypatch, answer)
    assert value is None, f"P5: a failed count ({answer}) gave {value!r}, not None"


def test_p5_count_without_a_token_is_none(monkeypatch) -> None:
    js.install_graph(monkeypatch, js.FakeGraph())
    assert main_mod.get_group_member_count(js.NoTokenCredential(), P) is None


# ===========================================================================
# P1, P4, P6, P7 in a run
# ===========================================================================

S1 = pid("01")
U_OK = pid("31")
U_GONE = pid("32")
SP_GONE = pid("33")
U_403 = pid("34")
U_429 = pid("35")
U_SLOW = pid("36")
U_BAD = pid("37")
G_OK = pid("38")
G_NOCOUNT = pid("39")
U_LOW = pid("3a")


def _tenant():
    t = js.FakeTenant([(S1, "judge-sub-one")])
    t.add(U_OK, "User", "Owner", js.sub_scope(S1))
    t.add(U_GONE, "User", "Contributor", js.sub_scope(S1, "rg-a"))
    t.add(SP_GONE, "ServicePrincipal", "Reader", js.sub_scope(S1, "rg-b"))
    t.add(U_403, "User", "Reader", js.sub_scope(S1, "rg-c"))
    t.add(U_429, "User", "Reader", js.sub_scope(S1, "rg-d"))
    t.add(U_SLOW, "User", "Reader", js.sub_scope(S1, "rg-e"))
    t.add(U_BAD, "User", "Reader", js.sub_scope(S1, "rg-f"))
    t.add(G_OK, "Group", "Contributor", js.sub_scope(S1))
    t.add(G_NOCOUNT, "Group", "Reader", js.sub_scope(S1))
    t.add(U_LOW, "User", "Reader", js.sub_scope(S1, "rg-z", "Microsoft.KeyVault/vaults/kv-z"))
    return t


def _graph():
    g = js.FakeGraph()
    g.user(U_OK, "judge-ok")
    g.everywhere(U_403, ("http", 403))
    g.everywhere(U_429, ("http", 429))
    g.everywhere(U_SLOW, ("timeout",))
    g.everywhere(U_BAD, ("bad_json",))
    g.group(G_OK, "judge-group", count=5)
    g.group(G_NOCOUNT, "judge-group-nocount", count=("http", 403))
    # U_GONE, SP_GONE and U_LOW: 404 on each endpoint.
    return g


EXPECTED_RESOLUTION = {
    U_OK: "resolved",
    U_GONE: "not_found",
    SP_GONE: "not_found",
    U_403: "unresolved",
    U_429: "unresolved",
    U_SLOW: "unresolved",
    U_BAD: "unresolved",
    G_OK: "resolved",
    G_NOCOUNT: "resolved",
    U_LOW: "not_found",
}


@pytest.fixture
def run(monkeypatch, tmp_path):
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


def test_p1_each_principal_has_a_resolution(run) -> None:
    for p, want in EXPECTED_RESOLUTION.items():
        assert run.principal(p).get("resolution") == want, f"P1: result {p}: {run.principal(p).get('resolution')!r}"
        assert run.rp(p).get("resolution") == want, f"P1: report {p}: {run.rp(p).get('resolution')!r}"


def test_p6_names_of_not_found_and_unresolved(run) -> None:
    for p in (U_GONE, SP_GONE):
        assert run.principal(p)["display_name"] == js.NOT_FOUND_NAME
        assert run.rp(p)["name"] == js.NOT_FOUND_NAME and run.rp(p)["id"] == p
    for p in (U_403, U_429, U_SLOW, U_BAD):
        assert run.principal(p)["display_name"] == p, f"P6: unresolved {p} shows {run.principal(p)['display_name']!r}"
        assert run.rp(p)["name"] == p
    assert run.principal(U_OK)["display_name"] == "judge-ok"


def test_p5_member_count_known_and_unknown(run) -> None:
    assert run.principal(G_OK)["group_member_count"] == 5
    assert run.principal(G_NOCOUNT)["group_member_count"] is None
    assert run.rp(G_OK)["member_count"] == 5
    assert run.rp(G_NOCOUNT)["member_count"] is None


def test_p5_pdf_says_unknown_and_direct_members(run, monkeypatch) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert re.search(r"\bunknown\b", text, re.I), "P5: the PDF does not say 'unknown' for a null member count"
    assert "5 direct members" in text, "P5: the PDF does not say '5 direct members'"


def test_p7_not_found_principal_stays_in_the_ranking(run) -> None:
    ids = [p["principal_id"] for p in run.result["principals"]]
    assert U_GONE in ids and SP_GONE in ids
    assert isinstance(run.principal(U_GONE)["rank"], int)
    # Contributor at a resource group: tier full_control. It ranks above the Readers.
    assert run.principal(U_GONE)["rank"] < run.principal(U_403)["rank"]


def test_p4_every_principal_is_checked_not_only_the_top(monkeypatch, tmp_path) -> None:
    graph = _graph()
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), graph, top_n=1)
    checked = {r["id"].lower() for r in graph.object_requests()}
    assert checked == {p.lower() for p in EXPECTED_RESOLUTION}, f"P4: Graph checked only {sorted(checked)}"
    for p in EXPECTED_RESOLUTION:
        n = len(graph.object_requests(p))
        # CR-17 J30: one to three lookups, and one retry for each 429.
        assert 1 <= n <= 6, f"P4: {n} requests for {p}"
    orphan_ids = {o["principal_id"] for o in run.report.get("orphaned_assignments", [])}
    assert orphan_ids == {U_GONE, SP_GONE, U_LOW}, f"P4/O1: orphans outside the top 1: {orphan_ids}"


def test_p4_progress_counts_the_principals(run) -> None:
    total = len(EXPECTED_RESOLUTION)
    messages = [m for _, _, m in run.progress]
    for n in range(1, total + 1):
        want = f"Checking principals ({n} of {total})"
        assert any(want in m for m in messages), f"P4: no progress message {want!r}: {messages}"


def test_p4_readme_states_the_request_count() -> None:
    text = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert re.search(r"(one|1) to (three|3) (Microsoft )?Graph requests|up to (three|3) (Microsoft )?Graph requests", text, re.I), (
        "P4/T3: the README does not state the Graph request count per principal"
    )


def test_j30_readme_states_the_retry_count() -> None:
    # CR-17 J30: each lookup with a 429 gets one retry. Thus one principal
    # needs at most 6 lookup requests.
    text = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert re.search(r"(up to|at most) (six|6) (Microsoft )?(Graph )?(lookup )?requests", text, re.I), (
        "J30: the README does not state at most 6 Graph requests for each principal"
    )
    assert re.search(r"\b429\b|throttl", text, re.I) and re.search(r"\bretr(y|ies|ied)\b", text, re.I), (
        "J30: the README does not state the retry after a 429 answer"
    )
