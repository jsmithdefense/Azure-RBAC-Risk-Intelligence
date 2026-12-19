"""
Judge tests for v0.3.0, CR-17 section F (the Microsoft-rule flags).

No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- owner_flags (R2) is a list of dicts. Each flag dict has "flag"
  ("too_many_owners" or "single_owner"), "policy" (the Azure Policy name of
  L6), "basis" ("microsoft_rule") and "source" (the L6 URL). It has no
  number of ARRI (F3).
- owner_count counts the distinct principals with the built-in Owner role
  definition (GUID 8e3af657-...) at the subscription, at a management
  group above it, or at root. An Owner at a resource group or at a
  resource does not count.
- direct_user is a bool on each assignment (report and run_analysis).
  direct_user_assignments is the count per subscription (R2).
- The PDF says that a group counts as one ("group counts as one") and
  that Azure Policy can count differently ("Azure Policy"). It names both
  policies of L6, the L6 link and the L7 link. With no Owner it says
  "No Owner that still exists is visible to this sign-in."
"""

from __future__ import annotations

import importlib.util
import json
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

pid = js.pid
S_MANY, S_SINGLE, S_NONE, S_THREE = pid("01"), pid("02"), pid("03"), pid("04")
SUBS = [(S_MANY, "judge-a-many"), (S_SINGLE, "judge-b-single"), (S_NONE, "judge-c-none"), (S_THREE, "judge-d-three")]
U1, U2, U3, U4, U5, G1, SP1, U6 = (pid(n) for n in ("21", "22", "23", "24", "25", "26", "27", "28"))


def _tenant():
    t = js.FakeTenant(SUBS)
    sub, rg = js.sub_scope, js.sub_scope
    # S_MANY: U1, U2, G1 at the subscription, the group U4 at the management group = 4.
    t.add(U1, "User", "Owner", sub(S_MANY))
    t.add(U2, "User", "Owner", sub(S_MANY))
    t.add(G1, "Group", "Owner", sub(S_MANY))
    t.add(U1, "User", "Owner", rg(S_MANY, "rg-a"))  # the same principal again
    t.add(U5, "User", "Owner", rg(S_MANY, "rg-b"))  # below the subscription: no count
    t.add(U4, "Group", "Owner", js.mg_scope("judge-mg"), visible_in=[S_MANY, S_SINGLE])
    # S_SINGLE: the group U4 only (through the management group) = 1.
    t.add(SP1, "ServicePrincipal", "Contributor", sub(S_SINGLE))
    t.add(U6, "User", "Reader", sub(S_SINGLE))
    # S_NONE: no Owner.
    t.add(U3, "User", "Reader", sub(S_NONE))
    t.add(SP1, "ServicePrincipal", "Reader", sub(S_NONE))
    # S_THREE: exactly 3 = no flag.
    t.add(U1, "User", "Owner", sub(S_THREE))
    t.add(U2, "User", "Owner", sub(S_THREE))
    t.add(U3, "User", "Owner", sub(S_THREE))
    return t


def _graph():
    g = js.FakeGraph()
    for p, n in ((U1, "u1"), (U2, "u2"), (U3, "u3"), (U5, "u5"), (U6, "u6")):
        g.user(p, f"judge-{n}")
    g.group(U4, "judge-mg-owners", count=2)
    g.group(G1, "judge-g1", count=50)
    g.sp(SP1, "judge-sp1")
    return g


@pytest.fixture
def run(monkeypatch, tmp_path):
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


def _subs(run, source="report"):
    data = run.report if source == "report" else run.result
    items = data.get("subscriptions")
    assert isinstance(items, list) and items, f"R2: the {source} has no subscriptions list"
    out = {s["id"]: s for s in items}
    assert set(out) == {s for s, _ in SUBS}, sorted(out)
    return out


# ===========================================================================
# F1. owner_count and the owner flags
# ===========================================================================


def test_f1_owner_count_per_subscription(run) -> None:
    for source in ("report", "result"):
        subs = _subs(run, source)
        got = {s: subs[s].get("owner_count") for s in subs}
        want = {S_MANY: 4, S_SINGLE: 1, S_NONE: 0, S_THREE: 3}
        assert got == want, f"F1: {source} owner_count {got}, expected {want}"


def _flag_names(item) -> list[str]:
    flags = item.get("owner_flags")
    assert isinstance(flags, list), f"F1: owner_flags is {flags!r}"
    return sorted(f.get("flag") for f in flags)


def test_f1_flags(run) -> None:
    for source in ("report", "result"):
        subs = _subs(run, source)
        assert _flag_names(subs[S_MANY]) == ["too_many_owners"], subs[S_MANY]
        assert _flag_names(subs[S_SINGLE]) == ["single_owner"], subs[S_SINGLE]
        assert _flag_names(subs[S_NONE]) == [], f"F1: 0 visible owners gives no flag: {subs[S_NONE]}"
        assert _flag_names(subs[S_THREE]) == [], f"F1: 3 owners is not more than 3: {subs[S_THREE]}"


def test_f1_f3_flag_fields(run) -> None:
    subs = _subs(run)
    (many,) = subs[S_MANY]["owner_flags"]
    (single,) = subs[S_SINGLE]["owner_flags"]
    assert many.get("policy") == js.POLICY_TOO_MANY, many
    assert single.get("policy") == js.POLICY_SINGLE, single
    for flag in (many, single):
        assert flag.get("basis") == "microsoft_rule", f"F3: basis {flag.get('basis')!r}"
        assert flag.get("source") == js.L6_URL, f"F3: source {flag.get('source')!r}"
        numbers = [k for k, v in flag.items() if isinstance(v, (int, float)) and not isinstance(v, bool)]
        assert not numbers, f"F3: the flag has a number of ARRI: {numbers}"
        assert not any(re.search(r"score|weight|severity", k, re.I) for k in flag), flag


def test_f1_pdf_texts(run, monkeypatch) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    for want in (js.POLICY_TOO_MANY, js.POLICY_SINGLE, js.L6_URL, js.NO_OWNER_TEXT, js.L7_URL):
        assert want in text, f"F1/F2: the PDF has no {want!r}"
    assert re.search(r"group counts as one", text, re.I), "F1: the PDF does not say that a group counts as one"
    assert "Azure Policy" in text, "F1: the PDF does not say that Azure Policy can count differently"


# ===========================================================================
# F2. Direct user assignments
# ===========================================================================


def test_f2_direct_user_per_assignment(run) -> None:
    for source, items, type_key in (
        ("result", run.result["principals"], "principal_type"),
        ("report", run.report["principals"], "type"),
    ):
        for p in items:
            for a in p["assignments"]:
                assert a.get("direct_user") is (p[type_key] == "User"), f"F2: {source} {p[type_key]} direct_user {a.get('direct_user')!r}"


def test_f2_direct_user_assignments_per_subscription(run) -> None:
    subs = _subs(run)
    got = {s: subs[s].get("direct_user_assignments") for s in subs}
    # S_MANY: U1 x2, U2, U5 = 4. S_SINGLE: U6 = 1. S_NONE: U3 = 1. S_THREE: 3.
    # The management-group Owner (U4) is a group, thus the test does not
    # decide how an assignment above the subscriptions counts here.
    want = {S_MANY: 4, S_SINGLE: 1, S_NONE: 1, S_THREE: 3}
    assert got == want, f"F2: direct_user_assignments {got}, expected {want}"


def test_f2_direct_user_does_not_change_the_rank(monkeypatch, tmp_path) -> None:
    t = js.FakeTenant([(S_MANY, "judge-a")])
    t.add(U1, "User", "Contributor", js.sub_scope(S_MANY))
    t.add(G1, "Group", "Contributor", js.sub_scope(S_MANY))
    t.add(SP1, "ServicePrincipal", "Contributor", js.sub_scope(S_MANY))
    g = js.FakeGraph().user(U1, "judge-u1").group(G1, "judge-g1", count=3).sp(SP1, "judge-sp1")
    run = js.run_fake(monkeypatch, tmp_path, t, g)
    ranks = {p["principal_id"]: p["rank"] for p in run.result["principals"]}
    assert ranks[U1] == ranks[G1] == ranks[SP1] == 1, f"F2: the principal type changed the rank: {ranks}"


def test_f3_flags_add_no_score_to_the_report(run) -> None:
    for s in _subs(run).values():
        assert "total_score" not in s, s
    assert "score" not in json.dumps(run.report["subscriptions"]).lower()
