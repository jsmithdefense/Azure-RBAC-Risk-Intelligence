"""
Judge tests for v0.3.0, CR-17 section R (the report file) and the PDF title
of Q3.

No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- R2 to R4 list the keys that each item must have. The tests check that
  each listed key is there and that each removed key is not there. A key
  that the contract does not name is allowed (for example
  found_in_subscriptions of S4).
- R6 for the PDF: generate_pdf_report raises an exception whose text is the
  R6 text, and writes no PDF. The GUI and the MCP parts of R6 are in
  tests/test_v030_cr17_gui.py and tests/test_v030_cr17_mcp.py.
- Q3: the title flowable of the PDF is "Azure RBAC Access Report". No
  short text of the PDF (a title, under 80 characters) has the word "Risk".
  J13: the product name "Azure RBAC Risk Intelligence" can stay. No title
  or section title (a paragraph with the Title or a HeadingN style, or a
  style made from one) has the word "Risk".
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
S_B, S_A, S_C = pid("01"), pid("02"), pid("03")
U1, G1, SP1, U_GONE = pid("21"), pid("22"), pid("23"), pid("24")

R2_KEYS = {
    "id",
    "name",
    "assignment_count",
    "principal_count",
    "change_access_principals",
    "full_control_principals",
    "owner_count",
    "owner_flags",
    "direct_user_assignments",
}
R3_KEYS = {
    "rank",
    "name",
    "type",
    "id",
    "resolution",
    "member_count",
    "access_tier",
    "breadth",
    "spread",
    "assignment_count",
    "access_summary",
    "capabilities",
    "assignments",
}
R3_REMOVED = {"severity", "cumulative_score", "riskiest_role"}
R4_KEYS = {
    "assignment_id",
    "role",
    "classification",
    "access_tier",
    "triggering_action",
    "basis",
    "source",
    "scope",
    "scope_type",
    "subscription_id",
    "direct_user",
}
R4_REMOVED = {"severity", "score"}


def _tenant():
    # The names do not sort in the order of the IDs (R2: order by name).
    t = js.FakeTenant([(S_B, "judge-sub-bravo"), (S_A, "judge-sub-alpha"), (S_C, "judge-sub-charlie")])
    t.add(U1, "User", "Owner", js.sub_scope(S_B))
    t.add(G1, "Group", "Contributor", js.sub_scope(S_A))
    t.add(G1, "Group", "Contributor", js.sub_scope(S_B, "rg-a"))
    t.add(SP1, "ServicePrincipal", "Reader", js.sub_scope(S_C))
    t.add(U_GONE, "User", "Reader", js.sub_scope(S_A, "rg-z"))
    return t


def _graph():
    return js.FakeGraph().user(U1, "judge-owner").group(G1, "judge-group", count=3).sp(SP1, "judge-app")


@pytest.fixture
def run(monkeypatch, tmp_path):
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


# ===========================================================================
# R1. metadata
# ===========================================================================


def test_r1_report_format_2_and_no_scoring(run) -> None:
    meta = run.report["metadata"]
    assert meta.get("report_format") == 2 and not isinstance(meta.get("report_format"), bool), meta.get("report_format")
    assert "scoring" not in meta, "R1: metadata.scoring is still there"


def test_r1_ranking_block(run) -> None:
    ranking = run.report["metadata"].get("ranking")
    assert isinstance(ranking, dict), ranking
    # CR-17 J31: the keys include "sources" (J28).
    assert set(ranking) == {"basis_text", "keys", "tier_source", "sources"}, sorted(ranking)
    assert ranking["keys"] == ["tier", "breadth", "spread"], ranking["keys"]
    assert ranking["tier_source"] == js.L1_URL, ranking["tier_source"]
    js.assert_ranking_basis(ranking["basis_text"], "metadata.ranking.basis_text")


def test_r1_file_name_stays(run) -> None:
    assert re.fullmatch(r"rbac_risk_[0-9]{8}_[0-9]{6}(_[0-9]+)?\.json", run.report_path.name), run.report_path.name
    assert run.report["metadata"]["report_id"] == run.report_path.stem


# ===========================================================================
# R2. subscriptions
# ===========================================================================


def test_r2_subscriptions_replace_the_risk_ranking(run) -> None:
    assert "subscription_risk_ranking" not in run.report, "R2: subscription_risk_ranking is still there"
    subs = run.report.get("subscriptions")
    assert isinstance(subs, list) and len(subs) == 3, subs
    for item in subs:
        missing = R2_KEYS - set(item)
        assert not missing, f"R2: a subscription item has not {sorted(missing)}: {item}"
        assert "total_score" not in item, f"R2: total_score is still there: {item}"
    assert [s["name"] for s in subs] == ["judge-sub-alpha", "judge-sub-bravo", "judge-sub-charlie"], "R2: the order is not by name"


def test_r2_subscription_numbers(run) -> None:
    subs = {s["id"]: s for s in run.report["subscriptions"]}
    a, b, c = subs[S_A], subs[S_B], subs[S_C]
    assert (a["assignment_count"], a["principal_count"]) == (2, 2), a
    assert (b["assignment_count"], b["principal_count"]) == (2, 2), b
    assert (c["assignment_count"], c["principal_count"]) == (1, 1), c
    assert (b["change_access_principals"], b["full_control_principals"]) == (1, 1), b
    assert (a["change_access_principals"], a["full_control_principals"]) == (0, 1), a
    assert (c["change_access_principals"], c["full_control_principals"]) == (0, 0), c


def test_j8_management_group_assignment_counts_in_each_subscription(monkeypatch, tmp_path) -> None:
    # Lead ruling J8: an assignment above the subscriptions counts in each
    # subscription of its found_in_subscriptions, and once in the tenant total.
    mg_owner, root_reader = pid("31"), pid("32")
    t = js.FakeTenant([(S_A, "judge-sub-alpha"), (S_B, "judge-sub-bravo"), (S_C, "judge-sub-charlie")])
    t.add(mg_owner, "User", "Owner", js.mg_scope("judge-mg"), visible_in=[S_A, S_B])
    t.add(root_reader, "User", "Reader", "/", visible_in=[S_A, S_B, S_C])
    t.add(U1, "User", "Contributor", js.sub_scope(S_C))
    g = js.FakeGraph().user(mg_owner, "judge-mg-owner").user(root_reader, "judge-root-reader").user(U1, "judge-c")
    run = js.run_fake(monkeypatch, tmp_path, t, g)
    for source, subs in (("report", run.report["subscriptions"]), ("result", run.result["subscriptions"])):
        by_id = {s["id"]: s for s in subs}
        for sub in (S_A, S_B):
            got = {k: by_id[sub][k] for k in ("assignment_count", "principal_count", "change_access_principals", "full_control_principals", "owner_count")}
            want = {"assignment_count": 2, "principal_count": 2, "change_access_principals": 1, "full_control_principals": 0, "owner_count": 1}
            assert got == want, f"J8: {source} {sub}: {got}"
        got = {k: by_id[S_C][k] for k in ("assignment_count", "principal_count", "change_access_principals", "full_control_principals", "owner_count")}
        want = {"assignment_count": 2, "principal_count": 2, "change_access_principals": 0, "full_control_principals": 1, "owner_count": 0}
        assert got == want, f"J8: {source} {S_C}: {got}"
    assert run.report["metadata"]["total_assignments"] == 3, f"J8/S4: tenant total {run.report['metadata']['total_assignments']}"
    assert run.result["summary"]["total_assignments"] == 3


def test_r2_run_analysis_gives_the_same_subscriptions(run) -> None:
    assert "subscription_risk_ranking" not in run.result
    got = run.result.get("subscriptions")
    assert [s.get("name") for s in got] == [s["name"] for s in run.report["subscriptions"]]
    for item in got:
        assert not (R2_KEYS - set(item)), f"M1/R2: a run_analysis subscription item has not {sorted(R2_KEYS - set(item))}"


# ===========================================================================
# R3, R4, R5
# ===========================================================================


def test_r3_principal_keys(run) -> None:
    for p in run.report["principals"]:
        missing = R3_KEYS - set(p)
        assert not missing, f"R3: a principal has not {sorted(missing)}: {sorted(p)}"
        assert not (R3_REMOVED & set(p)), f"R3: removed keys are there: {sorted(R3_REMOVED & set(p))}"
        assert p["resolution"] in ("resolved", "not_found", "unresolved")
        assert p["access_tier"] in js.TIER_ORDER and p["breadth"] in js.BREADTH_ORDER
        assert isinstance(p["capabilities"], list) and isinstance(p["rank"], int)


def test_r4_assignment_keys(run) -> None:
    for p in run.report["principals"]:
        for a in p["assignments"]:
            missing = R4_KEYS - set(a)
            assert not missing, f"R4: an assignment has not {sorted(missing)}: {sorted(a)}"
            assert not (R4_REMOVED & set(a)), f"R4: removed keys are there: {sorted(R4_REMOVED & set(a))}"
            assert isinstance(a["direct_user"], bool)
            assert a["assignment_id"].rsplit("/", 1)[-1].startswith("00000000-0000-0000-0000-0000000000")


def test_r4_run_analysis_assignments_drop_score_and_severity(run) -> None:
    for p in run.result["principals"]:
        for key in ("severity", "cumulative_score", "riskiest_role"):
            assert key not in p, f"R3: run_analysis principal has {key}"
        for a in p["assignments"]:
            assert "score" not in a and "severity" not in a, f"R4: run_analysis assignment has a score: {sorted(a)}"
            for key in ("assignment_id", "access_tier", "direct_user"):
                assert key in a, f"R4: run_analysis assignment has no {key}"


def test_r5_role_classifications_and_orphans(run) -> None:
    roles = run.report.get("role_classifications")
    assert isinstance(roles, list) and roles, roles
    for r in roles:
        assert {"role", "bucket", "triggering_action", "subscriptions"} <= set(r), r
    assert {r["role"] for r in roles} == {"Owner", "Contributor", "Reader"}
    orphans = run.report.get("orphaned_assignments")
    assert isinstance(orphans, list) and [o["principal_id"] for o in orphans] == [U_GONE], orphans


def test_r_report_has_no_score_words(run) -> None:
    text = json.dumps(run.report)
    for word in ("total_score", "cumulative_score", "riskiest_role", '"severity"', '"score"', "weights_basis", "custom_weights"):
        assert word not in text, f"R/X: the report has {word}"


# ===========================================================================
# R6. An older report
# ===========================================================================


def test_r6_pdf_export_refuses_an_old_report(tmp_path) -> None:
    from arri import pdf_report

    path = tmp_path / "rbac_risk_20261201_100000.json"
    path.write_text(json.dumps(js.old_report(S_A)), encoding="utf-8")
    with pytest.raises(Exception) as info:
        pdf_report.generate_pdf_report(str(path))
    assert js.OLD_REPORT_TEXT in str(info.value), f"R6: the error is {info.value!r}"
    assert not path.with_suffix(".pdf").exists(), "R6: a PDF was made from an old report"


@pytest.mark.parametrize("fmt", [1, "2", None, 3])
def test_r6_pdf_export_refuses_other_formats(tmp_path, fmt) -> None:
    from arri import pdf_report

    data = js.old_report(S_A)
    if fmt is not None:
        data["metadata"]["report_format"] = fmt
    path = tmp_path / "rbac_risk_20261201_100001.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(Exception) as info:
        pdf_report.generate_pdf_report(str(path))
    assert js.OLD_REPORT_TEXT in str(info.value), f"R6: report_format {fmt!r}: {info.value!r}"


# ===========================================================================
# Q3. The PDF title and the section titles
# ===========================================================================


def test_q3_pdf_title_and_sections(run, monkeypatch) -> None:
    texts = js.pdf_texts(monkeypatch, run.report_path)
    assert texts and texts[0] == "Azure RBAC Access Report", f"Q3: the PDF title is {texts[:1]!r}"
    assert "Azure RBAC Risk Report" not in texts
    # A title is a short text. No short text of the PDF has "Risk" as a word.
    # J13: the product name can stay.
    bad = [t for t in texts if len(t) < 80 and re.search(r"\bRisk\b", t.replace(js.PRODUCT_NAME, ""))]
    assert not bad, f"Q3/X4: titles with the word Risk: {bad}"


def test_j13_no_pdf_section_title_has_risk(run, monkeypatch) -> None:
    headings = js.pdf_headings(monkeypatch, run.report_path)
    assert headings and headings[0] == "Azure RBAC Access Report", f"judge: the PDF headings are {headings[:3]}"
    sections = [h for h in headings if h.startswith("Section ")]
    assert len(sections) >= 4, f"judge: the PDF has the section titles {sections}"
    bad = [h for h in headings if re.search(r"(?i)\brisk\b", h)]
    assert not bad, f"J13/Q3: PDF titles with the word Risk: {bad}"
