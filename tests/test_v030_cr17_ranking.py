"""
Judge tests for v0.3.0, CR-17 section A (the access ranking).

The tests run arri.analysis_api.run_analysis on a fake tenant and a fake
Microsoft Graph (tests/fixtures/cr17/judge_support.py). No test calls Azure,
Graph, a model or a key store.

How the judge reads the contract (judge choices, for the builder):
- run_analysis keeps its principal keys principal_id, display_name,
  principal_type and group_member_count, and gets the A and P keys rank,
  resolution, access_tier, breadth, spread, assignment_count,
  access_summary and capabilities. The report file (R3) uses the R3 names
  id, name, type and member_count. Both lists are in rank order.
- breadth is the scope_type text of A2 ("subscription", ...). spread is an
  int. capabilities is a JSON list of bucket names in alphabetical order.
- Each assignment in run_analysis and in the report has access_tier.
- arri.risk_model.access_tier(bucket) gives the tier of one bucket (A1).
- The A8 scope labels: root, management group, subscription, resource
  group, resource. The text "on N scopes" counts the spread.
- A4 "The report says": the PDF has the text.
- A5 "their row says": the PDF row of the assignment has the text.
"""

from __future__ import annotations

import importlib.util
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
S1, S2, S3 = pid("01"), pid("02"), pid("03")
SUBS = [(S1, "judge-sub-alpha"), (S2, "judge-sub-beta"), (S3, "judge-sub-gamma")]

OWNER3 = pid("21")
OWNER2 = pid("22")
OWNER1 = pid("23")
UAA1 = pid("24")
RBAC1 = pid("25")
OWNER_RG = pid("26")
CONTRIB_SUB = pid("27")
READER_SUB = pid("28")
READER_MG = pid("29")
READER_ROOT = pid("2a")
READER_RG = pid("2b")
READER_RES = pid("2c")
READER_MANY = pid("2d")
GROUP_BIG = pid("2e")
TIE_B = pid("2f")
TIE_A = pid("30")
SAME_1 = pid("31")
SAME_2 = pid("32")
UNKNOWN = pid("33")
MIX = pid("34")
SAME_SCOPE = pid("35")
MIXED_BREADTH = pid("36")
GROUP_UNKNOWN = pid("37")

NAMES = {
    OWNER3: "judge-owner-three",
    OWNER2: "judge-owner-two",
    OWNER1: "judge-owner-one",
    UAA1: "judge-uaa",
    RBAC1: "judge-rbac-admin",
    OWNER_RG: "judge-owner-rg",
    CONTRIB_SUB: "judge-contributor",
    READER_SUB: "judge-reader-sub",
    READER_MG: "judge-reader-mg",
    READER_ROOT: "judge-reader-root",
    READER_RG: "judge-reader-rg",
    READER_RES: "judge-reader-res",
    READER_MANY: "judge-reader-many",
    GROUP_BIG: "judge-group-big",
    TIE_B: "beta-tie",
    TIE_A: "Alpha-tie",
    SAME_1: "judge-same",
    SAME_2: "judge-same",
    UNKNOWN: "judge-unknown-role",
    MIX: "judge-mix",
    SAME_SCOPE: "judge-owner-uaa-same",
    MIXED_BREADTH: "judge-owner-mixed",
    GROUP_UNKNOWN: "judge-group-unknown",
}
GROUPS = {GROUP_BIG, GROUP_UNKNOWN}

# (access_tier, breadth, spread) and rank of each principal (A3, A4).
EXPECTED = {
    OWNER3: ("change_access", "subscription", 3, 1),
    OWNER2: ("change_access", "subscription", 2, 2),
    OWNER1: ("change_access", "subscription", 1, 3),
    UAA1: ("change_access", "subscription", 1, 3),
    RBAC1: ("change_access", "subscription", 1, 3),
    SAME_SCOPE: ("change_access", "subscription", 1, 3),
    MIXED_BREADTH: ("change_access", "subscription", 1, 3),
    OWNER_RG: ("change_access", "resource_group", 1, 8),
    MIX: ("change_access", "resource_group", 1, 8),
    CONTRIB_SUB: ("full_control", "subscription", 1, 10),
    GROUP_BIG: ("full_control", "subscription", 1, 10),
    TIE_A: ("full_control", "resource_group", 1, 12),
    TIE_B: ("full_control", "resource_group", 1, 12),
    UNKNOWN: ("other", "subscription", 1, 14),
    SAME_1: ("other", "resource", 1, 15),
    SAME_2: ("other", "resource", 1, 15),
    # CR-22 R1: the last tier. Also Reader at root is below each other tier.
    READER_ROOT: ("read_only", "root", 1, 17),
    READER_MG: ("read_only", "management_group", 1, 18),
    READER_SUB: ("read_only", "subscription", 1, 19),
    READER_MANY: ("read_only", "resource_group", 10, 20),
    READER_RG: ("read_only", "resource_group", 1, 21),
    GROUP_UNKNOWN: ("read_only", "resource_group", 1, 21),
    READER_RES: ("read_only", "resource", 1, 23),
}

EXPECTED_SUMMARY = {
    OWNER3: "Owner at subscription scope on 3 scopes",
    OWNER2: "Owner at subscription scope on 2 scopes",
    OWNER1: "Owner at subscription scope",
    UAA1: "User Access Administrator at subscription scope",
    SAME_SCOPE: "Owner at subscription scope",
    OWNER_RG: "Owner at resource group scope",
    MIX: "Owner at resource group scope",
    GROUP_BIG: "Contributor at subscription scope; group, 100 direct members",
    GROUP_UNKNOWN: "Reader at resource group scope",
    READER_MG: "Reader at management group scope",
    READER_ROOT: "Reader at root scope",
    READER_MANY: "Reader at resource group scope on 10 scopes",
    READER_RES: "Reader at resource scope",
}

KV = "Microsoft.KeyVault/vaults/kv-judge"
ST = "Microsoft.Storage/storageAccounts/stjudge"


def _tenant():
    t = js.FakeTenant(SUBS)
    sub, rg = js.sub_scope, js.sub_scope
    for s in (S1, S2, S3):
        t.add(OWNER3, "User", "Owner", sub(s))
    for s in (S1, S2):
        t.add(OWNER2, "User", "Owner", sub(s))
    t.add(OWNER1, "User", "Owner", sub(S1))
    t.add(UAA1, "User", "User Access Administrator", sub(S2))
    t.add(RBAC1, "User", "Role Based Access Control Administrator", sub(S3))
    t.add(OWNER_RG, "User", "Owner", rg(S1, "rg-a"))
    t.add(CONTRIB_SUB, "User", "Contributor", sub(S1))
    t.add(READER_SUB, "User", "Reader", sub(S1))
    t.add(READER_MG, "User", "Reader", js.mg_scope("judge-mg"), visible_in=[S1, S2])
    t.add(READER_ROOT, "User", "Reader", "/", visible_in=[S1, S2, S3])
    t.add(READER_RG, "User", "Reader", rg(S1, "rg-a"))
    t.add(READER_RES, "User", "Reader", js.sub_scope(S1, "rg-a", KV))
    for n in range(1, 11):
        t.add(READER_MANY, "User", "Reader", rg(S1, f"rg-{n:02d}"))
    t.add(GROUP_BIG, "Group", "Contributor", sub(S2))
    t.add(TIE_B, "User", "Contributor", rg(S3, "rg-t"))
    t.add(TIE_A, "User", "Contributor", rg(S3, "rg-t"))
    t.add(SAME_1, "User", "Storage Blob Data Contributor", js.sub_scope(S1, "rg-d", ST))
    t.add(SAME_2, "User", "Storage Blob Data Contributor", js.sub_scope(S1, "rg-d", ST))
    t.add(UNKNOWN, "User", "UNKNOWN", sub(S1))
    # MIX: one principal with six assignments (A6, A7).
    t.add(MIX, "User", "Reader", sub(S1))
    t.add(MIX, "User", "Key Vault Secrets User", js.sub_scope(S1, "rg-k", KV))
    t.add(MIX, "User", "Contributor", sub(S2))
    t.add(MIX, "User", "Storage Blob Data Contributor", rg(S3, "rg-c"))
    t.add(MIX, "User", "Owner", rg(S2, "rg-b"))
    t.add(MIX, "User", "Contributor", sub(S1))
    t.add(SAME_SCOPE, "User", "User Access Administrator", sub(S3))
    t.add(SAME_SCOPE, "User", "Owner", sub(S3))
    t.add(MIXED_BREADTH, "User", "Owner", sub(S1))
    t.add(MIXED_BREADTH, "User", "Owner", rg(S2, "rg-m"))
    t.add(GROUP_UNKNOWN, "Group", "Reader", rg(S2, "rg-u"))
    return t


def _graph():
    g = js.FakeGraph()
    for p, name in NAMES.items():
        if p == GROUP_BIG:
            g.group(p, name, count=100)
        elif p == GROUP_UNKNOWN:
            g.group(p, name, count=("http", 403))
        else:
            g.user(p, name)
    return g


@pytest.fixture
def run(monkeypatch, tmp_path):
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


def _by_id(items, key="principal_id"):
    return {p[key]: p for p in items}


# ===========================================================================
# A1. The access tier of an assignment
# ===========================================================================


def test_a1_access_tier_function_maps_the_buckets() -> None:
    from arri import risk_model

    assert callable(getattr(risk_model, "access_tier", None)), "A1: arri.risk_model.access_tier(bucket) does not exist"
    assert risk_model.access_tier("privilege_escalation") == "change_access"
    assert risk_model.access_tier("resource_control_broad") == "full_control"
    for bucket in risk_model.CAPABILITY_BUCKETS:
        if bucket not in ("privilege_escalation", "resource_control_broad"):
            assert risk_model.access_tier(bucket) == "other", f"A1: {bucket} must be tier other"


def test_a1_each_assignment_has_the_tier_of_its_bucket(run) -> None:
    tier_of = {"privilege_escalation": "change_access", "resource_control_broad": "full_control"}
    seen = set()
    for source, items, role_key in (
        ("result", run.result["principals"], "role_name"),
        ("report", run.report["principals"], "role"),
    ):
        for p in items:
            for a in p["assignments"]:
                assert "access_tier" in a, f"A1: a {source} assignment has no access_tier: {a}"
                want = tier_of.get(a["classification"], "other")
                if (a["classification"], a["basis"]) == ("read_only", "microsoft_rule"):
                    want = "read_only"  # CR-22 R2
                assert a["access_tier"] == want, f"A1: {source} {a[role_key]} ({a['classification']}) has tier {a['access_tier']}, not {want}"
                seen.add((a[role_key], a["access_tier"]))
    for role, tier in (
        ("Owner", "change_access"),
        ("User Access Administrator", "change_access"),
        ("Role Based Access Control Administrator", "change_access"),
        ("Contributor", "full_control"),
        ("Reader", "read_only"),  # CR-22 R2
        ("Key Vault Secrets User", "other"),
    ):
        assert (role, tier) in seen, f"A1: no {role} assignment with tier {tier}: {sorted(seen)}"


# ===========================================================================
# A2, A3, A4. Breadth, spread and the rank
# ===========================================================================


def test_a2_scope_type_has_five_values(run) -> None:
    types = {a["scope_type"] for p in run.result["principals"] for a in p["assignments"]}
    assert types == {"root", "management_group", "subscription", "resource_group", "resource"}, types
    rtypes = {a["scope_type"] for p in run.report["principals"] for a in p["assignments"]}
    assert rtypes == types, f"A2: the report scope types {rtypes} differ from the result {types}"


def test_a3_tier_breadth_spread_of_each_principal(run) -> None:
    for source, items, key in (("result", run.result["principals"], "principal_id"), ("report", run.report["principals"], "id")):
        got = _by_id(items, key)
        assert set(got) == set(EXPECTED), f"A3: the {source} principals differ: {sorted(set(got) ^ set(EXPECTED))}"
        for p, (tier, breadth, spread, _rank) in EXPECTED.items():
            item = got[p]
            for field in ("access_tier", "breadth", "spread"):
                assert field in item, f"A3: the {source} principal {NAMES[p]} has no {field}"
            assert (item["access_tier"], item["breadth"], item["spread"]) == (tier, breadth, spread), (
                f"A3: {source} {NAMES[p]}: got {(item['access_tier'], item['breadth'], item['spread'])}, "
                f"expected {(tier, breadth, spread)}"
            )
            assert isinstance(item["spread"], int) and not isinstance(item["spread"], bool)


def test_a4_rank_is_standard_competition_ranking(run) -> None:
    for source, items, key in (("result", run.result["principals"], "principal_id"), ("report", run.report["principals"], "id")):
        got = {p[key]: p.get("rank") for p in items}
        want = {p: v[3] for p, v in EXPECTED.items()}
        bad = {NAMES[p]: (got.get(p), want[p]) for p in want if got.get(p) != want[p]}
        assert not bad, f"A4: {source} rank (got, expected): {bad}"


def test_a4_list_order_is_rank_then_name_then_id(run) -> None:
    for source, items, key, name_key in (
        ("result", run.result["principals"], "principal_id", "display_name"),
        ("report", run.report["principals"], "id", "name"),
    ):
        ids = [p[key] for p in items]
        want = sorted(EXPECTED, key=lambda p: (EXPECTED[p][3], NAMES[p].lower(), p))
        assert ids == want, (
            f"A4: the {source} order is {[NAMES.get(i, i) for i in ids]}, "
            f"expected {[NAMES[p] for p in want]}"
        )
        names = [p[name_key] for p in items]
        assert names.index("Alpha-tie") < names.index("beta-tie"), "A4: the name key is not case-insensitive"


def test_a3_assignment_count_and_member_count_are_not_rank_keys(run) -> None:
    got = _by_id(run.result["principals"])
    assert got[READER_MANY]["assignment_count"] == 10
    assert got[OWNER_RG]["rank"] < got[READER_MANY]["rank"], "A3: 10 Reader assignments outrank one Owner"
    assert got[READER_SUB]["rank"] < got[READER_MANY]["rank"], "A3: breadth comes before spread"
    assert got[GROUP_BIG]["rank"] == got[CONTRIB_SUB]["rank"], "A3: the member count changed the rank"
    assert got[GROUP_BIG]["group_member_count"] == 100


def test_a3_spread_counts_distinct_scopes_of_that_tier_and_breadth(run) -> None:
    got = _by_id(run.result["principals"])
    assert got[SAME_SCOPE]["assignment_count"] == 2 and got[SAME_SCOPE]["spread"] == 1, (
        "A3: two roles at one scope are one scope"
    )
    assert got[MIXED_BREADTH]["spread"] == 1, "A3: an Owner at a resource group added to the subscription spread"
    assert got[OWNER3]["rank"] < got[OWNER2]["rank"] < got[OWNER1]["rank"]


def test_a3_a_management_group_assignment_counts_once(run) -> None:
    p = _by_id(run.result["principals"])[READER_MG]
    assert p["assignment_count"] == 1, f"S4: the MG assignment counts {p['assignment_count']} times"
    assert p["spread"] == 1
    assert len(p["assignments"]) == 1


# ===========================================================================
# A5. The required order of the built-in roles
# ===========================================================================


def test_a5_owner_equals_uaa_equals_rbac_admin_above_contributor_above_reader(run) -> None:
    got = _by_id(run.result["principals"])
    assert got[OWNER1]["rank"] == got[UAA1]["rank"] == got[RBAC1]["rank"], "A5: the three admin roles differ"
    assert got[OWNER1]["rank"] < got[CONTRIB_SUB]["rank"] < got[READER_SUB]["rank"], "A5 (O1): Owner > Contributor > Reader"


def test_a5_tier_comes_before_breadth(run) -> None:
    got = _by_id(run.result["principals"])
    assert got[OWNER_RG]["rank"] < got[CONTRIB_SUB]["rank"], "A5: Owner at a resource group must rank above Contributor at a subscription"
    assert got[TIE_A]["rank"] < got[READER_ROOT]["rank"], "A5: full control at a resource group must rank above Reader at root"


def test_a5_unknown_role_is_tier_other(run) -> None:
    p = _by_id(run.result["principals"])[UNKNOWN]
    a = p["assignments"][0]
    assert a["classification"] == "custom_or_unknown", a
    assert a["access_tier"] == "other" and p["access_tier"] == "other"


def test_a5_pdf_row_of_unknown_role_says_not_classified(run, monkeypatch) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert js.NOT_CLASSIFIED_TEXT in text, f"A5: the PDF has no {js.NOT_CLASSIFIED_TEXT!r}"


# ===========================================================================
# A6, A7, A8
# ===========================================================================

MIX_ORDER = [
    ("Owner", js.sub_scope(S2, "rg-b")),
    ("Contributor", js.sub_scope(S1)),
    ("Contributor", js.sub_scope(S2)),
    ("Storage Blob Data Contributor", js.sub_scope(S3, "rg-c")),
    ("Key Vault Secrets User", js.sub_scope(S1, "rg-k", KV)),
    ("Reader", js.sub_scope(S1)),  # CR-22 R1, R3: the read only tier is last.
]


def test_a6_assignments_in_tier_breadth_role_scope_order(run) -> None:
    p = _by_id(run.result["principals"])[MIX]
    got = [(a["role_name"], a["scope"]) for a in p["assignments"]]
    assert got == MIX_ORDER, f"A6: result order {got}"
    rp = run.rp(MIX)
    got = [(a["role"], a["scope"]) for a in rp["assignments"]]
    assert got == MIX_ORDER, f"A6: report order {got}"


def test_a7_capabilities_are_the_sorted_other_buckets(run) -> None:
    got = _by_id(run.result["principals"])
    assert got[MIX]["capabilities"] == ["credential_access", "data_write", "read_only"], got[MIX]["capabilities"]
    assert got[OWNER3]["capabilities"] == [], f"A7: a tier bucket is in the capabilities: {got[OWNER3]['capabilities']}"
    assert got[UNKNOWN]["capabilities"] == ["custom_or_unknown"], got[UNKNOWN]["capabilities"]
    assert run.rp(MIX)["capabilities"] == ["credential_access", "data_write", "read_only"]


def test_a8_access_summary_is_built_from_facts(run) -> None:
    got = _by_id(run.result["principals"])
    bad = {NAMES[p]: (got[p].get("access_summary"), want) for p, want in EXPECTED_SUMMARY.items() if got[p].get("access_summary") != want}
    assert not bad, f"A8: access_summary (got, expected): {bad}"
    report = {p: run.rp(p)["access_summary"] for p in EXPECTED_SUMMARY}
    assert report == EXPECTED_SUMMARY, f"A8: the report summaries differ: {report}"


# ===========================================================================
# A9. The ranking-basis line
# ===========================================================================


def test_a9_report_metadata_has_the_ranking_basis(run) -> None:
    ranking = run.report["metadata"].get("ranking")
    assert isinstance(ranking, dict), f"A9/R1: metadata.ranking is {ranking!r}"
    js.assert_ranking_basis(ranking.get("basis_text"), "metadata.ranking.basis_text")


def test_a9_pdf_has_the_ranking_basis_and_the_equal_rank_text(run, monkeypatch) -> None:
    texts = js.pdf_texts(monkeypatch, run.report_path)
    hits = [t for t in texts if "change access" in t.lower() and "full control" in t.lower()]
    assert hits, "A9: the PDF has no ranking-basis line"
    js.assert_ranking_basis(hits[0], "PDF")
    assert js.EQUAL_RANK_TEXT in js.joined(texts), f"A4: the PDF has no {js.EQUAL_RANK_TEXT!r}"


def test_a9_pdf_shows_rank_and_access_summary(run, monkeypatch) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    for p in (OWNER3, GROUP_BIG, READER_MG):
        assert EXPECTED_SUMMARY[p] in text, f"A8: the PDF has no access summary {EXPECTED_SUMMARY[p]!r}"
