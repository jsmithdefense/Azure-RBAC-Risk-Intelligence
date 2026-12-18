"""
Judge tests for v0.3.0, CR-17 section S (scope levels).

No test calls Azure or Microsoft Graph. The fake tenant gives the
management-group and root assignments through the list of each
subscription (L2), with the same role assignment ID.

How the judge reads the contract (judge choices, for the builder):
- S2: arri.scope_utils.extract_scope_display_name(scope, scope_type,
  tenant_id=None) gives the display name. tenant_id is the tenant ID of the
  sign-in. run_analysis gives the name in scope_display_name of each
  assignment, as now.
- S4 (lead ruling J2): each assignment in run_analysis and in the report
  has found_in_subscriptions, the sorted IDs of the scanned subscriptions
  whose list gave it. subscription_id is one of them.
- S3: the fake authorization client fails each list at a scope that is not
  a subscription. Thus ARRI calls no management-group API through it.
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

from arri.scope_utils import classify_scope, extract_scope_display_name  # noqa: E402

pid = js.pid
S1, S2 = pid("01"), pid("02")
P_MG = pid("21")
P_ROOT_MG = pid("22")
P_ROOT = pid("23")
P_SUB = pid("24")
_ROOT = Path(__file__).resolve().parent.parent


# ===========================================================================
# S1. classify_scope
# ===========================================================================


@pytest.mark.parametrize(
    "scope, expected",
    [
        ("/", "root"),
        ("/providers/Microsoft.Management/managementGroups/judge-mg", "management_group"),
        ("/PROVIDERS/MICROSOFT.MANAGEMENT/MANAGEMENTGROUPS/JUDGE-MG", "management_group"),
        ("/providers/microsoft.management/managementgroups/" + pid("f0"), "management_group"),
        (js.sub_scope(S1), "subscription"),
        (js.sub_scope(S1, "rg-a"), "resource_group"),
        (js.sub_scope(S1, "rg-a", "Microsoft.KeyVault/vaults/kv-a"), "resource"),
        (js.sub_scope(S1).upper(), "subscription"),
        (js.sub_scope(S1, "RG-A").replace("resourceGroups", "RESOURCEGROUPS"), "resource_group"),
    ],
)
def test_s1_classify_scope(scope, expected) -> None:
    assert classify_scope(scope) == expected, f"S1: classify_scope({scope!r})"


def test_s1_a_path_below_a_management_group_is_not_a_management_group() -> None:
    scope = "/providers/Microsoft.Management/managementGroups/judge-mg/providers/Microsoft.Judge/things/x"
    assert classify_scope(scope) != "management_group", "S1: a part after the group name is not the group"


# ===========================================================================
# S2. Display names
# ===========================================================================


def test_s2_root_display_name() -> None:
    assert extract_scope_display_name("/", "root") == "Root (/)"


def test_s2_management_group_display_name_is_its_name() -> None:
    scope = js.mg_scope("judge-mg")
    assert extract_scope_display_name(scope, "management_group") == "judge-mg"
    assert extract_scope_display_name(scope, "management_group", tenant_id=js.TENANT) == "judge-mg"


def test_s2_tenant_root_group_display_name() -> None:
    scope = js.mg_scope(js.TENANT)
    assert extract_scope_display_name(scope, "management_group", tenant_id=js.TENANT) == "Tenant root group"
    upper = js.mg_scope(js.TENANT.upper())
    assert extract_scope_display_name(upper, "management_group", tenant_id=js.TENANT) == "Tenant root group"


def test_s2_old_scope_types_keep_their_names() -> None:
    assert extract_scope_display_name(js.sub_scope(S1), "subscription") == "subscription"
    assert extract_scope_display_name(js.sub_scope(S1, "rg-a"), "resource_group") == "rg-a"
    res = js.sub_scope(S1, "rg-a", "Microsoft.KeyVault/vaults/kv-a")
    assert extract_scope_display_name(res, "resource") == "rg-a/kv-a"


def _tenant():
    t = js.FakeTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    t.add(P_MG, "User", "Reader", js.mg_scope("judge-mg"), visible_in=[S1, S2])
    t.add(P_ROOT_MG, "User", "Owner", js.mg_scope(js.TENANT), visible_in=[S1, S2])
    t.add(P_ROOT, "User", "Reader", "/", visible_in=[S1, S2])
    t.add(P_SUB, "User", "Contributor", js.sub_scope(S1))
    t.add(P_SUB, "User", "Contributor", js.sub_scope(S2))
    return t


def _graph():
    g = js.FakeGraph()
    for p, name in ((P_MG, "judge-mg-reader"), (P_ROOT_MG, "judge-root-owner"), (P_ROOT, "judge-root-reader"), (P_SUB, "judge-sub-contributor")):
        g.user(p, name)
    return g


@pytest.fixture
def run(monkeypatch, tmp_path):
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


def _assignments(run, principal_id):
    return run.principal(principal_id)["assignments"]


def test_s2_run_gives_the_display_names(run) -> None:
    (mg,) = _assignments(run, P_MG)
    assert mg["scope_type"] == "management_group" and mg["scope_display_name"] == "judge-mg", mg
    (root_mg,) = _assignments(run, P_ROOT_MG)
    assert root_mg["scope_type"] == "management_group", root_mg
    assert root_mg["scope_display_name"] == "Tenant root group", root_mg
    (root,) = _assignments(run, P_ROOT)
    assert root["scope_type"] == "root" and root["scope_display_name"] == "Root (/)", root


def test_s2_pdf_shows_tenant_root_group_and_no_tenant_id(run, monkeypatch) -> None:
    texts = js.pdf_texts(monkeypatch, run.report_path)
    text = js.joined(texts)
    assert "Tenant root group" in text, "S2: the PDF does not show 'Tenant root group'"
    assert "Root (/)" in text, "S2: the PDF does not show 'Root (/)'"
    assert js.TENANT.lower() not in text.lower(), "S2/G5: the PDF shows the tenant ID"


# ===========================================================================
# S3. No management-group API; the README sentence
# ===========================================================================


def test_s3_only_subscription_lists(run) -> None:
    assert run.tenant.listed_scopes, "S3: ARRI listed no assignments"
    assert all(s.lower().startswith("/subscriptions/") for s in run.tenant.listed_scopes), run.tenant.listed_scopes


def test_s3_no_management_group_client_is_imported() -> None:
    import re

    src = _ROOT / "src" / "arri"
    client = re.compile(r"azure\.mgmt\.managementgroups|ManagementGroupsAPI|\.management_groups\.")
    hits = [p.name for p in src.rglob("*.py") if client.search(p.read_text(encoding="utf-8"))]
    assert not hits, f"S3: these modules use a management-group client: {hits}"


def test_s3_readme_states_the_limit() -> None:
    text = " ".join((_ROOT / "README.md").read_text(encoding="utf-8").split())
    assert js.S3_README in text, f"S3: the README does not say {js.S3_README!r}"


# ===========================================================================
# S4. One assignment from many subscription lists
# ===========================================================================


def test_s4_management_group_assignment_kept_once(run) -> None:
    for p in (P_MG, P_ROOT_MG, P_ROOT):
        items = _assignments(run, p)
        assert len(items) == 1, f"S4: the assignment of {p} is {len(items)} times in the result"
        assert len(run.rp(p)["assignments"]) == 1, f"S4: the assignment of {p} is in the report more than once"


def test_s4_found_in_each_scanned_subscription(run) -> None:
    for source, item in (("result", _assignments(run, P_MG)[0]), ("report", run.rp(P_MG)["assignments"][0])):
        assert item.get("found_in_subscriptions") == [S1, S2], f"S4: {source} found_in_subscriptions = {item.get('found_in_subscriptions')!r}"
        assert item["subscription_id"] in (S1, S2), f"S4: {source} subscription_id = {item['subscription_id']}"
    sub = [a for a in run.rp(P_SUB)["assignments"]]
    assert sorted(a["found_in_subscriptions"] for a in sub) == [[S1], [S2]], sub


def test_s4_tenant_total_counts_it_once(run) -> None:
    # 3 assignments above the subscriptions and 2 at the subscriptions.
    assert run.result["summary"]["total_assignments"] == 5, run.result["summary"]
    assert run.report["metadata"]["total_assignments"] == 5, run.report["metadata"]


def test_s4_the_same_id_keeps_one_record(run) -> None:
    ids = [a["assignment_id"] for p in run.report["principals"] for a in p["assignments"]]
    assert len(ids) == len(set(ids)) == 5, ids


def test_j2_found_in_subscriptions_is_sorted(monkeypatch, tmp_path) -> None:
    # The scan lists S2 first. The field is still in sorted order (J2).
    t = js.FakeTenant([(S2, "judge-sub-two"), (S1, "judge-sub-one")])
    t.add(P_MG, "User", "Reader", js.mg_scope("judge-mg"), visible_in=[S2, S1])
    g = js.FakeGraph().user(P_MG, "judge-mg-reader")
    run = js.run_fake(monkeypatch, tmp_path, t, g)
    (item,) = _assignments(run, P_MG)
    assert item.get("found_in_subscriptions") == sorted([S1, S2]), f"J2: {item.get('found_in_subscriptions')!r}"
    (report_item,) = run.rp(P_MG)["assignments"]
    assert report_item.get("found_in_subscriptions") == sorted([S1, S2]), f"J2: {report_item.get('found_in_subscriptions')!r}"


def test_j2_found_only_in_the_subscriptions_that_list_it(monkeypatch, tmp_path) -> None:
    s3 = pid("03")
    t = js.FakeTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two"), (s3, "judge-sub-three")])
    t.add(P_MG, "User", "Reader", js.mg_scope("judge-mg"), visible_in=[s3, S1])
    g = js.FakeGraph().user(P_MG, "judge-mg-reader")
    run = js.run_fake(monkeypatch, tmp_path, t, g)
    (item,) = _assignments(run, P_MG)
    assert item.get("found_in_subscriptions") == sorted([S1, s3]), f"J2: {item.get('found_in_subscriptions')!r}"
