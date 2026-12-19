"""
Judge tests for v0.3.0, CR-22, section "Owner count" (O1 to O4).

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- O1 "does not count": a principal counts when Graph could not check it
  (unresolved), or when no resolution is known.
- O3 "no text or output cites PCI DSS any more": the README, the code, the
  page and each output of a scan. The tests can name it.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

cs, js, pid = c22.cs, c22.js, c22.pid

S1, S2 = c22.S1, c22.S2


def _tenant(live: int, deleted: int = 0, unchecked: int = 0):
    """Owners of S1. S2 has one live Owner."""
    tenant = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    graph = js.FakeGraph()
    for i in range(1, live + deleted + unchecked + 1):
        tenant.add(c22.P(i), "User", "Owner", js.sub_scope(S1))
        if i <= live:
            graph.user(c22.P(i), c22.name_of(i))
        elif i > live + deleted:
            graph.everywhere(c22.P(i), ("http", 403))
    tenant.add(c22.P(50), "User", "Owner", js.sub_scope(S2))
    graph.user(c22.P(50), c22.name_of(50))
    return tenant, graph


CASES = [
    # live, deleted, unchecked, owner_count, flags
    (1, 1, 0, 1, ["single_owner"]),
    (3, 1, 0, 3, []),
    (4, 1, 0, 4, ["too_many_owners"]),
    (2, 1, 0, 2, []),
    (1, 0, 1, 2, []),
    (0, 0, 1, 1, ["single_owner"]),
    (3, 0, 1, 4, ["too_many_owners"]),
    (0, 1, 0, 0, []),
]


@pytest.mark.parametrize(("live", "deleted", "unchecked", "count", "flags"), CASES)
def test_o1_deleted_owners_do_not_count(monkeypatch, tmp_path, live, deleted, unchecked, count, flags) -> None:
    tenant, graph = _tenant(live, deleted, unchecked)
    run = js.run_fake(monkeypatch, tmp_path, tenant, graph)
    total = live + deleted + unchecked
    for source in (run.result, run.report):
        (sub,) = [s for s in source["subscriptions"] if s["id"] == S1]
        assert sub["owner_count"] == count, f"O1: {sub}"
        assert [f["flag"] for f in sub["owner_flags"]] == flags, f"O1: {sub}"
        # The other columns still count each principal.
        assert (sub["principal_count"], sub["change_access_principals"], sub["assignment_count"], sub["direct_user_assignments"]) == (
            total, total, total, total,
        ), f"O1: an other column changed: {sub}"
        (other,) = [s for s in source["subscriptions"] if s["id"] == S2]
        assert (other["owner_count"], [f["flag"] for f in other["owner_flags"]]) == (1, ["single_owner"]), other


def test_o1_a_deleted_owner_above_the_subscription(monkeypatch, tmp_path) -> None:
    tenant, graph = _tenant(1)
    tenant.add(c22.P(40), "Group", "Owner", js.mg_scope("judge-mg"), visible_in=[S1, S2])
    tenant.add(c22.P(41), "ServicePrincipal", "Owner", "/", visible_in=[S1, S2])
    run = js.run_fake(monkeypatch, tmp_path, tenant, graph)
    assert {s["id"]: s["owner_count"] for s in run.result["subscriptions"]} == {S1: 1, S2: 1}, "O1"


def test_o1_the_deleted_owner_still_ranks_and_is_an_orphan(monkeypatch, tmp_path) -> None:
    tenant, graph = _tenant(1, deleted=1)
    run = js.run_fake(monkeypatch, tmp_path, tenant, graph)
    gone = run.principal(c22.P(2))
    assert (gone["resolution"], gone["access_tier"], gone["rank"]) == ("not_found", "change_access", 1), gone
    assert [o["principal_id"] for o in run.result["orphaned_assignments"]] == [c22.P(2)]


def test_o1_without_resolutions_each_owner_counts(monkeypatch, tmp_path) -> None:
    from arri import main

    calls = []
    real = main.subscription_summaries
    monkeypatch.setattr(main, "subscription_summaries", lambda *a, **k: calls.append(a) or real(*a, **k))
    tenant, graph = _tenant(2)
    js.run_fake(monkeypatch, tmp_path, tenant, graph)
    assert calls, "judge: run_scan did not call subscription_summaries"
    items, subs = calls[0][0], calls[0][1]
    one, two = c22.P(1), c22.P(2)
    for args, count in (
        ((), 2),
        ((None,), 2),
        (({},), 2),
        (({one: "resolved"},), 2),
        (({one: "resolved", two: "unresolved"},), 2),
        (({one: "resolved", two: "not_found"},), 1),
    ):
        (sub,) = [s for s in real(items, subs, *args) if s["id"] == S1]
        assert sub["owner_count"] == count, f"O1: {args}: {sub}"


def test_o1_cli_and_pdf_show_the_count(monkeypatch, tmp_path, capsys) -> None:
    tenant, graph = _tenant(3, deleted=1)
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, graph)
    (line,) = [x for x in out.out.splitlines() if x.startswith("judge-sub-one") and re.search(r"\s{2,}\d", x)]
    # Assignments, principals, change access, full control, owners, direct user assignments.
    assert re.split(r"\s{2,}", line.strip())[1:6] == ["4", "4", "4", "0", "3"], f"O1: the CLI row is {line!r}"
    assert "too many owners" not in line.lower(), f"O1: the CLI shows the flag: {line!r}"


# ===========================================================================
# O2. The note
# ===========================================================================

_DELETED = re.compile(r"deleted principal\b[^.]*\b(does not|not|never)\b[^.]*\bcount", re.I)


def test_o2_the_note_says_that_a_deleted_principal_does_not_count(monkeypatch, tmp_path) -> None:
    from arri import risk_model as rm

    assert _DELETED.search(c22.flat(rm.OWNER_COUNT_NOTE)), f"O2: {rm.OWNER_COUNT_NOTE}"
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    assert _DELETED.search(js.joined(js.pdf_texts(monkeypatch, run.report_path))), "O2: the PDF has no such note"


def test_o2_gui_and_readme() -> None:
    page = (c22.SRC / "gui" / "web" / "index.html").read_text(encoding="utf-8")
    page += (c22.SRC / "gui" / "web" / "app.js").read_text(encoding="utf-8")
    assert _DELETED.search(c22.flat(re.sub(r"<[^>]+>", " ", page))), "O2: the page has no such note"
    assert _DELETED.search(c22.flat(c22.readme())), "O2: the README does not say it"


# ===========================================================================
# O3. The source of the flags
# ===========================================================================


def test_o3_source_and_policy_names(monkeypatch, tmp_path) -> None:
    from arri import risk_model as rm

    assert rm.OWNER_POLICY_SOURCE == js.DEFENDER_URL
    tenant, graph = _tenant(4)
    run = js.run_fake(monkeypatch, tmp_path, tenant, graph)
    flags = {f["flag"]: (f["policy"], f["source"]) for s in run.result["subscriptions"] for f in s["owner_flags"]}
    assert flags == {
        "too_many_owners": (js.POLICY_TOO_MANY, js.DEFENDER_URL),
        "single_owner": (js.POLICY_SINGLE, js.DEFENDER_URL),
    }, f"O3: {flags}"


def test_o3_no_text_names_pci_dss(monkeypatch, tmp_path, capsys) -> None:
    pci = re.compile(r"\bpci\b", re.I)
    files = [c22.ROOT / "README.md"] + [p for p in c22.SRC.rglob("*") if p.suffix in (".py", ".js", ".html", ".css")]
    bad = [p.name for p in files if pci.search(p.read_text(encoding="utf-8"))]
    assert not bad, f"O3: these files name PCI DSS: {bad}"
    run = js.run_demo_analysis(monkeypatch, tmp_path / "run")
    texts = {
        "the result": json.dumps(run.result),
        "the report": json.dumps(run.report),
        "the PDF": js.joined(js.pdf_texts(monkeypatch, run.report_path)),
    }
    (tmp_path / "cli").mkdir()
    texts["the CLI"] = js.run_cli_demo(monkeypatch, tmp_path / "cli", capsys).out
    for label, text in texts.items():
        assert not pci.search(text), f"O3: {label} names PCI DSS"


def test_o3_readme_links_the_source() -> None:
    assert js.DEFENDER_URL in c22.readme(), "O3: the README does not link the Defender for Cloud page"


# ===========================================================================
# O4. No Owner that still exists
# ===========================================================================

_NO_OWNER = "No Owner that still exists is visible to this sign-in."


def test_o4_the_text(monkeypatch, tmp_path, capsys) -> None:
    from arri import risk_model as rm

    assert rm.NO_OWNER_TEXT == _NO_OWNER, f"O4: {rm.NO_OWNER_TEXT}"
    page = c22.flat((c22.SRC / "gui" / "web" / "index.html").read_text(encoding="utf-8"))
    page += c22.flat((c22.SRC / "gui" / "web" / "app.js").read_text(encoding="utf-8"))
    assert _NO_OWNER in page and "No Owner assignment visible" not in page, "O4: the page"
    tenant, graph = _tenant(0, deleted=1)
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, graph)
    assert _NO_OWNER in c22.flat(run.out), "O4: the CLI does not show the text for a deleted Owner"
    (path,) = [p for p in run.reports if p.name.startswith("rbac_risk_")]
    assert _NO_OWNER in js.joined(js.pdf_texts(monkeypatch, path)), "O4: the PDF"
