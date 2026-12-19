"""
Judge tests for v0.3.0, CR-17 section O (orphaned assignments).

The fake Graph answers HTTP 404 on all three endpoints for a deleted
principal. No test calls Azure or Graph, and no test runs `az`.

How the judge reads the contract (judge choices, for the builder):
- Each item of orphaned_assignments (report and run_analysis) has the O1
  keys and also "remove_command", the O2 text
  'az role assignment delete --ids "<assignment_id>"' (O2, CR-22 T4: "the report ...
  give the removal command as text").
- metadata.unresolved_principal_count (report) and
  unresolved_principal_count (run_analysis result) give the number of
  principals with the status unresolved. The PDF and the GUI make the O3
  count line from it.
- The CLI texts of O3 and O4 are in tests/test_v030_cr17_cli.py (demo).
"""

from __future__ import annotations

import dataclasses
import importlib.util
import subprocess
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
S1, S2 = pid("01"), pid("02")
U_OK = pid("21")
U_GONE = pid("22")
SP_GONE = pid("23")
U_UNRES = pid("24")
G_UNRES = pid("25")

O1_KEYS = {"assignment_id", "principal_id", "principal_type", "role", "role_definition_id", "scope", "scope_type", "subscription_id"}


def _tenant(with_orphans: bool = True, unresolved: int = 2):
    t = js.FakeTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    t.add(U_OK, "User", "Owner", js.sub_scope(S1))
    if with_orphans:
        t.add(U_GONE, "User", "Contributor", js.sub_scope(S1, "rg-a"))
        t.add(U_GONE, "User", "Reader", js.sub_scope(S2))
        t.add(SP_GONE, "ServicePrincipal", "Reader", js.mg_scope("judge-mg"), visible_in=[S1, S2])
    if unresolved >= 1:
        t.add(U_UNRES, "User", "Reader", js.sub_scope(S1, "rg-b"))
    if unresolved >= 2:
        t.add(G_UNRES, "Group", "Reader", js.sub_scope(S2, "rg-c"))
    return t


def _graph():
    g = js.FakeGraph()
    g.user(U_OK, "judge-ok")
    g.everywhere(U_UNRES, ("http", 403))
    g.everywhere(G_UNRES, ("http", 429))
    return g


@pytest.fixture
def run(monkeypatch, tmp_path):
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


def _orphans(run, source="report"):
    data = run.report if source == "report" else run.result
    items = data.get("orphaned_assignments")
    assert isinstance(items, list), f"O1: the {source} has no orphaned_assignments list"
    return items


# ===========================================================================
# O1. The orphan list
# ===========================================================================


def test_o1_record_has_assignment_id() -> None:
    from arri.models import RoleAssignmentRecord

    names = {f.name for f in dataclasses.fields(RoleAssignmentRecord)}
    assert "assignment_id" in names, f"O1: RoleAssignmentRecord has no assignment_id: {sorted(names)}"


def test_o1_collector_keeps_the_azure_id() -> None:
    from arri.rbac_collector import collect_role_assignments

    t = js.FakeTenant([(S1, "judge-sub-one")])
    aid = t.add(U_OK, "User", "Owner", js.sub_scope(S1))
    authz = t.client_class()(None, S1)
    rd = f"{js.SUB_PATH}{S1}/providers/Microsoft.Authorization/roleDefinitions/{js.ROLE_GUIDS['Owner']}"
    (record,) = collect_role_assignments(authz, S1, {rd: "Owner"})
    assert record.assignment_id == aid, f"O1: assignment_id {record.assignment_id!r}"


def test_o1_every_assignment_of_a_not_found_principal(run) -> None:
    for source in ("report", "result"):
        items = _orphans(run, source)
        got = sorted((o["principal_id"], o["role"], o["scope"]) for o in items)
        want = sorted(
            [
                (U_GONE, "Contributor", js.sub_scope(S1, "rg-a")),
                (U_GONE, "Reader", js.sub_scope(S2)),
                (SP_GONE, "Reader", js.mg_scope("judge-mg")),
            ]
        )
        assert got == want, f"O1: {source} orphans {got}"


def test_o1_item_holds_the_record_to_recreate_it(run) -> None:
    by_scope = {o["scope"]: o for o in _orphans(run)}
    for o in by_scope.values():
        missing = O1_KEYS - set(o)
        assert not missing, f"O1: an orphan item has not {sorted(missing)}: {o}"
    mg = by_scope[js.mg_scope("judge-mg")]
    assert mg["principal_type"] == "ServicePrincipal" and mg["scope_type"] == "management_group", mg
    assert mg["role_definition_id"].rstrip("/").rsplit("/", 1)[-1].lower() == js.ROLE_GUIDS["Reader"], mg
    assert mg["assignment_id"].endswith("/providers/Microsoft.Authorization/roleAssignments/" + mg["assignment_id"].rsplit("/", 1)[-1])
    assert mg["assignment_id"].lower().startswith(js.mg_scope("judge-mg").lower()), mg
    rg = by_scope[js.sub_scope(S1, "rg-a")]
    assert rg["subscription_id"] == S1 and rg["scope_type"] == "resource_group" and rg["principal_type"] == "User"
    ids = [o["assignment_id"] for o in _orphans(run)]
    assert len(ids) == len(set(ids)) == 3, f"S4/O1: the MG orphan is listed {ids.count(mg['assignment_id'])} times"


def test_o1_unresolved_principals_are_not_orphans(run) -> None:
    pids = {o["principal_id"] for o in _orphans(run)}
    assert U_UNRES not in pids and G_UNRES not in pids, f"P3/O1: an unresolved principal is an orphan: {pids}"
    assert run.report["metadata"].get("unresolved_principal_count") == 2, run.report["metadata"]
    assert run.result.get("unresolved_principal_count") == 2


# ===========================================================================
# O2. The removal command (text only)
# ===========================================================================


def test_o2_report_gives_the_command(run) -> None:
    for o in _orphans(run):
        assert o.get("remove_command") == js.remove_command(o["assignment_id"]), o


def test_o2_pdf_gives_the_command(run, monkeypatch) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    for o in _orphans(run):
        assert js.remove_command(o["assignment_id"]) in text, f"O2: the PDF has no command for {o['assignment_id']}"


def test_o2_arri_never_runs_the_command(monkeypatch, tmp_path) -> None:
    calls = []

    def recorder(*args, **kwargs):
        calls.append(args)
        raise AssertionError("judge: ARRI started a process")

    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, recorder)
    import os

    monkeypatch.setattr(os, "system", recorder)
    run = js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())
    js.pdf_texts(monkeypatch, run.report_path)
    assert not calls, f"O2: ARRI started a process: {calls}"
    assert run.tenant.assignments and len(run.tenant.assignments) == 6, "O2: ARRI changed the tenant"


# ===========================================================================
# O3, O4. The orphan section of the PDF
# ===========================================================================


def test_o3_pdf_heading_note_and_count(run, monkeypatch) -> None:
    texts = js.pdf_texts(monkeypatch, run.report_path)
    text = js.joined(texts)
    assert js.ORPHAN_HEADING in text, f"O3: the PDF has no heading {js.ORPHAN_HEADING!r}"
    assert js.ORPHAN_NOTE in text, "O3: the PDF has not the O3 note"
    assert js.unresolved_line_re(2).search(text), "O3: the PDF has not the count line of the unresolved principals"


def test_o4_no_orphans_with_unresolved(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _tenant(with_orphans=False, unresolved=1), _graph())
    assert _orphans(run) == []
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert js.NO_ORPHANS_TEXT in text, f"O4: the PDF has no {js.NO_ORPHANS_TEXT!r}"
    assert js.unresolved_line_re(1).search(text), "O4: the PDF has not the O3 count line"


def test_o4_no_orphans_and_none_unresolved(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _tenant(with_orphans=False, unresolved=0), _graph())
    assert _orphans(run) == []
    assert run.report["metadata"].get("unresolved_principal_count") == 0
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert js.NO_ORPHANS_TEXT in text
    assert "could not be checked" not in text, "O4: the count line shows with no unresolved principal"
