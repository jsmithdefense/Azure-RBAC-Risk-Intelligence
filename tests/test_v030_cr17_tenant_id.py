"""
Judge tests for v0.3.0, CR-17 lead ruling J12 (S2, G5, O2): the tenant ID
part of a scope or an assignment ID.

The tenant root group is the management group whose name is the tenant ID.
Its scope and the IDs of its assignments hold the tenant ID. The report file
keeps the full values. The CLI, the PDF and the GUI show the tenant ID part
as "<tenant-id>". For an orphan at such a scope, the command line says "The
full assignment ID is in the report file. It holds your tenant ID." Each
other orphan shows its full command.

The fakes give the sign-in, the subscriptions, the authorization client and
Microsoft Graph. No test calls Azure or Graph, and no test runs `az`.

How the judge reads the ruling (judge choices, for the builder):
- CLI: no line holds the tenant ID, except the existing "Signed in as"
  line (it names the tenant of the sign-in; J12 does not name it). Each
  orphan line with a tenant-root-group scope shows the scope with
  "<tenant-id>", and the J12 sentence is in place of its command.
- PDF: no text holds the tenant ID. The tenant-root-group orphan shows
  "<tenant-id>" and the J12 sentence, and no removal command.
- GUI: no value of results() or principal() holds the tenant ID. For a
  tenant-root-group scope, the scope and the assignment_id show
  "<tenant-id>" in place of the tenant ID. The remove_command of such an
  orphan is the J12 sentence.
- The report file keeps the full scope, assignment_id and remove_command.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_SUPPORT = _TESTS / "fixtures" / "cr17" / "judge_support.py"
_NAME = "_arri_judge_cr17_support"
if _NAME in sys.modules:
    js = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _SUPPORT)
    js = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = js
    _spec.loader.exec_module(js)


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gui = _load("_arri_judge_cr17_gui_base", _TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

pid = js.pid
S1 = pid("01")
P_ROOT_OWNER = pid("31")
P_GONE_ROOT = pid("32")
P_GONE_SUB = pid("33")
# The orphan scope has the tenant ID in upper case. The mask ignores case.
ROOT_SCOPE = js.mg_scope(js.TENANT)
ROOT_SCOPE_UPPER = js.mg_scope(js.TENANT.upper())
_TENANT_RE = re.compile(re.escape(js.TENANT), re.IGNORECASE)
_COMMAND = "az role assignment delete"


class _Ids:
    owner_root = ""
    gone_root = ""
    gone_sub = ""


def _tenant() -> tuple[js.FakeTenant, _Ids]:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    ids = _Ids()
    ids.owner_root = t.add(P_ROOT_OWNER, "User", "Owner", ROOT_SCOPE, visible_in=[S1])
    ids.gone_root = t.add(P_GONE_ROOT, "User", "Reader", ROOT_SCOPE_UPPER, visible_in=[S1])
    ids.gone_sub = t.add(P_GONE_SUB, "User", "Contributor", js.sub_scope(S1, "rg-a"))
    return t, ids


def _graph() -> js.FakeGraph:
    # The two other principals get HTTP 404 on each endpoint: not_found.
    return js.FakeGraph().user(P_ROOT_OWNER, "judge-root-owner")


def _orphan(items: list, principal_id: str) -> dict:
    hits = [o for o in items if str(o.get("principal_id", "")).lower() == principal_id.lower()]
    assert len(hits) == 1, f"judge: orphan {principal_id} is {len(hits)} times in {items}"
    return hits[0]


def _tenant_hits(text: str) -> list[str]:
    return [line for line in text.splitlines() if _TENANT_RE.search(line)]


# ===========================================================================
# The report file keeps the tenant ID
# ===========================================================================


@pytest.fixture
def run(monkeypatch, tmp_path):
    tenant, ids = _tenant()
    out = js.run_fake(monkeypatch, tmp_path, tenant, _graph())
    out.ids = ids
    return out


def test_j12_report_file_keeps_the_full_orphan_values(run) -> None:
    gone = _orphan(run.report["orphaned_assignments"], P_GONE_ROOT)
    assert gone["assignment_id"] == run.ids.gone_root, f"J12: the report changed the assignment ID: {gone}"
    assert gone["scope"] == ROOT_SCOPE_UPPER, f"J12: the report changed the scope: {gone}"
    assert gone["remove_command"] == js.remove_command(run.ids.gone_root), (
        f"J12/O2: the report does not keep the full command: {gone['remove_command']!r}"
    )
    other = _orphan(run.report["orphaned_assignments"], P_GONE_SUB)
    assert other["remove_command"] == js.remove_command(run.ids.gone_sub), other


def test_j12_report_file_keeps_the_full_assignment_scope(run) -> None:
    (a,) = run.rp(P_ROOT_OWNER)["assignments"]
    assert a["scope"] == ROOT_SCOPE, f"J12: the report changed the scope: {a}"
    text = run.report_path.read_text(encoding="utf-8")
    assert run.ids.owner_root in text, "J12: the report file does not keep the full assignment ID"


# ===========================================================================
# CLI
# ===========================================================================


@pytest.fixture
def cli(monkeypatch, tmp_path, capsys):
    tenant, ids = _tenant()
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, _graph())
    assert out.code in (0, None), f"judge: the CLI stopped with {out.code}: {out.err[-1500:]}\n{out.out[-1500:]}"
    out.ids = ids
    return out


def test_j12_cli_shows_no_tenant_id(cli) -> None:
    hits = [line for line in _tenant_hits(cli.out + "\n" + cli.err) if not line.startswith("Signed in as")]
    assert not hits, f"J12/S2: CLI lines with the tenant ID: {hits[:5]}"


def test_j12_cli_orphan_shows_the_mask_and_the_sentence(cli) -> None:
    out = cli.out
    assert js.mask_tenant(ROOT_SCOPE_UPPER) in out, "J12: the CLI does not show the orphan scope with <tenant-id>"
    assert out.count(js.TENANT_ID_IN_REPORT_TEXT) == 1, (
        f"J12: the CLI has the sentence {out.count(js.TENANT_ID_IN_REPORT_TEXT)} times (expected 1)"
    )
    commands = [line for line in out.splitlines() if _COMMAND in line]
    assert any(js.remove_command(cli.ids.gone_sub) in line for line in commands), (
        f"J12/O2: the other orphan does not show its full command: {commands}"
    )
    bad = [line for line in commands if "managementgroups/" in line.lower()]
    assert not bad, f"J12: the CLI prints a command for the tenant-root-group orphan: {bad}"


def test_j12_cli_report_file_keeps_the_tenant_id(cli) -> None:
    report = cli.report()
    gone = _orphan(report["orphaned_assignments"], P_GONE_ROOT)
    assert gone["assignment_id"] == cli.ids.gone_root, gone


# ===========================================================================
# PDF
# ===========================================================================


def test_j12_pdf_shows_no_tenant_id(run, monkeypatch) -> None:
    texts = js.pdf_texts(monkeypatch, run.report_path)
    hits = [t for t in texts if _TENANT_RE.search(t)]
    assert not hits, f"J12/S2: PDF texts with the tenant ID: {hits[:5]}"


def test_j12_pdf_orphan_shows_the_mask_and_the_sentence(run, monkeypatch) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert js.TENANT_MASK in text, "J12: the PDF does not show <tenant-id>"
    assert text.count(js.TENANT_ID_IN_REPORT_TEXT) == 1, (
        f"J12: the PDF has the sentence {text.count(js.TENANT_ID_IN_REPORT_TEXT)} times (expected 1)"
    )
    assert js.remove_command(run.ids.gone_sub) in text, "J12/O2: the other orphan does not show its full command"
    bad = re.findall(rf"{_COMMAND} --ids \S*managementGroups/\S*", text, flags=re.IGNORECASE)
    assert not bad, f"J12: the PDF prints a command for the tenant-root-group orphan: {bad}"


# ===========================================================================
# GUI (GuiApi, a real run_analysis on the fakes)
# ===========================================================================


def _gui_scan(ctx):
    from arri import analysis_api, rbac_collector, signin

    tenant, ids = _tenant()
    subs = tenant.subscription_list()
    ctx.use_subs({"subs": subs})
    cred = js.FakeCredential()
    status = {"signed_in": True, "username": cred.username, "tenant_id": js.TENANT, "signed_in_at": None}
    ctx.mp.setattr(signin, "status", lambda *a, **k: dict(status))
    ctx.mp.setattr(analysis_api, "_credential", lambda *a, **k: cred)
    ctx.mp.setattr(analysis_api, "_client_factory", lambda *a, **k: tenant.client_class())
    ctx.mp.setattr(rbac_collector, "enumerate_subscriptions", lambda *a, **k: [dict(s) for s in subs])
    # The GUI guard blocks the sockets. See install_graph.
    js.install_graph(ctx.mp, _graph(), block_sockets=False)
    api = ctx.api()
    gui._sub_list(api.list_subscriptions())
    started = api.start_scan([S1])
    assert started.get("ok") is True, f"judge: start_scan gave {started!r}"
    end = gui._wait(api)
    assert end["state"] == "done", f"judge: the scan did not end in done: {end!r}"
    return api, ids


def test_j12_gui_values_hold_no_tenant_id(ctx) -> None:
    api, _ = _gui_scan(ctx)
    result = api.results()
    assert result.get("ok") is True, result
    detail = api.principal(P_ROOT_OWNER)
    assert detail.get("ok") is True, detail
    for label, value in (("results()", result), ("principal()", detail)):
        text = json.dumps(value)
        assert not _TENANT_RE.search(text), f"J12/G5: {label} holds the tenant ID"


def test_j12_gui_orphans_show_the_mask_and_the_sentence(ctx) -> None:
    api, ids = _gui_scan(ctx)
    orphans = api.results()["orphaned_assignments"]
    gone = _orphan(orphans, P_GONE_ROOT)
    assert gone["scope"] == js.mask_tenant(ROOT_SCOPE_UPPER), f"J12: the GUI orphan scope is {gone['scope']!r}"
    assert gone["assignment_id"] == js.mask_tenant(ids.gone_root), (
        f"J12: the GUI orphan assignment_id is {gone['assignment_id']!r}"
    )
    assert gone["remove_command"] == js.TENANT_ID_IN_REPORT_TEXT, (
        f"J12: the GUI command text of the tenant-root-group orphan is {gone['remove_command']!r}"
    )
    other = _orphan(orphans, P_GONE_SUB)
    assert other["remove_command"] == js.remove_command(ids.gone_sub), (
        f"J12/O2: the other orphan does not show its full command: {other['remove_command']!r}"
    )


def test_j12_gui_assignment_shows_the_mask(ctx) -> None:
    api, ids = _gui_scan(ctx)
    (a,) = api.principal(P_ROOT_OWNER)["assignments"]
    assert a["scope"] == js.mask_tenant(ROOT_SCOPE), f"J12: the GUI scope is {a['scope']!r}"
    assert a["assignment_id"] == js.mask_tenant(ids.owner_root), f"J12: the GUI assignment_id is {a['assignment_id']!r}"
    assert a["scope_display_name"] == "Tenant root group", a


def test_j12_gui_scan_report_file_keeps_the_tenant_id(ctx) -> None:
    _, ids = _gui_scan(ctx)
    saved = sorted(ctx.reports.glob("rbac_risk_*.json"))
    assert len(saved) == 1, f"judge: the GUI scan saved {saved}"
    report = json.loads(saved[0].read_text(encoding="utf-8"))
    gone = _orphan(report["orphaned_assignments"], P_GONE_ROOT)
    assert gone["assignment_id"] == ids.gone_root, f"J12: the report changed the assignment ID: {gone}"
