"""
Judge tests for v0.3.0, CR-17 lead rulings J33 and J34.

J33: the tenant mask uses every tenant ID that the scan knows (the sign-in
tenant and the J23 GUID-named management groups). It applies to each text
of the CLI AI step (the selection list, the token-estimate lines, the AI
output) and to each field of each model payload, display names included.

J34: when the scope or the ID of an AI remove action holds "<tenant-id>",
the remediation check refuses it with the J34 text and deletes nothing.

No test calls Azure, Microsoft Graph or a model. The tenant ID of the tests
is the demo form 00000000-0000-0000-0000-0000000000f0 (judge_support.TENANT).

How the judge reads the rulings (judge choices, for the builder):
- J33: a principal has a display name that holds the tenant ID, and it has
  no assignment at the tenant root group. The CLI output (but the sign-in
  line, J16) holds no tenant ID. The selection list and the estimate lines
  show the name with "<tenant-id>". No model payload (CLI, GUI, MCP) holds
  the tenant ID.
- J34: the J34 text is in the audit error of the action or in the printed
  result. The fake Azure client gets no delete call. The status is not
  success.
"""

from __future__ import annotations

import asyncio
import builtins
import contextlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import time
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
dt = _load("_arri_judge_cr17_delete_target", _TESTS / "test_stage2_delete_target.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

pid = js.pid
S1 = pid("01")
P_NAME = pid("39")
P_MG = pid("3a")
_TENANT_RE = re.compile(re.escape(js.TENANT), re.IGNORECASE)
NAME = f"judge-app-{js.TENANT}"
MASKED_NAME = f"judge-app-{js.TENANT_MASK}"
J34_TEXT = (
    "ARRI does not send the tenant ID to the model. Remove this assignment in the Azure portal, "
    "or with the command in the report file."
)


class _NoTenantCredential(js.FakeCredential):
    tenant_id = None


def _name_tenant(with_guid_group: bool = False) -> js.FakeTenant:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    # No assignment of this principal is at the tenant root group.
    t.add(P_NAME, "User", "Contributor", js.sub_scope(S1))
    if with_guid_group:
        # J23: a management group with a GUID name. The scan does not know
        # the tenant ID, so this name is a tenant ID that the scan knows.
        t.add(P_MG, "User", "Reader", js.mg_scope(js.TENANT), visible_in=[S1])
    return t


def _name_graph() -> js.FakeGraph:
    return js.FakeGraph().user(P_NAME, NAME).user(P_MG, "judge-mg-reader")


def _no_tenant(text: str, label: str) -> None:
    hits = [line for line in text.splitlines() if _TENANT_RE.search(line)]
    assert not hits, f"{label} holds the tenant ID: {hits[:3]}"


def _without_sign_in(text: str) -> str:
    # J16: the sign-in line names the tenant. It is out of CR-17 scope.
    return "\n".join(line for line in text.splitlines() if not line.startswith("Signed in as"))


def _check_payloads(model: js.FakeModelCalls, label: str) -> None:
    assert model.payloads, f"judge: {label} made no model call"
    for text in model.payloads:
        assert not _TENANT_RE.search(text), f"J33: a {label} payload holds the tenant ID"
    assert any(MASKED_NAME in text for text in model.payloads), f"J33: no {label} payload has the masked name"


# ===========================================================================
# J33. CLI: the selection list, the estimate lines, the AI output, the payload
# ===========================================================================


@pytest.mark.parametrize("guid_group", [False, True], ids=["sign-in-tenant", "guid-group"])
def test_j33_cli_ai_step_masks_a_display_name(monkeypatch, tmp_path, capsys, guid_group) -> None:
    model = js.FakeModelCalls(echo=js.TENANT)
    credential = _NoTenantCredential() if guid_group else None
    run = js.run_cli_fake(
        monkeypatch, tmp_path, capsys, _name_tenant(guid_group), _name_graph(), credential=credential, model=model
    )
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    _check_payloads(model, "CLI")
    out = _without_sign_in(run.out + "\n" + run.err)
    _no_tenant(out, "J33: the CLI output")
    lines = out.splitlines()
    assert "AI ENRICHMENT SELECTION" in lines, "judge: the CLI has no AI selection list"
    start = lines.index("AI ENRICHMENT SELECTION")
    selection = [line for line in lines[start:] if re.match(r"^\d+\. ", line)]
    assert any(MASKED_NAME in line for line in selection), f"J33: the selection list is {selection}"
    estimates = [line for line in lines if re.match(r"^  - .+: ~\d+ input tok", line)]
    assert any(line.startswith(f"  - {MASKED_NAME}: ") for line in estimates), f"J33: the estimate lines are {estimates}"
    assert f"judge summary at {js.TENANT_MASK}" in out, "J33: the AI output does not show <tenant-id>"


# ===========================================================================
# J33. GUI and MCP payloads
# ===========================================================================


def _gui_scan(ctx, tenant: js.FakeTenant, graph: js.FakeGraph):
    from arri import analysis_api, rbac_collector, signin

    subs = tenant.subscription_list()
    ctx.use_subs({"subs": subs})
    cred = js.FakeCredential()
    status = {"signed_in": True, "username": cred.username, "tenant_id": cred.tenant_id, "signed_in_at": None}
    ctx.mp.setattr(signin, "status", lambda *a, **k: dict(status))
    ctx.mp.setattr(analysis_api, "_credential", lambda *a, **k: cred)
    ctx.mp.setattr(analysis_api, "_client_factory", lambda *a, **k: tenant.client_class())
    ctx.mp.setattr(rbac_collector, "enumerate_subscriptions", lambda *a, **k: [dict(s) for s in subs])
    # The GUI guard blocks the sockets. See install_graph.
    js.install_graph(ctx.mp, graph, block_sockets=False)
    api = ctx.api()
    gui._sub_list(api.list_subscriptions())
    started = api.start_scan([S1])
    assert started.get("ok") is True, f"judge: start_scan gave {started!r}"
    end = gui._wait(api)
    assert end["state"] == "done", f"judge: the scan did not end in done: {end!r}"
    return api


def _wait_job(api, timeout: float = 30.0) -> dict:
    """Poll progress() until the job is done or has an error."""
    deadline = time.monotonic() + timeout
    last: dict = {}
    while time.monotonic() < deadline:
        last = api.progress()
        if last.get("state") in ("done", "error"):
            return last
        time.sleep(0.02)
    pytest.fail(f"judge: the job did not end in {timeout} s; last progress: {last!r}")


def test_j33_gui_explain_payload_masks_a_display_name(ctx) -> None:
    from arri import engine

    ctx.mp.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    ctx.mp.setenv("LLM_MODEL", "judge-model")
    model = js.FakeModelCalls()
    ctx.mp.setattr(engine, "complete_json_with_usage", model)
    api = _gui_scan(ctx, _name_tenant(), _name_graph())
    plan = api.explain_plan(P_NAME)
    assert plan.get("ok") is True, f"judge: explain_plan gave {plan!r}"
    started = api.explain(P_NAME, True)
    assert started.get("ok") is True, f"judge: explain gave {started!r}"
    end = _wait_job(api)
    assert end["state"] == "done", f"judge: Explain did not end in done: {end!r}"
    _check_payloads(model, "GUI")


def test_j33_mcp_enrich_payload_masks_a_display_name(monkeypatch, tmp_path) -> None:
    from fastmcp import Client

    from arri import engine, mcp_server

    run = js.run_fake(monkeypatch, tmp_path, _name_tenant(), _name_graph())
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_MODEL", "judge-model")
    model = js.FakeModelCalls()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)

    async def go():
        async with Client(mcp_server.mcp) as client:
            return await client.call_tool(
                "azure_rbac_enrich", {"report_id": run.report_path.stem, "dry_run": False}, raise_on_error=False
            )

    res = asyncio.run(go())
    assert not res.is_error, " ".join(getattr(c, "text", "") or "" for c in res.content or [])
    _check_payloads(model, "MCP")


# ===========================================================================
# J34. The remediation check refuses an AI action with <tenant-id>
# ===========================================================================

_SUB = dt._SUB
_USER = dt._USER_A
_ROOT_SCOPE = js.mg_scope(js.TENANT)
_MASKED_SCOPE = js.mg_scope(js.TENANT_MASK)
_MASKED_ID = f"{_MASKED_SCOPE}/providers/Microsoft.Authorization/roleAssignments/{pid('4f')}"


def _principals(action_scope: str, report_scope: str, extra: dict) -> list[dict]:
    params = {
        "subscription_id": _SUB,
        "scope": action_scope,
        "principal_id": _USER,
        "principal_type": "User",
        "role_name": "Owner",
    }
    params.update(extra)
    action = {
        "action_type": dt._REMOVE,
        "title": "Remove judge Owner",
        "priority": "CRITICAL",
        "effort": "Low",
        "parameters": params,
    }
    scope_type = "management_group" if "managementGroups" in report_scope else "resource_group"
    return [
        {
            "name": "judge-user-a",
            "type": "User",
            "id": _USER,
            "assignments": [
                {"role": "Owner", "scope": report_scope, "scope_type": scope_type, "subscription_id": _SUB}
            ],
            "remediation_actions": [action],
        }
    ]


def _run_engine(principals: list[dict], world) -> tuple[str, list[dict]]:
    """
    Run one AI action through run_remediation_engine with allow_remove=True.
    The fake input answers "0" to the selection and "y" to each question.
    Give the printed text and the audit records.
    """
    engine = dt._engine()
    guard = dt._guard()
    start = time.time() - 1
    buffer = io.StringIO()
    count = {"n": 0}

    def fake_input(prompt=""):
        count["n"] += 1
        buffer.write(str(prompt) + "\n")
        if count["n"] > 20:
            raise RuntimeError("judge: too many input() calls")
        return "y" if dt._EXECUTE in str(prompt) else "0"

    records: list[dict] = []
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        report = workdir / "reports" / "rbac_risk_judge_j34.json"
        report.parent.mkdir()
        meta = {"report_format": 2, "tenant_id": js.TENANT}
        report.write_text(json.dumps({"metadata": meta, "principals": principals}), encoding="utf-8")
        log = workdir / "guard.log"
        saved_input = builtins.input
        saved_client = engine.AuthorizationManagementClient
        saved_cwd = os.getcwd()
        guard.install(str(log))
        try:
            builtins.input = fake_input
            engine.AuthorizationManagementClient = world.factory
            os.chdir(workdir)
            with contextlib.redirect_stdout(buffer):
                engine.run_remediation_engine(str(report), object(), allow_remove=True)
        finally:
            os.chdir(saved_cwd)
            builtins.input = saved_input
            engine.AuthorizationManagementClient = saved_client
            guard.uninstall()
        events = guard.read_log(str(log))
        for folder in dt._audit_dirs(engine, workdir):
            if not folder.is_dir():
                continue
            for path in folder.glob("remediation_audit_*.json"):
                if path.stat().st_mtime < start:
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    data = []
                records.extend(data if isinstance(data, list) else [data])
                if not str(path).startswith(str(workdir)):
                    path.unlink()
    bad = [e for e in events if e["kind"] in ("connect", "getaddrinfo", "credential")]
    assert not bad, f"the remediation engine touched the network or built a credential: {bad[:5]}"
    return buffer.getvalue(), records


@pytest.fixture
def _no_reports_dir(monkeypatch):
    # The audit file goes to <cwd>/reports. Remove ARRI_REPORTS_DIR, so that
    # the shell environment cannot change the folder.
    monkeypatch.delenv("ARRI_REPORTS_DIR", raising=False)


@pytest.mark.usefixtures("_no_reports_dir")
@pytest.mark.parametrize(
    "case",
    ["masked-scope", "masked-id"],
)
def test_j34_masked_action_is_refused_and_nothing_is_deleted(case) -> None:
    if case == "masked-scope":
        # The model saw "<tenant-id>". The report file has the real scope.
        world = dt.FakeWorld([("root", _USER, "Owner", _ROOT_SCOPE)])
        principals = _principals(_MASKED_SCOPE, _ROOT_SCOPE, {})
    else:
        # The scope is a usual scope, but the action ID holds "<tenant-id>".
        world = dt.FakeWorld([("rg", _USER, "Owner", dt._SCOPE_RG)])
        principals = _principals(dt._SCOPE_RG, dt._SCOPE_RG, {"assignment_id": _MASKED_ID})
    output, records = _run_engine(principals, world)
    assert not world.deletes, f"J34: a delete call occurred: {world.deletes}"
    rows = [r for r in records if isinstance(r, dict) and r.get("action_type") == dt._REMOVE]
    errors = " ".join(str(r.get("error") or "") for r in rows)
    text = " ".join((errors + "\n" + output).split())
    assert J34_TEXT in text, f"J34: the refusal text is not in the output or the audit:\n{output[-2000:]}"
    assert all(r.get("status") != "success" for r in rows), rows
