"""
Judge tests for v0.3.0, CR-17 lead rulings J18 to J29 (after the code
review and the verifier). J17 is in tests/test_v030_cr17_resolution.py. J24
has no test (ruling).

No test calls Azure, Microsoft Graph or a model. The fakes give the sign-in,
the subscriptions, the authorization client, Graph and the model. A fake
HTTPS wire (judge_support.WireGraph) runs under the real urllib for J20 and
J21, so a redirect or a retry goes through the real handlers.

How the judge reads the rulings (judge choices, for the builder):
- J18: the seam of the model is engine.complete_json_with_usage(cfg,
  system_prompt, payload_text). No payload text holds the tenant ID. The
  payload of a principal at the tenant root group holds "<tenant-id>". The
  MCP prompt access_insight (CR-18 K6 replaced remediation_plan) follows the
  same rule. The CLI AI output and
  the PDF Section 5 (also the principal names in it) hold no tenant ID.
- J19: the report item has remove_command "". The CLI and the PDF show the
  J19 text, and no "az role assignment delete" line for that orphan.
- J20: a 3xx reply of Graph gives unresolved (lookup) or None (count). No
  request goes to a second host, so the bearer token stays with Graph.
- J21: ARRI waits with time.sleep. Retry-After "3" gives a wait of 3 s, a
  value above 10 gives 10 s, no header or a value that is not a number gives
  2 s. Then ARRI sends the same request one more time. A second 429 counts
  as "other".
- J22: the PDF builds from a format-2 report with null or missing optional
  fields. A missing text shows "unknown".
- J23: with no tenant ID (the credential has tenant_id None), a management
  group whose name is a GUID shows "<tenant-id>" in the CLI, the PDF and the
  GUI. A management group with an other name shows its name.
- J25: the MCP prompt access_insight and the tool azure_rbac_enrich (dry
  run and real run) refuse an old report with the R6 text, and make no
  model call.
- J26: GuiApi.open_source("owner_count") opens the L6 source. A button of the
  page calls open_source("owner_count").
- J27: the azure_rbac_most_access description holds the facts of J27.
- J28: metadata.ranking.sources of the report is the ORDERING_SOURCES list
  (claim and url). The CLI output and the run_analysis result do not hold it.
- J29: the arri package docstring says that ARRI ranks the principals by
  access. The page has the id "ranking-basis", not "scoring-basis".
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
import sys
import time
import webbrowser
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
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
cr16 = _load("_arri_judge_cr17_cr16_pages", _TESTS / "test_v020_cr16.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

from arri import main as main_mod  # noqa: E402

pid = js.pid
S1 = pid("01")
P = pid("21")
P_ROOT_OWNER = pid("31")
P_SUB = pid("34")
P_GONE = pid("38")
ROOT_SCOPE = js.mg_scope(js.TENANT)
_TENANT_RE = re.compile(re.escape(js.TENANT), re.IGNORECASE)
_COMMAND = "az role assignment delete"
NO_ID_TEXT = "Assignment ID not available. Remove the assignment in the Azure portal."


def _no_tenant(text: str, label: str) -> None:
    hits = [line for line in text.splitlines() if _TENANT_RE.search(line)]
    assert not hits, f"{label} holds the tenant ID: {hits[:3]}"


def _cli_lines_without_sign_in(text: str) -> str:
    # J16: the sign-in line names the tenant. It is out of CR-17 scope.
    return "\n".join(line for line in text.splitlines() if not line.startswith("Signed in as"))


def _root_tenant() -> js.FakeTenant:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    t.add(P_ROOT_OWNER, "User", "Owner", ROOT_SCOPE, visible_in=[S1])
    t.add(P_SUB, "User", "Contributor", js.sub_scope(S1))
    return t


def _root_graph() -> js.FakeGraph:
    return js.FakeGraph().user(P_ROOT_OWNER, "judge-root-owner").user(P_SUB, "judge-sub-user")


def _gui_scan(ctx, tenant: js.FakeTenant, graph: js.FakeGraph, credential=None):
    from arri import analysis_api, rbac_collector, signin

    subs = tenant.subscription_list()
    ctx.use_subs({"subs": subs})
    cred = credential if credential is not None else js.FakeCredential()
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


# MCP: the in-process fastmcp client.


def _mcp(coro_fn):
    from fastmcp import Client

    from arri import mcp_server

    async def go():
        async with Client(mcp_server.mcp) as client:
            return await coro_fn(client)

    return asyncio.run(go())


def _tool_text(res) -> str:
    return " ".join(getattr(c, "text", "") or "" for c in getattr(res, "content", None) or [])


def _prompt_text(res) -> str:
    out = []
    for m in getattr(res, "messages", None) or []:
        content = getattr(m, "content", None)
        out.append(getattr(content, "text", "") or "")
    return "\n".join(out)


def _model_env(monkeypatch) -> None:
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_MODEL", "judge-model")


# ===========================================================================
# J18. The AI payload and the AI output get the tenant mask
# ===========================================================================


def _check_payloads(model: js.FakeModelCalls, label: str) -> None:
    assert model.payloads, f"judge: {label} made no model call"
    for text in model.payloads:
        assert not _TENANT_RE.search(text), f"J18: the {label} payload holds the tenant ID"
    assert any(js.TENANT_MASK in text for text in model.payloads), f"J18: no {label} payload holds <tenant-id>"


def test_j18_cli_payload_and_ai_output_are_masked(monkeypatch, tmp_path, capsys) -> None:
    model = js.FakeModelCalls(echo=ROOT_SCOPE)
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, _root_tenant(), _root_graph(), model=model)
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    _check_payloads(model, "CLI")
    out = _cli_lines_without_sign_in(run.out + "\n" + run.err)
    assert "judge summary at" in out, "judge: the CLI did not print the AI output"
    _no_tenant(out, "J18: the CLI AI output")
    assert js.mask_tenant(ROOT_SCOPE) in out, "J18: the CLI AI output does not show <tenant-id>"


def test_j18_gui_explain_payload_is_masked(ctx) -> None:
    from arri import engine

    _model_env(ctx.mp)
    model = js.FakeModelCalls(echo=ROOT_SCOPE)
    ctx.mp.setattr(engine, "complete_json_with_usage", model)
    api = _gui_scan(ctx, _root_tenant(), _root_graph())
    plan = api.explain_plan(P_ROOT_OWNER)
    assert plan.get("ok") is True, f"judge: explain_plan gave {plan!r}"
    started = api.explain(P_ROOT_OWNER, True)
    assert started.get("ok") is True, f"judge: explain gave {started!r}"
    end = _wait_job(api)
    assert end["state"] == "done", f"judge: Explain did not end in done: {end!r}"
    _check_payloads(model, "GUI")
    detail = api.principal(P_ROOT_OWNER)
    assert not _TENANT_RE.search(json.dumps(detail)), "J18/G5: principal() holds the tenant ID after Explain"


@pytest.fixture
def root_report(monkeypatch, tmp_path):
    """A format-2 report with a tenant-root-group assignment, in the reports folder."""
    return js.run_fake(monkeypatch, tmp_path, _root_tenant(), _root_graph())


def test_j18_mcp_prompt_is_masked(root_report) -> None:
    rid = root_report.report_path.stem
    res = _mcp(lambda c: c.get_prompt("access_insight", {"report_id": rid}))
    text = _prompt_text(res)
    assert "judge-root-owner" in text, "judge: the prompt has not the principal"
    assert not _TENANT_RE.search(text), "J18: the MCP prompt holds the tenant ID"
    assert js.TENANT_MASK in text, "J18: the MCP prompt does not hold <tenant-id>"


def test_j18_mcp_enrich_payload_is_masked(root_report, monkeypatch) -> None:
    from arri import engine

    _model_env(monkeypatch)
    model = js.FakeModelCalls(echo=ROOT_SCOPE)
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    rid = root_report.report_path.stem
    res = _mcp(lambda c: c.call_tool("azure_rbac_enrich", {"report_id": rid, "dry_run": False}, raise_on_error=False))
    assert not res.is_error, _tool_text(res)
    _check_payloads(model, "MCP")


def test_j18_pdf_section_5_is_masked(root_report, monkeypatch) -> None:
    path = root_report.report_path
    report = json.loads(path.read_text(encoding="utf-8"))
    for p in report["principals"]:
        if p["id"] == P_ROOT_OWNER:
            p["name"] = f"judge-app-{js.TENANT}"
            p["capability_summary"] = (
                f"Capability Summary:\n- judge: Owner at {ROOT_SCOPE}\n\n"
                f"If Compromised:\n- judge: the tenant {js.TENANT.upper()}"
            )
            p["ai_model"] = "judge-model"
    path.write_text(json.dumps(report), encoding="utf-8")
    texts = js.pdf_texts(monkeypatch, path)
    assert "Section 5: AI Enrichment Summary" in texts, "judge: the PDF has no Section 5"
    hits = [t for t in texts if _TENANT_RE.search(t)]
    assert not hits, f"J18: PDF texts with the tenant ID: {hits[:3]}"
    joined = js.joined(texts)
    assert f"judge-app-{js.TENANT_MASK}" in joined, "J18: the principal name in Section 5 is not masked"
    assert js.mask_tenant(ROOT_SCOPE) in joined, "J18: the Section 5 text is not masked"


# ===========================================================================
# J19. An orphan with an empty assignment ID
# ===========================================================================


def _empty_id_tenant() -> js.FakeTenant:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    t.add(P_SUB, "User", "Contributor", js.sub_scope(S1))
    t.add(P_GONE, "User", "Reader", js.sub_scope(S1, "rg-gone"), assignment_id="")
    return t


def _empty_id_graph() -> js.FakeGraph:
    return js.FakeGraph().user(P_SUB, "judge-sub-user")


def _gone(items: list) -> dict:
    hits = [o for o in items if str(o.get("principal_id", "")).lower() == P_GONE.lower()]
    assert len(hits) == 1, f"judge: the orphan is {len(hits)} times in {items}"
    return hits[0]


def test_j19_report_gives_an_empty_command(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _empty_id_tenant(), _empty_id_graph())
    gone = _gone(run.report["orphaned_assignments"])
    assert gone.get("remove_command") == "", f"J19: remove_command is {gone.get('remove_command')!r}"


def test_j19_cli_shows_the_text(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, _empty_id_tenant(), _empty_id_graph())
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    assert NO_ID_TEXT in run.out, "J19: the CLI does not show the text for an empty assignment ID"
    bad = [line for line in run.out.splitlines() if re.search(rf"{_COMMAND} --ids\s*$", line)]
    assert not bad, f"J19: the CLI prints a command with no ID: {bad}"


def test_j19_pdf_shows_the_text(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _empty_id_tenant(), _empty_id_graph())
    texts = js.pdf_texts(monkeypatch, run.report_path)
    assert NO_ID_TEXT in js.joined(texts), "J19: the PDF does not show the text for an empty assignment ID"
    bad = [t for t in texts if re.fullmatch(rf"{_COMMAND} --ids\s*", t)]
    assert not bad, f"J19: the PDF prints a command with no ID: {bad}"


# ===========================================================================
# J20. A 3xx reply of Graph: no redirect, no token to a second host
# ===========================================================================

_REDIRECTS = [301, 302, 303, 307, 308]


def _redirect(path: str, code: int) -> js.WireGraph:
    w = js.WireGraph()
    w.on(path, js.WireGraph.status(code, {"Location": f"https://{js.OTHER_HOST}{path}"}))
    # The second host gives a good answer. A followed redirect gives a result.
    if path.endswith("$count"):
        good = js.WireGraph.text("9")
    else:
        good = js.WireGraph.json({"id": P, "displayName": "judge-other"})
    w.on(path, good, host=js.OTHER_HOST)
    return w


def _token_hosts(w: js.WireGraph) -> list[str]:
    return [r["host"] for r in w.requests if any(k.lower() == "authorization" for k in r["headers"])]


@pytest.mark.parametrize("code", _REDIRECTS)
def test_j20_lookup_follows_no_redirect(monkeypatch, code) -> None:
    w = _redirect(f"/v1.0/users/{P}", code)
    js.install_wire(monkeypatch, w)
    js.install_sleep(monkeypatch)
    out = main_mod.resolve_principal(js.FakeCredential(), P, "User")
    assert out["resolution"] == "unresolved", f"J20: a {code} reply gave {out}"
    assert not w.to(js.OTHER_HOST), f"J20: ARRI followed the {code} redirect to {js.OTHER_HOST}"
    assert set(_token_hosts(w)) == {js.GRAPH_HOST}, f"J20: the token went to {_token_hosts(w)}"


@pytest.mark.parametrize("code", _REDIRECTS)
def test_j20_member_count_follows_no_redirect(monkeypatch, code) -> None:
    w = _redirect(f"/v1.0/groups/{P}/members/$count", code)
    js.install_wire(monkeypatch, w)
    js.install_sleep(monkeypatch)
    value = main_mod.get_group_member_count(js.FakeCredential(), P)
    assert value is None, f"J20: a {code} reply gave the count {value!r}"
    assert not w.to(js.OTHER_HOST), f"J20: ARRI followed the {code} redirect to {js.OTHER_HOST}"
    assert set(_token_hosts(w)) == {js.GRAPH_HOST}, f"J20: the token went to {_token_hosts(w)}"


def test_j20_wire_fake_gives_a_200_lookup(monkeypatch) -> None:
    # A check of the judge fake: a 200 on the wire gives resolved.
    w = js.WireGraph().on(f"/v1.0/users/{P}", js.WireGraph.json({"id": P, "displayName": "judge-wire"}))
    js.install_wire(monkeypatch, w)
    out = main_mod.resolve_principal(js.FakeCredential(), P, "User")
    assert out == {**out, "resolution": "resolved", "name": "judge-wire"}, out
    assert w.to(js.GRAPH_HOST, f"/v1.0/users/{P}")[0]["headers"].get("Authorization") == "Bearer judge-graph-token"


# ===========================================================================
# J21. HTTP 429: one retry after a capped wait
# ===========================================================================


def _limited(retry_after) -> tuple[int, dict, bytes]:
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    return js.WireGraph.status(429, headers)


@pytest.mark.parametrize(
    "retry_after, wait",
    [("3", 3.0), ("10", 10.0), ("120", 10.0), (None, 2.0), ("soon", 2.0), ("Wed, 21 Oct 2026 07:28:00 GMT", 2.0)],
    ids=["3", "10", "120", "absent", "word", "date"],
)
def test_j21_lookup_429_then_200_is_resolved(monkeypatch, retry_after, wait) -> None:
    path = f"/v1.0/users/{P}"
    w = js.WireGraph().on(path, _limited(retry_after), js.WireGraph.json({"id": P, "displayName": "judge-later"}))
    js.install_wire(monkeypatch, w)
    sleep = js.install_sleep(monkeypatch)
    out = main_mod.resolve_principal(js.FakeCredential(), P, "User")
    assert out["resolution"] == "resolved" and out["name"] == "judge-later", f"J21: 429 then 200 gave {out}"
    assert len(w.to(js.GRAPH_HOST, path)) == 2, f"J21: requests {[r['path'] for r in w.requests]}"
    assert sleep.waits == [pytest.approx(wait)], f"J21: Retry-After {retry_after!r} gave the waits {sleep.waits}"
    assert all(s <= 10 for s in sleep.waits), sleep.waits


def test_j21_lookup_429_two_times_is_other(monkeypatch) -> None:
    path = f"/v1.0/users/{P}"
    w = js.WireGraph().on(path, _limited("1"), _limited("1"), js.WireGraph.json({"id": P, "displayName": "judge-late"}))
    js.install_wire(monkeypatch, w)
    sleep = js.install_sleep(monkeypatch)
    out = main_mod.resolve_principal(js.FakeCredential(), P, "User")
    # groups and servicePrincipals give 404. A 429 is not a 404.
    assert out["resolution"] == "unresolved", f"J21: two 429 answers gave {out}"
    assert len(w.to(js.GRAPH_HOST, path)) == 2, f"J21: ARRI retried more than once: {[r['path'] for r in w.requests]}"
    assert len(sleep.waits) == 1, f"J21: the waits {sleep.waits}"


def test_j21_member_count_429_then_200(monkeypatch) -> None:
    path = f"/v1.0/groups/{P}/members/$count"
    w = js.WireGraph().on(path, _limited(None), js.WireGraph.text("5"))
    js.install_wire(monkeypatch, w)
    sleep = js.install_sleep(monkeypatch)
    assert main_mod.get_group_member_count(js.FakeCredential(), P) == 5
    assert len(w.to(js.GRAPH_HOST, path)) == 2
    assert sleep.waits == [pytest.approx(2.0)], sleep.waits


def test_j21_member_count_429_two_times_is_none(monkeypatch) -> None:
    path = f"/v1.0/groups/{P}/members/$count"
    w = js.WireGraph().on(path, _limited("1"), _limited("1"), js.WireGraph.text("5"))
    js.install_wire(monkeypatch, w)
    js.install_sleep(monkeypatch)
    assert main_mod.get_group_member_count(js.FakeCredential(), P) is None
    assert len(w.to(js.GRAPH_HOST, path)) == 2


# ===========================================================================
# J22. The PDF of a format-2 report with null or missing optional fields
# ===========================================================================


def _drop(item: dict, key: str, mode: str) -> None:
    if mode == "null":
        item[key] = None
    else:
        item.pop(key, None)


@pytest.mark.parametrize("mode", ["null", "missing"])
def test_j22_pdf_builds_with_null_or_missing_fields(monkeypatch, tmp_path, mode) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _empty_id_tenant(), _empty_id_graph())
    report = json.loads(run.report_path.read_text(encoding="utf-8"))
    for s in report["subscriptions"]:
        _drop(s, "name", mode)
    _drop(report["principals"][0], "assignments", mode)
    for o in report["orphaned_assignments"]:
        for key in ("role", "scope", "scope_type", "principal_type", "subscription_id", "remove_command"):
            _drop(o, key, mode)
    run.report_path.write_text(json.dumps(report), encoding="utf-8")
    texts = js.pdf_texts(monkeypatch, run.report_path)
    assert re.search(r"\bunknown\b", js.joined(texts)), "J22: a missing text does not show 'unknown'"


# ===========================================================================
# J23. No tenant ID known: a GUID management-group name is masked
# ===========================================================================


class _NoTenantCredential(js.FakeCredential):
    tenant_id = None


GUID_MG = js.TENANT  # A GUID name. The scan does not know that it is the tenant ID.


def _guid_tenant() -> js.FakeTenant:
    t = js.FakeTenant([(S1, "judge-sub-one")])
    t.add(P_ROOT_OWNER, "User", "Owner", js.mg_scope(GUID_MG), visible_in=[S1])
    t.add(P_SUB, "User", "Reader", js.mg_scope("judge-mg"), visible_in=[S1])
    return t


def test_j23_cli_masks_a_guid_group_name(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, _guid_tenant(), _root_graph(), credential=_NoTenantCredential())
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}"
    out = _cli_lines_without_sign_in(run.out + "\n" + run.err)
    _no_tenant(out, "J23: the CLI")
    assert js.TENANT_MASK in out, "J23: the CLI does not show <tenant-id>"
    assert "judge-mg" in out, "J23: the CLI masks a management group name that is not a GUID"


def test_j23_pdf_masks_a_guid_group_name(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, _guid_tenant(), _root_graph(), credential=_NoTenantCredential())
    (a,) = run.rp(P_ROOT_OWNER)["assignments"]
    assert a["scope"] == js.mg_scope(GUID_MG), f"J23: the report changed the scope: {a}"
    texts = js.pdf_texts(monkeypatch, run.report_path)
    hits = [t for t in texts if _TENANT_RE.search(t)]
    assert not hits, f"J23: PDF texts with the GUID name: {hits[:3]}"
    joined = js.joined(texts)
    assert js.TENANT_MASK in joined, "J23: the PDF does not show <tenant-id>"
    assert "judge-mg" in joined, "J23: the PDF masks a management group name that is not a GUID"


def test_j23_gui_masks_a_guid_group_name(ctx) -> None:
    api = _gui_scan(ctx, _guid_tenant(), _root_graph(), credential=_NoTenantCredential())
    result = api.results()
    owner = api.principal(P_ROOT_OWNER)
    other = api.principal(P_SUB)
    for label, value in (("results()", result), ("principal()", owner)):
        assert not _TENANT_RE.search(json.dumps(value)), f"J23: {label} holds the GUID name"
    assert js.TENANT_MASK in json.dumps(owner), "J23: the GUI does not show <tenant-id>"
    assert "judge-mg" in json.dumps(other), "J23: the GUI masks a management group name that is not a GUID"


# ===========================================================================
# J25. MCP: access_insight and azure_rbac_enrich refuse an old report
# ===========================================================================

_OLD_ID = "rbac_risk_20261201_100000"


@pytest.fixture
def old_report(monkeypatch, tmp_path):
    reports = js.clean_env(monkeypatch, tmp_path)
    js.block_network(monkeypatch)
    reports.mkdir(parents=True, exist_ok=True)
    (reports / f"{_OLD_ID}.json").write_text(json.dumps(js.old_report(S1)), encoding="utf-8")
    return reports


def test_j25_prompt_refuses_an_old_report(old_report) -> None:
    async def go(c):
        try:
            res = await c.get_prompt("access_insight", {"report_id": _OLD_ID})
        except Exception as exc:  # noqa: BLE001  (the client raises on a prompt error)
            return str(exc)
        return "NO ERROR: " + _prompt_text(res)

    text = _mcp(go)
    assert not text.startswith("NO ERROR"), "J25: access_insight made a prompt from an old report"
    assert js.OLD_REPORT_TEXT in text, f"J25: the error is {text[:300]!r}"


@pytest.mark.parametrize("dry_run", [True, False])
def test_j25_enrich_refuses_an_old_report(old_report, monkeypatch, dry_run) -> None:
    from arri import engine

    _model_env(monkeypatch)
    model = js.FakeModelCalls()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    res = _mcp(
        lambda c: c.call_tool("azure_rbac_enrich", {"report_id": _OLD_ID, "dry_run": dry_run}, raise_on_error=False)
    )
    assert res.is_error, f"J25: azure_rbac_enrich (dry_run={dry_run}) took an old report"
    assert js.OLD_REPORT_TEXT in _tool_text(res), f"J25: the error is {_tool_text(res)!r}"
    assert not model.payloads, "J25: the model got data from an old report"


# ===========================================================================
# J26. The GUI opens the L6 source of the owner flags by name
# ===========================================================================


def test_j26_gui_api_opens_the_owner_source(ctx) -> None:
    opened: list[str] = []
    ctx.mp.setattr(webbrowser, "open", lambda url, *a, **k: opened.append(url) or True)
    api = ctx.api(demo=True)
    gui._demo_scan(api)
    out = api.open_source("owner_count")
    assert out.get("ok") is True, f"J26: open_source('owner_count') gave {out!r}"
    assert opened == [js.L6_URL], f"J26: the browser got {opened}"


def test_j26_page_calls_open_source_with_the_name(tmp_path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    first = cr16._run_page(tmp_path / "a", "?fast=1", cr16.TO_STEP5 + [cr16._snap("five")])
    cr16._no_timeouts(first)
    states = first["snaps"]["five"]["button_states"]
    ids = [i for i, s in states.items() if re.search(r"learn|source", s["text"], re.I) or "source" in i]
    assert ids, f"judge: the page has no source button: {sorted(states)}"
    clicks = [{"do": "click", "id": i} for i in ids]
    second = cr16._run_page(tmp_path / "b", "?fast=1", cr16.TO_STEP5 + clicks + [cr16._settle(300)])
    calls = [c["args"] for c in second["calls"] if c["name"] == "open_source"]
    assert ["owner_count"] in calls, f"J26: no button calls open_source('owner_count'): {calls}"
    for args in calls:
        assert not str(args[0]).startswith("http"), f"J26/J15: the page gives a URL to open_source: {args}"


# ===========================================================================
# J27. The azure_rbac_most_access description
# ===========================================================================


def test_j27_most_access_description_has_the_facts(monkeypatch, tmp_path) -> None:
    js.clean_env(monkeypatch, tmp_path)
    tools = {t.name: t for t in _mcp(lambda c: c.list_tools())}
    desc = " ".join((tools["azure_rbac_most_access"].description or "").split()).lower()
    facts = {
        "Microsoft defines the tiers": r"microsoft defines",
        "the scope order": r"scope (hierarchy|order)",
        "tier before scope is ARRI's choice": r"arri'?s choice|choice of arri",
        "no group expansion": r"group members|expand groups?",
        "no PIM eligible assignments": r"pim eligible",
        "no deny assignments": r"deny assignments",
        # CR-20 N16 replaces "ARRI does not read conditions".
        "the limited tier": r"\bcondition\b",
    }
    missing = [name for name, pattern in facts.items() if not re.search(pattern, desc)]
    assert not missing, f"J27: the description has not these facts {missing}: {desc!r}"


# ===========================================================================
# J28. metadata.ranking.sources
# ===========================================================================


def test_j28_report_ranking_has_the_sources(monkeypatch, tmp_path) -> None:
    from arri.risk_model import ORDERING_SOURCES

    run = js.run_demo_analysis(monkeypatch, tmp_path)
    sources = run.report["metadata"]["ranking"].get("sources")
    expected = [{"claim": s["claim"], "url": s["url"]} for s in ORDERING_SOURCES]
    assert sources == expected, f"J28: metadata.ranking.sources is {sources!r}"
    assert not re.search(re.escape(ORDERING_SOURCES[0]["claim"][:60]), json.dumps(run.result)), (
        "J28: the run_analysis result holds the sources"
    )


def test_j28_cli_does_not_print_the_sources(monkeypatch, tmp_path, capsys) -> None:
    from arri.risk_model import ORDERING_SOURCES

    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    for s in ORDERING_SOURCES:
        assert s["claim"][:60] not in run.out, "J28: the CLI prints a source claim"


# ===========================================================================
# J29. The package docstring and the page id
# ===========================================================================


def test_j29_package_docstring_says_rank_by_access() -> None:
    import arri

    doc = " ".join((arri.__doc__ or "").split())
    assert re.search(r"\branks? (the )?principals by (their )?access\b", doc, re.I), f"J29: the docstring is {doc!r}"
    assert not re.search(r"\bby risk\b", doc, re.I), f"J29: the docstring still says 'by risk': {doc!r}"


def test_j29_page_id_is_ranking_basis() -> None:
    html = (_ROOT / "src" / "arri" / "gui" / "web" / "index.html").read_text(encoding="utf-8")
    assert re.search(r'id="ranking-basis"', html), "J29: the page has no id ranking-basis"
    assert 'id="scoring-basis"' not in html, "J29: the page still has the id scoring-basis"
