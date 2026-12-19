"""
Judge tests for v0.3.0, change request CR-18 (rulings K1 to K12): ARRI gives
no remediation recommendations. ARRI describes and never recommends, and it
has no code that writes to Azure.

No test calls Azure, Microsoft Graph or a model, and no test runs `az`. The
fakes give the sign-in, the subscriptions, the authorization client, Graph
and the model (judge_support.FakeModelCalls at the seam
engine.complete_json_with_usage).

How the judge reads the contract (judge choices, for the builder):
- K1: each AI call (CLI, MCP azure_rbac_enrich, GUI Explain) sends
  engine.INSIGHT_PROMPT as the system prompt, and the MCP prompt holds it.
  The INSIGHT_PROMPT text is the text at 23927715 (sha256 below), plus the
  two rule lines of CR-20 N17 and CR-21 Q1. A mode
  "full" gives ValueError, or TypeError when the mode parameter is gone,
  before any model call. The plan of each path gives
  OUTPUT_TOKENS_PER_INSIGHT output tokens for each principal.
- K1, K2: the fake model reply holds recommended_actions,
  remediation_actions and action_type. No principal record of the report
  has remediation_actions, and no text in it holds "Recommended Actions" or
  the title of a fake action.
- K3: the CLI runner records each input prompt. No prompt names a
  remediation.
- K4: the source check reads each .py file under src/arri.
- K5: the run stops before any sign-in, subscription list, Graph or model
  call. The fakes of these record each call.
- K6: the prompt text is the K6 line, "", "Instructions:", "",
  INSIGHT_PROMPT, then for each principal "", "Principal i of n:" and its
  JSON payload (as the old prompt gave them).
- K7: a capability_summary with the three old parts gives a PDF with no
  "Recommended Actions".
- K8: the K8 sentence shows in the CLI, the PDF and the page with the
  orphan list. In the MCP output it shows wherever the CR-17 note shows.
- K9: no text constant of ai_enrichment.py has "remediation". The setup
  notes say "AI summaries".
- K11: "stdin closed" is read as: the demo gets "0" for the subscription
  question and then the end of the input. A fully closed stdin stops at the
  subscription question with exit code 1 (an earlier ruling).
- K16: the no-orphan case runs azure_rbac_analyze outside demo mode on the
  fakes (one resolved user).
- K17: a README line with "Section N" and "AI", "explained" or "model" is a
  reference to the PDF AI section. Its N is the N of "Section N: AI
  Enrichment Summary" in pdf_report.py.
"""

from __future__ import annotations

import ast
import asyncio
import importlib
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_SRC = _ROOT / "src" / "arri"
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
cr20 = _load("_arri_judge_cr20_support", _TESTS / "fixtures" / "cr20" / "judge_support.py")
js3a = _load("_arri_judge_cr18_stage3a", _TESTS / "fixtures" / "stage3a" / "judge_support.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

pid = js.pid
S1 = pid("01")
P_ROOT_OWNER = pid("31")
P_SUB = pid("34")
P_GONE = pid("38")
ROOT_SCOPE = js.mg_scope(js.TENANT)
_TENANT_RE = re.compile(re.escape(js.TENANT), re.IGNORECASE)

INSIGHT_PROMPT_SHA256 = "2d20e0b2ea9d7fb160191eae396b37880020366dca0da577c600c7faac858231"
OLD_FLAG_LINE = "--allow-remove-assignments was removed in v0.3.0. ARRI does not change Azure."
K6_FIRST_LINE = (
    "Describe what each Azure principal below can do. Use these instructions. Do the task one time "
    "for each principal, and give one JSON object for each principal. Do not change Azure."
)
# CR-22 S8 changed the last sentence of the description. The start stays.
K6_DESCRIPTION_START = (
    "Give the ARRI insight instructions and the data of a saved report to your own model, so that it "
    "describes what each principal can do. It makes no model call and writes no file. Omit "
    "principal_id to include "
)
K8_SENTENCE = (
    '"Identity not found" also shows for a new principal while Microsoft Entra ID replicates it. '
    "If the principal is new, wait some minutes and scan again."
)
_REMEDIATION = re.compile(r"remediation", re.IGNORECASE)
_RECOMMENDED = "Recommended Actions"


def _engine():
    from arri import engine

    return engine


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _tenant() -> js.FakeTenant:
    """A tenant with a tenant-root-group assignment, a usual one and an orphan."""
    t = js.FakeTenant([(S1, "judge-sub-one")])
    t.add(P_ROOT_OWNER, "User", "Owner", ROOT_SCOPE, visible_in=[S1])
    t.add(P_SUB, "User", "Contributor", js.sub_scope(S1))
    t.add(P_GONE, "User", "Reader", js.sub_scope(S1, "rg-gone"))
    return t


def _graph() -> js.FakeGraph:
    # P_GONE gets HTTP 404 on each endpoint: not_found.
    return js.FakeGraph().user(P_ROOT_OWNER, "judge-root-owner").user(P_SUB, "judge-sub-user")


def _model_env(mp) -> None:
    mp.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    mp.setenv("LLM_MODEL", "judge-model")


def _cfg():
    from arri import llm_client

    return llm_client.LLMConfig(base_url="http://127.0.0.1:9/v1", model="judge-model")


def _check_insight_record(principal: dict, label: str) -> None:
    text = principal.get("capability_summary")
    assert isinstance(text, str) and text.startswith("Capability Summary:"), f"K2: {label}: {text!r}"
    assert "\nIf Compromised:" in text, f"K2: {label} has no 'If Compromised:' part: {text!r}"
    assert "remediation_actions" not in principal, f"K2: {label} has remediation_actions"
    blob = json.dumps(principal)
    assert _RECOMMENDED not in blob, f"K2: {label} holds 'Recommended Actions'"
    assert js.JUDGE_ACTION_TITLE not in blob, f"K1: {label} holds a model action"


def _check_report(report: dict, label: str) -> None:
    assert report["metadata"].get("report_format") == 2, f"K2: {label}: {report['metadata'].get('report_format')!r}"
    enriched = [p for p in report["principals"] if p.get("capability_summary")]
    assert enriched, f"judge: {label} has no enriched principal"
    for p in enriched:
        _check_insight_record(p, f"{label} {p['name']}")
    for p in report["principals"]:
        assert "remediation_actions" not in p, f"K2: {label} {p['name']} has remediation_actions"


def _wait_job(api, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    last: dict = {}
    while time.monotonic() < deadline:
        last = api.progress()
        if last.get("state") in ("done", "error"):
            return last
        time.sleep(0.02)
    pytest.fail(f"judge: the job did not end in {timeout} s; last progress: {last!r}")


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
    return "\n".join(getattr(getattr(m, "content", None), "text", "") or "" for m in getattr(res, "messages", None) or [])


def _payload(res):
    data = getattr(res, "structured_content", None)
    if isinstance(data, dict):
        return data
    return json.loads(_tool_text(res))


@pytest.fixture
def report_run(monkeypatch, tmp_path):
    """A format-2 report of the fake tenant, in the temporary reports folder."""
    return js.run_fake(monkeypatch, tmp_path, _tenant(), _graph())


@pytest.fixture
def cli_ai(monkeypatch, tmp_path, capsys):
    """One CLI scan on the fakes with the AI step for all principals."""
    model = js.FakeModelCalls(actions=True)
    prompts: list[str] = []
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, _tenant(), _graph(), model=model, prompts=prompts)
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err[-1500:]}\n{run.out[-1500:]}"
    run.model = model
    run.prompts = prompts
    return run


# ===========================================================================
# K1. One AI prompt
# ===========================================================================


def test_k1_system_prompt_is_removed() -> None:
    engine = _engine()
    assert not hasattr(engine, "SYSTEM_PROMPT"), "K1: engine.SYSTEM_PROMPT is still there"
    users = [str(p.relative_to(_ROOT)) for p in _SRC.rglob("*.py") if re.search(r"\bSYSTEM_PROMPT\b", p.read_text(encoding="utf-8"))]
    assert not users, f"K1: these files still name SYSTEM_PROMPT: {users}"


def test_k1_insight_prompt_text_stays() -> None:
    # T1: CR-20 N17 and CR-21 Q1 add two rules. Each other character stays.
    digest = cr20.old_prompt_sha256(_engine().INSIGHT_PROMPT)
    assert digest == INSIGHT_PROMPT_SHA256, "K1: the INSIGHT_PROMPT text changed"


def test_k1_full_mode_is_refused_before_a_model_call(report_run, monkeypatch) -> None:
    engine = _engine()
    model = js.FakeModelCalls()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    with pytest.raises((ValueError, TypeError)):
        engine.enrich_report(report_run.report_path, None, _cfg(), mode="full")
    with pytest.raises((ValueError, TypeError)):
        engine.enrichment_plan(report_run.report, None, _cfg(), mode="full")
    assert not model.payloads, "K1: the full mode called the model"


def test_k1_cli_sends_the_insight_prompt(cli_ai) -> None:
    engine = _engine()
    assert cli_ai.model.systems, "judge: the CLI made no model call"
    assert all(s == engine.INSIGHT_PROMPT for s in cli_ai.model.systems), "K1: the CLI sent another system prompt"


def test_k1_cli_estimate_uses_the_insight_tokens(cli_ai) -> None:
    n = _engine().OUTPUT_TOKENS_PER_INSIGHT
    lines = [line for line in cli_ai.out.splitlines() if re.match(r"^  - .+: ~\d+ input tok", line)]
    assert lines, "judge: the CLI printed no estimate line"
    bad = [line for line in lines if not line.endswith(f"+ ~{n} output tok")]
    assert not bad, f"K1: estimate lines without ~{n} output tokens: {bad}"


def test_k1_default_plan_uses_the_insight_tokens(report_run) -> None:
    engine = _engine()
    plan = engine.enrichment_plan(report_run.report, None, _cfg())
    tokens = [p["output_tokens"] for p in plan["principals"]]
    assert tokens and all(t == engine.OUTPUT_TOKENS_PER_INSIGHT for t in tokens), f"K1: plan output tokens {tokens}"


def test_k1_mcp_enrich_sends_the_insight_prompt(report_run, monkeypatch) -> None:
    engine = _engine()
    _model_env(monkeypatch)
    model = js.FakeModelCalls(actions=True)
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    rid = report_run.report_path.stem

    async def both(c):
        plan = await c.call_tool("azure_rbac_enrich", {"report_id": rid, "dry_run": True}, raise_on_error=False)
        run = await c.call_tool("azure_rbac_enrich", {"report_id": rid, "dry_run": False}, raise_on_error=False)
        return plan, run

    plan, run = _mcp(both)
    assert not plan.is_error and not run.is_error, _tool_text(plan) + _tool_text(run)
    tokens = [p["output_tokens"] for p in _payload(plan)["principals"]]
    assert all(t == engine.OUTPUT_TOKENS_PER_INSIGHT for t in tokens), f"K1: MCP plan output tokens {tokens}"
    assert model.systems and all(s == engine.INSIGHT_PROMPT for s in model.systems), "K1: MCP sent another prompt"
    assert js.JUDGE_ACTION_TITLE not in _tool_text(run), "K1: the MCP result holds a model action"
    _check_report(json.loads(report_run.report_path.read_text(encoding="utf-8")), "MCP report")


def test_k1_gui_explain_sends_the_insight_prompt(ctx) -> None:
    engine = _engine()
    _model_env(ctx.mp)
    model = js.FakeModelCalls(actions=True)
    ctx.mp.setattr(engine, "complete_json_with_usage", model)
    api = _gui_scan(ctx, _tenant(), _graph())
    plan = api.explain_plan(P_SUB)
    assert plan.get("ok") is True, f"judge: explain_plan gave {plan!r}"
    assert plan["output_tokens"] == engine.OUTPUT_TOKENS_PER_INSIGHT, f"K1: GUI plan {plan['output_tokens']}"
    assert api.explain(P_SUB, True).get("ok") is True
    assert _wait_job(api)["state"] == "done"
    assert model.systems == [engine.INSIGHT_PROMPT], "K1: GUI Explain sent another system prompt"
    saved = sorted(ctx.reports.glob("rbac_risk_*.json"))
    assert len(saved) == 1, f"judge: the GUI scan saved {saved}"
    _check_report(json.loads(saved[0].read_text(encoding="utf-8")), "GUI report")


# ===========================================================================
# K2, K3. The report and the CLI after the AI step
# ===========================================================================


def test_k2_cli_report_has_insight_text_and_no_actions(cli_ai) -> None:
    _check_report(cli_ai.report(), "CLI report")


def test_k3_cli_prints_the_insight_and_no_remediation(cli_ai) -> None:
    out = cli_ai.out + "\n" + cli_ai.err
    assert "If Compromised:" in out, "K3: the CLI does not print the insight text"
    for text in (_RECOMMENDED, "Run remediation engine?", js.JUDGE_ACTION_TITLE):
        assert text not in out, f"K3: the CLI prints {text!r}"
    assert not re.search(r"remediation action", out, re.I), "K3: the CLI prints 'remediation action'"


def test_k3_cli_asks_no_remediation_question(cli_ai) -> None:
    assert cli_ai.prompts, "judge: the CLI asked no question"
    bad = [p for p in cli_ai.prompts if _REMEDIATION.search(p)]
    assert not bad, f"K3: the CLI asks {bad}"


def test_k3_demo_cli_asks_no_remediation_question(monkeypatch, tmp_path, capsys) -> None:
    import builtins

    from arri import main as main_mod

    asked: list[str] = []
    # run_cli_demo sets its own input. Wrap that input when main starts.

    orig_main = main_mod.main

    def wrapped_main():
        inner = builtins.input

        def both(prompt: str = "") -> str:
            asked.append(str(prompt))
            return inner(prompt)

        monkeypatch.setattr(builtins, "input", both)
        return orig_main()

    monkeypatch.setattr(main_mod, "main", wrapped_main)
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert run.code in (0, None), run.err[-1500:]
    assert asked, "judge: the demo CLI asked no question"
    bad = [p for p in asked if _REMEDIATION.search(p)]
    assert not bad, f"K3: the demo CLI asks {bad}"


# ===========================================================================
# K4. No remediation engine and no delete code
# ===========================================================================


def test_k4_remediation_engine_module_is_gone(monkeypatch) -> None:
    monkeypatch.delitem(sys.modules, "arri.remediation_engine", raising=False)
    import arri

    if hasattr(arri, "remediation_engine"):
        monkeypatch.delattr(arri, "remediation_engine")
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module("arri.remediation_engine")


def test_k4_no_source_file_deletes_or_writes_a_remediation_audit() -> None:
    bad = []
    for path in _SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for pattern in (r"role_assignments\s*\.\s*delete\b", r"\bdelete_by_id\b", r"remediation_audit"):
            if re.search(pattern, text):
                bad.append(f"{path.relative_to(_ROOT)}: {pattern}")
    assert not bad, f"K4: delete or audit code is still there: {bad}"


@pytest.mark.parametrize("name", ["MASKED_ACTION_TEXT", "sanitize_remediation_actions", "_normalize_action"])
def test_k4_action_helpers_are_removed(name) -> None:
    engine = _engine()
    assert not hasattr(engine, name), f"K4: engine.{name} is still there"
    users = [str(p.relative_to(_ROOT)) for p in _SRC.rglob("*.py") if re.search(rf"\b{name}\b", p.read_text(encoding="utf-8"))]
    assert not users, f"K4: these files still name {name}: {users}"


# ===========================================================================
# K5. The old flag
# ===========================================================================


class _Called(Exception):
    pass


@pytest.fixture
def no_outside_calls(monkeypatch, tmp_path):
    """Record and stop each sign-in, Azure, Graph and model call."""
    from arri import engine, main as main_mod, signin

    js.clean_env(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    calls: list[str] = []

    def stop(name):
        def fn(*args, **kwargs):
            calls.append(name)
            raise _Called(name)

        return fn

    for name in ("status", "get_credential", "login", "logout"):
        monkeypatch.setattr(signin, name, stop(f"signin.{name}"))
    monkeypatch.setattr(main_mod, "enumerate_subscriptions", stop("enumerate_subscriptions"))
    monkeypatch.setattr(main_mod, "AuthorizationManagementClient", stop("AuthorizationManagementClient"))
    monkeypatch.setattr(engine, "complete_json_with_usage", stop("model"))
    import arri.demo as demo

    monkeypatch.setattr(demo, "enumerate_subscriptions", stop("demo.enumerate_subscriptions"))
    monkeypatch.setattr("builtins.input", stop("input"))
    js.block_network(monkeypatch)
    return calls


@pytest.mark.parametrize(
    "argv",
    [
        ["--allow-remove-assignments"],
        ["--demo", "--allow-remove-assignments"],
        ["--allow-remove-assignments", "--quiet"],
        ["--quiet", "--demo", "--allow-remove-assignments"],
    ],
    ids=["alone", "demo", "quiet", "quiet-demo"],
)
def test_k5_old_flag_stops_with_exit_2(no_outside_calls, monkeypatch, capsys, argv) -> None:
    from arri import main as main_mod

    monkeypatch.setattr(sys, "argv", ["arri"] + argv)
    capsys.readouterr()
    with pytest.raises(SystemExit) as info:
        main_mod.main()
    out, err = capsys.readouterr()
    assert info.value.code == 2, f"K5: exit code {info.value.code!r}"
    assert OLD_FLAG_LINE in err.splitlines(), f"K5: stderr is {err!r}"
    assert not no_outside_calls, f"K5: calls before the stop: {no_outside_calls}"


def test_k5_help_does_not_show_the_flag(no_outside_calls, monkeypatch, capsys) -> None:
    from arri import main as main_mod

    monkeypatch.setattr(sys, "argv", ["arri", "--help"])
    with pytest.raises(SystemExit) as info:
        main_mod.main()
    out, err = capsys.readouterr()
    assert info.value.code == 0, info.value.code
    assert "--allow-remove-assignments" not in out + err, "K5: --help shows the old flag"
    assert not _REMEDIATION.search(out + err), "K5: --help names a remediation"


# ===========================================================================
# K6. The MCP prompt access_insight
# ===========================================================================


def test_k6_prompt_list(report_run) -> None:
    prompts = {p.name: p for p in _mcp(lambda c: c.list_prompts())}
    assert "remediation_plan" not in prompts, "K6: the prompt remediation_plan is still there"
    assert "access_insight" in prompts, f"K6: no prompt access_insight: {sorted(prompts)}"
    p = prompts["access_insight"]
    text = " ".join((p.description or "").split())
    assert text.startswith(K6_DESCRIPTION_START), f"K6: the description is {text!r}"
    # CR-22 S8: the default is the principals that the report shows first.
    end = text[len(K6_DESCRIPTION_START):]
    for fact in (r"shows? first", r"principals_shown", r"azure_rbac_analyze\b.*\ball\b"):
        assert re.search(fact, end, re.I), f"K6/S8: the description does not say {fact!r}: {end!r}"
    assert "every principal" not in end, f"K6/S8: the old text stays: {end!r}"
    args = {a.name: a for a in p.arguments or []}
    assert set(args) == {"report_id", "principal_id"}, sorted(args)
    assert args["report_id"].required is True
    assert not args["principal_id"].required


def _prompt(report_run, principal_id=None) -> str:
    rid = report_run.report_path.stem
    arguments = {"report_id": rid}
    if principal_id is not None:
        arguments["principal_id"] = principal_id
    return _prompt_text(_mcp(lambda c: c.get_prompt("access_insight", arguments)))


def _blocks(text: str) -> list[tuple[str, dict]]:
    """Split the text after INSIGHT_PROMPT into ("Principal i of n:", payload) parts."""
    head = K6_FIRST_LINE + "\n\nInstructions:\n\n" + _engine().INSIGHT_PROMPT
    assert text.startswith(head), f"K6: the prompt does not start with the K6 lines and INSIGHT_PROMPT:\n{text[:600]}"
    rest = text[len(head):]
    parts = re.split(r"\n\n(Principal \d+ of \d+:)\n", rest)
    assert parts[0] == "", f"K6: text between INSIGHT_PROMPT and the first principal: {parts[0][:200]!r}"
    out = []
    for i in range(1, len(parts), 2):
        out.append((parts[i], json.loads(parts[i + 1])))
    return out


def test_k6_prompt_text_for_every_principal(report_run) -> None:
    text = _prompt(report_run)
    blocks = _blocks(text)
    ids = [p["id"] for p in report_run.report["principals"]]
    n = len(ids)
    assert [b[0] for b in blocks] == [f"Principal {i} of {n}:" for i in range(1, n + 1)], [b[0] for b in blocks]
    assert [b[1]["principal_id"] for b in blocks] == ids, "K6: the payloads are not in report order"
    assert not _TENANT_RE.search(text), "K6/J33: the prompt holds the tenant ID"
    assert js.TENANT_MASK in text, "K6/J33: the prompt does not show <tenant-id>"
    # K15: the check skips the INSIGHT_PROMPT text. That text forbids
    # remediation by name, and K1 keeps it.
    prompt = _engine().INSIGHT_PROMPT
    assert text.count(prompt) == 1, "judge: the prompt does not hold INSIGHT_PROMPT one time"
    lead, rest = text.split(prompt, 1)
    for part, label in ((lead, "the lead line"), (rest, "the text after INSIGHT_PROMPT")):
        assert _RECOMMENDED not in part and not _REMEDIATION.search(part), f"K6/K15: {label} names a remediation"


def test_k6_prompt_text_for_one_principal(report_run) -> None:
    blocks = _blocks(_prompt(report_run, P_ROOT_OWNER))
    assert [b[0] for b in blocks] == ["Principal 1 of 1:"], blocks
    assert blocks[0][1]["principal_id"] == P_ROOT_OWNER


def test_k6_prompt_refuses_an_old_report(monkeypatch, tmp_path) -> None:
    reports = js.clean_env(monkeypatch, tmp_path)
    js.block_network(monkeypatch)
    reports.mkdir(parents=True, exist_ok=True)
    rid = "rbac_risk_20261201_100000"
    (reports / f"{rid}.json").write_text(json.dumps(js.old_report(S1)), encoding="utf-8")

    async def go(c):
        try:
            res = await c.get_prompt("access_insight", {"report_id": rid})
        except Exception as exc:  # noqa: BLE001  (the client raises on a prompt error)
            return str(exc)
        return "NO ERROR: " + _prompt_text(res)

    text = _mcp(go)
    assert not text.startswith("NO ERROR"), "K6/J25: access_insight made a prompt from an old report"
    assert js.OLD_REPORT_TEXT in text, f"K6/J25: the error is {text[:300]!r}"


def test_k6_no_mcp_description_names_a_remediation(monkeypatch, tmp_path) -> None:
    from arri import mcp_server

    js.clean_env(monkeypatch, tmp_path)

    async def go(c):
        return await c.list_tools(), await c.list_prompts()

    tools, prompts = _mcp(go)
    texts = {"instructions": mcp_server.mcp.instructions or ""}
    texts.update({f"tool {t.name}": t.description or "" for t in tools})
    texts.update({f"prompt {p.name}": p.description or "" for p in prompts})
    bad = [name for name, text in texts.items() if _REMEDIATION.search(text)]
    assert not bad, f"K6: these descriptions name a remediation: {bad}"
    enrich = " ".join(texts["tool azure_rbac_enrich"].split())
    assert re.search(r"capability summar", enrich, re.I), f"K6: the enrich description is {enrich!r}"
    assert re.search(r"if[- ]compromised", enrich, re.I), f"K6: the enrich description is {enrich!r}"


# ===========================================================================
# K7. PDF Section 5
# ===========================================================================


def test_k7_pdf_section_5_has_no_recommended_actions(report_run, monkeypatch) -> None:
    path = report_run.report_path
    report = json.loads(path.read_text(encoding="utf-8"))
    for p in report["principals"]:
        if p["id"] == P_SUB:
            p["capability_summary"] = (
                "Capability Summary:\n- judge capability\n\n"
                "If Compromised:\n- judge compromise\n\n"
                f"Recommended Actions:\n\n1. [High | Effort: Low] {js.JUDGE_ACTION_TITLE}"
            )
            p["ai_model"] = "judge-model"
    path.write_text(json.dumps(report), encoding="utf-8")
    texts = js.pdf_texts(monkeypatch, path)
    joined = js.joined(texts)
    assert "Section 5: AI Enrichment Summary" in texts, "judge: the PDF has no Section 5"
    assert "Capability Summary" in joined and "If Compromised" in joined, "K7: Section 5 lacks the insight parts"
    assert _RECOMMENDED not in joined, "K7: the PDF shows 'Recommended Actions'"
    assert js.JUDGE_ACTION_TITLE not in joined, "K7: the PDF shows an action"


# ===========================================================================
# K8. The replication sentence with the orphan list
# ===========================================================================


def test_k8_cli_shows_the_sentence(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert js.ORPHAN_HEADING in run.out, "judge: the demo CLI has no orphan list"
    assert K8_SENTENCE in run.out, "K8: the CLI does not show the replication sentence"
    assert "az role assignment delete --ids" in run.out, "K8: the delete command is gone"


def test_k8_pdf_shows_the_sentence(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    joined = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert js.ORPHAN_HEADING in joined, "judge: the demo PDF has no orphan list"
    assert K8_SENTENCE in joined, "K8: the PDF does not show the replication sentence"


def test_k8_page_shows_the_sentence(tmp_path) -> None:
    out = cr16._run_page(tmp_path, "?fast=1", cr16.TO_STEP5 + [cr16._snap("five")])
    cr16._no_timeouts(out)
    text = " ".join(out["snaps"]["five"]["page_text"].split())
    assert js.ORPHAN_NOTE in text, "judge: the page has no orphan note"
    assert K8_SENTENCE in text, "K8: the page does not show the replication sentence"


def test_k8_mcp_shows_the_sentence_with_the_note(monkeypatch, tmp_path) -> None:
    js.clean_env(monkeypatch, tmp_path)
    monkeypatch.setenv("ARRI_DEMO", "1")
    js.block_network(monkeypatch)

    async def go(c):
        a = await c.call_tool("azure_rbac_analyze", {"top_n": 100}, raise_on_error=False)
        b = await c.call_tool("azure_rbac_most_access", {"limit": 100}, raise_on_error=False)
        return a, b

    seen_note = False
    for res in _mcp(go):
        assert not res.is_error, _tool_text(res)
        # Check the decoded strings. json.dumps escapes the quotes of the
        # K8 sentence.
        texts = _strings(_payload(res))
        if any(js.ORPHAN_NOTE[:40] in t for t in texts):
            seen_note = True
            assert any(K8_SENTENCE in t for t in texts), "K8: the MCP output has the orphan note but not the sentence"
    assert seen_note, "judge: no MCP output shows the orphan note"


def _strings(value) -> list[str]:
    """Give each string in a JSON value (keys not included)."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


# ===========================================================================
# K9. The AI texts
# ===========================================================================


def _text_constants(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]


def test_k9_ai_enrichment_texts_name_no_remediation() -> None:
    bad = [t for t in _text_constants(_SRC / "ai_enrichment.py") if _REMEDIATION.search(t)]
    assert not bad, f"K9: ai_enrichment.py texts with 'remediation': {bad[:3]}"


@pytest.mark.parametrize("env", [{}, {"LLM_BASE_URL": "http://127.0.0.1:9/v1"}], ids=["no-endpoint", "no-model"])
def test_k9_setup_note_says_ai_summaries(monkeypatch, tmp_path, env) -> None:
    from arri import ai_enrichment

    js.clean_env(monkeypatch, tmp_path)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    note = ai_enrichment.model_setup_note()
    assert isinstance(note, str) and "AI summaries" in note, f"K9: the note is {note!r}"
    assert not _REMEDIATION.search(note), f"K9: the note names a remediation: {note!r}"


# ===========================================================================
# K10. README
# ===========================================================================


def _readme() -> str:
    return (_ROOT / "README.md").read_text(encoding="utf-8")


def _sections(text: str) -> list[tuple[str, int, str]]:
    """Give (heading, level, body) for each heading of the README."""
    out = []
    matches = list(re.finditer(r"^(#+) (.+)$", text, re.M))
    for i, m in enumerate(matches):
        level = len(m.group(1))
        end = len(text)
        for later in matches[i + 1:]:
            if len(later.group(1)) <= level:
                end = later.start()
                break
        out.append((m.group(2).strip(), level, text[m.end():end]))
    return out


def _breaking() -> str:
    hits = [body for head, _, body in _sections(_readme()) if "Breaking change in v0.3.0" in head]
    assert len(hits) == 1, "judge: the README has no 'Breaking change in v0.3.0' section"
    return hits[0]


def test_k10_no_remediation_section_and_no_recommended_actions() -> None:
    heads = [head for head, _, _ in _sections(_readme())]
    assert not [h for h in heads if _REMEDIATION.search(h)], f"K10: README headings: {heads}"
    assert _RECOMMENDED not in _readme(), "K10: the README holds 'Recommended Actions'"


@pytest.mark.parametrize("word", ["--allow-remove-assignments", "remediation_plan"])
def test_k10_old_names_only_in_the_breaking_section(word) -> None:
    text = _readme()
    body = _breaking()
    assert word in body, f"K10: the breaking section does not name {word}"
    assert text.count(word) == body.count(word), f"K10: {word} shows outside the breaking section"


def test_k10_breaking_section_says_what_changed() -> None:
    body = " ".join(_breaking().split())
    assert re.search(r"--allow-remove-assignments`? (is|was) removed|removes? (the )?`?--allow-remove-assignments", body), body
    assert re.search(r"remediation_plan`? (is|was) removed|removes? (the )?`?remediation_plan", body) or re.search(
        r"access_insight`? replaces `?remediation_plan", body
    ), body
    assert re.search(r"access_insight`? replaces `?remediation_plan", body), f"K10: {body}"
    assert re.search(r"ARRI does not change Azure", body), f"K10: {body}"


def test_k10_readme_states_the_k8_sentence() -> None:
    text = " ".join(_readme().split())
    assert K8_SENTENCE in text, "K10: the README does not state the K8 sentence"


def test_k10_intro_and_validated_list_name_no_remediation() -> None:
    text = _readme()
    first = re.search(r"^## ", text, re.M)
    intro = text[: first.start()] if first else text
    assert not _REMEDIATION.search(intro), "K10: the README intro names a remediation"
    hits = [body for head, _, body in _sections(text) if head.startswith("What is validated")]
    assert hits, "judge: the README has no 'What is validated' section"
    assert not _REMEDIATION.search(hits[0]), "K10: 'What is validated' names a remediation"


# ===========================================================================
# K11. Demo
# ===========================================================================


def _role_descriptions_with_the_word() -> list[str]:
    return [r.get("description") or "" for r in js.builtin_roles().values() if _REMEDIATION.search(r.get("description") or "")]


def test_k11_demo_exits_0_and_names_no_remediation() -> None:
    run = js3a.run_demo("0\n")
    assert run.returncode == 0, run.detail()
    allowed = _role_descriptions_with_the_word()
    bad = [
        line
        for line in (run.stdout + "\n" + run.stderr).splitlines()
        if _REMEDIATION.search(line) and not any(d and d in line for d in allowed)
    ]
    assert not bad, f"K11: demo lines with 'remediation': {bad[:5]}"


# ===========================================================================
# K12. GUI: the fake API and the page
# ===========================================================================


@pytest.mark.parametrize(
    "path",
    [_TESTS / "gui" / "fake_api.js"] + sorted((_SRC / "gui" / "web").glob("*")),
    ids=lambda p: p.name,
)
def test_k12_page_and_fake_api_name_no_remediation(path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not _REMEDIATION.search(text), f"K12: {path.name} names a remediation"
    assert not re.search(r"recommended actions", text, re.I), f"K12: {path.name} holds 'Recommended Actions'"


# ===========================================================================
# K16. MCP: orphan_note with the orphan list
# ===========================================================================


def _risk_model():
    from arri import risk_model

    return risk_model


def test_k16_replication_text_is_the_k8_sentence() -> None:
    assert _risk_model().ORPHAN_REPLICATION_TEXT == K8_SENTENCE, "K16: ORPHAN_REPLICATION_TEXT is not the K8 sentence"


def test_k16_demo_mcp_output_has_the_two_note_strings(monkeypatch, tmp_path) -> None:
    rm = _risk_model()
    js.clean_env(monkeypatch, tmp_path)
    monkeypatch.setenv("ARRI_DEMO", "1")
    js.block_network(monkeypatch)

    async def go(c):
        a = await c.call_tool("azure_rbac_analyze", {"top_n": 100}, raise_on_error=False)
        b = await c.call_tool("azure_rbac_most_access", {"limit": 100}, raise_on_error=False)
        return a, b

    analyze, most = (_payload(r) for r in _mcp(go))
    assert analyze.get("orphaned_assignments"), "judge: the demo analyze output has no orphan"
    want = [rm.ORPHAN_NOTE, rm.ORPHAN_REPLICATION_TEXT]
    assert analyze.get("orphan_note") == want, f"K16: azure_rbac_analyze orphan_note is {analyze.get('orphan_note')!r}"
    if "orphaned_assignments" in most:
        assert most.get("orphan_note") == want, f"K16: azure_rbac_most_access orphan_note is {most.get('orphan_note')!r}"


def test_k16_mcp_output_without_orphans_has_the_no_orphans_text(monkeypatch, tmp_path) -> None:
    from arri import analysis_api

    rm = _risk_model()
    js.clean_env(monkeypatch, tmp_path)
    tenant = js.FakeTenant([(S1, "judge-sub-one")])
    tenant.add(P_SUB, "User", "Contributor", js.sub_scope(S1))
    graph = js.FakeGraph().user(P_SUB, "judge-sub-user")
    cred = js.FakeCredential()
    factory = tenant.client_class()
    monkeypatch.setattr(analysis_api, "_credential", lambda *a, **k: cred)
    monkeypatch.setattr(analysis_api, "_client_factory", lambda *a, **k: factory)
    monkeypatch.setattr(analysis_api, "enumerate_subscriptions", lambda *a, **k: tenant.subscription_list())
    js.install_graph(monkeypatch, graph)

    async def go(c):
        return await c.call_tool("azure_rbac_analyze", {"top_n": 100}, raise_on_error=False)

    res = _mcp(go)
    assert not res.is_error, _tool_text(res)
    data = _payload(res)
    assert data.get("orphaned_assignments") == [], f"judge: the scan found orphans: {data.get('orphaned_assignments')!r}"
    assert data.get("orphan_note") == [rm.NO_ORPHANS_TEXT], f"K16: orphan_note is {data.get('orphan_note')!r}"


# ===========================================================================
# K17. README: read access only, and the PDF AI section number
# ===========================================================================


def test_k17_readme_names_no_write_permission() -> None:
    text = " ".join(_readme().split())
    assert "roleAssignments/delete" not in text, "K17: the README names Microsoft.Authorization/roleAssignments/delete"
    bad = re.findall(r"[^.]*\b(needs?|requires?)\b[^.]*\b(write|delete) (access|permission)[^.]*\.", text, re.I)
    assert not bad, f"K17: the README says that ARRI needs a write permission: {bad[:3]}"


def test_k17_access_section_states_read_access_only() -> None:
    hits = [body for head, _, body in _sections(_readme()) if head.startswith("What ARRI needs access to")]
    assert len(hits) == 1, "judge: the README has no 'What ARRI needs access to' section"
    body = " ".join(hits[0].split())
    assert re.search(r"\bread\b", body, re.I), "K17: the access section does not state read access"
    for pattern in (r"/delete\b", r"/write\b", r"\bwrite (access|permission)", r"\bremove action", r"\bdelete permission"):
        assert not re.search(pattern, body, re.I), f"K17: the access section names a write access: {pattern}"


def test_k17_readme_pdf_ai_section_number_matches_the_pdf() -> None:
    source = (_SRC / "pdf_report.py").read_text(encoding="utf-8")
    found = re.findall(r"Section (\d+): AI Enrichment Summary", source)
    assert len(set(found)) == 1, f"judge: pdf_report.py AI section numbers: {found}"
    number = found[0]
    refs = []
    for line in _readme().splitlines():
        for m in re.finditer(r"\bSection (\d+)\b", line):
            if re.search(r"\b(AI|explained|model)\b", line):
                refs.append(m.group(1))
    assert refs, "judge: the README has no reference to the PDF AI section"
    assert all(r == number for r in refs), f"K17: the README AI section numbers {refs}, the PDF has {number}"
