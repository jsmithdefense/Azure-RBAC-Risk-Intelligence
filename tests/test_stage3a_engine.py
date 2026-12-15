"""
Stage 3a judge tests for contract section E (the shared engine, arri.engine).

These tests run in-process. Each test removes the Azure, LLM and ARRI
variables, sets ARRI_REPORTS_DIR to a temporary folder, and installs the
stage 2 guard with loopback only. A fake model server on 127.0.0.1
(tests/fixtures/stage3a/judge_support.py) takes the model calls. No test
calls Azure or reads LLM_API_KEY.

The report that the tests use comes from one `arri --demo` run with no model.

How the judge reads the contract:
- "No input() and no print() in it": no name `print` or `input` occurs in the
  engine source at all (no call, and no reference such as a default
  callback). The test parses each .py file of arri.engine.
- report_path_for: the id must match the full pattern. A trailing newline
  ("...\\n") is not part of the pattern, so it must raise ValueError (a
  `re.match` with `$` lets it through). Non-ASCII digits must raise
  ValueError ([0-9] is ASCII only).
- report_path_for does not fall back to <cwd>/reports when ARRI_REPORTS_DIR
  names a different folder.
- build_principal_payload: the same keys and values as today, and the same
  key order. The key order changes the JSON text that the CLI sends and its
  token estimate (pinned in test_stage3a_pin.py).
- enrichment_plan: the result has exactly the six keys of the contract.
  input_tokens and output_tokens are today's values (the CLI prints them, and
  section P pins the printed lines): input = len(SYSTEM_PROMPT)//4 +
  len(compact ASCII payload JSON)//4, output = 900. estimated_cost_usd is the
  price of the totals. With principal_ids given, the plan has exactly those
  principals.
- enrich_report: the result has exactly the three keys. report_path can be a
  str or a pathlib.Path. Principals that are not selected stay unchanged in
  the file.
- "run_ai_enrichment ... calls the engine": ai_enrichment imports from
  arri.engine, uses enrichment_plan and enrich_principal, and does not call
  complete_json itself.
- enrich_principal (lead ruling 2026-12-14): it returns a tuple
  (str, list). The user message is the payload as json.dumps with
  ensure_ascii=True and indent=2, because the CLI uses it and section P pins
  that text. "the only place that calls complete_json": no other function in
  any module of the arri package calls complete_json. "enrich_report ...
  uses it": enrich_report calls arri.engine.enrich_principal once for each
  principal (the test replaces the module attribute with a spy).
  Stage 3b (contract R1 and U) moves the model call into
  engine.enrich_principal_detail, and adds complete_json_with_usage. Thus
  the test accepts a call in enrich_principal or in enrich_principal_detail,
  of complete_json or of complete_json_with_usage. The strict stage 3b rule
  is in tests/test_stage3b_model_run.py.
"""

from __future__ import annotations

import ast
import copy
import importlib
import importlib.util
import inspect
import json
from pathlib import Path

import pytest

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_3a_engine", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

from arri.ai_enrichment import SYSTEM_PROMPT  # noqa: E402
from arri.llm_client import LLMConfig, LLMError  # noqa: E402

_PLAN_KEYS = {"endpoint", "model", "is_local", "data_leaves_machine", "principals", "estimated_cost_usd"}
_UNKNOWN_ID = "00000000-0000-0000-0000-0000000000ff"


def _engine():
    return importlib.import_module("arri.engine")


@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


def _report(iso) -> tuple[Path, dict]:
    path = js.place_demo_report(iso.reports)
    return path, json.loads(path.read_text(encoding="utf-8"))


def _fake_cfg(fake, pricing: bool = False) -> LLMConfig:
    return LLMConfig(
        base_url=fake.base_url,
        model=js.FAKE_MODEL_NAME,
        max_tokens=777,
        timeout_seconds=30,
        input_per_mtok=1.5 if pricing else None,
        output_per_mtok=4.0 if pricing else None,
    )


def _input_tokens(payload: dict) -> int:
    return max(1, len(SYSTEM_PROMPT) // 4) + max(1, len(json.dumps(payload, ensure_ascii=True)) // 4)


# ---------------------------------------------------------------------------
# Module and names
# ---------------------------------------------------------------------------


def test_engine_module_has_contract_names() -> None:
    engine = _engine()
    missing = [
        name
        for name in (
            "REPORTS_DIR_ENV",
            "reports_dir",
            "report_path_for",
            "build_principal_payload",
            "enrichment_plan",
            "enrich_principal",
            "enrich_report",
        )
        if not hasattr(engine, name)
    ]
    assert not missing, f"arri.engine has no {missing}"


def _engine_sources() -> list[Path]:
    engine = _engine()
    path = Path(engine.__file__)
    if path.name == "__init__.py":
        return sorted(path.parent.rglob("*.py"))
    return [path]


def test_engine_has_no_input_and_no_print() -> None:
    bad = []
    for path in _engine_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in ("print", "input"):
                bad.append(f"{path.name}:{node.lineno} {node.id}")
            if isinstance(node, ast.Attribute) and node.attr in ("print", "input"):
                if isinstance(node.value, ast.Name) and node.value.id == "builtins":
                    bad.append(f"{path.name}:{node.lineno} builtins.{node.attr}")
    assert not bad, f"arri.engine uses print() or input(): {bad}"


# ---------------------------------------------------------------------------
# reports_dir and report_path_for
# ---------------------------------------------------------------------------


def test_reports_dir_env_name_and_value(iso, tmp_path) -> None:
    engine = _engine()
    assert engine.REPORTS_DIR_ENV == "ARRI_REPORTS_DIR"
    other = tmp_path / "elsewhere"
    iso.mp.setenv("ARRI_REPORTS_DIR", str(other))
    result = engine.reports_dir()
    assert isinstance(result, Path), f"reports_dir() returned {type(result).__name__}"
    assert result == other, result


def test_reports_dir_default_is_cwd_reports(iso) -> None:
    engine = _engine()
    iso.mp.delenv("ARRI_REPORTS_DIR", raising=False)
    result = engine.reports_dir()
    assert isinstance(result, Path)
    assert result == Path.cwd() / "reports", result


@pytest.mark.parametrize(
    "report_id",
    ["rbac_risk_20261213_101010", "rbac_risk_20261213_101010_1", "rbac_risk_20261213_101010_12"],
)
def test_report_path_for_valid_id(iso, report_id) -> None:
    engine = _engine()
    iso.reports.mkdir(parents=True, exist_ok=True)
    target = iso.reports / f"{report_id}.json"
    target.write_text("{}", encoding="utf-8")
    result = engine.report_path_for(report_id)
    assert Path(result) == target, f"report_path_for({report_id!r}) = {result}"


_BAD_IDS = [
    "",
    "rbac_risk_",
    "rbac_risk_20261213_10101",
    "rbac_risk_20261213_1010101",
    "rbac_risk_2026121a_101010",
    "rbac_risk_20261213_101010.json",
    "rbac_risk_20261213_101010_",
    "rbac_risk_20261213_101010_x",
    "rbac_risk_20261213_101010_1_2",
    "RBAC_RISK_20261213_101010",
    " rbac_risk_20261213_101010",
    "rbac_risk_20261213_101010 ",
    "rbac_risk_20261213_101010\n",
    "../rbac_risk_20261213_101010",
    "rbac_risk_20261213_101010/../../secret",
    "/tmp/rbac_risk_20261213_101010",
    "sub/rbac_risk_20261213_101010",
    "remediation_audit_20261213_101010",
    "rbac_risk_２０２６１２１３_101010",
]


@pytest.mark.parametrize("report_id", _BAD_IDS)
def test_report_path_for_rejects_bad_id(iso, report_id) -> None:
    engine = _engine()
    iso.reports.mkdir(parents=True, exist_ok=True)
    # Make files that a bad id could reach, so a missing file is not the
    # reason for the error.
    (iso.tmp / "secret.json").write_text("{}", encoding="utf-8")
    (iso.reports / "rbac_risk_20261213_101010.json").write_text("{}", encoding="utf-8")
    if "/" not in report_id and report_id:
        try:
            (iso.reports / f"{report_id}.json").write_text("{}", encoding="utf-8")
        except OSError:
            pass
    with pytest.raises(ValueError):
        engine.report_path_for(report_id)


def test_report_path_for_missing_file(iso) -> None:
    engine = _engine()
    iso.reports.mkdir(parents=True, exist_ok=True)
    with pytest.raises(FileNotFoundError):
        engine.report_path_for("rbac_risk_20261213_101010")


def test_report_path_for_does_not_use_cwd_reports(iso) -> None:
    engine = _engine()
    iso.allow_cwd_files = True
    (iso.cwd / "reports").mkdir()
    (iso.cwd / "reports" / "rbac_risk_20261213_101010.json").write_text("{}", encoding="utf-8")
    iso.reports.mkdir(parents=True, exist_ok=True)
    with pytest.raises(FileNotFoundError):
        engine.report_path_for("rbac_risk_20261213_101010")


# ---------------------------------------------------------------------------
# build_principal_payload
# ---------------------------------------------------------------------------


def test_build_principal_payload_demo_owner_golden(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    owner = next(p for p in report["principals"] if p["id"] == js.DEMO_OWNER_ID)
    result = engine.build_principal_payload(owner, js.sub_names(report))
    assert result == js.DEMO_OWNER_PAYLOAD
    assert list(result) == list(js.DEMO_OWNER_PAYLOAD), f"key order: {list(result)}"
    assert [list(a) for a in result["assignments"]] == [
        list(a) for a in js.DEMO_OWNER_PAYLOAD["assignments"]
    ], "assignment key order changed"


def test_build_principal_payload_each_principal(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    names = js.sub_names(report)
    for principal in report["principals"]:
        before = copy.deepcopy(principal)
        result = engine.build_principal_payload(principal, names)
        assert result == js.expected_payload(principal, names), f"payload of {principal['name']}"
        assert principal == before, f"build_principal_payload changed its input for {principal['name']}"
        json.dumps(result)  # The payload must be JSON data.


def test_build_principal_payload_unknown_subscription_name(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    owner = next(p for p in report["principals"] if p["id"] == js.DEMO_OWNER_ID)
    result = engine.build_principal_payload(owner, {})
    # Today: an unknown subscription name is the subscription id.
    for a in result["assignments"]:
        assert a["subscription_name"] == a["subscription_id"], a


# ---------------------------------------------------------------------------
# enrichment_plan
# ---------------------------------------------------------------------------


def test_enrichment_plan_all_principals_local(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    before = copy.deepcopy(report)
    names = js.sub_names(report)
    with js.FakeModel() as fake:
        iso.fake = fake
        cfg = _fake_cfg(fake, pricing=True)
        plan = engine.enrichment_plan(report, None, cfg)
        assert fake.requests == [], "enrichment_plan called the model"
    assert report == before, "enrichment_plan changed the report dict"

    assert set(plan) == _PLAN_KEYS, f"plan keys: {sorted(plan)}"
    assert plan["endpoint"] == cfg.describe_endpoint()
    assert plan["model"] == js.FAKE_MODEL_NAME
    assert plan["is_local"] is True
    assert plan["data_leaves_machine"] is False

    expected = []
    for p in report["principals"]:
        payload = js.expected_payload(p, names)
        expected.append({"id": p["id"], "name": p["name"], "input_tokens": _input_tokens(payload), "output_tokens": 900})
    assert plan["principals"] == expected, f"plan principals: {plan['principals']}"

    total_in = sum(e["input_tokens"] for e in expected)
    total_out = sum(e["output_tokens"] for e in expected)
    cost = total_in / 1_000_000 * 1.5 + total_out / 1_000_000 * 4.0
    assert isinstance(plan["estimated_cost_usd"], float), type(plan["estimated_cost_usd"])
    assert plan["estimated_cost_usd"] == pytest.approx(cost, rel=1e-9)
    json.dumps(plan)  # The plan must be JSON data.


def test_enrichment_plan_remote_without_price(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    cfg = LLMConfig(base_url="https://judge-remote.invalid/v1", model="judge-remote")
    plan = engine.enrichment_plan(report, [js.DEMO_OWNER_ID], cfg)
    assert plan["is_local"] is False
    assert plan["data_leaves_machine"] is True
    assert plan["endpoint"] == cfg.describe_endpoint()
    assert plan["model"] == "judge-remote"
    assert plan["estimated_cost_usd"] is None
    net = [e for e in iso.events() if e["kind"] in ("connect", "getaddrinfo", "loopback")]
    assert not net, f"enrichment_plan used the network: {net[:3]}"


def test_enrichment_plan_selected_ids(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    cfg = LLMConfig(base_url="https://judge-remote.invalid/v1", model="judge-remote")
    plan = engine.enrichment_plan(report, [js.DEMO_CI_ID, js.DEMO_OWNER_ID], cfg)
    ids = [p["id"] for p in plan["principals"]]
    assert sorted(ids) == sorted([js.DEMO_CI_ID, js.DEMO_OWNER_ID]), ids
    names = {p["id"]: p["name"] for p in plan["principals"]}
    assert names == {js.DEMO_CI_ID: "demo-ci-pipeline", js.DEMO_OWNER_ID: "demo-owner"}


@pytest.mark.parametrize("ids", [[_UNKNOWN_ID], [js.DEMO_OWNER_ID, _UNKNOWN_ID]])
def test_enrichment_plan_unknown_id(iso, ids) -> None:
    engine = _engine()
    _, report = _report(iso)
    cfg = LLMConfig(base_url="https://judge-remote.invalid/v1", model="judge-remote")
    with pytest.raises(ValueError) as info:
        engine.enrichment_plan(report, ids, cfg)
    assert _UNKNOWN_ID in str(info.value), f"the error does not name the id: {info.value}"


# ---------------------------------------------------------------------------
# enrich_principal (lead ruling 2026-12-14)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pid", [js.DEMO_OWNER_ID, js.DEMO_CI_ID])
def test_enrich_principal_one_call_and_sanitized(iso, pid) -> None:
    engine = _engine()
    path, report = _report(iso)
    before_file = path.read_bytes()
    names = js.sub_names(report)
    principal = next(p for p in report["principals"] if p["id"] == pid)
    before = copy.deepcopy(principal)
    with js.FakeModel() as fake:
        iso.fake = fake
        result = engine.enrich_principal(principal, names, _fake_cfg(fake))
        requests = list(fake.requests)

    assert isinstance(result, tuple) and len(result) == 2, f"enrich_principal returned {type(result).__name__}"
    summary, actions = result
    payload = js.expected_payload(principal, names)
    assert isinstance(summary, str) and isinstance(actions, list)
    assert summary == js.expected_summary_text(payload), summary
    assert actions == js.expected_actions(payload), actions

    assert len(requests) == 1, f"{len(requests)} model calls for one principal"
    body = requests[0]["body"]
    assert body["messages"] == [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(payload, ensure_ascii=True, indent=2)},
    ], "the messages are not [SYSTEM_PROMPT, indented ASCII payload JSON]"
    assert body["model"] == js.FAKE_MODEL_NAME and body["max_tokens"] == 777

    assert principal == before, "enrich_principal changed its input"
    assert path.read_bytes() == before_file, "enrich_principal changed the report file"


def test_enrich_principal_model_error_raises_llmerror(iso) -> None:
    engine = _engine()
    _, report = _report(iso)
    principal = next(p for p in report["principals"] if p["id"] == js.DEMO_STACKER_ID)
    with js.FakeModel(fail_ids={js.DEMO_STACKER_ID}) as fake:
        iso.fake = fake
        with pytest.raises(LLMError):
            engine.enrich_principal(principal, js.sub_names(report), _fake_cfg(fake))
        assert len(fake.requests) == 1


# Stage 3b: complete_json_with_usage also makes the model call.
_MODEL_CALL_NAMES = ("complete_json", "complete_json_with_usage")
# Stage 3b: the model call is in enrich_principal_detail. Before stage 3b it
# is in enrich_principal.
_MODEL_CALL_FUNCTIONS = ("enrich_principal", "enrich_principal_detail")


def _calls_complete_json(tree: ast.AST) -> list[ast.Call]:
    return [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id in _MODEL_CALL_NAMES)
            or (isinstance(n.func, ast.Attribute) and n.func.attr in _MODEL_CALL_NAMES)
        )
    ]


def test_enrich_principal_is_only_caller_of_complete_json() -> None:
    import arri

    _engine()  # Fail with a clear message when arri.engine is missing.
    engine_files = {p.resolve() for p in _engine_sources()}
    pkg = Path(arri.__file__).resolve().parent
    bad = []
    inside = 0
    for path in sorted(pkg.rglob("*.py")):
        if path.name == "llm_client.py" and path.parent == pkg:
            continue  # complete_json is defined there.
        tree = ast.parse(path.read_text(encoding="utf-8"))
        allowed: set[int] = set()
        if path.resolve() in engine_files:
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name in _MODEL_CALL_FUNCTIONS:
                    allowed |= {id(c) for c in _calls_complete_json(fn)}
        for call in _calls_complete_json(tree):
            if id(call) in allowed:
                inside += 1
            else:
                bad.append(f"{path.relative_to(pkg)}:{call.lineno}")
    assert not bad, f"the model client is called outside {_MODEL_CALL_FUNCTIONS} of the engine: {bad}"
    assert inside >= 1, f"no function of {_MODEL_CALL_FUNCTIONS} in the engine calls the model client"


def test_enrich_report_uses_enrich_principal(iso) -> None:
    engine = _engine()
    path, report = _report(iso)
    seen: list[str] = []
    real = engine.enrich_principal

    def spy(report_principal, sub_id_to_name, cfg):
        seen.append(report_principal["id"])
        return real(report_principal, sub_id_to_name, cfg)

    iso.mp.setattr(engine, "enrich_principal", spy)
    with js.FakeModel() as fake:
        iso.fake = fake
        engine.enrich_report(str(path), [js.DEMO_OWNER_ID, js.DEMO_CI_ID], _fake_cfg(fake))
        assert len(fake.requests) == 2
    assert sorted(seen) == sorted([js.DEMO_OWNER_ID, js.DEMO_CI_ID]), (
        f"enrich_report did not call engine.enrich_principal for each principal: {seen}"
    )


# ---------------------------------------------------------------------------
# enrich_report
# ---------------------------------------------------------------------------


def test_enrich_report_selected_principals(iso) -> None:
    engine = _engine()
    path, report = _report(iso)
    names = js.sub_names(report)
    with js.FakeModel() as fake:
        iso.fake = fake
        result = engine.enrich_report(str(path), [js.DEMO_OWNER_ID, js.DEMO_CI_ID], _fake_cfg(fake))
        requests = list(fake.requests)

    assert set(result) == {"enriched", "errors", "summaries"}, f"result keys: {sorted(result)}"
    assert sorted(result["enriched"]) == sorted([js.DEMO_OWNER_ID, js.DEMO_CI_ID]), result["enriched"]
    assert result["errors"] == {}, result["errors"]

    assert len(requests) == 2, f"{len(requests)} model calls for 2 principals"
    by_id = {p["id"]: p for p in report["principals"]}
    for r in requests:
        messages = r["body"]["messages"]
        assert messages[0] == {"role": "system", "content": SYSTEM_PROMPT}, "the system prompt is not SYSTEM_PROMPT"
        assert len(messages) == 2 and messages[1]["role"] == "user"
        pid = r["payload"]["principal_id"]
        assert r["payload"] == js.expected_payload(by_id[pid], names), f"payload for {pid}"

    after = json.loads(path.read_text(encoding="utf-8"))
    after_by_id = {p["id"]: p for p in after["principals"]}
    for pid in (js.DEMO_OWNER_ID, js.DEMO_CI_ID):
        payload = js.expected_payload(by_id[pid], names)
        text = js.expected_summary_text(payload)
        assert result["summaries"].get(pid) == text, f"summaries[{pid}]: {result['summaries'].get(pid)!r}"
        assert after_by_id[pid].get("capability_summary") == text
        assert after_by_id[pid].get("remediation_actions") == js.expected_actions(payload)
    assert set(result["summaries"]) == {js.DEMO_OWNER_ID, js.DEMO_CI_ID}

    for pid, principal in by_id.items():
        if pid in (js.DEMO_OWNER_ID, js.DEMO_CI_ID):
            # CR-13 Z4e: enrich_report also stores the model name as ai_model.
            assert after_by_id[pid].get("ai_model") == js.FAKE_MODEL_NAME, f"ai_model of {principal['name']}"
            changed = ("capability_summary", "remediation_actions", "ai_model")
            rest = {k: v for k, v in after_by_id[pid].items() if k not in changed}
            assert rest == principal, f"enrich_report changed other fields of {principal['name']}"
        else:
            assert after_by_id[pid] == principal, f"enrich_report changed {principal['name']}"
    for key in report:
        if key != "principals":
            assert after[key] == report[key], f"enrich_report changed the report key {key}"


def test_enrich_report_error_does_not_stop_others(iso) -> None:
    engine = _engine()
    path, report = _report(iso)
    all_ids = [p["id"] for p in report["principals"]]
    with js.FakeModel(fail_ids={js.DEMO_STACKER_ID}) as fake:
        iso.fake = fake
        result = engine.enrich_report(Path(path), None, _fake_cfg(fake))
        called = [r["payload"]["principal_id"] for r in fake.requests]

    assert sorted(called) == sorted(all_ids), "None did not select every principal in the report"
    assert set(result["errors"]) == {js.DEMO_STACKER_ID}, result["errors"]
    message = result["errors"][js.DEMO_STACKER_ID]
    assert isinstance(message, str) and message.strip(), f"error message: {message!r}"
    assert sorted(result["enriched"]) == sorted(i for i in all_ids if i != js.DEMO_STACKER_ID)
    assert js.DEMO_STACKER_ID not in result["summaries"]

    after = {p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))["principals"]}
    assert "capability_summary" not in after[js.DEMO_STACKER_ID]
    assert "remediation_actions" not in after[js.DEMO_STACKER_ID]
    for pid in all_ids:
        if pid != js.DEMO_STACKER_ID:
            assert after[pid].get("capability_summary"), f"{pid} was not enriched"


# ---------------------------------------------------------------------------
# run_ai_enrichment uses the engine
# ---------------------------------------------------------------------------


def test_run_ai_enrichment_signature_unchanged() -> None:
    from arri.ai_enrichment import run_ai_enrichment

    params = inspect.signature(run_ai_enrichment).parameters
    assert list(params) == ["report_path", "top_principals", "principal_names", "selected_subs", "quiet"], list(params)
    assert params["quiet"].default is False


def _ai_tree() -> ast.Module:
    import arri.ai_enrichment as module

    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


def test_ai_enrichment_imports_engine() -> None:
    tree = _ai_tree()
    found = False
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if (node.level == 1 and node.module == "engine") or node.module == "arri.engine":
                found = True
            if node.level == 1 and node.module is None and any(a.name == "engine" for a in node.names):
                found = True
            if node.module == "arri" and any(a.name == "engine" for a in node.names):
                found = True
        if isinstance(node, ast.Import) and any(a.name == "arri.engine" for a in node.names):
            found = True
    assert found, "arri.ai_enrichment does not import arri.engine"


def test_ai_enrichment_uses_plan_and_no_direct_model_call() -> None:
    tree = _ai_tree()
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    names |= {a.asname or a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert "enrichment_plan" in names, "run_ai_enrichment does not use engine.enrichment_plan"
    assert "enrich_principal" in names, "run_ai_enrichment does not use engine.enrich_principal"
    calls = [n.lineno for n in _calls_complete_json(tree)]
    assert not calls, f"ai_enrichment calls complete_json itself (lines {calls}); the engine must make the model calls"
