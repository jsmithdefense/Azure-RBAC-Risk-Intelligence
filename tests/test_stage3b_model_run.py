"""
Stage 3b judge tests for contract section R (model runs), R1 and R2.

R1 runs in-process with judge_support_3b.Env in demo mode. R2 runs
`python -m arri.model_run` in a guarded subprocess: the guard lets
connections go to 127.0.0.1 and ::1 only, and it makes each azure.identity
credential class raise. A fake model on 127.0.0.1 takes the model calls. No
real model run is a test.

The tests never read LLM_API_KEY. The R2 tests set a dummy value for the
child process only, and check that it is in no output.

How the judge reads the contract:
- R1 complete_json_with_usage: the request is the request of complete_json
  (the same body keys). "usage" is the object that the endpoint sent, with
  no change, or None when the reply has no "usage" key.
- R1 enrich_principal_detail: the result has exactly the seven keys.
  raw_action_count is the number of items in the model's
  remediation_actions list, bad items included. kept_action_count is the
  number of actions after the sanitizer. changed_action_count is the number
  of kept actions that are not equal to the item that the model sent (the
  PIM corrections). seconds is a number that is 0 or more.
- R1 "the only function in arri that makes the model call": outside
  llm_client.py, a call of complete_json, complete_json_with_usage or
  _post_chat is only in the function enrich_principal_detail of engine.py.
  engine.enrich_principal gets its result from
  engine.enrich_principal_detail (the test replaces the module attribute).
- R2 "the top N demo principals": the first N principals of the demo
  report, in report order. One request for each.
- R2 the output file has exactly the keys of the contract, and each
  principal has exactly its nine keys. endpoint_host is "127.0.0.1" (no
  scheme, no port). run_at ends with "Z" or "+00:00".
- R2 estimated_cost_usd, ruling L7: None when the config has no price for
  the model. With a price and a usage object, the cost is
  prompt_tokens / 1e6 * input_per_mtok + completion_tokens / 1e6 *
  output_per_mtok (the test permits 2 percent, for rounding). With a price
  and no usage object, ARRI uses its token estimate: the test checks only
  that the cost is a number above 0.
- R2 totals, ruling L7: exactly the keys principals, ok, errors, seconds and
  estimated_cost_usd. principals is the number of principals in the run, ok
  and errors are the counts of the "ok" values. seconds is a number (a JSON
  integer is also accepted) that is not less than the sum of the seconds
  of the principals, so a sum and a full run time are both correct. The
  cost is None with no price. When each principal worked, it is the sum of
  the costs of the principals.
- R2 a principal with a model error, ruling L7: ok is False, error is a
  text, seconds is a number that is 0 or more, the three counts are 0 and
  usage is None. The ruling does not give its estimated_cost_usd, so the
  tests do not check that value, and they do not check the cost in totals
  for a run with a price and an error.
- R2 ruling L7: the output file is written also when no principal worked.
  sample_summary is then None or empty.
- R2 "No AI model is configured": exit code 2, no request, also when only
  the packaged config/llm.json has a base_url.
- R2 "--out FILE": the option is necessary. Without it the exit code is 2
  (the argparse usage error) and no request is made.
- R2, ruling N10: a bad value in the model config gives exit code 2, some
  text, no traceback and no request. The tests use max_tokens "abc",
  timeout_seconds "soon" and temperature "hot".
- R2, ruling N10: the user-info part of the endpoint URL
  (`user:password@`) is not in stdout, stderr or the output file. The tests
  check this for a run that continues, for a run where each request fails,
  and for a config error. They do not check the exit code of a run with
  such a URL: the contract does not tell if the request works.
- R2 "never prints or writes the API key or an Authorization header": the
  dummy key, the word "Authorization" and the word "Bearer" are not in
  stdout, stderr or the output file. The request itself has the header.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import inspect
import json
import tomllib
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3b_model", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

from arri.llm_client import LLMConfig, LLMError  # noqa: E402

_DETAIL_KEYS = {
    "summary", "actions", "raw_action_count", "kept_action_count", "changed_action_count", "usage", "seconds",
}
_OUT_KEYS = {
    "model", "endpoint_host", "is_local", "is_loopback", "run_at", "arri_version", "principals", "totals",
    "sample_summary",
}
_OUT_PRINCIPAL_KEYS = {
    "name", "ok", "error", "seconds", "raw_action_count", "kept_action_count", "changed_action_count", "usage",
    "estimated_cost_usd",
}
_TOTALS_KEYS = {"principals", "ok", "errors", "seconds", "estimated_cost_usd"}
_BODY_KEYS = {"model", "max_tokens", "temperature", "messages", "response_format"}
# The prices of UsageModel.llm_config(pricing=True) with DEFAULT_USAGE:
# 1234 / 1e6 * 1.5 + 321 / 1e6 * 4.0.
_COST_WITH_USAGE = 0.003135
_TOP3 = [js.DEMO_OWNER_ID, js.DEMO_STACKER_ID, js.DEMO_CI_ID]
_NO_MODEL = "No AI model is configured"
# This value is a dummy. It is not a key of a real service.
_DUMMY_KEY = "judge-dummy-key-not-a-secret-3b"


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, demo=True)


def _engine():
    return importlib.import_module("arri.engine")


def _llm():
    return importlib.import_module("arri.llm_client")


def _cfg(model) -> LLMConfig:
    return LLMConfig(base_url=model.base_url, model=js.FAKE_MODEL_NAME, max_tokens=777, timeout_seconds=30)


def _demo_report() -> dict:
    return sb.demo_report()


def _principal(report: dict, pid: str) -> dict:
    return [p for p in report["principals"] if p["id"] == pid][0]


def _two_plain_actions(payload: dict) -> dict:
    """A model answer with two actions that the sanitizer does not change."""
    reply = js.model_reply(payload)
    actions = reply["remediation_actions"]
    reply["remediation_actions"] = [actions[1], actions[3]]
    return reply


# ---------------------------------------------------------------------------
# R1: complete_json_with_usage
# ---------------------------------------------------------------------------


def test_r1_names_and_parameters() -> None:
    llm = _llm()
    assert callable(getattr(llm, "complete_json_with_usage", None)), "llm_client has no complete_json_with_usage"
    assert list(inspect.signature(llm.complete_json_with_usage).parameters) == ["cfg", "system_prompt", "user_content"]
    assert list(inspect.signature(llm.complete_json).parameters) == ["cfg", "system_prompt", "user_content"]
    engine = _engine()
    assert callable(getattr(engine, "enrich_principal_detail", None)), "engine has no enrich_principal_detail"
    assert list(inspect.signature(engine.enrich_principal_detail).parameters) == [
        "report_principal", "sub_id_to_name", "cfg",
    ]
    assert list(inspect.signature(engine.enrich_principal).parameters) == ["report_principal", "sub_id_to_name", "cfg"]


def test_r1_complete_json_with_usage_gives_data_and_usage(env) -> None:
    payload = dict(js.DEMO_OWNER_PAYLOAD)
    with sb.UsageModel() as model:
        env.model = model
        result = _llm().complete_json_with_usage(_cfg(model), "judge system", json.dumps(payload))
        assert isinstance(result, tuple) and len(result) == 2, f"result: {type(result).__name__}"
        data, usage = result
        assert data == js.model_reply(payload)
        assert usage == sb.DEFAULT_USAGE
        assert len(model.requests) == 1
        body = model.requests[0]["body"]
        assert set(body) == _BODY_KEYS, sorted(body)
        assert body["messages"] == [
            {"role": "system", "content": "judge system"},
            {"role": "user", "content": json.dumps(payload)},
        ]
        assert body["response_format"] == {"type": "json_object"}
        assert body["model"] == js.FAKE_MODEL_NAME and body["max_tokens"] == 777


def test_r1_complete_json_with_usage_gives_none_without_usage(env) -> None:
    payload = dict(js.DEMO_OWNER_PAYLOAD)
    with sb.UsageModel(usage=None) as model:
        env.model = model
        data, usage = _llm().complete_json_with_usage(_cfg(model), "judge system", json.dumps(payload))
        assert data == js.model_reply(payload)
        assert usage is None


def test_r1_complete_json_keeps_its_result(env) -> None:
    payload = dict(js.DEMO_OWNER_PAYLOAD)
    with sb.UsageModel() as model:
        env.model = model
        llm = _llm()
        plain = llm.complete_json(_cfg(model), "judge system", json.dumps(payload))
        with_usage = llm.complete_json_with_usage(_cfg(model), "judge system", json.dumps(payload))
        assert isinstance(plain, dict)
        assert plain == with_usage[0] == js.model_reply(payload)
        assert model.requests[0]["body"] == model.requests[1]["body"]


def test_r1_complete_json_with_usage_raises_llmerror(env) -> None:
    payload = dict(js.DEMO_OWNER_PAYLOAD)
    with sb.UsageModel(fail_ids={js.DEMO_OWNER_ID}) as model:
        env.model = model
        with pytest.raises(LLMError):
            _llm().complete_json_with_usage(_cfg(model), "judge system", json.dumps(payload))
        assert len(model.requests) == 1


# ---------------------------------------------------------------------------
# R1: enrich_principal_detail
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pid", [js.DEMO_OWNER_ID, js.DEMO_CI_ID], ids=["user", "service_principal"])
def test_r1_detail_keys_and_values(env, pid) -> None:
    report = _demo_report()
    principal = _principal(report, pid)
    names = js.sub_names(report)
    payload = js.expected_payload(principal, names)
    with sb.UsageModel() as model:
        env.model = model
        detail = _engine().enrich_principal_detail(principal, names, _cfg(model))
        assert len(model.requests) == 1, "expected exactly one model call"
        assert model.requests[0]["payload"] == payload
    assert isinstance(detail, dict)
    assert set(detail) == _DETAIL_KEYS, sorted(detail)
    assert detail["summary"] == js.expected_summary_text(payload)
    assert detail["actions"] == js.expected_actions(payload)
    # The model sends four items: one is not a dict, and one is a PIM action
    # that the sanitizer changes.
    assert detail["raw_action_count"] == 4
    assert detail["kept_action_count"] == 3
    assert detail["changed_action_count"] == 1
    assert detail["usage"] == sb.DEFAULT_USAGE
    seconds = detail["seconds"]
    assert isinstance(seconds, (int, float)) and not isinstance(seconds, bool)
    assert 0 <= seconds < 30, seconds


def test_r1_detail_counts_when_the_sanitizer_changes_nothing(env) -> None:
    report = _demo_report()
    principal = _principal(report, js.DEMO_OWNER_ID)
    names = js.sub_names(report)
    with sb.UsageModel(usage=None, reply_fn=_two_plain_actions) as model:
        env.model = model
        detail = _engine().enrich_principal_detail(principal, names, _cfg(model))
    assert set(detail) == _DETAIL_KEYS
    assert (detail["raw_action_count"], detail["kept_action_count"], detail["changed_action_count"]) == (2, 2, 0)
    assert len(detail["actions"]) == 2
    assert detail["usage"] is None


def test_r1_detail_model_error_raises_llmerror(env) -> None:
    report = _demo_report()
    principal = _principal(report, js.DEMO_STACKER_ID)
    with sb.UsageModel(fail_ids={js.DEMO_STACKER_ID}) as model:
        env.model = model
        with pytest.raises(LLMError):
            _engine().enrich_principal_detail(principal, js.sub_names(report), _cfg(model))
        assert len(model.requests) == 1


def test_r1_enrich_principal_gives_summary_and_actions_of_the_detail(env) -> None:
    engine = _engine()
    report = _demo_report()
    principal = _principal(report, js.DEMO_CI_ID)
    names = js.sub_names(report)
    payload = js.expected_payload(principal, names)
    with sb.UsageModel() as model:
        env.model = model
        result = engine.enrich_principal(principal, names, _cfg(model))
        assert len(model.requests) == 1
    assert isinstance(result, tuple) and len(result) == 2
    assert result == (js.expected_summary_text(payload), js.expected_actions(payload))


def test_r1_enrich_principal_uses_enrich_principal_detail(env) -> None:
    engine = _engine()
    assert hasattr(engine, "enrich_principal_detail"), "engine has no enrich_principal_detail"
    report = _demo_report()
    principal = _principal(report, js.DEMO_OWNER_ID)
    names = js.sub_names(report)
    calls = []

    def spy(report_principal, sub_id_to_name, cfg):
        calls.append((report_principal["id"], sub_id_to_name, cfg))
        return {
            "summary": "judge summary",
            "actions": [{"title": "judge action"}],
            "raw_action_count": 1,
            "kept_action_count": 1,
            "changed_action_count": 0,
            "usage": None,
            "seconds": 0.0,
        }

    env.mp.setattr(engine, "enrich_principal_detail", spy)
    cfg = LLMConfig(base_url="http://127.0.0.1:9/v1", model=js.FAKE_MODEL_NAME)
    result = engine.enrich_principal(principal, names, cfg)
    assert result == ("judge summary", [{"title": "judge action"}])
    assert calls == [(js.DEMO_OWNER_ID, names, cfg)]


_MODEL_CALLS = {"complete_json", "complete_json_with_usage", "_post_chat"}


def _model_calls(tree: ast.AST) -> list[ast.Call]:
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        if name in _MODEL_CALLS:
            found.append(node)
    return found


def test_r1_detail_is_the_only_function_that_calls_the_model() -> None:
    bad = []
    inside = 0
    for path in sb.package_sources():
        rel = str(path.relative_to(sb.PKG))
        if rel == "llm_client.py":
            continue  # The client functions are defined there.
        tree = ast.parse(path.read_text(encoding="utf-8"))
        allowed: set[int] = set()
        if rel == "engine.py":
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name == "enrich_principal_detail":
                    allowed |= {id(c) for c in _model_calls(fn)}
        for call in _model_calls(tree):
            if id(call) in allowed:
                inside += 1
            else:
                bad.append(f"{rel}:{call.lineno}")
    assert not bad, f"the model is called outside engine.enrich_principal_detail: {bad}"
    assert inside >= 1, "engine.enrich_principal_detail does not call the model client"


# ---------------------------------------------------------------------------
# R2: python -m arri.model_run
# ---------------------------------------------------------------------------


class _Result:
    def __init__(self, run, model, started, ended):
        self.run = run
        self.model = model
        self.started = started
        self.ended = ended
        self.out_path = run.out_dir / "run.json"

    def out(self) -> dict:
        assert self.out_path.is_file(), "the tool wrote no output file\n" + self.run.detail()
        return json.loads(self.out_path.read_text(encoding="utf-8"))

    def out_text(self) -> str:
        return self.out_path.read_text(encoding="utf-8") if self.out_path.is_file() else ""


def _run(
    model=None,
    args: tuple = (),
    via: str = "config",
    pricing: bool = False,
    llm_config: dict | None = None,
    with_out: bool = True,
    config_patch: dict | None = None,
    extra_env: dict | None = None,
) -> _Result:
    """
    Run `python -m arri.model_run` against the fake model.

    via "config": ARRI_LLM_CONFIG names a file with base_url and model.
    via "env": LLM_BASE_URL and LLM_MODEL are set, and no file is given.
    via "none": no endpoint is set. llm_config can still give a file.
    """
    extra = {"LLM_API_KEY": _DUMMY_KEY}
    extra.update(extra_env or {})
    if via == "config":
        llm_config = model.llm_config(pricing=pricing)
        # config_patch changes values of the config file (ruling N10).
        llm_config.update(config_patch or {})
    elif via == "env":
        extra["LLM_BASE_URL"] = model.base_url
        extra["LLM_MODEL"] = js.FAKE_MODEL_NAME

    def args_fn(base: Path) -> list[str]:
        out = ["--out", str(base / "out" / "run.json")] if with_out else []
        return out + list(args)

    started = datetime.now(timezone.utc)
    run = sb.run_module("arri.model_run", args_fn, llm_config=llm_config, extra_env=extra)
    return _Result(run, model, started, datetime.now(timezone.utc))


def _assert_guard_clean(result: _Result) -> None:
    port = result.model.port_seen if result.model is not None else None
    bad = js.bad_network_events(result.run.events, port)
    if port is None:
        bad += [e for e in result.run.events if e["kind"] == "loopback"]
    assert not bad, f"blocked network use, a credential, or a bad loopback: {bad[:5]}\n" + result.run.detail()


class _Model(sb.UsageModel):
    """A UsageModel that keeps its port after it stops."""

    port_seen = None

    def __enter__(self):
        super().__enter__()
        self.port_seen = self.port
        return self


@lru_cache(maxsize=1)
def _default_result() -> _Result:
    """One run with the default options, a price and a usage object."""
    with _Model() as model:
        return _run(model, pricing=True)


def _expected_names(n: int) -> list[str]:
    return [p["name"] for p in _demo_report()["principals"][:n]]


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_count(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_totals(out: dict, principals: int, ok: int) -> dict:
    """Do the checks of ruling L7 on `totals`. Return it."""
    totals = out["totals"]
    assert isinstance(totals, dict), totals
    assert set(totals) == _TOTALS_KEYS, sorted(totals)
    for key in ("principals", "ok", "errors"):
        assert _is_count(totals[key]), f"totals.{key}: {totals[key]!r}"
    assert (totals["principals"], totals["ok"], totals["errors"]) == (principals, ok, principals - ok), totals
    assert _is_number(totals["seconds"]) and totals["seconds"] >= 0, totals
    measured = sum(p["seconds"] for p in out["principals"])
    # A small tolerance, because the tool can round the values.
    assert totals["seconds"] >= measured - 0.01 * len(out["principals"]) - 0.01, (totals["seconds"], measured)
    cost = totals["estimated_cost_usd"]
    assert cost is None or _is_number(cost), f"totals.estimated_cost_usd: {cost!r}"
    return totals


def _check_failed(p: dict) -> None:
    """Do the checks of ruling L7 on one principal with a model error."""
    assert set(p) == _OUT_PRINCIPAL_KEYS, sorted(p)
    assert p["ok"] is False, p
    assert isinstance(p["error"], str) and p["error"].strip(), p
    assert _is_number(p["seconds"]) and p["seconds"] >= 0, p
    assert (p["raw_action_count"], p["kept_action_count"], p["changed_action_count"]) == (0, 0, 0), p
    assert p["usage"] is None, p


def test_r2_is_not_a_console_script() -> None:
    scripts = tomllib.loads((sb.ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    assert set(scripts) == {"arri", "arri-mcp"}, f"console scripts: {scripts}"
    assert not [v for v in scripts.values() if "model_run" in v]


def test_r2_default_run_exits_0_and_writes_the_file() -> None:
    result = _default_result()
    assert result.run.returncode == 0, result.run.detail()
    _assert_guard_clean(result)
    out = result.out()
    assert set(out) == _OUT_KEYS, sorted(out)
    assert out["model"] == js.FAKE_MODEL_NAME
    assert out["endpoint_host"] == "127.0.0.1", out["endpoint_host"]
    assert out["is_local"] is True and out["is_loopback"] is True

    import arri

    assert out["arri_version"] == arri.__version__
    run_at = sb.parse_utc(out["run_at"])
    assert result.started - timedelta(seconds=5) <= run_at <= result.ended + timedelta(seconds=5), out["run_at"]


def test_r2_default_run_totals() -> None:
    out = _default_result().out()
    totals = _check_totals(out, principals=3, ok=3)
    cost = totals["estimated_cost_usd"]
    assert _is_number(cost), f"totals.estimated_cost_usd with a price: {cost!r}"
    assert cost == pytest.approx(3 * _COST_WITH_USAGE, rel=0.02), cost


def test_r2_default_run_uses_the_top_three_demo_principals() -> None:
    result = _default_result()
    out = result.out()
    assert [p["name"] for p in out["principals"]] == _expected_names(3)
    assert [r["payload"]["principal_id"] for r in result.model.requests] == _TOP3
    report = _demo_report()
    names = js.sub_names(report)
    for request, pid in zip(result.model.requests, _TOP3):
        assert request["path"] == "/v1/chat/completions"
        assert request["payload"] == js.expected_payload(_principal(report, pid), names)


def test_r2_default_run_principal_values() -> None:
    out = _default_result().out()
    for p in out["principals"]:
        assert set(p) == _OUT_PRINCIPAL_KEYS, sorted(p)
        assert p["ok"] is True, p
        assert p["error"] is None, p
        assert isinstance(p["seconds"], (int, float)) and not isinstance(p["seconds"], bool) and p["seconds"] >= 0
        assert (p["raw_action_count"], p["kept_action_count"], p["changed_action_count"]) == (4, 3, 1), p
        assert p["usage"] == sb.DEFAULT_USAGE, p
        cost = p["estimated_cost_usd"]
        assert _is_number(cost), f"estimated_cost_usd with a price and a usage object: {cost!r}"
        # Ruling L7: the usage token counts and the prices of the config.
        assert cost == pytest.approx(_COST_WITH_USAGE, rel=0.02), cost


def test_r2_default_run_sample_summary_is_the_first_summary() -> None:
    out = _default_result().out()
    report = _demo_report()
    payload = js.expected_payload(_principal(report, js.DEMO_OWNER_ID), js.sub_names(report))
    assert out["sample_summary"] == js.expected_summary_text(payload)


def test_r2_prints_a_table_with_each_principal() -> None:
    result = _default_result()
    for name in _expected_names(3):
        assert name in result.run.stdout, f"{name} is not in the printed table\n" + result.run.detail()


def test_r2_never_prints_or_writes_the_api_key() -> None:
    result = _default_result()
    assert result.run.returncode == 0, result.run.detail()
    # The request has the header, so the key was in use.
    assert [r["has_authorization"] for r in result.model.requests] == [True, True, True]
    for label, text in (("stdout", result.run.stdout), ("stderr", result.run.stderr), ("the output file", result.out_text())):
        assert _DUMMY_KEY not in text, f"the API key is in {label}"
        assert "Authorization" not in text, f"an Authorization header is in {label}"
        assert "Bearer" not in text, f"an Authorization header is in {label}"


def test_r2_builds_no_credential_and_reads_no_sign_in() -> None:
    result = _default_result()
    assert result.run.returncode == 0, result.run.detail()
    # ARRI_DEMO is not set for this run. The guard makes each real
    # credential class raise, and records it.
    credentials = [e for e in result.run.events if e["kind"] == "credential"]
    assert not credentials, f"the tool built a credential: {credentials[:5]}"
    assert not result.run.state_dir.exists(), "the tool made the sign-in state folder"
    assert not (result.run.home / ".arri").exists(), "the tool made ~/.arri"
    assert "Signed in as" not in result.run.stdout
    left = sorted(str(p.relative_to(result.run.workdir)) for p in result.run.workdir.rglob("*"))
    assert not left, f"the tool wrote into the working directory: {left[:10]}"


def test_r2_principals_option() -> None:
    with _Model(usage=None) as model:
        result = _run(model, args=("--principals", "2"))
    assert result.run.returncode == 0, result.run.detail()
    _assert_guard_clean(result)
    out = result.out()
    assert [p["name"] for p in out["principals"]] == _expected_names(2)
    assert [r["payload"]["principal_id"] for r in model.requests] == _TOP3[:2]
    for p in out["principals"]:
        assert p["ok"] is True and p["usage"] is None, p
        # No price is configured. Thus the cost is not known.
        assert p["estimated_cost_usd"] is None, p
    totals = _check_totals(out, principals=2, ok=2)
    assert totals["estimated_cost_usd"] is None, totals


def test_r2_price_and_no_usage_gives_an_estimated_cost() -> None:
    # Ruling L7: with a price and no usage object, the cost comes from
    # ARRI's token estimate.
    with _Model(usage=None) as model:
        result = _run(model, args=("--principals", "1"), pricing=True)
    assert result.run.returncode == 0, result.run.detail()
    _assert_guard_clean(result)
    out = result.out()
    p = out["principals"][0]
    assert p["ok"] is True and p["usage"] is None, p
    assert _is_number(p["estimated_cost_usd"]) and p["estimated_cost_usd"] > 0, p
    totals = _check_totals(out, principals=1, ok=1)
    assert _is_number(totals["estimated_cost_usd"]) and totals["estimated_cost_usd"] > 0, totals


def test_r2_env_base_url_is_a_model() -> None:
    with _Model() as model:
        result = _run(model, args=("--principals", "1"), via="env")
    assert result.run.returncode == 0, result.run.detail()
    _assert_guard_clean(result)
    out = result.out()
    assert out["model"] == js.FAKE_MODEL_NAME
    assert out["endpoint_host"] == "127.0.0.1"
    assert [p["name"] for p in out["principals"]] == _expected_names(1)
    assert len(model.requests) == 1


def _assert_no_model(result: _Result) -> None:
    assert result.run.returncode == 2, result.run.detail()
    assert _NO_MODEL in result.run.text, result.run.detail()
    loopback = [e for e in result.run.events if e["kind"] == "loopback"]
    assert not loopback, f"the tool made a request: {loopback[:5]}"
    assert not js.bad_network_events(result.run.events), js.bad_network_events(result.run.events)[:5]
    assert _DUMMY_KEY not in result.run.text


def test_r2_no_endpoint_exits_2_and_makes_no_request() -> None:
    # No LLM_BASE_URL and no ARRI_LLM_CONFIG. The packaged config/llm.json
    # has a base_url, but it does not count here.
    packaged = json.loads((sb.PKG / "config" / "llm.json").read_text(encoding="utf-8"))
    assert str(packaged.get("base_url", "")).strip(), "the packaged config/llm.json has no base_url"
    _assert_no_model(_run(via="none"))


@pytest.mark.parametrize("body", [{"model": "m"}, {"base_url": "", "model": "m"}])
def test_r2_config_file_without_base_url_exits_2(body) -> None:
    _assert_no_model(_run(via="none", llm_config=body))


def test_r2_out_option_is_necessary() -> None:
    with _Model() as model:
        result = _run(model, with_out=False)
    assert result.run.returncode == 2, result.run.detail()
    assert "--out" in result.run.stderr, result.run.detail()
    assert model.requests == [], "the tool made a request with no --out"


def test_r2_one_model_error_does_not_stop_the_run() -> None:
    with _Model(fail_ids={js.DEMO_OWNER_ID}) as model:
        result = _run(model)
    assert result.run.returncode == 0, result.run.detail()
    _assert_guard_clean(result)
    out = result.out()
    assert [r["payload"]["principal_id"] for r in model.requests] == _TOP3
    assert [p["name"] for p in out["principals"]] == _expected_names(3)
    assert [p["ok"] for p in out["principals"]] == [False, True, True]
    _check_failed(out["principals"][0])
    _check_totals(out, principals=3, ok=2)
    for p in out["principals"][1:]:
        assert p["error"] is None and p["kept_action_count"] == 3, p
    # The sample is the first good summary: the second principal.
    report = _demo_report()
    payload = js.expected_payload(_principal(report, js.DEMO_STACKER_ID), js.sub_names(report))
    assert out["sample_summary"] == js.expected_summary_text(payload)
    assert "Traceback" not in result.run.text


def test_r2_all_model_errors_exit_1() -> None:
    with _Model(fail_ids=set(_TOP3)) as model:
        result = _run(model)
    assert result.run.returncode == 1, result.run.detail()
    _assert_guard_clean(result)
    out = result.out()
    assert len(model.requests) == 3, "the run stopped at the first error"
    assert [p["ok"] for p in out["principals"]] == [False, False, False]
    for p in out["principals"]:
        _check_failed(p)
    assert set(out) == _OUT_KEYS, sorted(out)
    totals = _check_totals(out, principals=3, ok=0)
    # No price is configured in this run.
    assert totals["estimated_cost_usd"] is None, totals
    assert not out["sample_summary"], out["sample_summary"]
    assert "Traceback" not in result.run.text
    assert _DUMMY_KEY not in result.run.text and _DUMMY_KEY not in result.out_text()


# ---------------------------------------------------------------------------
# Ruling N10: a bad config value, and the user-info part of the URL
# ---------------------------------------------------------------------------

# These values are dummies. They are not the user name or the password of a
# real service.
_URL_USER = "judgeurluser"
_URL_PASSWORD = "judge-url-password-not-real"


def _assert_no_user_info(result: _Result) -> None:
    for label, text in (
        ("stdout", result.run.stdout), ("stderr", result.run.stderr), ("the output file", result.out_text()),
    ):
        assert _URL_PASSWORD not in text, f"the password of the endpoint URL is in {label}"
        assert _URL_USER not in text, f"the user name of the endpoint URL is in {label}"
        assert _DUMMY_KEY not in text, f"the API key is in {label}"


@pytest.mark.parametrize(
    "patch",
    [{"max_tokens": "abc"}, {"timeout_seconds": "soon"}, {"temperature": "hot"}],
    ids=["max_tokens", "timeout_seconds", "temperature"],
)
def test_n10_bad_config_value_exits_2_with_one_message(patch) -> None:
    with _Model() as model:
        result = _run(model, config_patch=patch)
    assert result.run.returncode == 2, result.run.detail()
    assert result.run.text.strip(), "the tool printed no message"
    assert "Traceback" not in result.run.text, result.run.detail()
    assert model.requests == [], "the tool made a request with a bad config"
    assert not [e for e in result.run.events if e["kind"] == "credential"]


def test_n10_bad_config_value_does_not_show_the_user_info() -> None:
    with _Model() as model:
        url = f"http://{_URL_USER}:{_URL_PASSWORD}@127.0.0.1:{model.port}/v1"
        result = _run(model, config_patch={"base_url": url, "max_tokens": "abc"})
    assert result.run.returncode == 2, result.run.detail()
    assert "Traceback" not in result.run.text, result.run.detail()
    _assert_no_user_info(result)


@pytest.mark.parametrize("via", ["config", "env"])
def test_n10_user_info_of_the_endpoint_never_shows(via) -> None:
    with _Model() as model:
        url = f"http://{_URL_USER}:{_URL_PASSWORD}@127.0.0.1:{model.port}/v1"
        if via == "config":
            result = _run(model, args=("--principals", "2"), config_patch={"base_url": url})
        else:
            result = _run(
                None, args=("--principals", "2"), via="none",
                extra_env={"LLM_BASE_URL": url, "LLM_MODEL": js.FAKE_MODEL_NAME},
            )
    assert result.run.returncode in (0, 1), result.run.detail()
    assert "Traceback" not in result.run.text, result.run.detail()
    _assert_no_user_info(result)
    out = result.out()
    assert out["endpoint_host"] == "127.0.0.1", out["endpoint_host"]
    assert not [e for e in result.run.events if e["kind"] == "credential"]


def test_n10_user_info_is_not_in_an_error_text() -> None:
    # Port 9 on loopback has no server. Each request fails, and each
    # principal gets an error text.
    url = f"http://{_URL_USER}:{_URL_PASSWORD}@127.0.0.1:9/v1"
    result = _run(None, via="none", extra_env={"LLM_BASE_URL": url, "LLM_MODEL": js.FAKE_MODEL_NAME})
    assert result.run.returncode == 1, result.run.detail()
    assert "Traceback" not in result.run.text, result.run.detail()
    _assert_no_user_info(result)
    out = result.out()
    assert [p["ok"] for p in out["principals"]] == [False, False, False]
    assert all(isinstance(p["error"], str) and p["error"].strip() for p in out["principals"])
