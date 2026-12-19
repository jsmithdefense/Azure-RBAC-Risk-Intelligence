"""
Stage 3a judge tests for contract sections M1, M2, M3, M4, U and T (the MCP
pipeline).

The tests use the in-process FastMCP Client on the server object in
arri.mcp_server, with ARRI_DEMO=1. Each test runs in-process with
judge_support.Isolation: no Azure, LLM or ARRI variables from the user,
ARRI_REPORTS_DIR in a temporary folder, the working directory in a different
empty temporary folder, the stage 2 guard with loopback only, and an
AuthorizationManagementClient that raises when code builds one. A fake model
server on 127.0.0.1 takes the model calls. No test reads LLM_API_KEY.

How the judge reads the contract:
- M1 "keeps every key it has today and adds report_id and report_path": the
  top-level keys are exactly the six of v0.3.0 (CR-17) plus those two.
- M1 "the saved report's principal ids and cumulative scores equal those in
  the CLI --demo report": same id set, and the same rank for each id (v0.3.0,
  CR-17: the rank replaces the score), with top_n=10 (the CLI keeps 10).
- M1 "the same writer the CLI uses": the saved report has the same key sets
  (top level, metadata, principal, assignment, role_classifications) as a
  CLI demo report.
- M2 arguments: the input schema has exactly report_id (required),
  principal_ids (default null) and dry_run (default true).
- M2 ARRI_MCP_MAX_PRINCIPALS: the limit applies with dry_run true and false.
  "contains the number": the limit shows as a separate number (regex \\b9\\b).
- M2 description: it names principal names, role names and scope paths, the
  endpoint, dry_run=true (any case, "=" or ":"), and that the result goes to
  the user ("show" and "user").
- M2 bad ARRI_MCP_MAX_PRINCIPALS (lead ruling 2026-12-14): "0", "-3",
  "abc" and "2.5" each give a tool error that names the variable, with
  dry_run true and false, with and without principal_ids, and no model call.
- M2 "a tool error": the call result has isError true (FastMCP gives this
  for a raised exception).
- M3: pdf_path (absolute, or relative to the working directory) is a file
  that starts with %PDF, and it is in ARRI_REPORTS_DIR (T: nothing goes to
  the working directory). The PDF text shows the role subscriptions and the
  totals from the report JSON. generate_pdf_report has exactly one
  parameter, report_path. In main.py each call of generate_pdf_report has
  one argument. "reads only the report JSON": in a guarded subprocess, the
  call opens no data file of the arri package and no other file in the
  reports folder.
- M4: the prompt arguments are report_id (required) and principal_id (not
  required). The prompt works when no model is configured (it makes no
  model call). With principal_id, the other principals' payloads and ids are
  not in the text.
- U: the server has exactly five tools: the three of stage 2,
  azure_rbac_enrich and azure_rbac_export_pdf. It has exactly one prompt,
  access_insight (CR-18 K6 replaced remediation_plan). The input schemas of azure_rbac_most_access (the
  renamed azure_rbac_get_high_risk, v0.3.0 CR-17 M1) and
  azure_rbac_explain_role equal today's (literals below). These two tools
  write no report file.
- T: each test fails if the code builds an Azure credential or an
  AuthorizationManagementClient, opens a non-loopback connection, writes a
  file into the repository, or writes a file into the working directory.
"""

from __future__ import annotations

import ast
import asyncio
import importlib
import importlib.util
import inspect
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_3a_mcp", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

from arri.engine import INSIGHT_PROMPT  # noqa: E402

_ANALYZE = "azure_rbac_analyze"
_ENRICH = "azure_rbac_enrich"
_EXPORT = "azure_rbac_export_pdf"
_HIGH = "azure_rbac_most_access"
_EXPLAIN = "azure_rbac_explain_role"
_PROMPT = "access_insight"
_TOOLS = {_ANALYZE, _ENRICH, _EXPORT, _HIGH, _EXPLAIN}
_UNKNOWN_ID = "00000000-0000-0000-0000-0000000000ff"

# v0.3.0 (CR-17 R2, O1, O3): no subscription_risk_ranking; the orphans and the
# count of the unresolved principals are new. CR-18 K16 adds orphan_note.
_ANALYZE_TODAY_KEYS = {
    "summary", "subscriptions", "role_classifications", "principals",
    "orphaned_assignments", "unresolved_principal_count", "orphan_note",
}
_SUMMARY_KEYS = {
    "subscriptions_analyzed", "total_assignments", "unique_roles_assigned", "principals_found", "ai_enrichment",
    "condition_note",  # CR-20 N5
    "subscriptions_skipped",  # CR-22 F3
}
# v0.3.0 (CR-17 R3): the access facts replace the score and the severity.
_HIGH_PRINCIPAL_KEYS = {
    "display_name", "principal_id", "principal_type", "rank", "resolution",
    "group_member_count", "access_tier", "breadth", "spread", "assignment_count",
    "access_summary", "capabilities", "assignments",
}
_PLAN_KEYS = {"endpoint", "model", "is_local", "data_leaves_machine", "principals", "estimated_cost_usd"}

# Today's input schemas (main at eea85961, fastmcp 4.2.9).
_HIGH_SCHEMA = {
    "additionalProperties": False,
    "properties": {
        "limit": {
            "default": 10,
            "description": "How many principals to return.",
            "maximum": 100,
            "minimum": 1,
            "type": "integer",
        },
        "subscription_id": {
            "anyOf": [{"type": "string"}, {"type": "null"}],
            "default": None,
            "description": "Restrict to one subscription. Omit for all visible subscriptions.",
        },
    },
    "type": "object",
}
_EXPLAIN_SCHEMA = {
    "additionalProperties": False,
    "properties": {
        "role_name": {
            "description": "Role display name, for example 'Contributor' or 'User Access Administrator'.",
            "type": "string",
        },
        "subscription_id": {
            "anyOf": [{"type": "string"}, {"type": "null"}],
            "default": None,
            "description": "Subscription to resolve the role definition against. Defaults to the first visible subscription.",
        },
    },
    "required": ["role_name"],
    "type": "object",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


def _server():
    from fastmcp import FastMCP

    module = importlib.import_module("arri.mcp_server")
    servers = [v for v in vars(module).values() if isinstance(v, FastMCP)]
    assert len(servers) == 1, f"FastMCP servers in arri.mcp_server: {servers}"
    return servers[0]


def _mcp(fn):
    """Run fn(client) in a new event loop with an in-process Client."""
    from fastmcp import Client

    async def go():
        async with Client(_server()) as client:
            return await fn(client)

    return asyncio.run(go())


def _schema(tool) -> dict:
    """Give the input schema of a tool (new field name first)."""
    schema = getattr(tool, "input_schema", None)
    if schema is None:
        schema = tool.inputSchema
    return schema


def _norm(ann) -> dict:
    if ann is None:
        return {}
    raw = ann.model_dump() if hasattr(ann, "model_dump") else dict(ann)
    return {k.replace("_", "").lower(): v for k, v in raw.items()}


def _payload(res):
    data = getattr(res, "structured_content", None)
    if isinstance(data, dict):
        return data
    for item in getattr(res, "content", None) or []:
        text = getattr(item, "text", None)
        if text:
            return json.loads(text)
    return None


def _text(res) -> str:
    return " ".join(getattr(c, "text", "") or "" for c in getattr(res, "content", None) or [])


async def _call(client, name: str, args: dict) -> tuple[bool, object]:
    """
    Call a tool. Return (True, data) or (False, error text).

    The tool must exist. Thus an "Unknown tool" error never counts as the
    expected tool error.
    """
    names = [t.name for t in await client.list_tools()]
    assert name in names, f"the server has no tool {name}: {sorted(names)}"
    res = await client.call_tool(name, args, raise_on_error=False)
    if res.is_error:
        return False, _text(res)
    return True, _payload(res)


def call(name: str, args: dict) -> tuple[bool, object]:
    return _mcp(lambda c: _call(c, name, args))


def call_ok(name: str, args: dict) -> dict:
    ok, data = call(name, args)
    assert ok, f"{name}({args}) failed: {data}"
    return data


def call_error(name: str, args: dict) -> str:
    ok, data = call(name, args)
    assert not ok, f"{name}({args}) did not give a tool error: {str(data)[:500]}"
    return data


def _tools() -> dict:
    async def go(c):
        return {t.name: t for t in await c.list_tools()}

    return _mcp(go)


def _tool(name: str):
    tools = _tools()
    assert name in tools, f"the server has no tool {name}: {sorted(tools)}"
    return tools[name]


def _report(iso) -> tuple[Path, dict]:
    path = js.place_demo_report(iso.reports)
    return path, json.loads(path.read_text(encoding="utf-8"))


def _cfg():
    from arri.config_loader import load_llm_defaults
    from arri.llm_client import resolve_config

    return resolve_config(load_llm_defaults(), dict(os.environ))


def _resolve(printed: str) -> Path:
    path = Path(printed)
    return path if path.is_absolute() else Path.cwd() / path


def _key_sets(report: dict) -> dict:
    return {
        "top": set(report),
        "metadata": set(report["metadata"]),
        "principal": {frozenset(p) for p in report["principals"]},
        "assignment": {frozenset(a) for p in report["principals"] for a in p["assignments"]},
        "role": {frozenset(r) for r in report["role_classifications"]},
    }


# ---------------------------------------------------------------------------
# U: server surface
# ---------------------------------------------------------------------------


def test_u_tool_and_prompt_names(iso) -> None:
    tools = _tools()
    assert set(tools) == _TOOLS, f"tools: {sorted(tools)}"

    async def go(c):
        return [p.name for p in await c.list_prompts()], [str(r.uri) for r in await c.list_resources()]

    prompts, resources = _mcp(go)
    assert prompts == [_PROMPT], f"prompts: {prompts}"
    assert "azure-rbac://taxonomy" in resources, resources


def test_u_unchanged_tools_schema_and_annotations(iso) -> None:
    tools = _tools()
    assert _schema(tools[_HIGH]) == _HIGH_SCHEMA, _schema(tools[_HIGH])
    assert _schema(tools[_EXPLAIN]) == _EXPLAIN_SCHEMA, _schema(tools[_EXPLAIN])
    for name in (_HIGH, _EXPLAIN):
        ann = _norm(tools[name].annotations)
        assert ann.get("readonlyhint") is True, f"{name}: {ann}"
        assert ann.get("destructivehint") is False, f"{name}: {ann}"
        assert ann.get("openworldhint") is True, f"{name}: {ann}"


def test_u_unchanged_tools_results(iso) -> None:
    from arri.analysis_api import explain_role, run_analysis

    high = call_ok(_HIGH, {"limit": 5})
    # CR-20 N5: the notice can be there. The demo has no failed read.
    assert high.pop("condition_note", None) is None
    # CR-22 S11: the two counts. The demo has 16 principals.
    assert (high.pop("principals_found", None), high.pop("subscriptions_skipped", None)) == (16, 0), "S11"
    assert set(high) == {"principals"}, sorted(high)
    for p in high["principals"]:
        assert set(p) == _HIGH_PRINCIPAL_KEYS, sorted(p)
    want = run_analysis(None, top_n=5, resolve_names=True)["principals"]
    assert high == {"principals": json.loads(json.dumps(want))}

    owner = call_ok(_EXPLAIN, {"role_name": "Owner"})
    assert owner == json.loads(json.dumps(explain_role("Owner", None)))
    assert js.snapshot(iso.reports) == {}, "a read-only tool wrote a file"


# test_u_taxonomy_resource is removed: it pinned the weights and the
# "ordering" field. v0.3.0 removes both (CR-17 M2). tests/test_v030_cr17_mcp.py
# pins the new resource.


# ---------------------------------------------------------------------------
# M1: azure_rbac_analyze saves a report
# ---------------------------------------------------------------------------


def test_m1_analyze_annotations(iso) -> None:
    ann = _norm(_tool(_ANALYZE).annotations)
    assert ann.get("readonlyhint") is False, ann
    assert ann.get("destructivehint") is False, ann
    assert ann.get("openworldhint") is True, ann


def test_m1_analyze_returns_report_id_and_path(iso) -> None:
    data = call_ok(_ANALYZE, {"top_n": 3, "resolve_names": True})
    assert set(data) == _ANALYZE_TODAY_KEYS | {"report_id", "report_path"}, sorted(data)
    assert set(data["summary"]) == _SUMMARY_KEYS, sorted(data["summary"])
    assert len(data["principals"]) == 3

    rid = data["report_id"]
    assert isinstance(rid, str) and js.REPORT_ID_RE.match(rid), rid
    path = _resolve(data["report_path"])
    assert path.is_file(), f"report_path {data['report_path']} is not a file"
    assert path.stem == rid
    assert path.parent.resolve() == iso.reports.resolve(), f"the report is not in ARRI_REPORTS_DIR: {path}"

    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["metadata"].get("report_id") == rid
    assert [p["id"] for p in report["principals"]] == [p["principal_id"] for p in data["principals"]]

    engine = importlib.import_module("arri.engine")
    assert Path(engine.report_path_for(rid)).resolve() == path.resolve()


def test_m1_saved_report_has_cli_report_shape(iso) -> None:
    data = call_ok(_ANALYZE, {"top_n": 10})
    saved = json.loads(_resolve(data["report_path"]).read_text(encoding="utf-8"))
    _, cli = js.demo_report_file()
    cli_report = json.loads(cli)
    assert _key_sets(saved) == _key_sets(cli_report)


def test_m1_demo_report_matches_cli(iso) -> None:
    data = call_ok(_ANALYZE, {"top_n": 10})
    saved = json.loads(_resolve(data["report_path"]).read_text(encoding="utf-8"))
    cli_report = json.loads(js.demo_report_file()[1])
    mcp_ranks = {p["id"]: p["rank"] for p in saved["principals"]}
    # CR-22 S3: the CLI report has the detail of more principals than top_n.
    cli_ranks = {p["id"]: p["rank"] for p in js.shown(cli_report)}
    assert mcp_ranks == cli_ranks
    assert saved["all_principals"] == cli_report["all_principals"], "CR-22 S2: the two full lists differ"


def test_m1_two_calls_give_two_reports(iso) -> None:
    first = call_ok(_ANALYZE, {"top_n": 2})
    second = call_ok(_ANALYZE, {"top_n": 2})
    assert first["report_id"] != second["report_id"]
    assert _resolve(first["report_path"]).is_file() and _resolve(second["report_path"]).is_file()
    one = json.loads(_resolve(first["report_path"]).read_text(encoding="utf-8"))
    assert one["metadata"]["report_id"] == first["report_id"], "the second call overwrote the first report"


# ---------------------------------------------------------------------------
# M2: azure_rbac_enrich
# ---------------------------------------------------------------------------


def test_m2_enrich_schema_and_annotations(iso) -> None:
    tool = _tool(_ENRICH)
    schema = _schema(tool)
    props = schema.get("properties", {})
    assert set(props) == {"report_id", "principal_ids", "dry_run"}, sorted(props)
    assert schema.get("required") == ["report_id"], schema.get("required")
    assert props["dry_run"].get("default") is True, props["dry_run"]
    assert "default" in props["principal_ids"] and props["principal_ids"]["default"] is None, props["principal_ids"]
    ann = _norm(tool.annotations)
    assert ann.get("readonlyhint") is False, ann
    assert ann.get("destructivehint") is False, ann
    assert ann.get("idempotenthint") is False, ann
    assert ann.get("openworldhint") is True, ann


def test_m2_enrich_description(iso) -> None:
    text = (_tool(_ENRICH).description or "").lower()
    for words in ("principal name", "role name", "scope path", "endpoint", "show", "user"):
        assert words in text, f"the description does not say {words!r}: {text}"
    assert re.search(r"dry_run\s*[=:]\s*`?true", text), f"the description does not say dry_run=true: {text}"


@pytest.mark.parametrize("dry_run", [True, False])
def test_m2_enrich_no_model(iso, dry_run) -> None:
    path, _ = _report(iso)
    text = call_error(_ENRICH, {"report_id": path.stem, "dry_run": dry_run})
    assert "No AI model is configured" in text, text


def test_m2_enrich_dry_run_is_plan(iso) -> None:
    path, report = _report(iso)
    before = path.read_bytes()
    with js.FakeModel() as fake:
        iso.use_model(fake, pricing=True)
        data = call_ok(_ENRICH, {"report_id": path.stem})
        assert fake.requests == [], "dry_run called the model"
        engine = importlib.import_module("arri.engine")
        plan = engine.enrichment_plan(json.loads(before), None, _cfg())
    assert path.read_bytes() == before, "dry_run changed the report file"
    assert set(data) == _PLAN_KEYS | {"dry_run", "report_id"}, sorted(data)
    assert data["dry_run"] is True
    assert data["report_id"] == path.stem
    cost = data.pop("estimated_cost_usd")
    expected_cost = plan.pop("estimated_cost_usd")
    assert cost == pytest.approx(expected_cost, rel=1e-9)
    assert {k: v for k, v in data.items() if k not in ("dry_run", "report_id")} == plan
    assert [p["id"] for p in data["principals"]] == [p["id"] for p in js.shown(report)]  # CR-22 S7
    assert set(js.snapshot(iso.reports)) == {path.name}, "dry_run wrote a file"


def test_m2_enrich_run(iso) -> None:
    path, report = _report(iso)
    names = js.sub_names(report)
    by_id = {p["id"]: p for p in report["principals"]}
    with js.FakeModel() as fake:
        iso.use_model(fake)
        data = call_ok(
            _ENRICH,
            {"report_id": path.stem, "principal_ids": [js.DEMO_OWNER_ID, js.DEMO_CI_ID], "dry_run": False},
        )
        called = [r["payload"]["principal_id"] for r in fake.requests]
    assert sorted(called) == sorted([js.DEMO_OWNER_ID, js.DEMO_CI_ID]), called
    assert set(data) == {"enriched", "errors", "summaries", "report_id"}, sorted(data)
    assert data["report_id"] == path.stem
    assert sorted(data["enriched"]) == sorted([js.DEMO_OWNER_ID, js.DEMO_CI_ID])
    assert data["errors"] == {}
    after = {p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))["principals"]}
    for pid in (js.DEMO_OWNER_ID, js.DEMO_CI_ID):
        payload = js.expected_payload(by_id[pid], names)
        assert data["summaries"][pid] == js.expected_summary_text(payload)
        assert after[pid]["capability_summary"] == js.expected_summary_text(payload)
        assert "remediation_actions" not in after[pid], "CR-18 K2: the record has remediation_actions"


def test_m2_enrich_run_error_per_principal(iso) -> None:
    path, report = _report(iso)
    with js.FakeModel(fail_ids={js.DEMO_STACKER_ID}) as fake:
        iso.use_model(fake)
        data = call_ok(_ENRICH, {"report_id": path.stem, "dry_run": False})
        assert len(fake.requests) == len(js.shown(report))  # CR-22 S7
    assert set(data["errors"]) == {js.DEMO_STACKER_ID}, data["errors"]
    assert len(data["enriched"]) == len(js.shown(report)) - 1


def test_m2_enrich_max_principals(iso) -> None:
    path, report = _report(iso)
    ten = [p["id"] for p in js.shown(report)]  # CR-22 S7
    assert len(ten) == 10
    with js.FakeModel() as fake:
        iso.use_model(fake)
        iso.mp.setenv("ARRI_MCP_MAX_PRINCIPALS", "9")
        for dry_run in (True, False):
            text = call_error(_ENRICH, {"report_id": path.stem, "dry_run": dry_run})
            assert re.search(r"\b9\b", text), f"the error does not contain the limit 9: {text}"
            text = call_error(_ENRICH, {"report_id": path.stem, "principal_ids": ten, "dry_run": dry_run})
            assert re.search(r"\b9\b", text), text
        assert fake.requests == [], "the limit error still called the model"
        plan = call_ok(_ENRICH, {"report_id": path.stem, "principal_ids": ten[:9]})
        assert len(plan["principals"]) == 9
        iso.mp.delenv("ARRI_MCP_MAX_PRINCIPALS")
        plan = call_ok(_ENRICH, {"report_id": path.stem})
        assert len(plan["principals"]) == 10, "with no limit, None must select the 10 principals that the CLI shows"


@pytest.mark.parametrize("value", ["0", "-3", "abc", "2.5"])
def test_m2_enrich_bad_max_principals(iso, value) -> None:
    # Lead ruling 2026-12-14: a value that is not a positive integer gives a
    # tool error that names the variable, for both dry_run values, and no
    # model call. One principal is selected, so no real limit is reached.
    path, _ = _report(iso)
    with js.FakeModel() as fake:
        iso.use_model(fake)
        iso.mp.setenv("ARRI_MCP_MAX_PRINCIPALS", value)
        for dry_run in (True, False):
            for ids in ([js.DEMO_OWNER_ID], None):
                args = {"report_id": path.stem, "dry_run": dry_run}
                if ids is not None:
                    args["principal_ids"] = ids
                text = call_error(_ENRICH, args)
                assert "ARRI_MCP_MAX_PRINCIPALS" in text, f"value {value!r}: {text}"
        assert fake.requests == [], f"value {value!r}: the tool called the model"
    after = json.loads(path.read_text(encoding="utf-8"))
    assert all("capability_summary" not in p for p in after["principals"])


def test_m2_enrich_unknown_principal(iso) -> None:
    path, _ = _report(iso)
    with js.FakeModel() as fake:
        iso.use_model(fake)
        for dry_run in (True, False):
            text = call_error(_ENRICH, {"report_id": path.stem, "principal_ids": [_UNKNOWN_ID], "dry_run": dry_run})
            assert _UNKNOWN_ID in text, text
        assert fake.requests == []


@pytest.mark.parametrize("report_id", ["../secret", "rbac_risk_20000101_000000", "rbac_risk_x"])
def test_m2_enrich_bad_report_id(iso, report_id) -> None:
    _report(iso)
    (iso.tmp / "secret.json").write_text("{}", encoding="utf-8")
    with js.FakeModel() as fake:
        iso.use_model(fake)
        call_error(_ENRICH, {"report_id": report_id})
        call_error(_ENRICH, {"report_id": report_id, "dry_run": False})
        assert fake.requests == []


def _server_tree() -> ast.Module:
    module = importlib.import_module("arri.mcp_server")
    return ast.parse(Path(module.__file__).read_text(encoding="utf-8"))


def test_m2_server_does_not_import_remediation() -> None:
    bad = []
    for node in ast.walk(_server_tree()):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if "remediation_engine" in mod or any(a.name == "remediation_engine" for a in node.names):
                bad.append(f"line {node.lineno}: from {'.' * node.level}{mod} import ...")
            if any(a.name == "AuthorizationManagementClient" for a in node.names):
                bad.append(f"line {node.lineno}: imports AuthorizationManagementClient")
        if isinstance(node, ast.Import) and any("remediation_engine" in a.name for a in node.names):
            bad.append(f"line {node.lineno}: import remediation_engine")
        if isinstance(node, ast.Name) and node.id == "AuthorizationManagementClient":
            bad.append(f"line {node.lineno}: AuthorizationManagementClient")
        if isinstance(node, ast.Attribute) and node.attr in ("AuthorizationManagementClient", "remediation_engine"):
            bad.append(f"line {node.lineno}: .{node.attr}")
    assert not bad, f"arri.mcp_server reaches remediation or the Azure authz client: {bad}"


def test_m2_server_import_does_not_load_remediation() -> None:
    env = js.clean_env()
    env["ARRI_DEMO"] = "1"
    code = (
        "import sys, arri.mcp_server\n"
        "print('LOADED' if 'arri.remediation_engine' in sys.modules else 'CLEAN')\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=tmp, env=env, capture_output=True, text=True, timeout=120
        )
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip().endswith("CLEAN"), "importing arri.mcp_server loads arri.remediation_engine"


# ---------------------------------------------------------------------------
# M3: azure_rbac_export_pdf
# ---------------------------------------------------------------------------


def test_m3_export_schema_and_annotations(iso) -> None:
    tool = _tool(_EXPORT)
    props = _schema(tool).get("properties", {})
    assert set(props) == {"report_id"}, sorted(props)
    assert _schema(tool).get("required") == ["report_id"]
    ann = _norm(tool.annotations)
    assert ann.get("readonlyhint") is False, ann
    assert ann.get("destructivehint") is False, ann
    assert ann.get("openworldhint") is False, ann


def _check_pdf_text(pdf: bytes, report: dict) -> None:
    text = js.pdf_text(pdf)
    meta = report["metadata"]
    assert f"({meta['total_assignments']}) Tj" in text, "the PDF does not show total_assignments"
    assert f"({meta['unique_roles']}) Tj" in text, "the PDF does not show unique_roles"
    expected_subs = set()
    for r in report["role_classifications"]:
        subs = r.get("subscriptions") or []
        if subs:
            expected_subs.add(", ".join(subs))
    assert expected_subs, "the report has no role subscriptions"
    for joined in expected_subs:
        assert f"({joined}) Tj" in text, f"the PDF does not show the role subscriptions {joined!r}"
    for p in js.shown(report):  # CR-22 S6
        assert p["name"] in text, f"the PDF does not show {p['name']}"


def test_m3_export_pdf(iso) -> None:
    path, report = _report(iso)
    data = call_ok(_EXPORT, {"report_id": path.stem})
    assert set(data) == {"report_id", "pdf_path"}, sorted(data)
    assert data["report_id"] == path.stem
    pdf = _resolve(data["pdf_path"])
    assert pdf.is_file(), f"pdf_path {data['pdf_path']} is not a file"
    assert pdf.read_bytes().startswith(b"%PDF"), "the file is not a PDF"
    assert pdf.parent.resolve() == iso.reports.resolve(), f"the PDF is not in ARRI_REPORTS_DIR: {pdf}"
    # The fixture report has no R additions when the CLI is old. Thus read
    # the role subscriptions from the report on disk after the call.
    _check_pdf_text(pdf.read_bytes(), json.loads(path.read_text(encoding="utf-8")))


@pytest.mark.parametrize("report_id", ["../secret", "rbac_risk_20000101_000000"])
def test_m3_export_bad_report_id(iso, report_id) -> None:
    _report(iso)
    call_error(_EXPORT, {"report_id": report_id})


def test_m3_generate_pdf_report_signature() -> None:
    from arri.pdf_report import generate_pdf_report

    params = list(inspect.signature(generate_pdf_report).parameters)
    assert params == ["report_path"], f"generate_pdf_report parameters: {params}"


def test_m3_generate_pdf_report_from_json_only(iso) -> None:
    from arri.pdf_report import generate_pdf_report

    path, report = _report(iso)
    out = generate_pdf_report(str(path))
    assert isinstance(out, str), type(out)
    pdf = _resolve(out)
    assert pdf.is_file() and pdf.read_bytes().startswith(b"%PDF")
    _check_pdf_text(pdf.read_bytes(), report)


def test_m3_cli_calls_pdf_with_report_path_only() -> None:
    import arri.main as main

    tree = ast.parse(Path(main.__file__).read_text(encoding="utf-8"))
    calls = [
        n for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id == "generate_pdf_report")
            or (isinstance(n.func, ast.Attribute) and n.func.attr == "generate_pdf_report")
        )
    ]
    assert calls, "main.py does not call generate_pdf_report"
    for n in calls:
        count = len(n.args) + len(n.keywords)
        assert count == 1, f"main.py line {n.lineno}: generate_pdf_report gets {count} arguments"
        if n.keywords:
            assert n.keywords[0].arg == "report_path"


def test_m3_cli_pdf_goes_to_reports_dir() -> None:
    run = js.run_demo(js.SUBS_ALL + "y\nN\n", llm_config=js.NO_MODEL_CONFIG, reports_outside_cwd=True)
    assert run.returncode == 0, run.detail()
    # With piped stdin, input() prints no newline. Thus the line starts with
    # the PDF prompt, and the regex has no ^ anchor.
    match = re.search(r"PDF report saved to (.+)$", run.stdout, re.MULTILINE)
    assert match, "the CLI did not save a PDF\n" + run.detail()
    printed = Path(match.group(1).strip())
    pdf = printed if printed.is_absolute() else run.workdir / printed
    assert pdf.is_file(), f"the printed PDF path {printed} is not a file\n" + run.detail()
    assert pdf.read_bytes().startswith(b"%PDF")
    assert pdf.parent.resolve() == run.reports_dir.resolve(), f"the PDF is not in ARRI_REPORTS_DIR: {pdf}"


_PDF_CHILD = r'''
import json, sys
import arri.pdf_report as pdf_report
import reportlab.platypus, reportlab.lib.styles
guard = sys.modules["sitecustomize"]
guard._log("mark", "call")
print("JUDGE_PDF:" + json.dumps(pdf_report.generate_pdf_report(sys.argv[1])))
'''


def test_m3_generate_pdf_reads_only_report_json() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        work = base / "work"
        work.mkdir()
        reports = base / "reports"
        report = js.place_demo_report(reports)
        log = base / "guard.log"
        env = js.clean_env()
        env.update(
            {
                "PYTHONPATH": str(js.GUARD_DIR),
                "PYTHONDONTWRITEBYTECODE": "1",
                "ARRI_TEST_GUARD": "1",
                "ARRI_TEST_GUARD_LOG": str(log),
                "ARRI_REPORTS_DIR": str(reports),
                "HOME": str(base),
            }
        )
        result = subprocess.run(
            [sys.executable, "-c", _PDF_CHILD, str(report)],
            cwd=work, env=env, capture_output=True, text=True, timeout=180,
        )
        assert result.returncode == 0, result.stderr[-3000:]
        events = js.load_guard().read_log(str(log))
    marks = [i for i, e in enumerate(events) if e["kind"] == "mark"]
    assert marks, "the child did not reach the call"
    after = events[marks[0] + 1:]
    assert not js.bad_network_events(after), after[:5]
    bad = []
    pkg = os.path.realpath(js.PKG)
    for e in after:
        if e["kind"] != "open":
            continue
        d = e["detail"]
        mode, flags = d.get("mode"), d.get("flags")
        is_read = (not any(ch in mode for ch in "wax+")) if isinstance(mode, str) else (
            (flags & (os.O_WRONLY | os.O_RDWR)) == 0 if isinstance(flags, int) else True
        )
        if not is_read:
            continue
        path = os.path.realpath(d["path"])
        if path.startswith(pkg + os.sep) and not path.endswith((".py", ".pyc")):
            bad.append(path)
        elif path.startswith(os.path.realpath(reports) + os.sep) and path != os.path.realpath(report):
            bad.append(path)
        elif path.startswith(os.path.realpath(work) + os.sep):
            bad.append(path)
    assert not bad, f"generate_pdf_report read files other than the report JSON: {sorted(set(bad))}"


# ---------------------------------------------------------------------------
# M4: the prompt access_insight (CR-18 K6 replaced remediation_plan)
# ---------------------------------------------------------------------------


def _prompt(args: dict):
    async def go(c):
        names = [p.name for p in await c.list_prompts()]
        # The prompt must exist. Thus an "Unknown prompt" error never counts
        # as the expected error.
        assert _PROMPT in names, f"the server has no prompt {_PROMPT}: {names}"
        return await c.get_prompt(_PROMPT, args)

    return _mcp(go)


def _prompt_text(result) -> str:
    parts = []
    for message in result.messages:
        content = message.content
        items = content if isinstance(content, list) else [content]
        for item in items:
            parts.append(getattr(item, "text", "") or "")
    return "\n".join(parts)


def test_m4_prompt_arguments(iso) -> None:
    async def go(c):
        return {p.name: p for p in await c.list_prompts()}

    prompts = _mcp(go)
    assert _PROMPT in prompts, f"prompts: {sorted(prompts)}"
    args = {a.name: a for a in prompts[_PROMPT].arguments or []}
    assert set(args) == {"report_id", "principal_id"}, sorted(args)
    assert args["report_id"].required is True
    assert not args["principal_id"].required


def test_m4_prompt_all_principals(iso) -> None:
    path, report = _report(iso)
    before = js.snapshot(iso.reports)
    with js.FakeModel() as fake:
        iso.use_model(fake)
        result = _prompt({"report_id": path.stem})
        assert fake.requests == [], "the prompt called the model"
    assert js.snapshot(iso.reports) == before, "the prompt wrote or changed a file"
    text = _prompt_text(result)
    assert INSIGHT_PROMPT in text, "the prompt text does not hold INSIGHT_PROMPT verbatim"
    found = js.parse_json_objects(text)
    engine = importlib.import_module("arri.engine")
    names = js.sub_names(report)
    for p in js.shown(report):  # CR-22 S7
        payload = engine.build_principal_payload(p, names)
        assert payload == js.expected_payload(p, names)
        assert payload in found, f"the prompt does not hold the payload JSON of {p['name']}"


def test_m4_prompt_one_principal(iso) -> None:
    path, report = _report(iso)
    text = _prompt_text(_prompt({"report_id": path.stem, "principal_id": js.DEMO_CI_ID}))
    assert INSIGHT_PROMPT in text
    found = js.parse_json_objects(text)
    names = js.sub_names(report)
    for p in report["principals"]:
        payload = js.expected_payload(p, names)
        if p["id"] == js.DEMO_CI_ID:
            assert payload in found, "the prompt does not hold the chosen principal's payload"
        else:
            assert payload not in found, f"the prompt holds the payload of {p['name']}"
            assert p["id"] not in text, f"the prompt names the principal {p['name']}"
    assert js.snapshot(iso.reports) == {path.name: path.read_bytes()}


@pytest.mark.parametrize(
    "args",
    [
        {"report_id": "rbac_risk_20000101_000000"},
        {"report_id": "../secret"},
        {"report_id": "PLACED", "principal_id": _UNKNOWN_ID},
    ],
)
def test_m4_prompt_errors(iso, args) -> None:
    path, _ = _report(iso)
    args = {k: (path.stem if v == "PLACED" else v) for k, v in args.items()}
    with pytest.raises(Exception) as info:
        _prompt(args)
    assert not isinstance(info.value, AssertionError), str(info.value)


# ---------------------------------------------------------------------------
# T: the whole pipeline stays local
# ---------------------------------------------------------------------------


def test_t_pipeline_writes_only_reports_dir(iso) -> None:
    with js.FakeModel() as fake:
        iso.use_model(fake)
        analyzed = call_ok(_ANALYZE, {"top_n": 2})
        rid = analyzed["report_id"]
        call_ok(_ENRICH, {"report_id": rid})
        call_ok(_ENRICH, {"report_id": rid, "dry_run": False})
        call_ok(_EXPORT, {"report_id": rid})
        _prompt({"report_id": rid})
        assert len(fake.requests) == 2
    files = sorted(js.snapshot(iso.reports))
    assert files == sorted([f"{rid}.json", f"{rid}.pdf"]) or (
        f"{rid}.json" in files and all(f.startswith(rid) for f in files)
    ), f"files in ARRI_REPORTS_DIR: {files}"
