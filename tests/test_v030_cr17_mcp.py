"""
Judge tests for v0.3.0, CR-17 section M (the MCP server) and the MCP part
of R6 and X4.

The tests use the in-process fastmcp Client in demo mode. No test calls
Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- M1: the tool azure_rbac_most_access takes the arguments of the old tool
  (limit, subscription_id) and gives {"principals": [...]} in rank order,
  the same principals as azure_rbac_analyze with the same top_n. Its
  description names the tier, the breadth and the spread.
- M1: azure_rbac_analyze gives "subscriptions" (R2 items), "principals"
  (with the R3 facts in the run_analysis key names) and
  "orphaned_assignments" (O1 items).
- M2: the taxonomy resource has no risk_weight, no ordering and no
  weights_basis. Its JSON lists each bucket name, and the two tiers
  change_access and full_control with their buckets.
- R6: azure_rbac_export_pdf with an old report gives a tool error with the
  R6 text.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import re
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

BAD_WORDS = re.compile(r"severity|riskiest|risk score|cumulative score|cumulative_score|risk weight|risk_weight", re.I)
R2_KEYS = {"id", "name", "assignment_count", "principal_count", "change_access_principals", "full_control_principals", "owner_count", "owner_flags", "direct_user_assignments"}
R3_FACTS = {"rank", "principal_id", "display_name", "principal_type", "resolution", "group_member_count", "access_tier", "breadth", "spread", "assignment_count", "access_summary", "capabilities", "assignments"}
O1_KEYS = {"assignment_id", "principal_id", "principal_type", "role", "role_definition_id", "scope", "scope_type", "subscription_id"}


@pytest.fixture
def demo_env(monkeypatch, tmp_path):
    reports = js.clean_env(monkeypatch, tmp_path)
    monkeypatch.setenv("ARRI_DEMO", "1")
    js.block_network(monkeypatch)
    return reports


def _server():
    from arri import mcp_server

    return mcp_server.mcp


def _run(coro_fn):
    from fastmcp import Client

    async def go():
        async with Client(_server()) as client:
            return await coro_fn(client)

    return asyncio.run(go())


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


# ===========================================================================
# M1. The tools
# ===========================================================================


def test_m1_tool_is_renamed(demo_env) -> None:
    tools = _run(lambda c: c.list_tools())
    names = {t.name for t in tools}
    assert "azure_rbac_most_access" in names, f"M1: no azure_rbac_most_access: {sorted(names)}"
    assert "azure_rbac_get_high_risk" not in names, "M1: azure_rbac_get_high_risk is still there"


def test_m1_descriptions_name_the_basis(demo_env) -> None:
    tools = {t.name: t for t in _run(lambda c: c.list_tools())}
    desc = " ".join(tools["azure_rbac_most_access"].description.split())
    for word in ("tier", "breadth", "spread"):
        assert word in desc.lower(), f"M1: the most_access description does not name the {word}: {desc!r}"
    for t in tools.values():
        text = (t.description or "") + json.dumps(t.inputSchema)
        assert not BAD_WORDS.search(text), f"M1/X4: the tool {t.name} names a severity or a score: {BAD_WORDS.search(text).group(0)!r}"


def test_m1_instructions_drop_the_severity_text() -> None:
    text = _server().instructions or ""
    assert not BAD_WORDS.search(text), f"M1: the server instructions have {BAD_WORDS.search(text).group(0)!r}"
    assert "azure_rbac_most_access" in text or "azure_rbac_get_high_risk" not in text


def test_m1_analyze_gives_the_new_data(demo_env) -> None:
    res = _run(lambda c: c.call_tool("azure_rbac_analyze", {"top_n": 100}, raise_on_error=False))
    assert not res.is_error, _text(res)
    data = _payload(res)
    assert "subscription_risk_ranking" not in data, "M1/R2: subscription_risk_ranking is still there"
    for s in data["subscriptions"]:
        assert not (R2_KEYS - set(s)), f"M1/R2: a subscription has not {sorted(R2_KEYS - set(s))}"
    for p in data["principals"]:
        assert not (R3_FACTS - set(p)), f"M1/R3: a principal has not {sorted(R3_FACTS - set(p))}"
        assert not {"severity", "cumulative_score", "riskiest_role"} & set(p)
    orphans = data.get("orphaned_assignments")
    assert isinstance(orphans, list) and orphans, "M1/O1: no orphaned_assignments (D1: the demo has one orphan)"
    for o in orphans:
        assert not (O1_KEYS - set(o)), f"M1/O1: an orphan has not {sorted(O1_KEYS - set(o))}"
    assert not BAD_WORDS.search(json.dumps(data)), "M1/X4: the analyze result has a severity or a score"


def test_m1_most_access_agrees_with_analyze(demo_env) -> None:
    async def both(c):
        a = await c.call_tool("azure_rbac_analyze", {"top_n": 5}, raise_on_error=False)
        b = await c.call_tool("azure_rbac_most_access", {"limit": 5}, raise_on_error=False)
        return a, b

    a, b = _run(both)
    assert not b.is_error, _text(b)
    pa, pb = _payload(a)["principals"], _payload(b)["principals"]
    assert [(p["principal_id"], p["rank"]) for p in pb] == [(p["principal_id"], p["rank"]) for p in pa], "M1: the two tools disagree"
    assert [p["rank"] for p in pb] == sorted(p["rank"] for p in pb)


# ===========================================================================
# M2. The taxonomy resource
# ===========================================================================


def test_m2_taxonomy_has_no_weights_and_lists_the_tiers(demo_env) -> None:
    from arri.risk_model import CAPABILITY_BUCKETS

    async def read(c):
        resources = await c.list_resources()
        content = await c.read_resource("azure-rbac://taxonomy")
        return resources, content

    resources, content = _run(read)
    text = " ".join(getattr(c, "text", "") or "" for c in content)
    data = json.loads(text)
    keys = json.dumps(data)
    for word in ("risk_weight", '"ordering"', "weights_basis"):
        assert word not in keys, f"M2: the taxonomy still has {word}"
    for bucket in CAPABILITY_BUCKETS:
        assert f'"{bucket}"' in keys, f"M2: the taxonomy does not list {bucket}"
    for tier in ("change_access", "full_control"):
        assert f'"{tier}"' in keys, f"M2: the taxonomy does not list the tier {tier}"
    (res,) = [r for r in resources if str(r.uri) == "azure-rbac://taxonomy"]
    assert not re.search(r"weight|severe|severity", res.description or "", re.I), f"M2: the description is {res.description!r}"


# ===========================================================================
# R6. The MCP export of an older report
# ===========================================================================


def test_r6_mcp_export_refuses_an_old_report(demo_env) -> None:
    demo_env.mkdir(parents=True, exist_ok=True)
    (demo_env / "rbac_risk_20261201_100000.json").write_text(json.dumps(js.old_report(js.pid("01"))), encoding="utf-8")
    res = _run(lambda c: c.call_tool("azure_rbac_export_pdf", {"report_id": "rbac_risk_20261201_100000"}, raise_on_error=False))
    assert res.is_error, "R6: the MCP export made a PDF from an old report"
    assert js.OLD_REPORT_TEXT in _text(res), f"R6: the error is {_text(res)!r}"
    assert not (demo_env / "rbac_risk_20261201_100000.pdf").exists()
