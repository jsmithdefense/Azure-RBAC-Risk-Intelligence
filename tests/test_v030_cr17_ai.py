"""
Judge tests for v0.3.0, CR-17 section E (the AI step and its prompts).

No test calls a model. The report comes from the demo (the public demo
path).

How the judge reads the contract (judge choices, for the builder):
- E1: engine.build_principal_payload(report_principal, names) gives the
  principal keys rank, access_tier, breadth, spread, access_summary,
  capabilities and resolution, and no severity or score key. Each
  assignment of the payload has the R4 facts. The payload can keep its old
  names for two of them: "role_name" for role and "classification_bucket"
  for classification.
- E1: SYSTEM_PROMPT and INSIGHT_PROMPT do not have the word "severity" or
  "score". The AI priority and effort fields of SYSTEM_PROMPT stay (X4
  exception).
- E1: the MCP remediation_plan prompt has the payload of each principal.
  Its text has no "severity" and no "cumulative_score".
- E2: enrichment_plan gives the same keys as before.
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

from arri import engine  # noqa: E402

E1_PRINCIPAL_KEYS = ("rank", "access_tier", "breadth", "spread", "access_summary", "capabilities", "resolution")
R4_KEYS = (
    "assignment_id",
    "role",
    "classification",
    "access_tier",
    "triggering_action",
    "basis",
    "source",
    "scope",
    "scope_type",
    "subscription_id",
    "direct_user",
)
ALIASES = {"role": ("role", "role_name"), "classification": ("classification", "classification_bucket")}


@pytest.fixture
def demo(monkeypatch, tmp_path):
    return js.run_demo_analysis(monkeypatch, tmp_path)


def _keys(value) -> set[str]:
    out: set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            out.add(str(k))
            out |= _keys(v)
    elif isinstance(value, list):
        for v in value:
            out |= _keys(v)
    return out


def test_e1_payload_has_the_access_facts(demo) -> None:
    names = engine.subscription_names(demo.report)
    for p in demo.report["principals"]:
        payload = engine.build_principal_payload(p, names)
        for key in E1_PRINCIPAL_KEYS:
            assert key in payload, f"E1: the payload of {p['name']!r} has no {key}"
            assert payload[key] == p[key], f"E1: payload {key} {payload[key]!r} is not the report value {p[key]!r}"
        bad = {k for k in _keys(payload) if re.search(r"severity|score", k, re.I)}
        assert not bad, f"E1: the payload has the keys {sorted(bad)}"
        assert len(payload["assignments"]) == len(p["assignments"])
        for item, source in zip(payload["assignments"], p["assignments"]):
            for key in R4_KEYS:
                names_ok = ALIASES.get(key, (key,))
                assert any(n in item for n in names_ok), f"E1: a payload assignment has no {key}: {sorted(item)}"
            assert item.get("assignment_id") == source["assignment_id"]
            assert item.get("direct_user") is source["direct_user"]


@pytest.mark.parametrize("name", ["SYSTEM_PROMPT", "INSIGHT_PROMPT"])
def test_e1_prompts_do_not_ask_for_a_severity(name) -> None:
    text = getattr(engine, name)
    assert not re.search(r"severity|score", text, re.I), f"E1: {name} names a severity or a score"


def test_e1_system_prompt_keeps_the_priority_and_effort_fields() -> None:
    assert '"priority"' in engine.SYSTEM_PROMPT and '"effort"' in engine.SYSTEM_PROMPT


def test_e1_remediation_plan_prompt(demo) -> None:
    from fastmcp import Client

    from arri import mcp_server

    report_id = demo.report["metadata"]["report_id"]

    async def go():
        async with Client(mcp_server.mcp) as client:
            return await client.get_prompt("remediation_plan", {"report_id": report_id})

    result = asyncio.run(go())
    text = "\n".join(getattr(m.content, "text", "") for m in result.messages)
    assert not re.search(r"severity|cumulative_score|\"score\"", text, re.I), "E1: the remediation_plan prompt has a severity or a score"
    for p in demo.report["principals"]:
        assert json.dumps(p["access_summary"]) in text or p["access_summary"] in text, f"E1: the prompt has not the access of {p['name']!r}"
    assert '"rank"' in text and '"access_tier"' in text and '"resolution"' in text


def test_e2_enrichment_plan_shape(demo) -> None:
    from arri.llm_client import LLMConfig

    cfg = LLMConfig(base_url="http://127.0.0.1:9/v1", model="judge-model")
    ids = [p["id"] for p in demo.report["principals"][:2]]
    for mode in ("full", "insight"):
        plan = engine.enrichment_plan(demo.report, ids, cfg, mode=mode)
        assert set(plan) == {"endpoint", "model", "is_local", "data_leaves_machine", "principals", "estimated_cost_usd"}, sorted(plan)
        assert [p["id"] for p in plan["principals"]] == ids
        for item in plan["principals"]:
            assert set(item) == {"id", "name", "input_tokens", "output_tokens"}, sorted(item)
            assert isinstance(item["input_tokens"], int) and item["input_tokens"] > 0
