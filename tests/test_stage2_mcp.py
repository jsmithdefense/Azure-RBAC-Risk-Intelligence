"""
Stage 2 judge tests for contract S4 (MCP in demo mode) and for the fixture
content in contract S2.

These tests do not call Azure and do not use the network.

The tests start one child Python process with ARRI_DEMO=1 and the judge guard
(tests/fixtures/stage2/sitecustomize.py). The child imports arri.mcp_server,
connects the in-process FastMCP Client to the server object, lists the tools
and the resources, and calls each tool. It prints the results as JSON. The
child process keeps the environment of each run clean, also when pytest runs
other test files in the same process.

Start the tests from the root of the repository, after an editable install:

    .venv/bin/pip install -e .
    .venv/bin/python -m tests.test_stage2_mcp

pytest also finds these tests.

How the judge reads the contract:
- S4 "ranked first or tied first by cumulative score with any other Critical
  principal": demo-owner is Critical, and no returned principal has a higher
  cumulative_score than demo-owner.
- S2 "demo-group (Group): any write role": the classification of at least one
  assignment is not read_only, data_read or custom_or_unknown.
- S2 "demo-stacker: 3 or more lower-severity assignments on both
  subscriptions": 3 or more assignments, on both subscriptions, and no single
  assignment has severity Critical.
- The fixture content is read through the azure_rbac_analyze tool output
  (display_name, principal_type, principal_id, assignments). The fixture file
  format is the builder's choice, so the test does not parse the files.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_GUARD_DIR = _ROOT / "tests" / "fixtures" / "stage2"

_PLACEHOLDER = re.compile(r"^00000000-0000-0000-0000-0000000000[0-9a-fA-F]{2}$")
_TOOLS = {"azure_rbac_analyze", "azure_rbac_get_high_risk", "azure_rbac_explain_role"}
_RESOURCE = "azure-rbac://taxonomy"
_NOT_WRITE = {"read_only", "data_read", "custom_or_unknown"}
_MARK = "JUDGE_JSON:"

_CHILD = r'''
import asyncio, json, sys

def norm(ann):
    if ann is None:
        return None
    if hasattr(ann, "model_dump"):
        raw = ann.model_dump()
    elif isinstance(ann, dict):
        raw = dict(ann)
    else:
        raw = dict(vars(ann))
    return {k.replace("_", "").lower(): v for k, v in raw.items()}

def payload(res):
    data = getattr(res, "structured_content", None)
    if isinstance(data, dict):
        return data
    for item in getattr(res, "content", None) or []:
        text = getattr(item, "text", None)
        if text:
            return json.loads(text)
    return None

async def call(client, name, args):
    try:
        res = await client.call_tool(name, args)
        return {"ok": True, "data": payload(res)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

async def go():
    import arri.mcp_server as server_module
    from fastmcp import Client, FastMCP
    servers = [v for v in vars(server_module).values() if isinstance(v, FastMCP)]
    out = {"server_names": [s.name for s in servers]}
    server = servers[0]
    async with Client(server) as client:
        tools = await client.list_tools()
        out["tools"] = {t.name: norm(t.annotations) for t in tools}
        resources = await client.list_resources()
        out["resources"] = [str(r.uri) for r in resources]
        try:
            contents = await client.read_resource("azure-rbac://taxonomy")
            out["taxonomy"] = json.loads(contents[0].text)
        except Exception as exc:
            out["taxonomy_error"] = f"{type(exc).__name__}: {exc}"
        out["analyze"] = await call(client, "azure_rbac_analyze", {"top_n": 100, "resolve_names": True})
        out["high_risk"] = await call(client, "azure_rbac_get_high_risk", {"limit": 100})
        out["high_risk_default"] = await call(client, "azure_rbac_get_high_risk", {})
        out["explain_owner"] = await call(client, "azure_rbac_explain_role", {"role_name": "Owner"})
        out["explain_reader"] = await call(client, "azure_rbac_explain_role", {"role_name": "Reader"})
    print("JUDGE_JSON:" + json.dumps(out, default=str))

asyncio.run(go())
'''


@lru_cache(maxsize=1)
def _child() -> tuple[dict, list[dict]]:
    """Run the child once. Return its JSON and the guard events."""
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "guard.log"
        home = Path(tmp) / "home"
        home.mkdir()
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("AZURE_", "LLM_", "ARRI_", "PYTHON", "MSI_", "IDENTITY_"))
        }
        env.update(
            {
                "ARRI_DEMO": "1",
                "PYTHONPATH": str(_GUARD_DIR),
                "PYTHONDONTWRITEBYTECODE": "1",
                "ARRI_TEST_GUARD": "1",
                "ARRI_TEST_GUARD_LOG": str(log),
                "HOME": str(home),
                # T1: a temporary state folder, never the real ~/.arri.
                "ARRI_STATE_DIR": str(Path(tmp) / "state"),
                "NO_COLOR": "1",
            }
        )
        result = subprocess.run(
            [sys.executable, "-c", _CHILD],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        events = []
        if log.exists():
            events = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l]
    lines = [l for l in result.stdout.splitlines() if l.startswith(_MARK)]
    assert result.returncode == 0 and lines, (
        f"the MCP child failed: rc={result.returncode}\n{result.stderr[-3000:]}"
    )
    return json.loads(lines[-1][len(_MARK):]), events


def _ok(key: str):
    data = _child()[0][key]
    assert data["ok"], f"{key} raised: {data.get('error')}"
    return data["data"]


def _by_name(principals: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for p in principals:
        out.setdefault(p.get("display_name"), p)
    return out


# ---------------------------------------------------------------------------
# S4: server, tools, resource
# ---------------------------------------------------------------------------


def test_server_name_is_arri() -> None:
    names = _child()[0]["server_names"]
    assert names == ["arri"], f"FastMCP server names in arri.mcp_server: {names}"


def test_tool_names_and_resource() -> None:
    data = _child()[0]
    # Lead ruling 2026-12-14 (stage 3a, U): the 3 stage 2 tools must be
    # present. Stage 3a adds more tools, so they are not the only tools.
    assert _TOOLS <= set(data["tools"]), f"tools: {sorted(data['tools'])}"
    assert _RESOURCE in data["resources"], f"resources: {data['resources']}"
    assert "taxonomy" in data, f"taxonomy resource failed: {data.get('taxonomy_error')}"


# Lead ruling 2026-12-14 (stage 3a, U): readOnlyHint=True only for these two
# tools. The sponsor approved readOnlyHint=False on azure_rbac_analyze.
_READ_ONLY_TOOLS = {"azure_rbac_get_high_risk", "azure_rbac_explain_role"}


def test_tool_annotations() -> None:
    tools = _child()[0]["tools"]
    # The checks apply to the 3 stage 2 tools. The stage 3a tests check the
    # annotations of the new tools.
    for name, ann in ((n, a) for n, a in tools.items() if n in _TOOLS):
        assert ann, f"{name} declares no annotations"
        if name in _READ_ONLY_TOOLS:
            assert ann.get("readonlyhint") is True, f"{name} readOnlyHint: {ann.get('readonlyhint')}"
        assert ann.get("destructivehint") is False, (
            f"{name} destructiveHint: {ann.get('destructivehint')}"
        )
        assert ann.get("openworldhint") is True, f"{name} openWorldHint: {ann.get('openworldhint')}"


def test_demo_tools_build_no_credential_and_use_no_network() -> None:
    events = _child()[1]
    cred = [e for e in events if e["kind"] == "credential"]
    assert not cred, f"a tool built an azure.identity credential: {cred[:5]}"
    net = [e for e in events if e["kind"] in ("connect", "getaddrinfo")]
    assert not net, f"a tool used the network: {net[:5]}"


def test_get_high_risk_ranks_demo_owner_first() -> None:
    principals = _ok("high_risk")["principals"]
    owner = _by_name(principals).get("demo-owner")
    assert owner, f"demo-owner not returned: {[p.get('display_name') for p in principals]}"
    assert owner.get("severity") == "Critical", f"demo-owner severity: {owner.get('severity')}"
    top = max(p["cumulative_score"] for p in principals)
    assert owner["cumulative_score"] == top, (
        f"demo-owner score {owner['cumulative_score']} is below the top score {top}"
    )


def test_get_high_risk_default_limit_includes_demo_owner() -> None:
    principals = _ok("high_risk_default")["principals"]
    names = [p.get("display_name") for p in principals]
    assert "demo-owner" in names, f"default get_high_risk names: {names}"


def test_explain_role_works_in_demo() -> None:
    owner = _ok("explain_owner")
    assert owner.get("role_name") == "Owner", owner
    assert owner.get("classification") == "privilege_escalation", owner.get("classification")
    reader = _ok("explain_reader")
    assert reader.get("role_name") == "Reader", reader
    assert reader.get("classification") == "read_only", reader.get("classification")


# ---------------------------------------------------------------------------
# S2: fixture content, read through the analyze tool
# ---------------------------------------------------------------------------


def _subs() -> dict[str, str]:
    subs = _ok("analyze")["subscriptions"]
    return {s["name"]: s["id"] for s in subs}


def test_demo_has_two_named_subscriptions() -> None:
    subs = _subs()
    assert set(subs) == {"demo-sub-prod", "demo-sub-dev"}, f"subscriptions: {subs}"
    for name, sub_id in subs.items():
        assert _PLACEHOLDER.match(sub_id), f"{name} id is not a placeholder: {sub_id}"


def test_all_principal_and_subscription_ids_are_placeholders() -> None:
    sub_ids = set(_subs().values())
    for p in _ok("analyze")["principals"]:
        assert _PLACEHOLDER.match(p["principal_id"]), (
            f"{p.get('display_name')} id is not a placeholder: {p['principal_id']}"
        )
        for a in p["assignments"]:
            assert a["subscription_id"] in sub_ids, (
                f"{p.get('display_name')} assignment on unknown subscription {a['subscription_id']}"
            )


def _principal(name: str, ptype: str) -> dict:
    principals = _by_name(_ok("analyze")["principals"])
    p = principals.get(name)
    assert p, f"{name} not in demo principals: {sorted(n for n in principals if n)}"
    assert p["principal_type"] == ptype, f"{name} type: {p['principal_type']} (expected {ptype})"
    return p


def _roles(p: dict) -> list[str]:
    return [a["role_name"] for a in p["assignments"]]


def test_demo_owner() -> None:
    p = _principal("demo-owner", "User")
    prod = _subs()["demo-sub-prod"]
    hits = [
        a for a in p["assignments"]
        if a["role_name"] == "Owner" and a["scope_type"] == "subscription"
        and a["subscription_id"] == prod
    ]
    assert hits, f"demo-owner has no Owner at subscription scope on demo-sub-prod: {p['assignments']}"


def test_demo_contributor() -> None:
    p = _principal("demo-contributor", "User")
    hits = [
        a for a in p["assignments"]
        if a["role_name"] == "Contributor" and a["scope_type"] == "subscription"
    ]
    assert hits, f"demo-contributor has no Contributor at subscription scope: {_roles(p)}"


def test_demo_secrets_app() -> None:
    p = _principal("demo-secrets-app", "ServicePrincipal")
    assert "Key Vault Secrets User" in _roles(p), _roles(p)


def test_demo_identity() -> None:
    p = _principal("demo-identity", "ManagedIdentity")
    assert "Storage Blob Data Contributor" in _roles(p), _roles(p)


def test_demo_reader() -> None:
    p = _principal("demo-reader", "User")
    assert "Reader" in _roles(p), _roles(p)


def test_demo_group() -> None:
    p = _principal("demo-group", "Group")
    write = [a for a in p["assignments"] if a["classification"] not in _NOT_WRITE]
    assert write, f"demo-group has no write role: {[(a['role_name'], a['classification']) for a in p['assignments']]}"


def test_demo_stacker() -> None:
    p = _principal("demo-stacker", "User")
    assert len(p["assignments"]) >= 3, f"demo-stacker has {len(p['assignments'])} assignments"
    on = {a["subscription_id"] for a in p["assignments"]}
    assert on == set(_subs().values()), "demo-stacker is not on both subscriptions"
    critical = [a["role_name"] for a in p["assignments"] if a["severity"] == "Critical"]
    assert not critical, f"demo-stacker has Critical single assignments: {critical}"


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 MCP assertions passed")
