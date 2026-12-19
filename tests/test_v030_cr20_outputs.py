"""
Judge tests for v0.3.0, CR-20: what ARRI shows about conditions (N5, N12 to
N16), the rule of the AI prompt (N17, Q1), the packaged data (N18), the demo
(N19) and the README (N20).

The parser and the tier are in tests/test_v030_cr20_conditions.py.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- N5, GUI: results()["summary"]["condition_note"] holds the notice or null.
  The page shows it in the Insight step.
- N5, MCP: azure_rbac_most_access gives the notice too. The key is not pinned.
- N12: an Azure condition text can hold a name or an ID. Thus the judge puts a
  marker in the conditions and looks for it in each output.
- N14, PDF and GUI detail table: the condition text comes next to the tier
  label of the same assignment.
- N14, CLI: the text is the next line after the line of the assignment.
- A report of an earlier v0.3.0 build has no condition keys and has report
  format 2. The PDF and the AI payload must still accept it.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cs = _load("_arri_judge_cr20_support", _TESTS / "fixtures" / "cr20" / "judge_support.py")
cr16 = _load("_arri_judge_cr16_page", _TESTS / "test_v020_cr16.py")
gui = _load("_arri_judge_cr17_gui_base", _TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

js, pid, gid = cs.js, cs.pid, cs.gid
S1, S2 = cs.S1, cs.S2
USER, BLOB = cs.SECRETS_USER, cs.BLOB_READER
_RA_WRITE = "Microsoft.Authorization/roleAssignments/write"

# ---------------------------------------------------------------------------
# One tenant with each kind of condition. Each condition holds a marker.
# ---------------------------------------------------------------------------

P_LIST, P_DENY, P_GROUP, P_OWNER, P_WRITER, P_PLAIN, P_BLOCK = (pid(n) for n in ("31", "32", "33", "34", "35", "36", "37"))
_MARK = f"{cs.REQ_TYPE} StringEqualsIgnoreCase 'judge-raw-marker'"
_LIST = cs.clause(cs.WRITE, f"{cs.req(USER, BLOB)} AND {_MARK}")
_OPEN = cs.clause(cs.WRITE, f"{cs.req(USER)} OR {_MARK}")
_BLOCK_ROLE = pid("c0")
# The order: the principal, the role, the tier, the N12 value.
WANT = {
    P_LIST: ("change access, limited by a condition", cs.limited(["assignment"], [USER, BLOB])),
    P_DENY: ("change access", cs.not_evaluated("assignment")),
    P_GROUP: ("change access, limited by a condition", cs.limited(["assignment"], [USER, BLOB])),
    P_OWNER: ("change access", cs.not_evaluated("assignment")),
    P_WRITER: ("other", cs.not_evaluated("assignment")),
    P_PLAIN: ("change access", None),
    P_BLOCK: ("change access, limited by a condition", cs.limited(["role_definition"], [USER, BLOB])),
}


def _tenant(**kwargs) -> cs.CondTenant:
    block = {"actions": [_RA_WRITE], "condition": _LIST, "conditionVersion": "2.0"}
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], {_BLOCK_ROLE: cs.custom("judge-block-role", block)}, **kwargs)
    sub = js.sub_scope(S1)
    t.add(P_LIST, "User", cs.RBAC_ADMIN, sub, condition=_LIST)
    t.add(P_DENY, "User", cs.RBAC_ADMIN, sub, condition=_OPEN)
    t.add(P_GROUP, "Group", cs.RBAC_ADMIN, js.sub_scope(S1, "rg-a"), condition=_LIST)
    t.add(P_GROUP, "Group", cs.RBAC_ADMIN, js.sub_scope(S1, "rg-b"), condition=_LIST)
    t.add(P_OWNER, "User", cs.OWNER, sub, condition=_LIST)
    t.add(P_WRITER, "User", cs.BLOB_WRITER, sub, condition=_OPEN)
    t.add(P_PLAIN, "User", cs.UAA, sub)
    t.add(P_BLOCK, "User", "judge-block-role", sub, role_guid=_BLOCK_ROLE)
    return t


def _graph(tenant) -> js.FakeGraph:
    return cs.graph_for(tenant).group(P_GROUP, "judge-33", 4)


def _no_raw_text(text: str, label: str) -> None:
    for part in cs.RAW_PARTS:
        assert part.lower() not in text.lower(), f"N12: {label} holds the raw condition text ({part})"


@pytest.fixture
def run(monkeypatch, tmp_path):
    t = _tenant()
    return js.run_fake(monkeypatch, tmp_path, t, _graph(t))


# ===========================================================================
# N12. The data
# ===========================================================================


def test_n12_result_and_report(run) -> None:
    for who, (_, want) in WANT.items():
        for source, principal in (("result", run.principal(who)), ("report", run.rp(who))):
            for a in principal["assignments"]:
                assert "condition" in a, f"N12: no key condition in the {source}"
                assert a["condition"] == want, f"N12: {source}: {who}: {a['condition']}"
    _no_raw_text(json.dumps(run.result), "the result of run_analysis")
    _no_raw_text(run.report_path.read_text(encoding="utf-8"), "the report file")


def test_n12_role_names_are_sorted_and_single(monkeypatch, tmp_path) -> None:
    names = [cs.READER, BLOB, USER, cs.KV_ADMIN]
    t = cs.CondTenant([(S1, "judge-sub-one")])
    text = f"{cs.clause(cs.WRITE, cs.req(*names))} AND {cs.clause(cs.WRITE, cs.req(USER, cs.READER))}"
    t.add(P_LIST, "User", cs.RBAC_ADMIN, js.sub_scope(S1), condition=text)
    a = cs.first_assignment(cs.scan(monkeypatch, tmp_path, t), P_LIST)
    assert a["condition"]["assignable_roles"] == sorted(names), a["condition"]
    assert a["condition"]["text"] == cs.limited_text(names), a["condition"]


def test_n12_ai_payload(run) -> None:
    from arri import engine

    subs = engine.subscription_names(run.report)
    for who, (_, want) in WANT.items():
        payload = engine.build_principal_payload(run.rp(who), subs)
        assert [a["condition"] for a in payload["assignments"]] == [want] * len(payload["assignments"]), payload
        assert payload["access_tier"] == run.rp(who)["access_tier"]
        _no_raw_text(json.dumps(payload), "the AI payload")


def test_n12_ai_step_of_the_cli(monkeypatch, tmp_path, capsys) -> None:
    t, model = _tenant(), js.FakeModelCalls()
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, _graph(t), model=model)
    assert len(model.payloads) == len(WANT), f"judge: {len(model.payloads)} model calls\n{out.err}"
    got = {p["principal_id"]: p["assignments"][0]["condition"] for p in map(json.loads, model.payloads)}
    assert got == {who: want for who, (_, want) in WANT.items()}, got
    _no_raw_text(" ".join(model.payloads), "the AI payload")
    _no_raw_text(out.out + out.err, "the CLI")


def test_n12_old_report_without_the_new_keys(monkeypatch, run) -> None:
    from arri import engine

    report = copy.deepcopy(run.report)
    report["metadata"].pop("condition_note", None)
    for item in [a for p in report["principals"] for a in p["assignments"]] + report["role_classifications"]:
        item.pop("condition", None)
    run.report_path.write_text(json.dumps(report), encoding="utf-8")
    texts = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert cs.NOTE not in texts and "judge-31" in texts
    payload = engine.build_principal_payload(report["principals"][0], {})
    assert payload["assignments"][0]["condition"] is None, payload


# ===========================================================================
# N13. The roles
# ===========================================================================


def _roles(run) -> list[tuple[str, dict]]:
    out = []
    for source, data, name in (("result", run.result, "role_name"), ("report", run.report, "role")):
        out.append((source, {r[name]: (r["access_tier"], r["condition"]) for r in data["role_classifications"]}))
    return out


def test_n13_role_classifications_use_the_definition_only(run) -> None:
    for source, roles in _roles(run):
        assert roles == {
            cs.RBAC_ADMIN: ("change_access", None),
            cs.OWNER: ("change_access", None),
            cs.UAA: ("change_access", None),
            cs.BLOB_WRITER: ("other", None),
            "judge-block-role": (cs.LIMITED, WANT[P_BLOCK][1]),
        }, f"N13: {source}: {roles}"


def test_n13_explain_role(monkeypatch) -> None:
    t = _tenant()
    want = {
        cs.KV_ADMIN: (cs.LIMITED, "limited"),
        "judge-block-role": (cs.LIMITED, "limited"),
        cs.RBAC_ADMIN: ("change_access", None),
        cs.CONTRIBUTOR: ("full_control", None),
        cs.READER: ("read_only", None),  # CR-22 R3
    }
    for role, (tier, status) in want.items():
        out = cs.explain(monkeypatch, t, role.lower())
        assert out["access_tier"] == tier, f"N13: {role}: {out}"
        assert "condition" in out and (out["condition"] or {}).get("status") == status, f"N13: {role}: {out}"
        _no_raw_text(json.dumps(out), "the result of explain_role")
    kv = cs.listed_names(cs.LEARN[gid(cs.KV_ADMIN)]["conditions"][0]["condition"])
    assert cs.explain(monkeypatch, t, cs.KV_ADMIN)["condition"] == cs.limited(["role_definition"], kv)


def test_n13_subscriptions_that_differ(monkeypatch, tmp_path) -> None:
    """Two roles with one name and different GUIDs: the higher tier wins."""
    plain, bound = {"actions": [_RA_WRITE]}, {"actions": [_RA_WRITE], "condition": _LIST, "conditionVersion": "2.0"}
    for first, second in ((plain, bound), (bound, plain)):
        roles = {pid("c1"): cs.custom("judge-same-name", first), pid("c2"): cs.custom("judge-same-name", second)}
        t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")], roles)
        t.add(P_LIST, "User", "judge-same-name", js.sub_scope(S1), role_guid=pid("c1"))
        t.add(P_DENY, "User", "judge-same-name", js.sub_scope(S2), role_guid=pid("c2"))
        run = cs.scan(monkeypatch, tmp_path / first.get("conditionVersion", "plain"), t)
        for source, found in _roles(run):
            assert found["judge-same-name"][0] == "change_access", f"N13: {source}: {found}"


def test_n13_cli_role_table_order(monkeypatch, tmp_path, capsys) -> None:
    t = _tenant()
    t.add(P_PLAIN, "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, _graph(t)).out
    rows = out.split("Assigned roles:", 1)[1].split("-" * 90, 1)[1].strip("\n").split("\n\n", 1)[0]
    names = [re.split(r"\s{2,}", line)[0] for line in rows.splitlines()]
    assert names == [cs.OWNER, cs.RBAC_ADMIN, cs.UAA, cs.CONTRIBUTOR, "judge-block-role", cs.BLOB_WRITER], names


# ===========================================================================
# N14, N15. The places and the summary
# ===========================================================================

SUMMARIES = {
    P_LIST: f"{cs.RBAC_ADMIN} at subscription scope, limited by a condition",
    P_DENY: f"{cs.RBAC_ADMIN} at subscription scope",
    P_GROUP: f"{cs.RBAC_ADMIN} at resource group scope on 2 scopes, limited by a condition; group, 4 direct members",
    P_OWNER: "Owner at subscription scope",
    P_WRITER: f"{cs.BLOB_WRITER} at subscription scope",
    P_BLOCK: "judge-block-role at subscription scope, limited by a condition",
}


def test_n15_access_summary(run) -> None:
    for who, text in SUMMARIES.items():
        assert run.principal(who)["access_summary"] == text, f"N15: {run.principal(who)['access_summary']!r}"
        assert run.rp(who)["access_summary"] == text


def test_n15_a_role_that_is_not_limited_has_no_suffix(monkeypatch, tmp_path) -> None:
    """N27: the block with */write keeps the role in change_access."""
    blocks = [{"actions": [_RA_WRITE], "condition": _LIST, "conditionVersion": "2.0"}, {"actions": ["*/write"], "notActions": ["Microsoft.Authorization/*"]}]
    t = cs.CondTenant([(S1, "judge-sub-one")], {_BLOCK_ROLE: cs.custom("judge-wide", *blocks)})
    t.add(P_BLOCK, "User", "judge-wide", js.sub_scope(S1), role_guid=_BLOCK_ROLE)
    p = cs.scan(monkeypatch, tmp_path, t).principal(P_BLOCK)
    assert (p["access_tier"], p["access_summary"]) == ("change_access", "judge-wide at subscription scope"), p


def test_n14_cli_line_below_the_assignment(monkeypatch, tmp_path, capsys) -> None:
    t = _tenant()
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, _graph(t))
    lines = out.out.splitlines()
    for who, (label, want) in WANT.items():
        (start,) = [i for i, line in enumerate(lines) if f"ID = {who} " in line]
        assert "judge-" in lines[start - 1], lines[start - 1]
        if who in SUMMARIES:
            assert lines[start - 1].endswith(f"| {SUMMARIES[who]}"), f"N15: {lines[start - 1]}"
        block = lines[start + 1 :]
        block = block[: block.index("")]
        rows = [i for i, line in enumerate(block) if line.startswith("  - ")]
        assert rows, f"judge: no assignment line of {who}"
        for i in rows:
            assert f"| Tier = {label} |" in block[i], f"N14: {block[i]}"
            following = block[i + 1].strip() if i + 1 < len(block) and not block[i + 1].startswith("  - ") else None
            assert following == (want["text"] if want else None), f"N14: the line below {block[i]!r} is {following!r}"
    _no_raw_text(out.out + out.err, "the CLI")


def _next_to_the_tier(text: str, label: str, condition: str) -> bool:
    return bool(re.search(rf"{re.escape(label)}[\s.;:|,()-]{{0,5}}{re.escape(condition)}", text))


def test_n14_pdf(monkeypatch, run) -> None:
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    for who, (label, want) in WANT.items():
        # The part from the ID of this principal to the next principal.
        part = re.split(r"Rank \d+ \|", text.split(f"ID: {who}", 1)[1])[0].split(js.ORPHAN_HEADING)[0]
        if want is None:
            assert "condition" not in part, f"N14: {part}"
        else:
            assert _next_to_the_tier(part, label, want["text"]), f"N14: the PDF row of {who}: {part}"
    assert SUMMARIES[P_GROUP] in text, "N15: the PDF"
    _no_raw_text(text, "the PDF")


def _page(tmp_path: Path, query: str, row: int) -> dict:
    steps = cr16.TO_STEP5 + [cr16._snap("five"), {"do": "open_row", "index": row}, cr16._settle(300), cr16._snap("detail")]
    out = cr16._run_page(tmp_path, query, steps)
    cr16._no_timeouts(out)
    return out["snaps"]


def test_n14_gui_page(tmp_path) -> None:
    snaps = _page(tmp_path, "?fast=1&limited=1", 1)
    text = cs.one_line(snaps["detail"]["page_text"])
    assert _next_to_the_tier(text, cs.LIMITED_LABEL, cs.limited_text([USER, cs.READER])), f"N14: the page: {text}"
    # CR-22 R2: the second assignment of the fake is Reader.
    assert _next_to_the_tier(text, "read only", cs.NOT_EVALUATED_TEXT), f"N14: the page: {text}"
    assert cs.limited_text([USER, cs.READER]) not in cs.one_line(snaps["five"]["page_text"])


def test_n14_gui_page_without_a_condition(tmp_path) -> None:
    text = cs.one_line(_page(tmp_path, "?fast=1", 0)["detail"]["page_text"])
    for part in ("Limited by a condition", cs.NOT_EVALUATED_TEXT, cs.LIMITED_LABEL, "undefined", "[object"):
        assert part not in text, f"N14: the page shows {part!r}"


def _gui_scan(ctx, tenant):
    from arri import analysis_api, rbac_collector, signin

    subs = tenant.subscription_list()
    ctx.use_subs({"subs": subs})
    cred = js.FakeCredential()
    status = {"signed_in": True, "username": cred.username, "tenant_id": js.TENANT, "signed_in_at": None}
    ctx.mp.setattr(signin, "status", lambda *a, **k: dict(status))
    ctx.mp.setattr(analysis_api, "_credential", lambda *a, **k: cred)
    ctx.mp.setattr(analysis_api, "_client_factory", lambda *a, **k: tenant.client_class())
    ctx.mp.setattr(rbac_collector, "enumerate_subscriptions", lambda *a, **k: [dict(s) for s in subs])
    js.install_graph(ctx.mp, _graph(tenant), block_sockets=False)
    api = ctx.api()
    gui._sub_list(api.list_subscriptions())
    started = api.start_scan([S1, S2])
    assert started.get("ok") is True, f"judge: start_scan gave {started!r}"
    end = gui._wait(api)
    assert end["state"] == "done", f"judge: the scan did not end in done: {end!r}"
    return api


def test_n12_gui_values(ctx) -> None:
    api = _gui_scan(ctx, _tenant())
    result = api.results()
    assert result["summary"]["condition_note"] is None, result["summary"]
    texts = [json.dumps(result)]
    for who, (_, want) in WANT.items():
        detail = api.principal(who)
        texts.append(json.dumps(detail))
        assert [a["condition"] for a in detail["assignments"]] == [want] * len(detail["assignments"]), detail
    _no_raw_text(" ".join(texts), "the GUI")


def test_n12_n14_mcp(monkeypatch, tmp_path) -> None:
    t = _tenant()
    cs.seams(monkeypatch, tmp_path, t, _graph(t))
    for name, args in (("azure_rbac_analyze", {"top_n": 100}), ("azure_rbac_most_access", {"limit": 100})):
        data, texts = cs.mcp_tool(name, **args)
        got = {p["principal_id"]: p["assignments"][0]["condition"] for p in data["principals"]}
        assert got == {who: want for who, (_, want) in WANT.items()}, f"N12: {name}: {got}"
        _no_raw_text(texts + json.dumps(data), name)
    report_id = cs.mcp_tool("azure_rbac_analyze", top_n=100)[0]["report_id"]
    prompt = cs.mcp(lambda c: c.get_prompt("access_insight", {"report_id": report_id}))
    text = " ".join(m.content.text for m in prompt.messages)
    assert cs.limited_text([USER, BLOB]) in text, "N12: the prompt access_insight has no condition text"
    _no_raw_text(text, "the prompt access_insight")
    data, texts = cs.mcp_tool("azure_rbac_explain_role", role_name="judge-block-role")
    assert data["condition"] == WANT[P_BLOCK][1] and data["access_tier"] == cs.LIMITED, data
    _no_raw_text(texts + json.dumps(data), "azure_rbac_explain_role")


def test_n14_mcp_taxonomy() -> None:
    items = cs.mcp(lambda c: c.read_resource("azure-rbac://taxonomy"))
    data = json.loads(items[0].text)
    assert data["tiers"] == [
        {"name": "change_access", "label": "change access", "bucket": "privilege_escalation"},
        {"name": "full_control", "label": "full control", "bucket": "resource_control_broad"},
        {"name": cs.LIMITED, "label": cs.LIMITED_LABEL, "bucket": None},
        {"name": "other", "label": "other", "bucket": None},
        {"name": "read_only", "label": "read only", "bucket": None},  # CR-22 R3
    ], data["tiers"]
    assert data["ranking_basis"] == cs.RANKING_TEXT
    assert {c["name"]: c["access_tier"] for c in data["classifications"]}["privilege_escalation"] == "change_access"


# ===========================================================================
# N5. The notice
# ===========================================================================


def test_n5_exact_text() -> None:
    from arri import risk_model

    assert risk_model.CONDITIONS_NOT_READ_TEXT == cs.NOTE


@pytest.mark.parametrize("bad", [(), (S1,), (S2,), (S1, S2)], ids=["none", "first", "second", "both"])
def test_n5_result_report_and_pdf(monkeypatch, tmp_path, bad) -> None:
    t = _tenant(fail={s: "iterate" for s in bad})
    run = js.run_fake(monkeypatch, tmp_path, t, _graph(t))
    want = cs.NOTE if bad else None
    assert run.result["summary"]["condition_note"] == want, run.result["summary"]
    assert run.report["metadata"]["condition_note"] == want, run.report["metadata"]
    for label, text in (
        ("the result", json.dumps(run.result)),
        ("the report", json.dumps(run.report)),
        ("the PDF", js.joined(js.pdf_texts(monkeypatch, run.report_path))),
    ):
        assert text.count(cs.NOTE) == len(bad[:1]), f"N5: {label} shows the notice {text.count(cs.NOTE)} times"


@pytest.mark.parametrize("bad", [(), (S1, S2)], ids=["none", "both"])
def test_n5_cli(monkeypatch, tmp_path, capsys, bad) -> None:
    t = _tenant(fail={s: "call" for s in bad})
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, t, _graph(t))
    assert cs.one_line(out.out + " " + out.err).count(cs.NOTE) == len(bad[:1]), f"N5: the CLI\n{out.out}\n{out.err}"
    assert "judge: the preview read failed" not in out.out + out.err, "N5: the CLI shows the Azure error"


def test_n5_mcp(monkeypatch, tmp_path) -> None:
    t = _tenant(fail={S1: "refused", S2: "construct"})
    cs.seams(monkeypatch, tmp_path, t, _graph(t))
    data, _ = cs.mcp_tool("azure_rbac_analyze", top_n=100)
    assert data["summary"]["condition_note"] == cs.NOTE and json.dumps(data).count(cs.NOTE) == 1, data["summary"]
    data, _ = cs.mcp_tool("azure_rbac_most_access", limit=100)
    assert json.dumps(data).count(cs.NOTE) == 1, "N5: azure_rbac_most_access"


def test_n5_gui(ctx) -> None:
    api = _gui_scan(ctx, _tenant(fail={S2: "call"}))
    result = api.results()
    assert result["summary"]["condition_note"] == cs.NOTE and json.dumps(result).count(cs.NOTE) == 1, result["summary"]


def test_n5_gui_page(tmp_path) -> None:
    for query, count in (("?fast=1&conditions=unread", 1), ("?fast=1", 0)):
        text = cs.one_line(_page(tmp_path, query, 0)["five"]["page_text"])
        assert text.count(cs.NOTE) == count, f"N5: the page shows the notice {text.count(cs.NOTE)} times for {query}"


# ===========================================================================
# N16. The ranking text
# ===========================================================================

# The texts of CR-17 that are not correct now.
WRONG = {
    "each role that assigns roles gives itself Owner": re.compile(r"that can assign roles can (give|assign|grant)\b[^.]{0,60}\bOwner\b", re.I),
    "ARRI does not read conditions": re.compile(r"\b(does|do) not read\b[^.;]{0,90}\bconditions\b", re.I),
    "Microsoft defines both tiers": re.compile(r"\bdefines (both|the two)( named)? tiers\b", re.I),
    "conditions are a later addition": re.compile(r"conditions on assignments \(ABAC\)", re.I),
}


def _wrong(text: str) -> list[str]:
    # A comment or a text in Python can go over more than one line.
    plain = cs.one_line(re.sub(r'(?m)["\']?\s*\n\s*(#|//|\*)?\s*f?["\']?', " ", text))
    return [name for name, pattern in WRONG.items() if pattern.search(plain)]


def test_n16_ranking_text_is_exact(monkeypatch, run) -> None:
    from arri import risk_model

    assert risk_model.RANKING_BASIS_TEXT == cs.RANKING_TEXT
    assert run.report["metadata"]["ranking"]["basis_text"] == cs.RANKING_TEXT
    assert cs.RANKING_TEXT in js.joined(js.pdf_texts(monkeypatch, run.report_path)), "N16: the PDF"


def test_n16_ranking_text_in_the_cli(monkeypatch, tmp_path, capsys) -> None:
    assert cs.RANKING_TEXT in js.run_cli_demo(monkeypatch, tmp_path, capsys).out.splitlines()


def test_n16_bucket_description() -> None:
    from arri import risk_model

    end = "A condition can limit this; see the access tier."
    got = risk_model.CAPABILITY_BUCKETS["privilege_escalation"]
    assert got.endswith(end) and got.count(end) == 1, got
    assert not any(end in v for k, v in risk_model.CAPABILITY_BUCKETS.items() if k != "privilege_escalation")


def test_n16_first_ordering_source_names_the_condition() -> None:
    from arri import risk_model

    claim = risk_model.ORDERING_SOURCES[0]["claim"]
    assert re.search(r"\bcondition\b", claim), f"N16: the first claim does not name a condition: {claim}"
    assert len(risk_model.ORDERING_SOURCES) == 3 and risk_model.ORDERING_SOURCES[0]["url"] == risk_model.TIER_SOURCE


def test_n35_first_ordering_source_separates_microsoft_and_arri() -> None:
    from arri import risk_model

    claim = risk_model.ORDERING_SOURCES[0]["claim"]
    sentences = re.split(r"(?<=[.])\s+", claim)
    assert any("Microsoft" in s and "write" in s and "delete" in s for s in sentences), f"N35: the Microsoft definition: {claim}"
    assert any(
        "ARRI" in s and re.search(r"\bonly\b", s) and "write" in s and "elevateaccess" in s.lower() for s in sentences
    ), f"N35: the claim does not say what ARRI uses: {claim}"


def test_n16_mcp_texts() -> None:
    from arri import mcp_server

    tools = {t.name: cs.one_line(t.description or "") for t in cs.mcp(lambda c: c.list_tools())}
    texts = {"the server text": cs.one_line(mcp_server.mcp.instructions or ""), "most_access": tools["azure_rbac_most_access"]}
    for label, text in texts.items():
        assert re.search(r"change access\b.{0,80}full control\b.{0,160}\bcondition\b.{0,160}\bother\b", text, re.I), (
            f"N16: {label} does not give the four tiers in their order: {text}"
        )
    for label, text in {**texts, **tools}.items():
        assert not _wrong(text), f"N16: {label}: {_wrong(text)}"


def test_n16_no_old_text_stays() -> None:
    files = [_ROOT / "README.md", *(_ROOT / "src" / "arri").rglob("*.py"), *(_ROOT / "src" / "arri" / "gui").rglob("*.js"), *(_ROOT / "src" / "arri" / "gui").rglob("*.html")]
    bad = {p.name: _wrong(p.read_text(encoding="utf-8")) for p in files}
    assert not {k: v for k, v in bad.items() if v}, f"N16: {({k: v for k, v in bad.items() if v})}"


# ===========================================================================
# N17, Q1. The rules of the prompt
# ===========================================================================


def test_n17_q1_prompt_rules() -> None:
    from arri import engine

    rules = engine.INSIGHT_PROMPT.split("\nRules:\n", 1)[1].splitlines()
    for rule in cs.NEW_PROMPT_RULES:
        assert rules.count(rule) == 1, f"N17/Q1: this rule is {rules.count(rule)} times in the prompt: {rule}"


def test_n17_q1_the_rest_of_the_prompt_stays() -> None:
    from arri import engine

    assert cs.old_prompt_sha256(engine.INSIGHT_PROMPT) == cs.OLD_PROMPT_SHA256, "N17: an other part of the prompt changed"


# ===========================================================================
# N18. The packaged roles
# ===========================================================================

_ROLES_FILE = _ROOT / "src" / "arri" / "data" / "azure_builtin_roles.json"
_TAXONOMY_FILE = _ROOT / "src" / "arri" / "config" / "role_taxonomy.json"
# The digests of the two files before CR-20. The first one is the digest of
# the compact JSON text, with the key order of the file.
_ROLES_DIGEST = "8ba626e1b9a50d3a35bdc5ab25c722b0d3dce5f9b58f0c22f9d0aadb4d62e5e5"
_TAXONOMY_DIGEST = "16f1a7c8a2e4cd99f08cf3b884e8aa553f32b5e32543821fa58f0c5d06f166e4"
# CR-22 C3 changes these 11 roles to credential_access. The values are the
# classes before CR-22.
C3_OLD_CLASSES = {
    "API Management Service Contributor": "resource_control_narrow",
    "Azure Event Hubs Data Owner": "data_write",
    "Azure Red Hat OpenShift Federated Credential": "resource_control_narrow",
    "Azure Red Hat OpenShift Machine API Operator": "resource_control_narrow",
    "Azure Relay Owner": "data_write",
    "Azure Service Bus Data Owner": "data_write",
    "Defender Serverless Scanner": "resource_control_narrow",
    "Logic Apps Standard Developer": "resource_control_narrow",
    "Managed Identity Contributor": "resource_control_narrow",
    "Managed Identity Federated Identity Credential Contributor": "resource_control_narrow",
    "Managed Identity Operator": "resource_control_narrow",
}


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def test_n18_conditions_of_the_packaged_roles() -> None:
    roles = json.loads(_ROLES_FILE.read_text(encoding="utf-8"))
    got, want = {}, {}
    for role in roles:
        for index, block in enumerate(role["permissions"]):
            if "condition" in block or "conditionVersion" in block:
                got[(role["name"].lower(), index)] = (block.get("condition"), block.get("conditionVersion"))
    for guid, role in cs.LEARN_LIMITED.items():
        for item in role["conditions"]:
            want[(guid, item["block"])] = (item["condition"], item["conditionVersion"])
    assert len(want) == 14, "judge: the Learn data changed"
    assert sorted(got) == sorted(want), f"N18: conditions at {sorted(set(got) ^ set(want))}"
    assert got == want, "N18: a condition is not the text of Microsoft Learn"


def test_n18_nothing_else_changes() -> None:
    roles = json.loads(_ROLES_FILE.read_text(encoding="utf-8"))
    for role in roles:
        for block in role["permissions"]:
            block.pop("condition", None)
            block.pop("conditionVersion", None)
    assert _digest(roles) == _ROLES_DIGEST, "N18: an other part of azure_builtin_roles.json changed"
    # CR-22 C3: with the old classes of the 11 roles, the file is the old file.
    text = _TAXONOMY_FILE.read_text(encoding="utf-8")
    for name, old in C3_OLD_CLASSES.items():
        line = f'"{name}": "credential_access"'
        assert text.count(line) == 1, f"C3: role_taxonomy.json does not give credential_access for {name}"
        text = text.replace(line, f'"{name}": "{old}"')
    assert hashlib.sha256(text.encode("utf-8")).hexdigest() == _TAXONOMY_DIGEST, "N18/C3: an other part of role_taxonomy.json changed"


# ===========================================================================
# N19. The demo
# ===========================================================================

VAULT = pid("20")
_DEMO_FILE = _ROOT / "src" / "arri" / "demo" / "tenant.json"
_DEMO_DIGEST = "c272ca21000d11bc337ce375a7685804216348b8902d6c125772ecc67f96e16f"


def test_n19_demo_principal(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    p = run.principal(VAULT)
    kv = cs.listed_names(cs.LEARN[gid(cs.KV_ADMIN)]["conditions"][0]["condition"])
    assert (p["display_name"], p["principal_type"], p["resolution"], p["assignment_count"]) == ("demo-vault-admin", "User", "resolved", 1), p
    assert (p["access_tier"], p["breadth"], p["spread"]) == (cs.LIMITED, "resource_group", 1), p
    assert p["access_summary"] == f"{cs.KV_ADMIN} at resource group scope, limited by a condition", p
    (a,) = p["assignments"]
    assert a["scope"] == js.sub_scope(S1, "rg-app") and a["assignment_id"].endswith("/" + pid("58")), a
    assert a["condition"] == cs.limited(["role_definition"], kv), a["condition"]
    ranks = {q["display_name"]: q["rank"] for q in run.result["principals"]}
    assert ranks["demo-contributor"] < ranks["demo-vault-admin"], ranks
    assert all(
        ranks["demo-vault-admin"] < q["rank"] for q in run.result["principals"] if q["access_tier"] == "other"
    ), ranks
    assert [q["display_name"] for q in run.result["principals"] if q["access_tier"] == cs.LIMITED] == ["demo-vault-admin"]
    assert run.result["summary"]["condition_note"] is None, "N5: the demo has no failed read"


def test_n19_no_other_demo_data_changes() -> None:
    data = json.loads(_DEMO_FILE.read_text(encoding="utf-8"))
    data.pop("_comment", None)
    data["principals"] = [p for p in data["principals"] if p["id"] != VAULT]
    data["role_assignments"] = [a for a in data["role_assignments"] if a["name"] != pid("58")]
    assert _digest(data) == _DEMO_DIGEST, "N19: an other part of the demo tenant changed"


def test_n19_demo_client_accepts_the_api_version() -> None:
    from arri.demo import DemoAuthorizationClient, DemoCredential

    client = DemoAuthorizationClient(DemoCredential(), S1, api_version=cs.PREVIEW)
    roles = list(client.role_definitions.list(js.sub_scope(S1)))
    assert any(r.role_name == cs.KV_ADMIN for r in roles)


# ===========================================================================
# N20. The README
# ===========================================================================


def _section(title: str) -> str:
    text = (_ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(rf"(?ms)^(#+) {re.escape(title)}\n(.*?)(?=^#{{1,3}} |\Z)", text)
    assert m, f"N20: README has no section {title!r}"
    return m.group(2)


def test_n20_sample_output_is_the_demo_output(monkeypatch, tmp_path, capsys) -> None:
    sample = re.search(r"(?s)```\n(.*?)```", _section("What a scan prints")).group(1).splitlines()
    out = js.run_cli_demo(monkeypatch, tmp_path, capsys).out.splitlines()
    missing = [line for line in sample if line.strip() not in ("", "...") and line not in out]
    assert not missing, f"N20: the demo does not print these sample lines: {missing}"
    (prod,) = [line for line in sample if line.startswith("demo-sub-prod")]
    assert re.split(r"\s{2,}", prod)[1:] == ["15", "13", "1", "3", "1", "9", "single owner"], prod


def test_n20_tiers_and_columns() -> None:
    text = _section("How ARRI ranks")
    (row,) = [line for line in text.splitlines() if line.startswith("| `privilege_escalation`")]
    assert "condition" in row, f"N20: the row does not name the limited tier: {row}"
    (key1,) = [line for line in text.splitlines() if line.startswith("1. **Tier:**")]
    assert "condition" in key1, f"N20: key 1 does not name the condition: {key1}"
    readme = (_ROOT / "README.md").read_text(encoding="utf-8").lower()
    assert any("change access" in p and "full control" in p and "column" in p and "condition" in p for p in readme.split("\n")), (
        "N20/N11: the README does not say that a limited principal does not count in the two columns"
    )


def test_n20_known_limits() -> None:
    text = cs.one_line(_section("Known limits"))
    for label, pattern in {
        "the preview API version": re.escape(cs.PREVIEW),
        "which conditions": r"\blist of (the )?roles\b",
        "the fallback": r"(could not|cannot|fails?|failed|does not answer)",
        "ARRI's choice": r"ARRI's choice",
        "the source Microsoft Learn": r"Microsoft Learn",
        "9 roles without a condition": r"\b(9|nine)\b[^.]{0,80}\broles\b",
    }.items():
        assert re.search(pattern, text, re.I), f"N20: Known limits does not name {label}"


def test_n27_readme() -> None:
    text = cs.one_line(_section("Known limits"))
    assert "Microsoft.Authorization" in text and re.search(r"\block(s)?\b", text), "N27: Known limits does not state the strict rule"
    readme = cs.one_line((_ROOT / "README.md").read_text(encoding="utf-8"))
    assert "also has full control, the tier is full control" not in readme, "N27: the README still states N9"


def test_n31_readme_names_the_three_namespaces() -> None:
    text = _section("Known limits")
    missing = [n for n in ("Microsoft.Authorization", "Microsoft.Management", "Microsoft.ManagedServices") if not re.search(rf"{re.escape(n)}\b", text)]
    assert not missing, f"N31: Known limits does not name {missing}"


def test_n34_readme() -> None:
    text = cs.one_line(_section("Known limits"))
    assert not re.search(r"\b(9|nine)\b[^.]{0,120}\bha(ve|s) no condition\b", text, re.I), "N34: the README says that the 9 roles have no condition"
    assert "Azure Sphere Owner" in text, "N34: Known limits does not give the example"
    (model,) = [line for line in _section("AI model (optional)").splitlines() if "What ARRI sends" in line]
    assert re.search(r"\brole definition\b", model), "N34: 'What ARRI sends' does not say where the condition is"


def test_n39_readme_says_that_arri_checks_each_assignment_alone() -> None:
    lines = [line for line in _section("Known limits").splitlines() if line.strip()]
    found = [i for i, line in enumerate(lines) if re.search(r"escalation paths?\b", line, re.I)]
    assert found, "N39: Known limits does not name the escalation paths"
    # The fact can be in the same item or in the item before or after it.
    text = " ".join(" ".join(lines[max(at - 1, 0) : at + 2]) for at in found)
    alone = r"\b(alone|separately|individually|by itself|on its own|one at a time)\b"
    assert re.search(alone, text, re.I) and re.search(r"\bassignments?\b", text), f"N39: each assignment alone: {text}"
    assert re.search(r"\b(together|combin\w+)\b", text, re.I), f"N39: two assignments together: {text}"


def test_n20_other_places() -> None:
    model = [line for line in _section("AI model (optional)").splitlines() if "What ARRI sends" in line]
    assert len(model) == 1 and "condition" in model[0], f"N20: 'What ARRI sends' does not name the condition: {model}"
    boxes = [line for line in _section("What is validated").splitlines() if line.startswith("- [ ]") and "condition" in line.lower()]
    assert boxes and any("lab" in b.lower() for b in boxes), f"N20: no open box for conditions against a lab: {boxes}"
