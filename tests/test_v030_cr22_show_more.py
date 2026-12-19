"""
Judge tests for v0.3.0, CR-22, section "Show more than 10": the report file,
the CLI, run_analysis, the GUI bridge, the PDF and the AI selection (S1 to
S4, S6 to S9, S11, and the bridge part of S5 and S10). The page is in
tests/test_v030_cr22_page.py.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- S3: the line comes after the last principal that the terminal prints, and
  it comes one time.
- S7: a report without metadata.principals_shown selects all principals, as
  before CR-22.
- S8: the tests look for the facts, not for the exact words.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import re
import sys
import time
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

cs, js, pid = c22.cs, c22.js, c22.pid

gui = c22.load("_arri_judge_cr17_gui_base", c22.TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).
S1 = c22.S1
SHORT_KEYS = {
    "rank", "name", "type", "id", "resolution", "access_tier", "breadth", "spread", "assignment_count", "access_summary",
}
COUNTS = [1, 3, 10, 11, 50, 51]


def _ids(items) -> list[str]:
    return [p["id"] for p in items]


# ===========================================================================
# S1. The constants
# ===========================================================================


def test_s1_constants() -> None:
    from arri import risk_model as rm

    assert (rm.SHOWN_FIRST, rm.DETAIL_LIMIT) == (10, 50)


# ===========================================================================
# S2. The report file
# ===========================================================================


def test_s2_write_report_signature() -> None:
    from arri import report_writer

    params = inspect.signature(report_writer.write_report).parameters
    assert list(params) == ["scan", "top_principals", "shown"], list(params)
    assert params["shown"].default is None


@pytest.mark.parametrize(
    ("n", "top_n", "shown", "want"),
    [(51, 50, 10, 10), (51, 50, None, 50), (51, 10, None, 10), (12, 50, 10, 10), (3, 50, 10, 3), (3, 2, 60, 2), (1, 50, 10, 1)],
)
def test_s2_the_three_numbers(monkeypatch, tmp_path, n, top_n, shown, want) -> None:
    _, report, _ = c22.scan(monkeypatch, tmp_path, *c22.many(n), top_n=top_n, shown=shown, save_report=True)
    meta = report["metadata"]
    assert (meta["principals_found"], meta["principals_shown"]) == (n, want), f"S2: {meta}"
    assert _ids(report["principals"]) == [c22.P(i) for i in range(1, min(n, top_n) + 1)], "S2: principals"
    assert _ids(report["all_principals"]) == [c22.P(i) for i in range(1, n + 1)], "S2: all_principals"
    assert meta["report_format"] == 2


def test_s2_short_form_of_each_principal(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path, top_n=100)
    full = run.report["principals"]
    short = run.report["all_principals"]
    assert len(short) == len(full) == run.report["metadata"]["principals_found"] == 16
    for a, b in zip(short, full):
        assert set(a) == SHORT_KEYS, f"S2: the keys are {sorted(a)}"
        assert a == {k: b[k] for k in SHORT_KEYS}, f"S2: the short form differs: {a}"
    few = js.run_demo_analysis(monkeypatch, tmp_path / "few", top_n=2)
    assert few.report["all_principals"] == short, "S2: top_n changed the full list"
    assert len(few.report["principals"]) == 2


def test_s2_no_principal_at_all(monkeypatch, tmp_path) -> None:
    _, report, _ = c22.scan(monkeypatch, tmp_path, *c22.many(0), top_n=50, shown=10, save_report=True)
    assert (report["all_principals"], report["principals"]) == ([], [])
    assert (report["metadata"]["principals_found"], report["metadata"]["principals_shown"]) == (0, 0)


# ===========================================================================
# S3. The CLI
# ===========================================================================

_LINE = re.compile(r"(?m)^\s*(Showing .*|\d+ principals? found\..*)$")


@pytest.mark.parametrize("n", COUNTS)
def test_s3_the_list_the_line_and_the_report(monkeypatch, tmp_path, capsys, n) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, *c22.many(n))
    assert run.code in (0, None), f"judge: the CLI stopped with {run.code}: {run.err}"
    first = min(n, 10)
    assert c22.shown_names(run.out) == list(range(1, first + 1)), f"S3: the terminal names {c22.shown_names(run.out)}"
    lines = [x.strip() for x in _LINE.findall(run.out)]
    assert lines == [c22.count_line(first, n)], f"S3: {lines}"
    assert run.out.index(lines[0]) > run.out.rindex(c22.name_of(first)), "S3: the line is not below the list"
    report = run.report()
    assert _ids(report["principals"]) == [c22.P(i) for i in range(1, min(n, 50) + 1)]
    assert _ids(report["all_principals"]) == [c22.P(i) for i in range(1, n + 1)]
    assert (report["metadata"]["principals_shown"], report["metadata"]["principals_found"]) == (first, n)


@pytest.mark.parametrize("n", COUNTS)
def test_s3_quiet(monkeypatch, tmp_path, capsys, n) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, *c22.many(n), argv=("--quiet",))
    assert c22.shown_names(run.out) == [], f"S3: --quiet prints a list: {c22.shown_names(run.out)}"
    lines = [x.strip() for x in _LINE.findall(run.out)]
    assert lines == [c22.quiet_line(n)], f"S3: {lines}"
    assert len(run.report()["all_principals"]) == n


@pytest.mark.parametrize("argv", [(), ("--quiet",)], ids=["normal", "quiet"])
def test_s3_no_line_without_a_principal(monkeypatch, tmp_path, capsys, argv) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, *c22.many(0), argv=argv)
    assert "Traceback" not in run.err + run.out
    assert not _LINE.findall(run.out), f"S3: {_LINE.findall(run.out)}"
    assert run.report()["all_principals"] == []


def test_s3_the_ai_step_offers_the_same_10(monkeypatch, tmp_path, capsys) -> None:
    """The answer 0 (all) selects the 10 principals that the terminal shows, not the 50 of the report."""
    model = js.FakeModelCalls()
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, *c22.many(51), model=model)
    sent = sorted(json.loads(p)["principal_id"] for p in model.payloads)
    assert sent == [c22.P(i) for i in range(1, 11)], f"S3: the AI step sent {len(sent)} principals\n{run.err}"
    assert c22.shown_names(run.out) == list(range(1, 11)), "S3: the AI step offers an other principal"
    assert len(run.report()["principals"]) == 50, "S3: the report has not the detail of 50 principals"


# ===========================================================================
# S4. run_analysis and its callers
# ===========================================================================


def test_s4_the_new_parameter() -> None:
    from arri import analysis_api

    params = inspect.signature(analysis_api.run_analysis).parameters
    assert "shown" in params and params["shown"].default is None, "S4: run_analysis has no parameter shown=None"
    assert params["top_n"].default == 10, "S4: the default of top_n changed"


def test_s4_shown_changes_only_the_report(monkeypatch, tmp_path) -> None:
    a, _, _ = c22.scan(monkeypatch, tmp_path / "a", *c22.many(12), top_n=12, shown=3, save_report=True)
    b, _, _ = c22.scan(monkeypatch, tmp_path / "b", *c22.many(12), top_n=12, save_report=True)
    for key in ("report_id", "report_path"):
        a.pop(key, None), b.pop(key, None)
    assert a == b, "S4: shown changed the result"


def test_s4_the_mcp_defaults_stay(monkeypatch, tmp_path) -> None:
    reports = cs.seams(monkeypatch, tmp_path, *c22.many(51))
    data, _ = cs.mcp_tool("azure_rbac_analyze")
    assert len(data["principals"]) == 10
    (path,) = reports.glob("rbac_risk_*.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    assert len(report["principals"]) == 10
    assert (report["metadata"].get("principals_shown"), len(report.get("all_principals", []))) == (10, 51), "S2/S4"
    most, _ = cs.mcp_tool("azure_rbac_most_access")
    assert len(most["principals"]) == 10


# ===========================================================================
# S5. The GUI bridge
# ===========================================================================


def _wait_run(api) -> dict:
    """Wait for the end of an AI run. The wait of the base file knows only the states of a scan."""
    end = time.monotonic() + 30
    while time.monotonic() < end:
        last = api.progress()
        if last["state"] in ("done", "error"):
            return last
        time.sleep(0.02)
    pytest.fail("judge: the AI run did not end")


def _gui_scan(ctx, n: int):
    api = c22.gui_api(ctx, *c22.many(n))
    gui._sub_list(api.list_subscriptions())
    assert api.start_scan([S1])["ok"] is True
    end = gui._wait(api)
    assert end["state"] == "done", f"judge: the scan ended with {end}"
    (path,) = ctx.reports.glob("rbac_risk_*.json")
    return api, path


@pytest.mark.parametrize("n", [3, 11, 51])
def test_s5_results_gives_up_to_50(ctx, n) -> None:
    api, path = _gui_scan(ctx, n)
    result = api.results()
    assert [p["principal_id"] for p in result["principals"]] == [c22.P(i) for i in range(1, min(n, 50) + 1)], "S5"
    assert result["summary"]["principals_found"] == n
    meta = json.loads(path.read_text(encoding="utf-8"))["metadata"]
    assert (meta.get("principals_shown"), meta["principals_found"]) == (min(n, 10), n), f"S4: {meta}"


def test_s5_detail_and_ai_for_each_of_the_50(ctx) -> None:
    from arri import engine

    ctx.mp.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    ctx.mp.setenv("LLM_MODEL", "judge-model")
    model = js.FakeModelCalls()
    ctx.mp.setattr(engine, "complete_json_with_usage", model)
    api, path = _gui_scan(ctx, 51)
    for i in range(1, 51):
        detail = api.principal(c22.P(i))
        assert detail.get("ok") is True and len(detail["assignments"]) == 1, f"S5: principal {i}: {detail}"
        assert api.explain_plan(c22.P(i)).get("ok") is True, f"S5: explain_plan of principal {i}"
    for i in (11, 50):
        api.explain_plan(c22.P(i))
        assert api.explain(c22.P(i), True).get("ok") is True, f"S5: explain of principal {i}"
        assert _wait_run(api)["state"] == "done"
        assert api.principal(c22.P(i))["ai"], f"S5: principal {i} has no AI summary"
    assert [json.loads(p)["principal_id"] for p in model.payloads] == [c22.P(11), c22.P(50)]
    marked = [p["principal_id"] for p in api.results()["principals"] if p["explained"]]
    assert marked == [c22.P(11), c22.P(50)], f"S5: {marked}"
    saved = {p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))["principals"]}
    assert saved[c22.P(50)].get("capability_summary"), "S5: the report has no summary of principal 50"
    for method in (api.principal, api.explain_plan):
        assert method(c22.P(51)).get("ok") is False, "S5: principal 51 is not in the list of the page"


# ===========================================================================
# S6 and S9. The PDF
# ===========================================================================

_TAIL = " The report file lists all of them."
_PDF_LINE = re.compile(r"Showing (?:\d+ of \d+|all \d+|the only) principals?\.(?: The report file lists all of them\.)?")


def _pdf(monkeypatch, path) -> tuple[str, str]:
    """Give the text of Section 4 and of Section 5, without the orphans."""
    text = js.joined(js.pdf_texts(monkeypatch, path))
    rest = text.split("Section 4: Principals With the Most Access", 1)[1]
    four, _, tail = rest.partition(js.ORPHAN_HEADING)
    return four, tail.partition("Section 5: AI Enrichment Summary")[2]


def _edit(path, change) -> None:
    report = json.loads(path.read_text(encoding="utf-8"))
    change(report)
    path.write_text(json.dumps(report), encoding="utf-8")


def _older(report) -> None:
    """Make the report of an earlier v0.3.0 build: none of the CR-22 keys."""
    for key in ("principals_shown", "subscriptions_skipped"):
        report["metadata"].pop(key, None)
    report.pop("all_principals", None)


def _summary(*numbers):
    def change(report):
        for i in numbers:
            p = report["principals"][i - 1]
            p["capability_summary"] = f"Capability Summary:\n- judge text {i}.\nIf Compromised:\n- judge text."
            p["ai_model"] = "judge-model"

    return change


@pytest.mark.parametrize("n", COUNTS)
def test_s6_section_4_has_the_first_ones_and_the_line(monkeypatch, tmp_path, n) -> None:
    _, _, path = c22.scan(monkeypatch, tmp_path, *c22.many(n), top_n=50, shown=10, save_report=True)
    four, _ = _pdf(monkeypatch, path)
    first = min(n, 10)
    assert c22.shown_names(four) == list(range(1, first + 1)), f"S6: Section 4 has {c22.shown_names(four)}"
    assert _PDF_LINE.findall(four) == [c22.count_line(first, n)], f"S6: {_PDF_LINE.findall(four)}"
    assert four.index("Showing ") > four.rindex(c22.name_of(first)), "S9: the line is not after the first principals"


def test_s6_an_ai_summary_outside_the_first_10(monkeypatch, tmp_path) -> None:
    _, _, path = c22.scan(monkeypatch, tmp_path, *c22.many(51), top_n=50, shown=10, save_report=True)
    _edit(path, _summary(2, 30, 45))
    four, five = _pdf(monkeypatch, path)
    assert c22.shown_names(five) == [2, 30, 45], f"S6: Section 5 has {c22.shown_names(five)}"
    assert c22.shown_names(four) == [*range(1, 11), 30, 45], f"S6: Section 4 has {c22.shown_names(four)}"
    assert "rg-judge-30" in four and "rg-judge-45" in four, "S6: the assignments of the added principals are not visible"


def test_s9_the_line_is_between_the_first_ones_and_the_others(monkeypatch, tmp_path) -> None:
    _, _, path = c22.scan(monkeypatch, tmp_path, *c22.many(51), top_n=50, shown=10, save_report=True)
    _edit(path, _summary(2, 30, 45))
    four, _ = _pdf(monkeypatch, path)
    assert _PDF_LINE.findall(four) == ["Showing 10 of 51 principals." + _TAIL], f"S9: {_PDF_LINE.findall(four)}"
    before, _, after = four.partition("Showing 10 of 51 principals.")
    assert c22.shown_names(before) == list(range(1, 11)), f"S9: before the line: {c22.shown_names(before)}"
    assert c22.shown_names(after) == [30, 45], f"S9: after the line: {c22.shown_names(after)}"


@pytest.mark.parametrize(
    ("top_n", "line"),
    [(12, "Showing all 12 principals."), (10, "Showing 10 of 12 principals.")],
)
def test_s9_an_older_report_shows_all_it_has(monkeypatch, tmp_path, top_n, line) -> None:
    """An older report file does not list all principals. Thus the line does not say that."""
    _, _, path = c22.scan(monkeypatch, tmp_path, *c22.many(12), top_n=top_n, save_report=True)
    _edit(path, _older)
    four, _ = _pdf(monkeypatch, path)
    assert c22.shown_names(four) == list(range(1, top_n + 1)), "S6: an older report loses principals"
    assert _PDF_LINE.findall(four) == [line], f"S9: {_PDF_LINE.findall(four)}"


# ===========================================================================
# S7. The AI selection
# ===========================================================================


def test_s7_no_ids_select_the_first_ones(monkeypatch, tmp_path) -> None:
    from arri import engine

    _, report, _ = c22.scan(monkeypatch, tmp_path, *c22.many(51), top_n=50, shown=10, save_report=True)
    ten = [c22.P(i) for i in range(1, 11)]
    assert _ids(engine.select_principals(report, None)) == ten, "S7: select_principals(None)"
    assert _ids(engine.select_principals(report, [c22.P(40)])) == [c22.P(40)], "S7: a named ID outside the first 10"
    with pytest.raises(ValueError):
        engine.select_principals(report, [c22.P(51)])
    report["metadata"].pop("principals_shown")
    assert len(engine.select_principals(report, None)) == 50, "S7: an older report without the key"


def test_s7_mcp_enrich_and_the_prompt(monkeypatch, tmp_path) -> None:
    from arri import engine

    _, _, path = c22.scan(monkeypatch, tmp_path, *c22.many(51), top_n=50, shown=10, save_report=True)
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_MODEL", "judge-model")
    model = js.FakeModelCalls()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    ten = [c22.P(i) for i in range(1, 11)]
    plan, _ = cs.mcp_tool("azure_rbac_enrich", report_id=path.stem)
    assert _ids(plan["principals"]) == ten, f"S7: the plan has {len(plan['principals'])} principals"
    assert not model.payloads, "judge: the dry run called the model"
    cs.mcp_tool("azure_rbac_enrich", report_id=path.stem, dry_run=False)
    assert sorted(json.loads(p)["principal_id"] for p in model.payloads) == ten, f"S7: {len(model.payloads)} model calls"
    reply = cs.mcp(lambda c: c.get_prompt("access_insight", {"report_id": path.stem}))
    text = " ".join(getattr(m.content, "text", "") or "" for m in reply.messages)
    assert c22.shown_names(text) == list(range(1, 11)), f"S7: the prompt holds {c22.shown_names(text)}"


# ===========================================================================
# S8. The MCP texts about the default selection
# ===========================================================================


def _selection_texts(monkeypatch, tmp_path) -> dict[str, str]:
    cs.seams(monkeypatch, tmp_path, *c22.many(1))
    tools = {t.name: t for t in cs.mcp(lambda c: c.list_tools())}
    prompts = {p.name: p for p in cs.mcp(lambda c: c.list_prompts())}
    prompt = prompts["access_insight"]
    schema = getattr(tools["azure_rbac_enrich"], "inputSchema", None) or tools["azure_rbac_enrich"].input_schema
    (argument,) = [a for a in prompt.arguments if a.name == "principal_id"]
    return {
        "the prompt access_insight": c22.flat(prompt.description or ""),
        "principal_id of access_insight": c22.flat(argument.description or ""),
        "principal_ids of azure_rbac_enrich": c22.flat(schema["properties"]["principal_ids"].get("description") or ""),
    }


def test_s8_the_texts_name_the_principals_that_show_first(monkeypatch, tmp_path) -> None:
    for label, text in _selection_texts(monkeypatch, tmp_path).items():
        assert re.search(r"\bomit\b", text, re.I), f"S8: {label}: {text!r}"
        assert re.search(r"shows? first", text, re.I), f"S8: {label} does not say which principals: {text!r}"
        assert "principals_shown" in text, f"S8: {label} does not name metadata.principals_shown: {text!r}"
        assert re.search(r"azure_rbac_analyze\b.*\ball\b", text, re.I), f"S8: {label}: {text!r}"
        assert not re.search(r"every principal", text, re.I), f"S8: {label} has the old text: {text!r}"


# ===========================================================================
# S10. The report file is not there
# ===========================================================================


def test_s10_report_saved(ctx) -> None:
    api, _ = _gui_scan(ctx, 3)
    assert api.results().get("report_saved") is True, "S10"


def test_s10_the_write_fails(ctx) -> None:
    from arri import analysis_api

    def fail(*args, **kwargs):
        raise OSError("judge: the disk is full")

    ctx.mp.setattr(analysis_api, "write_report", fail)
    api = c22.gui_api(ctx, *c22.many(12))
    gui._sub_list(api.list_subscriptions())
    assert api.start_scan([S1])["ok"] is True
    assert gui._wait(api)["state"] == "done", "judge: a failed write stops the scan"
    result = api.results()
    assert len(result["principals"]) == 12 and result.get("report_saved") is False, f"S10: {result.get('report_saved')!r}"


# ===========================================================================
# S11. The counts of azure_rbac_most_access
# ===========================================================================


@pytest.mark.parametrize("skipped", [None, 3])
def test_s11_the_counts_of_most_access(monkeypatch, tmp_path, skipped) -> None:
    tenant, graph = c22.many(12)
    if skipped is not None:
        tenant = c22.with_skipped(tenant, skipped)
    cs.seams(monkeypatch, tmp_path, tenant, graph)
    data, _ = cs.mcp_tool("azure_rbac_most_access", limit=2)
    assert len(data["principals"]) == 2
    assert (data.get("principals_found"), data.get("subscriptions_skipped")) == (12, skipped or 0), f"S11: {sorted(data)}"
