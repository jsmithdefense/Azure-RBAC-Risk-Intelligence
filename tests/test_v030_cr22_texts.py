"""
Judge tests for v0.3.0, CR-22, section "Texts and safety" (T1 to T6).

No test calls Azure, Microsoft Graph or a model, and no test runs `az`.

How the judge reads the contract (judge choices, for the builder):
- T4: the data (run_analysis and the report file) has an empty
  remove_command. Each display (the CLI, the PDF, the page) has the text. The
  GUI bridge can give the text or an empty value, when the page shows the text.
- T4: the MCP tools give no command for such an ID.
- T6: the tests look for the facts, not for the exact words.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import tomllib
import urllib.parse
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

cr16 = c22.load("_arri_judge_cr16_page", c22.TESTS / "test_v020_cr16.py")
gui = c22.load("_arri_judge_cr17_gui_base", c22.TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).
S1 = c22.S1

# ===========================================================================
# T1. The rule of the AI prompt
# ===========================================================================


def test_t1_the_rule_is_exact_and_no_other_rule_changes() -> None:
    from arri import engine

    lines = engine.INSIGHT_PROMPT.splitlines()
    assert lines.count(cs.NEW_PROMPT_RULES[0]) == 1, "T1: the prompt has not the new rule"
    assert "Do not say that it can assign any other role" not in engine.INSIGHT_PROMPT, "T1: the old rule stays"
    assert cs.old_prompt_sha256(engine.INSIGHT_PROMPT) == cs.OLD_PROMPT_SHA256, "T1: an other part of the prompt changed"


# ===========================================================================
# T2. The label
# ===========================================================================

# The old label: "Capabilities" without "Other" before it.
_OLD_LABEL = re.compile(r"(?<!other )\bcapabilities\s*[:=]", re.I)


def test_t2_label_in_the_cli_and_the_pdf(monkeypatch, tmp_path, capsys) -> None:
    out = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert "Other capabilities = credential_access" in out.out, "T2: the CLI"
    assert not _OLD_LABEL.search(out.out), "T2: the CLI still shows the old label"
    (path,) = [p for p in out.reports if p.name.startswith("rbac_risk_")]
    text = js.joined(js.pdf_texts(monkeypatch, path))
    assert "Other capabilities: credential_access" in text, "T2: the PDF"
    assert not _OLD_LABEL.search(text), "T2: the PDF still shows the old label"


def test_t2_label_in_the_gui_table() -> None:
    page = (c22.SRC / "gui" / "web" / "index.html").read_text(encoding="utf-8")
    heads = [c22.flat(re.sub(r"<[^>]+>", "", h)) for h in re.findall(r"<th\b[^>]*>(.*?)</th>", page, re.S)]
    assert "Other capabilities" in heads and "Capabilities" not in heads, f"T2: the table headers are {heads}"


def test_t2_json_keys_stay(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    for p in run.result["principals"] + run.report["principals"]:
        assert isinstance(p["capabilities"], list) and "other_capabilities" not in p, sorted(p)


# ===========================================================================
# T3. The meaning of read_only
# ===========================================================================


def test_t3_meaning_of_read_only() -> None:
    from arri import risk_model as rm

    assert rm.CAPABILITY_BUCKETS["read_only"] == c22.READ_ONLY_TEXT, rm.CAPABILITY_BUCKETS["read_only"]


# ===========================================================================
# T4. The delete command
# ===========================================================================

_TAIL = "/providers/Microsoft.Authorization/roleAssignments/" + pid("55")
SAFE_PARTS = ["rg-judge", "rg judge", "rg (judge)", "rg_judge.1-2", "rg@judge:1,2+3~4=5#6", "RG-Judge-09"]
UNSAFE_PARTS = [
    "rg$(judge)", "rg$HOME", "rg`judge`", 'rg"judge', "rg\njudge", "rg;judge", "rg\tjudge", "rg\rjudge", "rg\\judge",
    "rg&judge", "rg|judge", "rg<judge", "rg>judge", "rg!judge", "rg*judge", "rg?judge", "rg'judge", "rg%judge",
    "rg{judge}", "rg[judge]", "rg^judge", "rg\x00judge", "rg\u2028judge",
]


def _id(part: str) -> str:
    return js.sub_scope(S1, part) + _TAIL


@pytest.mark.parametrize("part", SAFE_PARTS)
def test_t4_a_safe_id_is_in_double_quotes(part) -> None:
    from arri import risk_model as rm

    assert rm.remove_command(_id(part)) == f'az role assignment delete --ids "{_id(part)}"'


@pytest.mark.parametrize("part", UNSAFE_PARTS, ids=ascii)
def test_t4_an_unsafe_id_gives_no_command(part) -> None:
    from arri import risk_model as rm

    assert rm.UNSAFE_ASSIGNMENT_ID_TEXT == c22.UNSAFE_TEXT
    assert rm.remove_command(_id(part)) == "", f"T4: {rm.remove_command(_id(part))!r}"


@pytest.mark.parametrize("end", ["\n", "\r\n", "\n\n", "$", '"', "`", ";"], ids=ascii)
def test_t4_an_unsafe_character_at_the_end(end) -> None:
    """A pattern that ends with $ accepts a last newline."""
    from arri import risk_model as rm

    assert rm.remove_command(_id("rg-judge") + end) == ""


def _orphan(part: str):
    """One deleted principal. Its assignment ID holds the part."""
    tenant = js.FakeTenant([(S1, "judge-sub-one")])
    tenant.add(c22.P(1), "User", "Contributor", js.sub_scope(S1, "rg-judge"), assignment_id=_id(part))
    return tenant, js.FakeGraph()


BAD = "rg$(judge-run)"


def test_t4_the_data_has_an_empty_command(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, *_orphan(BAD))
    for source in (run.result, run.report):
        (o,) = source["orphaned_assignments"]
        assert o["assignment_id"] == _id(BAD), o
        assert o["remove_command"] == "", f"T4: {o}"


def test_t4_the_cli_shows_the_text(monkeypatch, tmp_path, capsys) -> None:
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, *_orphan(BAD))
    assert c22.UNSAFE_TEXT in c22.flat(out.out), f"T4: {out.out[-1500:]}"
    assert "az role assignment delete" not in out.out, "T4: the CLI still shows a command"


def test_t4_the_pdf_shows_the_text(monkeypatch, tmp_path) -> None:
    run = js.run_fake(monkeypatch, tmp_path, *_orphan(BAD))
    text = js.joined(js.pdf_texts(monkeypatch, run.report_path))
    assert c22.UNSAFE_TEXT in text, "T4: the PDF has not the text"
    assert "az role assignment delete" not in text, "T4: the PDF still shows a command"


def test_t4_a_safe_command_in_the_cli_and_the_pdf(monkeypatch, tmp_path, capsys) -> None:
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, *_orphan("rg (judge) 1"))
    command = js.remove_command(_id("rg (judge) 1"))
    assert command in out.out, f"T4: the CLI has not the command {command}"
    assert c22.UNSAFE_TEXT not in c22.flat(out.out)
    (path,) = [p for p in out.reports if p.name.startswith("rbac_risk_")]
    # The PDF can break a long line. Thus the test ignores the white space.
    text = re.sub(r"\s", "", "".join(js.pdf_texts(monkeypatch, path)))
    assert re.sub(r"\s", "", command) in text, "T4: the PDF has not the command"


def test_t4_the_gui_shows_the_text(ctx, tmp_path) -> None:
    """The bridge gives a value, and the page shows that value or the text for it."""
    api = c22.gui_api(ctx, *_orphan(BAD))
    gui._sub_list(api.list_subscriptions())
    assert api.start_scan([S1])["ok"] is True
    assert gui._wait(api)["state"] == "done"
    (o,) = api.results()["orphaned_assignments"]
    assert "az role" not in o["remove_command"], f"T4: the bridge gives a command: {o}"
    assert o["remove_command"] in ("", c22.UNSAFE_TEXT), f"T4: the bridge gives {o['remove_command']!r}"
    query = "?fast=1&command=" + urllib.parse.quote(o["remove_command"])
    out = cr16._run_page(tmp_path, query, cr16.TO_STEP5 + [cr16._snap("five")])
    cr16._no_timeouts(out)
    text = out["snaps"]["five"]["page_text"]
    assert c22.UNSAFE_TEXT in text, "T4: the page has not the text"
    assert "az role assignment delete" not in text, "T4: the page shows a command"


def test_t4_the_mcp_tool_gives_no_command(monkeypatch, tmp_path) -> None:
    cs.seams(monkeypatch, tmp_path, *_orphan(BAD))
    data, _ = cs.mcp_tool("azure_rbac_analyze")
    (o,) = data["orphaned_assignments"]
    assert "az role" not in o["remove_command"], f"T4: {o}"


def test_t4_an_empty_id_keeps_its_old_text(monkeypatch, tmp_path, capsys) -> None:
    from arri import risk_model as rm

    tenant = js.FakeTenant([(S1, "judge-sub-one")])
    tenant.add(c22.P(1), "User", "Contributor", js.sub_scope(S1, "rg-judge"), assignment_id="")
    out = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, js.FakeGraph())
    assert rm.NO_ASSIGNMENT_ID_TEXT in c22.flat(out.out), "T4: the text of J19 is gone"
    assert c22.UNSAFE_TEXT not in c22.flat(out.out)


# ===========================================================================
# T5. The dependency
# ===========================================================================


def test_t5_the_range_of_the_authorization_package() -> None:
    want = "azure-mgmt-authorization>=4.0.0,<5"
    project = tomllib.loads((c22.ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = [re.sub(r"\s", "", d) for d in project["project"]["dependencies"]]
    assert want in deps, f"T5: pyproject.toml has {deps}"
    assert len([d for d in deps if d.startswith("azure-mgmt-authorization")]) == 1
    lines = [re.sub(r"\s", "", x) for x in (c22.ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()]
    assert len([x for x in lines if re.sub(r"#.*", "", x) == want]) == 1, f"T5: requirements.txt has {lines}"


@pytest.mark.parametrize("name", ["pyproject.toml", "requirements.txt"])
def test_t5_a_comment_tells_why(name) -> None:
    comments = " ".join(re.findall(r"#(.*)", (c22.ROOT / name).read_text(encoding="utf-8")))
    assert "5.0.0" in comments and re.search(r"API versions?", comments, re.I), f"T5: {name}: {comments}"


# ===========================================================================
# T6. The README
# ===========================================================================


def _has(label: str, *patterns: str) -> None:
    """One paragraph or list item of the README has each pattern."""
    parts = [c22.flat(p) for p in re.split(r"\n\s*\n|\n(?=\s*(?:[-*|]|\d+\.)\s)", c22.readme())]
    assert any(all(re.search(p, part, re.I) for p in patterns) for part in parts), f"T6: the README does not say: {label}"


def test_t6_the_limited_tier_is_the_choice_of_arri() -> None:
    _has("Microsoft also calls a role that a condition limits a privileged role", r"\bMicrosoft\b", r"privileged", r"condition", r"ARRI's choice")


def test_t6_the_tenant_root_group() -> None:
    _has("the tenant root group ranks as any other management group", r"tenant root (management )?group", r"two\b.*management groups.*\b(above|higher)\b", r"Owner")


def test_t6_the_limits() -> None:
    _has("only standing access that is assigned directly", r"standing", r"assigned directly|direct(ly)? assign")
    _has("Azure Lighthouse access is not in the list", r"Lighthouse", r"\b(not|no)\b.{0,60}\b(list|show|read|see|find)|does not")
    _has("the managed identity of a resource", r"managed identity", r"run code", r"\b(not follow|not)\b")


def test_t6_reader_roles_with_one_more_action() -> None:
    _has("many reader roles stay in the tier other", r"reader roles", r"support", r"\bother\b")


@pytest.mark.parametrize(
    "link",
    ["https://github.com/Cloud-Architekt/EntraOps", "https://github.com/peass-ng/PEASSo-CSPM", "https://github.com/SpecterOps/BloodHound"],
)
def test_t6_links_for_attack_paths(link) -> None:
    assert f"]({link})" in c22.readme(), f"T6: the README does not link {link}"


def test_t6_no_text_says_that_arri_is_unique() -> None:
    claim = re.compile(r"\b(unique to ARRI|only ARRI|ARRI is the only|no other tool|the only tool|first tool)\b", re.I)
    files = [c22.ROOT / "README.md"] + [p for p in c22.SRC.rglob("*") if p.suffix in (".py", ".js", ".html")]
    bad = {p.name: claim.findall(c22.flat(p.read_text(encoding="utf-8"))) for p in files}
    assert not {k: v for k, v in bad.items() if v}, f"T6: {bad}"


def test_t6_show_more_and_failures() -> None:
    _has("the report file lists all principals", r"report (file )?.*\b(all|each|every)\b.*principals?|principals?.*\b(all|each|every)\b.*report file")
    _has("the GUI can show more", r"Show 10 more|Show more")
    _has("a failed read stops the scan", r"\bscan\b.{0,80}\bstops\b", r"no report")
    _has("a subscription that is not Enabled", r"\bEnabled\b")


def test_t6_the_command_is_in_quotes() -> None:
    commands = re.findall(r"az role assignment delete --ids[^`\n]*", c22.readme())
    with_id = [c for c in commands if "..." not in c]
    assert with_id and all(re.match(r'az role assignment delete --ids "[^"]+"', c) for c in with_id), f"T4/T6: {commands}"


def test_t6_what_is_validated_does_not_claim_more() -> None:
    section = re.search(r"(?ms)^## What is validated\n(.*?)(?=^## |\Z)", c22.readme()).group(1)
    done = re.findall(r"(?m)^- \[x\] (.*)$", section)
    assert len(done) == 5, f"T6: the README has {len(done)} validated items, not the 5 items from before CR-22: {done}"
