"""
Judge tests for v0.3.0, CR-17 section C (the CLI output).

The tests run `arri --demo` in this process. No test calls Azure,
Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- C1: for each principal of the saved report, one CLI line (or that line and
  the next two lines) has the rank, the name, the resolution label
  ("Resolved", "Identity not found" or "Could not check"), the
  access_summary and each capability.
- C1: for each subscription of the saved report, one CLI line has the name
  and the numbers assignment_count, principal_count,
  change_access_principals, full_control_principals and owner_count. The
  owner flags show as text (for the demo: "single owner" or
  "single_owner").
- C1: the orphan section has the O3 heading, the O3 note, the O2 command
  of each orphan and the O3 count line. Then the A9 line.
- C1 (AI step): line N of "AI ENRICHMENT SELECTION" has the rank and the
  access_summary of principal N of the report (report order is rank
  order).
- C2: the note has "do not need a model" and names the ranking, not the
  scores.
"""

from __future__ import annotations

import importlib.util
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

RES_LABEL = {"resolved": "Resolved", "not_found": js.NOT_FOUND_NAME, "unresolved": js.COULD_NOT_CHECK}


@pytest.fixture
def cli(monkeypatch, tmp_path, capsys):
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert run.code in (0, None), f"judge: the demo CLI stopped with {run.code}: {run.err[-1500:]}"
    return run


def _number(line: str, value: int) -> bool:
    return re.search(rf"(?<![\w.-]){value}(?![\w.-])", line) is not None


def _block(lines: list[str], i: int) -> str:
    return " ".join(lines[i : i + 3])


def test_c1_principal_lines(cli) -> None:
    report = cli.report()
    lines = cli.out.splitlines()
    # CR-22 S3: the terminal prints the first 10 principals.
    assert report["metadata"]["principals_shown"] == 10, report["metadata"]
    for p in report["principals"][:10]:
        found = [i for i, line in enumerate(lines) if p["access_summary"] in line and (p["name"] in line or p["id"] in line)]
        assert found, f"C1: no CLI line has {p['name']!r} and {p['access_summary']!r}"
        ok = False
        for i in found:
            block = _block(lines, i)
            if _number(lines[i], p["rank"]) and RES_LABEL[p["resolution"]] in block and all(c in block for c in p["capabilities"]):
                ok = True
        assert ok, f"C1: the CLI line of {p['name']!r} has not the rank {p['rank']}, the label and the capabilities: {[lines[i] for i in found]}"


def test_c1_subscription_table(cli) -> None:
    report = cli.report()
    lines = cli.out.splitlines()
    for s in report["subscriptions"]:
        numbers = [s[k] for k in ("assignment_count", "principal_count", "change_access_principals", "full_control_principals", "owner_count")]
        hits = [line for line in lines if s["name"] in line and all(_number(line, n) for n in numbers)]
        assert hits, f"C1: no CLI line has {s['name']!r} and the numbers {numbers}"
    assert re.search(r"single[ _]owner", cli.out, re.I), "C1/F1: the CLI does not show the single_owner flag of the demo"
    assert "Risk Score" not in cli.out and "Rank   Subscription" not in cli.out, "C1/R2: the old subscription ranking table is still there"


def test_c1_orphan_section_and_basis_line(cli) -> None:
    report = cli.report()
    out = " ".join(cli.out.split())
    assert js.ORPHAN_HEADING in out, "C1/O3: the CLI has no orphan heading"
    assert js.ORPHAN_NOTE in out, "C1/O3: the CLI has not the O3 note"
    orphans = report["orphaned_assignments"]
    assert orphans, "D1: the demo has no orphan"
    for o in orphans:
        assert js.remove_command(o["assignment_id"]) in out, f"C1/O2: the CLI has no command for {o['assignment_id']}"
    count = report["metadata"]["unresolved_principal_count"]
    assert count >= 1 and js.unresolved_line_re(count).search(out), "C1/O3: the CLI has not the count line"
    js.assert_ranking_basis(cli.out, "the CLI")


def test_j13_cli_tenant_summary_heading(cli) -> None:
    lines = cli.out.splitlines()
    assert lines.count("TENANT-LEVEL ACCESS SUMMARY") == 1, "J13: the CLI has not the heading TENANT-LEVEL ACCESS SUMMARY"
    assert "TENANT-LEVEL RISK SUMMARY" not in cli.out, "J13: the CLI still prints TENANT-LEVEL RISK SUMMARY"


def test_c1_no_severity_or_score_columns(cli) -> None:
    for word in ("Severity", "Score =", "Severity =", "Cumulative"):
        assert word not in cli.out, f"C1/X4: the CLI prints {word!r}"


def test_c1_ai_selection_list(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys, model=True)
    assert run.code in (0, None), run.err[-1500:]
    assert "AI ENRICHMENT SELECTION" in run.out, run.out[-2000:]
    section = run.out.split("AI ENRICHMENT SELECTION", 1)[1].split("Select principals", 1)[0]
    numbered = [line for line in section.splitlines() if re.match(r"\s*\d+\.\s", line)]
    principals = run.report()["principals"]
    assert numbered, "C1: the AI step lists no principal"
    assert len(numbered) <= len(principals)
    for n, line in enumerate(numbered, 1):
        p = principals[n - 1]
        rest = re.sub(r"^\s*\d+\.\s", "", line)
        assert p["access_summary"] in rest, f"C1: AI list line {n} has not {p['access_summary']!r}: {line!r}"
        assert _number(rest, p["rank"]), f"C1: AI list line {n} has not the rank {p['rank']}: {line!r}"
        assert not re.search(r"severity|score", line, re.I), f"C1: AI list line {n}: {line!r}"


# ===========================================================================
# C2. The model note
# ===========================================================================


def _note_line(text: str) -> str:
    hits = [line for line in text.splitlines() if "no AI model is configured" in line]
    assert hits, "C2: the note 'no AI model is configured' does not show"
    return " ".join(hits[0].split())


def test_c2_model_note_names_the_ranking(monkeypatch, tmp_path) -> None:
    from arri import ai_enrichment

    js.clean_env(monkeypatch, tmp_path)
    note = ai_enrichment.model_setup_note()
    assert note, "C2: no note with no model"
    line = _note_line(note)
    assert re.search(r"scan, the ranking and the report do not need a model", line), f"C2: the note is {line!r}"
    assert "score" not in line.lower(), f"C2: the note names the scores: {line!r}"


def test_c2_cli_prints_the_note(cli) -> None:
    line = _note_line(cli.out + "\n" + cli.err)
    assert "ranking" in line and "do not need a model" in line and "score" not in line.lower(), line
