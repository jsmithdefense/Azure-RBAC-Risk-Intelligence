"""
Judge tests for v0.3.0, CR-17 section X (the removed score, severity and
weights).

No test calls Azure, Microsoft Graph or a model. The CLI tests run
`arri --demo` in this process.

How the judge reads the contract (judge choices, for the builder):
- X1: the names are not attributes of their modules any more.
  config/risk_weights.json is not in the package. RiskConfig has no weight
  or threshold field. analysis_api.explain_role gives no role_weight.
- X2: the line goes to stderr exactly one time for each run (the CLI run,
  and one run_analysis call). ARRI does not open the file that the
  variable names.
- X4 word scan: the words are "severity", "risk score" and "riskiest" (any
  case) and "Critical", "High", "Medium" and "Low" (as capitalized words).
  These lines are not scanned: a line with "Defender" or "Exposure
  Management" (a quoted Microsoft name), the AI instructions of
  SYSTEM_PROMPT (the AI priority and effort fields), and README lines that
  tell what changed (with "no longer", "removed", "replaced", "older" or
  "v0.2").
- X4 for the GUI is in tests/test_v030_cr17_gui.py, for MCP in
  tests/test_v030_cr17_mcp.py.
"""

from __future__ import annotations

import dataclasses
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

_ROOT = Path(__file__).resolve().parent.parent
_PKG = _ROOT / "src" / "arri"

WORDS_ANY_CASE = re.compile(r"\bseverity\b|risk score|riskiest", re.I)
WORDS_CAPS = re.compile(r"\b(Critical|High|Medium|Low)\b")
EXEMPT_LINE = re.compile(r"Defender|Exposure Management")
README_CHANGE_LINE = re.compile(r"no longer|removed|replaced|older|v0\.2", re.I)


def x4_hits(text: str, extra_exempt: re.Pattern | None = None) -> list[str]:
    """Give each line that has an X4 word as an ARRI label."""
    hits = []
    for line in text.splitlines():
        if EXEMPT_LINE.search(line) or (extra_exempt and extra_exempt.search(line)):
            continue
        if WORDS_ANY_CASE.search(line) or WORDS_CAPS.search(line):
            hits.append(line.strip()[:160])
    return hits


# ===========================================================================
# X1. The removed names
# ===========================================================================

_REMOVED_RISK_MODEL = (
    "score_assignment",
    "severity_from_score",
    "cumulative_severity",
    "SEVERITY_ORDER",
    "WEIGHTS_BASIS",
    "SCORING_NOTES",
    "scoring_metadata",
    "scoring_label",
)


@pytest.mark.parametrize("name", _REMOVED_RISK_MODEL)
def test_x1_risk_model_names_are_removed(name) -> None:
    from arri import risk_model

    assert not hasattr(risk_model, name), f"X1: arri.risk_model.{name} is still there"


def test_x1_subscription_score_function_is_removed() -> None:
    from arri import analysis_api, main

    assert not hasattr(main, "calculate_subscription_risk_scores"), "X1: main.calculate_subscription_risk_scores is still there"
    assert not hasattr(analysis_api, "calculate_subscription_risk_scores")


def test_x1_weights_file_is_removed() -> None:
    assert not (_PKG / "config" / "risk_weights.json").exists(), "X1: config/risk_weights.json is still in the package"


def test_x1_risk_config_has_no_weights() -> None:
    from arri.config_loader import RiskConfig, load_risk_config

    names = {f.name for f in dataclasses.fields(RiskConfig)}
    removed = {"custom_weights", "role_weights", "scope_weights", "principal_modifiers", "severity_thresholds", "cumulative_severity_thresholds"}
    assert not (names & removed), f"X1: RiskConfig still has {sorted(names & removed)}"
    cfg = load_risk_config()
    assert isinstance(cfg.role_taxonomy, dict), "X1: the taxonomy stays"


def test_x1_explain_role_gives_no_weight(monkeypatch, tmp_path) -> None:
    from arri import analysis_api

    js.clean_env(monkeypatch, tmp_path)
    monkeypatch.setenv("ARRI_DEMO", "1")
    js.block_network(monkeypatch)
    out = analysis_api.explain_role("Owner")
    assert "role_weight" not in out, f"X1: explain_role gives role_weight: {out.get('role_weight')!r}"
    assert out["classification"] == "privilege_escalation"


def test_x1_no_package_module_reads_the_weights() -> None:
    hits = []
    for path in _PKG.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for word in ("risk_weights.json", "role_weights", "scope_weights", "principal_modifiers", "severity_thresholds"):
            if word in text:
                hits.append(f"{path.relative_to(_ROOT)}: {word}")
    assert not hits, f"X1: the package still uses the weights: {hits}"


# ===========================================================================
# X2. ARRI_RISK_WEIGHTS is ignored with one line
# ===========================================================================

_OPENED: list[str] = []
_WATCH: dict = {"on": False}


def _audit(event, args) -> None:
    if _WATCH["on"] and event == "open" and args and isinstance(args[0], (str, bytes, Path)):
        _OPENED.append(str(args[0]))


sys.addaudithook(_audit)


@pytest.fixture
def weights_file(tmp_path) -> Path:
    path = tmp_path / "judge_weights.json"
    path.write_text("{ judge: this is not JSON", encoding="utf-8")
    return path


def test_x2_cli_prints_one_line_and_continues(monkeypatch, tmp_path, capsys, weights_file) -> None:
    _OPENED.clear()
    _WATCH["on"] = True
    try:
        run = js.run_cli_demo(monkeypatch, tmp_path, capsys, env={"ARRI_RISK_WEIGHTS": str(weights_file)})
    finally:
        _WATCH["on"] = False
    assert run.code in (0, None), f"X2: the CLI stopped with {run.code}: {run.err[-1500:]}"
    assert run.err.count(js.WEIGHTS_LINE) == 1, f"X2: stderr has the line {run.err.count(js.WEIGHTS_LINE)} times: {run.err[-1500:]}"
    assert js.WEIGHTS_LINE not in run.out, "X2: the line is on stdout"
    assert run.report()["principals"], "X2: the CLI did not continue to the report"
    assert not [p for p in _OPENED if Path(p).name == weights_file.name], "X2: ARRI read the ARRI_RISK_WEIGHTS file"


def test_x2_missing_file_also_continues(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys, env={"ARRI_RISK_WEIGHTS": str(tmp_path / "judge-absent.json")})
    assert run.code in (0, None), f"X2: the CLI stopped with {run.code}: {run.err[-1500:]}"
    assert run.err.count(js.WEIGHTS_LINE) == 1


def test_x2_run_analysis_prints_one_line(monkeypatch, tmp_path, capsys, weights_file) -> None:
    from arri import analysis_api

    js.clean_env(monkeypatch, tmp_path)
    monkeypatch.setenv("ARRI_DEMO", "1")
    monkeypatch.setenv("ARRI_RISK_WEIGHTS", str(weights_file))
    js.block_network(monkeypatch)
    capsys.readouterr()
    result = analysis_api.run_analysis(None, top_n=3)
    out, err = capsys.readouterr()
    assert result["principals"], "X2: the analysis did not continue"
    assert err.count(js.WEIGHTS_LINE) == 1, f"X2: stderr: {err[-1000:]}"
    assert js.WEIGHTS_LINE not in out, "X2: the line is on stdout (the MCP transport uses stdout)"


def test_x2_no_line_without_the_variable(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert js.WEIGHTS_LINE not in run.err + run.out


# ===========================================================================
# X3. ORDERING_SOURCES
# ===========================================================================


def test_x3_ordering_sources_are_the_tier_sources() -> None:
    from arri.risk_model import ORDERING_SOURCES

    urls = [s["url"] for s in ORDERING_SOURCES]
    assert set(urls) == {js.L1_URL, js.DEFENDER_URL, js.EXPOSURE_URL} and len(urls) == 3, urls
    for s in ORDERING_SOURCES:
        assert s.get("claim"), s
        assert not re.search(r"score|weight", s["claim"], re.I), f"X3: a source claim names a score or a weight: {s['claim']!r}"


# ===========================================================================
# X4. No severity or score label in the output
# ===========================================================================


def test_x4_cli_output(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    assert run.code in (0, None), run.err[-1500:]
    hits = x4_hits(run.out + "\n" + run.err)
    assert not hits, f"X4: the CLI output has these labels: {hits[:10]}"


def test_x4_cli_ai_selection_list(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_demo(monkeypatch, tmp_path, capsys, model=True)
    assert "AI ENRICHMENT SELECTION" in run.out, run.out[-2000:]
    hits = x4_hits(run.out + "\n" + run.err)
    assert not hits, f"X4: the CLI output with the AI step has these labels: {hits[:10]}"


def test_x4_report_and_pdf(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    text = json.dumps(run.report, indent=1)
    hits = x4_hits(text)
    assert not hits, f"X4: the report has these labels: {hits[:10]}"
    pdf = "\n".join(js.pdf_texts(monkeypatch, run.report_path))
    hits = x4_hits(pdf)
    assert not hits, f"X4: the PDF has these labels: {hits[:10]}"


def test_x4_run_analysis_result(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path, save_report=False)
    hits = x4_hits(json.dumps(run.result, indent=1))
    assert not hits, f"X4: run_analysis gives these labels: {hits[:10]}"


def test_x4_readme() -> None:
    text = (_ROOT / "README.md").read_text(encoding="utf-8")
    hits = x4_hits(text, extra_exempt=re.compile(README_CHANGE_LINE.pattern + r"|priority|effort", re.I))
    assert not hits, f"X4: the README has these labels: {hits[:10]}"
