"""
Stage 2 judge tests for contract S2 (demo mode) and S3 (the AI step).

These tests do not call Azure and do not use the network. Each test starts
`arri --demo` in a subprocess with a guard (tests/fixtures/stage2/sitecustomize.py).
The guard blocks sockets and DNS, makes each azure.identity credential class
fail, and records each file open and each subprocess start.

Start the tests from the root of the repository, after an editable install:

    .venv/bin/pip install -e .
    .venv/bin/python -m tests.test_stage2_demo

pytest also finds these tests.

How the judge reads the contract:
- S2 "reads no file outside the package and the working directory's reports/".
  The test flags a read of a file in these places only: under ~/.azure; in the
  repository but not under src/arri/ (or the install metadata, .venv/, or the
  guard folder); in the working directory but not under reports/. Reads in the
  Python install (standard library, site-packages) are allowed. The file that
  ARRI_LLM_CONFIG names is allowed, because the test gives it.
- S2 "the demo principal names appear": the CLI prints only the top 10
  principals. The builder may add more principals. Thus the CLI test checks
  only the names that rank high (demo-owner, demo-stacker) and the two
  subscription names. tests/test_stage2_mcp.py checks all 7 principals.
- S2 "after the report: the AI step, then the PDF question, then the
  remediation question". The test checks this order in the output. It finds
  the PDF question by the text "PDF" and the remediation question by the text
  "remediation" (case-insensitive). The exact words are not in the contract.
- S3 "no model is configured": the test sets ARRI_LLM_CONFIG to a JSON file
  without base_url and removes LLM_BASE_URL. Then "AI ENRICHMENT SELECTION"
  must not appear.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_PKG = _ROOT / "src" / "arri"
_GUARD_DIR = _ROOT / "tests" / "fixtures" / "stage2"
_BIN = Path(sys.executable).parent

# Subscriptions: 0 (all). AI step: S (skip). PDF: N. Remediation: N.
_DEMO_INPUT = "0\nS\nN\nN\n"

_NO_MODEL_TEXT = "No AI model is configured"
_OLLAMA_TEXT = "LLM_BASE_URL=http://localhost:11434/v1"
_SELECTION_TEXT = "AI ENRICHMENT SELECTION"
# Stage 3c, A1: the packaged config/llm.json gives no endpoint. A test that
# needs the questions of the AI step sets this local model. No test sends a
# request to it.
_LOCAL_MODEL_CONFIG = {"base_url": "http://127.0.0.1:9/v1", "model": "judge-model"}


def _real(path: str | Path) -> str:
    return os.path.realpath(str(path))


def _under(path: str, folder: str | Path) -> bool:
    folder = _real(folder)
    return path == folder or path.startswith(folder.rstrip(os.sep) + os.sep)


def _is_read(detail: dict) -> bool:
    mode = detail.get("mode")
    if isinstance(mode, str):
        return not any(ch in mode for ch in "wax+")
    flags = detail.get("flags")
    if isinstance(flags, int):
        return flags & (os.O_WRONLY | os.O_RDWR) == 0
    return True


def _command() -> list[str]:
    script = _BIN / "arri"
    if script.exists():
        return [str(script), "--demo"]
    return [sys.executable, "-m", "arri.main", "--demo"]


class DemoRun:
    """The result of one guarded `arri --demo` run."""

    def __init__(self, returncode, stdout, stderr, events, workdir, home):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.events = events
        self.workdir = workdir
        self.home = home
        self.reports = sorted(
            p for p in Path(workdir, "reports").glob("*.json")
            if not p.name.startswith("remediation_audit")
        ) if Path(workdir, "reports").is_dir() else []
        self.report_data = [json.loads(p.read_text(encoding="utf-8")) for p in self.reports]

    def detail(self) -> str:
        return (
            f"rc={self.returncode}\n--- stdout (tail) ---\n{self.stdout[-3000:]}"
            f"\n--- stderr (tail) ---\n{self.stderr[-3000:]}"
        )


def _run_demo(
    stdin: str = _DEMO_INPUT,
    llm_config: dict | None = None,
    extra_env: dict | None = None,
    extra_args: list[str] | None = None,
) -> DemoRun:
    """Run the demo in a new temporary working directory with the guard."""
    tmp = tempfile.TemporaryDirectory()
    base = Path(tmp.name)
    workdir = base / "work"
    home = base / "home"
    cfgdir = base / "cfg"
    for folder in (workdir, home, cfgdir):
        folder.mkdir()
    log = base / "guard.log"

    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("AZURE_", "LLM_", "ARRI_", "PYTHON", "MSI_", "IDENTITY_"))
    }
    env.update(
        {
            "PYTHONPATH": str(_GUARD_DIR),
            "PYTHONDONTWRITEBYTECODE": "1",
            "ARRI_TEST_GUARD": "1",
            "ARRI_TEST_GUARD_LOG": str(log),
            "HOME": str(home),
            # T1: a temporary state folder, never the real ~/.arri.
            "ARRI_STATE_DIR": str(home / ".arri-state"),
            "NO_COLOR": "1",
        }
    )
    if llm_config is not None:
        cfg_path = cfgdir / "llm.json"
        cfg_path.write_text(json.dumps(llm_config), encoding="utf-8")
        env["ARRI_LLM_CONFIG"] = str(cfg_path)
    if extra_env:
        env.update(extra_env)

    try:
        result = subprocess.run(
            _command() + (extra_args or []),
            cwd=workdir,
            env=env,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=180,
        )
        events = []
        if log.exists():
            events = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l]
        run = DemoRun(result.returncode, result.stdout, result.stderr, events, workdir, home)
        run._tmp = tmp  # Keep the folder until the run object goes away.
        run._cfgdir = cfgdir
        return run
    except Exception:
        tmp.cleanup()
        raise


def _assert_guard_clean(run: DemoRun) -> None:
    """Fail on any network, credential or az event, and on a bad file read."""
    net = [e for e in run.events if e["kind"] in ("connect", "getaddrinfo")]
    assert not net, f"the demo tried to use the network: {net[:5]}"
    cred = [e for e in run.events if e["kind"] == "credential"]
    assert not cred, f"the demo built an azure.identity credential: {cred[:5]}"
    procs = [e for e in run.events if e["kind"] == "popen"]
    az = [e for e in procs if re.search(r"\baz(\.cmd|\.exe)?\b", e["detail"])]
    assert not az, f"the demo started the az CLI: {az[:5]}"

    real_home_azure = Path(os.path.expanduser("~")) / ".azure"
    allowed_in_repo = [_PKG, _ROOT / ".venv", _GUARD_DIR]
    allowed_in_repo += list((_ROOT / "src").glob("*.egg-info"))
    allowed_in_repo += list((_ROOT / "src").glob("*.dist-info"))
    work = _real(run.workdir)
    bad = []
    for event in run.events:
        if event["kind"] != "open" or not _is_read(event["detail"]):
            continue
        path = _real(event["detail"]["path"])
        if _under(path, real_home_azure) or _under(path, Path(run.home) / ".azure"):
            bad.append(path)
        elif _under(path, work):
            if not _under(path, Path(work) / "reports"):
                bad.append(path)
        elif _under(path, _ROOT):
            if not any(_under(path, folder) for folder in allowed_in_repo):
                bad.append(path)
    assert not bad, f"the demo read files outside the package and reports/: {sorted(set(bad))[:10]}"


def _index(text: str, needle: str, start: int = 0, fold: bool = False) -> int:
    if fold:
        return text.lower().find(needle.lower(), start)
    return text.find(needle, start)


# ---------------------------------------------------------------------------
# S2: demo run
# ---------------------------------------------------------------------------


def test_demo_runs_offline_and_writes_report() -> None:
    run = _run_demo()
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)

    out = run.stdout
    assert "demo-owner" in out, "demo-owner is not in the demo output\n" + run.detail()
    assert "demo-stacker" in out, "demo-stacker is not in the demo output\n" + run.detail()
    assert "demo-sub-prod" in out and "demo-sub-dev" in out, (
        "the demo subscription names are not in the output\n" + run.detail()
    )
    assert "Subscriptions analyzed: 2" in out, "input 0 did not select both subscriptions"

    assert run.reports, f"no report JSON in {run.workdir}/reports/"
    names = {p.get("name") for p in run.report_data[-1].get("principals", [])}
    assert "demo-owner" in names, f"report principals: {sorted(n for n in names if n)}"
    sub_names = {
        s.get("name") for s in run.report_data[-1].get("metadata", {}).get("subscriptions_analyzed", [])
    }
    assert sub_names == {"demo-sub-prod", "demo-sub-dev"}, f"report subscriptions: {sub_names}"


def test_demo_step_order_ai_then_pdf_then_remediation() -> None:
    # Stage 3c, A6: the AI step asks only when a model is set.
    run = _run_demo(llm_config=_LOCAL_MODEL_CONFIG)
    assert run.returncode == 0, run.detail()
    out = run.stdout
    report_at = _index(out, "Report saved")
    if report_at < 0:
        report_at = _index(out, "reports", fold=True)
    assert report_at >= 0, "the demo did not say where it saved the report"
    ai_at = _index(out, _SELECTION_TEXT, report_at)
    assert ai_at > report_at, "the AI step is not after the report\n" + run.detail()
    pdf_at = _index(out, "PDF", ai_at, fold=True)
    assert pdf_at > ai_at, "the PDF question is not after the AI step\n" + run.detail()
    rem_at = _index(out, "remediation", pdf_at, fold=True)
    assert rem_at > pdf_at, "the remediation question is not after the PDF question"


def test_demo_empty_line_selects_all_subscriptions() -> None:
    run = _run_demo(stdin="\nS\nN\nN\n")
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)
    assert "Subscriptions analyzed: 2" in run.stdout, (
        "an empty line did not select both subscriptions\n" + run.detail()
    )


def test_demo_still_asks_for_subscriptions() -> None:
    # Input 1 selects one subscription. Thus the CLI must ask, and must obey.
    run = _run_demo(stdin="1\nS\nN\nN\n")
    assert run.returncode == 0, run.detail()
    assert "Subscriptions analyzed: 1" in run.stdout, (
        "input 1 did not select one subscription\n" + run.detail()
    )


def test_demo_remediation_runs_offline() -> None:
    # Answer y to the remediation question. The engine must use a fake client.
    # Stage 3c, A6: the second answer (S) is for the AI step. That question
    # comes only when a model is set.
    run = _run_demo(stdin="0\nS\nN\ny\nS\n", llm_config=_LOCAL_MODEL_CONFIG)
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)


def test_demo_remediation_with_flag_runs_offline() -> None:
    run = _run_demo(
        stdin="0\nS\nN\ny\nS\n", llm_config=_LOCAL_MODEL_CONFIG, extra_args=["--allow-remove-assignments"]
    )
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)


# ---------------------------------------------------------------------------
# S3: the AI step
# ---------------------------------------------------------------------------


def test_no_model_prints_one_line_and_continues() -> None:
    run = _run_demo(llm_config={"model": "none", "max_tokens": 10})
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)
    lines = [l for l in run.stdout.splitlines() if _NO_MODEL_TEXT in l]
    assert lines, f"no line contains {_NO_MODEL_TEXT!r}\n" + run.detail()
    assert any(_OLLAMA_TEXT in l for l in lines), (
        f"the 'no model' line does not name {_OLLAMA_TEXT!r}: {lines}"
    )
    assert _SELECTION_TEXT not in run.stdout, "the AI selection showed with no model configured"
    no_model_at = run.stdout.find(_NO_MODEL_TEXT)
    pdf_at = _index(run.stdout, "PDF", no_model_at, fold=True)
    assert pdf_at > no_model_at, "the CLI did not continue to the PDF question"
    assert run.reports, "no report was written in the 'no model' case"


def test_config_file_base_url_shows_selection() -> None:
    run = _run_demo(llm_config={"base_url": "http://127.0.0.1:9/v1", "model": "judge-model"})
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)
    assert _SELECTION_TEXT in run.stdout, run.detail()
    assert _NO_MODEL_TEXT not in run.stdout, "the 'no model' line showed with a base_url"


def test_env_base_url_shows_selection() -> None:
    run = _run_demo(
        llm_config={"model": "judge-model"},
        extra_env={"LLM_BASE_URL": "http://127.0.0.1:9/v1", "LLM_MODEL": "judge-model"},
    )
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)
    assert _SELECTION_TEXT in run.stdout, run.detail()
    assert _NO_MODEL_TEXT not in run.stdout, "the 'no model' line showed with LLM_BASE_URL set"


def test_committed_config_has_no_endpoint_and_shows_no_selection() -> None:
    # Stage 3c, A1: the committed config gives no endpoint. Thus a run with
    # no setting has no model, and the AI step asks nothing.
    committed = _PKG / "config" / "llm.json"
    assert committed.is_file(), "src/arri/config/llm.json is missing"
    data = json.loads(committed.read_text(encoding="utf-8"))
    assert not str(data.get("base_url") or "").strip(), "the committed config/llm.json gives an endpoint"
    run = _run_demo(stdin="0\nN\nN\n")
    assert run.returncode == 0, run.detail()
    _assert_guard_clean(run)
    assert _NO_MODEL_TEXT in run.stdout, run.detail()
    assert _SELECTION_TEXT not in run.stdout, "the AI selection showed with no model configured\n" + run.detail()


def test_help_has_no_enrich_flag() -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "ARRI_"))}
    with tempfile.TemporaryDirectory() as tmp:
        # T1: a temporary state folder, never the real ~/.arri.
        env["ARRI_STATE_DIR"] = str(Path(tmp) / "state")
        cmd = _command()[:-1] + ["--help"]
        result = subprocess.run(
            cmd, cwd=tmp, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=120,
        )
    assert result.returncode == 0, result.stderr[-2000:]
    flags = set(re.findall(r"--[A-Za-z][\w-]*", result.stdout))
    gate = sorted(
        f for f in flags
        if "enrich" in f.lower() or re.fullmatch(r"--(no-|skip-|with-)?(ai|llm|model)", f.lower())
    )
    assert not gate, f"a flag gates the AI step: {gate}"


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 demo assertions passed")
