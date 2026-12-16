"""
Judge tests for the v0.1.1 fixes (change request CR-11, sections X1 to X6).

The tests do not call Azure and do not use the network. They use the seams
of the other judge tests:
- judge_support.Isolation (stage 3a): no Azure, LLM or ARRI variables from
  the user, ARRI_REPORTS_DIR in a temporary folder, the working directory in
  a different empty temporary folder, the stage 2 guard (loopback only), and
  an AuthorizationManagementClient that raises when code builds one.
- A fake input() that answers by the prompt text. The answer EOF makes
  input() raise EOFError, as input() does when stdin is closed.
- main.main() in this process with sys.argv ["arri", "--demo"]. The demo
  tenant of the package replaces Azure.
- The in-process FastMCP Client on the server in arri.mcp_server (demo).
- judge_support.run_demo for the two CI inputs of X5d (a guarded subprocess).

No test reads LLM_API_KEY. No test answers y to an AI question.

How the judge reads the contract:
- X1 (severity first, then score) is removed: v0.3.0 (CR-17 X1) removes the
  score and the severity. tests/test_v030_cr17_ranking.py pins the new order.
- X2 and X3 (the remediation engine and its audit file) are removed: CR-18
  K4 removes the engine.
- X4b: the endpoint line and the CLI AI block contain no "stay" or "stays".
  In the two module docstrings, no sentence says that data stays (or a
  thing keeps data) in a network or on a machine. A sentence with "not",
  "cannot", "never" or "whether" does not count, because it does not make
  the claim.
- X5: "counts as N" and "counts as S" mean the same printed result and the
  same next question as the answer N or S. X5c: the message after the
  subscription question contains the word "input" (case is ignored), the
  exit code is 1, and no report is written.
"""

from __future__ import annotations

import builtins
import contextlib
import importlib
import importlib.util
import io
import json
import re
import sys
import tomllib
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SUPPORT = _ROOT / "tests" / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_v011", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

EOF = object()

_SUBS_Q = "Select subscriptions to analyze"
_KEY_Q = "Continue without a key"
_PROCEED_Q = "Proceed with AI enrichment"
_PDF_Q = "Export report as PDF"
_SELECT_Q = "> "

@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


class Answers:
    """
    A fake input(). It answers by the prompt text.

    answers: a list of (prompt part, answer). The first part that is in the
    prompt selects the answer. A list as the answer gives one item for each
    call, and the last item after that. The answer EOF raises EOFError.
    """

    def __init__(self, answers, out: io.StringIO):
        self.answers = [(k, list(v) if isinstance(v, list) else [v]) for k, v in answers]
        self.out = out
        self.prompts: list[str] = []
        self.at_prompt: list[int] = []

    def __call__(self, prompt=""):
        prompt = str(prompt)
        self.prompts.append(prompt)
        # A user at a terminal ends the answer with a new line.
        self.out.write(prompt + "\n")
        self.at_prompt.append(len(self.out.getvalue()))
        if len(self.prompts) > 40:
            raise RuntimeError("judge: too many input() calls")
        for part, values in self.answers:
            if part in prompt:
                value = values.pop(0) if len(values) > 1 else values[0]
                if value is EOF:
                    raise EOFError
                return value
        raise AssertionError(f"judge: no answer for the prompt {prompt!r}")

    def asked(self, part: str) -> bool:
        return any(part in p for p in self.prompts)


class MainRun:
    def __init__(self, out, err, code, answers, reports):
        self.out = out
        self.err = err
        self.code = code
        self.answers = answers
        self.reports = reports

    @property
    def text(self) -> str:
        return self.out + "\n" + self.err

    def detail(self) -> str:
        return (
            f"exit code {self.code}\nprompts {self.answers.prompts}\n--- stdout (tail) ---\n"
            f"{self.out[-4000:]}\n--- stderr (tail) ---\n{self.err[-2000:]}"
        )

    def report(self) -> dict:
        files = sorted(self.reports.glob("rbac_risk_*.json")) if self.reports.is_dir() else []
        assert len(files) == 1, f"expected one report file, found {files}\n" + self.detail()
        return json.loads(files[0].read_text(encoding="utf-8"))


def _run_main(iso, answers, monkeypatch) -> MainRun:
    """Run main.main() with --demo in this process. Catch SystemExit only."""
    main = importlib.import_module("arri.main")
    out = io.StringIO()
    err = io.StringIO()
    fake = Answers(answers, out)
    monkeypatch.setattr(builtins, "input", fake)
    monkeypatch.setattr(sys, "argv", ["arri", "--demo"])
    code = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            main.main()
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    return MainRun(out.getvalue(), err.getvalue(), code, fake, iso.reports)


def _write_llm_config(iso, body: dict) -> None:
    path = iso.tmp / "llm_judge.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    iso.mp.setenv("ARRI_LLM_CONFIG", str(path))


def _assert_ok(run: MainRun) -> None:
    assert run.code == 0, run.detail()
    assert "Traceback" not in run.text, run.detail()


# ---------------------------------------------------------------------------
# X2, X3: removed. CR-18 K4 removed the remediation engine and its audit
# file. See test_v030_cr18_no_remediation.py.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# X4: the endpoint label does not say where the data stays
# ---------------------------------------------------------------------------

_LOCAL_HOSTS = ["localhost", "127.0.0.1", "[::1]", "10.0.0.5", "192.168.1.5"]
_REMOTE_HOSTS = ["example.com", "8.8.8.8", "10.example.com"]


def _cfg(host: str):
    from arri.llm_client import LLMConfig

    return LLMConfig(base_url=f"http://{host}:8000/v1", model="judge-model")


@pytest.mark.parametrize("host", _LOCAL_HOSTS)
def test_x4a_local_label_is_local_address(host) -> None:
    cfg = _cfg(host)
    assert cfg.is_local, f"setup: {host} must be local"
    assert cfg.describe_endpoint() == f"judge-model via http://{host}:8000/v1 (local address)"


@pytest.mark.parametrize("host", _REMOTE_HOSTS)
def test_x4a_remote_label_does_not_change(host) -> None:
    cfg = _cfg(host)
    assert not cfg.is_local, f"setup: {host} must be remote"
    assert cfg.describe_endpoint() == f"judge-model via http://{host}:8000/v1 (remote)"


@pytest.mark.parametrize("host", _LOCAL_HOSTS + _REMOTE_HOSTS)
def test_x4b_label_makes_no_data_claim(host) -> None:
    line = _cfg(host).describe_endpoint().lower()
    assert "stay" not in line, line
    assert "network" not in line and "machine" not in line, line


_CLAIM = re.compile(r"\b(stay|stays|keep|keeps)\b[^.]*\b(network|machine)\b", re.IGNORECASE | re.DOTALL)
_NEGATION = re.compile(r"\b(not|cannot|never|whether)\b", re.IGNORECASE)


def _claims(doc: str) -> list[str]:
    text = " ".join((doc or "").split())
    return [s for s in re.split(r"(?<=[.!?])\s+", text) if _CLAIM.search(s) and not _NEGATION.search(s)]


@pytest.mark.parametrize("module", ["arri.llm_client", "arri.ai_enrichment"])
def test_x4b_module_docstring_makes_no_data_claim(module) -> None:
    doc = importlib.import_module(module).__doc__
    assert doc, f"{module} has no docstring"
    assert _claims(doc) == [], _claims(doc)


def test_x4b_cli_endpoint_screen(iso, monkeypatch) -> None:
    fake = js.FakeModel()
    with fake:
        iso.use_model(fake)
        run = _run_main(
            iso,
            [(_SUBS_Q, "0"), (_SELECT_Q, "1"), (_PROCEED_Q, "n"), (_PDF_Q, "N")],
            monkeypatch,
        )
    _assert_ok(run)
    assert fake.requests == [], "answer n sent a request"
    block = js.ai_block(run.out)
    assert f"  {js.FAKE_MODEL_NAME} via {fake.base_url} (local address)" in block.splitlines(), block
    assert "stay" not in block.lower(), block


def test_x4c_dry_run_field_stays(iso) -> None:
    # Out of scope: the MCP dry-run field data_leaves_machine stays.
    from arri import engine
    from arri.llm_client import LLMConfig

    report = {"metadata": {}, "subscriptions": [], "principals": []}
    loopback = engine.enrichment_plan(report, None, LLMConfig(base_url="http://127.0.0.1:9/v1", model="m"))
    assert loopback["data_leaves_machine"] is False
    lan = engine.enrichment_plan(report, None, LLMConfig(base_url="http://10.0.0.5:9/v1", model="m"))
    assert lan["data_leaves_machine"] is True
    assert lan["is_local"] is True


# ---------------------------------------------------------------------------
# X5: a closed stdin at a question gives no traceback
# ---------------------------------------------------------------------------


def test_x5c_subscriptions_eof_stops_with_code_1(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, EOF)], monkeypatch)
    assert run.code == 1, run.detail()
    assert "Traceback" not in run.text, run.detail()
    assert run.answers.prompts and _SUBS_Q in run.answers.prompts[-1], run.detail()
    assert len(run.answers.prompts) == 1, run.detail()
    after = run.out[run.answers.at_prompt[0]:] + "\n" + run.err
    assert "input" in after.lower(), run.detail()
    assert "Analyzing" not in run.out, "end of input selected subscriptions\n" + run.detail()
    files = list(run.reports.glob("rbac_risk_*.json")) if run.reports.is_dir() else []
    assert files == [], files


def test_x5c_empty_line_still_selects_all(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, ""), (_PDF_Q, "N")], monkeypatch)
    _assert_ok(run)
    assert "Analyzing 2 subscription(s)" in run.out, run.detail()


def test_x5a_pdf_eof_counts_as_n(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, EOF)], monkeypatch)
    _assert_ok(run)
    assert "PDF report saved" not in run.out
    assert list(run.reports.glob("*.pdf")) == []



def test_x5a_all_main_questions_eof(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, EOF)], monkeypatch)
    _assert_ok(run)
    assert run.answers.asked(_PDF_Q), run.detail()


def test_x5b_principal_selection_eof_counts_as_s(iso, monkeypatch) -> None:
    fake = js.FakeModel()
    with fake:
        iso.use_model(fake)
        run = _run_main(
            iso,
            [(_SUBS_Q, "0"), (_SELECT_Q, EOF), (_PDF_Q, "N")],
            monkeypatch,
        )
    _assert_ok(run)
    assert fake.requests == []
    assert "AI enrichment skipped." in run.out.splitlines(), run.detail()
    assert not run.answers.asked(_PROCEED_Q), run.detail()
    assert run.answers.asked(_PDF_Q), run.detail()


def test_x5a_proceed_eof_counts_as_n(iso, monkeypatch) -> None:
    fake = js.FakeModel()
    with fake:
        iso.use_model(fake)
        run = _run_main(
            iso,
            [(_SUBS_Q, "0"), (_SELECT_Q, "0"), (_PROCEED_Q, EOF), (_PDF_Q, "N")],
            monkeypatch,
        )
    _assert_ok(run)
    assert fake.requests == [], "end of input at Proceed sent a request"
    assert "AI enrichment cancelled." in run.out.splitlines(), run.detail()
    assert run.answers.asked(_PDF_Q), run.detail()


def test_x5a_continue_without_key_eof_counts_as_n(iso, monkeypatch) -> None:
    _write_llm_config(iso, {"base_url": "https://judge-remote.invalid/v1", "model": js.FAKE_MODEL_NAME})
    run = _run_main(
        iso,
        [(_SUBS_Q, "0"), (_KEY_Q, EOF), (_SELECT_Q, "S"), (_PDF_Q, "N")],
        monkeypatch,
    )
    _assert_ok(run)
    assert run.answers.asked(_KEY_Q), "setup: ARRI did not ask about the key\n" + run.detail()
    assert "AI enrichment skipped." in run.out.splitlines(), run.detail()
    assert not any(p == _SELECT_Q for p in run.answers.prompts), run.detail()
    assert run.answers.asked(_PDF_Q), run.detail()




@pytest.mark.parametrize("stdin", ["0\nS\nN\nN\n", "0\nn\nn\n"])
def test_x5d_ci_demo_inputs_still_work(stdin) -> None:
    run = js.run_demo(stdin)
    assert run.returncode == 0, run.detail()
    assert "Traceback" not in run.stdout + run.stderr, run.detail()
    # CR-17 J13: the heading is "TENANT-LEVEL ACCESS SUMMARY".
    assert "TENANT-LEVEL ACCESS SUMMARY" in run.stdout
    assert "demo-owner" in run.stdout
    assert len(run.reports) == 1, run.detail()
    bad = js.bad_network_events(run.events)
    assert not bad, bad[:5]


@pytest.mark.parametrize("answer", ["n", "N", "", "x", "no"])
def test_x5d_other_answers_do_not_change(iso, monkeypatch, answer) -> None:
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, answer)], monkeypatch)
    _assert_ok(run)
    assert "PDF report saved" not in run.out


# ---------------------------------------------------------------------------
# X6: version
# ---------------------------------------------------------------------------


def test_x6a_version_in_pyproject() -> None:
    data = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    # CR-17 J14: the version is 0.3.0.
    assert data["project"]["version"] == "0.3.0", data["project"]["version"]


def test_x6a_version_in_package() -> None:
    import arri

    # CR-17 J14: the version is 0.3.0.
    assert arri.__version__ == "0.3.0", arri.__version__
