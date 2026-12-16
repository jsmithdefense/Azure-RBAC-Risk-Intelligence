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
- A fake authorization client for the remediation engine, given through the
  client_factory argument of run_remediation_engine.
- judge_support.run_demo for the two CI inputs of X5d (a guarded subprocess).

No test reads LLM_API_KEY. No test answers y to an AI question.

How the judge reads the contract:
- X1 (severity first, then score) is removed: v0.3.0 (CR-17 X1) removes the
  score and the severity. tests/test_v030_cr17_ranking.py pins the new order.
- X2b: the UNVERIFIED line must contain "delet" (delete ran) and
  "azure portal" (case is ignored). The text "SUCCESS" is not in the output.
- X2c: the summary line is "  Unverified:" and a number.
- X3: the audit file is looked for in ARRI_REPORTS_DIR. The working
  directory must get no reports/ folder when ARRI_REPORTS_DIR is set.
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
from types import SimpleNamespace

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
_REM_Q = "Run remediation engine"
_EXEC_Q = "Execute this remediation"
_SELECT_Q = "> "

@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


@pytest.fixture
def iso_rem(monkeypatch, tmp_path):
    """Isolation for the remediation engine. No demo mode."""
    ctx = js.Isolation(monkeypatch, tmp_path, demo=False).start()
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
# Fake authorization client for the remediation engine (X2, X3, X5)
# ---------------------------------------------------------------------------

_SUB = "00000000-0000-0000-0000-000000000051"
_USER = "00000000-0000-0000-0000-000000000052"
_ROLE_GUID = "00000000-0000-0000-0000-000000000053"
_ASSIGN_NAME = "00000000-0000-0000-0000-000000000054"
_SCOPE = f"/subscriptions/{_SUB}"


class _Obj:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class FakeWorld:
    """
    One Owner assignment of one user at subscription scope.

    fail_reads_after: list_for_scope raises from this call number on (1 is
    the first call). None: it never raises.
    fail_delete: delete raises.
    """

    def __init__(self, fail_reads_after=None, fail_delete=False):
        self.fail_reads_after = fail_reads_after
        self.fail_delete = fail_delete
        self.reads = 0
        self.deletes: list[tuple] = []
        role_def = f"{_SCOPE}/providers/Microsoft.Authorization/roleDefinitions/{_ROLE_GUID}"
        self.assignment = _Obj(
            name=_ASSIGN_NAME,
            id=f"{_SCOPE}/providers/Microsoft.Authorization/roleAssignments/{_ASSIGN_NAME}",
            scope=_SCOPE,
            principal_id=_USER,
            principal_type="User",
            role_definition_id=role_def,
        )
        self.removed = False

    def factory(self, credential=None, subscription_id=None, *args, **kwargs):
        return SimpleNamespace(
            role_assignments=_FakeAssignments(self),
            role_definitions=_FakeDefinitions(),
        )


class _FakeAssignments:
    def __init__(self, world: FakeWorld):
        self._w = world

    def list_for_scope(self, scope, filter=None, **kwargs):
        self._w.reads += 1
        if self._w.fail_reads_after is not None and self._w.reads >= self._w.fail_reads_after:
            raise RuntimeError("judge: the read of the assignments failed")
        return iter([] if self._w.removed else [self._w.assignment])

    def delete(self, scope, name, **kwargs):
        self._w.deletes.append(("delete", scope, name))
        if self._w.fail_delete:
            raise RuntimeError("judge: delete failed")
        self._w.removed = True

    def delete_by_id(self, assignment_id, **kwargs):
        self._w.deletes.append(("delete_by_id", assignment_id))
        if self._w.fail_delete:
            raise RuntimeError("judge: delete failed")
        self._w.removed = True


class _FakeDefinitions:
    def get_by_id(self, role_id, **kwargs):
        return _Obj(id=role_id, name=_ROLE_GUID, role_name="Owner", permissions=[])


def _remove_action() -> dict:
    return {
        "action_type": "remove_role_assignment",
        "title": "Remove judge Owner",
        "priority": "CRITICAL",
        "effort": "Low",
        "parameters": {
            "subscription_id": _SUB,
            "scope": _SCOPE,
            "principal_id": _USER,
            "principal_type": "User",
            "role_name": "Owner",
        },
    }


def _pim_action() -> dict:
    return {
        "action_type": "convert_to_pim_eligible",
        "title": "Convert judge Owner to eligible",
        "priority": "HIGH",
        "effort": "Low",
        "parameters": {
            "subscription_id": _SUB,
            "scope": _SCOPE,
            "principal_id": _USER,
            "principal_type": "User",
            "role_name": "Owner",
        },
    }


def _write_report(folder: Path, actions: list[dict]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    principal = {
        "name": "judge-user",
        "type": "User",
        "id": _USER,
        "assignments": [
            {"role": "Owner", "scope": _SCOPE, "scope_type": "subscription", "subscription_id": _SUB}
        ],
        "remediation_actions": actions,
    }
    path = folder / "rbac_risk_judge.json"
    path.write_text(json.dumps({"metadata": {}, "principals": [principal]}), encoding="utf-8")
    return path


class EngineRun:
    def __init__(self, output, answers, world, records, error=None):
        self.output = output
        self.answers = answers
        self.world = world
        self.records = records
        self.error = error

    def record(self, action_type: str) -> dict:
        rows = [r for r in self.records if r.get("action_type") == action_type]
        assert len(rows) == 1, f"expected one audit record for {action_type}, got {rows}\n{self.output[-2000:]}"
        return rows[0]

    def count(self, label: str) -> int:
        m = re.search(rf"^  {re.escape(label)}:\s+(\d+)\s*$", self.output, re.MULTILINE)
        assert m, f"no summary line {label!r}\n{self.output[-2000:]}"
        return int(m.group(1))

    def result_lines(self) -> list[str]:
        return [l for l in self.output.splitlines() if l.startswith("  Result:")]


def _audit_files(iso) -> list[Path]:
    """Audit files in ARRI_REPORTS_DIR and in <cwd>/reports."""
    import os

    folders = [iso.cwd / "reports"]
    value = os.environ.get("ARRI_REPORTS_DIR", "").strip()
    if value:
        folders.append(Path(value).expanduser())
    out: list[Path] = []
    for folder in folders:
        if folder.is_dir():
            out.extend(sorted(folder.glob("remediation_audit_*.json")))
    return out


def _run_engine(iso, actions, world, answers, allow_remove=True) -> EngineRun:
    engine = importlib.import_module("arri.remediation_engine")
    report = _write_report(iso.tmp / "input", actions)
    out = io.StringIO()
    fake = Answers(answers, out)
    iso.mp.setattr(builtins, "input", fake)
    error = None
    with contextlib.redirect_stdout(out):
        try:
            engine.run_remediation_engine(
                str(report), object(), allow_remove=allow_remove, client_factory=world.factory
            )
        except BaseException as exc:  # noqa: BLE001  (the test reports it)
            error = exc
    records: list[dict] = []
    for path in _audit_files(iso):
        data = json.loads(path.read_text(encoding="utf-8"))
        records.extend(data if isinstance(data, list) else [data])
    return EngineRun(out.getvalue(), fake, world, records, error)


def _no_error(run: EngineRun) -> None:
    assert run.error is None, f"the engine raised {run.error!r}\n{run.output[-2000:]}"


# ---------------------------------------------------------------------------
# X2: a delete whose second read fails is "unverified"
# ---------------------------------------------------------------------------


def _unverified_run(iso) -> EngineRun:
    iso.allow_cwd_files = True
    world = FakeWorld(fail_reads_after=2)
    run = _run_engine(iso, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "y")])
    _no_error(run)
    assert len(world.deletes) == 1, f"setup: one delete expected, got {world.deletes}"
    assert world.reads >= 2, "setup: the engine did not read the assignments again"
    return run


def test_x2a_status_is_unverified(iso_rem) -> None:
    run = _unverified_run(iso_rem)
    rec = run.record("remove_role_assignment")
    assert rec["status"] == "unverified", rec
    assert str(rec["error"]).startswith("Validation query failed"), rec
    assert rec["validation_result"] is None, rec


def test_x2b_screen_says_unverified(iso_rem) -> None:
    run = _unverified_run(iso_rem)
    lines = run.result_lines()
    assert len(lines) == 1, lines
    line = lines[0]
    assert line.startswith("  Result: UNVERIFIED"), line
    assert "delet" in line.lower(), line
    assert "azure portal" in line.lower(), line
    assert "SUCCESS" not in run.output, run.output[-2000:]


def test_x2c_summary_counts_unverified(iso_rem) -> None:
    run = _unverified_run(iso_rem)
    assert run.count("Unverified") == 1, run.output[-1500:]
    assert run.count("Succeeded") == 0, run.output[-1500:]
    assert run.count("Failed") == 0, run.output[-1500:]
    assert run.count("Manual/skipped") == 0, run.output[-1500:]


def test_x2d_audit_status_is_unverified(iso_rem) -> None:
    run = _unverified_run(iso_rem)
    rec = run.record("remove_role_assignment")
    assert rec["status"] == "unverified", rec
    assert rec["action_type"] == "remove_role_assignment"


def test_x2e_success_does_not_change(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld()
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "y")])
    _no_error(run)
    rec = run.record("remove_role_assignment")
    assert (rec["status"], rec["error"], rec["validation_result"]) == ("success", None, True), rec
    assert run.result_lines() == ["  Result: SUCCESS — assignment removed and validated."]
    assert run.count("Succeeded") == 1
    assert run.count("Failed") == 0
    assert run.count("Manual/skipped") == 0


def test_x2e_failed_does_not_change(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld(fail_delete=True)
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "y")])
    _no_error(run)
    rec = run.record("remove_role_assignment")
    assert rec["status"] == "failed", rec
    assert str(rec["error"]).startswith("Delete failed:"), rec
    assert run.result_lines() == [f"  Result: FAILED — {rec['error']}"]
    assert run.count("Succeeded") == 0
    assert run.count("Failed") == 1


def test_x2e_failed_first_read_does_not_change(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld(fail_reads_after=1)
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "y")])
    _no_error(run)
    assert world.deletes == []
    rec = run.record("remove_role_assignment")
    assert rec["status"] == "failed", rec
    assert str(rec["error"]).startswith("Failed to list role assignments:"), rec
    assert run.count("Failed") == 1


def test_x2e_manual_does_not_change(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld()
    run = _run_engine(iso_rem, [_pim_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "y")])
    _no_error(run)
    rec = run.record("convert_to_pim_eligible")
    assert rec["status"] == "manual", rec
    assert run.result_lines() == ["  Result: MANUAL — logged to audit file."]
    assert run.count("Succeeded") == 0
    assert run.count("Manual/skipped") == 1
    assert world.deletes == []


def test_x2e_skipped_does_not_change(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld()
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "n")])
    _no_error(run)
    assert world.deletes == []
    assert "  Skipped." in run.output.splitlines()
    assert run.result_lines() == []
    assert run.count("Succeeded") == 0
    assert run.count("Manual/skipped") == 1


def test_x2e_blocked_does_not_change(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld()
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, "y")], allow_remove=False)
    _no_error(run)
    assert world.deletes == []
    assert not run.answers.asked(_EXEC_Q)
    rec = run.record("remove_role_assignment")
    assert rec["status"] == "skipped", rec
    assert rec["error"] == "blocked: needs --allow-remove-assignments", rec
    assert run.count("Manual/skipped") == 1


# ---------------------------------------------------------------------------
# X3: the audit file obeys ARRI_REPORTS_DIR
# ---------------------------------------------------------------------------

_AUDIT_NAME = re.compile(r"^remediation_audit_[0-9]{8}_[0-9]{6}\.json$")


def _blocked_run(iso) -> EngineRun:
    # A blocked remove action writes one audit record and makes no Azure call.
    # Each X3 test examines the working directory itself.
    iso.allow_cwd_files = True
    world = FakeWorld()
    run = _run_engine(iso, [_remove_action()], world, [(_SELECT_Q, "0")], allow_remove=False)
    _no_error(run)
    assert world.deletes == [] and world.reads == 0
    return run


def test_x3a_audit_goes_to_arri_reports_dir(iso_rem) -> None:
    target = iso_rem.tmp / "judge-reports"
    target.mkdir()
    iso_rem.mp.setenv("ARRI_REPORTS_DIR", str(target))
    _blocked_run(iso_rem)
    files = [p.name for p in target.iterdir()]
    assert len(files) == 1 and _AUDIT_NAME.match(files[0]), files
    assert not (iso_rem.cwd / "reports").exists(), "the audit file went into the working directory"


def test_x3a_tilde_is_the_home_folder(iso_rem) -> None:
    home = iso_rem.tmp / "home"
    home.mkdir()
    iso_rem.mp.setenv("HOME", str(home))
    iso_rem.mp.setenv("ARRI_REPORTS_DIR", "~/judge-audit")
    _blocked_run(iso_rem)
    folder = home / "judge-audit"
    files = [p.name for p in folder.iterdir()] if folder.is_dir() else []
    assert len(files) == 1 and _AUDIT_NAME.match(files[0]), files
    assert not (iso_rem.cwd / "reports").exists(), "the audit file went into the working directory"
    assert not (iso_rem.cwd / "~").exists(), "the ~ was not read as the home folder"


def test_x3a_no_variable_uses_reports_in_working_directory(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    iso_rem.mp.delenv("ARRI_REPORTS_DIR", raising=False)
    _blocked_run(iso_rem)
    folder = iso_rem.cwd / "reports"
    files = [p.name for p in folder.iterdir()] if folder.is_dir() else []
    assert len(files) == 1 and _AUDIT_NAME.match(files[0]), files


def test_x3a_audit_is_in_engine_reports_dir(iso_rem) -> None:
    from arri import engine

    iso_rem.mp.setenv("ARRI_REPORTS_DIR", str(iso_rem.tmp / "via-engine"))
    _blocked_run(iso_rem)
    folder = engine.reports_dir()
    assert folder == iso_rem.tmp / "via-engine"
    assert len(list(folder.glob("remediation_audit_*.json"))) == 1


def test_x3b_folder_is_made(iso_rem) -> None:
    target = iso_rem.tmp / "not" / "yet" / "there"
    assert not target.exists()
    iso_rem.mp.setenv("ARRI_REPORTS_DIR", str(target))
    _blocked_run(iso_rem)
    assert target.is_dir(), "ARRI did not make the audit folder"
    files = [p.name for p in target.iterdir()]
    assert len(files) == 1 and _AUDIT_NAME.match(files[0]), files


def test_x3c_file_name_pattern(iso_rem) -> None:
    target = iso_rem.tmp / "names"
    iso_rem.mp.setenv("ARRI_REPORTS_DIR", str(target))
    run = _blocked_run(iso_rem)
    files = list(target.glob("*")) if target.is_dir() else []
    assert len(files) == 1, files
    assert _AUDIT_NAME.match(files[0].name), files[0].name
    assert f"  Audit log:      {files[0]}" in run.output.splitlines(), run.output[-1500:]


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
            [(_SUBS_Q, "0"), (_SELECT_Q, "1"), (_PROCEED_Q, "n"), (_PDF_Q, "N"), (_REM_Q, "N")],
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
    run = _run_main(iso, [(_SUBS_Q, ""), (_PDF_Q, "N"), (_REM_Q, "N")], monkeypatch)
    _assert_ok(run)
    assert "Analyzing 2 subscription(s)" in run.out, run.detail()


def test_x5a_pdf_eof_counts_as_n(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, EOF), (_REM_Q, "N")], monkeypatch)
    _assert_ok(run)
    assert run.answers.asked(_REM_Q), "after end of input at the PDF question, ARRI did not go on\n" + run.detail()
    assert "PDF report saved" not in run.out
    assert list(run.reports.glob("*.pdf")) == []


def test_x5a_remediation_eof_counts_as_n(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, "N"), (_REM_Q, EOF)], monkeypatch)
    _assert_ok(run)
    assert "REMEDIATION ENGINE" not in run.out, run.detail()


def test_x5a_all_main_questions_eof(iso, monkeypatch) -> None:
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, EOF), (_REM_Q, EOF)], monkeypatch)
    _assert_ok(run)
    assert run.answers.asked(_PDF_Q) and run.answers.asked(_REM_Q), run.detail()


def test_x5b_principal_selection_eof_counts_as_s(iso, monkeypatch) -> None:
    fake = js.FakeModel()
    with fake:
        iso.use_model(fake)
        run = _run_main(
            iso,
            [(_SUBS_Q, "0"), (_SELECT_Q, EOF), (_PDF_Q, "N"), (_REM_Q, "N")],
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
            [(_SUBS_Q, "0"), (_SELECT_Q, "0"), (_PROCEED_Q, EOF), (_PDF_Q, "N"), (_REM_Q, "N")],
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
        [(_SUBS_Q, "0"), (_KEY_Q, EOF), (_SELECT_Q, "S"), (_PDF_Q, "N"), (_REM_Q, "N")],
        monkeypatch,
    )
    _assert_ok(run)
    assert run.answers.asked(_KEY_Q), "setup: ARRI did not ask about the key\n" + run.detail()
    assert "AI enrichment skipped." in run.out.splitlines(), run.detail()
    assert not any(p == _SELECT_Q for p in run.answers.prompts), run.detail()
    assert run.answers.asked(_PDF_Q), run.detail()


def test_x5b_action_selection_eof_counts_as_s(iso_rem) -> None:
    world = FakeWorld()
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, EOF)])
    _no_error(run)
    assert "Remediation engine skipped." in run.output.splitlines(), run.output[-1500:]
    assert world.deletes == [] and world.reads == 0
    assert _audit_files(iso_rem) == []


def test_x5a_execute_eof_counts_as_n(iso_rem) -> None:
    iso_rem.allow_cwd_files = True
    world = FakeWorld()
    run = _run_engine(iso_rem, [_remove_action()], world, [(_SELECT_Q, "0"), (_EXEC_Q, EOF)])
    _no_error(run)
    assert run.answers.asked(_EXEC_Q), "setup: ARRI did not ask to execute"
    assert world.deletes == [] and world.reads == 0
    assert "  Skipped." in run.output.splitlines(), run.output[-1500:]
    assert run.count("Manual/skipped") == 1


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
    run = _run_main(iso, [(_SUBS_Q, "0"), (_PDF_Q, answer), (_REM_Q, answer)], monkeypatch)
    _assert_ok(run)
    assert "PDF report saved" not in run.out
    assert "REMEDIATION ENGINE" not in run.out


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
