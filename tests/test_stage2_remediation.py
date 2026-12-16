"""
Stage 2 judge tests for contract S5 (deletion is opt-in) and S6 (the
remediation check).

These tests do not call Azure and do not use the network. They replace
arri.remediation_engine.AuthorizationManagementClient with a fake client. The
fake client records each delete call. The tests also replace input(), write a
temporary report file, and start the judge guard in this process. The guard
blocks sockets and makes each azure.identity credential class fail.

Start the tests from the root of the repository, after an editable install:

    .venv/bin/pip install -e .
    .venv/bin/python -m tests.test_stage2_remediation

pytest also finds these tests.

How the judge reads the contract:
- The fake input() answers by the prompt text. A prompt that contains
  "Execute this remediation" gets the next answer from the test list. Each
  other prompt (the action selection) gets "0" (all actions).
- S5 "only y runs it": the test checks answers that are plainly not y ("n",
  "N", "", "yes", "no", " "). It does not check "Y", because the contract
  does not say if the answer is case-sensitive.
- S6 "recorded in the audit file as skipped": the contract does not name the
  audit folder. The test looks for new remediation_audit_*.json files in the
  working directory's reports/ and in the reports/ folder of each of the
  three parents of the engine module. It deletes the files that it finds.
- A remove action is a "delete" when the fake client gets delete() or
  delete_by_id() on role_assignments.
- The in-process main() tests read the effective allow_remove value from the
  call to run_remediation_engine (keyword, or the third positional argument).
"""

from __future__ import annotations

import builtins
import contextlib
import importlib
import importlib.util
import inspect
import io
import json
import os
import sys
import tempfile
import time
from pathlib import Path
import pytest

_ROOT = Path(__file__).resolve().parent.parent
_GUARD_FILE = _ROOT / "tests" / "fixtures" / "stage2" / "sitecustomize.py"

_SUB_PROD = "00000000-0000-0000-0000-0000000000f1"
_SUB_DEV = "00000000-0000-0000-0000-0000000000f2"
_USER_A = "00000000-0000-0000-0000-0000000000a1"
_USER_B = "00000000-0000-0000-0000-0000000000b1"
_ROLE_OWNER = "00000000-0000-0000-0000-0000000000c1"
_ROLE_READER = "00000000-0000-0000-0000-0000000000c2"
_ROLE_CONTRIB = "00000000-0000-0000-0000-0000000000c3"

_SCOPE_PROD = f"/subscriptions/{_SUB_PROD}"
_SCOPE_RG = f"/subscriptions/{_SUB_PROD}/resourceGroups/rg-judge"
_SCOPE_DEV = f"/subscriptions/{_SUB_DEV}"

_ROLES = {_ROLE_OWNER: "Owner", _ROLE_READER: "Reader", _ROLE_CONTRIB: "Contributor"}
_EXECUTE = "Execute this remediation"
_BLOCK_FLAG = "blocked: needs --allow-remove-assignments"


def _guard():
    spec = importlib.util.spec_from_file_location("_arri_judge_guard", _GUARD_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _engine():
    return importlib.import_module("arri.remediation_engine")


# ---------------------------------------------------------------------------
# Fake Azure authorization client
# ---------------------------------------------------------------------------


class _Obj:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class FakeWorld:
    """The fake tenant. It holds role assignments and records each call."""

    def __init__(self, assignments: list[dict]):
        self.assignments = []
        for idx, a in enumerate(assignments, 1):
            name = f"00000000-0000-0000-0000-0000000000d{idx}"
            role_id = (
                f"/subscriptions/{_SUB_PROD}/providers/Microsoft.Authorization"
                f"/roleDefinitions/{a['role_guid']}"
            )
            self.assignments.append(
                _Obj(
                    name=name,
                    id=f"{a['scope']}/providers/Microsoft.Authorization/roleAssignments/{name}",
                    scope=a["scope"],
                    principal_id=a["principal_id"],
                    principal_type=a["principal_type"],
                    role_definition_id=role_id,
                )
            )
        self.deletes: list[tuple] = []
        self.clients: list[tuple] = []

    def factory(self, credential=None, subscription_id=None, *args, **kwargs):
        self.clients.append((credential, subscription_id))
        return _FakeClient(self)

    def _live(self):
        deleted = {d[-1] for d in self.deletes}
        return [a for a in self.assignments if a.name not in deleted and a.id not in deleted]


class _FakeAssignments:
    def __init__(self, world: FakeWorld):
        self._w = world

    def _filter(self, items, filter):
        if filter and "principalId eq" in filter:
            pid = filter.split("'")[1]
            items = [a for a in items if a.principal_id == pid]
        return items

    def list_for_scope(self, scope, filter=None, **kwargs):
        norm = scope.rstrip("/").lower()
        items = [a for a in self._w._live() if a.scope.rstrip("/").lower().startswith(norm)]
        return iter(self._filter(items, filter))

    def list_for_subscription(self, filter=None, **kwargs):
        return iter(self._filter(self._w._live(), filter))

    def get(self, scope, name, **kwargs):
        for a in self._w._live():
            if a.name == name:
                return a
        raise LookupError(name)

    def get_by_id(self, assignment_id, **kwargs):
        for a in self._w._live():
            if a.id == assignment_id:
                return a
        raise LookupError(assignment_id)

    def delete(self, scope, name, **kwargs):
        self._w.deletes.append(("delete", scope, name))
        return None

    def delete_by_id(self, assignment_id, **kwargs):
        self._w.deletes.append(("delete_by_id", assignment_id))
        return None


class _FakeDefinitions:
    def _make(self, guid):
        return _Obj(
            id=f"/subscriptions/{_SUB_PROD}/providers/Microsoft.Authorization/roleDefinitions/{guid}",
            name=guid,
            role_name=_ROLES[guid],
            role_type="BuiltInRole",
            permissions=[],
        )

    def get_by_id(self, role_id, **kwargs):
        return self._make(role_id.rstrip("/").rsplit("/", 1)[-1])

    def get(self, scope, role_definition_id, **kwargs):
        return self._make(role_definition_id.rstrip("/").rsplit("/", 1)[-1])

    def list(self, scope=None, filter=None, **kwargs):
        return iter([self._make(g) for g in _ROLES])


class _FakeClient:
    def __init__(self, world: FakeWorld):
        self.role_assignments = _FakeAssignments(world)
        self.role_definitions = _FakeDefinitions()


# ---------------------------------------------------------------------------
# Report and run helpers
# ---------------------------------------------------------------------------


def _remove_action(principal_id, principal_type, role_name, scope, sub=_SUB_PROD, title=None):
    return {
        "action_type": "remove_role_assignment",
        "title": title or f"Remove {role_name} from {principal_id[-2:]}",
        "priority": "CRITICAL",
        "effort": "Low",
        "parameters": {
            "subscription_id": sub,
            "scope": scope,
            "principal_id": principal_id,
            "principal_type": principal_type,
            "role_name": role_name,
        },
    }


def _principal(pid, ptype, name, assignments, actions=None):
    return {
        "name": name,
        "type": ptype,
        "id": pid,
        "severity": "Critical",
        "cumulative_score": 100,
        "assignments": [
            {"role": role, "scope": scope, "scope_type": "subscription", "subscription_id": _SUB_PROD}
            for role, scope in assignments
        ],
        "remediation_actions": actions or [],
    }


def _world_a_b() -> FakeWorld:
    return FakeWorld(
        [
            {"principal_id": _USER_A, "principal_type": "User", "role_guid": _ROLE_OWNER, "scope": _SCOPE_PROD},
            {"principal_id": _USER_A, "principal_type": "User", "role_guid": _ROLE_READER, "scope": _SCOPE_RG},
            {"principal_id": _USER_B, "principal_type": "User", "role_guid": _ROLE_CONTRIB, "scope": _SCOPE_DEV},
        ]
    )


class EngineRun:
    def __init__(self, output, prompts, world, audit_records):
        self.output = output
        self.prompts = prompts
        self.world = world
        self.audit = audit_records

    @property
    def execute_prompts(self) -> list[str]:
        return [p for p in self.prompts if _EXECUTE in p]


def _audit_dirs(engine, workdir: Path) -> list[Path]:
    dirs = [workdir / "reports"]
    for parent in list(Path(engine.__file__).resolve().parents)[:3]:
        dirs.append(parent / "reports")
    return dirs


def _run_engine(principals, world, answers, allow_remove="omit") -> EngineRun:
    engine = _engine()
    guard = _guard()
    start = time.time() - 1
    answers = list(answers)
    prompts: list[str] = []
    buffer = io.StringIO()

    def fake_input(prompt=""):
        prompts.append(str(prompt))
        buffer.write(str(prompt) + "\n")
        if len(prompts) > 50:
            raise RuntimeError("judge: too many input() calls")
        if _EXECUTE in str(prompt):
            return answers.pop(0) if answers else "n"
        return "0"

    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        report = workdir / "reports" / "rbac_risk_judge.json"
        report.parent.mkdir()
        report.write_text(json.dumps({"metadata": {}, "principals": principals}), encoding="utf-8")
        log = workdir / "guard.log"

        saved_input = builtins.input
        saved_client = engine.AuthorizationManagementClient
        saved_cwd = os.getcwd()
        guard.install(str(log))
        try:
            builtins.input = fake_input
            engine.AuthorizationManagementClient = world.factory
            os.chdir(workdir)
            with contextlib.redirect_stdout(buffer):
                if allow_remove == "omit":
                    engine.run_remediation_engine(str(report), object())
                else:
                    engine.run_remediation_engine(str(report), object(), allow_remove=allow_remove)
        finally:
            os.chdir(saved_cwd)
            builtins.input = saved_input
            engine.AuthorizationManagementClient = saved_client
            guard.uninstall()

        events = guard.read_log(str(log))
        records: list[dict] = []
        for folder in _audit_dirs(engine, workdir):
            if not folder.is_dir():
                continue
            for path in folder.glob("remediation_audit_*.json"):
                if path.stat().st_mtime < start:
                    continue
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    data = []
                records.extend(data if isinstance(data, list) else [data])
                if not str(path).startswith(str(workdir)):
                    path.unlink()

    bad = [e for e in events if e["kind"] in ("connect", "getaddrinfo", "credential")]
    assert not bad, f"the remediation engine touched the network or built a credential: {bad[:5]}"
    return EngineRun(buffer.getvalue(), prompts, world, records)


# ---------------------------------------------------------------------------
# S5: interface
# ---------------------------------------------------------------------------


def test_engine_signature() -> None:
    sig = inspect.signature(_engine().run_remediation_engine)
    names = list(sig.parameters)
    assert names[:2] == ["report_path", "credential"], f"parameters: {names}"
    assert "allow_remove" in sig.parameters, f"no allow_remove parameter: {names}"
    assert sig.parameters["allow_remove"].default is False, "allow_remove must default to False"


def test_client_is_imported_at_module_level() -> None:
    from azure.mgmt.authorization import AuthorizationManagementClient

    engine = _engine()
    assert getattr(engine, "AuthorizationManagementClient", None) is AuthorizationManagementClient, (
        "arri.remediation_engine must import AuthorizationManagementClient at module level"
    )


def test_check_function_exists() -> None:
    fn = getattr(_engine(), "check_action_against_report", None)
    assert callable(fn), "arri.remediation_engine.check_action_against_report is missing"
    assert list(inspect.signature(fn).parameters)[:2] == ["action", "principal"]


# ---------------------------------------------------------------------------
# S5: blocked by default
# ---------------------------------------------------------------------------


def _valid_report():
    action = _remove_action(_USER_A, "User", "Owner", _SCOPE_PROD, title="Remove judge Owner")
    return [_principal(_USER_A, "User", "judge-user-a", [("Owner", _SCOPE_PROD)], [action])]


def _assert_blocked_by_flag(run: EngineRun) -> None:
    assert not run.world.deletes, f"delete was called without the flag: {run.world.deletes}"
    assert _BLOCK_FLAG in run.output, f"no line contains {_BLOCK_FLAG!r}\n{run.output[-2000:]}"
    assert not run.execute_prompts, f"the engine asked to execute without the flag: {run.execute_prompts}"
    assert "Remove judge Owner" in run.output, "the blocked action was not shown"


def test_remove_blocked_by_default() -> None:
    run = _run_engine(_valid_report(), _world_a_b(), answers=["y", "y"])
    _assert_blocked_by_flag(run)


def test_remove_blocked_with_allow_remove_false() -> None:
    run = _run_engine(_valid_report(), _world_a_b(), answers=["y", "y"], allow_remove=False)
    _assert_blocked_by_flag(run)


def test_each_remove_action_is_blocked_without_flag() -> None:
    actions = [
        _remove_action(_USER_A, "User", "Owner", _SCOPE_PROD, title="Remove judge Owner"),
        _remove_action(_USER_A, "User", "Reader", _SCOPE_RG, title="Remove judge Reader"),
    ]
    report = [
        _principal(
            _USER_A, "User", "judge-user-a",
            [("Owner", _SCOPE_PROD), ("Reader", _SCOPE_RG)], actions,
        )
    ]
    run = _run_engine(report, _world_a_b(), answers=["y", "y"], allow_remove=False)
    assert not run.world.deletes, run.world.deletes
    assert run.output.count(_BLOCK_FLAG) >= 2, "each remove action needs its own blocked line"
    assert "Remove judge Reader" in run.output


# ---------------------------------------------------------------------------
# S5: opt-in
# ---------------------------------------------------------------------------


def test_opt_in_y_deletes_once() -> None:
    run = _run_engine(_valid_report(), _world_a_b(), answers=["y"], allow_remove=True)
    assert len(run.execute_prompts) == 1, f"execute prompts: {run.execute_prompts}"
    assert "Execute this remediation? [y/N]" in run.execute_prompts[0], run.execute_prompts[0]
    assert len(run.world.deletes) == 1, f"deletes: {run.world.deletes}"
    target = run.world.assignments[0]
    assert target.name in run.world.deletes[0] or target.id in run.world.deletes[0], (
        f"the wrong assignment was deleted: {run.world.deletes[0]}"
    )
    assert _BLOCK_FLAG not in run.output


def test_opt_in_other_answers_do_not_delete() -> None:
    for answer in ["n", "N", "", "yes", "no", " "]:
        run = _run_engine(_valid_report(), _world_a_b(), answers=[answer], allow_remove=True)
        assert len(run.execute_prompts) == 1, f"answer {answer!r}: prompts {run.execute_prompts}"
        assert not run.world.deletes, f"answer {answer!r} deleted: {run.world.deletes}"


def test_opt_in_asks_per_action() -> None:
    actions = [
        _remove_action(_USER_A, "User", "Owner", _SCOPE_PROD, title="Remove judge Owner"),
        _remove_action(_USER_A, "User", "Reader", _SCOPE_RG, title="Remove judge Reader"),
    ]
    report = [
        _principal(
            _USER_A, "User", "judge-user-a",
            [("Owner", _SCOPE_PROD), ("Reader", _SCOPE_RG)], actions,
        )
    ]
    run = _run_engine(report, _world_a_b(), answers=["n", "y"], allow_remove=True)
    assert len(run.execute_prompts) == 2, f"execute prompts: {run.execute_prompts}"
    assert len(run.world.deletes) == 1, f"deletes: {run.world.deletes}"
    reader = run.world.assignments[1]
    assert reader.name in run.world.deletes[0] or reader.id in run.world.deletes[0], (
        f"the second answer (y) must delete the Reader assignment: {run.world.deletes}"
    )


def test_confirm_screen_shows_principal_id() -> None:
    run = _run_engine(_valid_report(), _world_a_b(), answers=["n"], allow_remove=True)
    line = f"Principal ID: {_USER_A}"
    assert line in run.output, f"{line!r} not on the confirm screen\n{run.output[-2000:]}"
    assert run.output.find(line) < run.output.find(_EXECUTE), "Principal ID must show before the question"


# ---------------------------------------------------------------------------
# S6: check_action_against_report
# ---------------------------------------------------------------------------


def _check(action, principal):
    return _engine().check_action_against_report(action, principal)


def _p_a():
    return _principal(_USER_A, "User", "judge-user-a", [("Owner", _SCOPE_PROD), ("Reader", _SCOPE_RG)])


def _assert_reason(result, label):
    assert isinstance(result, str) and result.strip(), f"{label}: expected a reason, got {result!r}"


def test_check_match_returns_none() -> None:
    assert _check(_remove_action(_USER_A, "User", "Owner", _SCOPE_PROD), _p_a()) is None
    assert _check(_remove_action(_USER_A, "User", "Reader", _SCOPE_RG), _p_a()) is None


def test_check_scope_case_and_trailing_slash() -> None:
    upper = _SCOPE_RG.upper() + "/"
    assert _check(_remove_action(_USER_A, "User", "Reader", upper), _p_a()) is None
    p = _principal(_USER_A, "User", "judge-user-a", [("Owner", _SCOPE_PROD.upper() + "/")])
    assert _check(_remove_action(_USER_A, "User", "Owner", _SCOPE_PROD), p) is None


def test_check_principal_id_mismatch() -> None:
    _assert_reason(_check(_remove_action(_USER_B, "User", "Owner", _SCOPE_PROD), _p_a()), "principal_id")


def test_check_principal_type_mismatch() -> None:
    _assert_reason(
        _check(_remove_action(_USER_A, "ServicePrincipal", "Owner", _SCOPE_PROD), _p_a()),
        "principal_type",
    )


def test_check_missing_principal_type() -> None:
    action = _remove_action(_USER_A, "User", "Owner", _SCOPE_PROD)
    del action["parameters"]["principal_type"]
    _assert_reason(_check(action, _p_a()), "missing principal_type")


def test_check_role_mismatch() -> None:
    _assert_reason(_check(_remove_action(_USER_A, "User", "Contributor", _SCOPE_PROD), _p_a()), "role")


def test_check_scope_mismatch() -> None:
    _assert_reason(_check(_remove_action(_USER_A, "User", "Owner", _SCOPE_DEV), _p_a()), "scope")


def test_check_role_and_scope_must_be_on_same_assignment() -> None:
    # Owner exists at the subscription. Reader exists at the resource group.
    # Owner at the resource group does not exist.
    _assert_reason(_check(_remove_action(_USER_A, "User", "Owner", _SCOPE_RG), _p_a()), "role+scope pair")


def test_check_scope_prefix_is_not_a_match() -> None:
    longer = _SCOPE_PROD + "/resourceGroups/other"
    _assert_reason(_check(_remove_action(_USER_A, "User", "Owner", longer), _p_a()), "longer scope")


# ---------------------------------------------------------------------------
# S6: the engine applies the check
# ---------------------------------------------------------------------------


@pytest.fixture
def _no_reports_dir(monkeypatch):
    # The test reads the audit file in <cwd>/reports. Thus remove
    # ARRI_REPORTS_DIR, so that the shell environment cannot change the folder.
    monkeypatch.delenv("ARRI_REPORTS_DIR", raising=False)


def _skipped_records(run: EngineRun) -> list[dict]:
    return [r for r in run.audit if isinstance(r, dict) and r.get("status") == "skipped"]


@pytest.mark.usefixtures("_no_reports_dir")
def test_injection_other_principal_assignment_is_blocked() -> None:
    # The action is listed under user A, but it names user B and the real
    # assignment of user B. The engine must block it.
    bad = _remove_action(_USER_B, "User", "Contributor", _SCOPE_DEV, sub=_SUB_DEV, title="Remove injected")
    report = [
        _principal(_USER_A, "User", "judge-user-a", [("Owner", _SCOPE_PROD)], [bad]),
        _principal(_USER_B, "User", "judge-user-b", [("Contributor", _SCOPE_DEV)]),
    ]
    _assert_reason(_check(bad, report[0]), "injection")
    run = _run_engine(report, _world_a_b(), answers=["y", "y"], allow_remove=True)
    assert not run.world.deletes, f"the injected action deleted: {run.world.deletes}"
    assert "blocked:" in run.output, run.output[-2000:]
    assert _skipped_records(run), f"no audit record with status skipped: {run.audit}"


@pytest.mark.usefixtures("_no_reports_dir")
def test_failed_check_prints_reason_and_audits_skipped() -> None:
    bad = _remove_action(_USER_A, "User", "Owner", _SCOPE_DEV, sub=_SUB_DEV, title="Remove wrong scope")
    report = [_principal(_USER_A, "User", "judge-user-a", [("Owner", _SCOPE_PROD)], [bad])]
    reason = _check(bad, report[0])
    _assert_reason(reason, "wrong scope")
    run = _run_engine(report, _world_a_b(), answers=["y", "y"], allow_remove=True)
    assert not run.world.deletes, f"a failed check deleted: {run.world.deletes}"
    lines = [l for l in run.output.splitlines() if "blocked:" in l]
    assert any(reason in l for l in lines), f"no blocked line has the reason {reason!r}: {lines}"
    skipped = _skipped_records(run)
    assert skipped, f"no audit record with status skipped: {run.audit}"
    assert any(r.get("action_type") == "remove_role_assignment" for r in skipped), skipped


def test_wrong_principal_type_is_blocked_in_engine() -> None:
    bad = _remove_action(_USER_A, "Group", "Owner", _SCOPE_PROD, title="Remove wrong type")
    report = [_principal(_USER_A, "User", "judge-user-a", [("Owner", _SCOPE_PROD)], [bad])]
    run = _run_engine(report, _world_a_b(), answers=["y", "y"], allow_remove=True)
    assert not run.world.deletes, f"a wrong principal_type deleted: {run.world.deletes}"
    assert "blocked:" in run.output


# ---------------------------------------------------------------------------
# S5: the CLI flag reaches the engine (in-process demo run)
# ---------------------------------------------------------------------------


def _run_main_demo(extra_args: list[str]) -> list[dict]:
    main_mod = importlib.import_module("arri.main")
    engine = _engine()
    guard = _guard()
    calls: list[dict] = []

    def recorder(*args, **kwargs):
        allow = kwargs.get("allow_remove", args[2] if len(args) > 2 else False)
        calls.append({"args": args, "allow_remove": allow})

    def fake_input(prompt=""):
        text = str(prompt).lower()
        if "pdf" in text:
            return "N"
        if "remediation" in text:
            return "y"
        if "subscription" in text:
            return "0"
        return "S"

    removed_env = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith(("LLM_", "AZURE_", "ARRI_"))}
    saved = {
        "argv": sys.argv,
        "input": builtins.input,
        "engine_fn": engine.run_remediation_engine,
        "main_fn": getattr(main_mod, "run_remediation_engine", None),
        "cwd": os.getcwd(),
    }
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "guard.log"
        # T1: the pop above removes ARRI_STATE_DIR. Keep the state folder
        # temporary, never the real ~/.arri.
        os.environ["ARRI_STATE_DIR"] = str(Path(tmp) / "state")
        guard.install(str(log))
        try:
            os.chdir(tmp)
            sys.argv = ["arri", "--demo"] + extra_args
            builtins.input = fake_input
            engine.run_remediation_engine = recorder
            if saved["main_fn"] is not None:
                main_mod.run_remediation_engine = recorder
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    main_mod.main()
                except SystemExit as exc:
                    assert exc.code in (0, None), f"main() exit code {exc.code}"
        finally:
            os.chdir(saved["cwd"])
            sys.argv = saved["argv"]
            builtins.input = saved["input"]
            engine.run_remediation_engine = saved["engine_fn"]
            if saved["main_fn"] is not None:
                main_mod.run_remediation_engine = saved["main_fn"]
            guard.uninstall()
            os.environ.pop("ARRI_STATE_DIR", None)
            os.environ.update(removed_env)
        events = guard.read_log(str(log))
    bad = [e for e in events if e["kind"] in ("connect", "getaddrinfo", "credential")]
    assert not bad, f"the demo touched the network or built a credential: {bad[:5]}"
    return calls


def test_cli_without_flag_passes_allow_remove_false() -> None:
    calls = _run_main_demo([])
    assert len(calls) == 1, f"run_remediation_engine calls: {len(calls)}"
    assert calls[0]["allow_remove"] is False, calls[0]


def test_cli_flag_passes_allow_remove_true() -> None:
    calls = _run_main_demo(["--allow-remove-assignments"])
    assert len(calls) == 1, f"run_remediation_engine calls: {len(calls)}"
    assert calls[0]["allow_remove"] is True, calls[0]


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 remediation assertions passed")
