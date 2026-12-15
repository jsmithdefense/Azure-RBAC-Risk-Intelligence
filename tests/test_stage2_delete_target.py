"""
Stage 2 judge tests for contract S6b (delete target).

The bug: the engine lists role assignments with
list_for_scope(scope, filter="principalId eq '<id>'"). Microsoft says that
this filter gives "all role assignments at, above or below the scope for the
specified principal". The engine then deletes the first assignment that has
the role name. Thus it can delete the same role at a parent scope or at a
child scope.

These tests do not call Azure and do not use the network. They replace
arri.remediation_engine.AuthorizationManagementClient with a fake client. The
fake list_for_scope gives the assignments at, above and below the scope, as
the real API does. The tests run one remove_role_assignment action through
run_remediation_engine with allow_remove=True. The fake input() answers "0"
to the selection and "y" to "Execute this remediation?". The judge guard
blocks sockets and credentials in this process.

Start the tests from the root of the repository, after an editable install:

    .venv/bin/pip install -e .
    .venv/bin/python -m tests.test_stage2_delete_target

pytest also finds these tests.

How the judge reads S6b:
- "status failed" and "the error": the judge reads the status and the error
  from the audit record of the action. The engine also prints the result
  line, and the judge accepts the error there.
- "the error names the scope": the error contains parameters.scope. The
  judge compares in lower case and ignores a trailing "/".
- A "delete call" is role_assignments.delete(scope, name) or
  role_assignments.delete_by_id(id). The fake removes the assignment that
  has that name (or that ID). It does this also when the scope argument is
  not the scope of the assignment. This is the worst case.
- A correct delete(scope, name) call must also give the scope of the target
  assignment (case and a trailing "/" ignored), so that the Azure ID is the
  ID of the target.
- "More than one match": the fake can return two assignments with the same
  scope, role and principal but different names. The engine must not choose
  one of them.
- "Different principal ID in the listing": the fake can return an
  assignment of another principal, also when the filter names the principal.
  The engine must compare the principal ID itself.
- "Post-delete check": after a correct delete, a same-role assignment at
  another scope stays. The engine must report success. If the target
  assignment stays after the delete call (the fake ignores the delete), the
  engine must not report success. The second check is the judge's reading
  of "looks for the same assignment"; S6b does not give the status for it,
  so the test accepts any status other than success.
"""

from __future__ import annotations

import builtins
import contextlib
import importlib
import importlib.util
import io
import json
import os
import tempfile
import time
from pathlib import Path
import pytest

from azure.core.exceptions import ResourceNotFoundError

_ROOT = Path(__file__).resolve().parent.parent
_GUARD_FILE = _ROOT / "tests" / "fixtures" / "stage2" / "sitecustomize.py"
_ROLES_FILE = _ROOT / "src" / "arri" / "data" / "azure_builtin_roles.json"

_SUB = "00000000-0000-0000-0000-000000000011"
_USER_A = "00000000-0000-0000-0000-000000000021"
_USER_B = "00000000-0000-0000-0000-000000000022"

_SCOPE_SUB = f"/subscriptions/{_SUB}"
_SCOPE_RG = f"/subscriptions/{_SUB}/resourceGroups/rg-judge"
_SCOPE_RG_OTHER = f"/subscriptions/{_SUB}/resourceGroups/rg-other"

_EXECUTE = "Execute this remediation"
_REMOVE = "remove_role_assignment"


def _builtin_role_ids() -> dict[str, str]:
    """Return a map from role name to built-in role definition GUID."""
    data = json.loads(_ROLES_FILE.read_text(encoding="utf-8"))
    return {r["roleName"]: r["name"] for r in data if r.get("roleName") in ("Owner", "Reader")}


_ROLE_IDS = _builtin_role_ids()
_ROLE_NAMES = {guid: name for name, guid in _ROLE_IDS.items()}


def _norm(scope: str) -> str:
    return str(scope or "").strip().rstrip("/").lower()


def _guard():
    spec = importlib.util.spec_from_file_location("_arri_judge_guard_s6b", _GUARD_FILE)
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
    """
    The fake tenant. It holds role assignments and records each delete call.

    spec items: (label, principal_id, role_name, scope). The label is a
    short name for the assignment in the test messages. The listing order
    is the order of the spec items.
    """

    def __init__(self, spec, leak_other_principals=False, ignore_deletes=False):
        self.assignments = []
        self.labels = {}
        for idx, (label, pid, role, scope) in enumerate(spec, 1):
            name = f"00000000-0000-0000-0000-0000000000{30 + idx:02d}"
            role_def = (
                f"/subscriptions/{_SUB}/providers/Microsoft.Authorization"
                f"/roleDefinitions/{_ROLE_IDS[role]}"
            )
            a = _Obj(
                name=name,
                id=f"{scope}/providers/Microsoft.Authorization/roleAssignments/{name}",
                scope=scope,
                principal_id=pid,
                principal_type="User",
                role_definition_id=role_def,
                type="Microsoft.Authorization/roleAssignments",
            )
            self.assignments.append(a)
            self.labels[name] = label
        self.leak_other_principals = leak_other_principals
        self.ignore_deletes = ignore_deletes
        self.deletes: list[tuple] = []
        self.removed: set[str] = set()

    def factory(self, credential=None, subscription_id=None, *args, **kwargs):
        return _FakeClient(self)

    def live(self):
        return [a for a in self.assignments if a.name not in self.removed]

    def by_label(self, label):
        for a in self.assignments:
            if self.labels[a.name] == label:
                return a
        raise KeyError(label)

    def deleted_labels(self) -> list[str]:
        """Return the label of each assignment that a delete call names."""
        out = []
        for call in self.deletes:
            key = call[-1]
            for a in self.assignments:
                if key == a.name or _norm(key) == _norm(a.id):
                    out.append(self.labels[a.name])
                    break
            else:
                out.append(f"<unknown {key}>")
        return out


def _related(assignment_scope: str, query_scope: str, at_or_above_only: bool) -> bool:
    a, q = _norm(assignment_scope), _norm(query_scope)
    if a == q or q.startswith(a + "/"):
        return True
    if at_or_above_only:
        return False
    return a.startswith(q + "/")


def _principal_from_filter(filter: str | None) -> str | None:
    if not filter:
        return None
    for marker in ("principalId eq", "assignedTo("):
        if marker in filter:
            rest = filter.split(marker, 1)[1]
            if "'" in rest:
                return rest.split("'")[1]
    return None


class _FakeAssignments:
    def __init__(self, world: FakeWorld):
        self._w = world

    def _select(self, items, filter):
        pid = _principal_from_filter(filter)
        if pid and not self._w.leak_other_principals:
            items = [a for a in items if a.principal_id == pid]
        return items

    def list_for_scope(self, scope, filter=None, **kwargs):
        # The real API gives assignments at, above and below the scope.
        # The filter atScope() gives only the assignments at or above it.
        at_only = bool(filter and "atScope()" in filter)
        items = [a for a in self._w.live() if _related(a.scope, scope, at_only)]
        return iter(self._select(items, filter))

    def list_for_subscription(self, filter=None, **kwargs):
        return iter(self._select(self._w.live(), filter))

    def list_for_resource_group(self, resource_group_name, filter=None, **kwargs):
        scope = f"{_SCOPE_SUB}/resourceGroups/{resource_group_name}"
        return self.list_for_scope(scope, filter=filter, **kwargs)

    def get(self, scope, role_assignment_name, **kwargs):
        for a in self._w.live():
            if a.name == role_assignment_name and _norm(a.scope) == _norm(scope):
                return a
        raise ResourceNotFoundError(f"role assignment {role_assignment_name} not found")

    def get_by_id(self, role_assignment_id, **kwargs):
        for a in self._w.live():
            if _norm(a.id) == _norm(role_assignment_id):
                return a
        raise ResourceNotFoundError(f"role assignment {role_assignment_id} not found")

    def _remove(self, match):
        if self._w.ignore_deletes:
            return None
        for a in self._w.live():
            if match(a):
                self._w.removed.add(a.name)
                return a
        return None

    def delete(self, scope, role_assignment_name, **kwargs):
        self._w.deletes.append(("delete", scope, role_assignment_name))
        return self._remove(lambda a: a.name == role_assignment_name)

    def delete_by_id(self, role_assignment_id, **kwargs):
        self._w.deletes.append(("delete_by_id", role_assignment_id))
        return self._remove(lambda a: _norm(a.id) == _norm(role_assignment_id))


class _FakeDefinitions:
    def _make(self, guid):
        guid = guid.rstrip("/").rsplit("/", 1)[-1]
        if guid not in _ROLE_NAMES:
            raise ResourceNotFoundError(f"role definition {guid} not found")
        return _Obj(
            id=f"/subscriptions/{_SUB}/providers/Microsoft.Authorization/roleDefinitions/{guid}",
            name=guid,
            role_name=_ROLE_NAMES[guid],
            role_type="BuiltInRole",
            permissions=[],
        )

    def get_by_id(self, role_id, **kwargs):
        return self._make(role_id)

    def get(self, scope, role_definition_id, **kwargs):
        return self._make(role_definition_id)

    def list(self, scope=None, filter=None, **kwargs):
        items = [self._make(g) for g in _ROLE_NAMES]
        if filter and "roleName eq" in filter:
            want = filter.split("'")[1]
            items = [d for d in items if d.role_name == want]
        return iter(items)


class _FakeClient:
    def __init__(self, world: FakeWorld):
        self.role_assignments = _FakeAssignments(world)
        self.role_definitions = _FakeDefinitions()


# ---------------------------------------------------------------------------
# Report and run helpers
# ---------------------------------------------------------------------------


def _report(role, scope, report_scopes=None):
    """
    Make a report with one principal (user A) and one remove action.

    The report shows an assignment of the role at the action scope, so that
    check_action_against_report (S6) lets the action run.
    """
    action = {
        "action_type": _REMOVE,
        "title": f"Remove judge {role}",
        "priority": "CRITICAL",
        "effort": "Low",
        "parameters": {
            "subscription_id": _SUB,
            "scope": scope,
            "principal_id": _USER_A,
            "principal_type": "User",
            "role_name": role,
        },
    }
    scopes = report_scopes or [scope]
    return [
        {
            "name": "judge-user-a",
            "type": "User",
            "id": _USER_A,
            "severity": "Critical",
            "cumulative_score": 100,
            "assignments": [
                {"role": role, "scope": s, "scope_type": "resource_group", "subscription_id": _SUB}
                for s in scopes
            ],
            "remediation_actions": [action],
        }
    ]


class EngineRun:
    def __init__(self, output, world, records):
        self.output = output
        self.world = world
        self.records = records

    @property
    def record(self) -> dict:
        rows = [r for r in self.records if isinstance(r, dict) and r.get("action_type") == _REMOVE]
        assert len(rows) == 1, f"expected one audit record for the action, got {rows}\n{self.output[-2000:]}"
        return rows[0]

    @property
    def status(self) -> str:
        return self.record.get("status")

    @property
    def error_text(self) -> str:
        """The audit error and the printed result lines, in lower case."""
        err = str(self.record.get("error") or "")
        lines = [l for l in self.output.splitlines() if "Result:" in l or "FAILED" in l]
        return (err + "\n" + "\n".join(lines)).lower()


def _audit_dirs(engine, workdir: Path) -> list[Path]:
    dirs = [workdir / "reports"]
    for parent in list(Path(engine.__file__).resolve().parents)[:3]:
        dirs.append(parent / "reports")
    return dirs


def _run(principals, world: FakeWorld) -> EngineRun:
    engine = _engine()
    guard = _guard()
    start = time.time() - 1
    buffer = io.StringIO()
    count = {"n": 0}

    def fake_input(prompt=""):
        count["n"] += 1
        buffer.write(str(prompt) + "\n")
        if count["n"] > 20:
            raise RuntimeError("judge: too many input() calls")
        return "y" if _EXECUTE in str(prompt) else "0"

    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        report = workdir / "reports" / "rbac_risk_judge_s6b.json"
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
                engine.run_remediation_engine(str(report), object(), allow_remove=True)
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
    assert _EXECUTE in buffer.getvalue(), (
        f"the engine did not ask to execute; the test setup is wrong\n{buffer.getvalue()[-2000:]}"
    )
    return EngineRun(buffer.getvalue(), world, records)


@pytest.fixture
def _no_reports_dir(monkeypatch):
    # The test reads the audit file in <cwd>/reports. Thus remove
    # ARRI_REPORTS_DIR, so that the shell environment cannot change the folder.
    monkeypatch.delenv("ARRI_REPORTS_DIR", raising=False)


def _assert_only_deleted(run: EngineRun, label: str) -> None:
    got = run.world.deleted_labels()
    assert got == [label], f"expected one delete of {label!r}, got {got} (calls {run.world.deletes})"
    call = run.world.deletes[0]
    if call[0] == "delete":
        target = run.world.by_label(label)
        assert _norm(call[1]) == _norm(target.scope), (
            f"delete() got scope {call[1]!r}, but the target is at {target.scope!r}"
        )


def _assert_success(run: EngineRun) -> None:
    assert run.status == "success", (
        f"status {run.status!r}, error {run.record.get('error')!r}\n{run.output[-2000:]}"
    )


def _assert_failed_no_delete(run: EngineRun) -> None:
    assert not run.world.deletes, f"no delete call expected, got {run.world.deletes} ({run.world.deleted_labels()})"
    assert run.status == "failed", f"status {run.status!r}, expected 'failed'\n{run.output[-2000:]}"


# ---------------------------------------------------------------------------
# Baseline: one exact assignment
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_no_reports_dir")
def test_single_exact_assignment_is_deleted() -> None:
    world = FakeWorld([("rg", _USER_A, "Owner", _SCOPE_RG)])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_only_deleted(run, "rg")
    _assert_success(run)


# ---------------------------------------------------------------------------
# Case 1: parent and child scope with the same role
# ---------------------------------------------------------------------------


def test_target_rg_deletes_only_rg_when_parent_listed_first() -> None:
    world = FakeWorld([
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
        ("rg", _USER_A, "Owner", _SCOPE_RG),
    ])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_only_deleted(run, "rg")
    assert "sub" not in world.deleted_labels()


def test_target_rg_deletes_only_rg_when_rg_listed_first() -> None:
    world = FakeWorld([
        ("rg", _USER_A, "Owner", _SCOPE_RG),
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
    ])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_only_deleted(run, "rg")


def test_target_sub_deletes_only_sub_when_child_listed_first() -> None:
    world = FakeWorld([
        ("rg", _USER_A, "Owner", _SCOPE_RG),
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
    ])
    run = _run(_report("Owner", _SCOPE_SUB), world)
    _assert_only_deleted(run, "sub")


def test_target_sub_deletes_only_sub_when_sub_listed_first() -> None:
    world = FakeWorld([
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
        ("rg", _USER_A, "Owner", _SCOPE_RG),
    ])
    run = _run(_report("Owner", _SCOPE_SUB), world)
    _assert_only_deleted(run, "sub")


# ---------------------------------------------------------------------------
# Case 2: zero matches at the scope
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_no_reports_dir")
def test_only_parent_owner_target_child_fails_without_delete() -> None:
    world = FakeWorld([("sub", _USER_A, "Owner", _SCOPE_SUB)])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_failed_no_delete(run)
    assert _norm(_SCOPE_RG) in run.error_text, f"the error does not name the scope: {run.error_text!r}"


@pytest.mark.usefixtures("_no_reports_dir")
def test_only_child_owner_target_parent_fails_without_delete() -> None:
    world = FakeWorld([("rg", _USER_A, "Owner", _SCOPE_RG)])
    run = _run(_report("Owner", _SCOPE_SUB), world)
    _assert_failed_no_delete(run)
    assert _norm(_SCOPE_SUB) in run.error_text, f"the error does not name the scope: {run.error_text!r}"


@pytest.mark.usefixtures("_no_reports_dir")
def test_other_role_at_scope_is_not_a_match() -> None:
    world = FakeWorld([
        ("rg-reader", _USER_A, "Reader", _SCOPE_RG),
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
    ])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_failed_no_delete(run)


# ---------------------------------------------------------------------------
# Case 3: scope compare ignores case and a trailing "/"
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_no_reports_dir")
def test_action_scope_upper_case_and_trailing_slash() -> None:
    world = FakeWorld([("rg", _USER_A, "Owner", _SCOPE_RG)])
    run = _run(_report("Owner", _SCOPE_RG.upper() + "/"), world)
    _assert_only_deleted(run, "rg")
    _assert_success(run)


@pytest.mark.usefixtures("_no_reports_dir")
def test_azure_scope_other_case_and_trailing_slash() -> None:
    azure_scope = _SCOPE_RG.replace("resourceGroups/rg-judge", "resourcegroups/RG-Judge") + "/"
    world = FakeWorld([("rg", _USER_A, "Owner", azure_scope)])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_only_deleted(run, "rg")
    _assert_success(run)


def test_case_and_slash_with_parent_present() -> None:
    world = FakeWorld([
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
        ("rg", _USER_A, "Owner", _SCOPE_RG),
    ])
    run = _run(_report("Owner", _SCOPE_RG.upper() + "/"), world)
    _assert_only_deleted(run, "rg")


@pytest.mark.usefixtures("_no_reports_dir")
def test_scope_prefix_is_not_a_match() -> None:
    # rg-judge2 starts with the text of rg-judge, but it is a different scope.
    world = FakeWorld([("rg2", _USER_A, "Owner", _SCOPE_RG + "2")])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_failed_no_delete(run)


# ---------------------------------------------------------------------------
# Case 4: more than one exact match
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_no_reports_dir")
def test_two_exact_matches_fail_without_delete() -> None:
    world = FakeWorld([
        ("rg-1", _USER_A, "Owner", _SCOPE_RG),
        ("rg-2", _USER_A, "Owner", _SCOPE_RG),
    ])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_failed_no_delete(run)
    assert "more than one" in run.error_text, f"the error does not contain 'more than one': {run.error_text!r}"


# ---------------------------------------------------------------------------
# Case 5: a different principal in the listing
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_no_reports_dir")
def test_other_principal_only_is_never_deleted() -> None:
    world = FakeWorld([("b-rg", _USER_B, "Owner", _SCOPE_RG)], leak_other_principals=True)
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_failed_no_delete(run)


def test_other_principal_listed_first_is_never_deleted() -> None:
    world = FakeWorld(
        [
            ("b-rg", _USER_B, "Owner", _SCOPE_RG),
            ("a-rg", _USER_A, "Owner", _SCOPE_RG),
        ],
        leak_other_principals=True,
    )
    run = _run(_report("Owner", _SCOPE_RG), world)
    assert "b-rg" not in world.deleted_labels(), f"the other principal was deleted: {world.deletes}"
    _assert_only_deleted(run, "a-rg")


# ---------------------------------------------------------------------------
# Case 6: post-delete check
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_no_reports_dir")
def test_post_check_ignores_same_role_at_parent() -> None:
    world = FakeWorld([
        ("rg", _USER_A, "Owner", _SCOPE_RG),
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
    ])
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_only_deleted(run, "rg")
    _assert_success(run)


@pytest.mark.usefixtures("_no_reports_dir")
def test_post_check_ignores_same_role_at_child() -> None:
    world = FakeWorld([
        ("sub", _USER_A, "Owner", _SCOPE_SUB),
        ("rg", _USER_A, "Owner", _SCOPE_RG),
        ("rg-other", _USER_A, "Owner", _SCOPE_RG_OTHER),
    ])
    run = _run(_report("Owner", _SCOPE_SUB), world)
    _assert_only_deleted(run, "sub")
    _assert_success(run)


@pytest.mark.usefixtures("_no_reports_dir")
def test_post_check_reports_target_that_stays() -> None:
    # The fake ignores the delete. The target is still there after it.
    world = FakeWorld([("rg", _USER_A, "Owner", _SCOPE_RG)], ignore_deletes=True)
    run = _run(_report("Owner", _SCOPE_RG), world)
    _assert_only_deleted(run, "rg")
    assert run.status != "success", f"the target stays, but the engine reports success\n{run.output[-2000:]}"


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    failed = 0
    for test in tests:
        try:
            test()
            print(f"ok - {test.__name__}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL - {test.__name__}: {str(exc).splitlines()[0] if str(exc) else ''}")
    if failed:
        raise SystemExit(f"{failed} test(s) failed")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 delete target assertions passed")
