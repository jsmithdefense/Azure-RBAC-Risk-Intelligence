"""
Judge tests for the v0.2.0 desktop GUI (change request CR-12, Y1 to Y6).

The tests do not call Azure, do not use the network and never open a
window. No test needs a display. They use these seams:
- judge_support.Isolation (stage 3a): no Azure, LLM or ARRI variables from
  the user, ARRI_REPORTS_DIR in a temporary folder, the working directory in
  an empty temporary folder, the network guard, and an
  AuthorizationManagementClient that raises when code builds one.
- ARRI_STATE_DIR in a temporary folder. signin.login, signin.logout and
  signin.get_credential are replaced with functions that raise. Thus no
  test can open a browser or read a real sign-in.
- A fake `webview` module in sys.modules for the tests of app.launch.
- Fakes for the module attributes that GuiApi calls:
  arri.signin.status, arri.signin.login, arri.analysis_api.run_analysis,
  the subscription list in arri.analysis_api, and
  arri.pdf_report.generate_pdf_report.
- Demo mode (GuiApi(demo=True)) for real data with no Azure call.
- Jobs: the tests poll progress() until the state is done or error, with a
  time limit.

How the judge reads the contract (assumptions where the contract is silent):
- An error is a dict with "ok" False and a non-empty "error" string. A
  success is any JSON-safe value that is not an error. The tests find the
  data in a success by its values, not by fixed key names, with these
  exceptions: status() has the four keys of Y2a at the top level, and
  progress() has the keys of Y2e at the top level.
- results() keeps the key names of the run_analysis summary
  (subscriptions_analyzed, total_assignments, unique_roles_assigned) and the
  subscription items (v0.3.0, CR-17 R2: they replace
  subscription_risk_ranking). A principal item has the principal id under
  "principal_id" or "id".
- The ranking basis line (v0.3.0, CR-17 A9) contains "ARRI's choice".
- Y2i: the test finds the public functions the same way as pywebview 6.2.1
  (webview/util.py, get_functions): each public method, and each method of
  a public non-callable object or class. Only the API methods may be there:
  the eight of Y2, since CR-13 Z3h the seven of Z3, and since CR-14 K10a
  list_models and sign_out (17 in all).
- CR-13 Z4d: each results() principal item also has "explained" (bool), and
  principal() also has "ai" (an object or null) at the top level.
- Y4b and Y4f: no "scheme://" URL at all in the web files, except to a
  loopback host. The page script does not set an href, open a window or
  change location. Thus a Learn source shows as text, not as a link.
- Y4c: CSP style-src 'self' blocks inline styles. Thus the page has no
  <style> element and no style attribute.
- The limits: the store error text (no encrypted token store) points to the
  CLI ("CLI", "terminal" or "arri"). The web files or the API text say the
  sign-in time-out (300 s or 5 minutes).
- Y1c: the message names `pip install ".[gui]"` or `pipx install ".[gui]"`.
"""

from __future__ import annotations

import ast
import builtins
import copy
import enum
import fnmatch
import html.parser
import importlib
import importlib.util
import inspect
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import types
import zipfile
from collections import UserDict
from pathlib import Path
from types import SimpleNamespace

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_PKG = _ROOT / "src" / "arri"
_GUI = _PKG / "gui"
_WEB = _GUI / "web"
_FAKE_JS = _ROOT / "tests" / "gui" / "fake_api.js"
_SUPPORT = _ROOT / "tests" / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_v020", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

from arri import analysis_api, rbac_collector, signin  # noqa: E402
from arri import demo as arri_demo  # noqa: E402
from arri import pdf_report  # noqa: E402

CR12_METHODS = {
    "status",
    "sign_in",
    "list_subscriptions",
    "start_scan",
    "progress",
    "results",
    "principal",
    "export_pdf",
}
# CR-13 Z3h changes Y2i: the page can call the eight CR-12 methods and these
# seven (15 in all). CR-14 K10a adds list_models and sign_out (17 in all).
# G6 holds for all 17.
CR13_METHODS = {
    "model_settings",
    "save_model_settings",
    "save_api_key",
    "clear_api_key",
    "explain_plan",
    "explain",
    "open_source",
}
CR14_METHODS = {"list_models", "sign_out"}
API_METHODS = CR12_METHODS | CR13_METHODS | CR14_METHODS
STATES = {"idle", "signing_in", "scanning", "done", "error"}

# Placeholder IDs only (the demo form).
TENANT = "00000000-0000-0000-0000-000000000099"
SUB_A = "00000000-0000-0000-0000-000000000031"
SUB_B = "00000000-0000-0000-0000-000000000032"
P_A = "00000000-0000-0000-0000-000000000041"
P_B = "00000000-0000-0000-0000-000000000042"
P_C = "00000000-0000-0000-0000-000000000043"
UNKNOWN = "00000000-0000-0000-0000-0000000000fe"
DEMO_SUB_1 = "00000000-0000-0000-0000-000000000001"
DEMO_OWNER = "00000000-0000-0000-0000-000000000011"

FAKE_SUBS = [
    {"id": SUB_A, "name": "judge-sub-a", "state": "Enabled"},
    {"id": SUB_B, "name": "judge-sub-b", "state": "Enabled"},
]

CSP_EXPECTED = (
    "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self'; "
    "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'"
)

JOB_TIMEOUT = 30.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _gui_api_module():
    return importlib.import_module("arri.gui.api")


def _gui_app_module():
    return importlib.import_module("arri.gui.app")


def _walk(value):
    """Give the value and each value inside it (dicts and lists)."""
    yield value
    if isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)


def _dump(value) -> str:
    return json.dumps(value, allow_nan=False, sort_keys=True)


def _assert_json_safe(value) -> None:
    try:
        _dump(value)
    except (TypeError, ValueError) as exc:
        pytest.fail(f"the result is not JSON-safe: {exc}: {value!r}")


def _is_error(result) -> bool:
    return (
        isinstance(result, dict)
        and result.get("ok") is False
        and isinstance(result.get("error"), str)
        and bool(result["error"].strip())
    )


def _assert_error(result, label: str) -> None:
    _assert_json_safe(result)
    assert _is_error(result), f"{label}: expected {{'ok': False, 'error': '...'}}, got {result!r}"


def _assert_ok(result, label: str) -> None:
    _assert_json_safe(result)
    assert not (isinstance(result, dict) and result.get("ok") is False), f"{label}: got an error: {result!r}"


def _sub_list(result) -> list[dict]:
    """Find the list of subscriptions (dicts with an id) in a result."""
    for value in _walk(result):
        if isinstance(value, list) and value and all(isinstance(v, dict) and "id" in v for v in value):
            return value
    pytest.fail(f"no list of subscriptions in the result: {result!r}")


def _principal_ids(value) -> list:
    return [d.get("principal_id", d.get("id")) for d in value if isinstance(d, dict)]


def _principal_list(result, expected_ids: list[str]) -> list[dict]:
    """Find the list of principals that holds exactly the expected ids."""
    for value in _walk(result):
        if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
            ids = _principal_ids(value)
            if sorted(ids, key=str) == sorted(expected_ids):
                return value
    pytest.fail(f"no list of principals with the ids {expected_ids} in the result: {result!r}")


def _has_subset_dict(result, expected: dict) -> bool:
    for value in _walk(result):
        if isinstance(value, dict) and all(k in value and value[k] == v for k, v in expected.items()):
            return True
    return False


def _has_list_of_subsets(result, expected: list[dict]) -> bool:
    for value in _walk(result):
        if isinstance(value, list) and len(value) == len(expected):
            if all(
                isinstance(got, dict) and all(k in got and got[k] == v for k, v in want.items())
                for got, want in zip(value, expected)
            ):
                return True
    return False


def _progress(api) -> dict:
    p = api.progress()
    _assert_json_safe(p)
    assert isinstance(p, dict), f"progress() must give a dict: {p!r}"
    assert p.get("state") in STATES, f"progress() state is not one of {sorted(STATES)}: {p!r}"
    return p


def _wait(api, timeout: float = JOB_TIMEOUT) -> dict:
    """Poll progress() until the state is done or error."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _progress(api)
        if last["state"] in ("done", "error"):
            return last
        time.sleep(0.02)
    pytest.fail(f"the job did not end in {timeout} s; last progress: {last!r}")


def _wait_for(api, predicate, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _progress(api)
        if predicate(last):
            return last
        time.sleep(0.02)
    pytest.fail(f"progress() did not reach the expected value in {timeout} s; last: {last!r}")


def _fraction_ok(value) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0 <= value <= 1
    )


class _Forbidden:
    """A function that must not be called. It records the call and raises."""

    def __init__(self, name: str):
        self.name = name
        self.calls = 0

    def __call__(self, *args, **kwargs):
        self.calls += 1
        raise AssertionError(f"judge: {self.name} must not be called in this test")


class FakeCredential:
    username = "judge-user@example.test"
    tenant_id = TENANT

    def get_token(self, *scopes, **kwargs):
        raise AssertionError("judge: no token in these tests")


class FakeStatus:
    """A fake signin.status. It gives a tenant id, which the GUI must hide."""

    def __init__(self, signed_in: bool = False):
        self.signed_in = signed_in
        self.calls = 0

    def __call__(self):
        self.calls += 1
        if not self.signed_in:
            return {"signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None}
        return {
            "signed_in": True,
            "username": "judge-user@example.test",
            "tenant_id": TENANT,
            "signed_in_at": "2026-12-15T10:00:00+00:00",
        }


class FakeLogin:
    """A fake signin.login. It can wait for a gate, and it can raise."""

    def __init__(self, status: FakeStatus, gate: threading.Event | None = None, exc: BaseException | None = None):
        self.status = status
        self.gate = gate
        self.exc = exc
        self.calls: list[dict] = []

    def __call__(self, *args, **kwargs):
        self.calls.append({"args": args, "kwargs": kwargs, "thread": threading.current_thread()})
        if self.gate is not None:
            self.gate.wait(10)
        if self.exc is not None:
            raise self.exc
        self.status.signed_in = True
        return self.status()


class FakeRun:
    """
    A fake analysis_api.run_analysis.

    steps: (current, total, message, gate). The fake calls progress, then
    waits for the gate (when it is not None).
    """

    def __init__(self, result: dict | None = None, exc: BaseException | None = None, steps=()):
        self.result = result
        self.exc = exc
        self.steps = list(steps)
        self.calls: list[dict] = []

    def __call__(self, subscription_ids=None, *args, **kwargs):
        self.calls.append(
            {
                "ids": list(subscription_ids) if subscription_ids is not None else None,
                "args": args,
                "kwargs": kwargs,
                "thread": threading.current_thread(),
            }
        )
        progress = kwargs.get("progress")
        for current, total, message, gate in self.steps:
            if progress is not None:
                progress(float(current), float(total), message)
            if gate is not None:
                gate.wait(10)
        if self.exc is not None:
            raise self.exc
        return copy.deepcopy(self.result)


def _assignment(role: str, scope_rg: str, tier: str, n: int, sub: str = SUB_A) -> dict:
    # v0.3.0 (CR-17 R4): access_tier, assignment_id and direct_user replace
    # the score and the severity. n makes the assignment id.
    scope = f"/subscriptions/{sub}/resourceGroups/{scope_rg}"
    return {
        "role_name": role,
        "classification": f"class-of-{role.lower().replace(' ', '-')}",
        "access_tier": tier,
        "assignment_id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000{n:02x}",
        "direct_user": False,
        "triggering_action": f"Judge.Action/{role.replace(' ', '')}/write",
        "basis": "microsoft_rule",
        "source": f"https://learn.microsoft.com/judge/{role.lower().replace(' ', '-')}",
        "classification_source": "inferred_from_permissions",
        "scope": scope,
        "scope_type": "resource_group",
        "scope_display_name": scope_rg,
        "subscription_id": sub,
    }


def _principal(pid: str, name: str, ptype: str, rank: int, spread: int, assignments: list[dict]) -> dict:
    # v0.3.0 (CR-17 R3): the access facts replace the score and the severity.
    for a in assignments:
        a["direct_user"] = ptype == "User"
    return {
        "display_name": name,
        "principal_id": pid,
        "principal_type": ptype,
        "rank": rank,
        "resolution": "resolved",
        "group_member_count": 4 if ptype == "Group" else None,
        "access_tier": assignments[0]["access_tier"],
        "breadth": "resource_group",
        "spread": spread,
        "assignment_count": len(assignments),
        "access_summary": f"{assignments[0]['role_name']} at resource group scope",
        "capabilities": [f"judge-capability-{rank}"],
        "assignments": assignments,
    }


def _fake_result(report_path: Path | None) -> dict:
    """
    A run_analysis result. The order of the principals is B, C, A. That is
    not the order of the names or the ids. The GUI must keep it.
    """
    a = _principal(P_A, "judge-alpha", "User", 3, 2, [
        _assignment("Judge Alpha Role", "rg-judge-alpha", "other", 0xa1),
        _assignment("Judge Alpha Second", "rg-judge-alpha-2", "other", 0xa2),
    ])
    b = _principal(P_B, "judge-beta", "Group", 1, 1, [
        _assignment("Judge Beta Role", "rg-judge-beta", "change_access", 0xa3),
    ])
    c = _principal(P_C, "judge-gamma", "ServicePrincipal", 2, 1, [
        _assignment("Judge Gamma Role", "rg-judge-gamma", "full_control", 0xa4, sub=SUB_B),
    ])
    return {
        "summary": {
            "subscriptions_analyzed": 2,
            "total_assignments": 4,
            "unique_roles_assigned": 4,
            "principals_found": 3,
            "ai_enrichment": False,
        },
        # v0.3.0 (CR-17 R2): the subscription items replace the risk ranking.
        "subscriptions": [
            {
                "id": SUB_A, "name": "judge-sub-a", "assignment_count": 3, "principal_count": 2,
                "change_access_principals": 1, "full_control_principals": 0, "owner_count": 0,
                "owner_flags": [], "direct_user_assignments": 2,
            },
            {
                "id": SUB_B, "name": "judge-sub-b", "assignment_count": 1, "principal_count": 1,
                "change_access_principals": 0, "full_control_principals": 1, "owner_count": 1,
                "owner_flags": [{
                    "flag": "single_owner",
                    "policy": "There should be more than one owner assigned to your subscription",
                    "basis": "microsoft_rule",
                    "source": "https://learn.microsoft.com/azure/defender-for-cloud/recommendations-reference-identity-access",
                }],
                "direct_user_assignments": 0,
            },
        ],
        "role_classifications": [],
        "principals": [b, c, a],
        "orphaned_assignments": [],
        "unresolved_principal_count": 0,
        "report_id": report_path.stem if report_path else None,
        "report_path": str(report_path) if report_path else None,
    }


class Ctx:
    """The state of one test: isolation, gates and the APIs to drain."""

    def __init__(self, iso, monkeypatch, tmp_path: Path):
        self.iso = iso
        self.mp = monkeypatch
        self.tmp = tmp_path
        self.reports = iso.reports
        self.gates: list[threading.Event] = []
        self.apis: list = []
        self.status = FakeStatus(signed_in=False)
        self.login = _Forbidden("signin.login")

    def gate(self) -> threading.Event:
        event = threading.Event()
        self.gates.append(event)
        return event

    def api(self, **kwargs):
        api = _gui_api_module().GuiApi(**kwargs)
        self.apis.append(api)
        return api

    def use_status(self, status: FakeStatus) -> None:
        self.status = status
        self.mp.setattr(signin, "status", status)

    def use_login(self, login) -> None:
        self.login = login
        self.mp.setattr(signin, "login", login)

    def use_subs(self, holder: dict) -> None:
        """Give the subscriptions in holder["subs"] on each route in analysis_api."""

        def listing(credential=None, *args, **kwargs):
            return [dict(s) for s in holder["subs"]]

        def resolve(credential=None, subscription_ids=None, *args, **kwargs):
            subs = [dict(s) for s in holder["subs"]]
            if not subscription_ids:
                return subs
            wanted = {s.lower() for s in subscription_ids}
            return [s for s in subs if s["id"].lower() in wanted]

        self.mp.setattr(analysis_api, "_credential", lambda *a, **k: FakeCredential())
        self.mp.setattr(analysis_api, "enumerate_subscriptions", listing)
        self.mp.setattr(analysis_api, "_resolve_target_subscriptions", resolve)
        self.mp.setattr(rbac_collector, "enumerate_subscriptions", listing)

    def use_run(self, fake: FakeRun) -> FakeRun:
        self.mp.setattr(analysis_api, "run_analysis", fake)
        return fake

    def report_file(self) -> Path:
        self.reports.mkdir(parents=True, exist_ok=True)
        path = self.reports / "rbac_risk_20261215_000001.json"
        path.write_text("{}", encoding="utf-8")
        return path

    def drain(self) -> None:
        for event in self.gates:
            event.set()
        deadline = time.monotonic() + 15
        for api in self.apis:
            while time.monotonic() < deadline:
                try:
                    state = api.progress().get("state")
                except Exception:
                    break
                if state not in ("signing_in", "scanning"):
                    break
                time.sleep(0.02)


@pytest.fixture
def ctx(monkeypatch, tmp_path):
    iso = js.Isolation(monkeypatch, tmp_path, demo=False).start()
    # GuiApi(demo=True) writes ARRI_DEMO into os.environ. Record the value
    # first, so that monkeypatch removes it at the end of the test.
    monkeypatch.setenv("ARRI_DEMO", "0")
    monkeypatch.delenv("ARRI_DEMO")
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ARRI_STATE_DIR", str(state))
    monkeypatch.setattr(signin, "logout", _Forbidden("signin.logout"))
    monkeypatch.setattr(signin, "get_credential", _Forbidden("signin.get_credential"))

    def _no_input(*args, **kwargs):
        raise EOFError("judge: no input in these tests")

    monkeypatch.setattr(builtins, "input", _no_input)
    c = Ctx(iso, monkeypatch, tmp_path)
    c.use_status(FakeStatus(signed_in=False))
    c.use_login(_Forbidden("signin.login"))
    try:
        yield c
    finally:
        c.drain()
        iso.stop()
    iso.check()


def _demo_scan(api, ids: list[str] | None = None) -> dict:
    subs = _sub_list(api.list_subscriptions())
    ids = ids or [s["id"] for s in subs]
    started = api.start_scan(ids)
    _assert_ok(started, "start_scan (demo)")
    end = _wait(api)
    assert end["state"] == "done", f"the demo scan did not end in done: {end!r}"
    return end


def _scan_with(ctx: Ctx, api, fake: FakeRun, ids: list[str] | None = None) -> dict:
    ctx.use_subs({"subs": FAKE_SUBS})
    ctx.use_run(fake)
    _sub_list(api.list_subscriptions())
    started = api.start_scan(ids or [SUB_A, SUB_B])
    _assert_ok(started, "start_scan")
    return _wait(api)


# ---------------------------------------------------------------------------
# Fake webview module for app.launch
# ---------------------------------------------------------------------------


class _FakeSettings(UserDict):
    """Like webview.util.ImmutableDict in 6.2.1: no new key, no delete."""

    def __init__(self, initial):
        self.data = dict(initial)

    def __setitem__(self, key, value):
        if key not in self.data:
            raise KeyError(f"Cannot add new key '{key}'. Only existing keys can be modified.")
        super().__setitem__(key, value)

    def __delitem__(self, key):
        raise KeyError("Deleting keys is not allowed.")


class _FakeFileDialog(enum.IntEnum):
    OPEN = 10
    FOLDER = 20
    SAVE = 30


def _fake_webview():
    """
    Make a fake `webview` module. The settings start with UNSAFE values, so
    a test can see that launch() sets each value of Y4a.
    """
    mod = types.ModuleType("webview")
    rec = SimpleNamespace(windows=[], start_calls=[], dialogs=[], dialog_result=None, order=[])
    mod.settings = _FakeSettings(
        {
            "ALLOW_DOWNLOADS": True,
            "ALLOW_FILE_URLS": True,
            "DRAG_REGION_SELECTOR": ".pywebview-drag-region",
            "DRAG_REGION_DIRECT_TARGET_ONLY": False,
            "DEFAULT_HTTP_PORT": 42001,
            "OPEN_EXTERNAL_LINKS_IN_BROWSER": False,
            "OPEN_DEVTOOLS_IN_DEBUG": True,
            "REMOTE_DEBUGGING_PORT": 9222,
            "IGNORE_SSL_ERRORS": True,
            "SHOW_DEFAULT_MENUS": True,
            "WEBVIEW2_RUNTIME_PATH": None,
        }
    )
    mod.FileDialog = _FakeFileDialog
    mod.windows = []

    class FakeWindow:
        def __init__(self, kwargs):
            self.kwargs = kwargs

        def create_file_dialog(self, *args, **kwargs):
            rec.dialogs.append({"args": args, "kwargs": kwargs, "thread": threading.current_thread()})
            # pywebview 6.2.1 (cocoa) gives the file name as a str, or None.
            return rec.dialog_result

    names = ["title", "url", "html", "js_api"]

    def create_window(*args, **kwargs):
        bound = dict(zip(names, args))
        bound.update(kwargs)
        rec.order.append(("create_window", threading.current_thread()))
        window = FakeWindow(bound)
        rec.windows.append(window)
        mod.windows.append(window)
        return window

    def start(*args, **kwargs):
        rec.order.append(("start", threading.current_thread()))
        rec.start_calls.append(
            {"args": args, "kwargs": kwargs, "thread": threading.current_thread(), "settings": dict(mod.settings)}
        )

    mod.create_window = create_window
    mod.start = start
    return mod, rec


@pytest.fixture
def fake_webview(monkeypatch):
    mod, rec = _fake_webview()
    monkeypatch.setitem(sys.modules, "webview", mod)
    return rec


def _launch(demo: bool):
    app = _gui_app_module()
    return app.launch(demo=demo)


# ---------------------------------------------------------------------------
# Static file helpers
# ---------------------------------------------------------------------------


def _web_file(name: str) -> Path:
    path = _WEB / name
    assert path.is_file(), f"the web file is missing: {path}"
    return path


def _web_text(name: str) -> str:
    return _web_file(name).read_text(encoding="utf-8")


def _web_files() -> list[Path]:
    assert _WEB.is_dir(), f"the web folder is missing: {_WEB}"
    files = sorted(p for p in _WEB.rglob("*") if p.is_file())
    assert files, f"the web folder is empty: {_WEB}"
    return files


def _js_files() -> list[Path]:
    return [p for p in _web_files() if p.suffix == ".js"]


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"(^|[\s;{}()])//[^\n]*", r"\1", text)


class _Html(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, list[tuple[str, str | None]]]] = []
        self.script_bodies: list[str] = []
        self._body: list[str] | None = None
        self.in_head = False
        self.head_tags: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, attrs))
        if tag == "head":
            self.in_head = True
        if tag == "script":
            self._body = []

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, attrs))

    def handle_endtag(self, tag):
        if tag == "script" and self._body is not None:
            self.script_bodies.append("".join(self._body))
            self._body = None
        if tag == "head":
            self.in_head = False

    def handle_data(self, data):
        if self._body is not None:
            self._body.append(data)


def _parse_index() -> _Html:
    parser = _Html()
    parser.feed(_web_text("index.html"))
    parser.close()
    return parser


def _csp_directives(text: str) -> dict[str, frozenset[str]]:
    out: dict[str, frozenset[str]] = {}
    for part in text.split(";"):
        words = part.split()
        if words:
            out[words[0].lower()] = frozenset(words[1:])
    return out


def _pyproject() -> dict:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _exposed_functions(obj) -> set[str]:
    """
    Find the functions that pywebview 6.2.1 exposes to the page for a js_api
    object. This is the walk of webview/util.py, get_functions.
    """
    seen: set[int] = set()
    out: set[str] = set()

    def walk(o, base: str) -> None:
        if id(o) in seen:
            return
        seen.add(id(o))
        for name in dir(o):
            if name.startswith("_"):
                continue
            full = f"{base}.{name}" if base else name
            try:
                attr = getattr(o, name)
            except Exception:
                continue
            if not getattr(attr, "_serializable", True):
                continue
            if inspect.ismethod(attr) or inspect.isfunction(attr):
                out.add(full)
            elif inspect.isclass(attr) or (not callable(attr) and hasattr(attr, "__module__")):
                walk(attr, full)

    walk(obj, "")
    return out


# ===========================================================================
# Y1. Command and packaging
# ===========================================================================


def test_y1a_gui_extra_with_platform_markers() -> None:
    req_mod = pytest.importorskip("packaging.requirements")
    markers = pytest.importorskip("packaging.markers")
    spec_mod = pytest.importorskip("packaging.specifiers")
    utils = pytest.importorskip("packaging.utils")

    extras = _pyproject()["project"].get("optional-dependencies", {})
    assert "gui" in extras, f"pyproject has no optional extra 'gui': {sorted(extras)}"
    reqs = [req_mod.Requirement(s) for s in extras["gui"]]
    platforms = {
        "darwin": {"sys_platform": "darwin", "platform_system": "Darwin", "os_name": "posix"},
        "win32": {"sys_platform": "win32", "platform_system": "Windows", "os_name": "nt"},
        "linux": {"sys_platform": "linux", "platform_system": "Linux", "os_name": "posix"},
    }
    wanted_spec = spec_mod.SpecifierSet(">=6.2.1,<7")
    for plat, values in platforms.items():
        env = markers.default_environment()
        env.update(values)
        active = [r for r in reqs if r.marker is None or r.marker.evaluate(env)]
        pyweb = [r for r in active if utils.canonicalize_name(r.name) == "pywebview"]
        assert len(pyweb) == 1, f"{plat}: expected one pywebview requirement, got {[str(r) for r in pyweb]}"
        req = pyweb[0]
        assert req.specifier == wanted_spec, f"{plat}: specifier {req.specifier} is not {wanted_spec}"
        want_extras = {"qt"} if plat == "linux" else set()
        assert set(req.extras) == want_extras, f"{plat}: extras {sorted(req.extras)}, expected {sorted(want_extras)}"

    # The default install does not change: no new required dependency.
    deps = _pyproject()["project"]["dependencies"]
    names = {utils.canonicalize_name(req_mod.Requirement(d).name) for d in deps}
    assert names == {
        "azure-identity",
        "msal",
        "azure-mgmt-authorization",
        "azure-mgmt-subscription",
        "reportlab",
        "fastmcp",
    }, f"the required dependencies changed: {sorted(names)}"
    reqs_txt = (_ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "pywebview" not in reqs_txt, "requirements.txt must not require pywebview"


def _run_cli(monkeypatch, argv: list[str]):
    """Run arri.main.main() with a fake launch. Give (calls, exit code)."""
    app = _gui_app_module()
    import arri.main as arri_main

    calls: list[bool] = []

    def fake_launch(demo=False, *args, **kwargs):
        calls.append(bool(demo))
        return 0

    original = app.launch
    for modname in ("arri.main", "arri.gui", "arri.gui.app"):
        mod = importlib.import_module(modname)
        if getattr(mod, "launch", None) is original:
            monkeypatch.setattr(mod, "launch", fake_launch)
    monkeypatch.setattr(sys, "argv", argv)
    code = None
    try:
        arri_main.main()
    except SystemExit as exc:
        code = exc.code
    return calls, code


def test_y1b_arri_gui_calls_launch_without_demo(ctx) -> None:
    calls, code = _run_cli(ctx.mp, ["arri", "gui"])
    assert calls == [False], f"`arri gui` must call launch(demo=False) one time: {calls}, exit {code}"
    assert code in (None, 0), f"exit code {code}"
    assert os.environ.get("ARRI_DEMO", "") != "1", "`arri gui` must not start demo mode"


def test_y1b_arri_gui_demo_calls_launch_with_demo(ctx) -> None:
    calls, code = _run_cli(ctx.mp, ["arri", "gui", "--demo"])
    assert calls == [True], f"`arri gui --demo` must call launch(demo=True) one time: {calls}, exit {code}"
    assert code in (None, 0), f"exit code {code}"


def test_y1b_help_lists_login_logout_gui(ctx, capsys) -> None:
    ctx.mp.setattr(sys, "argv", ["arri", "--help"])
    import arri.main as arri_main

    with pytest.raises(SystemExit) as exc:
        arri_main.main()
    assert exc.value.code in (0, None)
    out = capsys.readouterr().out
    for word in ("login", "logout", "gui"):
        assert re.search(rf"\b{word}\b", out), f"`arri --help` does not show {word!r}:\n{out}"


def test_y1b_gui_subcommand_has_own_demo_flag(ctx, capsys) -> None:
    ctx.mp.setattr(sys, "argv", ["arri", "gui", "--help"])
    import arri.main as arri_main

    with pytest.raises(SystemExit) as exc:
        arri_main.main()
    assert exc.value.code in (0, None), f"`arri gui --help` exit code {exc.value.code}"
    out = capsys.readouterr().out
    assert "--demo" in out, f"`arri gui --help` does not show --demo:\n{out}"


def test_y1b_launch_returns_int_zero(ctx, fake_webview) -> None:
    code = _launch(demo=True)
    assert isinstance(code, int) and not isinstance(code, bool) and code == 0, f"launch() gave {code!r}"


def test_y1b_launch_demo_sets_demo_mode(ctx, fake_webview) -> None:
    _launch(demo=True)
    assert os.environ.get("ARRI_DEMO") == "1", "launch(demo=True) must set ARRI_DEMO=1"
    api = fake_webview.windows[0].kwargs.get("js_api")
    ctx.apis.append(api)
    status = api.status()
    assert isinstance(status, dict) and status.get("demo") is True, f"status() in demo: {status!r}"


def test_y1b_launch_no_demo_is_not_demo(ctx, fake_webview) -> None:
    _launch(demo=False)
    assert os.environ.get("ARRI_DEMO", "") != "1", "launch(demo=False) must not set ARRI_DEMO=1"
    api = fake_webview.windows[0].kwargs.get("js_api")
    ctx.apis.append(api)
    status = api.status()
    assert isinstance(status, dict) and status.get("demo") is False, f"status() not in demo: {status!r}"


def test_y1c_missing_pywebview_message_and_exit_1(tmp_path) -> None:
    work = tmp_path / "cwd"
    work.mkdir()
    env = js.clean_env()
    env["ARRI_STATE_DIR"] = str(tmp_path / "state")
    env["ARRI_REPORTS_DIR"] = str(tmp_path / "reports")
    code = (
        "import sys\n"
        "sys.modules['webview'] = None\n"
        "sys.argv = ['arri', 'gui']\n"
        "from arri.main import main\n"
        "main()\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )
    both = result.stdout + result.stderr
    assert result.returncode == 1, f"exit code {result.returncode}, expected 1:\n{both[-2000:]}"
    assert "Traceback" not in both, f"a traceback was printed:\n{both[-2000:]}"
    assert re.search(r'pipx? install "\.\[gui\]"', both), (
        f'the message does not name pip install ".[gui]" or pipx install ".[gui]":\n{both[-2000:]}'
    )


@pytest.mark.parametrize("module", ["arri.gui.api", "arri.gui.app"])
def test_y1d_import_does_not_import_webview(tmp_path, module) -> None:
    env = js.clean_env()
    env["ARRI_STATE_DIR"] = str(tmp_path / "state")
    env["ARRI_REPORTS_DIR"] = str(tmp_path / "reports")
    code = f"import sys\nimport {module}\nprint('WEBVIEW_IMPORTED=' + str('webview' in sys.modules))\n"
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, f"import {module} failed:\n{result.stderr[-2000:]}"
    assert "WEBVIEW_IMPORTED=False" in result.stdout, f"import {module} imported webview: {result.stdout!r}"


def test_y1e_version_in_pyproject() -> None:
    # CR-17 J14: the version is 0.3.0.
    version = _pyproject()["project"]["version"]
    assert version == "0.3.0", version


def test_y1e_version_in_package() -> None:
    import arri

    # CR-17 J14: the version is 0.3.0.
    assert arri.__version__ == "0.3.0", arri.__version__


# ===========================================================================
# Y2. The API class
# ===========================================================================


def test_y2a_status_signed_in_without_tenant_id(ctx) -> None:
    ctx.use_status(FakeStatus(signed_in=True))
    api = ctx.api()
    result = api.status()
    _assert_ok(result, "status()")
    assert isinstance(result, dict), result
    for key in ("signed_in", "username", "signed_in_at", "demo"):
        assert key in result, f"status() has no {key!r}: {result!r}"
    assert result["signed_in"] is True
    assert result["username"] == "judge-user@example.test"
    assert result["signed_in_at"] == "2026-12-15T10:00:00+00:00"
    assert result["demo"] is False
    assert TENANT not in _dump(result), f"status() gives the tenant id: {result!r}"
    assert not any("tenant" in str(k).lower() for d in _walk(result) if isinstance(d, dict) for k in d), (
        f"status() has a tenant key: {result!r}"
    )


def test_y2a_status_not_signed_in(ctx) -> None:
    api = ctx.api()
    result = api.status()
    _assert_ok(result, "status()")
    assert result.get("signed_in") is False, result
    assert result.get("username") is None, result
    assert result.get("demo") is False, result


def test_y2a_status_demo_without_tenant_id(ctx) -> None:
    ctx.use_status(FakeStatus(signed_in=True))
    api = ctx.api(demo=True)
    result = api.status()
    _assert_ok(result, "status() in demo")
    assert result.get("demo") is True, result
    for key in ("signed_in", "username", "signed_in_at", "demo"):
        assert key in result, f"status() has no {key!r}: {result!r}"
    assert TENANT not in _dump(result), f"status() gives the tenant id: {result!r}"


def test_y2a_status_error_does_not_raise(ctx) -> None:
    def broken():
        raise RuntimeError("judge: the state file cannot be read")

    ctx.mp.setattr(signin, "status", broken)
    api = ctx.api()
    _assert_error(api.status(), "status() when signin.status raises")


def test_y2b_sign_in_runs_on_worker_and_returns_at_once(ctx) -> None:
    status = FakeStatus(signed_in=False)
    ctx.use_status(status)
    gate = ctx.gate()
    login = FakeLogin(status, gate=gate)
    ctx.use_login(login)
    api = ctx.api()

    start = time.monotonic()
    result = api.sign_in()
    elapsed = time.monotonic() - start
    _assert_ok(result, "sign_in()")
    assert elapsed < 2.0, f"sign_in() did not return at once ({elapsed:.2f} s)"
    p = _wait_for(api, lambda p: p["state"] == "signing_in")
    assert p["state"] == "signing_in"
    _wait_for(api, lambda p: len(login.calls) == 1)
    assert login.calls[0]["thread"] is not threading.main_thread(), "signin.login ran on the main thread"
    assert isinstance(login.calls[0]["thread"], threading.Thread)

    gate.set()
    end = _wait(api)
    assert end["state"] == "done", end
    after = api.status()
    assert after.get("signed_in") is True, f"status() after the sign-in: {after!r}"
    assert TENANT not in _dump(after)


def test_y2b_sign_in_not_in_demo(ctx) -> None:
    login = _Forbidden("signin.login")
    ctx.use_login(login)
    api = ctx.api(demo=True)
    _assert_error(api.sign_in(), "sign_in() in demo")
    time.sleep(0.2)
    assert login.calls == 0, "signin.login was called in demo mode"
    assert _progress(api)["state"] != "signing_in"


def test_y2c_list_subscriptions_demo(ctx) -> None:
    api = ctx.api(demo=True)
    result = api.list_subscriptions()
    _assert_ok(result, "list_subscriptions() in demo")
    got = [(s.get("id"), s.get("name"), s.get("state")) for s in _sub_list(result)]
    want = [(s["id"], s["name"], s["state"]) for s in arri_demo.enumerate_subscriptions()]
    assert got == want, f"demo subscriptions: {got}, expected {want}"


def test_y2c_list_subscriptions_signed_in(ctx) -> None:
    ctx.use_status(FakeStatus(signed_in=True))
    ctx.use_subs({"subs": FAKE_SUBS})
    api = ctx.api()
    result = api.list_subscriptions()
    _assert_ok(result, "list_subscriptions()")
    got = [(s.get("id"), s.get("name"), s.get("state")) for s in _sub_list(result)]
    want = [(s["id"], s["name"], s["state"]) for s in FAKE_SUBS]
    assert got == want, f"subscriptions: {got}, expected {want}"


def test_y2c_list_subscriptions_error_does_not_raise(ctx) -> None:
    def no_sign_in(*args, **kwargs):
        raise signin.SignInError("judge: no sign-in. Run `arri login` in a terminal.")

    ctx.mp.setattr(analysis_api, "_credential", no_sign_in)
    ctx.mp.setattr(analysis_api, "_resolve_target_subscriptions", lambda *a, **k: no_sign_in())
    ctx.mp.setattr(analysis_api, "enumerate_subscriptions", lambda *a, **k: no_sign_in())
    api = ctx.api()
    _assert_error(api.list_subscriptions(), "list_subscriptions() with no sign-in")


def test_y2d_start_scan_runs_on_worker_and_returns_at_once(ctx) -> None:
    ctx.use_subs({"subs": FAKE_SUBS})
    gate = ctx.gate()
    fake = ctx.use_run(FakeRun(_fake_result(ctx.report_file()), steps=[(1, 4, "Analyzing judge-sub-a", gate)]))
    api = ctx.api()
    _sub_list(api.list_subscriptions())

    start = time.monotonic()
    result = api.start_scan([SUB_A])
    elapsed = time.monotonic() - start
    _assert_ok(result, "start_scan()")
    assert elapsed < 2.0, f"start_scan() did not return at once ({elapsed:.2f} s)"
    _wait_for(api, lambda p: p["state"] == "scanning" and len(fake.calls) == 1)
    call = fake.calls[0]
    assert call["thread"] is not threading.main_thread(), "run_analysis ran on the main thread"
    assert isinstance(call["thread"], threading.Thread)
    assert call["ids"] is not None and sorted(call["ids"]) == [SUB_A], f"run_analysis ids: {call['ids']}"
    assert call["kwargs"].get("save_report") is True, f"run_analysis needs save_report=True: {call['kwargs']}"
    assert callable(call["kwargs"].get("progress")), "run_analysis needs a progress callback"
    gate.set()
    assert _wait(api)["state"] == "done"


@pytest.mark.parametrize(
    "bad",
    [
        None,
        SUB_A,
        123,
        {"id": SUB_A},
        [],
        [UNKNOWN],
        [SUB_A, UNKNOWN],
        [123],
        [None],
        [{"id": SUB_A}],
    ],
    ids=["none", "str", "int", "dict", "empty", "unknown", "one-unknown", "int-item", "none-item", "dict-item"],
)
def test_y2d_start_scan_validates_argument(ctx, bad) -> None:
    ctx.use_subs({"subs": FAKE_SUBS})
    fake = ctx.use_run(FakeRun(_fake_result(None)))
    api = ctx.api()
    _sub_list(api.list_subscriptions())
    _assert_error(api.start_scan(bad), f"start_scan({bad!r})")
    time.sleep(0.1)
    assert fake.calls == [], f"run_analysis was called for start_scan({bad!r})"
    assert _progress(api)["state"] != "scanning"


def test_y2d_start_scan_needs_list_first(ctx) -> None:
    ctx.use_subs({"subs": FAKE_SUBS})
    fake = ctx.use_run(FakeRun(_fake_result(None)))
    api = ctx.api()
    _assert_error(api.start_scan([SUB_A]), "start_scan() before list_subscriptions()")
    time.sleep(0.1)
    assert fake.calls == []


def test_y2d_start_scan_uses_last_list(ctx) -> None:
    holder = {"subs": FAKE_SUBS}
    ctx.use_subs(holder)
    fake = ctx.use_run(FakeRun(_fake_result(None)))
    api = ctx.api()
    _sub_list(api.list_subscriptions())
    holder["subs"] = [FAKE_SUBS[1]]
    _sub_list(api.list_subscriptions())
    _assert_error(api.start_scan([SUB_A]), "start_scan() with an id that is not in the last list")
    time.sleep(0.1)
    assert fake.calls == []
    _assert_ok(api.start_scan([SUB_B]), "start_scan() with an id of the last list")
    assert _wait(api)["state"] == "done"


def test_y2d_start_scan_demo_unknown_id(ctx) -> None:
    api = ctx.api(demo=True)
    _sub_list(api.list_subscriptions())
    _assert_error(api.start_scan(["00000000-0000-0000-0000-000000000003"]), "start_scan() unknown demo id")


def test_y2d_second_scan_while_running_is_error(ctx) -> None:
    ctx.use_subs({"subs": FAKE_SUBS})
    gate = ctx.gate()
    fake = ctx.use_run(FakeRun(_fake_result(None), steps=[(1, 3, "Analyzing judge-sub-a", gate)]))
    api = ctx.api()
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A]), "first start_scan()")
    _wait_for(api, lambda p: p["state"] == "scanning")
    _assert_error(api.start_scan([SUB_A]), "second start_scan() while a scan runs")
    gate.set()
    assert _wait(api)["state"] == "done"
    assert len(fake.calls) == 1, f"run_analysis calls: {len(fake.calls)}"


def test_y2e_progress_idle_at_start(ctx) -> None:
    api = ctx.api()
    p = _progress(api)
    assert p["state"] == "idle", p
    assert _fraction_ok(p.get("fraction")), f"fraction: {p!r}"
    assert isinstance(p.get("message"), str), f"message: {p!r}"


def test_y2e_progress_during_scan(ctx) -> None:
    ctx.use_subs({"subs": FAKE_SUBS})
    gate1 = ctx.gate()
    gate2 = ctx.gate()
    ctx.use_run(
        FakeRun(
            _fake_result(None),
            steps=[(1, 4, "Analyzing judge-sub-a", gate1), (3, 4, "Resolving judge names", gate2)],
        )
    )
    api = ctx.api()
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A, SUB_B]), "start_scan()")

    p1 = _wait_for(api, lambda p: "Analyzing judge-sub-a" in str(p.get("message")))
    assert p1["state"] == "scanning", p1
    assert _fraction_ok(p1.get("fraction")) and 0 < p1["fraction"] < 1, f"fraction after step 1 of 4: {p1!r}"
    gate1.set()
    p2 = _wait_for(api, lambda p: "Resolving judge names" in str(p.get("message")))
    assert p2["state"] == "scanning", p2
    assert _fraction_ok(p2.get("fraction")) and p2["fraction"] > p1["fraction"], (
        f"the fraction did not grow: {p1!r} then {p2!r}"
    )
    gate2.set()
    end = _wait(api)
    assert end["state"] == "done", end
    assert _fraction_ok(end.get("fraction")), end


def test_y2e_progress_error_has_error_text(ctx) -> None:
    end = _scan_with(ctx, ctx.api(), FakeRun(exc=RuntimeError("judge scan failure 7")))
    assert end["state"] == "error", end
    assert isinstance(end.get("error"), str) and end["error"].strip(), f"no error text: {end!r}"
    assert _fraction_ok(end.get("fraction")), end


def test_y2e_page_does_not_use_window_state() -> None:
    for path in _js_files():
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"pywebview\s*\.\s*state\b", text), f"{path.name} uses pywebview.state"


def test_y2f_results_before_scan_is_error(ctx) -> None:
    _assert_error(ctx.api().results(), "results() before a scan")


def test_y2f_results_keep_run_analysis_data_and_order(ctx) -> None:
    fake_result = _fake_result(ctx.report_file())
    api = ctx.api()
    end = _scan_with(ctx, api, FakeRun(fake_result))
    assert end["state"] == "done", end
    result = api.results()
    _assert_ok(result, "results()")

    expected_ids = [p["principal_id"] for p in fake_result["principals"]]
    principals = _principal_list(result, expected_ids)
    assert _principal_ids(principals) == expected_ids, (
        f"the order of the principals changed: {_principal_ids(principals)}, expected {expected_ids}"
    )
    for got, want in zip(principals, fake_result["principals"]):
        values = list(got.values())
        for field in ("display_name", "principal_type", "rank", "access_summary", "resolution"):
            assert want[field] in values, f"principal {want['principal_id']}: no {field} value {want[field]!r}"

    summary = {k: fake_result["summary"][k] for k in ("subscriptions_analyzed", "total_assignments", "unique_roles_assigned")}
    assert _has_subset_dict(result, summary), f"results() has no tenant summary {summary}: {result!r}"
    assert _has_list_of_subsets(result, fake_result["subscriptions"]), (
        f"results() has no subscription items in the order of run_analysis: {result!r}"
    )
    lines = [v for v in _walk(result) if isinstance(v, str) and "arri's choice" in v.lower()]
    assert lines, f"results() has no ranking basis line (CR-17 A9): {result!r}"


def test_y2f_results_demo_order_is_run_analysis_order(ctx) -> None:
    ctx.mp.setenv("ARRI_DEMO", "1")
    # CR-22 S4: the GUI scan asks for up to 50 principals.
    direct = analysis_api.run_analysis([DEMO_SUB_1], top_n=50, save_report=False)
    expected_ids = [p["principal_id"] for p in direct["principals"]]
    api = ctx.api(demo=True)
    _demo_scan(api, [DEMO_SUB_1])
    result = api.results()
    _assert_ok(result, "results() in demo")
    principals = _principal_list(result, expected_ids)
    assert _principal_ids(principals) == expected_ids
    summary = {k: direct["summary"][k] for k in ("subscriptions_analyzed", "total_assignments", "unique_roles_assigned")}
    assert _has_subset_dict(result, summary), f"no demo summary {summary}"


def test_y2f_results_after_failed_scan_is_error(ctx) -> None:
    api = ctx.api()
    end = _scan_with(ctx, api, FakeRun(exc=RuntimeError("judge scan failure")))
    assert end["state"] == "error"
    _assert_error(api.results(), "results() after a failed first scan")


def test_y2g_principal_gives_its_assignments(ctx) -> None:
    fake_result = _fake_result(ctx.report_file())
    api = ctx.api()
    assert _scan_with(ctx, api, FakeRun(fake_result))["state"] == "done"
    result = api.principal(P_A)
    _assert_ok(result, "principal(P_A)")
    text = _dump(result)
    alpha = next(p for p in fake_result["principals"] if p["principal_id"] == P_A)
    for assignment in alpha["assignments"]:
        for field in ("role_name", "classification", "access_tier", "triggering_action", "source", "assignment_id"):
            assert json.dumps(assignment[field]) in text, f"principal(P_A) has no {field} {assignment[field]!r}"
        assert assignment["scope"] in text or assignment["scope_display_name"] in text, "no scope"
        assert assignment["subscription_id"] in text or "judge-sub-a" in text, "no subscription"
    assert "Judge Beta Role" not in text and "Judge Gamma Role" not in text, (
        f"principal(P_A) gives assignments of other principals: {result!r}"
    )


@pytest.mark.parametrize("bad", [UNKNOWN, "", None, 123, [P_A], {"id": P_A}], ids=["unknown", "empty", "none", "int", "list", "dict"])
def test_y2g_principal_validates_id(ctx, bad) -> None:
    api = ctx.api()
    assert _scan_with(ctx, api, FakeRun(_fake_result(ctx.report_file())))["state"] == "done"
    _assert_error(api.principal(bad), f"principal({bad!r})")


def test_y2g_principal_before_results_is_error(ctx) -> None:
    _assert_error(ctx.api().principal(P_A), "principal() before a scan")


def test_y2g_principal_demo(ctx) -> None:
    api = ctx.api(demo=True)
    _demo_scan(api, [DEMO_SUB_1])
    result = api.principal(DEMO_OWNER)
    _assert_ok(result, "principal(demo-owner)")
    assert '"Owner"' in _dump(result), f"demo-owner has no Owner assignment: {result!r}"


def test_y2h_export_pdf_demo_writes_pdf_at_dialog_path(ctx) -> None:
    target = ctx.tmp / "export" / "arri-demo.pdf"
    target.parent.mkdir()
    asked: list = []

    def dialog(suggested):
        asked.append(suggested)
        return str(target)

    api = ctx.api(demo=True, save_dialog=dialog)
    _demo_scan(api)
    result = api.export_pdf()
    _assert_ok(result, "export_pdf()")
    assert len(asked) == 1 and isinstance(asked[0], str) and asked[0].strip(), f"save dialog calls: {asked!r}"
    assert target.is_file(), "no PDF at the path that the dialog gave"
    assert target.read_bytes()[:5] == b"%PDF-", "the file at the dialog path is not a PDF"
    paths = [v for v in _walk(result) if isinstance(v, str) and v and Path(v).resolve() == target.resolve()]
    assert paths, f"export_pdf() does not give the path: {result!r}"


def test_y2h_export_pdf_uses_generate_pdf_report(ctx) -> None:
    report = ctx.report_file()
    target = ctx.tmp / "export" / "chosen.pdf"
    target.parent.mkdir()
    calls: list = []

    def fake_pdf(report_path):
        calls.append(str(report_path))
        out = Path(report_path).with_suffix(".pdf")
        out.write_bytes(b"%PDF-1.4 judge fake pdf\n")
        return str(out)

    ctx.mp.setattr(pdf_report, "generate_pdf_report", fake_pdf)
    api = ctx.api(save_dialog=lambda name: str(target))
    assert _scan_with(ctx, api, FakeRun(_fake_result(report)))["state"] == "done"
    result = api.export_pdf()
    _assert_ok(result, "export_pdf()")
    assert [Path(c).resolve() for c in calls] == [report.resolve()], f"generate_pdf_report calls: {calls}"
    assert target.read_bytes() == b"%PDF-1.4 judge fake pdf\n", "the PDF at the dialog path is not the report PDF"


def test_y2h_export_pdf_cancel(ctx) -> None:
    api = ctx.api(demo=True, save_dialog=lambda name: None)
    _demo_scan(api)
    result = api.export_pdf()
    assert result == {"ok": False, "error": "cancelled"}, f"cancel gave {result!r}"


def test_y2h_export_pdf_before_scan_is_error(ctx) -> None:
    asked: list = []
    api = ctx.api(demo=True, save_dialog=lambda name: asked.append(name) or str(ctx.tmp / "x.pdf"))
    _assert_error(api.export_pdf(), "export_pdf() before a scan")
    assert not (ctx.tmp / "x.pdf").exists()


def test_y2h_export_pdf_without_saved_report_is_error(ctx) -> None:
    target = ctx.tmp / "none.pdf"
    api = ctx.api(save_dialog=lambda name: str(target))
    result = _fake_result(None)
    result["report_error"] = "judge: the report could not be written"
    assert _scan_with(ctx, api, FakeRun(result))["state"] == "done"
    _assert_error(api.export_pdf(), "export_pdf() with no saved report")
    assert not target.exists()


def test_y2h_export_pdf_without_dialog_is_error(ctx) -> None:
    api = ctx.api(demo=True)
    _demo_scan(api)
    _assert_error(api.export_pdf(), "export_pdf() with no save dialog")


def test_y2h_launch_save_dialog_is_native_save_dialog(ctx, fake_webview) -> None:
    target = ctx.tmp / "export" / "native.pdf"
    target.parent.mkdir()
    fake_webview.dialog_result = str(target)
    _launch(demo=True)
    api = fake_webview.windows[0].kwargs.get("js_api")
    ctx.apis.append(api)
    _demo_scan(api)
    result = api.export_pdf()
    _assert_ok(result, "export_pdf() through the window dialog")
    assert len(fake_webview.dialogs) == 1, f"file dialog calls: {fake_webview.dialogs}"
    call = fake_webview.dialogs[0]
    dialog_type = call["args"][0] if call["args"] else call["kwargs"].get("dialog_type")
    assert dialog_type == _FakeFileDialog.SAVE, f"dialog type {dialog_type!r} is not FileDialog.SAVE"
    name = call["kwargs"].get("save_filename")
    assert isinstance(name, str) and name.strip(), f"no save_filename: {call!r}"
    assert target.is_file() and target.read_bytes()[:5] == b"%PDF-", "no PDF at the path of the native dialog"


def test_y2i_only_api_methods_are_exposed(ctx) -> None:
    for api in (ctx.api(), ctx.api(demo=True, save_dialog=lambda name: None)):
        exposed = _exposed_functions(api)
        assert exposed == API_METHODS, (
            f"pywebview would expose {sorted(exposed - API_METHODS)} more and miss {sorted(API_METHODS - exposed)}"
        )


def test_y2i_only_api_methods_while_job_runs_and_after(ctx) -> None:
    ctx.use_subs({"subs": FAKE_SUBS})
    gate = ctx.gate()
    ctx.use_run(FakeRun(_fake_result(ctx.report_file()), steps=[(1, 3, "Analyzing judge-sub-a", gate)]))
    api = ctx.api(save_dialog=lambda name: None)
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A]), "start_scan()")
    _wait_for(api, lambda p: p["state"] == "scanning")
    during = _exposed_functions(api)
    gate.set()
    assert _wait(api)["state"] == "done"
    api.results()
    after = _exposed_functions(api)
    assert during == API_METHODS, f"while the scan runs, pywebview would expose {sorted(during)}"
    assert after == API_METHODS, f"after the scan, pywebview would expose {sorted(after)}"


def test_y2i_method_parameters() -> None:
    GuiApi = _gui_api_module().GuiApi
    expected = {
        "status": 0,
        # CR-14 K5a: sign_in(tenant=None).
        "sign_in": 1,
        "list_subscriptions": 0,
        "start_scan": 1,
        "progress": 0,
        "results": 0,
        "principal": 1,
        "export_pdf": 0,
    }
    # The parameters of the seven CR-13 methods: tests/test_v020_explain.py.
    for name, count in expected.items():
        method = getattr(GuiApi, name, None)
        assert callable(method), f"GuiApi has no method {name}"
        params = list(inspect.signature(method).parameters.values())[1:]
        kinds = {p.kind for p in params}
        assert inspect.Parameter.VAR_POSITIONAL not in kinds and inspect.Parameter.VAR_KEYWORD not in kinds, (
            f"{name} takes *args or **kwargs"
        )
        assert len(params) == count, f"{name} takes {[p.name for p in params]}, expected {count} parameter(s)"
    for name in ("start_scan", "principal", "sign_in"):
        param = list(inspect.signature(getattr(GuiApi, name)).parameters)[1]
        assert not re.search(r"path|file|url|code|script|dir", param, re.I), f"{name}({param}) takes a path, URL or code"


def test_y2i_constructor_signature() -> None:
    GuiApi = _gui_api_module().GuiApi
    params = inspect.signature(GuiApi).parameters
    assert "demo" in params and params["demo"].default is False, f"GuiApi params: {list(params)}"
    assert "save_dialog" in params and params["save_dialog"].default is None, f"GuiApi params: {list(params)}"


# ===========================================================================
# Lead ruling G2: results() and principal() never contain the tenant ID
# ===========================================================================


def _tenant_result(report_path: Path | None) -> dict:
    """A run_analysis result with the tenant ID in signed_in_as and in other fields."""
    result = _fake_result(report_path)
    result["summary"]["signed_in_as"] = {"username": "judge-user@example.test", "tenant_id": TENANT}
    result["summary"]["tenant_id"] = TENANT
    result["tenant"] = {"id": TENANT}
    for principal in result["principals"]:
        principal["tenant_id"] = TENANT
        for assignment in principal["assignments"]:
            assignment["tenant_id"] = TENANT
    result["role_classifications"] = [{"role_name": "Judge Alpha Role", "tenant_id": TENANT}]
    return result


def test_g2_results_never_contain_tenant_id(ctx) -> None:
    ctx.use_status(FakeStatus(signed_in=True))
    api = ctx.api()
    end = _scan_with(ctx, api, FakeRun(_tenant_result(ctx.report_file())))
    assert end["state"] == "done", end
    assert TENANT not in _dump(end), f"progress() gives the tenant id: {end!r}"
    result = api.results()
    _assert_ok(result, "results()")
    assert TENANT not in _dump(result), f"results() gives the tenant id: {result!r}"


@pytest.mark.parametrize("pid", [P_A, P_B, P_C])
def test_g2_principal_never_contains_tenant_id(ctx, pid) -> None:
    ctx.use_status(FakeStatus(signed_in=True))
    api = ctx.api()
    assert _scan_with(ctx, api, FakeRun(_tenant_result(ctx.report_file())))["state"] == "done"
    result = api.principal(pid)
    _assert_ok(result, f"principal({pid})")
    assert TENANT not in _dump(result), f"principal({pid}) gives the tenant id: {result!r}"


# ===========================================================================
# Lead ruling G3: the success shapes of tests/gui/fake_api.js are the contract
# ===========================================================================

_NUM = (int, float)
_STR_OR_NONE = (str, type(None))

G3_STATUS = {"ok": bool, "signed_in": bool, "username": _STR_OR_NONE, "signed_in_at": _STR_OR_NONE, "demo": bool}
G3_SUBSCRIPTION = {"id": str, "name": str, "state": str}
G3_PROGRESS = {"ok": bool, "state": str, "fraction": _NUM, "message": str}
G3_SUMMARY = {
    "subscriptions_analyzed": int,
    "total_assignments": int,
    "unique_roles_assigned": int,
    "principals_found": int,
    "ai_enrichment": bool,
    # CR-20 N5: the notice about conditions that ARRI could not read.
    "condition_note": _STR_OR_NONE,
}
# v0.3.0 (CR-17 R2 to R4, G4): the subscription items (R2) replace the risk
# ranking, and the access facts replace the score and the severity.
G3_RANKING = {
    "id": str,
    "name": str,
    "assignment_count": int,
    "principal_count": int,
    "change_access_principals": int,
    "full_control_principals": int,
    "owner_count": int,
    "owner_flags": list,
    "direct_user_assignments": int,
}
G3_RESULT_PRINCIPAL = {
    "principal_id": str,
    "display_name": str,
    "principal_type": str,
    "rank": int,
    "resolution": str,
    "group_member_count": (int, type(None)),
    "access_tier": str,
    "breadth": str,
    "spread": int,
    "assignment_count": int,
    "access_summary": str,
    "capabilities": list,
}
G3_ASSIGNMENT = {
    "role_name": str,
    "classification": str,
    "access_tier": str,
    "condition": (dict, type(None)),  # CR-20 N12
    "assignment_id": str,
    "direct_user": bool,
    "triggering_action": _STR_OR_NONE,
    "basis": _STR_OR_NONE,
    "source": _STR_OR_NONE,
    "classification_source": _STR_OR_NONE,
    "scope": str,
    "scope_type": str,
    "scope_display_name": str,
    "subscription_id": str,
}
G3_DETAIL_PRINCIPAL = {
    **{k: v for k, v in G3_RESULT_PRINCIPAL.items()},
    "assignments": list,
}


def _assert_shape(value, shape: dict, label: str) -> None:
    assert isinstance(value, dict), f"{label}: not a dict: {value!r}"
    assert set(value) == set(shape), (
        f"{label}: keys {sorted(value)}; the fake_api.js shape has {sorted(shape)}"
    )
    for key, types_ in shape.items():
        got = value[key]
        ok = isinstance(got, types_) and not (types_ in (_NUM, int) and isinstance(got, bool))
        assert ok, f"{label}: {key} = {got!r} is not {types_}"


def test_g3_status_shape_demo(ctx) -> None:
    api = ctx.api(demo=True)
    result = api.status()
    _assert_shape(result, G3_STATUS, "status()")
    assert result["ok"] is True and result["demo"] is True


def test_g3_status_shape_signed_in(ctx) -> None:
    ctx.use_status(FakeStatus(signed_in=True))
    result = ctx.api().status()
    _assert_shape(result, G3_STATUS, "status()")
    assert result["ok"] is True and result["demo"] is False


def test_g3_list_subscriptions_shape_demo(ctx) -> None:
    result = ctx.api(demo=True).list_subscriptions()
    _assert_shape(result, {"ok": bool, "subscriptions": list, "skipped": int}, "list_subscriptions()")  # CR-22 F3
    assert result["ok"] is True
    assert result["subscriptions"], "no demo subscriptions"
    for item in result["subscriptions"]:
        _assert_shape(item, G3_SUBSCRIPTION, "list_subscriptions() item")


def test_g3_start_scan_and_progress_shapes_demo(ctx) -> None:
    api = ctx.api(demo=True)
    idle = api.progress()
    _assert_shape(idle, G3_PROGRESS, "progress() idle")
    subs = api.list_subscriptions()["subscriptions"]
    started = api.start_scan([s["id"] for s in subs])
    assert started == {"ok": True}, f"start_scan() gave {started!r}; the fake_api.js shape is {{'ok': True}}"
    end = _wait(api)
    assert end["state"] == "done", end
    _assert_shape(end, G3_PROGRESS, "progress() done")
    assert end["ok"] is True


def test_g3_progress_shape_error(ctx) -> None:
    api = ctx.api()
    end = _scan_with(ctx, api, FakeRun(exc=RuntimeError("judge scan failure")))
    assert end["state"] == "error", end
    _assert_shape(end, {**G3_PROGRESS, "error": str}, "progress() error")


def test_g3_sign_in_shape(ctx) -> None:
    status = FakeStatus(signed_in=False)
    ctx.use_status(status)
    ctx.use_login(FakeLogin(status))
    api = ctx.api()
    result = api.sign_in()
    assert result == {"ok": True}, f"sign_in() gave {result!r}; the fake_api.js shape is {{'ok': True}}"
    assert _wait(api)["state"] == "done"


def test_g3_results_shape_demo(ctx) -> None:
    api = ctx.api(demo=True)
    _demo_scan(api)
    result = api.results()
    _assert_shape(
        result,
        {
            "ok": bool, "summary": dict, "subscriptions": list, "ranking_basis": str, "principals": list,
            "orphaned_assignments": list, "unresolved_principal_count": int, "report_saved": bool,
        },
        "results()",
    )
    assert result["ok"] is True
    _assert_shape(result["summary"], G3_SUMMARY, "results() summary")
    assert result["subscriptions"] and result["principals"]
    for item in result["subscriptions"]:
        _assert_shape(item, G3_RANKING, "results() ranking item")
    for item in result["principals"]:
        # CR-13 Z4d adds "explained" to each principal item of results().
        _assert_shape(item, {**G3_RESULT_PRINCIPAL, "explained": bool}, "results() principal item")
    # v0.3.0 (CR-17 A9): the ranking-basis line replaces the scoring line.
    assert "arri's choice" in result["ranking_basis"].lower(), result["ranking_basis"]


def test_g3_principal_shape_demo(ctx) -> None:
    api = ctx.api(demo=True)
    _demo_scan(api)
    result = api.principal(DEMO_OWNER)
    # CR-13 Z4d adds "ai" to principal(). It is null before an Explain.
    _assert_shape(
        result, {"ok": bool, "principal": dict, "assignments": list, "ai": type(None)}, "principal()"
    )
    assert result["ok"] is True
    _assert_shape(result["principal"], G3_DETAIL_PRINCIPAL, "principal() principal")
    assert result["principal"]["principal_id"] == DEMO_OWNER
    assert result["assignments"], "demo-owner has no assignments"
    for item in result["assignments"]:
        _assert_shape(item, G3_ASSIGNMENT, "principal() assignment")
    for item in result["principal"]["assignments"]:
        _assert_shape(item, G3_ASSIGNMENT, "principal() principal.assignments item")


def test_g3_export_pdf_shape_demo(ctx) -> None:
    target = ctx.tmp / "export" / "shape.pdf"
    target.parent.mkdir()
    api = ctx.api(demo=True, save_dialog=lambda name: str(target))
    _demo_scan(api)
    result = api.export_pdf()
    _assert_shape(result, {"ok": bool, "path": str}, "export_pdf()")
    assert result["ok"] is True
    assert Path(result["path"]).resolve() == target.resolve(), result
    assert target.read_bytes()[:5] == b"%PDF-"


def test_g3_fake_api_uses_the_same_keys() -> None:
    """The fake is the contract. This test keeps the Python shapes and the fake in step."""
    text = _FAKE_JS.read_text(encoding="utf-8")
    for keys in (G3_STATUS, G3_PROGRESS, G3_RESULT_PRINCIPAL):
        for key in keys:
            assert re.search(rf"\b{key}\s*:", text), f"fake_api.js has no key {key}"
    for key in ("subscriptions", "summary", "ranking_basis", "principals", "assignments", "path",
                "orphaned_assignments", "unresolved_principal_count"):
        assert re.search(rf"\b{key}\s*:", text), f"fake_api.js has no key {key}"
    data = json.loads(re.search(r"var DATA = (\{.*?\n  \});", text, re.S).group(1))
    for item in data["subscriptions"]:
        assert set(item) == set(G3_SUBSCRIPTION)
    assert set(data["summary"]) == set(G3_SUMMARY)
    # The fake keeps the R2 items in DATA.ranking. results() gives them as
    # "subscriptions" (the list_subscriptions items keep DATA.subscriptions).
    for item in data["ranking"]:
        assert set(item) == set(G3_RANKING)
    for principal in data["principals"]:
        assert set(principal) == set(G3_DETAIL_PRINCIPAL)
        for assignment in principal["assignments"]:
            assert set(assignment) == set(G3_ASSIGNMENT)
    # Make the lead rule visible in a failing run: the GUI package must exist.
    _gui_api_module()


# ===========================================================================
# Review fix G5: no string in results() or principal() holds the tenant ID
# ===========================================================================

ROOT_MG_SCOPE = f"/providers/Microsoft.Management/managementGroups/{TENANT}"


def _root_mg_result(report_path: Path | None, signed_in_as: bool) -> dict:
    """
    A run_analysis result with an assignment at the root management group.
    The name of the root management group is the tenant ID. Other string
    fields also hold the tenant ID.
    """
    result = _fake_result(report_path)
    if signed_in_as:
        result["summary"]["signed_in_as"] = {"username": "judge-user@example.test", "tenant_id": TENANT}
    alpha = next(p for p in result["principals"] if p["principal_id"] == P_A)
    alpha["display_name"] = f"judge-alpha ({TENANT})"
    alpha["access_summary"] = f"Judge Root Role {TENANT} at management group scope"
    root = alpha["assignments"][0]
    root.update(
        {
            "role_name": f"Judge Root Role {TENANT}",
            "classification": f"class-{TENANT}",
            "triggering_action": f"Judge.Action/{TENANT}/write",
            "basis": f"basis-{TENANT}",
            "source": f"https://learn.microsoft.com/judge/{TENANT}",
            "classification_source": f"source-{TENANT}",
            "scope": ROOT_MG_SCOPE,
            "scope_type": "management_group",
            "scope_display_name": TENANT,
            "subscription_id": TENANT,
        }
    )
    for item in result["subscriptions"]:
        item["name"] = f"{item['name']} {TENANT}"
    return result


@pytest.mark.parametrize("route", ["signed_in_as", "status_first"])
def test_g5_root_management_group_scope_has_no_tenant_id(ctx, route) -> None:
    """
    signed_in_as: the result of run_analysis tells the tenant (as the real
    function does outside demo mode). status_first: the page first calls
    status(), and only the sign-in state tells the tenant.
    """
    ctx.use_status(FakeStatus(signed_in=True))
    api = ctx.api()
    if route == "status_first":
        _assert_ok(api.status(), "status()")
    fake = FakeRun(_root_mg_result(ctx.report_file(), signed_in_as=(route == "signed_in_as")))
    assert _scan_with(ctx, api, fake)["state"] == "done"
    for label, value in (("results()", api.results()), ("principal(P_A)", api.principal(P_A))):
        _assert_ok(value, label)
        text = _dump(value)
        assert TENANT not in text, f"{label} holds the tenant ID: {value!r}"
    detail = api.principal(P_A)
    scopes = [a.get("scope") for a in detail.get("assignments", []) if isinstance(a, dict)]
    assert any(isinstance(s, str) and "managementGroups" in s for s in scopes), (
        f"the root management group scope is gone, not cleaned: {scopes}"
    )


# ===========================================================================
# Review fix G6: the js_api object has no reachable state
# ===========================================================================


def _load_get_nested_attribute():
    """
    Give get_nested_attribute of pywebview 6.2.1 (webview/util.py, in
    js_bridge_call). The test reads the installed source and does not import
    pywebview. With no pywebview (CI), use the same code, copied here.
    """
    import importlib.machinery

    spec = importlib.machinery.PathFinder.find_spec("webview")
    if spec is not None and spec.submodule_search_locations:
        util = Path(list(spec.submodule_search_locations)[0]) / "util.py"
        if util.is_file():
            tree = ast.parse(util.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "get_nested_attribute":
                    namespace: dict = {}
                    exec(compile(ast.Module(body=[node], type_ignores=[]), str(util), "exec"), namespace)
                    return namespace["get_nested_attribute"]

    def get_nested_attribute(obj: object, attr_str: str):
        attributes = attr_str.split(".")
        for attr in attributes:
            obj = getattr(obj, attr, None)
            if obj is None:
                return None
        return obj

    return get_nested_attribute


_SUFFIXES = (
    "__setitem__", "__delitem__", "__setattr__", "__init__", "__call__", "acquire", "release",
    "clear", "update", "append", "add", "pop", "set", "start", "join", "run",
)


def _instance_names(obj) -> set[str]:
    names: set[str] = set()
    try:
        names |= set(object.__getattribute__(obj, "__dict__"))
    except Exception:
        pass
    for klass in type(obj).__mro__:
        names |= set(getattr(klass, "__slots__", ()) or ())
    return names


def _g6_names(obj) -> list[str]:
    GuiApi = _gui_api_module().GuiApi
    bases = {"_result", "_lock", "_scan_job", "__init__", "__class__", "__dict__"}
    bases |= {"__setattr__", "__delattr__", "__getattribute__", "__reduce__", "__reduce_ex__", "__init_subclass__"}
    bases |= _instance_names(obj)
    bases |= {n for n in dir(GuiApi) if n.startswith("_") and not n.startswith("__")}
    bases |= {n for n in dir(type(obj)) if n.startswith("_") and not n.startswith("__")}
    bases -= API_METHODS
    names = set(bases)
    names |= {f"{b}.{s}" for b in bases for s in _SUFFIXES}
    names |= {"__class__.__init__", "__class__.__new__", "__dict__.update", "__dict__.__setitem__"}
    # A bound method points back to its object.
    for method in sorted(API_METHODS):
        names.add(f"{method}.__self__")
        names |= {f"{method}.__self__.{b}" for b in bases}
        names |= {f"{method}.__self__.{b}.{s}" for b in bases for s in _SUFFIXES}
    return sorted(names)


def _g6_reachable(lookup, obj) -> list[str]:
    found = []
    for name in _g6_names(obj):
        try:
            value = lookup(obj, name)
        except Exception:
            # The bridge call fails. It reaches no Python state.
            continue
        if value is not None and callable(value):
            found.append(name)
    return found


def test_g6_js_api_has_no_reachable_state(ctx, fake_webview) -> None:
    lookup = _load_get_nested_attribute()
    target = ctx.tmp / "export" / "g6.pdf"
    target.parent.mkdir()
    fake_webview.dialog_result = str(target)
    _launch(demo=True)
    js_api = fake_webview.windows[0].kwargs.get("js_api")
    ctx.apis.append(js_api)

    before = _g6_reachable(lookup, js_api)

    # The CR-12 methods still work through the same lookup. The CR-13
    # methods: tests/test_v020_explain.py, test_z3h_*.
    call = lambda name, *params: lookup(js_api, name)(*params)  # noqa: E731
    status = call("status")
    assert isinstance(status, dict) and status.get("demo") is True, status
    _assert_error(call("sign_in"), "sign_in() in demo through the bridge lookup")
    subs = _sub_list(call("list_subscriptions"))
    _assert_ok(call("start_scan", [s["id"] for s in subs]), "start_scan() through the bridge lookup")
    deadline = time.monotonic() + JOB_TIMEOUT
    while time.monotonic() < deadline and call("progress").get("state") not in ("done", "error"):
        time.sleep(0.02)
    assert call("progress").get("state") == "done"
    _assert_ok(call("results"), "results() through the bridge lookup")
    _assert_ok(call("principal", DEMO_OWNER), "principal() through the bridge lookup")
    exported = call("export_pdf")
    _assert_ok(exported, "export_pdf() through the bridge lookup")
    assert target.read_bytes()[:5] == b"%PDF-"
    _assert_error(call("start_scan", "not-a-list"), "start_scan() validation through the bridge lookup")

    after = _g6_reachable(lookup, js_api)
    assert _exposed_functions(js_api) == API_METHODS, sorted(_exposed_functions(js_api))
    assert not before and not after, (
        "the pywebview 6.2.1 call path finds callables beyond the 17 methods of Z3h and K10a: "
        f"before the scan {before[:15]}, after the scan {after[:15]}"
    )


# ===========================================================================
# Review fix G7: no overwrite of an existing file when ARRI adds .pdf
# ===========================================================================


def test_g7_export_pdf_does_not_overwrite_when_it_adds_suffix(ctx) -> None:
    folder = ctx.tmp / "export"
    folder.mkdir()
    holder: dict = {}
    api = ctx.api(demo=True, save_dialog=lambda name: holder["path"])
    _demo_scan(api)

    # A name that ends in .pdf: the native panel asked about the overwrite.
    with_suffix = folder / "chosen.pdf"
    with_suffix.write_bytes(b"old file with suffix")
    holder["path"] = str(with_suffix)
    _assert_ok(api.export_pdf(), "export_pdf() to an existing .pdf name")
    assert with_suffix.read_bytes()[:5] == b"%PDF-", "the existing .pdf file was not written"

    # A name without .pdf, and no file name.pdf: ARRI writes name.pdf.
    holder["path"] = str(folder / "fresh")
    result = api.export_pdf()
    _assert_ok(result, "export_pdf() to a new name without .pdf")
    assert (folder / "fresh.pdf").read_bytes()[:5] == b"%PDF-"

    # A name without .pdf, and name.pdf exists: error, the file stays.
    existing = folder / "report.pdf"
    existing.write_bytes(b"old file, keep it")
    holder["path"] = str(folder / "report")
    result = api.export_pdf()
    _assert_error(result, "export_pdf() when the added .pdf name exists")
    assert re.search(r"(?i)exist", result["error"]), f"the error does not say that the file exists: {result!r}"
    assert existing.read_bytes() == b"old file, keep it", "ARRI overwrote the existing file"
    assert not (folder / "report").exists()


# ===========================================================================
# Review fix G8: the store error names the cause once
# ===========================================================================


def test_g8_store_error_names_cause_once(ctx) -> None:
    status = FakeStatus(signed_in=False)
    ctx.use_status(status)
    reason = "judge-keyring-cause-4711"
    # The same message form as signin._saved_sign_in.
    exc = signin.EncryptedStorageError(
        f"{signin._NO_ENCRYPTION} Thus ARRI cannot save a sign-in here. A scan "
        f"with `arri` asks for one browser sign-in for that run. "
        f"The cause: {reason}",
        reason,
    )
    ctx.use_login(FakeLogin(status, exc=exc))
    api = ctx.api()
    _assert_ok(api.sign_in(), "sign_in()")
    end = _wait(api)
    assert end["state"] == "error", end
    text = str(end.get("error"))
    assert text.count(reason) == 1, f"the cause is in the error {text.count(reason)} times: {text!r}"


# ===========================================================================
# Y3. Threads
# ===========================================================================


def test_y3a_scan_refused_while_sign_in_runs(ctx) -> None:
    status = FakeStatus(signed_in=False)
    ctx.use_status(status)
    gate = ctx.gate()
    login = FakeLogin(status, gate=gate)
    ctx.use_login(login)
    ctx.use_subs({"subs": FAKE_SUBS})
    fake = ctx.use_run(FakeRun(_fake_result(None)))
    api = ctx.api()
    _sub_list(api.list_subscriptions())

    _assert_ok(api.sign_in(), "sign_in()")
    _wait_for(api, lambda p: p["state"] == "signing_in")
    _assert_error(api.start_scan([SUB_A]), "start_scan() while the sign-in runs")
    _assert_error(api.sign_in(), "second sign_in() while the sign-in runs")
    time.sleep(0.1)
    assert fake.calls == [], "run_analysis ran while the sign-in ran"
    gate.set()
    assert _wait(api)["state"] == "done"
    assert len(login.calls) == 1, f"signin.login calls: {len(login.calls)}"

    _assert_ok(api.start_scan([SUB_A]), "start_scan() after the sign-in")
    assert _wait(api)["state"] == "done"
    assert len(fake.calls) == 1


def test_y3a_sign_in_refused_while_scan_runs(ctx) -> None:
    status = FakeStatus(signed_in=True)
    ctx.use_status(status)
    login = FakeLogin(status)
    ctx.use_login(login)
    ctx.use_subs({"subs": FAKE_SUBS})
    gate = ctx.gate()
    ctx.use_run(FakeRun(_fake_result(None), steps=[(1, 3, "Analyzing judge-sub-a", gate)]))
    api = ctx.api()
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A]), "start_scan()")
    _wait_for(api, lambda p: p["state"] == "scanning")
    _assert_error(api.sign_in(), "sign_in() while a scan runs")
    time.sleep(0.1)
    assert login.calls == [], "signin.login ran while a scan ran"
    gate.set()
    assert _wait(api)["state"] == "done"


def test_y3b_failed_scan_sets_error_and_api_stays_usable(ctx) -> None:
    api = ctx.api()
    end = _scan_with(ctx, api, FakeRun(exc=RuntimeError("judge scan failure 1")))
    assert end["state"] == "error", end
    assert isinstance(end.get("error"), str) and end["error"].strip(), end
    _assert_json_safe(api.status())

    good = _fake_result(ctx.report_file())
    end2 = _scan_with(ctx, api, FakeRun(good))
    assert end2["state"] == "done", f"the next scan after an error: {end2!r}"
    _assert_ok(api.results(), "results() after the next scan")


@pytest.mark.parametrize(
    "exc",
    [
        signin.SignInError("judge sign-in failure"),
        RuntimeError("judge runtime failure"),
        ValueError("judge value failure"),
    ],
    ids=["SignInError", "RuntimeError", "ValueError"],
)
def test_y3b_failed_sign_in_sets_error_and_api_stays_usable(ctx, exc) -> None:
    status = FakeStatus(signed_in=False)
    ctx.use_status(status)
    ctx.use_login(FakeLogin(status, exc=exc))
    api = ctx.api()
    _assert_ok(api.sign_in(), "sign_in()")
    end = _wait(api)
    assert end["state"] == "error", end
    assert isinstance(end.get("error"), str) and end["error"].strip(), end

    good = FakeLogin(status)
    ctx.use_login(good)
    _assert_ok(api.sign_in(), "sign_in() after an error")
    end2 = _wait(api)
    assert end2["state"] == "done", f"the next sign-in after an error: {end2!r}"
    assert len(good.calls) == 1


def test_y3b_store_error_points_to_cli(ctx) -> None:
    status = FakeStatus(signed_in=False)
    ctx.use_status(status)
    exc = signin.EncryptedStorageError("judge: no encrypted token store", "judge reason")
    ctx.use_login(FakeLogin(status, exc=exc))
    api = ctx.api()
    _assert_ok(api.sign_in(), "sign_in()")
    end = _wait(api)
    assert end["state"] == "error", end
    text = str(end.get("error"))
    assert "judge: no encrypted token store" in text, f"the error does not show the store error: {text!r}"
    assert re.search(r"(?i)\bcli\b|\bterminal\b|\barri\b", text), f"the error does not point to the CLI: {text!r}"


def test_y3c_window_and_start_on_main_thread(ctx, fake_webview) -> None:
    assert threading.current_thread() is threading.main_thread()
    _launch(demo=True)
    assert [o[0] for o in fake_webview.order] == ["create_window", "start"], fake_webview.order
    for name, thread in fake_webview.order:
        assert thread is threading.main_thread(), f"{name} did not run on the main thread"


# ===========================================================================
# Y4. Security settings
# ===========================================================================


def test_y4a_launch_sets_security_settings(ctx, fake_webview) -> None:
    _launch(demo=True)
    assert len(fake_webview.start_calls) == 1, f"webview.start calls: {len(fake_webview.start_calls)}"
    settings = fake_webview.start_calls[0]["settings"]
    expected = {
        "ALLOW_FILE_URLS": False,
        "ALLOW_DOWNLOADS": False,
        "OPEN_EXTERNAL_LINKS_IN_BROWSER": True,
        "REMOTE_DEBUGGING_PORT": None,
        "IGNORE_SSL_ERRORS": False,
    }
    wrong = {k: settings.get(k) for k, v in expected.items() if settings.get(k) != v or type(settings.get(k)) is not type(v)}
    assert not wrong, f"webview.settings at start() are not the Y4a values: {wrong}"


def test_y4a_start_arguments(ctx, fake_webview) -> None:
    _launch(demo=False)
    assert len(fake_webview.start_calls) == 1
    call = fake_webview.start_calls[0]
    kwargs = call["kwargs"]
    assert not call["args"], f"webview.start got positional arguments: {call['args']!r}"
    assert kwargs.get("debug", False) is False, f"debug: {kwargs.get('debug')!r}"
    assert kwargs.get("private_mode", True) is True, f"private_mode: {kwargs.get('private_mode')!r}"
    assert kwargs.get("http_server") is True, f"http_server: {kwargs.get('http_server')!r}"
    assert kwargs.get("ssl", False) is False, f"ssl: {kwargs.get('ssl')!r}"


def test_y4a_served_folder_holds_only_static_assets() -> None:
    allowed = {".html", ".js", ".css", ".svg", ".png", ".ico", ".gif", ".jpg", ".jpeg", ".webp", ".woff", ".woff2"}
    bad = [str(p.relative_to(_WEB)) for p in _web_files() if p.suffix.lower() not in allowed]
    assert not bad, f"the served web folder holds files that are not static assets: {bad}"
    dirs = [str(p.relative_to(_WEB)) for p in _WEB.rglob("*") if p.is_dir()]
    assert not any("__pycache__" in d for d in dirs), f"the web folder has {dirs}"


def test_y4b_one_window_with_package_page(ctx, fake_webview) -> None:
    _launch(demo=False)
    assert len(fake_webview.windows) == 1, f"windows made: {len(fake_webview.windows)}"
    kwargs = fake_webview.windows[0].kwargs
    ctx.apis.append(kwargs.get("js_api"))
    assert kwargs.get("title") == "ARRI", f"title: {kwargs.get('title')!r}"
    assert not kwargs.get("html"), "the window must load the package page, not an html string"
    url = kwargs.get("url")
    assert isinstance(url, str) and url, f"url: {url!r}"
    assert not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url), f"the url must be a local path, not {url!r}"
    expected = Path(importlib.import_module("arri.gui").__file__).resolve().parent / "web" / "index.html"
    assert Path(url).resolve() == expected, f"url {url!r} is not {expected}"
    assert expected.is_file()
    GuiApi = _gui_api_module().GuiApi
    assert isinstance(kwargs.get("js_api"), GuiApi), f"js_api: {kwargs.get('js_api')!r}"


_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s'\"`)<>]*)(/[^\s'\"`)<>]*)?")
_LOOPBACK = {"localhost", "127.0.0.1", "[::1]"}
# XML namespace names are not loads. SVG markup needs them.
_NAMESPACES = {
    "http://www.w3.org/2000/svg",
    "http://www.w3.org/1999/xlink",
    "http://www.w3.org/1999/xhtml",
}


def _url_host(authority: str) -> str:
    authority = authority.rsplit("@", 1)[-1].lower()
    if authority.startswith("["):
        return authority.split("]")[0] + "]"
    return authority.split(":")[0]


def test_y4b_no_outside_url_in_web_files() -> None:
    bad = []
    for path in _web_files():
        if path.suffix not in (".html", ".js", ".css", ".svg"):
            continue
        text = path.read_text(encoding="utf-8")
        for match in _URL_RE.finditer(text):
            if match.group(0).rstrip("/") in _NAMESPACES:
                continue
            if _url_host(match.group(1)) not in _LOOPBACK:
                bad.append(f"{path.name}: {match.group(0)}")
    assert not bad, f"the web files have URLs to an outside host: {bad[:10]}"


def test_y4b_html_and_css_refs_are_local() -> None:
    parser = _parse_index()
    bad = []
    for tag, attrs in parser.tags:
        for name, value in attrs:
            if name in ("src", "href", "action", "poster", "data", "srcset", "formaction") and value is not None:
                v = value.strip()
                if v.startswith("//") or re.match(r"(?i)^[a-z][a-z0-9+.-]*:", v):
                    if not (tag == "img" and v.lower().startswith("data:")):
                        bad.append(f"<{tag} {name}={value!r}>")
    for path in _web_files():
        if path.suffix != ".css":
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"url\(\s*['\"]?([^'\")]+)", text):
            v = m.group(1).strip()
            if v.startswith("//") or (re.match(r"(?i)^[a-z][a-z0-9+.-]*:", v) and not v.lower().startswith("data:")):
                bad.append(f"{path.name}: url({v})")
        for m in re.finditer(r"@import\s+(?:url\()?\s*['\"]?([^'\");\s]+)", text):
            v = m.group(1).strip()
            if v.startswith("//") or re.match(r"(?i)^[a-z][a-z0-9+.-]*:", v):
                bad.append(f"{path.name}: @import {v}")
    assert not bad, f"references that are not local: {bad}"


def test_y4c_csp_meta_tag() -> None:
    parser = _parse_index()
    metas = [
        dict(attrs)
        for tag, attrs in parser.tags
        if tag == "meta" and (dict(attrs).get("http-equiv") or "").lower() == "content-security-policy"
    ]
    assert len(metas) == 1, f"expected one CSP meta tag, found {len(metas)}"
    got = _csp_directives(metas[0].get("content") or "")
    want = _csp_directives(CSP_EXPECTED)
    assert got == want, f"CSP {metas[0].get('content')!r} is not {CSP_EXPECTED!r}"


def test_y4c_csp_meta_before_scripts_and_styles() -> None:
    parser = _parse_index()
    order = [tag for tag, attrs in parser.tags]
    csp_index = next(
        (
            i
            for i, (tag, attrs) in enumerate(parser.tags)
            if tag == "meta" and (dict(attrs).get("http-equiv") or "").lower() == "content-security-policy"
        ),
        None,
    )
    assert csp_index is not None, "no CSP meta tag"
    for i, (tag, attrs) in enumerate(parser.tags):
        if tag == "script" or (tag == "link" and "stylesheet" in (dict(attrs).get("rel") or "").lower()):
            assert i > csp_index, f"<{tag}> comes before the CSP meta tag: {order}"
    head_end = order.index("body") if "body" in order else len(order)
    assert csp_index < head_end, "the CSP meta tag is not in the head"


def test_y4c_no_inline_style() -> None:
    parser = _parse_index()
    styles = [tag for tag, attrs in parser.tags if tag == "style"]
    attrs_with_style = [tag for tag, attrs in parser.tags if any(n == "style" for n, v in attrs)]
    assert not styles, "the page has a <style> element; CSP style-src 'self' blocks it"
    assert not attrs_with_style, f"elements with a style attribute: {attrs_with_style}; CSP blocks them"


def _comment_blocks() -> list[str]:
    blocks: list[str] = []
    files = [p for p in _GUI.rglob("*") if p.is_file() and p.suffix in (".py", ".html", ".js", ".css")]
    for path in files:
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".html":
            blocks += re.findall(r"<!--(.*?)-->", text, re.S)
        if path.suffix in (".js", ".css", ".html"):
            blocks += re.findall(r"/\*(.*?)\*/", text, re.S)
        if path.suffix in (".js", ".html"):
            blocks.append("\n".join(re.findall(r"(?m)^\s*//(.*)$", text)))
        if path.suffix == ".py":
            # A docstring also counts as a code comment.
            try:
                tree = ast.parse(text)
            except SyntaxError:
                tree = None
            if tree is not None:
                for node in [tree, *ast.walk(tree)]:
                    if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                        doc = ast.get_docstring(node)
                        if doc:
                            blocks.append(doc)
            current: list[str] = []
            for line in text.splitlines():
                m = re.match(r"\s*#(.*)$", line)
                if m:
                    current.append(m.group(1))
                elif current:
                    blocks.append("\n".join(current))
                    current = []
            if current:
                blocks.append("\n".join(current))
    return blocks


def test_y4c_comment_explains_unsafe_eval() -> None:
    assert _GUI.is_dir(), f"no package {_GUI}"
    hits = [
        b
        for b in _comment_blocks()
        if "unsafe-eval" in b
        and re.search(r"(?i)pywebview\s*7", b)
        and re.search(r"(?i)new\s+Function|api\.js", b)
    ]
    assert hits, (
        "no code comment says that 'unsafe-eval' is there for the new Function bridge of "
        "pywebview 6.2.1 and is to be removed with pywebview 7"
    )


def test_y4d_no_inline_script() -> None:
    parser = _parse_index()
    scripts = [dict(attrs) for tag, attrs in parser.tags if tag == "script"]
    assert scripts, "the page loads no script"
    for attrs in scripts:
        assert (attrs.get("src") or "").strip(), f"a <script> has no src: {attrs!r}"
    for body in parser.script_bodies:
        assert not body.strip(), f"inline script text: {body[:200]!r}"


def test_y4d_no_inline_event_handler() -> None:
    parser = _parse_index()
    bad = [
        f"<{tag} {name}>"
        for tag, attrs in parser.tags
        for name, value in attrs
        if name.lower().startswith("on") or (value or "").strip().lower().startswith("javascript:")
    ]
    assert not bad, f"inline event handlers or javascript: URLs: {bad}"
    for path in _js_files():
        text = _strip_js_comments(path.read_text(encoding="utf-8"))
        assert not re.search(r"setAttribute\(\s*['\"`]on", text, re.I), f"{path.name} sets an on* attribute"


def test_y4e_no_html_sinks_in_js() -> None:
    files = _js_files()
    assert files, "no JavaScript file in the web folder"
    bad = []
    for path in files:
        text = _strip_js_comments(path.read_text(encoding="utf-8"))
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            if sink in text:
                bad.append(f"{path.name}: {sink}")
    assert not bad, f"HTML sinks in the page script: {bad}"
    joined = "\n".join(p.read_text(encoding="utf-8") for p in files)
    assert re.search(r"\btextContent\b|\bcreateTextNode\b", joined), "the page script does not use textContent"


def test_y4f_page_script_makes_no_links() -> None:
    bad = []
    patterns = {
        "set href": r"\.href\s*=(?!=)",
        "setAttribute href": r"setAttribute\(\s*['\"`](?:href|src|action|formaction)['\"`]",
        "window.open": r"\bwindow\s*\.\s*open\s*\(",
        "location assign": r"\blocation\s*\.\s*(?:assign|replace)\s*\(",
        "location set": r"\blocation(?:\s*\.\s*href)?\s*=(?!=)",
    }
    for path in _js_files():
        text = _strip_js_comments(path.read_text(encoding="utf-8"))
        for label, pattern in patterns.items():
            if re.search(pattern, text):
                bad.append(f"{path.name}: {label}")
    assert not bad, f"the page script can make a link or a navigation: {bad}"
    parser = _parse_index()
    anchors = [dict(attrs).get("href") for tag, attrs in parser.tags if tag == "a" and dict(attrs).get("href")]
    for href in anchors:
        assert not (href.startswith("//") or re.match(r"(?i)^[a-z][a-z0-9+.-]*:", href)), f"link to {href!r}"


# ===========================================================================
# Y5. Front end
# ===========================================================================


def test_y5a_web_files_exist_and_index_loads_them() -> None:
    for name in ("index.html", "app.js", "style.css"):
        _web_file(name)
    parser = _parse_index()
    srcs = {Path(dict(a).get("src") or "").name for t, a in parser.tags if t == "script"}
    links = {
        Path(dict(a).get("href") or "").name
        for t, a in parser.tags
        if t == "link" and "stylesheet" in (dict(a).get("rel") or "").lower()
    }
    assert "app.js" in srcs, f"index.html does not load app.js: {srcs}"
    assert "style.css" in links, f"index.html does not load style.css: {links}"
    assert "fake_api.js" not in srcs, "the shipped page loads the fake API"
    assert "fake_api" not in _web_text("index.html"), "the shipped page names the fake API"


def _patterns_for(package_data: dict, rel_to_src: str) -> bool:
    """True when a package-data glob covers the file (path relative to src/)."""
    for key, value in package_data.items():
        patterns = [value] if isinstance(value, str) else [v for v in (value or []) if isinstance(v, str)]
        if key in ("*", ""):
            base = None
        else:
            base = key.replace(".", "/")
        for pattern in patterns:
            pattern = pattern.replace("**/", "*").replace("/**", "/*")
            if base is None:
                candidates = [rel_to_src.split("/", 1)[1] if "/" in rel_to_src else rel_to_src]
            elif rel_to_src.startswith(base + "/"):
                candidates = [rel_to_src[len(base) + 1:]]
            else:
                continue
            if any(fnmatch.fnmatch(c, pattern) for c in candidates):
                return True
    return False


def test_y5a_package_data_config_covers_web_files() -> None:
    data = _pyproject()
    setuptools_cfg = data.get("tool", {}).get("setuptools", {})
    package_data = setuptools_cfg.get("package-data", {})
    manifest = _ROOT / "MANIFEST.in"
    manifest_text = manifest.read_text(encoding="utf-8") if manifest.is_file() else ""
    missing = []
    for name in ("index.html", "app.js", "style.css"):
        rel = f"arri/gui/web/{name}"
        if _patterns_for(package_data, rel):
            continue
        if setuptools_cfg.get("include-package-data", True) and re.search(
            r"(recursive-include|graft)\s+src/arri(/gui(/web)?)?\b", manifest_text
        ):
            continue
        missing.append(rel)
    assert not missing, f"the package data config does not cover: {missing}"


def test_y5a_wheel_contains_gui_files() -> None:
    backend = _pyproject().get("build-system", {}).get("build-backend", "")
    module = backend.split(":", 1)[0]
    try:
        importlib.import_module(module)
    except Exception:
        pytest.skip(f"build backend {module!r} not importable; the config test covers this case")
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "wheel", str(_ROOT), "--no-deps", "--no-build-isolation", "--no-index", "-w", tmp],
            env=js.clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert result.returncode == 0, f"wheel build failed: {result.stderr[-2000:]}"
        wheels = list(Path(tmp).glob("arri-*.whl"))
        assert wheels, "no arri wheel was built"
        names = set(zipfile.ZipFile(wheels[0]).namelist())
    required = [
        "arri/gui/__init__.py",
        "arri/gui/api.py",
        "arri/gui/app.py",
        "arri/gui/web/index.html",
        "arri/gui/web/app.js",
        "arri/gui/web/style.css",
    ]
    missing = [r for r in required if r not in names]
    assert not missing, f"the wheel does not contain: {missing}"
    assert not any(n.endswith("fake_api.js") for n in names), "the wheel ships the fake API"


def test_y5b_page_calls_only_api_methods() -> None:
    text = "\n".join(_strip_js_comments(p.read_text(encoding="utf-8")) for p in _js_files())
    # A call is api.name(...) or api["name"](...).
    used = set(re.findall(r"\bapi\s*\.\s*([A-Za-z_]\w*)\s*\(", text))
    used |= set(re.findall(r"""\bapi\s*\[\s*['"`]([A-Za-z_]\w*)['"`]\s*\]""", text))
    assert used <= API_METHODS, f"the page calls methods that are not in the API: {sorted(used - API_METHODS)}"
    assert "progress" in used or re.search(r"""['"`]progress['"`]""", text), "the page does not poll progress()"
    assert re.search(r"pywebview\s*\.\s*api", text), "the page does not use window.pywebview.api"
    # The fake API for the browser check has the same methods.
    assert _FAKE_JS.is_file(), f"missing {_FAKE_JS}"
    text = _FAKE_JS.read_text(encoding="utf-8")
    missing = [m for m in sorted(API_METHODS) if not re.search(rf"\b{m}\s*:\s*function\b", text)]
    assert not missing, f"fake_api.js has no {missing}"
    assert "pywebviewready" in text and "window.pywebview" in text


def test_y5c_screen_texts() -> None:
    text = "\n".join(p.read_text(encoding="utf-8") for p in _web_files() if p.suffix in (".html", ".js"))
    for label in ("Sign in", "Scan", "Export PDF", "Demo tenant, no Azure call"):
        assert label in text, f"the page has no {label!r}"
    assert "checkbox" in text, "the subscription list has no check boxes"
    assert re.search(r"<progress\b|progress[-_]?bar", text, re.I), "no progress bar"


def test_y5c_page_has_color() -> None:
    # v0.3.0 (CR-17 X4) removes the severities, so the old check of a style
    # for each severity is removed. The page still sets colors.
    css = "\n".join(p.read_text(encoding="utf-8") for p in _web_files() if p.suffix == ".css").lower()
    assert re.search(r"\b(?:color|background(?:-color)?)\s*:", css), "style.css sets no color"


def test_y5c_sign_in_timeout_shown() -> None:
    files = [p for p in _web_files() if p.suffix in (".html", ".js")]
    api_py = _GUI / "api.py"
    if api_py.is_file():
        files.append(api_py)
    text = "\n".join(p.read_text(encoding="utf-8") for p in files)
    assert re.search(r"(?i)\b300\s*(?:s\b|sec|seconds)|\b5\s*min|five\s+minutes", text), (
        "the GUI does not tell that an abandoned browser sign-in waits 300 s"
    )


# ===========================================================================
# Y6. README
# ===========================================================================


def _readme_gui_section() -> str:
    text = (_ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(r"(?mi)^(#+)\s+Desktop GUI\b.*$", text)
    assert m, "README.md has no 'Desktop GUI' section"
    level = len(m.group(1))
    rest = text[m.end():]
    nxt = re.search(rf"(?m)^#{{1,{level}}}\s", rest)
    return rest[: nxt.start()] if nxt else rest


def test_y6_readme_install_and_commands() -> None:
    section = _readme_gui_section()
    assert re.search(r'pipx? install "\.\[gui\]"', section), 'no pip install ".[gui]" or pipx install ".[gui]"'
    assert re.search(r"\barri gui\b(?!\s*--demo)", section), "no `arri gui`"
    assert "arri gui --demo" in section, "no `arri gui --demo`"


def test_y6_readme_limits() -> None:
    section = _readme_gui_section()
    checks = {
        "macOS only": r"(?i)macos",
        "WebView2 on Windows": r"(?i)webview2",
        "Linux backend": r"(?i)linux[\s\S]*\b(?:qt|gtk)\b|\b(?:qt|gtk)\b[\s\S]*linux",
        "300 s time-out": r"\b300\b",
        "token store": r"(?i)token store|keyring|encrypted",
        "bridge hardening": r"(?i)hardening|bridge|protection",
        "top 10": r"(?i)top\s*10|10 principals",
    }
    missing = [label for label, pattern in checks.items() if not re.search(pattern, section)]
    assert not missing, f"the Desktop GUI section does not state: {missing}"
