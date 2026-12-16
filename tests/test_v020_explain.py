"""
Judge tests for v0.2.0 Explain and model setup (change request CR-13, Z1 to
Z8). The contract extends CR-12 (tests/test_v020_gui.py).

The tests do not call a model, do not use the network, do not touch the
real Keychain, DPAPI file or libsecret, and never open a window or a
browser. No test needs a display. These are the seams:
- judge_support.Isolation (stage 3a): no Azure, LLM or ARRI variables from
  the user, ARRI_REPORTS_DIR in a temporary folder, the working directory in
  an empty temporary folder, the network guard. The fixture then removes
  ARRI_LLM_CONFIG, so the packaged config and the user file apply.
- ARRI_STATE_DIR in a temporary folder (also tests/conftest.py).
- engine.complete_json_with_usage and llm_client.complete_json_with_usage:
  a fake model. llm_client._post_chat raises.
- keystore._persistence (Z2b): a function that gives an in-memory fake
  persistence. The msal-extensions classes KeychainPersistence,
  FilePersistenceWithDataProtection and LibsecretPersistence (and the
  Keychain class of msal_extensions.osx) raise when code builds one.
- webbrowser.open: a fake that records the URL.
- signin.login, signin.logout and signin.get_credential raise.
  signin.status is a fake.
- Demo mode for real scan data with no Azure call.

How the judge reads the contract (assumptions where the contract is silent):
- The persistence attribute of Z2b is the function keystore._persistence()
  (the example name of the contract). It takes no argument and gives an
  object with the msal-extensions persistence methods (save, load,
  time_last_modified, get_location). load raises PersistenceNotFound when
  no key is saved.
- "principal(id) has a key ai" means the top level of the principal()
  value: {ok, principal, assignments, ai}.
- needs_confirm is true for the first Explain to an endpoint in the life of
  one GuiApi object, also for a local endpoint ("What it does": the first
  Explain for an endpoint shows the confirm step).
- A missing endpoint or model at explain(), and a KeyStoreError while the
  key is read, can give the error at once or as the job state error. Both
  are accepted. The model is not called.
- Z2e "never goes to an error text" also covers a model error text that
  repeats the key (for example an endpoint that echoes the request).
- The demo tenant has no tenant ID (demo.DemoCredential has no tenant_id).
  Thus the G5 test uses a signed-in fake with a placeholder tenant ID.
- Builder choices that the tests do not check: how the full Learn URL
  shows, the file names of the key store location files, the name and the
  parameter of the writer and of the save_enrichment model argument, the
  exact error texts.
"""

from __future__ import annotations

import ast
import builtins
import copy
import enum
import importlib
import importlib.util
import inspect
import json
import logging
import math
import os
import re
import sys
import threading
import time
import tomllib
import types
import webbrowser
from collections import UserDict
from pathlib import Path
from types import SimpleNamespace

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_PKG = _ROOT / "src" / "arri"
_GUI = _PKG / "gui"
_WEB = _GUI / "web"
_FAKE_JS = _ROOT / "tests" / "gui" / "fake_api.js"
_PACKAGED_LLM = _PKG / "config" / "llm.json"
_SUPPORT = _ROOT / "tests" / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_v020_explain", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

from arri import ai_enrichment, analysis_api, config_loader, engine, llm_client  # noqa: E402
from arri import pdf_report, rbac_collector, signin  # noqa: E402

# The real functions, before any test replaces them.
_REAL_WEBBROWSER_OPEN = webbrowser.open
_REAL_RUN_ANALYSIS = analysis_api.run_analysis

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
CR13_METHODS = {
    "model_settings",
    "save_model_settings",
    "save_api_key",
    "clear_api_key",
    "explain_plan",
    "explain",
    "open_source",
}
# CR-14 (K10a) adds two page methods. The page has 17 methods.
CR14_METHODS = {"list_models", "sign_out"}
API_METHODS = CR12_METHODS | CR13_METHODS | CR14_METHODS
STATES = {"idle", "signing_in", "scanning", "explaining", "done", "error"}
BUSY = {"signing_in", "scanning", "explaining"}

# Placeholder IDs only (the demo form).
TENANT = "00000000-0000-0000-0000-000000000099"
SUB_A = "00000000-0000-0000-0000-000000000031"
SUB_B = "00000000-0000-0000-0000-000000000032"
P_A = "00000000-0000-0000-0000-000000000041"
P_B = "00000000-0000-0000-0000-000000000042"
UNKNOWN = "00000000-0000-0000-0000-0000000000fe"
DEMO_OWNER = "00000000-0000-0000-0000-000000000011"
DEMO_STACKER = "00000000-0000-0000-0000-000000000017"
DEMO_CI = "00000000-0000-0000-0000-000000000018"

FAKE_SUBS = [
    {"id": SUB_A, "name": "judge-sub-a", "state": "Enabled"},
    {"id": SUB_B, "name": "judge-sub-b", "state": "Enabled"},
]

# Fake key values. No test reads the real LLM_API_KEY.
STORE_KEY = "judge-fake-key-123"
ENV_KEY = "judge-fake-env-key-456"

LOCAL_URL = "http://127.0.0.1:11434/v1"
# The origin of LOCAL_URL. CR-14 (K3a, K3i) binds the stored key to an origin.
LOCAL_ORIGIN = "http://127.0.0.1:11434"
OTHER_LOCAL_URL = "http://127.0.0.1:11435/v1"
LAN_URL = "http://192.168.1.10:8000/v1"
REMOTE_URL = "https://judge-model.example.test/v1"
MODEL = "judge-model"

AI_LABEL = "Check it before you act."
PDF_SECTION_LINE = "This section is AI output. Check it before you act."

JOB_TIMEOUT = 30.0
_NUM = (int, float)
_STR_OR_NONE = (str, type(None))
_NUM_OR_NONE = (int, float, type(None))

# The success shapes of tests/gui/fake_api.js for the CR-13 methods (G3, Z5d).
Z3A_SETTINGS = {
    "ok": bool,
    "base_url": str,
    "model": str,
    "endpoint_label": _STR_OR_NONE,
    "has_key": bool,
    "key_source": _STR_OR_NONE,
    "overridden_by": list,
    # CR-14 (K1c, K3d) adds these keys.
    "providers": list,
    "provider": _STR_OR_NONE,
    "key_endpoint": _STR_OR_NONE,
    "key_matches": bool,
}
Z3C_SAVE_KEY = {"ok": bool, "has_key": bool}
Z3D_CLEAR_KEY = {"ok": bool, "has_key": bool}
Z3E_PLAN = {
    "ok": bool,
    "endpoint": str,
    "is_local": bool,
    "data_leaves_machine": bool,
    "input_tokens": int,
    "output_tokens": int,
    "estimated_cost_usd": _NUM_OR_NONE,
    "needs_confirm": bool,
    # CR-14 (K3f) adds sends_key. key_endpoint is there only when sends_key
    # is true (_assert_plan_shape).
    "sends_key": bool,
}
# CR-15 (I4) removes the key "actions": the GUI gives the insight only.
Z4D_AI = {"summary": str, "model": str}
OVERRIDE_NAMES = {"LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "ARRI_LLM_CONFIG"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _gui_api_module():
    return importlib.import_module("arri.gui.api")


def _walk(value):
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
    assert isinstance(result, dict) and result.get("ok") is True, f"{label}: expected ok True, got {result!r}"


def _assert_shape(value, shape: dict, label: str) -> None:
    assert isinstance(value, dict), f"{label}: not a dict: {value!r}"
    assert set(value) == set(shape), f"{label}: keys {sorted(value)}; the fake_api.js shape has {sorted(shape)}"
    for key, types_ in shape.items():
        got = value[key]
        numeric = types_ in (_NUM, int, _NUM_OR_NONE)
        ok = isinstance(got, types_) and not (numeric and isinstance(got, bool))
        assert ok, f"{label}: {key} = {got!r} is not {types_}"


def _assert_plan_shape(value, label: str) -> None:
    """
    Examine an explain_plan() value. CR-14 (K3f): key_endpoint is there
    when sends_key is true. When sends_key is false, it can be absent or
    null (the judge reading).
    """
    assert isinstance(value, dict), f"{label}: not a dict: {value!r}"
    rest = dict(value)
    if value.get("sends_key") is True or "key_endpoint" in value:
        assert "key_endpoint" in value, f"{label}: sends_key is true and key_endpoint is absent"
        endpoint = rest.pop("key_endpoint")
        assert isinstance(endpoint, _STR_OR_NONE), f"{label}: key_endpoint = {endpoint!r}"
        if value.get("sends_key") is True:
            assert isinstance(endpoint, str) and endpoint, f"{label}: sends_key is true and key_endpoint is {endpoint!r}"
    _assert_shape(rest, Z3E_PLAN, label)


def _progress(api) -> dict:
    p = api.progress()
    _assert_json_safe(p)
    assert isinstance(p, dict), f"progress() must give a dict: {p!r}"
    assert p.get("state") in STATES, f"progress() state is not one of {sorted(STATES)}: {p!r}"
    return p


def _wait(api, timeout: float = JOB_TIMEOUT) -> dict:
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


def _sub_list(result) -> list[dict]:
    for value in _walk(result):
        if isinstance(value, list) and value and all(isinstance(v, dict) and "id" in v for v in value):
            return value
    pytest.fail(f"no list of subscriptions in the result: {result!r}")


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
    def __init__(self, signed_in: bool = False):
        self.signed_in = signed_in

    def __call__(self):
        if not self.signed_in:
            return {"signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None}
        return {
            "signed_in": True,
            "username": "judge-user@example.test",
            "tenant_id": TENANT,
            "signed_in_at": "2026-12-15T10:00:00+00:00",
        }


class FakeRun:
    """A fake analysis_api.run_analysis that gives a fixed result."""

    def __init__(self, result: dict):
        self.result = result
        self.calls = 0

    def __call__(self, subscription_ids=None, *args, **kwargs):
        self.calls += 1
        return copy.deepcopy(self.result)


class FakeModel:
    """
    A fake complete_json_with_usage. It gives js.model_reply() for the
    payload. The reply has a convert_to_pim_eligible action, so the tests
    see the sanitizer work.
    """

    def __init__(self):
        self.calls: list[dict] = []
        self.gate: threading.Event | None = None
        self.exc: BaseException | None = None
        self.make_exc = None
        self.extra_text: str | None = None

    def __call__(self, cfg, system_prompt, user_content):
        payload = json.loads(user_content)
        self.calls.append({"cfg": cfg, "payload": payload, "thread": threading.current_thread()})
        if self.gate is not None:
            self.gate.wait(10)
        if self.make_exc is not None:
            raise self.make_exc(cfg)
        if self.exc is not None:
            raise self.exc
        reply = js.model_reply(payload)
        if self.extra_text:
            reply["capability_summary"].append(self.extra_text)
        return reply, {"prompt_tokens": 11, "completion_tokens": 22}


class FakeBrowser:
    """A fake webbrowser.open. It records the URL and opens nothing."""

    def __init__(self):
        self.urls: list[str] = []

    def __call__(self, url, *args, **kwargs):
        self.urls.append(url)
        return True


class FakePersistence:
    """An in-memory persistence with the msal-extensions interface."""

    def __init__(self, location: Path):
        self.location = location
        self.content: str | None = None
        self.loads = 0
        self.saves = 0
        self.fail_save: BaseException | None = None
        self.fail_save_with_content = False
        self.fail_load: BaseException | None = None

    def save(self, content):
        self.saves += 1
        if self.fail_save_with_content:
            # A library error that repeats the content. ARRI must not show it.
            raise OSError(f"judge store failure for {content}")
        if self.fail_save is not None:
            raise self.fail_save
        self.content = content

    def load(self):
        from msal_extensions.persistence import PersistenceNotFound

        self.loads += 1
        if self.fail_load is not None:
            raise self.fail_load
        if self.content is None:
            raise PersistenceNotFound(message="judge: nothing saved", location=str(self.location))
        return self.content

    def time_last_modified(self):
        from msal_extensions.persistence import PersistenceNotFound

        if self.content is None:
            raise PersistenceNotFound(message="judge: nothing saved", location=str(self.location))
        return 0.0

    def get_location(self):
        return str(self.location)


_STORE_CLASS_NAMES = ("KeychainPersistence", "FilePersistenceWithDataProtection", "LibsecretPersistence")


class _RealStoreGuard:
    """Replaces the real msal-extensions stores. A build is a judge failure."""

    builds: list[str] = []

    def __init__(self, *args, **kwargs):
        _RealStoreGuard.builds.append(type(self).__name__)
        raise AssertionError("judge: a test built a real msal-extensions persistence (Keychain, DPAPI or libsecret)")


class _KeychainGuard:
    def __init__(self, *args, **kwargs):
        _RealStoreGuard.builds.append("Keychain")
        raise AssertionError("judge: a test opened the real macOS Keychain")


class Ex:
    """The state of one test."""

    def __init__(self, iso, monkeypatch, tmp_path: Path, state: Path):
        self.iso = iso
        self.mp = monkeypatch
        self.tmp = tmp_path
        self.state = state
        self.reports = iso.reports
        self.model = FakeModel()
        self.browser = FakeBrowser()
        self.store = FakePersistence(state / "judge-fake-store-location")
        self.apis: list = []
        self.gates: list[threading.Event] = []
        self.real_classes: dict[str, type] = {}
        self.original_persistence = None
        self._keystore = None
        self.keystore_problem: str | None = None

    # The parts of the system -------------------------------------------

    def keystore(self):
        if self.keystore_problem:
            pytest.fail(self.keystore_problem)
        return self._keystore

    def patch_gui_module(self):
        """Make the GUI module safe: no real store and no real browser."""
        if self._keystore is not None and self.keystore_problem:
            # Safety: without the Z2b attribute, the GUI can reach a real store.
            pytest.fail(self.keystore_problem)
        module = _gui_api_module()
        for name, value in list(vars(module).items()):
            if value is _REAL_WEBBROWSER_OPEN:
                self.mp.setattr(module, name, self.browser)
        return module

    def api(self, **kwargs):
        module = self.patch_gui_module()
        api = module.GuiApi(**kwargs)
        self.apis.append(api)
        return api

    def gate(self) -> threading.Event:
        event = threading.Event()
        self.gates.append(event)
        return event

    def use_status(self, status: FakeStatus) -> None:
        self.mp.setattr(signin, "status", status)

    def use_subs(self, subs: list[dict]) -> None:
        def listing(credential=None, *args, **kwargs):
            return [dict(s) for s in subs]

        def resolve(credential=None, subscription_ids=None, *args, **kwargs):
            found = [dict(s) for s in subs]
            if not subscription_ids:
                return found
            wanted = {s.lower() for s in subscription_ids}
            return [s for s in found if s["id"].lower() in wanted]

        self.mp.setattr(analysis_api, "_credential", lambda *a, **k: FakeCredential())
        self.mp.setattr(analysis_api, "enumerate_subscriptions", listing)
        self.mp.setattr(analysis_api, "_resolve_target_subscriptions", resolve)
        self.mp.setattr(rbac_collector, "enumerate_subscriptions", listing)

    # The model settings -------------------------------------------------

    @property
    def user_file(self) -> Path:
        return self.state / "llm.json"

    def write_user_file(self, data: dict) -> None:
        self.user_file.parent.mkdir(parents=True, exist_ok=True)
        self.user_file.write_text(json.dumps(data), encoding="utf-8")

    def use_env_endpoint(self, url: str = LOCAL_URL, model: str = MODEL) -> None:
        self.mp.setenv("LLM_BASE_URL", url)
        self.mp.setenv("LLM_MODEL", model)

    def use_llm_config(self, data: dict) -> Path:
        path = self.tmp / "judge_llm_config.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        self.mp.setenv("ARRI_LLM_CONFIG", str(path))
        return path

    def put_store_key(self, key: str = STORE_KEY, origin: str = LOCAL_ORIGIN) -> None:
        """
        Save a key through the keystore module (not through the GUI). CR-14
        (K3i): the key is bound to an origin, by default the origin of
        LOCAL_URL.
        """
        self.keystore().save_api_key(key, origin)
        self.store.loads = 0

    # Reports --------------------------------------------------------------

    def report_path(self) -> Path:
        found = sorted(self.reports.glob("rbac_risk_*.json"))
        assert len(found) == 1, f"expected one report file in ARRI_REPORTS_DIR, found {[p.name for p in found]}"
        return found[0]

    def report(self) -> dict:
        return json.loads(self.report_path().read_text(encoding="utf-8"))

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
                if state not in BUSY:
                    break
                time.sleep(0.02)


def _guard_real_stores(ex: Ex, monkeypatch) -> None:
    """Replace the real msal-extensions stores with guards that raise."""
    import msal_extensions
    import msal_extensions.persistence as persistence

    for name in _STORE_CLASS_NAMES:
        real = getattr(persistence, name, None)
        if real is None:
            continue
        ex.real_classes[name] = real
        guard = type(name, (_RealStoreGuard,), {})
        monkeypatch.setattr(persistence, name, guard)
        if getattr(msal_extensions, name, None) is real:
            monkeypatch.setattr(msal_extensions, name, guard)
    if sys.platform == "darwin":
        try:
            import msal_extensions.osx as osx
        except Exception:  # noqa: BLE001  (no Security framework: nothing to guard)
            osx = None
        if osx is not None and hasattr(osx, "Keychain"):
            monkeypatch.setattr(osx, "Keychain", _KeychainGuard)


@pytest.fixture
def ex(monkeypatch, tmp_path):
    iso = js.Isolation(monkeypatch, tmp_path, demo=False).start()
    # Isolation names a file with no endpoint in ARRI_LLM_CONFIG. CR-13
    # needs the packaged file and the user file. Thus remove it.
    monkeypatch.delenv("ARRI_LLM_CONFIG", raising=False)
    # GuiApi(demo=True) writes ARRI_DEMO into os.environ. Record it first.
    monkeypatch.setenv("ARRI_DEMO", "0")
    monkeypatch.delenv("ARRI_DEMO")
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ARRI_STATE_DIR", str(state))
    monkeypatch.setattr(signin, "login", _Forbidden("signin.login"))
    monkeypatch.setattr(signin, "logout", _Forbidden("signin.logout"))
    monkeypatch.setattr(signin, "get_credential", _Forbidden("signin.get_credential"))
    monkeypatch.setattr(signin, "status", FakeStatus(signed_in=False))

    def _no_input(*args, **kwargs):
        raise EOFError("judge: no input in these tests")

    monkeypatch.setattr(builtins, "input", _no_input)

    c = Ex(iso, monkeypatch, tmp_path, state)
    # No model call and no network.
    monkeypatch.setattr(engine, "complete_json_with_usage", c.model)
    monkeypatch.setattr(llm_client, "complete_json_with_usage", c.model)
    monkeypatch.setattr(llm_client, "_post_chat", _Forbidden("llm_client._post_chat"))
    # No browser.
    monkeypatch.setattr(webbrowser, "open", c.browser)
    monkeypatch.setattr(webbrowser, "open_new", _Forbidden("webbrowser.open_new"))
    monkeypatch.setattr(webbrowser, "open_new_tab", _Forbidden("webbrowser.open_new_tab"))
    # No real key store.
    _RealStoreGuard.builds = []
    _guard_real_stores(c, monkeypatch)
    try:
        keystore = importlib.import_module("arri.keystore")
    except ImportError as exc:
        keystore = None
        c.keystore_problem = f"arri.keystore cannot be imported (Z2a): {exc}"
    if keystore is not None:
        c._keystore = keystore
        guards = {name: getattr(sys.modules["msal_extensions.persistence"], name) for name in c.real_classes}
        for name, value in list(vars(keystore).items()):
            for cls_name, real in c.real_classes.items():
                if value is real:
                    monkeypatch.setattr(keystore, name, guards[cls_name])
        if not callable(getattr(keystore, "_persistence", None)):
            c.keystore_problem = (
                "arri.keystore has no callable _persistence (Z2b: one module attribute gives the "
                "persistence object). The judge cannot replace the store, so the test stops."
            )
        else:
            c.original_persistence = keystore._persistence
            monkeypatch.setattr(keystore, "_persistence", lambda *a, **k: c.store)
    try:
        yield c
    finally:
        c.drain()
        iso.stop()
    iso.check()
    assert not _RealStoreGuard.builds, f"a test reached a real key store: {_RealStoreGuard.builds}"


def _scan_demo(api) -> None:
    subs = _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([s["id"] for s in subs]), "start_scan (demo)")
    end = _wait(api)
    assert end["state"] == "done", f"the demo scan did not end in done: {end!r}"


def _demo_api(ex: Ex, **kwargs):
    api = ex.api(demo=True, **kwargs)
    _scan_demo(api)
    return api


def _explain(api, pid: str, confirm=True) -> dict:
    if confirm is True:
        # E15: the confirm binds to the endpoint of the last plan.
        api.explain_plan(pid)
    started = api.explain(pid, confirm)
    _assert_ok(started, f"explain({pid}, {confirm!r})")
    return _wait(api)


def _expected_cfg(env_extra: dict | None = None):
    env = dict(os.environ)
    env.update(env_extra or {})
    return llm_client.resolve_config(config_loader.load_llm_defaults(), env)


def _packaged_defaults() -> dict:
    raw = json.loads(_PACKAGED_LLM.read_text(encoding="utf-8"))
    return {k: v for k, v in raw.items() if not k.startswith("_") and k != "presets"}


@pytest.fixture
def cfgenv(monkeypatch, tmp_path):
    """A small fixture for the loader tests: no LLM variables, a temporary state folder."""
    for name in ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "ARRI_LLM_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ARRI_STATE_DIR", str(state))
    return SimpleNamespace(state=state, user_file=state / "llm.json", tmp=tmp_path, mp=monkeypatch)


# Non-demo data with a report file that the engine can read --------------------


ROOT_MG_SCOPE = f"/providers/Microsoft.Management/managementGroups/{TENANT}"


def _judge_assignment(role: str, scope: str, scope_type: str, sub: str, source, class_source) -> dict:
    # v0.3.0 (CR-17 R4, G4): access_tier, assignment_id and direct_user replace
    # the score and the severity.
    return {
        "role_name": role,
        "classification": "privilege_escalation",
        "access_tier": "change_access",
        "assignment_id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a1",
        "direct_user": False,
        "triggering_action": "*",
        "basis": "microsoft_rule",
        "source": source,
        "classification_source": class_source,
        "scope": scope,
        "scope_type": scope_type,
        "scope_display_name": "judge-scope",
        "subscription_id": sub,
    }


def _judge_sub(sub: str, name: str, change: int, full: int) -> dict:
    return {
        "id": sub,
        "name": name,
        "assignment_count": 1,
        "principal_count": 1,
        "change_access_principals": change,
        "full_control_principals": full,
        "owner_count": 0,
        "owner_flags": [],
        "direct_user_assignments": change,
    }


def _judge_result(report_path: Path, root_scope: bool) -> dict:
    a_scope = ROOT_MG_SCOPE if root_scope else f"/subscriptions/{SUB_A}/resourceGroups/rg-judge-alpha"
    a_type = "management_group" if root_scope else "resource_group"
    alpha = {
        "display_name": "judge-alpha",
        "principal_id": P_A,
        "principal_type": "User",
        "rank": 1,
        "resolution": "resolved",
        "access_tier": "change_access",
        "breadth": "management_group" if root_scope else "resource_group",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Owner at " + ("management group" if root_scope else "resource group") + " scope",
        "capabilities": [],
        "group_member_count": None,
        "assignments": [
            _judge_assignment(
                "Owner", a_scope, a_type, SUB_A,
                "https://learn.microsoft.com/judge/alpha-role", "inferred_from_permissions",
            )
        ],
    }
    beta = {
        "display_name": "judge-beta",
        "principal_id": P_B,
        "principal_type": "ServicePrincipal",
        "rank": 2,
        "resolution": "resolved",
        "access_tier": "full_control",
        "breadth": "resource_group",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Contributor at resource group scope",
        "capabilities": [],
        "group_member_count": None,
        "assignments": [
            _judge_assignment(
                "Contributor", f"/subscriptions/{SUB_B}/resourceGroups/rg-judge-beta", "resource_group", SUB_B,
                "https://learn.microsoft.com.judge-evil.test/beta",
                "http://learn.microsoft.com/judge/http-only",
            )
        ],
    }
    return {
        "summary": {
            "subscriptions_analyzed": 2,
            "total_assignments": 2,
            "unique_roles_assigned": 2,
            "principals_found": 2,
            "ai_enrichment": False,
            "signed_in_as": {"username": "judge-user@example.test", "tenant_id": TENANT},
        },
        # v0.3.0 (CR-17 R2): the subscription items replace the risk ranking.
        "subscriptions": [_judge_sub(SUB_A, "judge-sub-a", 1, 0), _judge_sub(SUB_B, "judge-sub-b", 0, 1)],
        "role_classifications": [],
        "principals": [alpha, beta],
        "orphaned_assignments": [],
        "unresolved_principal_count": 0,
        "report_id": report_path.stem,
        "report_path": str(report_path),
    }


def _report_json(result: dict) -> dict:
    """The report file for a run_analysis result, in the form that engine reads."""
    principals = []
    for p in result["principals"]:
        principals.append(
            {
                "id": p["principal_id"],
                "name": p["display_name"],
                "type": p["principal_type"],
                "rank": p["rank"],
                "resolution": p["resolution"],
                "member_count": p["group_member_count"],
                "access_tier": p["access_tier"],
                "breadth": p["breadth"],
                "spread": p["spread"],
                "assignment_count": p["assignment_count"],
                "access_summary": p["access_summary"],
                "capabilities": p["capabilities"],
                "assignments": [
                    {
                        "role": a["role_name"],
                        "classification": a["classification"],
                        "triggering_action": a["triggering_action"],
                        "scope": a["scope"],
                        "scope_type": a["scope_type"],
                        "subscription_id": a["subscription_id"],
                        "assignment_id": a["assignment_id"],
                        "access_tier": a["access_tier"],
                        "basis": a["basis"],
                        "source": a["source"],
                        "direct_user": a["direct_user"],
                    }
                    for a in p["assignments"]
                ],
            }
        )
    return {
        "metadata": {
            "generated_timestamp": "2026-12-15T10:00:00",
            "subscriptions_analyzed": [{"id": SUB_A, "name": "judge-sub-a"}, {"id": SUB_B, "name": "judge-sub-b"}],
            "total_assignments": 2,
            "unique_roles": 2,
            "report_format": 2,
            "ranking": {
                "basis_text": "judge basis",
                "keys": ["tier", "breadth", "spread"],
                "tier_source": "https://learn.microsoft.com/judge/tiers",
            },
            "unresolved_principal_count": 0,
        },
        "subscriptions": result["subscriptions"],
        "role_classifications": [],
        "principals": principals,
        "orphaned_assignments": [],
    }


def _judge_api(ex: Ex, root_scope: bool = False, save_report: bool = True):
    """A signed-in (fake) GuiApi after a scan of the judge data."""
    ex.use_status(FakeStatus(signed_in=True))
    ex.use_subs(FAKE_SUBS)
    ex.reports.mkdir(parents=True, exist_ok=True)
    report = ex.reports / "rbac_risk_20261215_000002.json"
    result = _judge_result(report, root_scope)
    if save_report:
        report.write_text(json.dumps(_report_json(result), indent=2), encoding="utf-8")
    else:
        result["report_id"] = None
        result["report_path"] = None
        result["report_error"] = "judge: the report was not saved"
    ex.mp.setattr(analysis_api, "run_analysis", FakeRun(result))
    api = ex.api()
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A, SUB_B]), "start_scan()")
    end = _wait(api)
    assert end["state"] == "done", end
    return api


# Fake webview for the G6 test -------------------------------------------------


class _FakeSettings(UserDict):
    def __init__(self, initial):
        self.data = dict(initial)

    def __setitem__(self, key, value):
        if key not in self.data:
            raise KeyError(f"Cannot add new key '{key}'.")
        super().__setitem__(key, value)


class _FakeFileDialog(enum.IntEnum):
    OPEN = 10
    FOLDER = 20
    SAVE = 30


def _fake_webview():
    mod = types.ModuleType("webview")
    rec = SimpleNamespace(windows=[], dialog_result=None)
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
            return rec.dialog_result

    names = ["title", "url", "html", "js_api"]

    def create_window(*args, **kwargs):
        bound = dict(zip(names, args))
        bound.update(kwargs)
        window = FakeWindow(bound)
        rec.windows.append(window)
        mod.windows.append(window)
        return window

    def start(*args, **kwargs):
        return None

    mod.create_window = create_window
    mod.start = start
    return mod, rec


def _load_get_nested_attribute():
    """get_nested_attribute of pywebview 6.2.1 (webview/util.py), or a copy."""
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
        for attr in attr_str.split("."):
            obj = getattr(obj, attr, None)
            if obj is None:
                return None
        return obj

    return get_nested_attribute


def _exposed_functions(obj) -> set[str]:
    """The walk of pywebview 6.2.1 webview/util.py, get_functions."""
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


_SUFFIXES = (
    "__setitem__", "__delitem__", "__setattr__", "__init__", "__call__", "acquire", "release",
    "clear", "update", "append", "add", "pop", "set", "start", "join", "run", "discard",
)


def _g6_names(obj) -> list[str]:
    GuiApi = _gui_api_module().GuiApi
    bases = {"_result", "_lock", "_scan_job", "_core", "_confirmed", "_settings", "__init__", "__class__", "__dict__"}
    bases |= {"__setattr__", "__delattr__", "__getattribute__", "__reduce__", "__reduce_ex__", "__init_subclass__"}
    try:
        bases |= set(object.__getattribute__(obj, "__dict__"))
    except Exception:
        pass
    for klass in type(obj).__mro__:
        bases |= set(getattr(klass, "__slots__", ()) or ())
    bases |= {n for n in dir(GuiApi) if n.startswith("_") and not n.startswith("__")}
    bases |= {n for n in dir(type(obj)) if n.startswith("_") and not n.startswith("__")}
    bases -= API_METHODS
    names = set(bases)
    names |= {f"{b}.{s}" for b in bases for s in _SUFFIXES}
    names |= {"__class__.__init__", "__class__.__new__", "__dict__.update", "__dict__.__setitem__"}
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
            continue
        if value is not None and callable(value):
            found.append(name)
    return found


# Static file helpers ---------------------------------------------------------


def _web_files() -> list[Path]:
    assert _WEB.is_dir(), f"the web folder is missing: {_WEB}"
    return sorted(p for p in _WEB.rglob("*") if p.is_file())


def _js_files() -> list[Path]:
    return [p for p in _web_files() if p.suffix == ".js"]


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"(^|[\s;{}()])//[^\n]*", r"\1", text)


def _page_text() -> str:
    parts = []
    for path in _web_files():
        if path.suffix == ".js":
            parts.append(_strip_js_comments(path.read_text(encoding="utf-8")))
        elif path.suffix == ".html":
            parts.append(re.sub(r"<!--.*?-->", " ", path.read_text(encoding="utf-8"), flags=re.S))
    return "\n".join(parts)


def _readme_gui_section() -> str:
    text = (_ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(r"(?mi)^(#+)\s+Desktop GUI\b.*$", text)
    assert m, "README.md has no 'Desktop GUI' section"
    level = len(m.group(1))
    rest = text[m.end():]
    nxt = re.search(rf"(?m)^#{{1,{level}}}\s", rest)
    return rest[: nxt.start()] if nxt else rest


# PDF text capture --------------------------------------------------------------


def _flow_texts(flowables) -> list[str]:
    out: list[str] = []
    for item in flowables or []:
        if isinstance(item, str):
            out.append(" ".join(item.split()))
        elif isinstance(item, (list, tuple)):
            out.extend(_flow_texts(item))
        elif hasattr(item, "getPlainText"):
            out.append(" ".join(item.getPlainText().split()))
        elif hasattr(item, "_cellvalues"):
            for row in item._cellvalues:
                out.extend(_flow_texts(row))
    return out


def _pdf_texts(monkeypatch, report_path: Path) -> tuple[list[str], Path]:
    captured: list[str] = []
    real = pdf_report.SimpleDocTemplate

    class Recording(real):
        def build(self, flowables, *args, **kwargs):
            captured.extend(_flow_texts(flowables))
            return super().build(flowables, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "SimpleDocTemplate", Recording)
    out = Path(pdf_report.generate_pdf_report(str(report_path)))
    return captured, out


def _demo_report(ex: Ex) -> Path:
    """Run the demo analysis in this process and give the saved report path."""
    ex.mp.setenv("ARRI_DEMO", "1")
    result = _REAL_RUN_ANALYSIS(None, save_report=True)
    path = result.get("report_path")
    assert path, f"the demo analysis saved no report: {result.get('report_error')!r}"
    return Path(path)


# ===========================================================================
# Z1. Model settings file
# ===========================================================================


def test_z1a_save_model_settings_writes_user_file_in_state_dir(ex) -> None:
    api = ex.api(demo=True)
    result = api.save_model_settings(LOCAL_URL, MODEL)
    _assert_ok(result, "save_model_settings()")
    assert ex.user_file.is_file(), f"no user settings file at <state dir>/llm.json: {sorted(os.listdir(ex.state))}"
    data = json.loads(ex.user_file.read_text(encoding="utf-8"))
    assert isinstance(data, dict), data
    assert set(data) == {"base_url", "model"}, f"the GUI writes only base_url and model; the file has {sorted(data)}"
    assert data["base_url"] == LOCAL_URL and data["model"] == MODEL, data


def test_z1a_user_file_is_read_with_packaged_format(cfgenv) -> None:
    cfgenv.user_file.write_text(json.dumps({"base_url": LOCAL_URL, "model": MODEL}), encoding="utf-8")
    cfg = llm_client.resolve_config(config_loader.load_llm_defaults(), {})
    assert cfg.base_url == LOCAL_URL and cfg.model == MODEL, (cfg.base_url, cfg.model)


def test_z1b_user_file_keys_replace_packaged_keys(cfgenv) -> None:
    cfgenv.user_file.write_text(
        json.dumps({"base_url": LOCAL_URL, "model": MODEL, "max_tokens": 1234}), encoding="utf-8"
    )
    got = config_loader.load_llm_defaults()
    packaged = _packaged_defaults()
    assert got["base_url"] == LOCAL_URL and got["model"] == MODEL, got
    assert got["max_tokens"] == 1234, f"the user file must replace max_tokens: {got.get('max_tokens')!r}"
    for key in set(packaged) - {"base_url", "model", "max_tokens"}:
        assert got.get(key) == packaged[key], f"the packaged key {key} is lost or changed: {got.get(key)!r}"


def test_z1b_no_user_file_gives_packaged_values(cfgenv) -> None:
    assert not cfgenv.user_file.exists()
    assert config_loader.load_llm_defaults() == _packaged_defaults()


def test_z1b_arri_llm_config_replaces_packaged_and_user_file(cfgenv) -> None:
    cfgenv.user_file.write_text(json.dumps({"base_url": LOCAL_URL, "model": "user-model"}), encoding="utf-8")
    override = cfgenv.tmp / "override.json"
    override.write_text(json.dumps({"model": "override-model", "_c": "comment"}), encoding="utf-8")
    cfgenv.mp.setenv("ARRI_LLM_CONFIG", str(override))
    got = config_loader.load_llm_defaults()
    assert got == {"model": "override-model"}, f"ARRI_LLM_CONFIG must replace all files: {got!r}"


def test_z1b_project_root_ignores_override_and_user_file(cfgenv) -> None:
    cfgenv.user_file.write_text(json.dumps({"base_url": LOCAL_URL, "model": "user-model"}), encoding="utf-8")
    override = cfgenv.tmp / "override.json"
    override.write_text(json.dumps({"model": "override-model"}), encoding="utf-8")
    cfgenv.mp.setenv("ARRI_LLM_CONFIG", str(override))
    root = cfgenv.tmp / "root"
    (root / "config").mkdir(parents=True)
    (root / "config" / "llm.json").write_text(json.dumps({"model": "root-model", "_c": 1}), encoding="utf-8")
    got = config_loader.load_llm_defaults(project_root=root)
    assert got == {"model": "root-model"}, f"project_root must ignore ARRI_LLM_CONFIG and the user file: {got!r}"


def test_z1c_environment_replaces_user_file_values(cfgenv) -> None:
    cfgenv.user_file.write_text(json.dumps({"base_url": LOCAL_URL, "model": "file-model"}), encoding="utf-8")
    env = {"LLM_BASE_URL": REMOTE_URL, "LLM_MODEL": "env-model"}
    cfg = llm_client.resolve_config(config_loader.load_llm_defaults(), env)
    assert cfg.base_url == REMOTE_URL and cfg.model == "env-model", (cfg.base_url, cfg.model)
    # Only LLM_MODEL in the environment: the base_url still comes from the user file.
    cfg = llm_client.resolve_config(config_loader.load_llm_defaults(), {"LLM_MODEL": "env-model"})
    assert cfg.base_url == LOCAL_URL and cfg.model == "env-model", (cfg.base_url, cfg.model)


def test_z1d_operator_base_url_counts_user_file(cfgenv) -> None:
    cfgenv.user_file.write_text(json.dumps({"base_url": LOCAL_URL, "model": MODEL}), encoding="utf-8")
    got = llm_client.operator_base_url(config_loader.load_llm_defaults(), {})
    assert got == LOCAL_URL, f"a base_url in the user file counts as set by the operator: {got!r}"


def test_z1d_packaged_base_url_still_does_not_count(cfgenv) -> None:
    assert not cfgenv.user_file.exists()
    got = llm_client.operator_base_url({"base_url": LOCAL_URL, "model": MODEL}, {})
    assert got == "", f"a base_url from the packaged file does not count: {got!r}"


def test_z1d_mcp_server_and_model_run_accept_user_file(cfgenv) -> None:
    cfgenv.user_file.write_text(json.dumps({"base_url": LOCAL_URL, "model": MODEL}), encoding="utf-8")
    mcp_server = importlib.import_module("arri.mcp_server")
    model_run = importlib.import_module("arri.model_run")
    cfg = mcp_server._model_config()
    assert cfg.base_url == LOCAL_URL and cfg.model == MODEL, (cfg.base_url, cfg.model)
    run_cfg, _secrets = model_run._model_config()
    assert run_cfg.base_url == LOCAL_URL and run_cfg.model == MODEL, (run_cfg.base_url, run_cfg.model)


def test_z1e_loader_ignores_api_key_comments_and_presets_in_user_file(cfgenv) -> None:
    cfgenv.user_file.write_text(
        json.dumps(
            {
                "base_url": LOCAL_URL,
                "model": MODEL,
                "api_key": STORE_KEY,
                "_comment": "judge comment",
                "presets": {"judge": {"base_url": REMOTE_URL}},
            }
        ),
        encoding="utf-8",
    )
    got = config_loader.load_llm_defaults()
    assert got.get("model") == MODEL, f"the loader does not read the user file: {got.get('model')!r}"
    assert "api_key" not in got, "the loader must ignore api_key in the user file"
    assert "_comment" not in got and "presets" not in got, sorted(got)
    assert STORE_KEY not in _dump(got), "the loader gives the key from the user file"
    assert llm_client.resolve_config(got, {}).api_key is None, "a key from the user file reaches the config"


def test_z1e_user_file_never_holds_the_key(ex) -> None:
    api = ex.api(demo=True)
    # CR-14 (K3a): save_api_key needs an endpoint. Thus save the endpoint first.
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    _assert_ok(api.save_api_key(STORE_KEY), "save_api_key()")
    _assert_ok(api.save_model_settings(REMOTE_URL, MODEL), "save_model_settings() again")
    text = ex.user_file.read_text(encoding="utf-8")
    assert STORE_KEY not in text, "the user settings file holds the API key"
    assert "api_key" not in json.loads(text), "the user settings file has an api_key field"


def test_z1f_write_uses_temp_file_in_same_folder_and_os_replace(ex, monkeypatch) -> None:
    calls: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def recording(src, dst, *args, **kwargs):
        calls.append((Path(src), Path(dst)))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", recording)
    api = ex.api(demo=True)
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    target = ex.user_file.resolve()
    hits = [(s, d) for s, d in calls if d.resolve() == target]
    assert hits, f"the user file was not written with os.replace: {calls}"
    src, _ = hits[-1]
    assert src.parent.resolve() == target.parent, f"the temporary file is not in the same folder: {src}"
    left = [p.name for p in ex.state.iterdir() if p.name != "llm.json" and p.is_file() and "llm" in p.name]
    assert not left, f"a temporary file is left in the state folder: {left}"


def test_z1f_folder_is_made_when_absent(ex, monkeypatch) -> None:
    state = ex.tmp / "new" / "nested" / "state"
    monkeypatch.setenv("ARRI_STATE_DIR", str(state))
    api = ex.api(demo=True)
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    assert (state / "llm.json").is_file(), "the state folder and the user file were not made"


def test_z1f_failed_replace_keeps_old_file_and_gives_error(ex, monkeypatch) -> None:
    api = ex.api(demo=True)
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    before = ex.user_file.read_bytes()
    real_replace = os.replace

    def failing(src, dst, *args, **kwargs):
        if Path(dst).name == "llm.json":
            raise OSError("judge: replace failed")
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "replace", failing)
    result = api.save_model_settings(REMOTE_URL, "other-model")
    _assert_error(result, "save_model_settings() with a failed os.replace")
    assert ex.user_file.read_bytes() == before, "a failed write changed the user file"


# ===========================================================================
# Z2. API key store
# ===========================================================================


def test_z2a_keystore_functions_and_error_type(ex) -> None:
    ks = ex.keystore()
    # CR-14 (K3i): save_api_key(key, origin) and load_api_key_entry().
    for name, count in (("load_api_key", 0), ("load_api_key_entry", 0), ("save_api_key", 2), ("delete_api_key", 0)):
        func = getattr(ks, name, None)
        assert callable(func), f"arri.keystore has no function {name}"
        params = [
            p for p in inspect.signature(func).parameters.values()
            if p.default is inspect.Parameter.empty and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        assert len(params) == count, f"keystore.{name} needs {[p.name for p in params]}, expected {count} argument(s)"
    assert isinstance(getattr(ks, "KeyStoreError", None), type) and issubclass(ks.KeyStoreError, Exception), (
        "arri.keystore has no KeyStoreError exception class"
    )


@pytest.mark.skipif(sys.platform != "darwin", reason="Z2a: the Keychain item is the macOS store")
def test_z2a_macos_keychain_item_service_arri_account_llm_api_key(ex, monkeypatch) -> None:
    ks = ex.keystore()
    assert ex.original_persistence is not None
    real = ex.real_classes["KeychainPersistence"]
    signature = inspect.signature(real.__init__)
    records: list[dict] = []

    class RecordingKeychain:
        def __init__(self, *args, **kwargs):
            bound = signature.bind(self, *args, **kwargs)
            bound.apply_defaults()
            records.append({k: v for k, v in bound.arguments.items() if k != "self"})

        def save(self, content):
            raise AssertionError("judge: the recording Keychain stores nothing")

        def load(self):
            raise AssertionError("judge: the recording Keychain loads nothing")

        def time_last_modified(self):
            return 0.0

        def get_location(self):
            return records[-1]["signal_location"]

    import msal_extensions
    import msal_extensions.persistence as persistence

    guard = getattr(persistence, "KeychainPersistence")
    monkeypatch.setattr(persistence, "KeychainPersistence", RecordingKeychain)
    if hasattr(msal_extensions, "KeychainPersistence"):
        monkeypatch.setattr(msal_extensions, "KeychainPersistence", RecordingKeychain)
    for name, value in list(vars(ks).items()):
        if value is guard or value is real:
            monkeypatch.setattr(ks, name, RecordingKeychain)
    ex.original_persistence()
    assert records, "keystore._persistence() did not build a KeychainPersistence on macOS"
    got = records[-1]
    assert got.get("service_name") == "ARRI", f"service name: {got.get('service_name')!r}"
    assert got.get("account_name") == "llm-api-key", f"account name: {got.get('account_name')!r}"
    location = Path(str(got.get("signal_location"))).resolve()
    assert location.is_relative_to(ex.state.resolve()), "the location file is not in the state folder"


def test_z2b_store_goes_through_persistence_attribute(ex) -> None:
    ks = ex.keystore()
    ks.save_api_key(STORE_KEY, LOCAL_ORIGIN)
    assert ex.store.saves >= 1, "keystore.save_api_key did not use keystore._persistence()"
    assert ks.load_api_key() == STORE_KEY
    assert ex.store.loads >= 1, "keystore.load_api_key did not use keystore._persistence()"


def test_z2_round_trip_and_missing_key(ex) -> None:
    ks = ex.keystore()
    assert ks.load_api_key() is None, "with no saved key, load_api_key must give None"
    ks.delete_api_key()  # A missing key is not an error.
    ks.save_api_key(STORE_KEY, LOCAL_ORIGIN)
    assert ks.load_api_key() == STORE_KEY
    ks.delete_api_key()
    assert ks.load_api_key() is None, "after delete_api_key, load_api_key must give None"


def test_z2c_save_failure_raises_keystore_error_without_key(ex) -> None:
    ks = ex.keystore()
    ex.store.fail_save_with_content = True
    with pytest.raises(ks.KeyStoreError) as info:
        ks.save_api_key(STORE_KEY, LOCAL_ORIGIN)
    assert STORE_KEY not in str(info.value), "the KeyStoreError message holds the key"
    assert str(info.value).strip(), "the KeyStoreError has no message"


def test_z2c_load_failure_raises_keystore_error(ex) -> None:
    from msal_extensions.persistence import PersistenceError

    ks = ex.keystore()
    ex.store.fail_load = PersistenceError(message="judge load failure")
    with pytest.raises(ks.KeyStoreError):
        ks.load_api_key()


def test_z2c_store_unavailable_raises_keystore_error(ex, monkeypatch) -> None:
    from msal_extensions.persistence import PersistenceError

    ks = ex.keystore()

    def unavailable(*args, **kwargs):
        raise PersistenceError(message="judge: no store on this system")

    monkeypatch.setattr(ks, "_persistence", unavailable)
    with pytest.raises(ks.KeyStoreError) as info:
        ks.save_api_key(STORE_KEY, LOCAL_ORIGIN)
    assert STORE_KEY not in str(info.value)


@pytest.mark.parametrize(
    "env_key, stored, source",
    [
        (ENV_KEY, True, "environment"),
        (ENV_KEY, False, "environment"),
        ("", True, "store"),
        (None, True, "store"),
        (None, False, None),
    ],
    ids=["env-and-store", "env-only", "empty-env-and-store", "store-only", "none"],
)
def test_z2d_gui_key_order_environment_then_store_then_none(ex, env_key, stored, source) -> None:
    if env_key is None:
        ex.mp.delenv("LLM_API_KEY", raising=False)
    else:
        ex.mp.setenv("LLM_API_KEY", env_key)
    if stored:
        ex.put_store_key()
    settings = ex.api(demo=True).model_settings()
    _assert_ok(settings, "model_settings()")
    assert settings.get("key_source") == source, f"key_source: {settings.get('key_source')!r}, expected {source!r}"
    assert settings.get("has_key") is (source is not None), f"has_key: {settings.get('has_key')!r}"


@pytest.mark.parametrize("route", ["environment", "store", "none"])
def test_z2d_explain_config_uses_the_gui_key_order(ex, route) -> None:
    ex.use_env_endpoint()
    ex.put_store_key()
    if route == "environment":
        ex.mp.setenv("LLM_API_KEY", ENV_KEY)
        want = ENV_KEY
    elif route == "store":
        ex.mp.setenv("LLM_API_KEY", "")
        want = STORE_KEY
    else:
        ex.keystore().delete_api_key()
        want = None
    api = _demo_api(ex)
    end = _explain(api, DEMO_OWNER)
    assert end["state"] == "done", end
    assert ex.model.calls, "the model was not called"
    got = ex.model.calls[-1]["cfg"].api_key
    assert got == want, f"the key in the model config is not the {route} key"


def test_z2d_cli_and_mcp_do_not_read_the_stored_key(ex) -> None:
    ex.put_store_key()
    ex.write_user_file({"base_url": REMOTE_URL, "model": MODEL})
    ex.mp.delenv("LLM_API_KEY", raising=False)
    mcp_server = importlib.import_module("arri.mcp_server")
    model_run = importlib.import_module("arri.model_run")
    env = dict(os.environ)
    assert mcp_server._model_config().api_key is None, "the MCP server reads the stored key"
    assert model_run._model_config()[0].api_key is None, "the model run tool reads the stored key"
    assert llm_client.resolve_config(config_loader.load_llm_defaults(), env).api_key is None, (
        "the CLI configuration reads the stored key"
    )
    assert "LLM_API_KEY" in llm_client.missing_settings(config_loader.load_llm_defaults(), env), (
        "the CLI note must still say that LLM_API_KEY is not set"
    )
    assert ex.store.loads == 0, f"the CLI or MCP path read the key store {ex.store.loads} time(s)"


def test_z2d_cli_and_mcp_modules_do_not_import_keystore() -> None:
    bad = []
    for name in (
        "main.py", "ai_enrichment.py", "mcp_server.py", "model_run.py", "llm_client.py",
        "config_loader.py", "engine.py", "analysis_api.py", "report_writer.py",
    ):
        path = _PKG / name
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any("keystore" in alias.name for alias in node.names):
                    bad.append(f"{name}: import {[a.name for a in node.names]}")
            elif isinstance(node, ast.ImportFrom):
                if "keystore" in (node.module or "") or any(alias.name == "keystore" for alias in node.names):
                    bad.append(f"{name}: from {node.module} import {[a.name for a in node.names]}")
    assert not bad, f"only the GUI reads the stored key (Z2d); these modules import keystore: {bad}"


@pytest.mark.parametrize("route", ["store", "environment"])
def test_z2e_key_never_in_page_values_report_pdf_file_or_logs(ex, route, caplog, capsys) -> None:
    caplog.set_level(logging.DEBUG)
    target = ex.tmp / "export" / "z2e.pdf"
    target.parent.mkdir()
    key = STORE_KEY if route == "store" else ENV_KEY
    if route == "environment":
        ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    api = ex.api(demo=True, save_dialog=lambda name: str(target))
    outputs = []
    # CR-14 (K3a): save_api_key needs an endpoint, and binds the key to it.
    # Thus save the endpoint first.
    outputs.append(api.save_model_settings(REMOTE_URL, MODEL))
    if route == "store":
        outputs.append(api.save_api_key(STORE_KEY))
    outputs.append(api.model_settings())
    _scan_demo(api)
    outputs.append(api.explain_plan(DEMO_OWNER))
    outputs.append(api.explain(DEMO_OWNER, True))
    outputs.append(_wait(api))
    outputs += [api.progress(), api.results(), api.principal(DEMO_OWNER), api.model_settings(), api.status()]
    outputs.append(api.export_pdf())
    for item in outputs:
        _assert_json_safe(item)
    assert outputs[-1].get("ok") is True, f"export_pdf(): {outputs[-1]!r}"
    assert ex.model.calls and ex.model.calls[-1]["cfg"].api_key == key, "the explain job did not use the key"
    assert key not in _dump(outputs), "a GuiApi value holds the API key"
    assert key not in ex.report_path().read_text(encoding="utf-8"), "the report file holds the API key"
    assert key.encode() not in target.read_bytes(), "the PDF holds the API key"
    assert key not in ex.user_file.read_text(encoding="utf-8"), "the user settings file holds the API key"
    assert key not in caplog.text, "a log record holds the API key"
    captured = capsys.readouterr()
    assert key not in captured.out and key not in captured.err, "stdout or stderr holds the API key"


def test_z2e_model_error_text_never_holds_the_key(ex) -> None:
    ex.use_env_endpoint(REMOTE_URL)
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    ex.model.make_exc = lambda cfg: llm_client.LLMError(
        f"{cfg.base_url} refused the credential (401). The endpoint says: bad token {cfg.api_key}"
    )
    api = _demo_api(ex)
    end = _explain(api, DEMO_OWNER)
    assert end["state"] == "error", end
    assert ENV_KEY not in _dump(end), "the job error text holds the API key"
    assert ENV_KEY not in _dump(api.principal(DEMO_OWNER)), "principal() holds the API key"


# ===========================================================================
# Z3a. model_settings()
# ===========================================================================


def test_z3a_model_settings_shape(ex) -> None:
    result = ex.api(demo=True).model_settings()
    _assert_shape(result, Z3A_SETTINGS, "model_settings()")
    assert result["ok"] is True
    assert all(isinstance(n, str) for n in result["overridden_by"]), result


def test_z3a_no_endpoint_gives_empty_values(ex) -> None:
    result = ex.api(demo=True).model_settings()
    _assert_ok(result, "model_settings()")
    assert result["base_url"] == "" and result["model"] == "", result
    assert result["endpoint_label"] is None, result
    assert result["has_key"] is False and result["key_source"] is None, result
    assert result["overridden_by"] == [], result


@pytest.mark.parametrize(
    "url, label",
    [(LOCAL_URL, "local address"), (LAN_URL, "local address"), (REMOTE_URL, "remote")],
    ids=["loopback", "lan", "remote"],
)
def test_z3a_endpoint_label(ex, url, label) -> None:
    ex.write_user_file({"base_url": url, "model": MODEL})
    result = ex.api(demo=True).model_settings()
    _assert_ok(result, "model_settings()")
    assert result["base_url"] == url and result["model"] == MODEL, result
    assert result["endpoint_label"] == label, result


def test_z3a_user_info_removed_from_base_url(ex) -> None:
    ex.mp.setenv("LLM_BASE_URL", "http://judgeuser:judgepw@127.0.0.1:11434/v1")
    result = ex.api(demo=True).model_settings()
    _assert_ok(result, "model_settings()")
    assert result["base_url"] == LOCAL_URL, result
    assert "judgepw" not in _dump(result) and "judgeuser" not in _dump(result), result


def test_z3a_overridden_by_names_set_variables(ex) -> None:
    override = ex.use_llm_config({"base_url": LAN_URL, "model": "config-model"})
    assert override.is_file()
    ex.mp.setenv("LLM_BASE_URL", REMOTE_URL)
    ex.mp.setenv("LLM_MODEL", "env-model")
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    result = ex.api(demo=True).model_settings()
    _assert_ok(result, "model_settings()")
    assert set(result["overridden_by"]) == OVERRIDE_NAMES, result["overridden_by"]
    assert len(result["overridden_by"]) == len(set(result["overridden_by"])), result["overridden_by"]
    assert ENV_KEY not in _dump(result)


def test_z3a_overridden_by_skips_empty_variables(ex) -> None:
    ex.mp.setenv("LLM_BASE_URL", LOCAL_URL)
    ex.mp.setenv("LLM_MODEL", "")
    ex.mp.setenv("LLM_API_KEY", "")
    result = ex.api(demo=True).model_settings()
    _assert_ok(result, "model_settings()")
    assert set(result["overridden_by"]) == {"LLM_BASE_URL"}, result["overridden_by"]


def test_z3a_values_are_effective_environment_first(ex) -> None:
    ex.write_user_file({"base_url": LOCAL_URL, "model": "file-model"})
    api = ex.api(demo=True)
    first = api.model_settings()
    assert first["base_url"] == LOCAL_URL and first["model"] == "file-model", first
    ex.mp.setenv("LLM_BASE_URL", REMOTE_URL)
    ex.mp.setenv("LLM_MODEL", "env-model")
    second = api.model_settings()
    assert second["base_url"] == REMOTE_URL and second["model"] == "env-model", second
    assert second["endpoint_label"] == "remote", second


def test_z3a_values_from_arri_llm_config(ex) -> None:
    ex.write_user_file({"base_url": LOCAL_URL, "model": "file-model"})
    ex.use_llm_config({"base_url": LAN_URL, "model": "config-model"})
    result = ex.api(demo=True).model_settings()
    assert result["base_url"] == LAN_URL and result["model"] == "config-model", result
    assert "ARRI_LLM_CONFIG" in result["overridden_by"], result


# ===========================================================================
# Z3b. save_model_settings(base_url, model)
# ===========================================================================


def test_z3b_success_returns_model_settings_value(ex) -> None:
    api = ex.api(demo=True)
    result = api.save_model_settings(REMOTE_URL, MODEL)
    _assert_shape(result, Z3A_SETTINGS, "save_model_settings()")
    assert result == api.model_settings(), "save_model_settings() must give the model_settings() value"
    assert result["base_url"] == REMOTE_URL and result["model"] == MODEL and result["endpoint_label"] == "remote"


def test_z3b_success_with_environment_gives_effective_values(ex) -> None:
    ex.mp.setenv("LLM_BASE_URL", LAN_URL)
    api = ex.api(demo=True)
    result = api.save_model_settings(REMOTE_URL, MODEL)
    _assert_ok(result, "save_model_settings()")
    assert result["base_url"] == LAN_URL, f"the environment value comes first: {result!r}"
    assert json.loads(ex.user_file.read_text(encoding="utf-8"))["base_url"] == REMOTE_URL


@pytest.mark.parametrize(
    "base_url, model",
    [(None, MODEL), (123, MODEL), ([LOCAL_URL], MODEL), ({"u": LOCAL_URL}, MODEL),
     (LOCAL_URL, None), (LOCAL_URL, 5), (LOCAL_URL, [MODEL]), (LOCAL_URL, True)],
    ids=["url-none", "url-int", "url-list", "url-dict", "model-none", "model-int", "model-list", "model-bool"],
)
def test_z3b_bad_types_are_errors(ex, base_url, model) -> None:
    result = ex.api(demo=True).save_model_settings(base_url, model)
    _assert_error(result, f"save_model_settings({base_url!r}, {model!r})")
    assert not ex.user_file.exists(), "a refused call wrote the user file"


@pytest.mark.parametrize(
    "base_url",
    [
        "ftp://judgehost.example.test/v1",
        "judgehost.example.test:11434/v1",
        "http://",
        "http:///judgehost-path/v1",
        "http://judge host.example.test/v1",
        "http://judgehost.example\n.test/v1",
        "http://judgehost.example.test/v1\x00",
        "http://judgehost.example.test:notaport/v1",
        "http://judge:judgesecret#x@judgehost.example.test/v1",
    ],
    ids=["ftp", "no-scheme", "empty-host", "no-host", "space", "newline", "nul", "bad-port", "at-after-userinfo"],
)
def test_z3b_bad_urls_are_errors_that_show_no_url(ex, base_url) -> None:
    result = ex.api(demo=True).save_model_settings(base_url, MODEL)
    _assert_error(result, f"save_model_settings({base_url!r})")
    for part in ("judgehost", "judgesecret", "judge host"):
        assert part not in result["error"], f"the error shows a part of the URL ({part!r}): {result['error']!r}"
    assert not ex.user_file.exists(), "a refused call wrote the user file"


@pytest.mark.parametrize(
    "model",
    ["", "   ", "m" * 201, "judge\x00model", "judge\nmodel", "judge\tmodel", "judge\x7fmodel"],
    ids=["empty", "blank", "201-chars", "nul", "newline", "tab", "del"],
)
def test_z3b_bad_models_are_errors(ex, model) -> None:
    result = ex.api(demo=True).save_model_settings(LOCAL_URL, model)
    _assert_error(result, f"save_model_settings(model={model[:20]!r})")
    assert not ex.user_file.exists(), "a refused call wrote the user file"


def test_z3b_model_of_200_characters_is_accepted(ex) -> None:
    model = "m" * 200
    result = ex.api(demo=True).save_model_settings(LOCAL_URL, model)
    _assert_ok(result, "save_model_settings() with a 200-character model")
    assert result["model"] == model


def test_z3b_url_with_user_info_is_accepted_and_hidden(ex) -> None:
    result = ex.api(demo=True).save_model_settings("http://judgeuser:judgepw@127.0.0.1:11434/v1", MODEL)
    _assert_ok(result, "save_model_settings() with user info")
    assert result["base_url"] == LOCAL_URL, result
    assert "judgepw" not in _dump(result), result


def test_z3b_write_failure_is_an_error_value(ex, monkeypatch) -> None:
    blocker = ex.tmp / "a-file"
    blocker.write_text("not a folder", encoding="utf-8")
    monkeypatch.setenv("ARRI_STATE_DIR", str(blocker))
    result = ex.api(demo=True).save_model_settings(LOCAL_URL, MODEL)
    _assert_error(result, "save_model_settings() with a state dir that is a file")


# ===========================================================================
# Z3c / Z3d. save_api_key(key), clear_api_key()
# ===========================================================================


def test_z3c_save_api_key_stores_and_does_not_echo(ex) -> None:
    api = ex.api(demo=True)
    ex.use_env_endpoint()  # CR-14 (K3a): save_api_key needs an endpoint.
    result = api.save_api_key(STORE_KEY)
    assert result == {"ok": True, "has_key": True}, f"save_api_key() gave {result!r}"
    _assert_shape(result, Z3C_SAVE_KEY, "save_api_key()")
    assert ex.keystore().load_api_key() == STORE_KEY, "the key is not in the store"
    settings = api.model_settings()
    assert settings["has_key"] is True and settings["key_source"] == "store", settings


@pytest.mark.parametrize(
    "key",
    [None, 123, ["judgebadkey"], b"judgebadkey", "", "    ", "judgebad key", "judgebad\tkey",
     "judgebad\nkey", "judgebad\x01key", " judgebadkey", "k" * 4097],
    ids=["none", "int", "list", "bytes", "empty", "blank", "space", "tab", "newline", "control",
         "leading-space", "4097-chars"],
)
def test_z3c_bad_keys_are_errors_and_store_nothing(ex, key) -> None:
    result = ex.api(demo=True).save_api_key(key)
    _assert_error(result, "save_api_key(<bad key>)")
    assert ex.store.saves == 0, "a refused key went to the store"
    assert "judgebad" not in result["error"], "the error text echoes the key"


def test_z3c_key_of_4096_characters_is_accepted(ex) -> None:
    key = "k" * 4096
    ex.use_env_endpoint()  # CR-14 (K3a): save_api_key needs an endpoint.
    result = ex.api(demo=True).save_api_key(key)
    assert result == {"ok": True, "has_key": True}, "save_api_key() refused a 4096-character key"
    assert ex.keystore().load_api_key() == key


def test_z3c_store_failure_is_an_error_value_without_the_key(ex) -> None:
    ex.store.fail_save_with_content = True
    ex.use_env_endpoint()  # CR-14 (K3a): save_api_key needs an endpoint.
    result = ex.api(demo=True).save_api_key(STORE_KEY)
    _assert_error(result, "save_api_key() with a store failure")
    assert STORE_KEY not in _dump(result), "the error holds the key"


def test_z3d_clear_api_key_deletes_the_stored_key(ex) -> None:
    api = ex.api(demo=True)
    ex.use_env_endpoint()  # CR-14 (K3a): save_api_key needs an endpoint.
    assert api.save_api_key(STORE_KEY) == {"ok": True, "has_key": True}
    result = api.clear_api_key()
    assert result == {"ok": True, "has_key": False}, f"clear_api_key() gave {result!r}"
    assert ex.keystore().load_api_key() is None, "the key is still in the store"
    settings = api.model_settings()
    assert settings["has_key"] is False and settings["key_source"] is None, settings


def test_z3d_clear_with_no_saved_key_is_not_an_error(ex) -> None:
    result = ex.api(demo=True).clear_api_key()
    assert result == {"ok": True, "has_key": False}, f"clear_api_key() gave {result!r}"
    _assert_shape(result, Z3D_CLEAR_KEY, "clear_api_key()")


def test_z3d_clear_reports_the_effective_key(ex) -> None:
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    ex.use_env_endpoint()  # CR-14 (K3a): save_api_key needs an endpoint.
    api = ex.api(demo=True)
    assert api.save_api_key(STORE_KEY) == {"ok": True, "has_key": True}
    result = api.clear_api_key()
    assert result == {"ok": True, "has_key": True}, f"the environment key is still effective: {result!r}"
    assert ex.keystore().load_api_key() is None
    assert api.model_settings()["key_source"] == "environment"


# ===========================================================================
# Z3e. explain_plan(principal_id)
# ===========================================================================


@pytest.mark.parametrize("url", [LOCAL_URL, LAN_URL, REMOTE_URL], ids=["loopback", "lan", "remote"])
def test_z3e_explain_plan_matches_engine_plan(ex, monkeypatch, url) -> None:
    ex.use_env_endpoint(url)
    calls = []
    real_plan = engine.enrichment_plan

    def recording(*args, **kwargs):
        calls.append((args, kwargs))
        return real_plan(*args, **kwargs)

    monkeypatch.setattr(engine, "enrichment_plan", recording)
    api = _demo_api(ex)
    before = ex.report_path().read_bytes()
    result = api.explain_plan(DEMO_OWNER)
    _assert_plan_shape(result, "explain_plan()")
    assert calls, "explain_plan() does not use engine.enrichment_plan"
    cfg = _expected_cfg()
    # CR-15 (I4): the GUI plan is the plan of the insight mode.
    want = real_plan(engine.load_report(ex.report_path()), [DEMO_OWNER], cfg, mode="insight")
    assert result["endpoint"] == cfg.describe_endpoint() == want["endpoint"], result["endpoint"]
    assert result["is_local"] is want["is_local"], result
    assert result["data_leaves_machine"] is want["data_leaves_machine"], result
    assert result["input_tokens"] == sum(p["input_tokens"] for p in want["principals"]), result
    assert result["output_tokens"] == sum(p["output_tokens"] for p in want["principals"]), result
    assert result["estimated_cost_usd"] is None, "no price is set for the judge model"
    assert result["needs_confirm"] is True, "the first Explain for an endpoint needs the confirm step"
    assert not ex.model.calls, "explain_plan() called the model"
    assert ex.report_path().read_bytes() == before, "explain_plan() changed the report file"


def test_z3e_estimated_cost_with_a_price(ex) -> None:
    ex.use_llm_config(
        {"base_url": REMOTE_URL, "model": MODEL, "pricing": {MODEL: {"input_per_mtok": 1.5, "output_per_mtok": 3.0}}}
    )
    api = _demo_api(ex)
    result = api.explain_plan(DEMO_OWNER)
    _assert_ok(result, "explain_plan()")
    # CR-15 (I4): the GUI plan is the plan of the insight mode.
    want = engine.enrichment_plan(engine.load_report(ex.report_path()), [DEMO_OWNER], _expected_cfg(), mode="insight")
    assert isinstance(result["estimated_cost_usd"], float), result
    assert math.isclose(result["estimated_cost_usd"], want["estimated_cost_usd"]), (result, want)


@pytest.mark.parametrize("bad", [UNKNOWN, "", None, 123, [DEMO_OWNER], {"id": DEMO_OWNER}],
                         ids=["unknown", "empty", "none", "int", "list", "dict"])
def test_z3e_bad_principal_ids_are_errors(ex, bad) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    _assert_error(api.explain_plan(bad), f"explain_plan({bad!r})")
    assert not ex.model.calls


def test_z3e_before_results_is_error(ex) -> None:
    ex.use_env_endpoint()
    _assert_error(ex.api(demo=True).explain_plan(DEMO_OWNER), "explain_plan() before a scan")


@pytest.mark.parametrize("missing", ["endpoint", "model"])
def test_z3e_missing_endpoint_or_model_points_to_settings(ex, missing) -> None:
    if missing == "model":
        ex.mp.setenv("LLM_BASE_URL", LOCAL_URL)
    else:
        ex.mp.setenv("LLM_MODEL", MODEL)
    api = _demo_api(ex)
    result = api.explain_plan(DEMO_OWNER)
    _assert_error(result, f"explain_plan() with no {missing}")
    assert re.search(r"(?i)AI model settings", result["error"]), (
        f"the error does not tell the user to open the AI model settings: {result['error']!r}"
    )


# ===========================================================================
# Z3f. explain(principal_id, confirm)
# ===========================================================================


@pytest.mark.parametrize("confirm", [False, None, "true", 1, "yes", [True], {"confirm": True}],
                         ids=["false", "none", "str", "one", "yes", "list", "dict"])
def test_z3f_needs_confirm_refuses_without_exactly_true(ex, confirm) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    assert api.explain_plan(DEMO_OWNER)["needs_confirm"] is True
    result = api.explain(DEMO_OWNER, confirm)
    _assert_error(result, f"explain(confirm={confirm!r})")
    time.sleep(0.2)
    assert _progress(api)["state"] == "done", "a refused explain() started a job"
    assert not ex.model.calls, "a refused explain() called the model"
    assert api.explain_plan(DEMO_OWNER)["needs_confirm"] is True, "a refused explain() confirmed the endpoint"


def test_z3f_explain_returns_at_once_and_runs_on_worker(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    gate = ex.gate()
    ex.model.gate = gate
    api.explain_plan(DEMO_OWNER)
    started = time.monotonic()
    result = api.explain(DEMO_OWNER, True)
    assert result == {"ok": True}, f"explain() gave {result!r}; the fake_api.js shape is {{'ok': True}}"
    assert time.monotonic() - started < 5, "explain() did not return at once"
    during = _wait_for(api, lambda p: p["state"] == "explaining")
    assert 0 <= during["fraction"] <= 1 and isinstance(during["message"], str), during
    deadline = time.monotonic() + 10
    while not ex.model.calls and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ex.model.calls, "the explain job did not call the model"
    assert ex.model.calls[0]["thread"] is not threading.main_thread(), "the model call ran on the main thread"
    gate.set()
    assert _wait(api)["state"] == "done"


def test_z3f_confirm_once_per_endpoint_for_the_life_of_the_object(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER, True)["state"] == "done"
    assert api.explain_plan(DEMO_STACKER)["needs_confirm"] is False, "the endpoint is confirmed"
    assert _explain(api, DEMO_STACKER, False)["state"] == "done", "a confirmed endpoint runs at once"
    assert len(ex.model.calls) == 2

    # The same base_url with an other model stays confirmed.
    ex.mp.setenv("LLM_MODEL", "judge-model-two")
    assert api.explain_plan(DEMO_CI)["needs_confirm"] is False, "the confirm is for the base_url"

    # An other endpoint needs the confirm step again.
    ex.mp.setenv("LLM_BASE_URL", OTHER_LOCAL_URL)
    assert api.explain_plan(DEMO_CI)["needs_confirm"] is True, "a new endpoint needs the confirm step"
    _assert_error(api.explain(DEMO_CI, False), "explain() to a new endpoint without confirm")
    assert len(ex.model.calls) == 2

    # A new GuiApi object (a new window session) needs the confirm step.
    ex.mp.setenv("LLM_BASE_URL", LOCAL_URL)
    other = _demo_api(ex)
    assert other.explain_plan(DEMO_OWNER)["needs_confirm"] is True, "the confirm does not carry to a new object"


def test_z3f_confirm_counts_on_start_also_when_the_job_fails(ex) -> None:
    ex.use_env_endpoint()
    ex.model.exc = llm_client.LLMError("judge model failure")
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER, True)["state"] == "error"
    assert api.explain_plan(DEMO_OWNER)["needs_confirm"] is False, "the endpoint counts as confirmed on start"


def test_z3f_busy_job_refuses_other_calls(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    gate = ex.gate()
    ex.model.gate = gate
    api.explain_plan(DEMO_OWNER)
    assert api.explain(DEMO_OWNER, True) == {"ok": True}
    _wait_for(api, lambda p: p["state"] == "explaining")
    _assert_error(api.explain(DEMO_STACKER, True), "explain() while a job runs")
    _assert_error(api.start_scan(["00000000-0000-0000-0000-000000000001"]), "start_scan() while explaining")
    _assert_error(api.list_subscriptions(), "list_subscriptions() while explaining")
    gate.set()
    assert _wait(api)["state"] == "done"
    assert len(ex.model.calls) == 1


def test_z3f_explain_refused_while_scanning(ex, monkeypatch) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    gate = ex.gate()

    def slow(*args, **kwargs):
        gate.wait(10)
        return _REAL_RUN_ANALYSIS(*args, **kwargs)

    monkeypatch.setattr(analysis_api, "run_analysis", slow)
    subs = _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([s["id"] for s in subs]), "start_scan()")
    _wait_for(api, lambda p: p["state"] == "scanning")
    _assert_error(api.explain(DEMO_OWNER, True), "explain() while scanning")
    gate.set()
    assert _wait(api)["state"] == "done"
    assert not ex.model.calls


@pytest.mark.parametrize("bad", [UNKNOWN, "", None, 123, [DEMO_OWNER]], ids=["unknown", "empty", "none", "int", "list"])
def test_z3f_bad_principal_ids_are_errors(ex, bad) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    _assert_error(api.explain(bad, True), f"explain({bad!r})")
    time.sleep(0.2)
    assert _progress(api)["state"] == "done" and not ex.model.calls


def test_z3f_before_results_is_error(ex) -> None:
    ex.use_env_endpoint()
    api = ex.api(demo=True)
    _assert_error(api.explain(DEMO_OWNER, True), "explain() before a scan")
    assert _progress(api)["state"] == "idle"


def test_z3f_scan_without_saved_report_is_error_at_explain(ex) -> None:
    ex.use_env_endpoint()
    api = _judge_api(ex, save_report=False)
    result = api.explain(P_A, True)
    _assert_error(result, "explain() with no saved report")
    time.sleep(0.2)
    assert _progress(api)["state"] == "done" and not ex.model.calls


@pytest.mark.parametrize("missing", ["endpoint", "model"])
def test_z3f_missing_endpoint_or_model_calls_no_model(ex, missing) -> None:
    if missing == "model":
        ex.mp.setenv("LLM_BASE_URL", LOCAL_URL)
    else:
        ex.mp.setenv("LLM_MODEL", MODEL)
    api = _demo_api(ex)
    result = api.explain(DEMO_OWNER, True)
    if not _is_error(result):
        end = _wait(api)
        assert end["state"] == "error", f"explain() with no {missing} ended in {end!r}"
    assert not ex.model.calls, f"explain() with no {missing} called the model"


# ===========================================================================
# Z3g. open_source(url)
# ===========================================================================


def _demo_learn_url(api) -> str:
    detail = api.principal(DEMO_OWNER)
    _assert_ok(detail, "principal()")
    urls = [a.get("source") for a in detail["assignments"] if isinstance(a.get("source"), str)]
    urls = [u for u in urls if u.startswith("https://learn.microsoft.com/")]
    assert urls, f"the demo owner has no Learn source: {detail['assignments']!r}"
    return urls[0]


def test_z3g_open_source_opens_a_learn_url_from_the_results(ex) -> None:
    api = _demo_api(ex)
    url = _demo_learn_url(api)
    result = api.open_source(url)
    assert result == {"ok": True}, f"open_source() gave {result!r}; the fake_api.js shape is {{'ok': True}}"
    assert ex.browser.urls == [url], f"webbrowser.open got {ex.browser.urls!r}"


def test_z3g_refuses_urls_that_are_not_from_the_results(ex) -> None:
    api = _demo_api(ex)
    url = _demo_learn_url(api)
    bad = [
        "https://learn.microsoft.com/judge/not-in-the-results",
        url.replace("https://", "http://", 1),
        " " + url,
        url + " ",
        url.upper(),
        url + "&judge=1",
        "inferred_from_permissions",
        "",
        None,
        123,
        [url],
        {"url": url},
        "file:///etc/hosts",
        "javascript:alert(1)",
    ]
    for value in bad:
        _assert_error(api.open_source(value), f"open_source({value!r})")
    assert ex.browser.urls == [], f"a refused URL reached the browser: {ex.browser.urls!r}"


def test_z3g_refuses_values_in_results_that_are_not_learn_urls(ex) -> None:
    api = _judge_api(ex)
    detail = api.principal(P_B)
    _assert_ok(detail, "principal(P_B)")
    values = {detail["assignments"][0]["source"], detail["assignments"][0]["classification_source"]}
    assert values == {"https://learn.microsoft.com.judge-evil.test/beta", "http://learn.microsoft.com/judge/http-only"}
    for value in sorted(values) + ["inferred_from_permissions"]:
        _assert_error(api.open_source(value), f"open_source({value!r})")
    assert ex.browser.urls == []
    good = "https://learn.microsoft.com/judge/alpha-role"
    assert api.open_source(good) == {"ok": True}
    assert ex.browser.urls == [good]


def test_z3g_before_results_is_error(ex) -> None:
    api = ex.api(demo=True)
    _assert_error(api.open_source("https://learn.microsoft.com/azure/role-based-access-control/"), "open_source()")
    assert ex.browser.urls == []


# ===========================================================================
# Z3h. The page methods and G6 (15 in CR-13; CR-14 K10a makes them 17)
# ===========================================================================


def test_z3h_new_method_parameters() -> None:
    GuiApi = _gui_api_module().GuiApi
    expected = {
        "model_settings": 0,
        "save_model_settings": 2,
        "save_api_key": 1,
        "clear_api_key": 0,
        "explain_plan": 1,
        "explain": 2,
        "open_source": 1,
    }
    for name, count in expected.items():
        method = getattr(GuiApi, name, None)
        assert callable(method), f"GuiApi has no method {name}"
        params = list(inspect.signature(method).parameters.values())[1:]
        kinds = {p.kind for p in params}
        assert inspect.Parameter.VAR_POSITIONAL not in kinds and inspect.Parameter.VAR_KEYWORD not in kinds, name
        assert len(params) == count, f"{name} takes {[p.name for p in params]}, expected {count} parameter(s)"
        for param in params:
            assert not re.search(r"path|file|code|script|dir", param.name, re.I), (
                f"{name}({param.name}) takes a path or code (Z3h)"
            )


def test_z3h_exposed_methods_are_the_17(ex) -> None:
    for api in (ex.api(), ex.api(demo=True, save_dialog=lambda name: None)):
        exposed = _exposed_functions(api)
        assert exposed == API_METHODS, (
            f"pywebview exposes {sorted(exposed - API_METHODS)} more and misses {sorted(API_METHODS - exposed)}"
        )


def test_z3h_g6_bridge_lookup_reaches_only_the_17_methods(ex, monkeypatch) -> None:
    mod, rec = _fake_webview()
    monkeypatch.setitem(sys.modules, "webview", mod)
    ex.use_env_endpoint()
    lookup = _load_get_nested_attribute()
    target = ex.tmp / "export" / "g6.pdf"
    target.parent.mkdir()
    rec.dialog_result = str(target)
    ex.patch_gui_module()
    importlib.import_module("arri.gui.app").launch(demo=True)
    js_api = rec.windows[0].kwargs.get("js_api")
    ex.apis.append(js_api)
    before = _g6_reachable(lookup, js_api)

    call = lambda name, *params: lookup(js_api, name)(*params)  # noqa: E731
    _assert_ok(call("model_settings"), "model_settings() through the bridge lookup")
    _assert_ok(call("save_model_settings", LOCAL_URL, MODEL), "save_model_settings() through the bridge lookup")
    assert call("save_api_key", STORE_KEY) == {"ok": True, "has_key": True}
    assert call("clear_api_key") == {"ok": True, "has_key": False}
    subs = _sub_list(call("list_subscriptions"))
    _assert_ok(call("start_scan", [s["id"] for s in subs]), "start_scan() through the bridge lookup")
    deadline = time.monotonic() + JOB_TIMEOUT
    while time.monotonic() < deadline and call("progress").get("state") not in ("done", "error"):
        time.sleep(0.02)
    _assert_ok(call("explain_plan", DEMO_OWNER), "explain_plan() through the bridge lookup")
    _assert_error(call("explain", DEMO_OWNER, False), "explain() without confirm through the bridge lookup")
    _assert_ok(call("explain", DEMO_OWNER, True), "explain() through the bridge lookup")
    deadline = time.monotonic() + JOB_TIMEOUT
    while time.monotonic() < deadline and call("progress").get("state") not in ("done", "error"):
        time.sleep(0.02)
    assert call("progress").get("state") == "done"
    detail = call("principal", DEMO_OWNER)
    assert isinstance(detail.get("ai"), dict), detail
    url = next(a["source"] for a in detail["assignments"] if str(a.get("source")).startswith("https://learn."))
    assert call("open_source", url) == {"ok": True}
    _assert_error(call("open_source", "https://learn.microsoft.com/judge/x"), "open_source() validation")

    after = _g6_reachable(lookup, js_api)
    assert _exposed_functions(js_api) == API_METHODS, sorted(_exposed_functions(js_api))
    assert not before and not after, (
        "the pywebview 6.2.1 call path finds callables beyond the 17 methods: "
        f"before {before[:15]}, after {after[:15]}"
    )


# ===========================================================================
# Z4. The explain job
# ===========================================================================


def test_z4a_progress_explaining_then_done_and_last_scan_kept(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    before = api.results()
    _assert_ok(before, "results()")
    gate = ex.gate()
    ex.model.gate = gate
    api.explain_plan(DEMO_OWNER)
    assert api.explain(DEMO_OWNER, True) == {"ok": True}
    _wait_for(api, lambda p: p["state"] == "explaining")
    gate.set()
    end = _wait(api)
    assert end["state"] == "done", end
    after = api.results()
    _assert_ok(after, "results() after explain")
    ids = lambda r: [p["principal_id"] for p in r["principals"]]  # noqa: E731
    assert ids(after) == ids(before), "results() after explain is not the last scan"
    for pid in ids(after):
        _assert_ok(api.principal(pid), f"principal({pid}) after explain")


def test_z4a_failed_job_sets_error_and_api_stays_usable(ex) -> None:
    ex.use_env_endpoint()
    ex.model.exc = llm_client.LLMError("judge model refused the request")
    api = _demo_api(ex)
    end = _explain(api, DEMO_OWNER, True)
    assert end["state"] == "error", end
    assert "judge model refused the request" in end.get("error", ""), f"the LLMError message is lost: {end!r}"
    _assert_ok(api.results(), "results() after a failed explain")
    ex.model.exc = None
    assert _explain(api, DEMO_OWNER, False)["state"] == "done", "the next explain does not run"


def test_z4b_config_from_user_file_environment_and_store(ex) -> None:
    ex.write_user_file({"base_url": LOCAL_URL, "model": "file-model"})
    ex.mp.setenv("LLM_MODEL", "env-model")
    ex.put_store_key()
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    cfg = ex.model.calls[-1]["cfg"]
    assert isinstance(cfg, llm_client.LLMConfig), type(cfg)
    assert cfg.base_url == LOCAL_URL, cfg.base_url
    assert cfg.model == "env-model", f"LLM_MODEL must replace the user file model: {cfg.model!r}"
    assert cfg.api_key == STORE_KEY, "the explain config does not hold the stored key"
    packaged = _packaged_defaults()
    assert cfg.max_tokens == packaged["max_tokens"] and cfg.timeout_seconds == packaged["timeout_seconds"]


def test_z4b_keystore_error_gives_error_and_calls_no_model(ex) -> None:
    from msal_extensions.persistence import PersistenceError

    ex.use_env_endpoint(REMOTE_URL)
    api = _demo_api(ex)
    ex.store.fail_load = PersistenceError(message="judge load failure")
    result = api.explain(DEMO_OWNER, True)
    if not _is_error(result):
        end = _wait(api)
        assert end["state"] == "error", f"a KeyStoreError must give the error state: {end!r}"
    assert not ex.model.calls, "the model was called after a key store failure"


def test_z4c_enrich_report_gets_report_path_id_and_config(ex, monkeypatch) -> None:
    ex.use_env_endpoint()
    calls = []
    real = engine.enrich_report

    def recording(report_path, principal_ids, cfg, *args, **kwargs):
        calls.append({"path": report_path, "ids": principal_ids, "cfg": cfg})
        return real(report_path, principal_ids, cfg, *args, **kwargs)

    monkeypatch.setattr(engine, "enrich_report", recording)
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    assert len(calls) == 1, f"enrich_report calls: {len(calls)}"
    assert Path(calls[0]["path"]).resolve() == ex.report_path().resolve(), calls[0]["path"]
    assert list(calls[0]["ids"]) == [DEMO_OWNER], calls[0]["ids"]
    assert isinstance(calls[0]["cfg"], llm_client.LLMConfig) and calls[0]["cfg"].model == MODEL


def test_z4c_result_is_saved_in_the_report_file(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    report = ex.report()
    owner = next(p for p in report["principals"] if p["id"] == DEMO_OWNER)
    payload = ex.model.calls[-1]["payload"]
    # CR-15 (I3, I4): the GUI saves the insight text and no actions. The
    # fake reply has no if_compromised, thus the text has the fixed line.
    summary = owner.get("capability_summary") or ""
    reply = js.model_reply(payload)
    for bullet in [b.strip() for b in reply["capability_summary"] if b.strip()]:
        assert f"- {bullet}" in summary, f"the summary is not in the report: {summary!r}"
    assert "If Compromised:\n" in summary and "- No if-compromised analysis was returned." in summary, summary
    assert "Recommended Actions:" not in summary, "the GUI saved the recommended actions"
    assert owner.get("remediation_actions") == [], "the GUI saved remediation actions (CR-15 I3)"
    assert owner.get("ai_model") == MODEL, f"ai_model: {owner.get('ai_model')!r}"
    others = [p for p in report["principals"] if p["id"] != DEMO_OWNER]
    assert all(not p.get("capability_summary") for p in others), "explain changed other principals"


def test_z4c_errors_entry_gives_error_state(ex, monkeypatch) -> None:
    ex.use_env_endpoint()

    def with_error(report_path, principal_ids, cfg, *args, **kwargs):
        return {"enriched": [], "errors": {principal_ids[0]: "judge enrich error"}, "summaries": {}}

    monkeypatch.setattr(engine, "enrich_report", with_error)
    api = _demo_api(ex)
    end = _explain(api, DEMO_OWNER)
    assert end["state"] == "error", f"an errors entry must give the error state: {end!r}"
    assert "judge enrich error" in end.get("error", ""), end
    assert api.principal(DEMO_OWNER).get("ai") is None


def test_z4d_principal_ai_is_null_before_and_set_after(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    before = api.principal(DEMO_OWNER)
    _assert_ok(before, "principal()")
    assert "ai" in before and before["ai"] is None, f"principal() before explain: ai = {before.get('ai')!r}"
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    after = api.principal(DEMO_OWNER)
    _assert_ok(after, "principal() after explain")
    _assert_shape(after["ai"], Z4D_AI, "principal() ai")
    owner = next(p for p in ex.report()["principals"] if p["id"] == DEMO_OWNER)
    assert after["ai"]["summary"] == owner["capability_summary"], "ai.summary is not the saved summary"
    assert after["ai"]["model"] == MODEL
    assert api.principal(DEMO_STACKER).get("ai") is None, "a principal that was not explained has ai"


def test_z4d_ai_actions_are_sanitized_for_a_service_principal(ex) -> None:
    # CR-15 (I4, I7): the GUI gives no actions. The CLI and MCP mode of the
    # engine still sanitize the actions of a service principal.
    report = _demo_report(ex)
    cfg = llm_client.LLMConfig(base_url=LOCAL_URL, model=MODEL)
    out = engine.enrich_report(report, [DEMO_CI], cfg)
    assert out["enriched"] == [DEMO_CI], out
    entry = next(p for p in engine.load_report(report)["principals"] if p["id"] == DEMO_CI)
    actions = entry["remediation_actions"]
    kinds = [a.get("action_type") for a in actions]
    assert "convert_to_pim_eligible" not in kinds, f"a service principal got PIM advice: {kinds}"
    assert "manual_review_required" in kinds, kinds
    assert not any(isinstance(a, str) for a in actions), "a non-dict action is kept"


def test_z4d_results_have_explained_flags(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    before = api.results()
    assert all(p.get("explained") is False for p in before["principals"]), [
        p.get("explained") for p in before["principals"]
    ]
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    after = {p["principal_id"]: p.get("explained") for p in api.results()["principals"]}
    assert after[DEMO_OWNER] is True, after
    assert all(v is False for k, v in after.items() if k != DEMO_OWNER), after


def test_z4d_g5_no_output_holds_the_tenant_id(ex) -> None:
    ex.use_env_endpoint()
    ex.model.extra_text = f"The root management group {TENANT} is in scope."
    api = _judge_api(ex, root_scope=True)
    outputs = [api.explain_plan(P_A), api.explain(P_A, True), _wait(api)]
    assert outputs[-1]["state"] == "done", outputs[-1]
    detail = api.principal(P_A)
    outputs += [detail, api.results(), api.progress(), api.model_settings(), api.status()]
    # CR-17 J18 (J32): the model never gets the tenant ID. The payload shows
    # "<tenant-id>" in its place. The model text still names the tenant ID,
    # and no GuiApi value can show it.
    payload = json.dumps(ex.model.calls[-1]["payload"])
    assert TENANT.lower() not in payload.lower(), "J18: the model payload holds the tenant ID"
    assert "<tenant-id>" in payload, "J18: the model payload does not show <tenant-id>"
    assert isinstance(detail.get("ai"), dict), detail
    for item in outputs:
        assert TENANT not in _dump(item), f"a GuiApi value holds the tenant ID: {item!r}"


def test_z4e_save_enrichment_without_model_adds_no_ai_model(ex) -> None:
    report = _demo_report(ex)
    engine.save_enrichment(report, {DEMO_OWNER: ("Capability Summary:\n- Judge text.", [])})
    owner = next(p for p in json.loads(report.read_text(encoding="utf-8"))["principals"] if p["id"] == DEMO_OWNER)
    assert owner["capability_summary"] == "Capability Summary:\n- Judge text."
    assert "ai_model" not in owner, "save_enrichment adds ai_model when the caller gives no model"


def test_z4e_enrich_report_stores_cfg_model(ex) -> None:
    report = _demo_report(ex)
    cfg = llm_client.LLMConfig(base_url=LOCAL_URL, model="judge-model-z4e")
    out = engine.enrich_report(report, [DEMO_OWNER], cfg)
    assert out["enriched"] == [DEMO_OWNER] and not out["errors"], out
    owner = next(p for p in json.loads(report.read_text(encoding="utf-8"))["principals"] if p["id"] == DEMO_OWNER)
    assert owner.get("ai_model") == "judge-model-z4e", f"ai_model: {owner.get('ai_model')!r}"


def test_z4e_cli_path_stores_ai_model_and_reads_no_stored_key(ex, monkeypatch) -> None:
    report = _demo_report(ex)
    ex.put_store_key()
    ex.mp.delenv("LLM_API_KEY", raising=False)
    ex.use_llm_config({"base_url": LOCAL_URL, "model": "judge-model-cli", "max_tokens": 4000})
    data = json.loads(report.read_text(encoding="utf-8"))
    top = [SimpleNamespace(principal_id=DEMO_OWNER, principal_type="User",
                           rank=1, access_summary="Owner at subscription scope on 2 scopes")]
    # The judge selects and confirms through the two question functions, so
    # no test answers a question with y.
    monkeypatch.setattr(ai_enrichment, "_select_principals", lambda tops, names: list(tops))
    monkeypatch.setattr(ai_enrichment, "_confirm_endpoint", lambda plan: True)
    ai_enrichment.run_ai_enrichment(str(report), top, {}, data["metadata"]["subscriptions_analyzed"], quiet=True)
    assert ex.model.calls, "the CLI path did not call the fake model"
    assert ex.model.calls[-1]["cfg"].api_key is None, "the CLI read the stored key"
    owner = next(p for p in json.loads(report.read_text(encoding="utf-8"))["principals"] if p["id"] == DEMO_OWNER)
    assert owner.get("ai_model") == "judge-model-cli", f"the CLI path does not store ai_model: {owner.get('ai_model')!r}"
    assert ex.store.loads == 0, "the CLI path read the key store"


# ===========================================================================
# Z5. Page (static checks) and Z5d (the fake is the contract)
# ===========================================================================


def test_z5a_ai_text_goes_into_the_dom_as_text() -> None:
    bad = []
    for path in _js_files():
        text = _strip_js_comments(path.read_text(encoding="utf-8"))
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser",
                     "createContextualFragment", "srcdoc"):
            if sink in text:
                bad.append(f"{path.name}: {sink}")
    assert not bad, f"HTML sinks in the page script (Z5a): {bad}"


def test_z5a_ai_section_label_text() -> None:
    text = _page_text()
    assert "AI output from" in text, "the page has no 'AI output from <model>' label"
    assert AI_LABEL in text, f"the page has no {AI_LABEL!r}"


def test_z5b_api_key_input_is_a_password_field() -> None:
    html = (_WEB / "index.html").read_text(encoding="utf-8")
    js_text = "\n".join(_strip_js_comments(p.read_text(encoding="utf-8")) for p in _js_files())
    in_html = re.search(r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", html, re.I)
    in_js = re.search(r"\.type\s*=\s*['\"]password['\"]|setAttribute\(\s*['\"]type['\"]\s*,\s*['\"]password['\"]", js_text)
    assert in_html or in_js, "the page has no password input for the API key"
    assert not re.search(r"localStorage|sessionStorage|indexedDB|document\.cookie", js_text), (
        "the page script uses browser storage"
    )


def test_z5b_key_field_is_cleared_after_save() -> None:
    js_text = "\n".join(_strip_js_comments(p.read_text(encoding="utf-8")) for p in _js_files())
    assert re.search(r"\bsave_api_key\s*\(", js_text), "the page does not call save_api_key()"
    assert re.search(r"\.value\s*=\s*(?:\"\"|''|``)", js_text), "the page never clears an input value"


def test_z5c_confirm_step_is_in_the_page() -> None:
    js_text = "\n".join(_strip_js_comments(p.read_text(encoding="utf-8")) for p in _js_files())
    assert not re.search(r"\b(?:window|self|globalThis|top|parent)\s*\.\s*confirm\b", js_text), "window.confirm"
    assert not re.search(r"(?<![\w.$])(?<!function )confirm\s*\(", js_text), "a bare confirm() call"
    text = _page_text()
    for label in ("Send", "Cancel"):
        assert re.search(rf"\b{label}\b", text), f"the confirm step has no {label!r}"


def test_z5_screen_texts() -> None:
    text = _page_text()
    for label in ("Explain", "AI model settings", "A key is saved", "Key from the environment", "No key",
                  "Clear key", "Save", "Microsoft Learn"):
        assert label in text, f"the page has no {label!r}"
    # CR-16 (W8): the confirm panel says "no cost estimate" for no price.
    assert re.search(r"(?i)no cost estimate", text), "the confirm step has no 'no cost estimate'"


def test_z5_page_calls_the_new_methods() -> None:
    js_text = "\n".join(_strip_js_comments(p.read_text(encoding="utf-8")) for p in _js_files())
    used = set(re.findall(r"\bapi\s*\.\s*([A-Za-z_]\w*)\s*\(", js_text))
    used |= set(re.findall(r"""\bapi\s*\[\s*['"`]([A-Za-z_]\w*)['"`]\s*\]""", js_text))
    missing = sorted(CR13_METHODS - used)
    assert not missing, f"the page does not call {missing}"
    assert used <= API_METHODS, f"the page calls methods that are not in the API: {sorted(used - API_METHODS)}"


def test_z5d_fake_api_has_the_seven_methods_and_keys() -> None:
    text = _FAKE_JS.read_text(encoding="utf-8")
    missing = [m for m in sorted(CR13_METHODS) if not re.search(rf"\b{m}\s*:\s*function\b", text)]
    assert not missing, f"fake_api.js has no {missing}"
    for shape in (Z3A_SETTINGS, Z3E_PLAN, Z4D_AI):
        for key in shape:
            assert re.search(rf"\b{key}\s*:", text), f"fake_api.js has no key {key}"
    # CR-15 (I4): the AI result of the fake has no key actions.
    fake_ai = re.search(r"function fakeAi\(p\) \{(.*?)\n  \}", text, re.S)
    assert fake_ai and not re.search(r"\bactions\s*:", fake_ai.group(1)), "fake_api.js fakeAi() still gives actions"
    assert "If Compromised:" in fake_ai.group(1), "fake_api.js fakeAi() gives no insight text"
    for key in ("explained", "ai"):
        assert re.search(rf"\b{key}\s*:", text), f"fake_api.js has no key {key}"
    assert '"explaining"' in text, "fake_api.js has no explaining state"


def test_z5d_demo_gui_api_keys_match_the_fake(ex) -> None:
    """G3: the demo GuiApi gives the keys of the fake for the seven methods."""
    ex.use_env_endpoint()
    api = _demo_api(ex)
    _assert_shape(api.model_settings(), Z3A_SETTINGS, "model_settings()")
    _assert_shape(api.save_model_settings(REMOTE_URL, MODEL), Z3A_SETTINGS, "save_model_settings()")
    _assert_shape(api.save_api_key(STORE_KEY), Z3C_SAVE_KEY, "save_api_key()")
    _assert_shape(api.clear_api_key(), Z3D_CLEAR_KEY, "clear_api_key()")
    _assert_plan_shape(api.explain_plan(DEMO_OWNER), "explain_plan()")
    assert api.explain(DEMO_OWNER, True) == {"ok": True}
    assert _wait(api)["state"] == "done"
    detail = api.principal(DEMO_OWNER)
    assert set(detail) == {"ok", "principal", "assignments", "ai"}, sorted(detail)
    _assert_shape(detail["ai"], Z4D_AI, "principal() ai")
    for item in api.results()["principals"]:
        assert isinstance(item.get("explained"), bool), item
    url = next(a["source"] for a in detail["assignments"] if str(a.get("source")).startswith("https://learn."))
    assert api.open_source(url) == {"ok": True}


def test_z5e_learn_control_calls_open_source_and_page_rules_hold() -> None:
    js_text = "\n".join(_strip_js_comments(p.read_text(encoding="utf-8")) for p in _js_files())
    assert re.search(r"\bopen_source\s*\(", js_text), "the Learn control does not call open_source()"
    for pattern, label in (
        (r"\bwindow\s*\.\s*open\s*\(", "window.open"),
        (r"\.href\s*=(?!=)", "set href"),
        (r"\blocation(?:\s*\.\s*href)?\s*=(?!=)", "location set"),
        (r"\blocation\s*\.\s*(?:assign|replace)\s*\(", "location assign"),
    ):
        assert not re.search(pattern, js_text), f"the page script makes a link or a navigation: {label}"


# ===========================================================================
# Z6. PDF
# ===========================================================================


def test_z6a_pdf_section5_has_ai_line_and_model_lines(ex, monkeypatch) -> None:
    report = _demo_report(ex)
    cfg = llm_client.LLMConfig(base_url=LOCAL_URL, model=MODEL)
    out = engine.enrich_report(report, [DEMO_OWNER], cfg)
    assert out["enriched"] == [DEMO_OWNER], out
    # An older report entry: a summary with no ai_model.
    engine.save_enrichment(report, {DEMO_STACKER: ("Capability Summary:\n- Judge older text.", [])})
    texts, pdf = _pdf_texts(monkeypatch, report)
    assert pdf.read_bytes()[:5] == b"%PDF-"
    heads = [i for i, t in enumerate(texts) if t.startswith("Section 5")]
    assert heads, f"the PDF has no Section 5: {texts[-20:]}"
    head = heads[0]
    section = texts[head + 1:]
    assert PDF_SECTION_LINE in section, f"Section 5 has no line {PDF_SECTION_LINE!r}: {section[:6]}"
    names = [i for i, t in enumerate(section) if t in ("demo-owner", "demo-stacker")]
    assert names and section.index(PDF_SECTION_LINE) < min(names), "the AI line is not under the heading"
    model_lines = [t for t in section if t.startswith("Model:")]
    assert model_lines == [f"Model: {MODEL}"], f"Model lines in Section 5: {model_lines}"


# ===========================================================================
# Z7. README and Z8. Version and syntax
# ===========================================================================


def test_z7_readme_desktop_gui_section_covers_explain_and_model_setup() -> None:
    section = _readme_gui_section()
    checks = {
        "Explain": r"\bExplain\b",
        "the confirm step": r"(?i)\bconfirm",
        "model setup": r"(?i)AI model settings|model settings|model setup",
        "the OS secret store": r"(?i)keychain|secret store|credential (?:store|manager)",
        "LLM_API_KEY": r"\bLLM_API_KEY\b",
        "the CLI": r"\bCLI\b",
        "the MCP server": r"\bMCP\b",
        "the user settings file": r"llm\.json",
        "ARRI_LLM_CONFIG in the order": r"\bARRI_LLM_CONFIG\b",
    }
    missing = [label for label, pattern in checks.items() if not re.search(pattern, section)]
    assert not missing, f"the Desktop GUI section does not state: {missing}"
    sentences = re.split(r"(?<=[.!?])\s+", section)
    assert any(
        re.search(r"(?i)\bsen[dt]s?\b|\bgoes\b", s) and re.search(r"(?i)\bmodel\b", s)
        and re.search(r"(?i)\bdata\b|\bprincipal", s)
        for s in sentences
    ), "the Desktop GUI section does not say that Explain sends the principal's data to the model"


def test_z8_version_is_030() -> None:
    # CR-17 J14: the version is 0.3.0.
    data = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert data["project"]["version"] == "0.3.0"
    import arri

    assert arri.__version__ == "0.3.0"


def test_z8_python_311_syntax() -> None:
    files = ["keystore.py", "gui/api.py", "config_loader.py", "engine.py", "llm_client.py",
             "pdf_report.py", "ai_enrichment.py"]
    for name in files:
        path = _PKG / name
        assert path.is_file(), f"missing {path.relative_to(_ROOT)}"
        try:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 11))
        except SyntaxError as exc:
            pytest.fail(f"{name} is not Python 3.11 syntax: {exc}")
