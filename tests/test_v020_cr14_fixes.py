"""
Judge tests for the review fixes of v0.2.0 CR-14 (lead rulings K11 to K15,
"Review fixes" of the CR-14 contract).
- K11: sign_out() and a job cannot overlap. The job state "signing_out" is
  a busy state while signin.logout() runs. sign_in, start_scan, explain
  and list_subscriptions are refused with the busy text. progress()
  reports "signing_out". The reset and the clearing of K4c happen only
  when the state is still "signing_out". The page disables its buttons
  while Sign out runs.
- K12: list_models("ollama") never sends a key.
- K13: list_models has a total deadline of at most 15 s.
- K14: list_models drops a model id with a character of Unicode category
  Cc, Cf, Zl or Zp.
- K15: the user name of the sign-in can reach the page in status() and in
  the progress message "Signed in as <user name>.", also when it holds the
  typed domain. The typed tenant as its own value and the tenant ID do not.

The tests use the seams of tests/test_v020_cr14.py and
tests/test_v020_explain.py (the "ex" fixture, the loopback ModelServer,
OpenRecorder, FakeKeystore, FakeLogin, FakeLogout, the Node.js page
harness). They call no real model, no Azure and no real key store, and
they never run `arri login` or `arri logout`.

How the judge reads the rulings (assumptions where a ruling is silent):
- K11: sign_out() runs signin.logout() in the call (it returns when the
  logout ends). The judge calls it on a second thread and calls the other
  methods from the test thread. The "busy text" is the error text that
  start_scan() gives while a scan runs.
- K11: when K11's refusals hold, no public method can change the job state
  while "signing_out" holds. Thus the clause "only if the state is still
  signing_out" cannot be reached through the API. The tests check what the
  API can show: a job that runs before sign_out() is not reset, a refused
  call starts no job, and the state after the logout (return or raise) is
  idle.
- K11 page: "disables its buttons" means each visible button that starts a
  job (scan, sign-in, refresh-subs, explain) and the Sign out button. A
  user click on a disabled or hidden button does nothing.
- K13: the tests look for a numeric module constant with DEADLINE in its
  name in arri.llm_client and arri.gui.api. When one is there, the test
  sets it to 2 s, so the test is fast. The test then accepts a return in at
  most 15 s + 3 s (a value that the code binds at import does not change).
  The slow server sends 1 byte each 0.5 s, so no single read waits 10 s.
- K14: a model id with other Unicode letters (for example U+00E8) stays.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import threading
import time
from pathlib import Path

import pytest

from arri import analysis_api, llm_client, signin

_HERE = Path(__file__).resolve().parent

# Load the CR-14 judge module by its path, under an other name. Thus this
# file gets its fixtures and its fakes, and pytest does not collect its
# tests two times.
_CR14_NAME = "_arri_judge_v020_cr14_base"
if _CR14_NAME in sys.modules:
    cr14 = sys.modules[_CR14_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_CR14_NAME, _HERE / "test_v020_cr14.py")
    cr14 = importlib.util.module_from_spec(_spec)
    sys.modules[_CR14_NAME] = cr14
    _spec.loader.exec_module(cr14)

base = cr14.base
js = base.js

# The fixtures. pytest finds a fixture by its name in this module.
ex = cr14.ex
server = cr14.server

FakeStatus = base.FakeStatus
FakeRun = base.FakeRun
FakeLogin = cr14.FakeLogin
FakeLogout = cr14.FakeLogout
_assert_ok = base._assert_ok
_assert_error = base._assert_error
_assert_json_safe = base._assert_json_safe
_dump = base._dump
_sub_list = base._sub_list

TENANT = base.TENANT
SUB_A = base.SUB_A
P_A = base.P_A
MODEL = base.MODEL
LOCAL_URL = base.LOCAL_URL
STORE_KEY = base.STORE_KEY
ENV_KEY = base.ENV_KEY
TYPED_DOMAIN = cr14.TYPED_DOMAIN
USER_WITH_DOMAIN = f"judge-user@{TYPED_DOMAIN}"
JOB_TIMEOUT = 30.0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _state(api) -> dict:
    """progress() without the CR-13 state list (K11 adds signing_out)."""
    p = api.progress()
    _assert_json_safe(p)
    assert isinstance(p, dict) and isinstance(p.get("state"), str), p
    return p


def _until(api, predicate, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _state(api)
        if predicate(last):
            return last
        time.sleep(0.02)
    pytest.fail(f"progress() did not reach the expected value in {timeout} s; last: {last!r}")


def _end(api) -> dict:
    return _until(api, lambda p: p["state"] in ("done", "error", "idle"), JOB_TIMEOUT)


class BlockingLogout:
    """A fake signin.logout that waits for an event. It records each call."""

    def __init__(self, gate: threading.Event, status: FakeStatus | None = None, exc: BaseException | None = None):
        self.gate = gate
        self.status = status
        self.exc = exc
        self.calls = 0
        self.entered = threading.Event()

    def __call__(self, *args, **kwargs):
        self.calls += 1
        self.entered.set()
        self.gate.wait(15)
        if self.status is not None:
            self.status.signed_in = False
        if self.exc is not None:
            raise self.exc
        return True


class GatedRun(FakeRun):
    """A fake run_analysis that waits for an event."""

    def __init__(self, result: dict, gate: threading.Event):
        super().__init__(result)
        self.gate = gate

    def __call__(self, *args, **kwargs):
        self.gate.wait(15)
        return super().__call__(*args, **kwargs)


def _busy_text(ex, api, result) -> str:
    """The error text of start_scan() while a scan runs (the busy text)."""
    gate = ex.gate()
    ex.mp.setattr(analysis_api, "run_analysis", GatedRun(result, gate))
    _assert_ok(api.start_scan([SUB_A]), "start_scan()")
    _until(api, lambda p: p["state"] == "scanning")
    busy = api.start_scan([SUB_A])
    gate.set()
    assert _end(api)["state"] == "done"
    _assert_error(busy, "start_scan() while a scan runs")
    ex.mp.setattr(analysis_api, "run_analysis", FakeRun(result))
    return busy["error"]


def _start_sign_out(api) -> tuple[threading.Thread, dict]:
    holder: dict = {}

    def run():
        holder["result"] = api.sign_out()

    thread = threading.Thread(target=run, name="judge-sign-out", daemon=True)
    thread.start()
    return thread, holder


# ===========================================================================
# K11. Sign out and a job cannot overlap
# ===========================================================================


def test_k11_calls_are_refused_while_sign_out_runs(ex) -> None:
    ex.use_env_endpoint(LOCAL_URL, MODEL)
    api, status, result = cr14._signed_in_api(ex)
    busy = _busy_text(ex, api, result)
    _sub_list(api.list_subscriptions())
    _assert_ok(api.explain_plan(P_A), "explain_plan()")
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    runs = FakeRun(result)
    ex.mp.setattr(analysis_api, "run_analysis", runs)
    resolves = []
    real_resolve = analysis_api._resolve_target_subscriptions

    def counting(*args, **kwargs):
        resolves.append(1)
        return real_resolve(*args, **kwargs)

    ex.mp.setattr(analysis_api, "_resolve_target_subscriptions", counting)
    gate = ex.gate()
    logout = BlockingLogout(gate, status)
    ex.mp.setattr(signin, "logout", logout)
    model_calls = len(ex.model.calls)

    thread, holder = _start_sign_out(api)
    assert logout.entered.wait(10), "judge: sign_out() did not call signin.logout"
    during = _state(api)
    outs = {
        "start_scan": api.start_scan([SUB_A]),
        "explain": api.explain(P_A, True),
        "sign_in": api.sign_in(),
        "list_subscriptions": api.list_subscriptions(),
    }
    still = _state(api)
    gate.set()
    thread.join(15)
    assert not thread.is_alive(), "sign_out() did not return after the logout ended"

    assert during["state"] == "signing_out", f"K11: progress() while sign_out runs: {during!r}"
    assert still["state"] == "signing_out", f"K11: a refused call changed the state: {still!r}"
    for name, out in outs.items():
        _assert_error(out, f"{name}() while sign_out runs")
        assert out["error"] == busy, f"K11: {name}() gave {out['error']!r}, not the busy text {busy!r}"
    assert login.calls == [], "K11: sign_in() called signin.login while sign_out ran"
    assert runs.calls == 0, "K11: start_scan() ran a scan while sign_out ran"
    assert len(ex.model.calls) == model_calls, "K11: explain() called the model while sign_out ran"
    assert resolves == [], "K11: list_subscriptions() read the subscriptions while sign_out ran"
    assert holder.get("result") == {"ok": True, "signed_in": False}, f"sign_out(): {holder.get('result')!r}"
    after = _state(api)
    assert after["state"] == "idle", f"K11/K4c: the state after sign_out() is {after!r}"
    _assert_error(api.results(), "results() after sign_out()")


def test_k11_second_sign_out_is_refused_while_one_runs(ex) -> None:
    api, status, result = cr14._signed_in_api(ex)
    busy = _busy_text(ex, api, result)
    gate = ex.gate()
    logout = BlockingLogout(gate, status)
    ex.mp.setattr(signin, "logout", logout)
    thread, holder = _start_sign_out(api)
    assert logout.entered.wait(10)
    other, held = _start_sign_out(api)
    other.join(3)
    returned = not other.is_alive()
    gate.set()
    thread.join(15)
    other.join(15)
    assert returned, "K11: a second sign_out() did not return at once: it waited for the running logout"
    second = held.get("result")
    _assert_error(second, "a second sign_out() while one runs")
    assert second["error"] == busy, f"K11: the second sign_out() gave {second['error']!r}"
    assert logout.calls == 1, f"K11: signin.logout was called {logout.calls} times"


def test_k11_logout_error_still_ends_in_idle_and_clears(ex) -> None:
    api, status, result = cr14._signed_in_api(ex)
    busy = _busy_text(ex, api, result)
    gate = ex.gate()
    exc = signin.SignInError(f"judge logout failed for {TENANT}")
    logout = BlockingLogout(gate, None, exc)
    ex.mp.setattr(signin, "logout", logout)
    thread, holder = _start_sign_out(api)
    assert logout.entered.wait(10)
    assert _state(api)["state"] == "signing_out", "K11: progress() does not report signing_out"
    gate.set()
    thread.join(15)
    out = holder.get("result")
    _assert_error(out, "sign_out() with a SignInError")
    assert TENANT not in out["error"].lower(), f"K4d/G5: {out['error']!r}"
    assert _state(api)["state"] == "idle", "K11: the state stays busy after the logout raised"
    _assert_error(api.results(), "K4d: results() after a failed sign_out()")
    listed = api.list_subscriptions()
    assert not (listed.get("ok") is False and listed.get("error") == busy), "K11: list_subscriptions() is still refused as busy"


def test_k11_a_job_that_runs_before_sign_out_is_not_reset(ex) -> None:
    api, status, result = cr14._signed_in_api(ex)
    gate = ex.gate()
    ex.mp.setattr(analysis_api, "run_analysis", GatedRun(result, gate))
    logout = FakeLogout(status)
    ex.mp.setattr(signin, "logout", logout)
    _assert_ok(api.start_scan([SUB_A]), "start_scan()")
    _until(api, lambda p: p["state"] == "scanning")
    _assert_error(api.sign_out(), "sign_out() while a scan runs")
    assert _state(api)["state"] == "scanning", "K11: sign_out() changed the state of the running scan"
    gate.set()
    end = _end(api)
    assert end["state"] == "done", f"K11: the scan was reset: {end!r}"
    _assert_ok(api.results(), "results() of the scan that ran before sign_out()")
    assert logout.calls == 0


def test_k11_page_disables_its_buttons_while_sign_out_runs(tmp_path) -> None:
    out = cr14._run_page(
        tmp_path,
        {
            "hold": ["sign_out"],
            "steps": [
                {"do": "click", "id": "scan"},
                {"do": "click_text", "text": "Sign out"},
                {"do": "wait", "ms": 400},
                {"do": "snap", "label": "during"},
                {"do": "user_click", "id": "Sign out"},
                {"do": "user_click", "id": "scan"},
                {"do": "user_click", "id": "sign-in"},
                {"do": "user_click", "id": "refresh-subs"},
                {"do": "user_click", "id": "explain"},
                {"do": "snap", "label": "clicked"},
                {"do": "release", "name": "sign_out"},
                {"do": "wait", "ms": 200},
                {"do": "snap", "label": "after"},
            ],
        },
    )
    cr14._need(out, "Sign out")
    calls = lambda name: [c for c in out["calls"] if c["name"] == name]  # noqa: E731
    assert len(calls("sign_out")) == 1, f"K11: a second click started a second sign_out: {calls('sign_out')!r}"
    assert len(calls("start_scan")) == 1, "K11: Scan worked while Sign out ran"
    assert calls("sign_in") == [], "K11: Sign in worked while Sign out ran"
    jobs = {"scan", "sign-in", "refresh-subs", "explain"}
    enabled = [
        b for b in out["snaps"]["during"]["buttons"]
        if not b["disabled"] and (b["id"] in jobs or b["text"] == "Sign out")
    ]
    assert not enabled, f"K11: buttons stay enabled while Sign out runs: {enabled!r}"


# ===========================================================================
# K12. list_models("ollama") never sends a key
# ===========================================================================


@pytest.mark.parametrize("env_key, entry", [
    (True, None),
    (False, (STORE_KEY, "http://localhost:11434")),
    (True, (STORE_KEY, "http://localhost:11434")),
    (False, (STORE_KEY, None)),
])
def test_k12_ollama_list_never_sends_a_key(ex, env_key, entry) -> None:
    rec = cr14.record_open(ex, real=False)
    cr14.use_fake_keystore(ex, entry)
    if env_key:
        ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    result = ex.api().list_models("ollama")
    _assert_ok(result, "list_models('ollama')")
    assert len(rec.calls) == 1, rec.calls
    auth = rec.calls[0]["headers"].get("authorization")
    assert auth is None, f"K12: list_models('ollama') sent Authorization {auth!r}"
    assert STORE_KEY not in _dump(rec.calls) and ENV_KEY not in _dump(rec.calls), "K12: a key went into the request"


def test_k12_saved_list_keeps_the_k3_rules(ex, server) -> None:
    ex.use_env_endpoint(server.url, MODEL)
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    _assert_ok(ex.api().list_models("saved"), "list_models('saved')")
    assert server.requests[0]["headers"].get("authorization") == f"Bearer {ENV_KEY}", "K12/K3g: 'saved' lost the key"


# ===========================================================================
# K13. list_models has a total deadline
# ===========================================================================


def _deadline_constants() -> list[tuple[object, str, float]]:
    found = []
    modules = [llm_client, importlib.import_module("arri.gui.api")]
    for module in modules:
        for name, value in vars(module).items():
            if re.search(r"DEADLINE", name, re.I) and isinstance(value, (int, float)) and not isinstance(value, bool):
                found.append((module, name, float(value)))
    return found


class SlowServer(cr14.ModelServer):
    """A loopback server that sends the reply 1 byte each 0.5 s for at most 22 s."""

    def __init__(self, ex, part: str):
        super().__init__(ex)
        self.part = part
        self.sent_until = None
        srv = self
        body = json.dumps({"data": [{"id": "judge-slow"}]}).encode()

        def slow_get(handler):
            srv.requests.append({"method": "GET", "path": handler.path, "headers": {}, "body_len": 0})
            start = time.monotonic()
            # The body begins with white space: it is long, and it is valid JSON.
            payload = b" " * 44 + body
            head = (
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
            ).encode()
            first, rest = (head, payload) if part == "body" else (b"", head + payload)
            try:
                if first:
                    handler.wfile.write(first)
                    handler.wfile.flush()
                for i in range(len(rest)):
                    if time.monotonic() - start > 22:
                        break
                    handler.wfile.write(rest[i : i + 1])
                    handler.wfile.flush()
                    time.sleep(0.5)
            except OSError:
                pass
            srv.sent_until = time.monotonic() - start
            handler.close_connection = True

        self.httpd.RequestHandlerClass.do_GET = slow_get


@pytest.mark.parametrize("part", ["body", "headers"])
def test_k13_slow_reply_past_the_deadline_is_an_error(ex, part) -> None:
    srv = SlowServer(ex, part)
    cr14.allow_ports(ex, srv.port)
    consts = _deadline_constants()
    for module, name, value in consts:
        assert value <= 15, f"K13: {module.__name__}.{name} = {value} is more than 15 s"
        ex.mp.setattr(module, name, 2.0)
    try:
        ex.use_env_endpoint(srv.url, MODEL)
        api = ex.api()
        holder: dict = {}

        def run():
            holder["result"] = api.list_models("saved")

        start = time.monotonic()
        worker = threading.Thread(target=run, name="judge-list-models", daemon=True)
        worker.start()
        worker.join(20)
        elapsed = time.monotonic() - start
        assert not worker.is_alive(), f"K13: list_models() did not return in 20 s ({part} is slow)"
        result = holder.get("result")
        _assert_error(result, f"list_models() with a slow {part}")
        assert elapsed <= 18.0, f"K13: list_models() returned after {elapsed:.1f} s, more than the 15 s deadline"
    finally:
        srv.stop()


# ===========================================================================
# K14. Unicode format and separator characters in a model id
# ===========================================================================


def test_k14_ids_with_cc_cf_zl_zp_characters_are_dropped(ex, server) -> None:
    bad = [
        "judge‮model",  # Cf: right-to-left override
        "judge​model",  # Cf: zero width space
        "judge­model",  # Cf: soft hyphen
        "judge﻿model",  # Cf: byte order mark
        "judge⁦model",  # Cf: left-to-right isolate
        "judge model",  # Zl: line separator
        "judge model",  # Zp: paragraph separator
        "judge\u0085model",  # Cc: next line
        "judge\u009bmodel",  # Cc: control sequence introducer
    ]
    good = ["judge-a", "judge-modèle", "judge-b:7b"]
    server.models_body = json.dumps({"data": [{"id": i} for i in bad + good]}).encode()
    ex.use_env_endpoint(server.url, MODEL)
    result = ex.api().list_models("saved")
    _assert_ok(result, "list_models()")
    assert result["models"] == sorted(good), f"K14: models {[ascii(m) for m in result['models']]}"


# ===========================================================================
# K15. The user name may reach the page; the typed tenant does not
# ===========================================================================


class StatusWithUser:
    """A fake signin.status with a given user name."""

    def __init__(self, username: str):
        self.username = username
        self.signed_in = False

    def __call__(self):
        if not self.signed_in:
            return {"signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None}
        return {"signed_in": True, "username": self.username, "tenant_id": TENANT, "signed_in_at": "2026-12-15T10:00:00+00:00"}


class LoginWithUser(FakeLogin):
    def __init__(self, status: StatusWithUser):
        super().__init__()
        self.status = status

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        self.status.signed_in = True
        return self.status()


@pytest.mark.parametrize("typed", [TYPED_DOMAIN, None])
def test_k15_user_name_with_the_typed_domain_reaches_the_page(ex, typed) -> None:
    status = StatusWithUser(USER_WITH_DOMAIN)
    ex.use_status(status)
    ex.mp.setattr(signin, "login", LoginWithUser(status))
    api = ex.api()
    _assert_ok(api.sign_in(typed) if typed else api.sign_in(), "sign_in()")
    end = _end(api)
    assert end["state"] == "done", end
    assert end.get("message") == f"Signed in as {USER_WITH_DOMAIN}.", f"K15: the progress message is {end.get('message')!r}"
    st = api.status()
    _assert_ok(st, "status()")
    assert st.get("username") == USER_WITH_DOMAIN, f"K15: status() user name is {st.get('username')!r}"
    values = [end, st, api.progress()]
    strings = [v for v in base._walk(values) if isinstance(v, str)]
    assert TYPED_DOMAIN not in strings, "K15: the typed tenant reaches the page as its own value"
    assert TENANT not in _dump(values).lower(), "K15/G5: the tenant ID reaches the page"


def test_k15_message_names_the_user_when_known(ex) -> None:
    status = StatusWithUser("judge-user@example.test")
    ex.use_status(status)
    ex.mp.setattr(signin, "login", LoginWithUser(status))
    api = ex.api()
    _assert_ok(api.sign_in(TYPED_DOMAIN), "sign_in(tenant)")
    end = _end(api)
    assert end.get("message") == "Signed in as judge-user@example.test.", f"K15: {end.get('message')!r}"


def test_k15_typed_tenant_in_an_error_is_still_removed(ex) -> None:
    ex.mp.setattr(
        signin, "login",
        FakeLogin(exc_for=lambda a, k: signin.SignInError(f"judge: tenant {TYPED_DOMAIN} refused the sign-in")),
    )
    api = ex.api()
    _assert_ok(api.sign_in(TYPED_DOMAIN), "sign_in(tenant)")
    end = _end(api)
    assert end["state"] == "error", end
    assert TYPED_DOMAIN not in _dump(end), f"K5c/K15: the error holds the typed tenant: {end!r}"
