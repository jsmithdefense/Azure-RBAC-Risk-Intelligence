"""
Judge tests for v0.2.0 change request CR-14 (rulings K1 to K10): the
provider picker, the stored key bound to its endpoint, Sign out, the tenant
field for sign-in, the GUI error texts, the silent scan output, the
settings screen text, the README, and the bridge.

The tests use the seams of tests/test_v020_explain.py: the "ex" fixture
(judge_support.Isolation with the network guard, ARRI_STATE_DIR in a
temporary folder, FakePersistence on keystore._persistence, guards on the
real key stores, a fake model, a fake browser). They call no real model,
no real provider, no Azure and no real key store. They never run
`arri login`, `arri logout` or `az`. They never read the real LLM_API_KEY:
Isolation removes the LLM variables by name, and the tests set only fake
values.

These are the new seams of this file:
- ModelServer: an http.server on 127.0.0.1 with port 0. It answers
  GET /v1/models and POST /v1/chat/completions, and it records each
  request (method, path, headers). The test then allows the loopback port
  in the guard check (allow_ports).
- OpenRecorder: a wrapper of llm_client._open_no_redirect that records
  each request and its timeout. For the "ollama" provider (the preset
  http://localhost:11434/v1, which the guard blocks) a fake opener gives
  a fixed reply and sends nothing.
- FakeKeystore: the K3i interface at the function level
  (save_api_key(key, origin), load_api_key_entry(), load_api_key(),
  delete_api_key()). Other tests use the real keystore module with the
  FakePersistence of the fixture.
- FakeLogin and FakeLogout: fakes of signin.login and signin.logout.
- The page tests run app.js in Node.js with tests/gui/cr14_page_harness.js
  (a fake DOM built from index.html, and a fake window.pywebview.api). They
  skip when Node.js is not installed.

How the judge reads the contract (assumptions where a ruling is silent):
- K1c: the effective base_url is compared with the preset base_url as text,
  after the trailing slash is removed. Thus http://127.0.0.1:11434/v1 gives
  "custom" (the host is not the same text as localhost).
- K1d: "read-only" accepts the readOnly property or the disabled property.
  With no endpoint set, the test does not require a preselected entry.
- K2a: the test does not check other spellings of the ids ("OLLAMA").
- K2d: the "provider" value of a "saved" call can be "saved" or the K1c id
  of the saved endpoint. The sort test uses lower-case ids only, so the
  order does not depend on case rules.
- K2e: the URL with a password, a user name and a query comes from
  LLM_BASE_URL (save_model_settings may refuse such a URL).
- K3f: when sends_key is false, key_endpoint can be absent or null. For a
  key from LLM_API_KEY, key_endpoint is the origin of the endpoint (the
  key goes there).
- K3i: endpoint_origin keeps the brackets of an IPv6 host
  (http://[::1]:8000), as an origin text does.
- K4d: the GUI knows the tenant ID before the logout (it read a status).
- K4e: one click on Sign out signs out (no confirm step).
- K5a: a typed tenant with white space before or after it is not tested.
  The tests do not check Unicode letters or the length of one label.
- K5d: "never fills it" allows the script to clear the field (set "").
- K8a: "Not set" shows at least two times on the settings screen with no
  endpoint and no model (one state line for each field).
"""

from __future__ import annotations

import http.server
import importlib.util
import inspect
import json
import logging
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from arri import analysis_api, config_loader, engine, llm_client, signin

_ROOT = Path(__file__).resolve().parent.parent
_WEB = _ROOT / "src" / "arri" / "gui" / "web"
_APP_JS = _WEB / "app.js"
_INDEX_HTML = _WEB / "index.html"
_HARNESS = _ROOT / "tests" / "gui" / "cr14_page_harness.js"
_PACKAGED_LLM = _ROOT / "src" / "arri" / "config" / "llm.json"

# Load the CR-13 judge module by its path, under the name that
# tests/test_v020_explain_fixes.py also uses. Thus the two files share one
# copy, and pytest does not collect its tests two times.
_BASE_PATH = Path(__file__).resolve().parent / "test_v020_explain.py"
_BASE_NAME = "_arri_judge_v020_explain_base"
if _BASE_NAME in sys.modules:
    base = sys.modules[_BASE_NAME]
else:
    _base_spec = importlib.util.spec_from_file_location(_BASE_NAME, _BASE_PATH)
    base = importlib.util.module_from_spec(_base_spec)
    sys.modules[_BASE_NAME] = base
    _base_spec.loader.exec_module(base)

# The fixture of the CR-13 judge. pytest finds a fixture by its name.
ex = base.ex

js = base.js
FakeStatus = base.FakeStatus
FakeRun = base.FakeRun
_Forbidden = base._Forbidden
_assert_error = base._assert_error
_assert_ok = base._assert_ok
_assert_json_safe = base._assert_json_safe
_dump = base._dump
_scan_demo = base._scan_demo
_sub_list = base._sub_list
_wait = base._wait
_wait_for = base._wait_for
_progress = base._progress
_exposed_functions = base._exposed_functions
_readme_gui_section = base._readme_gui_section
_strip_js_comments = base._strip_js_comments

TENANT = base.TENANT
SUB_A = base.SUB_A
SUB_B = base.SUB_B
P_A = base.P_A
DEMO_OWNER = base.DEMO_OWNER
STORE_KEY = base.STORE_KEY
ENV_KEY = base.ENV_KEY
LOCAL_URL = base.LOCAL_URL
OTHER_LOCAL_URL = base.OTHER_LOCAL_URL
REMOTE_URL = base.REMOTE_URL
MODEL = base.MODEL
Z3A_SETTINGS = base.Z3A_SETTINGS
Z3E_PLAN = base.Z3E_PLAN
CR13_15 = set(base.CR12_METHODS) | set(base.CR13_METHODS)

# The real functions, before a fixture replaces them.
_REAL_OPEN = llm_client._open_no_redirect
_REAL_POST_CHAT = llm_client._post_chat
_REAL_COMPLETE = llm_client.complete_json_with_usage

CR14_METHODS = CR13_15 | {"list_models", "sign_out"}
LOCAL_ORIGIN = "http://127.0.0.1:11434"
OTHER_ORIGIN = "http://127.0.0.1:11435"
REMOTE_ORIGIN = "https://judge-model.example.test"
TYPED_DOMAIN = "judge-tenant.example.test"
TYPED_GUID = "00000000-0000-0000-0000-000000000077"
MARK = "judgetypedtenant"
DEMO_SUBS = ("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002")
OUT_OF_SCOPE = ("judgepw", "judgeuser", "judgeqvalue")

PROVIDERS_SHAPE = {"id", "name", "base_url", "needs_api_key"}
CR14_SETTINGS_EXTRA = {"providers": list, "provider": (str, type(None)), "key_endpoint": (str, type(None)), "key_matches": bool}
CR14_SETTINGS = dict(Z3A_SETTINGS, **CR14_SETTINGS_EXTRA)
_FAKE_JS = _ROOT / "tests" / "gui" / "fake_api.js"
LIST_MODELS_OK = {"ok", "models", "provider"}


def _preset(name: str) -> dict:
    return json.loads(_PACKAGED_LLM.read_text(encoding="utf-8"))["presets"][name]


OLLAMA_URL = _preset("ollama")["base_url"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def allow_ports(ex, *ports: int) -> None:
    """
    Let the guard check accept loopback connections to these ports only.

    The fixture checks the guard log after the test. It flags each loopback
    event when no fake model port is set. Thus set one, and replace the
    port test of judge_support with a test for the set of ports.
    """
    allowed = {int(p) for p in ports}
    ex.iso.fake = SimpleNamespace(port=min(allowed))

    def bad(events, port=None):
        found = [e for e in events if e["kind"] in ("connect", "getaddrinfo", "credential")]
        for e in events:
            if e["kind"] == "loopback" and not any(f", {p})" in e["detail"] or f", {p}," in e["detail"] for p in allowed):
                found.append(e)
        return found

    ex.mp.setattr(js, "bad_network_events", bad)


class ModelServer:
    """A loopback OpenAI-compatible server. It records each request."""

    def __init__(self, ex, models=None):
        self.requests: list[dict] = []
        self.models_status = 200
        self.models_body: bytes = json.dumps({"object": "list", "data": [{"id": m} for m in (models or ["judge-a"])]}).encode()
        self.models_headers: dict = {"Content-Type": "application/json"}
        self.chat_auth: list = []
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # Write nothing to stderr.
                return

            def _record(self, body_len: int):
                server.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body_len": body_len,
                    }
                )

            def _send(self, status: int, body: bytes, headers: dict):
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._record(int(self.headers.get("Content-Length") or 0))
                self._send(server.models_status, server.models_body, server.models_headers)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                self._record(length)
                try:
                    body = json.loads(raw)
                    user = [m for m in body["messages"] if m.get("role") == "user"][-1]["content"]
                    reply = js.model_reply(json.loads(user))
                    out = {
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps(reply)}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 11, "completion_tokens": 22},
                    }
                    self._send(200, json.dumps(out).encode(), {"Content-Type": "application/json"})
                except Exception as exc:  # noqa: BLE001
                    self._send(500, f"judge server: {exc}".encode(), {"Content-Type": "text/plain"})

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, name="judge-model-server", daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server(ex):
    srv = ModelServer(ex)
    allow_ports(ex, srv.port)
    try:
        yield srv
    finally:
        srv.stop()


class OpenRecorder:
    """
    A replacement of llm_client._open_no_redirect. It records each request.
    With real=True it then calls the real function. Else it gives a fixed
    reply and sends nothing.
    """

    def __init__(self, real: bool, body: bytes | None = None):
        self.real = real
        self.body = body if body is not None else json.dumps({"data": [{"id": "judge-ollama-model"}]}).encode()
        self.calls: list[dict] = []

    def __call__(self, request, timeout=None, local=None, *args, **kwargs):
        if timeout is None:
            timeout = kwargs.get("timeout")
        self.calls.append(
            {
                "url": request.full_url,
                "method": request.get_method(),
                "headers": {k.lower(): v for k, v in request.header_items()},
                "data": request.data,
                "timeout": timeout,
            }
        )
        if self.real:
            return _REAL_OPEN(request, timeout, local, *args, **kwargs)
        return _FakeResponse(self.body)


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body
        self._pos = 0
        self.status = 200
        self.code = 200
        self.headers = {"Content-Type": "application/json"}

    def read(self, n=-1):
        if n is None or n < 0:
            n = len(self._body) - self._pos
        chunk = self._body[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk

    def getcode(self):
        return 200

    def close(self):
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def record_open(ex, real: bool = True, body: bytes | None = None) -> OpenRecorder:
    rec = OpenRecorder(real, body)
    ex.mp.setattr(llm_client, "_open_no_redirect", rec)
    return rec


class FakeKeystore:
    """The K3i interface of arri.keystore at the function level."""

    def __init__(self, entry=None):
        self.entry = entry
        self.saves: list[tuple] = []
        self.deletes = 0

    def save_api_key(self, key, origin):
        self.saves.append((key, origin))
        self.entry = (key, origin)

    def load_api_key_entry(self):
        return self.entry

    def load_api_key(self):
        return self.entry[0] if self.entry else None

    def delete_api_key(self):
        self.deletes += 1
        self.entry = None


def use_fake_keystore(ex, entry=None) -> FakeKeystore:
    fake = FakeKeystore(entry)
    ks = ex.keystore()
    for name in ("save_api_key", "load_api_key_entry", "load_api_key", "delete_api_key"):
        ex.mp.setattr(ks, name, getattr(fake, name), raising=False)
    return fake


class FakeLogin:
    """A fake signin.login. It records each call."""

    def __init__(self, exc_for=None, gate: threading.Event | None = None):
        self.calls: list[tuple] = []
        self.exc_for = exc_for
        self.gate = gate

    def __call__(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.gate is not None:
            self.gate.wait(10)
        if self.exc_for is not None:
            raise self.exc_for(args, kwargs)
        return {
            "signed_in": True,
            "username": "judge-user@example.test",
            "tenant_id": TENANT,
            "signed_in_at": "2026-12-15T10:00:00+00:00",
        }

    @staticmethod
    def tenant(call) -> object:
        args, kwargs = call
        if args:
            return args[0]
        return kwargs.get("tenant_id", kwargs.get("tenant"))


class FakeLogout:
    """A fake signin.logout. It sets the fake status to signed out."""

    def __init__(self, status: FakeStatus | None = None, exc: BaseException | None = None):
        self.calls = 0
        self.status = status
        self.exc = exc

    def __call__(self, *args, **kwargs):
        self.calls += 1
        if self.status is not None:
            self.status.signed_in = False
        if self.exc is not None:
            raise self.exc
        return True


def _closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _signed_in_api(ex, save_dialog=None, run=None):
    """A signed-in (fake) GuiApi after a scan of the judge data (as base._judge_api)."""
    status = FakeStatus(signed_in=True)
    ex.use_status(status)
    ex.use_subs(base.FAKE_SUBS)
    ex.reports.mkdir(parents=True, exist_ok=True)
    report = ex.reports / "rbac_risk_20261215_000014.json"
    result = base._judge_result(report, False)
    report.write_text(json.dumps(base._report_json(result), indent=2), encoding="utf-8")
    ex.mp.setattr(analysis_api, "run_analysis", run or FakeRun(result))
    kwargs = {"save_dialog": save_dialog} if save_dialog else {}
    api = ex.api(**kwargs)
    _assert_ok(api.status(), "status()")
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A, SUB_B]), "start_scan()")
    end = _wait(api)
    assert end["state"] == "done", end
    return api, status, result


def _rescan(api, ex, status: FakeStatus) -> None:
    status.signed_in = True
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A]), "start_scan() after the new sign-in")
    assert _wait(api)["state"] == "done"


def _no_secret(text: str, *secrets: str) -> None:
    for secret in secrets:
        assert secret not in text, f"the text holds {secret!r}: {text!r}"


def _sign_in_params(GuiApi) -> list:
    return list(inspect.signature(GuiApi.sign_in).parameters.values())[1:]


# ===========================================================================
# K1. Provider picker (API)
# ===========================================================================


def test_k1c_providers_are_ollama_then_custom(ex) -> None:
    api = ex.api()
    value = api.model_settings()
    _assert_ok(value, "model_settings()")
    preset = _preset("ollama")
    assert value.get("providers") == [
        {"id": "ollama", "name": "Ollama (local)", "base_url": preset["base_url"], "needs_api_key": preset["needs_api_key"]},
        {"id": "custom", "name": "Custom endpoint", "base_url": None, "needs_api_key": None},
    ], f"K1c: providers is not the Ollama preset then Custom endpoint: {value.get('providers')!r}"


@pytest.mark.parametrize(
    "how, url, expected",
    [
        ("file", OLLAMA_URL, "ollama"),
        ("env", OLLAMA_URL + "/", "ollama"),
        ("file", LOCAL_URL, "custom"),
        ("file", REMOTE_URL, "custom"),
        ("none", None, None),
    ],
)
def test_k1c_provider_is_worked_out_from_the_effective_base_url(ex, how, url, expected) -> None:
    api = ex.api()
    if how == "file":
        _assert_ok(api.save_model_settings(url, MODEL), "save_model_settings()")
    elif how == "env":
        ex.use_env_endpoint(url, MODEL)
    value = api.model_settings()
    _assert_ok(value, "model_settings()")
    assert "provider" in value, f"K1c: model_settings() has no provider: {sorted(value)}"
    assert value["provider"] == expected, f"K1c: provider for {url!r} is {value['provider']!r}, expected {expected!r}"


def test_k1c_model_settings_has_the_cr14_keys(ex) -> None:
    """K1c/K3d: the model_settings() keys are the CR-13 keys plus providers, provider, key_endpoint, key_matches."""
    api = ex.api()
    base._assert_shape(api.model_settings(), CR14_SETTINGS, "model_settings()")
    base._assert_shape(api.save_model_settings(LOCAL_URL, MODEL), CR14_SETTINGS, "save_model_settings()")
    for item in api.model_settings()["providers"]:
        assert set(item) == PROVIDERS_SHAPE, f"K1c: a provider entry has the keys {sorted(item)}"


def test_k1e_user_file_keeps_only_base_url_and_model(ex) -> None:
    api = ex.api()
    _assert_ok(api.save_model_settings(OLLAMA_URL, MODEL), "save_model_settings()")
    data = json.loads(ex.user_file.read_text(encoding="utf-8"))
    assert set(data) == {"base_url", "model"}, f"K1e: the user settings file has the keys {sorted(data)}"
    assert api.model_settings().get("provider") == "ollama", "K1e: the provider is not worked out from base_url"


def test_k1f_anthropic_note_says_the_request_does_not_work_yet() -> None:
    raw = json.loads(_PACKAGED_LLM.read_text(encoding="utf-8"))
    note = str(raw["presets"]["anthropic"].get("note", ""))
    for word in ("response_format", "json_object", "temperature"):
        assert word in note, f"K1f: the anthropic preset note does not name {word}: {note!r}"
    assert re.search(r"not work|does not|doesn't|cannot|rejects", note, re.I), f"K1f: the note does not say it fails: {note!r}"
    comment = " ".join(raw.get("_presets_comment") or [])
    assert "does not read" in comment, "K1f: the presets block is no longer marked as an example the tool does not read"


def test_k1f_loader_still_ignores_the_presets_block(ex) -> None:
    defaults = config_loader.load_llm_defaults()
    assert "presets" not in defaults and not defaults.get("base_url"), (
        f"K1f: the loader reads the presets block or sets an endpoint: {sorted(defaults)}"
    )


# ===========================================================================
# K2. Live model list
# ===========================================================================


def test_k2a_ollama_uses_the_preset_url(ex) -> None:
    rec = record_open(ex, real=False)
    api = ex.api()
    result = api.list_models("ollama")
    _assert_ok(result, "list_models('ollama')")
    assert [c["url"] for c in rec.calls] == [OLLAMA_URL + "/models"], f"K2a/K2b: requests: {rec.calls!r}"
    assert result["models"] == ["judge-ollama-model"], result


def test_k2a_saved_uses_the_effective_base_url(ex, server) -> None:
    rec = record_open(ex, real=True)
    api = ex.api()
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    ex.use_env_endpoint(server.url, MODEL)
    result = api.list_models("saved")
    _assert_ok(result, "list_models('saved')")
    assert [c["url"] for c in rec.calls] == [server.url + "/models"], f"K2a: requests: {rec.calls!r}"
    assert [r["path"] for r in server.requests] == ["/v1/models"], server.requests


@pytest.mark.parametrize("provider_id", ["custom", "openai", "anthropic", "", None, 5, ["ollama"], LOCAL_URL, "http://127.0.0.1:1/v1"])
def test_k2a_other_ids_are_errors_with_no_request(ex, provider_id) -> None:
    rec = record_open(ex, real=False)
    ex.use_env_endpoint(LOCAL_URL, MODEL)
    result = ex.api().list_models(provider_id)
    _assert_json_safe(result)
    _assert_error(result, f"list_models({provider_id!r})")
    assert rec.calls == [], f"K2a: list_models({provider_id!r}) sent a request"


def test_k2a_saved_with_no_endpoint_is_an_error_with_no_request(ex) -> None:
    rec = record_open(ex, real=False)
    result = ex.api().list_models("saved")
    _assert_error(result, "list_models('saved') with no endpoint")
    assert rec.calls == [], "K2a: list_models('saved') with no endpoint sent a request"


def test_k2a_takes_no_url_parameter() -> None:
    GuiApi = base._gui_api_module().GuiApi
    method = getattr(GuiApi, "list_models", None)
    assert callable(method), "K2a: GuiApi has no list_models"
    params = list(inspect.signature(method).parameters.values())[1:]
    assert len(params) == 1, f"K2a: list_models takes {[p.name for p in params]}"
    assert not re.search(r"url|path|file|dir|code", params[0].name, re.I), f"K2a/K10b: list_models({params[0].name})"


def test_k2b_one_get_with_accept_json_and_a_short_timeout(ex, server) -> None:
    rec = record_open(ex, real=True)
    ex.use_env_endpoint(server.url, MODEL)
    _assert_ok(ex.api().list_models("saved"), "list_models('saved')")
    assert len(rec.calls) == 1, f"K2b: {len(rec.calls)} requests through _open_no_redirect"
    call = rec.calls[0]
    assert call["method"] == "GET" and not call["data"], f"K2b: the request is not a GET with no body: {call!r}"
    assert call["headers"].get("accept") == "application/json", f"K2b: Accept header: {call['headers']!r}"
    assert isinstance(call["timeout"], (int, float)) and 0 < call["timeout"] <= 10, f"K2b: timeout {call['timeout']!r}"
    assert len(server.requests) == 1 and server.requests[0]["method"] == "GET", server.requests
    assert server.requests[0]["headers"].get("accept") == "application/json", server.requests[0]


def test_k2b_redirect_is_an_error_and_is_not_followed(ex, server) -> None:
    server.models_status = 302
    server.models_headers = {"Location": f"{server.url}/judge-other", "Content-Type": "application/json"}
    ex.use_env_endpoint(server.url, MODEL)
    result = ex.api().list_models("saved")
    _assert_error(result, "list_models() with a redirect")
    assert len(server.requests) == 1, f"K2b: ARRI followed the redirect: {server.requests!r}"


def test_k2b_reply_over_1_mib_is_an_error(ex, server) -> None:
    pad = "x" * 150
    data = [{"id": f"m{i:05d}", "pad": pad} for i in range(8000)]
    server.models_body = json.dumps({"data": data}).encode()
    assert len(server.models_body) > 1024 * 1024
    ex.use_env_endpoint(server.url, MODEL)
    _assert_error(ex.api().list_models("saved"), "list_models() with a reply over 1 MiB")


def test_k2b_reply_just_under_1_mib_is_read(ex, server) -> None:
    body = json.dumps({"data": [{"id": "judge-a"}], "pad": ""}).encode()
    server.models_body = json.dumps({"data": [{"id": "judge-a"}], "pad": "y" * (1024 * 1024 - len(body) - 16)}).encode()
    assert len(server.models_body) < 1024 * 1024
    ex.use_env_endpoint(server.url, MODEL)
    result = ex.api().list_models("saved")
    _assert_ok(result, "list_models() with a reply under 1 MiB")
    assert result["models"] == ["judge-a"]


@pytest.mark.parametrize("case", ["no_key", "env_key", "bound_key", "other_origin", "plain_key"])
def test_k2c_authorization_only_under_k3(ex, server, case) -> None:
    ex.use_env_endpoint(server.url, MODEL)
    entry = {
        "no_key": None,
        "env_key": None,
        "bound_key": (STORE_KEY, server.origin),
        "other_origin": (STORE_KEY, OTHER_ORIGIN),
        "plain_key": (STORE_KEY, None),
    }[case]
    use_fake_keystore(ex, entry)
    if case == "env_key":
        ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    result = ex.api().list_models("saved")
    _assert_ok(result, f"list_models('saved') ({case})")
    assert len(server.requests) == 1, server.requests
    auth = server.requests[0]["headers"].get("authorization")
    expected = {"env_key": f"Bearer {ENV_KEY}", "bound_key": f"Bearer {STORE_KEY}"}.get(case)
    assert auth == expected, f"K2c/K3b: Authorization for {case} is {auth!r}, expected {expected!r}"
    _no_secret(_dump(result), STORE_KEY, ENV_KEY)


# K12 (review fix) changes this test: list_models("ollama") never sends a
# key, also a key bound to the origin of the preset.
@pytest.mark.parametrize("origin, sent", [("http://localhost:11434", False), (LOCAL_ORIGIN, False), (REMOTE_ORIGIN, False)])
def test_k2c_ollama_sends_no_stored_key(ex, origin, sent) -> None:
    rec = record_open(ex, real=False)
    use_fake_keystore(ex, (STORE_KEY, origin))
    _assert_ok(ex.api().list_models("ollama"), "list_models('ollama')")
    auth = rec.calls[0]["headers"].get("authorization")
    assert auth == (f"Bearer {STORE_KEY}" if sent else None), f"K2c/K3b: key bound to {origin}: Authorization {auth!r}"


def test_k2d_filter_dedupe_sort(ex, server) -> None:
    data = [
        {"id": "judge-b"},
        {"id": "judge-a"},
        {"id": "judge-a"},
        {"id": ""},
        {"id": "x" * 201},
        {"id": "y" * 200},
        {"id": "judge\nbad"},
        {"id": "judge\tbad"},
        {"id": "judge\x01bad"},
        {"id": 5},
        {"id": None},
        {"name": "judge-no-id"},
        "judge-string-item",
        7,
        {"id": "judge-c", "object": "model"},
    ]
    server.models_body = json.dumps({"object": "list", "data": data}).encode()
    ex.use_env_endpoint(server.url, MODEL)
    api = ex.api()
    result = api.list_models("saved")
    _assert_ok(result, "list_models()")
    assert set(result) == LIST_MODELS_OK, f"K2d: list_models() keys: {sorted(result)}"
    assert result["models"] == ["judge-a", "judge-b", "judge-c", "y" * 200], f"K2d: models {result['models']!r}"
    assert result["provider"] in ("saved", api.model_settings().get("provider")), f"K2d: provider {result['provider']!r}"


def test_k2d_at_most_500_models_after_the_sort(ex, server) -> None:
    ids = [f"m{i:03d}" for i in range(600)]
    random.Random(14).shuffle(ids)
    server.models_body = json.dumps({"data": [{"id": i} for i in ids]}).encode()
    ex.use_env_endpoint(server.url, MODEL)
    result = ex.api().list_models("saved")
    _assert_ok(result, "list_models()")
    assert result["models"] == [f"m{i:03d}" for i in range(500)], "K2d: not the first 500 ids after the sort"


def test_k2d_ollama_result_shape(ex) -> None:
    record_open(ex, real=False)
    result = ex.api().list_models("ollama")
    _assert_ok(result, "list_models('ollama')")
    assert set(result) == LIST_MODELS_OK and result["provider"] == "ollama", f"K2d: {result!r}"


@pytest.mark.parametrize(
    "status, body",
    [
        (200, b"judge: not json"),
        (200, b'{"models": []}'),
        (200, b'{"data": "judge"}'),
        (200, b'{"data": []}'),
        (200, b'{"data": [{"id": ""}, {"name": "x"}]}'),
        (200, b"[1, 2]"),
        (500, b'{"error": "judge server error"}'),
        (401, b'{"error": "judge refused"}'),
        (404, b"judge not found"),
    ],
)
def test_k2e_bad_replies_are_errors(ex, server, status, body) -> None:
    server.models_status = status
    server.models_body = body
    ex.use_env_endpoint(server.url, MODEL)
    result = ex.api().list_models("saved")
    _assert_json_safe(result)
    _assert_error(result, f"list_models() with HTTP {status} {body[:30]!r}")
    assert set(result) == {"ok", "error"}, f"K2e: error keys {sorted(result)}"


def test_k2e_no_reply_is_an_error(ex) -> None:
    port = _closed_port()
    allow_ports(ex, port)
    ex.use_env_endpoint(f"http://127.0.0.1:{port}/v1", MODEL)
    _assert_error(ex.api().list_models("saved"), "list_models() with no server")


def test_k2e_error_text_holds_no_key_password_user_or_query(ex, server) -> None:
    server.models_status = 500
    # The server body repeats the key, the password, the user name and the query.
    server.models_body = f"judge echo {ENV_KEY} judgepw judgeuser judgeqvalue".encode()
    ex.mp.setenv("LLM_BASE_URL", f"http://judgeuser:judgepw@127.0.0.1:{server.port}/v1?judgeq=judgeqvalue")
    ex.mp.setenv("LLM_MODEL", MODEL)
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    result = ex.api().list_models("saved")
    _assert_error(result, "list_models() with an echo server")
    _no_secret(_dump(result), ENV_KEY, *OUT_OF_SCOPE)


def test_k2e_connection_error_text_holds_no_password_or_query(ex) -> None:
    port = _closed_port()
    allow_ports(ex, port)
    ex.mp.setenv("LLM_BASE_URL", f"http://judgeuser:judgepw@127.0.0.1:{port}/v1?judgeq=judgeqvalue")
    ex.mp.setenv("LLM_MODEL", MODEL)
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    result = ex.api().list_models("saved")
    _assert_error(result, "list_models() with no server")
    _no_secret(_dump(result), ENV_KEY, *OUT_OF_SCOPE)


def test_k2g_allowed_while_a_scan_runs(ex, server) -> None:
    ex.use_env_endpoint(server.url, MODEL)
    gate = ex.gate()
    api, status, result = _signed_in_api(ex)

    class GatedRun(FakeRun):
        def __call__(self, *args, **kwargs):
            gate.wait(10)
            return super().__call__(*args, **kwargs)

    ex.mp.setattr(analysis_api, "run_analysis", GatedRun(result))
    _assert_ok(api.start_scan([SUB_A]), "start_scan()")
    _wait_for(api, lambda p: p["state"] == "scanning")
    models = api.list_models("saved")
    assert _progress(api)["state"] == "scanning"
    gate.set()
    _assert_ok(models, "K2g: list_models() while a scan runs")
    _wait(api)


def test_k2g_allowed_while_explain_runs_and_sends_no_rbac_data(ex, server) -> None:
    ex.use_env_endpoint(server.url, MODEL)
    api = ex.api(demo=True)
    _scan_demo(api)
    ex.model.gate = ex.gate()
    api.explain_plan(DEMO_OWNER)
    _assert_ok(api.explain(DEMO_OWNER, True), "explain()")
    _wait_for(api, lambda p: p["state"] == "explaining")
    models = api.list_models("saved")
    ex.model.gate.set()
    _assert_ok(models, "K2g: list_models() while Explain runs (demo mode)")
    _wait(api)
    assert [(r["method"], r["path"], r["body_len"]) for r in server.requests] == [("GET", "/v1/models", 0)], (
        f"K2g: list_models() sent data: {server.requests!r}"
    )


# ===========================================================================
# K3. The stored key is bound to its endpoint
# ===========================================================================


@pytest.mark.parametrize(
    "url, origin",
    [
        ("http://127.0.0.1:11434/v1", "http://127.0.0.1:11434"),
        ("HTTPS://Judge-Model.Example.Test:443/v1/", "https://judge-model.example.test"),
        ("http://judge-model.example.test:80/v1", "http://judge-model.example.test"),
        ("https://judge-model.example.test:80/v1", "https://judge-model.example.test:80"),
        ("https://judgeuser:judgepw@judge-model.example.test:8443/v1?judgeq=judgeqvalue#f", "https://judge-model.example.test:8443"),
        ("http://[::1]:8000/v1", "http://[::1]:8000"),
        ("http://localhost/v1", "http://localhost"),
        ("http://localhost:11434/v1", "http://localhost:11434"),
    ],
)
def test_k3i_endpoint_origin(url, origin) -> None:
    helper = getattr(llm_client, "endpoint_origin", None)
    assert callable(helper), "K3i: llm_client has no endpoint_origin(url)"
    assert helper(url) == origin, f"K3i: endpoint_origin({url!r}) = {helper(url)!r}, expected {origin!r}"


def test_k3i_keystore_interface(ex) -> None:
    ks = ex.keystore()
    for name in ("save_api_key", "load_api_key_entry", "load_api_key", "delete_api_key"):
        assert callable(getattr(ks, name, None)), f"K3i: arri.keystore has no {name}"
    assert [p for p in inspect.signature(ks.save_api_key).parameters][:2] == ["key", "origin"], (
        f"K3i: save_api_key parameters: {list(inspect.signature(ks.save_api_key).parameters)}"
    )
    assert not [p for p in inspect.signature(ks.load_api_key_entry).parameters.values() if p.default is inspect.Parameter.empty]


def test_k3i_keystore_round_trip_in_one_item(ex) -> None:
    ks = ex.keystore()
    ks.save_api_key(STORE_KEY, LOCAL_ORIGIN)
    assert ex.store.saves == 1, f"K3i: the key and origin went into {ex.store.saves} store writes"
    assert ks.load_api_key_entry() == (STORE_KEY, LOCAL_ORIGIN), f"K3i: entry {ks.load_api_key_entry()!r}"
    assert ks.load_api_key() == STORE_KEY, "K3i: load_api_key() does not give only the key"
    ks.delete_api_key()
    assert ks.load_api_key_entry() is None and ks.load_api_key() is None, "K3i/K3h: delete left a key or an origin"


def test_k3i_keystore_reads_a_cr13_plain_value(ex) -> None:
    ks = ex.keystore()
    ex.store.content = STORE_KEY
    assert ks.load_api_key_entry() == (STORE_KEY, None), f"K3i: CR-13 plain value gives {ks.load_api_key_entry()!r}"
    assert ks.load_api_key() == STORE_KEY


@pytest.mark.parametrize("content", [None, ""])
def test_k3i_keystore_nothing_saved_gives_none(ex, content) -> None:
    ks = ex.keystore()
    ex.store.content = content
    assert ks.load_api_key_entry() is None, f"K3i: content {content!r} gives {ks.load_api_key_entry()!r}"
    assert ks.load_api_key() is None


def test_k3a_save_binds_the_key_to_the_effective_origin(ex) -> None:
    fake = use_fake_keystore(ex)
    api = ex.api()
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    assert api.save_api_key(STORE_KEY) == {"ok": True, "has_key": True}
    assert fake.saves == [(STORE_KEY, LOCAL_ORIGIN)], f"K3a: saves {fake.saves!r}"


def test_k3a_origin_comes_from_the_environment_first(ex) -> None:
    fake = use_fake_keystore(ex)
    api = ex.api()
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    ex.mp.setenv("LLM_BASE_URL", "http://judgeuser:judgepw@127.0.0.1:11435/v1/judge-path")
    _assert_ok(api.save_api_key(STORE_KEY), "save_api_key()")
    assert fake.saves == [(STORE_KEY, OTHER_ORIGIN)], f"K3a: the origin is not the effective one, with no user info: {fake.saves!r}"


def test_k3a_remote_origin(ex) -> None:
    fake = use_fake_keystore(ex)
    api = ex.api()
    _assert_ok(api.save_model_settings(REMOTE_URL, MODEL), "save_model_settings()")
    _assert_ok(api.save_api_key(STORE_KEY), "save_api_key()")
    assert fake.saves == [(STORE_KEY, REMOTE_ORIGIN)], fake.saves


def test_k3a_no_endpoint_is_an_error_and_saves_nothing(ex) -> None:
    fake = use_fake_keystore(ex)
    result = ex.api().save_api_key(STORE_KEY)
    _assert_error(result, "save_api_key() with no endpoint")
    assert "Set the endpoint first" in result["error"], f"K3a: error text {result['error']!r}"
    assert fake.saves == [] and ex.store.saves == 0, "K3a: a key was saved with no endpoint"
    _no_secret(_dump(result), STORE_KEY)


def test_k3a_real_keystore_saves_key_and_origin(ex) -> None:
    api = ex.api()
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    _assert_ok(api.save_api_key(STORE_KEY), "save_api_key()")
    assert ex.keystore().load_api_key_entry() == (STORE_KEY, LOCAL_ORIGIN)


@pytest.mark.parametrize("bound, sent", [(LOCAL_ORIGIN, True), (OTHER_ORIGIN, False), (None, False)])
def test_k3b_k3c_explain_sends_the_stored_key_only_for_its_origin(ex, bound, sent) -> None:
    use_fake_keystore(ex, (STORE_KEY, bound))
    api = ex.api(demo=True)
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    _scan_demo(api)
    end = base._explain(api, DEMO_OWNER)
    assert end["state"] == "done", f"K3b: Explain did not proceed: {end!r}"
    assert ex.model.calls, "the model was not called"
    key = ex.model.calls[-1]["cfg"].api_key
    assert key == (STORE_KEY if sent else None), f"K3b/K3c: key bound to {bound!r}: Explain sent {key!r}"


@pytest.mark.parametrize("bound", ["match", "other"])
def test_k3b_explain_on_the_wire(ex, server, bound) -> None:
    """K3b end to end: the real HTTP client sends the Authorization header only for the bound origin."""
    ex.mp.setattr(engine, "complete_json_with_usage", _REAL_COMPLETE)
    ex.mp.setattr(llm_client, "complete_json_with_usage", _REAL_COMPLETE)
    ex.mp.setattr(llm_client, "_post_chat", _REAL_POST_CHAT)
    api = ex.api(demo=True)
    _assert_ok(api.save_model_settings(server.url, MODEL), "save_model_settings()")
    _assert_ok(api.save_api_key(STORE_KEY), "save_api_key()")
    if bound == "other":
        ex.keystore().save_api_key(STORE_KEY, OTHER_ORIGIN)
    _scan_demo(api)
    end = base._explain(api, DEMO_OWNER)
    assert end["state"] == "done", f"Explain on the loopback server: {end!r}"
    posts = [r for r in server.requests if r["method"] == "POST"]
    assert posts, "no chat request reached the server"
    auth = posts[-1]["headers"].get("authorization")
    assert auth == (f"Bearer {STORE_KEY}" if bound == "match" else None), f"K3b: Authorization {auth!r}"


def test_k3c_plain_key_settings_ask_for_the_key_again(ex) -> None:
    ex.store.content = STORE_KEY
    api = ex.api()
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    value = api.model_settings()
    assert value.get("has_key") is True and value.get("key_source") == "store", f"K3d: CR-13 meaning changed: {value!r}"
    assert value.get("key_endpoint") is None and value.get("key_matches") is False, f"K3c: {value!r}"
    _no_secret(_dump(value), STORE_KEY)


@pytest.mark.parametrize(
    "entry, env_key, endpoint, key_endpoint, matches",
    [
        (None, False, LOCAL_URL, None, False),
        ((STORE_KEY, LOCAL_ORIGIN), False, LOCAL_URL, LOCAL_ORIGIN, True),
        ((STORE_KEY, LOCAL_ORIGIN), False, LOCAL_URL + "/", LOCAL_ORIGIN, True),
        ((STORE_KEY, OTHER_ORIGIN), False, LOCAL_URL, OTHER_ORIGIN, False),
        ((STORE_KEY, LOCAL_ORIGIN), False, None, LOCAL_ORIGIN, False),
        (None, True, LOCAL_URL, None, False),
        ((STORE_KEY, LOCAL_ORIGIN), True, LOCAL_URL, LOCAL_ORIGIN, True),
    ],
)
def test_k3d_key_endpoint_and_key_matches(ex, entry, env_key, endpoint, key_endpoint, matches) -> None:
    use_fake_keystore(ex, entry)
    if env_key:
        ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    if endpoint:
        ex.use_env_endpoint(endpoint, MODEL)
    value = ex.api().model_settings()
    _assert_ok(value, "model_settings()")
    assert value.get("key_endpoint") == key_endpoint, f"K3d: key_endpoint {value.get('key_endpoint')!r}"
    assert value.get("key_matches") is matches, f"K3d: key_matches {value.get('key_matches')!r}"
    expected_source = "environment" if env_key else ("store" if entry else None)
    assert value.get("key_source") == expected_source and value.get("has_key") is (expected_source is not None), (
        f"K3d: has_key and key_source lost their CR-13 meaning: {value!r}"
    )
    _no_secret(_dump(value), STORE_KEY, ENV_KEY)


@pytest.mark.parametrize("case", ["bound", "other", "none", "env"])
def test_k3f_explain_plan_says_whether_the_key_is_sent(ex, case) -> None:
    entry = {"bound": (STORE_KEY, LOCAL_ORIGIN), "other": (STORE_KEY, OTHER_ORIGIN), "none": None, "env": None}[case]
    use_fake_keystore(ex, entry)
    if case == "env":
        ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    ex.use_env_endpoint(LOCAL_URL, MODEL)
    api = ex.api(demo=True)
    _scan_demo(api)
    plan = api.explain_plan(DEMO_OWNER)
    _assert_ok(plan, "explain_plan()")
    expected = case in ("bound", "env")
    assert plan.get("sends_key") is expected, f"K3f: sends_key {plan.get('sends_key')!r} for {case}"
    if expected:
        assert plan.get("key_endpoint") == LOCAL_ORIGIN, f"K3f: key_endpoint {plan.get('key_endpoint')!r}"
    else:
        assert plan.get("key_endpoint") is None, f"K3f: key_endpoint with no key sent: {plan.get('key_endpoint')!r}"
    assert set(plan) - {"key_endpoint"} == set(Z3E_PLAN) | {"sends_key"}, f"K3f: plan keys {sorted(plan)}"
    _assert_ok(api.explain(DEMO_OWNER, True), "explain()")
    assert _wait(api)["state"] == "done"
    sent = ex.model.calls[-1]["cfg"].api_key
    assert (sent is not None) is expected, f"K3f: the plan says sends_key={expected}, Explain sent {sent!r}"
    _no_secret(_dump(plan), STORE_KEY, ENV_KEY)


def test_k3g_environment_key_goes_to_any_endpoint(ex) -> None:
    use_fake_keystore(ex, (STORE_KEY, OTHER_ORIGIN))
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    ex.use_env_endpoint(REMOTE_URL, MODEL)
    api = ex.api(demo=True)
    _scan_demo(api)
    assert base._explain(api, DEMO_OWNER)["state"] == "done"
    assert ex.model.calls[-1]["cfg"].api_key == ENV_KEY, "K3g: the LLM_API_KEY key did not go to the endpoint"


def test_k3g_cli_and_mcp_still_do_not_import_the_keystore() -> None:
    for name in ("main.py", "mcp_server.py", "ai_enrichment.py", "model_run.py"):
        text = (_ROOT / "src" / "arri" / name).read_text(encoding="utf-8")
        assert not re.search(r"^\s*(from\s+\S*keystore|import\s+\S*keystore|from\s+\.\s+import\s+.*keystore)", text, re.M), (
            f"K3g: {name} imports the keystore"
        )


def test_k3h_clear_removes_the_key_and_the_origin(ex) -> None:
    api = ex.api()
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    _assert_ok(api.save_api_key(STORE_KEY), "save_api_key()")
    assert api.clear_api_key() == {"ok": True, "has_key": False}
    assert ex.keystore().load_api_key_entry() is None, "K3h: the key or the origin stays"
    value = api.model_settings()
    assert value.get("key_endpoint") is None and value.get("key_matches") is False and value.get("has_key") is False, value


# ===========================================================================
# K4. Sign out
# ===========================================================================


def test_k4a_k4c_sign_out_clears_the_state(ex) -> None:
    api, status, _ = _signed_in_api(ex)
    logout = FakeLogout(status)
    ex.mp.setattr(signin, "logout", logout)
    result = api.sign_out()
    assert result == {"ok": True, "signed_in": False}, f"K4c: sign_out() gave {result!r}"
    assert logout.calls == 1, f"K4a: signin.logout was called {logout.calls} times"
    assert _progress(api)["state"] == "idle", "K4c: the job state is not idle"
    _assert_error(api.results(), "results() after sign_out()")
    _assert_error(api.principal(P_A), "principal() after sign_out()")
    _assert_error(api.export_pdf(), "export_pdf() after sign_out()")
    _assert_error(api.start_scan([SUB_A]), "start_scan() after sign_out() (the subscription list is cleared)")


def test_k4c_sign_out_clears_the_plans_but_keeps_confirmed_endpoints(ex) -> None:
    ex.use_env_endpoint(LOCAL_URL, MODEL)
    api, status, _ = _signed_in_api(ex)
    # P_A: a confirmed Explain. The endpoint is then confirmed.
    assert base._explain(api, P_A)["state"] == "done"
    ex.mp.setattr(signin, "logout", FakeLogout(status))
    _assert_ok(api.sign_out(), "sign_out()")
    _rescan(api, ex, status)
    plan = api.explain_plan(P_A)
    _assert_ok(plan, "explain_plan() after the new sign-in")
    assert plan["needs_confirm"] is False, "K4c: sign_out() removed the confirmed endpoints"


def test_k4c_sign_out_clears_the_planned_endpoints(ex) -> None:
    ex.use_env_endpoint(LOCAL_URL, MODEL)
    api, status, _ = _signed_in_api(ex)
    _assert_ok(api.explain_plan(P_A), "explain_plan()")
    ex.mp.setattr(signin, "logout", FakeLogout(status))
    _assert_ok(api.sign_out(), "sign_out()")
    _rescan(api, ex, status)
    calls = len(ex.model.calls)
    _assert_error(api.explain(P_A, True), "explain(id, True) with the plan of the old sign-in")
    assert len(ex.model.calls) == calls, "K4c: the plan of the old sign-in confirmed an Explain"


def test_k4b_demo_mode_is_an_error_and_calls_nothing(ex) -> None:
    logout = FakeLogout()
    ex.mp.setattr(signin, "logout", logout)
    api = ex.api(demo=True)
    _scan_demo(api)
    _assert_error(api.sign_out(), "sign_out() in demo mode")
    assert logout.calls == 0, "K4b: signin.logout was called in demo mode"
    _assert_ok(api.results(), "results() after a refused sign_out()")


@pytest.mark.parametrize("job", ["signing_in", "scanning", "explaining"])
def test_k4b_busy_is_an_error_with_the_busy_text(ex, job) -> None:
    ex.use_env_endpoint(LOCAL_URL, MODEL)
    api, status, result = _signed_in_api(ex)
    gate = ex.gate()
    if job == "signing_in":
        ex.mp.setattr(signin, "login", FakeLogin(gate=gate))
        _assert_ok(api.sign_in(), "sign_in()")
    elif job == "scanning":

        class GatedRun(FakeRun):
            def __call__(self, *args, **kwargs):
                gate.wait(10)
                return super().__call__(*args, **kwargs)

        ex.mp.setattr(analysis_api, "run_analysis", GatedRun(result))
        _assert_ok(api.start_scan([SUB_A]), "start_scan()")
    else:
        ex.model.gate = gate
        api.explain_plan(P_A)
        _assert_ok(api.explain(P_A, True), "explain()")
    _wait_for(api, lambda p: p["state"] == job)
    logout = FakeLogout(status)
    ex.mp.setattr(signin, "logout", logout)
    busy = api.start_scan([SUB_A])
    out = api.sign_out()
    gate.set()
    _wait(api)
    _assert_error(out, f"sign_out() while {job}")
    assert out["error"] == busy["error"], f"K4b: sign_out() busy text {out['error']!r} is not {busy['error']!r}"
    assert logout.calls == 0, f"K4b: signin.logout was called while {job}"


def test_k4d_logout_error_is_cleaned_and_results_are_cleared(ex) -> None:
    api, status, _ = _signed_in_api(ex)
    exc = signin.SignInError(f"judge logout failed for tenant {TENANT} ({TENANT.upper()})")
    ex.mp.setattr(signin, "logout", FakeLogout(None, exc))
    out = api.sign_out()
    _assert_error(out, "sign_out() with a SignInError")
    assert set(out) == {"ok", "error"}, out
    assert TENANT not in out["error"].lower(), f"K4d/G5: the error holds the tenant ID: {out['error']!r}"
    _assert_error(api.results(), "K4d: results() after a failed sign_out()")


def test_k4_sign_out_takes_no_parameter() -> None:
    GuiApi = base._gui_api_module().GuiApi
    method = getattr(GuiApi, "sign_out", None)
    assert callable(method), "K4a: GuiApi has no sign_out"
    assert list(inspect.signature(method).parameters)[1:] == [], "K4a: sign_out takes a parameter"


# ===========================================================================
# K5. Tenant field for sign-in
# ===========================================================================


def test_k5a_sign_in_takes_one_optional_tenant() -> None:
    GuiApi = base._gui_api_module().GuiApi
    params = _sign_in_params(GuiApi)
    assert len(params) == 1, f"K5a: sign_in takes {[p.name for p in params]}"
    assert params[0].default is None, f"K5a: the tenant parameter has the default {params[0].default!r}"
    assert not re.search(r"url|path|file|dir|code", params[0].name, re.I), f"K10b: sign_in({params[0].name})"


@pytest.mark.parametrize(
    "tenant",
    [
        TYPED_GUID,
        TYPED_GUID.upper(),
        TYPED_DOMAIN,
        "judge-tenant.onmicrosoft.com",
        "a.b",
        "judge-1.example-2.test",
        "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61,
    ],
)
def test_k5a_k5b_valid_tenant_goes_to_login(ex, tenant) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    api = ex.api()
    _assert_ok(api.sign_in(tenant), f"sign_in({tenant!r})")
    assert _wait(api)["state"] == "done"
    assert len(login.calls) == 1, f"K5b: login calls {login.calls!r}"
    got = FakeLogin.tenant(login.calls[0])
    assert isinstance(got, str) and got.lower() == tenant.lower(), f"K5b: login got {login.calls[0]!r}, expected {tenant!r}"


@pytest.mark.parametrize("tenant", ["", "   ", "\t", None])
def test_k5a_k5b_empty_tenant_is_none(ex, tenant) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    api = ex.api()
    _assert_ok(api.sign_in(tenant), f"sign_in({tenant!r})")
    assert _wait(api)["state"] == "done"
    assert len(login.calls) == 1 and FakeLogin.tenant(login.calls[0]) is None, f"K5b: login got {login.calls!r}"


def test_k5b_no_argument_is_login_with_no_tenant(ex) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    api = ex.api()
    _assert_ok(api.sign_in(), "sign_in()")
    assert _wait(api)["state"] == "done"
    assert len(login.calls) == 1 and FakeLogin.tenant(login.calls[0]) is None, login.calls


_BAD_TENANTS = [
    MARK,
    f".{MARK}.example",
    f"{MARK}.example.",
    f"-{MARK}.example",
    f"{MARK}-.example",
    f"{MARK}.-example",
    f"{MARK}..example",
    f"{MARK}_x.example",
    f"{MARK} x.example",
    ".".join([MARK] + ["abcdefghi"] * 25),
    f"https://{MARK}.example",
    f"{MARK}.example/path",
    f"user@{MARK}.example",
    f"{MARK}.example:443",
    f"{MARK}.example;rm",
    f"{MARK}.exa'mple",
    f"{MARK}.exam<ple",
]


@pytest.mark.parametrize("tenant", _BAD_TENANTS)
def test_k5a_bad_tenant_is_an_error_with_no_browser(ex, tenant) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    api = ex.api()
    out = api.sign_in(tenant)
    _assert_json_safe(out)
    _assert_error(out, f"sign_in({tenant!r})")
    assert login.calls == [] and ex.browser.urls == [], f"K5a: a bad tenant started a sign-in: {login.calls!r}"
    assert _progress(api)["state"] == "idle", "K5a: a bad tenant started a job"
    assert MARK not in _dump(out), f"K5c: the error repeats the typed tenant: {out!r}"


@pytest.mark.parametrize("tenant", [5, 1.5, True, ["a.b"], {"t": "a.b"}])
def test_k5a_tenant_that_is_not_text_is_an_error(ex, tenant) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    out = ex.api().sign_in(tenant)
    _assert_error(out, f"sign_in({tenant!r})")
    assert login.calls == [], "K5a: a tenant that is not text started a sign-in"


def test_k5a_demo_mode_still_refuses_sign_in(ex) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    _assert_error(ex.api(demo=True).sign_in(TYPED_DOMAIN), "sign_in(tenant) in demo mode")
    assert login.calls == []


def test_k5c_typed_tenant_and_tenant_id_never_reach_the_page(ex) -> None:
    def fail(args, kwargs):
        return signin.SignInError(f"judge: tenant {TYPED_DOMAIN} refused the sign-in ({TENANT})")

    ex.mp.setattr(signin, "login", FakeLogin(exc_for=fail))
    ex.use_status(FakeStatus(signed_in=True))
    api = ex.api()
    outputs = [api.status(), api.sign_in(TYPED_DOMAIN)]
    outputs.append(_wait(api))
    outputs += [api.progress(), api.status()]
    assert outputs[2]["state"] == "error", outputs[2]
    text = _dump(outputs).lower()
    assert TYPED_DOMAIN not in text, f"K5c: a value holds the typed tenant: {outputs!r}"
    assert TENANT not in text, f"K5c/G5: a value holds the tenant ID: {outputs!r}"


def test_k5c_success_values_hold_no_typed_tenant(ex) -> None:
    ex.mp.setattr(signin, "login", FakeLogin())
    api = ex.api()
    outputs = [api.sign_in(TYPED_GUID)]
    outputs.append(_wait(api))
    ex.use_status(FakeStatus(signed_in=True))
    outputs += [api.progress(), api.status()]
    text = _dump(outputs).lower()
    assert TYPED_GUID not in text and TENANT not in text, f"K5c: {outputs!r}"


def test_k5e_typed_tenant_is_not_remembered(ex) -> None:
    login = FakeLogin()
    ex.mp.setattr(signin, "login", login)
    api = ex.api()
    _assert_ok(api.sign_in(TYPED_DOMAIN), "sign_in(tenant)")
    _wait(api)
    _assert_ok(api.sign_in(), "sign_in()")
    _wait(api)
    assert [FakeLogin.tenant(c) for c in login.calls] == [TYPED_DOMAIN, None], f"K5e: {login.calls!r}"
    second = ex.api()
    _assert_ok(second.sign_in(), "sign_in() in a new GuiApi")
    _wait(second)
    assert FakeLogin.tenant(login.calls[-1]) is None, "K5e: the tenant was remembered"
    for path in ex.state.rglob("*"):
        if path.is_file():
            assert TYPED_DOMAIN not in path.read_text(encoding="utf-8", errors="replace"), f"K5e: {path.name} holds the tenant"


# ===========================================================================
# K6. GUI error texts name GUI actions
# ===========================================================================


def test_k6a_no_subscription_text_names_the_tenant_field(ex) -> None:
    ex.use_status(FakeStatus(signed_in=True))
    ex.mp.setattr(analysis_api, "_credential", lambda *a, **k: base.FakeCredential())
    ex.mp.setattr(analysis_api, "enumerate_subscriptions", lambda *a, **k: [])
    out = ex.api().list_subscriptions()
    _assert_error(out, "list_subscriptions() with no subscription")
    text = out["error"]
    assert "arri login" not in text and "arri logout" not in text, f"K6a: the text names CLI commands: {text!r}"
    assert re.search(r"no enabled (Azure )?subscriptions?", text, re.I), f"K6a: the text does not say no subscription is visible: {text!r}"
    assert re.search(r"\bTenant\b", text) and "Sign in" in text and "Reader" in text, f"K6a: missing facts: {text!r}"
    assert TENANT not in text


def test_k6b_failed_sign_in_job_does_not_name_the_cli(ex) -> None:
    ex.mp.setattr(signin, "login", FakeLogin(exc_for=lambda a, k: signin.SignInError("judge: the sign-in failed.")))
    api = ex.api()
    _assert_ok(api.sign_in(), "sign_in()")
    end = _wait(api)
    assert end["state"] == "error", end
    assert "judge: the sign-in failed." in end["error"], end
    assert "You can also sign in" not in end["error"] and "arri login" not in end["error"], f"K6b: {end['error']!r}"


def test_k6c_shared_text_in_analysis_api_does_not_change(ex) -> None:
    ex.mp.setattr(analysis_api, "enumerate_subscriptions", lambda *a, **k: [])
    with pytest.raises(RuntimeError) as info:
        analysis_api._resolve_target_subscriptions(base.FakeCredential(), None)
    assert str(info.value) == (
        "No enabled Azure subscriptions are visible to this sign-in. "
        "Confirm that the account has Reader at subscription scope. To use a "
        "different account, do `arri logout` and then `arri login`."
    ), f"K6c: the shared text changed: {info.value!s}"


# ===========================================================================
# K7. Silent scan output in the GUI
# ===========================================================================

_SCAN_LINE = re.compile(r"Analyzing subscription|Found \d+ role assignments")


def test_k7a_gui_demo_scan_writes_nothing_to_stdout_or_stderr(ex, capfd) -> None:
    api = ex.api(demo=True)
    capfd.readouterr()
    _scan_demo(api)
    out, err = capfd.readouterr()
    for name, text in (("stdout", out), ("stderr", err)):
        assert not _SCAN_LINE.search(text), f"K7a: the GUI scan wrote scan lines to {name}: {text[:500]!r}"
        for sub in DEMO_SUBS:
            assert sub not in text, f"K7a: the GUI scan wrote a subscription ID to {name}"


def test_k7c_gui_progress_messages_still_name_the_steps(ex) -> None:
    messages: list[str] = []
    real = analysis_api.run_analysis

    def recording(*args, **kwargs):
        progress = kwargs.get("progress")

        def wrap(current, total, message):
            messages.append(message)
            if progress:
                progress(current, total, message)

        kwargs["progress"] = wrap if progress else None
        return real(*args, **kwargs)

    ex.mp.setattr(analysis_api, "run_analysis", recording)
    api = ex.api(demo=True)
    _scan_demo(api)
    assert messages, "K7c: the GUI scan gave no progress messages"


def test_k7b_mcp_path_still_writes_the_lines_to_stderr(ex, capfd) -> None:
    ex.mp.setenv("ARRI_DEMO", "1")
    capfd.readouterr()
    result = base._REAL_RUN_ANALYSIS(None, progress=lambda *a: None, save_report=False)
    out, err = capfd.readouterr()
    assert result["summary"]["subscriptions_analyzed"] == 2, result["summary"]
    assert "Analyzing subscription" in err and re.search(r"Found \d+ role assignments", err), (
        f"K7b: the MCP path no longer writes the scan lines to stderr: {err[:500]!r}"
    )
    assert not _SCAN_LINE.search(out), "K7b: the MCP path wrote scan lines to stdout"


def test_k7b_cli_demo_still_prints_the_lines() -> None:
    run = js.run_demo("0\nS\nN\nN\n")
    try:
        assert run.returncode == 0, run.stderr[-2000:]
        assert "Analyzing subscription" in run.stdout, "K7b: the CLI demo no longer prints 'Analyzing subscription'"
        assert re.search(r"Found \d+ role assignments", run.stdout), "K7b: the CLI demo no longer prints 'Found ... role assignments'"
        assert any(sub in run.stdout for sub in DEMO_SUBS), "K7b: the CLI demo no longer prints the subscription IDs"
    finally:
        tmp = getattr(run, "_tmp", None) or getattr(run, "tmp", None)
        if tmp is not None and hasattr(tmp, "cleanup"):
            tmp.cleanup()


# ===========================================================================
# K9. README
# ===========================================================================


def _sentences(text: str) -> list[str]:
    flat = re.sub(r"\s+", " ", text)
    return re.split(r"(?<=[.!?])\s+|\s+-\s+|\|", flat)


def test_k9a_readme_names_the_two_providers_and_the_custom_endpoint() -> None:
    section = _readme_gui_section()
    assert "Ollama (local)" in section, "K9a: the README GUI section does not name 'Ollama (local)'"
    assert re.search(r"custom endpoint", section, re.I), "K9a: the README GUI section does not name the custom endpoint"
    assert re.search(r"OpenAI-compatible", section, re.I), "K9a: the README drops the OpenAI-compatible endpoint option"
    assert any(re.search(r"not tested", s, re.I) and re.search(r"provider", s, re.I) for s in _sentences(section)), (
        "K9a: the README does not say other providers are not tested in this release"
    )


def test_k9b_readme_sign_out_tenant_field_and_bound_key() -> None:
    section = _readme_gui_section()
    sentences = _sentences(section)
    assert any("Sign out" in s and "CLI" in s and "MCP" in s for s in sentences), (
        "K9b: the README does not say Sign out also signs out the CLI and the MCP server"
    )
    assert re.search(r"\btenant\b", section, re.I) and re.search(r"Tenant \(ID or domain\)|tenant field", section, re.I), (
        "K9b: the README does not describe the tenant field"
    )
    assert any(re.search(r"\bkey\b", s, re.I) and re.search(r"endpoint", s, re.I) and re.search(r"\bonly\b|saved for", s, re.I) for s in sentences), (
        "K9b: the README does not say the stored key is used only for its endpoint"
    )


# ===========================================================================
# K10. Bridge and security
# ===========================================================================


def test_k10a_exactly_17_page_methods(ex) -> None:
    for api in (ex.api(), ex.api(demo=True, save_dialog=lambda name: None)):
        exposed = _exposed_functions(api)
        assert exposed == CR14_METHODS, (
            f"K10a: pywebview exposes {sorted(exposed - CR14_METHODS)} more and misses {sorted(CR14_METHODS - exposed)}"
        )


def test_k10a_g6_holds_for_the_17_methods(ex, monkeypatch) -> None:
    """K10a/G6: the pywebview lookup reaches no state through the 17 methods."""
    lookup = base._load_get_nested_attribute()
    monkeypatch.setattr(base, "API_METHODS", CR14_METHODS)
    for api in (ex.api(), ex.api(demo=True)):
        found = base._g6_reachable(lookup, api)
        assert not found, f"K10a/G6: the bridge lookup reaches {found[:10]}"


def test_k10c_key_and_tenant_never_in_values_report_pdf_or_logs(ex, server, caplog, capfd) -> None:
    caplog.set_level(logging.DEBUG)
    target = ex.tmp / "export" / "k10c.pdf"
    target.parent.mkdir()
    api, status, _ = _signed_in_api(ex, save_dialog=lambda name: str(target))
    ex.mp.setattr(signin, "login", FakeLogin())
    outputs = [api.save_model_settings(server.url, MODEL), api.save_api_key(STORE_KEY), api.model_settings()]
    outputs.append(api.list_models("saved"))
    outputs.append(api.explain_plan(P_A))
    outputs.append(api.explain(P_A, True))
    outputs.append(_wait(api))
    outputs += [api.results(), api.principal(P_A), api.status(), api.export_pdf()]
    outputs.append(api.sign_in(TYPED_DOMAIN))
    outputs.append(_wait(api))
    outputs += [api.progress(), api.status(), api.model_settings()]
    for item in outputs:
        _assert_json_safe(item)
    assert outputs[3].get("ok") is True, f"list_models(): {outputs[3]!r}"
    assert outputs[10].get("ok") is True, f"export_pdf(): {outputs[10]!r}"
    assert server.requests[0]["headers"].get("authorization") == f"Bearer {STORE_KEY}", "the bound key was not sent"
    assert ex.model.calls[-1]["cfg"].api_key == STORE_KEY, "Explain did not use the bound key"
    text = _dump(outputs)
    for secret in (STORE_KEY, TENANT, TYPED_DOMAIN):
        assert secret not in text.lower() and secret not in text, f"K10c: a GuiApi value holds {secret!r}"
    report = ex.report_path().read_text(encoding="utf-8")
    assert STORE_KEY not in report, "K10c: the report holds the key"
    assert STORE_KEY.encode() not in target.read_bytes(), "K10c: the PDF holds the key"
    out, err = capfd.readouterr()
    for secret in (STORE_KEY, TYPED_DOMAIN):
        assert secret not in caplog.text, f"K10c: a log record holds {secret!r}"
        assert secret not in out and secret not in err, f"K10c: stdout or stderr holds {secret!r}"
    assert TENANT not in caplog.text, "K10c: a log record holds the tenant ID"


def test_k10a_fake_api_has_the_cr14_methods_and_keys() -> None:
    """G3: tests/gui/fake_api.js is the shape contract. The judge changes it for CR-14."""
    text = _FAKE_JS.read_text(encoding="utf-8")
    for name in ("list_models", "sign_out"):
        assert re.search(rf"\b{name}\s*:\s*function\b", text), f"fake_api.js has no {name}"
    assert re.search(r"\bsign_in\s*:\s*function\s*\(\s*tenant\s*\)", text), "fake_api.js sign_in takes no tenant"
    for key in ("providers", "provider", "key_endpoint", "key_matches", "sends_key", "signed_in", "models"):
        assert re.search(rf"\b{key}\s*:", text), f"fake_api.js has no key {key}"


def test_k10b_csp_stays_and_k1b_page_has_no_preset_copy() -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    assert re.search(r'http-equiv="Content-Security-Policy"', html, re.I), "K10b: the CSP meta is gone"
    text = base._page_text()
    assert "11434" not in text, "K1b/K8a: the page holds its own copy of the Ollama preset URL"


# ===========================================================================
# Page tests (Node.js): K1a, K1d, K2f, K3e, K3f, K4e, K4f, K5d, K8
# ===========================================================================

JUDGE_OLLAMA = "http://127.0.0.1:19999/v1"
CUSTOM_URL = "http://127.0.0.1:18080/v1"
CUSTOM_ORIGIN = "http://127.0.0.1:18080"


def _page_providers() -> list[dict]:
    return [
        {"id": "ollama", "name": "Ollama (local)", "base_url": JUDGE_OLLAMA, "needs_api_key": False},
        {"id": "custom", "name": "Custom endpoint", "base_url": None, "needs_api_key": None},
    ]


def _page_settings(base_url="", model="", provider=None, key_source=None, key_endpoint=None, key_matches=False) -> dict:
    return {
        "ok": True,
        "base_url": base_url,
        "model": model,
        "endpoint_label": "local address" if base_url else None,
        "has_key": key_source is not None,
        "key_source": key_source,
        "overridden_by": ["LLM_API_KEY"] if key_source == "environment" else [],
        "providers": _page_providers(),
        "provider": provider,
        "key_endpoint": key_endpoint,
        "key_matches": key_matches,
    }


def _page_plan(sends_key: bool, key_endpoint=None) -> dict:
    plan = {
        "ok": True,
        "endpoint": CUSTOM_URL,
        "is_local": True,
        "data_leaves_machine": False,
        "input_tokens": 100,
        "output_tokens": 200,
        "estimated_cost_usd": None,
        "needs_confirm": True,
        "sends_key": sends_key,
    }
    if key_endpoint is not None:
        plan["key_endpoint"] = key_endpoint
    return plan


def _run_page(tmp_path: Path, config: dict) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is not installed; the page test needs it")
    cfg = tmp_path / "judge_cr14_page.json"
    config = dict(config)
    config.setdefault("status", {"ok": True, "signed_in": True, "username": "judge-user@example.test", "signed_in_at": "2026-12-15T10:00:00+00:00", "demo": False})
    config.setdefault("settings", _page_settings())
    config.setdefault("plan", _page_plan(False))
    cfg.write_text(json.dumps(config), encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "NODE_OPTIONS": ""}
    result = subprocess.run(
        [node, str(_HARNESS), str(_APP_JS), str(_INDEX_HTML), str(cfg)],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"the page harness failed:\n{result.stderr[-3000:]}"
    lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
    assert lines, f"the page harness gave no result:\n{result.stdout[-2000:]}"
    out = json.loads(lines[-1])
    assert not out["violations"], f"the page set HTML: {out['violations'][:3]}"
    return out


def _calls(out: dict, name: str) -> list[list]:
    return [c["args"] for c in out["calls"] if c["name"] == name]


def _need(out: dict, *controls: str) -> None:
    missing = [c for c in controls if c in out["missing"]]
    assert not missing, f"the page has no control {missing} (CR-14)"


def test_k1a_page_provider_list_has_two_entries_in_order(tmp_path) -> None:
    out = _run_page(tmp_path, {"steps": [{"do": "click", "id": "open-settings"}, {"do": "snap", "label": "open"}]})
    provider = out["snaps"]["open"]["provider"]
    assert provider is not None, "K1a: the AI model settings screen has no provider list"
    assert provider["entries"] == ["Ollama (local)", "Custom endpoint"], f"K1a: entries {provider['entries']!r}"
    assert _calls(out, "model_settings"), "K1b: the page did not read model_settings()"


def test_k1d_page_choose_ollama_then_custom(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "steps": [
                {"do": "click", "id": "open-settings"},
                {"do": "choose_provider", "label": "Ollama (local)"},
                {"do": "snap", "label": "ollama"},
                {"do": "choose_provider", "label": "Custom endpoint"},
                {"do": "snap", "label": "custom"},
            ]
        },
    )
    _need(out, "provider list")
    ollama, custom = out["snaps"]["ollama"]["url"], out["snaps"]["custom"]["url"]
    assert ollama["value"] == JUDGE_OLLAMA, f"K1b/K1d: the endpoint field shows {ollama['value']!r}, not the preset of model_settings()"
    assert ollama["locked"], "K1d: the endpoint field is not read-only for Ollama (local)"
    assert not custom["locked"], "K1d: the endpoint field is not editable for Custom endpoint"
    assert custom["value"] == "", f"K1d: the custom endpoint field is not empty: {custom['value']!r}"


def test_k1d_page_saved_custom_endpoint(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "settings": _page_settings(CUSTOM_URL, MODEL, "custom"),
            "steps": [
                {"do": "click", "id": "open-settings"},
                {"do": "snap", "label": "open"},
                {"do": "choose_provider", "label": "Ollama (local)"},
                {"do": "choose_provider", "label": "Custom endpoint"},
                {"do": "snap", "label": "back"},
            ],
        },
    )
    _need(out, "provider list")
    opened = out["snaps"]["open"]
    assert opened["provider"]["selected"] == "Custom endpoint", f"K1c/K1d: selected {opened['provider']['selected']!r}"
    assert opened["url"]["value"] == CUSTOM_URL and not opened["url"]["locked"], opened["url"]
    back = out["snaps"]["back"]["url"]
    assert back["value"] == CUSTOM_URL and not back["locked"], f"K1d: the saved custom endpoint is not shown: {back!r}"


def test_k1d_page_saved_ollama_endpoint(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "settings": _page_settings(JUDGE_OLLAMA, MODEL, "ollama"),
            "steps": [
                {"do": "click", "id": "open-settings"},
                {"do": "snap", "label": "open"},
                {"do": "choose_provider", "label": "Custom endpoint"},
                {"do": "snap", "label": "custom"},
            ],
        },
    )
    _need(out, "provider list")
    opened = out["snaps"]["open"]
    assert opened["provider"]["selected"] == "Ollama (local)", f"K1d: selected {opened['provider']['selected']!r}"
    assert opened["url"]["value"] == JUDGE_OLLAMA and opened["url"]["locked"], opened["url"]
    custom = out["snaps"]["custom"]["url"]
    assert custom["value"] == "" and not custom["locked"], f"K1d: Custom endpoint with a saved Ollama endpoint: {custom!r}"


def test_k2f_page_loads_models_only_on_click(tmp_path) -> None:
    names = ["judge-a", "<img src=x onerror=alert(1)>", "judge-b & <b>bold</b>"]
    out = _run_page(
        tmp_path,
        {
            "settings": _page_settings(CUSTOM_URL, MODEL, "custom"),
            "models": {"ok": True, "models": names, "provider": "saved"},
            "steps": [
                {"do": "click", "id": "open-settings"},
                {"do": "wait", "ms": 1300},
                {"do": "snap", "label": "before"},
                {"do": "click_text", "text": "Load models"},
                {"do": "snap", "label": "after"},
                {"do": "wait", "ms": 300},
            ],
        },
    )
    _need(out, "Load models")
    calls = _calls(out, "list_models")
    assert len(calls) == 1, f"K2f: list_models calls {calls!r} (only one, on the click)"
    assert calls[0] == ["saved"], f"K2f: list_models argument {calls[0]!r} for a saved custom endpoint"
    assert "IMG" not in out["created_tags"] and "B" not in out["created_tags"], "K2f: a model name became HTML"
    items = out["snaps"]["after"]["text_items"]
    for name in names:
        assert name in items, f"K2f: the model name {name!r} is not in the page as text"
    model = out["snaps"]["after"]["model"]
    assert model["tag"] == "INPUT" and not model["locked"], f"K2f: the model field is not free text: {model!r}"


def test_k2f_page_no_call_on_open_or_timer(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "settings": _page_settings(CUSTOM_URL, MODEL, "custom"),
            "steps": [{"do": "click", "id": "open-settings"}, {"do": "wait", "ms": 1500}, {"do": "click", "id": "settings-close"}, {"do": "click", "id": "open-settings"}, {"do": "wait", "ms": 500}, {"do": "snap", "label": "x"}],
        },
    )
    assert _calls(out, "list_models") == [], "K2f: the page called list_models with no click"


def test_k2f_page_ollama_choice_loads_the_ollama_list(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "models": {"ok": True, "models": ["judge-ollama"], "provider": "ollama"},
            "steps": [
                {"do": "click", "id": "open-settings"},
                {"do": "choose_provider", "label": "Ollama (local)"},
                {"do": "click_text", "text": "Load models"},
                {"do": "snap", "label": "after"},
            ],
        },
    )
    _need(out, "provider list", "Load models")
    assert _calls(out, "list_models") == [["ollama"]], f"K2f: {_calls(out, 'list_models')!r}"
    assert "judge-ollama" in out["snaps"]["after"]["text_items"]


def test_k2e_page_error_keeps_the_free_text_model_field(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "settings": _page_settings(CUSTOM_URL, MODEL, "custom"),
            "models": {"ok": False, "error": "judge: the endpoint sent no models"},
            "steps": [
                {"do": "click", "id": "open-settings"},
                {"do": "click_text", "text": "Load models"},
                {"do": "type", "id": "set-model", "value": "judge-typed-model"},
                {"do": "snap", "label": "after"},
            ],
        },
    )
    _need(out, "Load models")
    snap = out["snaps"]["after"]
    assert snap["model"]["tag"] == "INPUT" and not snap["model"]["locked"] and snap["model"]["visible"], snap["model"]
    assert snap["model"]["value"] == "judge-typed-model", "K2e: the model field does not keep the typed value"
    assert "judge: the endpoint sent no models" in snap["page_text"], "K2e: the page does not show the error"


@pytest.mark.parametrize(
    "settings, expect",
    [
        (_page_settings(CUSTOM_URL, MODEL, "custom", "store", "http://127.0.0.1:18081", False), "mismatch"),
        (_page_settings(CUSTOM_URL, MODEL, "custom", "store", CUSTOM_ORIGIN, True), "match"),
        (_page_settings(CUSTOM_URL, MODEL, "custom"), "none"),
        (_page_settings(CUSTOM_URL, MODEL, "custom", "environment"), "env"),
    ],
)
def test_k3e_k8b_page_key_state_line(tmp_path, settings, expect) -> None:
    out = _run_page(tmp_path, {"settings": settings, "steps": [{"do": "click", "id": "open-settings"}, {"do": "snap", "label": "open"}]})
    snap = out["snaps"]["open"]
    text = snap["settings_text"]
    if expect == "mismatch":
        assert "http://127.0.0.1:18081" in text, f"K3e: the text does not name the saved origin: {text!r}"
        assert re.search(r"not send|does not use|not sent|won't send", text, re.I), f"K3e: the text does not say ARRI does not send it: {text!r}"
        assert re.search(r"again", text, re.I), f"K3e: the text does not ask to save the key again: {text!r}"
    elif expect == "match":
        assert f"A key is saved for {CUSTOM_ORIGIN}." in text, f"K8b: {text!r}"
    elif expect == "none":
        assert "No key." in text, f"K8b: {text!r}"
    else:
        assert "LLM_API_KEY" in snap["settings_dynamic"], f"K8b: the state line does not name LLM_API_KEY: {text!r}"
    assert snap["key"]["value"] == "" and not [v for v in snap["key"]["value_sets"] if v], "K8b: the key field shows a value"


def test_k8a_page_empty_fields_show_not_set_and_no_example(tmp_path) -> None:
    out = _run_page(tmp_path, {"steps": [{"do": "click", "id": "open-settings"}, {"do": "snap", "label": "open"}]})
    snap = out["snaps"]["open"]
    for field in ("url", "model"):
        placeholder = snap[field]["placeholder"]
        assert not re.search(r"://|11434|localhost|qwen", placeholder, re.I), f"K8a: {field} placeholder {placeholder!r}"
    assert snap["settings_text"].count("Not set") >= 2, f"K8a: no 'Not set' state line per field: {snap['settings_text']!r}"


def test_k8a_page_set_values_show_in_the_state_lines(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {"settings": _page_settings(CUSTOM_URL, "judge-state-model", "custom"), "steps": [{"do": "click", "id": "open-settings"}, {"do": "snap", "label": "open"}]},
    )
    dynamic = out["snaps"]["open"]["settings_dynamic"]
    assert "judge-state-model" in dynamic and CUSTOM_URL in dynamic, f"K8a: the state lines do not show the set values: {dynamic!r}"
    assert "Not set" not in dynamic, f"K8a: 'Not set' with set values: {dynamic!r}"


def test_k8a_static_placeholders_have_no_example_values() -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    for fid in ("set-url", "set-model"):
        m = re.search(rf"<input[^>]*\bid=\"{fid}\"[^>]*>", html)
        assert m, f"index.html has no #{fid}"
        ph = re.search(r'placeholder="([^"]*)"', m.group(0))
        assert not ph or not re.search(r"://|11434|localhost|qwen", ph.group(1), re.I), f"K8a: #{fid} placeholder {ph.group(1)!r}"


@pytest.mark.parametrize("sends_key", [True, False])
def test_k3f_page_confirm_names_where_the_key_goes(tmp_path, sends_key) -> None:
    plan = _page_plan(sends_key, CUSTOM_ORIGIN if sends_key else None)
    out = _run_page(
        tmp_path,
        {
            "settings": _page_settings(CUSTOM_URL, MODEL, "custom", "store", CUSTOM_ORIGIN, True),
            "plan": plan,
            "steps": [{"do": "click", "id": "scan"}, {"do": "open_first_principal"}, {"do": "click", "id": "explain"}, {"do": "snap", "label": "confirm"}],
        },
    )
    snap = out["snaps"]["confirm"]
    assert snap["confirm_visible"], "judge: the confirm step did not open"
    text = snap["confirm_text"]
    if sends_key:
        assert re.search(r"\bkey\b", text, re.I) and CUSTOM_ORIGIN in text, f"K3f: the confirm step does not name where the key goes: {text!r}"
    else:
        assert re.search(r"no (API )?key|not send (the|a|any) (API )?key|without (a|an|the) (API )?key", text, re.I), (
            f"K3f: the confirm step does not say that no key is sent: {text!r}"
        )


def test_k4e_page_sign_out_button_and_flow(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        {
            "steps": [
                {"do": "click", "id": "scan"},
                {"do": "snap", "label": "in"},
                {"do": "click_text", "text": "Sign out"},
                {"do": "snap", "label": "out"},
            ]
        },
    )
    _need(out, "Sign out")
    before, after = out["snaps"]["in"], out["snaps"]["out"]
    assert before["sign_out"] and before["sign_out"]["visible"], "K4e: no visible Sign out button when signed in"
    assert "This also signs out the arri CLI and the MCP server on this computer." in before["page_text"], "K4e: the line next to Sign out is missing"
    assert before["results_visible"], "judge: the scan results did not show"
    assert _calls(out, "sign_out") == [[]], f"K4e: sign_out calls {_calls(out, 'sign_out')!r}"
    assert not after["results_visible"], "K4e: the results still show after Sign out"
    assert after["start_visible"], "K4e: the start screen does not show after Sign out"
    assert not (after["sign_out"] and after["sign_out"]["visible"]), "K4e: Sign out still shows after sign-out"


@pytest.mark.parametrize(
    "status",
    [
        {"ok": True, "signed_in": False, "username": None, "signed_in_at": None, "demo": False},
        {"ok": True, "signed_in": False, "username": None, "signed_in_at": None, "demo": True},
    ],
)
def test_k4e_page_no_sign_out_when_signed_out_or_demo(tmp_path, status) -> None:
    out = _run_page(tmp_path, {"status": status, "steps": [{"do": "snap", "label": "x"}]})
    so = out["snaps"]["x"]["sign_out"]
    assert not (so and so["visible"]), f"K4e: Sign out shows for {status!r}"


def test_k4f_page_has_no_arri_logout_hint() -> None:
    for path in (_INDEX_HTML, _APP_JS):
        text = path.read_text(encoding="utf-8")
        assert "arri logout" not in text, f"K4f: {path.name} still tells the user to run `arri logout`"


def test_k5d_page_tenant_field_goes_to_sign_in(tmp_path) -> None:
    status = {"ok": True, "signed_in": False, "username": None, "signed_in_at": None, "demo": False}
    out = _run_page(
        tmp_path,
        {
            "status": status,
            "steps": [
                {"do": "snap", "label": "start"},
                {"do": "type_tenant", "value": TYPED_DOMAIN},
                {"do": "click", "id": "sign-in"},
                {"do": "snap", "label": "after"},
            ],
        },
    )
    _need(out, "tenant field")
    start = out["snaps"]["start"]
    assert start["tenant"]["visible"] and start["tenant"]["value"] == "", f"K5d: tenant field {start['tenant']!r}"
    assert "Leave empty to let Microsoft pick the tenant." in start["page_text"], "K5d: the help text is missing"
    assert "If ARRI finds no subscriptions, type the tenant of the subscription." in start["page_text"], "K5d: the help text is missing"
    assert _calls(out, "sign_in") == [[TYPED_DOMAIN]], f"K5d: sign_in calls {_calls(out, 'sign_in')!r}"
    sets = start["tenant"]["value_sets"] + out["snaps"]["after"]["tenant"]["value_sets"]
    assert not [v for v in sets if v], f"K5d: the page filled the tenant field: {sets!r}"


def test_k5d_page_empty_tenant_gives_no_tenant(tmp_path) -> None:
    status = {"ok": True, "signed_in": False, "username": None, "signed_in_at": None, "demo": False}
    out = _run_page(tmp_path, {"status": status, "steps": [{"do": "click", "id": "sign-in"}, {"do": "snap", "label": "x"}]})
    _need(out, "tenant field")
    if out["snaps"]["x"]["tenant"] is None:
        pytest.fail("K5d: the page has no tenant field")
    calls = _calls(out, "sign_in")
    assert len(calls) == 1 and calls[0] in ([], [""], [None]), f"K5d: sign_in with an empty field: {calls!r}"


def test_k5d_static_tenant_label_in_index_html() -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    assert "Tenant (ID or domain)" in html, "K5d: index.html has no 'Tenant (ID or domain)' field"
