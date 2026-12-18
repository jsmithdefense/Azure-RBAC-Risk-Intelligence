"""
Judge tests for section W of the stage 4 contract (change request CR-9).

W: no proxy for a local AI endpoint. A remote endpoint uses the proxy
handling of urllib, as today.

How the tests operate:
- Each server is an HTTP server on 127.0.0.1 that this file starts. The
  model server is the configured endpoint. The fake proxy records each
  request that it gets (also CONNECT). It answers a plain request as a
  model, with a text of its own. It refuses each CONNECT with HTTP 403.
- The key is a fake text. No test reads LLM_API_KEY.
- Each in-process test starts with the fixture `guard`. The fixture removes
  each variable whose name has "proxy" in it, and each LLM_ and ARRI_
  variable. Then the test sets only the variables that it needs.
- The fixture replaces the functions that urllib uses to read the proxy
  settings of the system (macOS: getproxies_macosx_sysconf and
  proxy_bypass_macosx_sysconf; Windows: getproxies_registry and
  proxy_bypass_registry). Thus no test reads the settings of the machine.
  A test for the system settings also replaces urllib.request.getproxies
  and urllib.request.proxy_bypass. These two names exist on each platform.
- No request goes out of the machine, in a pass and in a fail. The fixture
  replaces socket.getaddrinfo, socket.socket.connect and
  socket.socket.connect_ex. A connection goes through only to 127.0.0.1 and
  a port of a server that the test started. Each other attempt is recorded
  and refused. A host name other than localhost gets no lookup.
- A private address (for example 10.0.0.5) is made without a network: the
  guard records the direct connection to that address and sends it to the
  model server on 127.0.0.1, at the same port.
- The higher paths (W6) use the guards of the suite: the guard of the
  stage 2 subprocess, and js.Isolation for the in-process MCP tool.

Readings of the contract (they are also in the judge report):
- W1, "reads no proxy setting": for a local endpoint, the AI request calls
  none of the proxy functions of urllib.request (getproxies,
  proxy_bypass, getproxies_environment, proxy_bypass_environment and the
  functions of the system settings). One test examines this alone.
- W1, the private address: the tests use 10.0.0.5, 172.16.0.5,
  192.168.1.5, 169.254.1.1, 0.0.0.0 and host.docker.internal. An IPv6
  address (::1, fd00::/7, fe80::/10) is not tested, because the model
  server listens on IPv4 only.
- W2, the system settings: urllib.request.getproxies gives the proxy, and
  urllib.request.proxy_bypass tells the bypass list of the system.
- W2, https: urllib sends CONNECT to the proxy for an https endpoint. The
  fake proxy refuses the tunnel. The test requires the CONNECT for the
  remote host, and no connection to that host.
- W4: the decision follows LLMConfig.is_local. A test replaces the property
  and requires that the route follows the replaced value.
- W5: os.environ and urllib.request._opener are the same before and after
  the request. urllib.request.urlopen and the Graph request of main.py
  still use the proxy variables after a request to a local endpoint.
- W6: the CLI AI step, the MCP tool azure_rbac_enrich with dry_run false,
  and `python -m arri.model_run`, each one time with a local endpoint and
  the six proxy variables.
"""

from __future__ import annotations

import errno
import importlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_4_proxy", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

# Use the MCP helpers of the stage 3a MCP tests (call_ok and _report).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_4_proxy", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

from arri.llm_client import LLMConfig, LLMError  # noqa: E402

_FAKE_KEY = "judge-fake-key-not-a-secret-4w"
_CHAT_PATH = "/v1/chat/completions"
_REDIRECTS = [301, 302, 303, 307, 308]

# The six proxy variables of W1.
_PROXY_NAMES = ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")

# The model server and the fake proxy give different texts. Thus the test
# sees which server gave the answer.
_DIRECT_CONTENT = {"judge": "the answer of the model server"}
_PROXY_CONTENT = {"judge": "the answer of the fake proxy"}
_NEW_ADDRESS_CONTENT = {"judge": "the answer of the new address"}

# A remote-labelled address (documentation range, T2b). No test connects to it.
_REMOTE_HOST = "203.0.113.9"
_REMOTE_URL = f"http://{_REMOTE_HOST}:8000/v1"

_NOT_FOLLOW = re.compile(
    r"\b(not|never|no)\b[^.]{0,60}\bfollow|\bfollow\w*\b[^.]{0,60}\b(not|never)\b", re.IGNORECASE
)


def _model_answer(content: dict) -> bytes:
    """Give the body of a chat completion that holds this JSON object."""
    return json.dumps(
        {
            "id": "judge",
            "object": "chat.completion",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": json.dumps(content)},
                    "finish_reason": "stop",
                }
            ],
        }
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# The loopback servers
# ---------------------------------------------------------------------------


class _Server:
    """
    An HTTP server on 127.0.0.1. It records each request of each method,
    also CONNECT. It gives one fixed answer to a plain request. It answers
    each CONNECT with HTTP 403, and it makes no tunnel.
    """

    def __init__(self, status: int = 200, body: bytes = b"", headers: dict[str, str] | None = None):
        self.status = status
        self.body = body
        self.headers = dict(headers or {})
        self.requests: list[dict[str, Any]] = []
        self.port = 0
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def base_url(self) -> str:
        return f"{self.url}/v1"

    def __enter__(self) -> "_Server":
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # Keep the test output clean.
                return

            def _record(self, data: bytes) -> None:
                record = {
                    "method": self.command,
                    "target": self.path,
                    "headers": {name.lower(): value for name, value in self.headers.items()},
                    "body": data,
                }
                with owner._lock:
                    owner.requests.append(record)

            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                data = self.rfile.read(length) if length else b""
                self._record(data)
                self.send_response(owner.status)
                for name, value in owner.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(owner.body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(owner.body)

            def do_CONNECT(self):
                self._record(b"")
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.close_connection = True

            do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _answer

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(10)

    def seen(self) -> list[str]:
        """Describe each request with no header value. Thus the key is not in a test message."""
        return [
            f"{r['method']} {r['target'].split('?')[0]} (Authorization header: {'authorization' in r['headers']})"
            for r in self.requests
        ]


def _model_server() -> _Server:
    return _Server(200, _model_answer(_DIRECT_CONTENT))


def _fake_proxy() -> _Server:
    return _Server(200, _model_answer(_PROXY_CONTENT))


# ---------------------------------------------------------------------------
# The guard of the in-process tests
# ---------------------------------------------------------------------------

# The functions of urllib.request that read the proxy settings of the
# system. Not each platform has each one.
_SYSTEM_GET = ("getproxies_macosx_sysconf", "getproxies_registry")
_SYSTEM_BYPASS = ("proxy_bypass_macosx_sysconf", "proxy_bypass_registry")

# Each proxy function of urllib.request that W1 forbids for a local endpoint.
_PROXY_READERS = ("getproxies", "proxy_bypass", "getproxies_environment", "proxy_bypass_environment")


class _Guard:
    """The state and the record of the guard."""

    def __init__(self, mp) -> None:
        self.mp = mp
        self.ports: set[int] = set()
        # These hosts stand for a private address. The guard records a
        # connection to one of them and sends it to 127.0.0.1.
        self.private: set[str] = set()
        self.blocked: list[str] = []
        self.direct: list[tuple[str, int]] = []
        self.reads: list[str] = []
        # The proxy settings of the system that the replaced functions give.
        self.system: dict[str, str] = {}
        self.system_bypass = False

    def allow(self, *servers: _Server) -> None:
        for server in servers:
            self.ports.add(server.port)

    def use_system_proxy(self, proxy: _Server | None, bypass: bool = False) -> None:
        """
        Make urllib see a proxy in the system settings, with no proxy
        variable. Replace urllib.request.getproxies and
        urllib.request.proxy_bypass. These two names exist on each platform.
        """
        self.system = {"http": proxy.url, "https": proxy.url} if proxy else {}
        self.system_bypass = bypass
        guard = self

        def getproxies():
            guard.reads.append("getproxies")
            return dict(guard.system)

        def proxy_bypass(host):
            guard.reads.append("proxy_bypass")
            return guard.system_bypass

        self.mp.setattr(urllib.request, "getproxies", getproxies)
        self.mp.setattr(urllib.request, "proxy_bypass", proxy_bypass)

    def record_reads(self) -> None:
        """Record each call of a proxy function of urllib.request."""
        guard = self
        for name in _PROXY_READERS + _SYSTEM_GET + _SYSTEM_BYPASS:
            original = getattr(urllib.request, name, None)
            if original is None:
                continue

            def wrapper(*args, _name=name, _original=original, **kwargs):
                guard.reads.append(_name)
                return _original(*args, **kwargs)

            self.mp.setattr(urllib.request, name, wrapper)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


@pytest.fixture
def guard(monkeypatch, tmp_path) -> _Guard:
    """
    Remove each proxy, LLM and ARRI variable. Replace the readers of the
    system proxy settings. Let a connection go only to 127.0.0.1 and a port
    of a server that the test started.
    """
    for key in list(os.environ):
        if "proxy" in key.lower() or key.startswith(("LLM_", "ARRI_")) or key == "REQUEST_METHOD":
            monkeypatch.delenv(key, raising=False)
    # T1: the loop removes ARRI_STATE_DIR. Keep the state folder temporary.
    monkeypatch.setenv("ARRI_STATE_DIR", str(tmp_path / "state"))

    state = _Guard(monkeypatch)
    # The global opener is the same at the end of each test.
    monkeypatch.setattr(urllib.request, "_opener", None)

    # The settings of the machine are never read.
    for name in _SYSTEM_GET:
        if hasattr(urllib.request, name):

            def system_get(_name=name):
                state.reads.append(_name)
                return dict(state.system)

            monkeypatch.setattr(urllib.request, name, system_get)
    for name in _SYSTEM_BYPASS:
        if hasattr(urllib.request, name):

            def system_bypass(host, _name=name):
                state.reads.append(_name)
                return state.system_bypass

            monkeypatch.setattr(urllib.request, name, system_bypass)

    real_getaddrinfo = socket.getaddrinfo
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def getaddrinfo(host, port, *args, **kwargs):
        name = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
        if name.lower() == "localhost":
            # IPv4 only: the servers listen on 127.0.0.1.
            return real_getaddrinfo("127.0.0.1", port, socket.AF_INET, socket.SOCK_STREAM)
        if name == "127.0.0.1":
            return real_getaddrinfo(host, port, *args, **kwargs)
        number = int(port) if port is not None else 0
        if name.lower() in state.private and not _is_ip(name):
            # A host name that stands for a private address. Give the
            # address of the guard. No DNS lookup occurs.
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (name.lower(), number))]
        if _is_ip(name):
            # An IP literal needs no DNS lookup. The connect guard examines it.
            family = socket.AF_INET6 if ":" in name else socket.AF_INET
            address = (name, number, 0, 0) if family == socket.AF_INET6 else (name, number)
            return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address)]
        state.blocked.append(f"lookup of {name!r}")
        # The error text does not hold the host name.
        raise socket.gaierror("judge guard: no lookup for this host")

    def _route(sock, address):
        """Give the address to connect to, or None to refuse."""
        if sock.family not in (socket.AF_INET, socket.AF_INET6):
            return address
        try:
            host, port = str(address[0]), int(address[1])
        except (IndexError, TypeError, ValueError):
            host, port = "", -1
        if host == "127.0.0.1" and port in state.ports:
            return address
        if host.lower() in state.private and port in state.ports and sock.family == socket.AF_INET:
            state.direct.append((host.lower(), port))
            return ("127.0.0.1", port)
        state.blocked.append(f"connection to {host!r} port {port}")
        return None

    def connect(self, address, *args, **kwargs):
        target = _route(self, address)
        if target is None:
            raise ConnectionRefusedError("judge guard: this address is not a server of the test")
        return real_connect(self, target, *args, **kwargs)

    def connect_ex(self, address, *args, **kwargs):
        target = _route(self, address)
        if target is None:
            return errno.ECONNREFUSED
        return real_connect_ex(self, target, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    return state


def _set_proxy(mp, proxy: _Server, names=_PROXY_NAMES) -> None:
    for name in names:
        mp.setenv(name, proxy.url)


def _cfg(base_url: str) -> LLMConfig:
    return LLMConfig(
        base_url=base_url,
        model=js.FAKE_MODEL_NAME,
        api_key=_FAKE_KEY,
        max_tokens=50,
        timeout_seconds=20,
    )


def _ask(cfg: LLMConfig, function: str = "complete_json") -> tuple[Any, LLMError | None]:
    """Make the AI request. Give (the result, None) or (None, the LLMError)."""
    llm = importlib.import_module("arri.llm_client")
    try:
        return getattr(llm, function)(cfg, "judge system text", "judge user text"), None
    except LLMError as exc:
        return None, exc


def _assert_direct(model: _Server, proxy: _Server, result: Any, error: LLMError | None) -> None:
    """The model server got the request, and the fake proxy got nothing."""
    assert proxy.requests == [], f"the fake proxy got the request of a local endpoint: {proxy.seen()}"
    assert len(model.requests) == 1, f"the model server did not get one request: {model.seen()}"
    request = model.requests[0]
    assert request["method"] == "POST" and request["target"] == _CHAT_PATH, model.seen()
    assert request["headers"].get("authorization") == f"Bearer {_FAKE_KEY}", (
        "the request to the model server has no Authorization header with the fake key"
    )
    assert error is None, f"LLMError for a direct request: {error}"
    assert result == _DIRECT_CONTENT, result


# ---------------------------------------------------------------------------
# W1: a local endpoint uses no proxy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("function", ["complete_json", "complete_json_with_usage"])
def test_w1_proxy_variables_are_not_used_for_127_0_0_1(guard, monkeypatch, function) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        _set_proxy(monkeypatch, proxy)
        result, error = _ask(_cfg(model.base_url), function)
        if function == "complete_json_with_usage" and error is None:
            result = result[0]
        _assert_direct(model, proxy, result, error)
    assert guard.blocked == [], guard.blocked


@pytest.mark.parametrize("name", _PROXY_NAMES)
def test_w1_each_proxy_variable_alone_is_not_used(guard, monkeypatch, name) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        _set_proxy(monkeypatch, proxy, names=(name,))
        result, error = _ask(_cfg(model.base_url))
        _assert_direct(model, proxy, result, error)
    assert guard.blocked == [], guard.blocked


def test_w1_proxy_variables_are_not_used_for_localhost(guard, monkeypatch) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        _set_proxy(monkeypatch, proxy)
        result, error = _ask(_cfg(f"http://localhost:{model.port}/v1"))
        _assert_direct(model, proxy, result, error)
    assert guard.blocked == [], guard.blocked


@pytest.mark.parametrize(
    "host", ["10.0.0.5", "172.16.0.5", "192.168.1.5", "169.254.1.1", "0.0.0.0", "host.docker.internal"]
)
def test_w1_proxy_variables_are_not_used_for_a_private_address(guard, monkeypatch, host) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        guard.private.add(host)
        _set_proxy(monkeypatch, proxy)
        cfg = _cfg(f"http://{host}:{model.port}/v1")
        assert cfg.is_local is True, f"{host} must be local (T2a)"
        result, error = _ask(cfg)
        _assert_direct(model, proxy, result, error)
    assert guard.direct == [(host, model.port)], f"no direct connection to {host}: {guard.direct}"
    assert guard.blocked == [], guard.blocked


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "10.0.0.5"])
def test_w1_system_proxy_settings_are_not_used(guard, host) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        if host == "10.0.0.5":
            guard.private.add(host)
        # No proxy variable. The system settings name the fake proxy, and
        # the bypass list of the system does not name the host.
        guard.use_system_proxy(proxy, bypass=False)
        result, error = _ask(_cfg(f"http://{host}:{model.port}/v1"))
        _assert_direct(model, proxy, result, error)
    assert guard.blocked == [], guard.blocked


def test_w1_local_request_reads_no_proxy_setting(guard, monkeypatch) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        _set_proxy(monkeypatch, proxy)
        guard.use_system_proxy(proxy, bypass=False)
        guard.record_reads()
        _ask(_cfg(model.base_url))
    assert guard.reads == [], f"the request to a local endpoint read proxy settings: {guard.reads}"


# ---------------------------------------------------------------------------
# W2: a remote endpoint uses the proxy handling of urllib, as today
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["http_proxy", "HTTP_PROXY"])
def test_w2_remote_endpoint_goes_to_the_proxy(guard, monkeypatch, name) -> None:
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        monkeypatch.setenv(name, proxy.url)
        result, error = _ask(_cfg(_REMOTE_URL))
    assert len(proxy.requests) == 1, f"the fake proxy did not get the request: {proxy.seen()}"
    request = proxy.requests[0]
    # For a plain-http endpoint, urllib sends the full URL to the proxy.
    assert request["method"] == "POST", proxy.seen()
    assert request["target"] == f"{_REMOTE_URL}/chat/completions", proxy.seen()
    assert error is None, f"LLMError for the answer of the proxy: {error}"
    assert result == _PROXY_CONTENT, result
    assert guard.blocked == [], f"a connection went to an address that is not the proxy: {guard.blocked}"


def test_w2_remote_host_name_goes_to_the_proxy_with_no_lookup(guard, monkeypatch) -> None:
    # W4: the decision makes no DNS lookup. The proxy gets the host name.
    url = "http://judge-remote.invalid:8000/v1"
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        monkeypatch.setenv("http_proxy", proxy.url)
        result, error = _ask(_cfg(url))
    assert [r["target"] for r in proxy.requests] == [f"{url}/chat/completions"], proxy.seen()
    assert error is None and result == _PROXY_CONTENT, (error, result)
    assert guard.blocked == [], f"a lookup or a connection that is not the proxy: {guard.blocked}"


def test_w2_remote_https_endpoint_goes_to_the_https_proxy(guard, monkeypatch) -> None:
    url = f"https://{_REMOTE_HOST}:8443/v1"
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        monkeypatch.setenv("https_proxy", proxy.url)
        result, error = _ask(_cfg(url))
    # urllib asks the proxy for a tunnel. The fake proxy refuses it.
    assert [(r["method"], r["target"]) for r in proxy.requests] == [("CONNECT", f"{_REMOTE_HOST}:8443")], proxy.seen()
    assert error is not None, f"no LLMError when the proxy refuses the tunnel. The result is {result!r}"
    assert _FAKE_KEY not in str(error)
    assert guard.blocked == [], f"a connection went to an address that is not the proxy: {guard.blocked}"


@pytest.mark.parametrize("name", ["no_proxy", "NO_PROXY"])
def test_w2_no_proxy_for_the_remote_host_skips_the_proxy(guard, monkeypatch, name) -> None:
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        monkeypatch.setenv("http_proxy", proxy.url)
        monkeypatch.setenv(name, _REMOTE_HOST)
        result, error = _ask(_cfg(_REMOTE_URL))
    assert proxy.requests == [], f"the fake proxy got a request for a host in no_proxy: {proxy.seen()}"
    # The guard refused the direct connection. Nothing went out.
    assert error is not None, f"no LLMError for a refused connection. The result is {result!r}"
    assert guard.blocked and all(_REMOTE_HOST in item for item in guard.blocked), guard.blocked


def test_w2_system_proxy_settings_are_used_for_a_remote_endpoint(guard) -> None:
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        guard.use_system_proxy(proxy, bypass=False)
        result, error = _ask(_cfg(_REMOTE_URL))
    assert [r["target"] for r in proxy.requests] == [f"{_REMOTE_URL}/chat/completions"], proxy.seen()
    assert error is None and result == _PROXY_CONTENT, (error, result)
    assert guard.blocked == [], guard.blocked


def test_w2_system_bypass_list_is_used_for_a_remote_endpoint(guard) -> None:
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        # The bypass list of the system names the host.
        guard.use_system_proxy(proxy, bypass=True)
        result, error = _ask(_cfg(_REMOTE_URL))
    assert proxy.requests == [], f"the fake proxy got a request for a host in the bypass list: {proxy.seen()}"
    assert error is not None, f"no LLMError for a refused connection. The result is {result!r}"
    assert guard.blocked and all(_REMOTE_HOST in item for item in guard.blocked), guard.blocked


# ---------------------------------------------------------------------------
# W3: the rule of section T stays with a proxy
# ---------------------------------------------------------------------------


def _assert_t1c_text(text: str, status: int) -> None:
    assert "redirect" in text.lower(), f"the text does not say that the answer is a redirect: {text}"
    assert re.search(rf"(?<!\d){status}(?!\d)", text), f"the text does not give the status code {status}: {text}"
    assert _NOT_FOLLOW.search(text), f"the text does not say that ARRI does not follow redirects: {text}"
    for name in ("LLM_BASE_URL", "base_url", "ARRI_LLM_CONFIG"):
        assert name in text, f"the text does not name {name}: {text}"
    assert _FAKE_KEY not in text, "the error text holds the key"


@pytest.mark.parametrize("status", _REDIRECTS)
def test_w3_local_endpoint_with_a_proxy_follows_no_redirect(guard, monkeypatch, status) -> None:
    with _Server(200, _model_answer(_NEW_ADDRESS_CONTENT)) as target, _Server() as model, _fake_proxy() as proxy:
        guard.allow(target, model, proxy)
        model.status = status
        model.headers = {"Location": f"{target.url}{_CHAT_PATH}"}
        _set_proxy(monkeypatch, proxy)
        result, error = _ask(_cfg(model.base_url))
        assert proxy.requests == [], f"the fake proxy got a request: {proxy.seen()}"
        assert target.requests == [], f"the new address got a request: {target.seen()}"
        assert len(model.requests) == 1, f"the endpoint did not get one request: {model.seen()}"
    assert error is not None, f"HTTP {status}: no LLMError. The result is {result!r}"
    _assert_t1c_text(str(error), status)
    assert guard.blocked == [], guard.blocked


@pytest.mark.parametrize("status", [302, 307])
def test_w3_remote_endpoint_through_the_proxy_follows_no_redirect(guard, monkeypatch, status) -> None:
    with _Server(200, _model_answer(_NEW_ADDRESS_CONTENT)) as target, _Server() as proxy:
        guard.allow(target, proxy)
        # The proxy gives the redirect answer of the remote endpoint.
        proxy.status = status
        proxy.headers = {"Location": f"{target.url}{_CHAT_PATH}"}
        monkeypatch.setenv("http_proxy", proxy.url)
        result, error = _ask(_cfg(_REMOTE_URL))
        assert len(proxy.requests) == 1, f"the fake proxy did not get one request: {proxy.seen()}"
        assert target.requests == [], f"the new address got a request: {target.seen()}"
    assert error is not None, f"HTTP {status}: no LLMError. The result is {result!r}"
    _assert_t1c_text(str(error), status)
    assert guard.blocked == [], guard.blocked


# ---------------------------------------------------------------------------
# W4: the decision follows LLMConfig.is_local
# ---------------------------------------------------------------------------


def test_w4_route_follows_is_local_true(guard, monkeypatch) -> None:
    # The address is remote by T2b. The replaced property says local. Thus
    # the request goes directly to the address, and the guard refuses it.
    monkeypatch.setattr(LLMConfig, "is_local", property(lambda self: True))
    with _fake_proxy() as proxy:
        guard.allow(proxy)
        _set_proxy(monkeypatch, proxy)
        result, error = _ask(_cfg(_REMOTE_URL))
    assert proxy.requests == [], f"the fake proxy got the request of an endpoint that is_local calls local: {proxy.seen()}"
    assert error is not None, f"no LLMError for a refused connection. The result is {result!r}"
    assert guard.blocked and all(_REMOTE_HOST in item for item in guard.blocked), guard.blocked


def test_w4_route_follows_is_local_false(guard, monkeypatch) -> None:
    # The address is local by T2a. The replaced property says remote. Thus
    # the proxy handling of urllib applies.
    monkeypatch.setattr(LLMConfig, "is_local", property(lambda self: False))
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        monkeypatch.setenv("http_proxy", proxy.url)
        result, error = _ask(_cfg(model.base_url))
        assert model.requests == [], f"the model server got a direct request: {model.seen()}"
        assert [r["target"] for r in proxy.requests] == [f"{model.base_url}/chat/completions"], proxy.seen()
    assert error is None and result == _PROXY_CONTENT, (error, result)
    assert guard.blocked == [], guard.blocked


# ---------------------------------------------------------------------------
# W5: no global change
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("where", ["local", "remote"])
def test_w5_environment_and_global_opener_do_not_change(guard, monkeypatch, where) -> None:
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        _set_proxy(monkeypatch, proxy)
        monkeypatch.setenv("no_proxy", "judge-unrelated.invalid")
        opener = urllib.request.build_opener()
        monkeypatch.setattr(urllib.request, "_opener", opener)
        env_before = dict(os.environ)
        _ask(_cfg(model.base_url if where == "local" else _REMOTE_URL))
        env_after = dict(os.environ)
    changed = sorted(k for k in set(env_before) | set(env_after) if env_before.get(k) != env_after.get(k))
    assert not changed, f"the AI request changed os.environ: {changed}"
    assert urllib.request._opener is opener, "the AI request changed the global opener of urllib"
    assert guard.blocked == [], guard.blocked


def test_w5_urlopen_still_uses_the_proxy_after_a_local_request(guard, monkeypatch) -> None:
    with _model_server() as model, _Server(200, b"{}") as other, _fake_proxy() as proxy:
        guard.allow(model, other, proxy)
        _set_proxy(monkeypatch, proxy)
        # This test does not examine the route of the AI request (W1 does).
        _ask(_cfg(model.base_url))
        # The standard function of urllib. main.py uses it for Microsoft Graph.
        with urllib.request.urlopen(f"{other.url}/judge-urlopen", timeout=20) as response:
            response.read()
        assert other.requests == [], f"urlopen did not use the proxy: {other.seen()}"
        assert f"{other.url}/judge-urlopen" in [r["target"] for r in proxy.requests], proxy.seen()
    assert guard.blocked == [], guard.blocked


class _FakeToken:
    token = "judge-fake-graph-token-4w"


class _FakeCredential:
    def get_token(self, *scopes, **kwargs):
        return _FakeToken()


def test_w5_graph_request_still_uses_the_proxy_after_a_local_request(guard, monkeypatch) -> None:
    main = importlib.import_module("arri.main")
    with _model_server() as model, _fake_proxy() as proxy:
        guard.allow(model, proxy)
        _set_proxy(monkeypatch, proxy)
        # This test does not examine the route of the AI request (W1 does).
        _ask(_cfg(model.base_url))
        count = main.get_group_member_count(_FakeCredential(), "judge-group")
        # urllib asks the proxy for a tunnel to Microsoft Graph. The fake
        # proxy refuses it. Nothing goes out of the machine.
        tunnels = [r["target"] for r in proxy.requests if r["method"] == "CONNECT"]
        assert tunnels == ["graph.microsoft.com:443"], proxy.seen()
    # CR-17 P5 (J11): a failed count is None (unknown), not 0.
    assert count is None, count
    assert guard.blocked == [], f"the Graph request did not use the proxy: {guard.blocked}"


# ---------------------------------------------------------------------------
# W6: the higher paths
# ---------------------------------------------------------------------------


def _child_proxy_env(proxy: _Server) -> dict[str, str]:
    """
    Give the environment additions of a child process: the fake key and the
    six proxy variables. The helper of the suite sets NO_PROXY and no_proxy
    to "*". An empty value is the same as no value for urllib.
    """
    env = {"LLM_API_KEY": _FAKE_KEY, "NO_PROXY": "", "no_proxy": ""}
    env.update({name: proxy.url for name in _PROXY_NAMES})
    return env


def test_w6_cli_ai_step_uses_no_proxy_for_a_local_endpoint() -> None:
    # The input selects all subscriptions and the first principal. It says
    # yes to the AI step with the loopback endpoint, and no to the PDF. The
    # last N was for the remediation question (removed in CR-18).
    stdin = js.SUBS_ALL + "1\ny\nN\nN\n"
    with js.FakeModel() as fake, _fake_proxy() as proxy:
        run = sb.run_demo(stdin, llm_config=fake.llm_config(), extra_env=_child_proxy_env(proxy))
        assert proxy.requests == [], f"the fake proxy got a request: {proxy.seen()}"
        assert len(fake.requests) == 1, run.detail()
        assert fake.requests[0]["path"] == _CHAT_PATH and fake.requests[0]["has_authorization"], fake.requests[0]["path"]
    bad = js.bad_network_events(run.events, fake.port)
    assert not bad, f"network use that is not the endpoint: {bad[:5]}"
    assert run.returncode == 0, run.detail()
    assert "Traceback" not in run.stdout + run.stderr, run.detail()
    assert "Error enriching" not in run.stdout, run.detail()
    assert _FAKE_KEY not in run.stdout + run.stderr


@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


def test_w6_mcp_enrich_uses_no_proxy_for_a_local_endpoint(iso) -> None:
    path, _ = mt._report(iso)
    with js.FakeModel() as fake, _fake_proxy() as proxy:
        iso.use_model(fake)
        iso.mp.setenv("LLM_API_KEY", _FAKE_KEY)
        # The isolation sets NO_PROXY to "*". Remove it, and set the six
        # proxy variables.
        iso.mp.delenv("NO_PROXY", raising=False)
        iso.mp.delenv("no_proxy", raising=False)
        _set_proxy(iso.mp, proxy)
        # The settings of the machine are never read.
        for name in _SYSTEM_GET:
            if hasattr(urllib.request, name):
                iso.mp.setattr(urllib.request, name, lambda: {})
        for name in _SYSTEM_BYPASS:
            if hasattr(urllib.request, name):
                iso.mp.setattr(urllib.request, name, lambda host: False)
        data = mt.call_ok(
            "azure_rbac_enrich", {"report_id": path.stem, "principal_ids": [js.DEMO_OWNER_ID], "dry_run": False}
        )
        assert proxy.requests == [], f"the fake proxy got a request: {proxy.seen()}"
        assert len(fake.requests) == 1, fake.requests
    assert not data.get("errors"), data.get("errors")
    assert js.DEMO_OWNER_ID in json.dumps(data.get("enriched")), data.get("enriched")
    assert _FAKE_KEY not in json.dumps(data)


def test_w6_model_run_uses_no_proxy_for_a_local_endpoint() -> None:
    def args(base: Path) -> list[str]:
        return ["--out", str(base / "out" / "run.json"), "--principals", "1"]

    with js.FakeModel() as fake, _fake_proxy() as proxy:
        run = sb.run_module("arri.model_run", args, llm_config=fake.llm_config(), extra_env=_child_proxy_env(proxy))
        assert proxy.requests == [], f"the fake proxy got a request: {proxy.seen()}"
        assert len(fake.requests) == 1, run.detail()
    bad = js.bad_network_events(run.events, fake.port)
    assert not bad, f"network use that is not the endpoint: {bad[:5]}"
    assert run.returncode == 0, run.detail()
    assert "Traceback" not in run.text, run.detail()
    principals = json.loads((run.out_dir / "run.json").read_text(encoding="utf-8"))["principals"]
    assert [p["ok"] for p in principals] == [True], principals
    assert _FAKE_KEY not in run.text
