"""
Judge tests for section T of the stage 4 contract (change request CR-7).

T1: ARRI does not follow a redirect in the AI request.
T2: what ARRI calls a local endpoint (an address rule with fixed ranges).

How the T1 tests operate:
- Two HTTP servers on 127.0.0.1. The first server is the configured
  endpoint. It answers the POST with a redirect to the second server. The
  second server records each request that it gets, and it answers as a
  model. Thus a request that follows the redirect is visible, and the
  answer of the new address is visible when the code uses it.
- The key is a fake text. No test reads LLM_API_KEY.
- No request goes to the internet, in a pass and in a fail. The function
  tests replace socket.getaddrinfo and socket.socket.connect: only a
  loopback host gets through, and each other attempt is recorded. The other
  tests use the guard of the suite (loopback only). Each test that makes a
  request removes the proxy variables and sets NO_PROXY to "*".
- T1f: the rule is tested at complete_json and complete_json_with_usage, and
  through three higher paths, each one time with HTTP 302: the AI step of a
  demo scan, the MCP tool azure_rbac_enrich, and `python -m arri.model_run`.

How the T2 tests operate:
- The expected value of each host is a literal in this file (T2d). No test
  computes it with the ipaddress module.
- Each T2 test replaces the lookup and connect functions of the socket
  module. A call of one of them fails the test (T2c).

Readings of the contract (they are also in the judge report):
- T1a, "no request to the new address": the second server gets no request
  of any method. The tests also accept no DNS lookup and no connection for
  a host that is not loopback.
- T1c: the text has the word "redirect", the status code as a number, a
  negation near the word "follow", and the three names LLM_BASE_URL,
  base_url and ARRI_LLM_CONFIG. The sentence is not fixed.
- T1d: the tests look for the secret parts of the new address (user name,
  password, query, fragment) and for the fake key. If the text shows the
  host and port of the new address, it must show scheme, host, port and path
  only. An address with an @ outside its host part is not shown.
- T1d, the body of the redirect answer: many servers put the new address in
  the body. The reading: the secret parts of the new address are not in the
  error text also when the body of the redirect answer repeats them.
- T1e: HTTP 200 gives the object of the model, and HTTP 500 gives the error
  of today with no redirect text.
- T2a, T2c: a text that the ipaddress module does not read as an address
  (`127.1`, `2130706433`) is a host name, and thus remote, as today.
- T2e: the proof for "each user follows the rule" is missing_settings and
  the plan of the engine, with the address 203.0.113.9. The other users are
  not tested here, because they need a request to that address.
"""

from __future__ import annotations

import importlib
import importlib.util
import ipaddress
import json
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_4_ai_request", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

# Use the MCP helpers of the stage 3a MCP tests (call_ok and _report).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_4_ai_request", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

from arri.llm_client import LLMConfig, LLMError  # noqa: E402

_ENRICH = "azure_rbac_enrich"
_FAKE_KEY = "judge-fake-key-not-a-secret-4t"
_REDIRECTS = [301, 302, 303, 307, 308]
_CHAT_PATH = "/v1/chat/completions"

# The secret parts of a new address. No part must be in a message.
_USER = "judge-user-4t"
_PASSWORD = "judge-password-4t"
_QUERY_NAME = "judge-query-name-4t"
_QUERY_VALUE = "judge-query-value-4t"
_FRAGMENT = "judge-fragment-4t"
_SECRET_PARTS = (_USER, _PASSWORD, _QUERY_NAME, _QUERY_VALUE, _FRAGMENT)

# The second server puts this text in its answer.
_NEW_ADDRESS_TEXT = "judge: this is the answer of the new address"


# ---------------------------------------------------------------------------
# The two loopback servers
# ---------------------------------------------------------------------------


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


_NEW_ADDRESS_ANSWER = _model_answer({"capability_summary": _NEW_ADDRESS_TEXT, "remediation_actions": []})


class _Server:
    """
    An HTTP server on 127.0.0.1. It records each request of each method, and
    it gives one fixed answer.
    """

    def __init__(self, status: int = 200, headers: dict[str, str] | None = None, body: bytes = b""):
        self.status = status
        self.headers = dict(headers or {})
        self.body = body
        self.requests: list[dict[str, Any]] = []
        self.port = 0
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def __enter__(self) -> "_Server":
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # Keep the test output clean.
                return

            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                data = self.rfile.read(length) if length else b""
                record = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {name.lower(): value for name, value in self.headers.items()},
                    "body": data,
                }
                with owner._lock:
                    owner.requests.append(record)
                self.send_response(owner.status)
                for name, value in owner.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(owner.body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(owner.body)

            do_GET = do_POST = do_HEAD = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _answer

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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
            f"{r['method']} {r['path'].split('?')[0]} (Authorization header: {'authorization' in r['headers']})"
            for r in self.requests
        ]


def _new_address_server() -> _Server:
    return _Server(200, body=_NEW_ADDRESS_ANSWER)


def _location(kind: str, port: int) -> str:
    """Give the Location value of a redirect to the second server."""
    if kind == "other_port":
        return f"http://127.0.0.1:{port}{_CHAT_PATH}"
    if kind == "other_host_name":
        return f"http://localhost:{port}{_CHAT_PATH}"
    if kind == "query":
        return f"http://127.0.0.1:{port}{_CHAT_PATH}?{_QUERY_NAME}={_QUERY_VALUE}"
    if kind == "user_info_and_query":
        return (
            f"http://{_USER}:{_PASSWORD}@127.0.0.1:{port}{_CHAT_PATH}"
            f"?{_QUERY_NAME}={_QUERY_VALUE}#{_FRAGMENT}"
        )
    if kind == "at_outside_the_host":
        return f"http://127.0.0.1:{port}/v1/{_USER}@{_PASSWORD}/chat"
    raise AssertionError(kind)


def _redirect(first: _Server, status: int, location: str, body: bytes = b"") -> None:
    first.status = status
    first.headers = {"Location": location}
    first.body = body


def _config_body(first: _Server) -> dict:
    """Give an ARRI_LLM_CONFIG file body that points at the first server."""
    return {
        "base_url": first.base_url,
        "model": js.FAKE_MODEL_NAME,
        "max_tokens": 777,
        "temperature": 0.0,
        "timeout_seconds": 30,
    }


def _assert_one_post_with_the_key(first: _Server) -> None:
    """The configured endpoint must get the request. If not, the test proves nothing."""
    assert first.requests, "the configured endpoint got no request"
    for request in first.requests:
        assert request["method"] == "POST" and request["path"] == _CHAT_PATH, first.seen()
        assert request["headers"].get("authorization") == f"Bearer {_FAKE_KEY}", (
            "the request to the configured endpoint has no Authorization header with the fake key"
        )


def _assert_nothing_went_to(target: _Server) -> None:
    assert target.requests == [], f"the new address got a request: {target.seen()}"


def _assert_no_secret(text: str, where: str) -> None:
    assert _FAKE_KEY not in text, f"{where} holds the key"
    for part in _SECRET_PARTS:
        assert part not in text, f"{where} holds the part {part!r} of the new address"


# ---------------------------------------------------------------------------
# The isolation of the function tests
# ---------------------------------------------------------------------------

_LOOPBACK_NAMES = {"127.0.0.1", "localhost", "::1"}


class _Net:
    """The record of each network attempt that did not go to a loopback host."""

    def __init__(self) -> None:
        self.blocked: list[str] = []


@pytest.fixture
def net(monkeypatch, tmp_path) -> _Net:
    """
    Remove the proxy, LLM and ARRI variables, and let sockets go to loopback
    hosts only.
    """
    for key in list(os.environ):
        if "proxy" in key.lower() or key.startswith(("LLM_", "ARRI_")):
            monkeypatch.delenv(key, raising=False)
    # T1: the loop removes ARRI_STATE_DIR. Keep the state folder temporary.
    monkeypatch.setenv("ARRI_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")

    record = _Net()
    real_getaddrinfo = socket.getaddrinfo
    real_connect = socket.socket.connect

    def getaddrinfo(host, *args, **kwargs):
        name = host.decode("ascii", "replace") if isinstance(host, bytes) else host
        if isinstance(name, str) and name.lower() in _LOOPBACK_NAMES:
            return real_getaddrinfo(host, *args, **kwargs)
        record.blocked.append(f"lookup of {name!r}")
        # The error text does not hold the host name. Thus the guard puts no
        # part of an address into an error text of ARRI.
        raise socket.gaierror("judge guard: this host is not a loopback host")

    def connect(self, address, *args, **kwargs):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            try:
                loopback = ipaddress.ip_address(str(address[0]).split("%")[0]).is_loopback
            except (ValueError, IndexError, TypeError):
                loopback = False
            if not loopback:
                record.blocked.append(f"connection to {address!r}")
                raise ConnectionRefusedError("judge guard: this address is not a loopback address")
        return real_connect(self, address, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", connect)
    return record


def _cfg(first: _Server) -> LLMConfig:
    return LLMConfig(
        base_url=first.base_url,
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


def _redirect_error(first: _Server, status: int) -> str:
    """Make the request. Require an LLMError (T1b). Give its text."""
    result, error = _ask(_cfg(first))
    assert error is not None, f"HTTP {status}: no LLMError. The result is {result!r}"
    return str(error)


# ---------------------------------------------------------------------------
# T1a: no request goes to the new address
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["other_port", "other_host_name", "user_info_and_query"])
@pytest.mark.parametrize("status", _REDIRECTS)
def test_t1a_no_request_goes_to_the_new_address(net, status, kind) -> None:
    with _new_address_server() as target, _Server() as first:
        _redirect(first, status, _location(kind, target.port))
        _ask(_cfg(first))
        _assert_one_post_with_the_key(first)
        _assert_nothing_went_to(target)
    assert net.blocked == [], f"ARRI tried to get to a host that is not the endpoint: {net.blocked}"


# ---------------------------------------------------------------------------
# T1b: the result is an LLMError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("function", ["complete_json", "complete_json_with_usage"])
@pytest.mark.parametrize("status", _REDIRECTS)
def test_t1b_redirect_gives_an_llm_error(net, status, function) -> None:
    with _new_address_server() as target, _Server() as first:
        _redirect(first, status, _location("other_port", target.port))
        result, error = _ask(_cfg(first), function)
        _assert_one_post_with_the_key(first)
    assert error is not None, f"HTTP {status}: {function} gave no LLMError. The result is {result!r}"
    assert _NEW_ADDRESS_TEXT not in str(error)


# ---------------------------------------------------------------------------
# T1c: the parts of the error text
# ---------------------------------------------------------------------------

_NOT_FOLLOW = re.compile(
    r"\b(not|never|no)\b[^.]{0,60}\bfollow|\bfollow\w*\b[^.]{0,60}\b(not|never)\b", re.IGNORECASE
)


@pytest.mark.parametrize("status", _REDIRECTS)
def test_t1c_error_text_tells_the_redirect_and_what_to_do(net, status) -> None:
    with _new_address_server() as target, _Server() as first:
        _redirect(first, status, _location("other_port", target.port))
        text = _redirect_error(first, status)
    assert "redirect" in text.lower(), f"the text does not say that the answer is a redirect: {text}"
    assert re.search(rf"(?<!\d){status}(?!\d)", text), f"the text does not give the status code {status}: {text}"
    assert _NOT_FOLLOW.search(text), f"the text does not say that ARRI does not follow redirects: {text}"
    for name in ("LLM_BASE_URL", "base_url", "ARRI_LLM_CONFIG"):
        assert name in text, f"the text does not name {name}: {text}"


# ---------------------------------------------------------------------------
# T1d: the error text holds no key and no secret part of the new address
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", _REDIRECTS)
def test_t1d_error_text_hides_the_secret_parts_of_the_new_address(net, capsys, status) -> None:
    with _new_address_server() as target, _Server() as first:
        _redirect(first, status, _location("user_info_and_query", target.port))
        text = _redirect_error(first, status)
        port = target.port
    _assert_no_secret(text, "the error text")
    if f":{port}" in text:
        # The text shows the new address. It must be the safe form.
        assert f"http://127.0.0.1:{port}{_CHAT_PATH}" in text, f"the new address is not in the safe form: {text}"
    shown = capsys.readouterr()
    _assert_no_secret(shown.out + shown.err, "the output")


@pytest.mark.parametrize("status", [302, 307])
def test_t1d_new_address_that_cannot_be_made_safe_is_not_shown(net, capsys, status) -> None:
    with _new_address_server() as target, _Server() as first:
        _redirect(first, status, _location("at_outside_the_host", target.port))
        text = _redirect_error(first, status)
    # The new address has an @ outside its host part. The two texts are the
    # parts of its path before and after the @.
    for part in (_USER, _PASSWORD):
        assert part not in text, f"the error text shows the part {part!r} of an address that is not safe: {text}"
    assert _FAKE_KEY not in text
    shown = capsys.readouterr()
    _assert_no_secret(shown.out + shown.err, "the output")


@pytest.mark.parametrize("status", [301, 307])
def test_t1d_new_address_in_the_redirect_body_is_not_shown(net, status) -> None:
    with _new_address_server() as target, _Server() as first:
        location = _location("query", target.port)
        body = f'<html><a href="{location}">The document has moved.</a></html>'.encode("utf-8")
        _redirect(first, status, location, body)
        text = _redirect_error(first, status)
    _assert_no_secret(text, "the error text")


# ---------------------------------------------------------------------------
# T1e: an answer that is not a redirect is handled as before
# ---------------------------------------------------------------------------


def test_t1e_http_200_gives_the_object_of_the_model(net) -> None:
    content = {"judge": "the answer of the endpoint"}
    with _Server(200, body=_model_answer(content)) as first:
        result, error = _ask(_cfg(first))
        _assert_one_post_with_the_key(first)
        assert len(first.requests) == 1, first.seen()
        sent = json.loads(first.requests[0]["body"].decode("utf-8"))
    assert error is None, f"LLMError for HTTP 200: {error}"
    assert result == content, result
    assert sent["model"] == js.FAKE_MODEL_NAME and len(sent["messages"]) == 2, sorted(sent)
    assert net.blocked == [], net.blocked


def test_t1e_http_500_gives_the_error_of_today(net) -> None:
    with _Server(500, body=b'{"error": {"message": "judge failure"}}') as first:
        result, error = _ask(_cfg(first))
        _assert_one_post_with_the_key(first)
        assert len(first.requests) == 1, first.seen()
    assert error is not None, f"no LLMError for HTTP 500. The result is {result!r}"
    text = str(error)
    assert "HTTP 500" in text and "judge failure" in text, text
    assert "redirect" not in text.lower(), text
    assert _FAKE_KEY not in text


# ---------------------------------------------------------------------------
# T1f and T1b: the higher paths that make the AI request
# ---------------------------------------------------------------------------


@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


def test_t1f_cli_ai_step_follows_no_redirect() -> None:
    # The input selects all subscriptions and the first principal. It says
    # yes to the AI step with the loopback endpoint, and no to the PDF. The
    # last N was for the remediation question (removed in CR-18).
    stdin = js.SUBS_ALL + "1\ny\nN\nN\n"
    with _new_address_server() as target, _Server() as first:
        _redirect(first, 302, _location("query", target.port))
        run = sb.run_demo(stdin, llm_config=_config_body(first), extra_env={"LLM_API_KEY": _FAKE_KEY})
        _assert_one_post_with_the_key(first)
        _assert_nothing_went_to(target)
    assert len(first.requests) == 1, first.seen()
    bad = js.bad_network_events(run.events, first.port)
    assert not bad, f"network use that is not the endpoint: {bad[:5]}"

    # T1b: the AI step handles the error as it handles other errors today.
    assert run.returncode == 0, run.detail()
    assert "Traceback" not in run.stdout + run.stderr, run.detail()
    errors = [line for line in run.stdout.splitlines() if "Error enriching demo-owner" in line]
    assert len(errors) == 1, run.detail()
    assert "redirect" in errors[0].lower() and "302" in errors[0], errors[0]
    assert "No AI capability summaries were generated." in run.stdout, run.detail()

    # The scan and the report are not affected.
    assert len(run.reports) == 1, run.detail()
    report_text = run.reports[0].read_text(encoding="utf-8")
    report = json.loads(report_text)
    owner = next(p for p in report["principals"] if p["id"] == js.DEMO_OWNER_ID)
    assert not owner.get("capability_summary"), owner.get("capability_summary")
    assert _NEW_ADDRESS_TEXT not in report_text + run.stdout

    _assert_no_secret(run.stdout + run.stderr, "the output of the scan")
    _assert_no_secret(report_text, "the report")


def test_t1f_mcp_enrich_follows_no_redirect(iso) -> None:
    path, _ = mt._report(iso)
    with _new_address_server() as target, _Server() as first:
        _redirect(first, 302, _location("query", target.port))
        config = iso.tmp / "llm_redirect.json"
        config.write_text(json.dumps(_config_body(first)), encoding="utf-8")
        iso.mp.setenv("ARRI_LLM_CONFIG", str(config))
        iso.mp.setenv("LLM_API_KEY", _FAKE_KEY)
        # The check of the isolation accepts loopback use of this port only.
        iso.fake = first
        data = mt.call_ok(_ENRICH, {"report_id": path.stem, "principal_ids": [js.DEMO_OWNER_ID], "dry_run": False})
        _assert_one_post_with_the_key(first)
        _assert_nothing_went_to(target)
    assert len(first.requests) == 1, first.seen()
    assert set(data["errors"]) == {js.DEMO_OWNER_ID}, data
    assert data["enriched"] == [], data["enriched"]
    text = str(data["errors"][js.DEMO_OWNER_ID])
    assert "redirect" in text.lower() and "302" in text, text
    report_text = path.read_text(encoding="utf-8")
    _assert_no_secret(json.dumps(data), "the result of the tool")
    _assert_no_secret(report_text, "the report")
    assert _NEW_ADDRESS_TEXT not in report_text + json.dumps(data)


def test_t1f_model_run_follows_no_redirect() -> None:
    def args(base: Path) -> list[str]:
        return ["--out", str(base / "out" / "run.json"), "--principals", "1"]

    with _new_address_server() as target, _Server() as first:
        _redirect(first, 302, _location("query", target.port))
        run = sb.run_module(
            "arri.model_run", args, llm_config=_config_body(first), extra_env={"LLM_API_KEY": _FAKE_KEY}
        )
        _assert_one_post_with_the_key(first)
        _assert_nothing_went_to(target)
    assert len(first.requests) == 1, first.seen()
    bad = js.bad_network_events(run.events, first.port)
    assert not bad, f"network use that is not the endpoint: {bad[:5]}"

    # As for other errors of the endpoint: each principal failed, thus the
    # exit code is 1, and the output file is written.
    assert run.returncode == 1, run.detail()
    assert "Traceback" not in run.text, run.detail()
    out_file = run.out_dir / "run.json"
    assert out_file.is_file(), "the tool wrote no output file\n" + run.detail()
    out_text = out_file.read_text(encoding="utf-8")
    principals = json.loads(out_text)["principals"]
    assert [p["ok"] for p in principals] == [False], principals
    error = str(principals[0]["error"])
    assert "redirect" in error.lower() and "302" in error, error
    _assert_no_secret(run.text, "the output of the tool")
    _assert_no_secret(out_text, "the output file")
    assert _NEW_ADDRESS_TEXT not in out_text + run.text


# ---------------------------------------------------------------------------
# T2: what ARRI calls a local endpoint
# ---------------------------------------------------------------------------

_ALL_F = "ffff:ffff:ffff:ffff:ffff:ffff:ffff"

# T2a: each of these hosts is local. The values are fixed here (T2d).
_LOCAL_HOSTS = [
    # Machine host names. Letter case is not important.
    "localhost",
    "LOCALHOST",
    "LocalHost",
    "0.0.0.0",
    "host.docker.internal",
    "Host.Docker.INTERNAL",
    # Loopback: 127.0.0.0/8 and ::1.
    "127.0.0.0",
    "127.0.0.1",
    "127.255.255.255",
    "[::1]",
    # RFC 1918: the first and the last address of each range.
    "10.0.0.0",
    "10.255.255.255",
    "172.16.0.0",
    "172.31.255.255",
    "192.168.0.0",
    "192.168.255.255",
    # Link-local: 169.254.0.0/16 and fe80::/10.
    "169.254.0.0",
    "169.254.255.255",
    "[fe80::]",
    f"[febf:{_ALL_F}]",
    # IPv6 unique local: fc00::/7.
    "[fc00::]",
    f"[fdff:{_ALL_F}]",
    # An IPv4-mapped IPv6 address of a local IPv4 address.
    "[::ffff:127.0.0.1]",
    "[::ffff:10.0.0.1]",
    "[::ffff:172.31.255.255]",
    "[::ffff:192.168.1.5]",
    "[::ffff:169.254.1.1]",
    "[::FFFF:10.0.0.1]",
]

# T2b and T2c: each of these hosts is remote.
_REMOTE_HOSTS = [
    # One address before and one address after each local range.
    "126.255.255.255",
    "128.0.0.0",
    "9.255.255.255",
    "11.0.0.0",
    "172.15.255.255",
    "172.32.0.0",
    "192.167.255.255",
    "192.169.0.0",
    "169.253.255.255",
    "169.255.0.0",
    "[::2]",
    f"[fe7f:{_ALL_F}]",
    "[fec0::]",
    f"[fbff:{_ALL_F}]",
    "[fe00::]",
    # T2b: the documentation ranges.
    "192.0.2.0",
    "192.0.2.255",
    "198.51.100.0",
    "198.51.100.255",
    "203.0.113.0",
    "203.0.113.9",
    "203.0.113.255",
    # T2b: the benchmark range 198.18.0.0/15.
    "198.18.0.0",
    "198.19.255.255",
    # T2b: the reserved range 240.0.0.0/4.
    "240.0.0.0",
    "255.255.255.255",
    # T2b: 0.0.0.0/8 except the one address 0.0.0.0.
    "0.0.0.1",
    "0.255.255.255",
    # T2b: 192.0.0.0/24.
    "192.0.0.0",
    "192.0.0.255",
    # T2b: the IPv6 documentation range, and the address ::.
    "[2001:db8::]",
    "[2001:db8::1]",
    f"[2001:db8:{_ALL_F[5:]}]",
    "[::]",
    # T2b: 100.64.0.0/10 stays remote.
    "100.64.0.0",
    "100.127.255.255",
    # Public addresses.
    "8.8.8.8",
    "[2606:4700::1111]",
    # An IPv4-mapped IPv6 address of a remote IPv4 address.
    "[::ffff:8.8.8.8]",
    "[::ffff:203.0.113.9]",
    "[::ffff:198.18.0.1]",
    "[::ffff:100.64.0.1]",
    "[::ffff:0.0.0.1]",
    "[::ffff:240.0.0.1]",
    # T2c: host names, also names that start with digits.
    "example.com",
    "10.example.com",
    "192.168.1.5.example.com",
    "127.0.0.1.example.com",
    "169.254.example.com",
    "localhost.example.com",
    "host.docker.internal.example.com",
    "my-localhost",
    "LOCALHOST.EXAMPLE.COM",
    "server.internal",
    # A text that is not an address in the usual form is a host name.
    "127.1",
    "2130706433",
]

_LOOKUP_NAMES = ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr", "getfqdn", "create_connection")


@pytest.fixture
def no_lookup(monkeypatch) -> list[str]:
    """Record each DNS lookup and each connection, and make it fail."""
    calls: list[str] = []

    def blocked(name: str):
        def call(*args, **kwargs):
            calls.append(name)
            raise OSError("judge guard: no lookup and no connection in this test")

        return call

    for name in _LOOKUP_NAMES:
        monkeypatch.setattr(socket, name, blocked(name))
    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, blocked(name))
    return calls


def _url(host: str) -> str:
    return f"http://{host}:8000/v1"


@pytest.mark.parametrize("host", _LOCAL_HOSTS)
def test_t2a_host_is_local(no_lookup, host) -> None:
    cfg = LLMConfig(base_url=_url(host), model="m")
    assert cfg.is_local is True, f"{host}: is_local={cfg.is_local}"
    assert no_lookup == [], f"{host}: the rule used the network: {no_lookup}"


@pytest.mark.parametrize("host", _REMOTE_HOSTS)
def test_t2b_t2c_host_is_remote(no_lookup, host) -> None:
    cfg = LLMConfig(base_url=_url(host), model="m")
    assert cfg.is_local is False, f"{host}: is_local={cfg.is_local}"
    assert no_lookup == [], f"{host}: the rule used the network: {no_lookup}"


# T2e: is_loopback does not change. These are the values of today.
_LOOPBACK_TABLE = [
    ("localhost", True),
    ("LocalHost", True),
    ("0.0.0.0", True),
    ("host.docker.internal", True),
    ("127.0.0.1", True),
    ("127.255.255.255", True),
    ("[::1]", True),
    ("[::ffff:127.0.0.1]", True),
    ("10.0.0.1", False),
    ("192.168.1.5", False),
    ("169.254.1.1", False),
    ("[fe80::1]", False),
    ("[fd00::1]", False),
    ("[::ffff:10.0.0.1]", False),
    ("203.0.113.9", False),
    ("0.0.0.1", False),
    ("[::]", False),
    ("8.8.8.8", False),
    ("10.example.com", False),
]


@pytest.mark.parametrize("host,loopback", _LOOPBACK_TABLE)
def test_t2e_is_loopback_does_not_change(no_lookup, host, loopback) -> None:
    cfg = LLMConfig(base_url=_url(host), model="m")
    assert cfg.is_loopback is loopback, f"{host}: is_loopback={cfg.is_loopback}"
    assert no_lookup == [], no_lookup


@pytest.mark.parametrize(
    "host,label",
    [
        ("10.0.0.5", "local address"),
        ("localhost", "local address"),
        ("example.com", "remote"),
        ("8.8.8.8", "remote"),
    ],
)
def test_t2e_label_text_does_not_change(no_lookup, host, label) -> None:
    cfg = LLMConfig(base_url=_url(host), model="judge-model")
    assert cfg.describe_endpoint() == f"judge-model via {_url(host)} ({label})"
    assert no_lookup == [], no_lookup


# This address is local today. Section T makes it remote.
_CHANGED_HOST = "203.0.113.9"


def test_t2e_label_follows_the_rule(no_lookup) -> None:
    cfg = LLMConfig(base_url=_url(_CHANGED_HOST), model="judge-model")
    assert cfg.describe_endpoint() == f"judge-model via {_url(_CHANGED_HOST)} (remote)"
    assert no_lookup == [], no_lookup


def test_t2e_missing_settings_follows_the_rule(no_lookup) -> None:
    from arri.llm_client import missing_settings

    changed = {"base_url": _url(_CHANGED_HOST), "model": "judge-model"}
    # The endpoint is remote and no key is set. Thus the key is missing.
    assert missing_settings(changed, {}) == ["LLM_API_KEY"]
    assert missing_settings({"model": "judge-model"}, {"LLM_BASE_URL": _url(_CHANGED_HOST)}) == ["LLM_API_KEY"]
    assert missing_settings(changed, {"LLM_API_KEY": _FAKE_KEY}) == []
    # An address that stays local needs no key, as today.
    assert missing_settings({"base_url": _url("10.0.0.5"), "model": "judge-model"}, {}) == []
    assert missing_settings({"base_url": _url("169.254.1.1"), "model": "judge-model"}, {}) == []
    assert no_lookup == [], no_lookup


def test_t2e_engine_plan_follows_the_rule(iso) -> None:
    engine = importlib.import_module("arri.engine")
    _, report = mt._report(iso)

    cfg = LLMConfig(base_url=_url(_CHANGED_HOST), model="judge-model")
    plan = engine.enrichment_plan(report, [js.DEMO_OWNER_ID], cfg)
    assert plan["is_local"] is False, plan["is_local"]
    assert plan["data_leaves_machine"] is True, plan["data_leaves_machine"]
    assert plan["endpoint"] == f"judge-model via {_url(_CHANGED_HOST)} (remote)", plan["endpoint"]

    cfg = LLMConfig(base_url=_url("10.0.0.5"), model="judge-model")
    plan = engine.enrichment_plan(report, [js.DEMO_OWNER_ID], cfg)
    assert plan["is_local"] is True and plan["data_leaves_machine"] is True, plan

    net_events = [e for e in iso.events() if e["kind"] in ("connect", "getaddrinfo", "loopback")]
    assert not net_events, f"the plan used the network: {net_events[:3]}"


@pytest.mark.parametrize(
    "base_url",
    ["http://[::1", "http://10.0.0.5:8000/v1@judge", "http://10.0.0.5:8000/v1?next=@judge"],
    ids=["not_a_url", "at_in_the_path", "at_in_the_query"],
)
def test_t2f_bad_url_text_is_not_local(no_lookup, base_url) -> None:
    from arri.llm_client import missing_settings

    # The address 10.0.0.5 and the address ::1 are local. The text is not a
    # correct URL, or it has an @ outside its host part. Thus it is not local,
    # and the key is missing.
    assert missing_settings({"base_url": base_url, "model": "judge-model"}, {}) == ["LLM_API_KEY"]
    assert no_lookup == [], no_lookup
