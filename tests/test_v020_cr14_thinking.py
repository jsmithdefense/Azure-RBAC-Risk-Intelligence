"""
Judge tests for the thinking-model fixes of v0.2.0 CR-14 (lead rulings K16
to K18, "Thinking models" of the CR-14 contract).
- K16: a chat request to the packaged "ollama" preset base_url (after the
  trailing slash is removed) has "reasoning_effort": "none". A request to
  any other endpoint has no reasoning_effort key. Nothing else changes.
- K17: empty content with finish_reason "length" is an LLMError. ARRI does
  not use the reasoning or reasoning_content text as the answer. Empty
  content with an other finish_reason keeps the CR-13 behaviour.
- K18: the "did not send correct JSON" error gives the finish_reason and
  the last 200 characters of the answer. With "length", it says that the
  answer stopped at the token limit (with max_tokens), and it does not say
  "Use a larger model". The GUI shows the text with no key and no tenant ID.

The tests use the seams of tests/test_v020_cr14.py and
tests/test_v020_explain.py (the "ex" fixture, the loopback ModelServer,
the guard). They call no real model and no Azure. Two seams carry the
request to the preset URL http://localhost:11434/v1 with no network:
- llm_client._open_no_redirect (the opener of CR-13 that _post_chat uses):
  a fake opener records the request body and gives a chat reply.
- config_loader.packaged_llm_presets() (the CR-14 K1c interface): one
  test replaces it, so the "ollama" preset points to a loopback server.

How the judge reads the rulings (assumptions where a ruling is silent):
- K16: the endpoint is compared with the preset base_url as text after
  the trailing slash is removed (as K1c). Thus http://127.0.0.1:11434/v1 is
  not the preset (no reasoning_effort).
- K16: llm_client reads the preset base_url when it makes the request, so
  a replacement of config_loader.packaged_llm_presets() changes it.
- K17: "the CR-13 behaviour" for empty content with finish_reason "stop" is
  what the code does at the review: it uses a JSON object in the
  "reasoning" field, and it gives an LLMError for "reasoning_content" (it
  does not read that field). The tests keep both.
- K17 and K18: the error texts are checked for their facts (the number of
  max_tokens, "think", what to do, the finish_reason, the last 200
  characters), not for exact sentences.
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from arri import config_loader, engine, llm_client

_HERE = Path(__file__).resolve().parent

# Load the CR-14 judge module by its path, under the name that
# tests/test_v020_cr14_fixes.py also uses.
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

# The fixture. pytest finds a fixture by its name in this module.
ex = cr14.ex

_assert_ok = base._assert_ok
_dump = base._dump
TENANT = base.TENANT
P_A = base.P_A
DEMO_OWNER = base.DEMO_OWNER
MODEL = base.MODEL
ENV_KEY = base.ENV_KEY
OLLAMA_URL = cr14.OLLAMA_URL
MAX_TOKENS = 1234
BODY_KEYS = {"model", "max_tokens", "temperature", "messages", "response_format"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _reply(message: dict, finish_reason: str, completion_tokens: int = MAX_TOKENS) -> dict:
    return {
        "choices": [{"index": 0, "message": dict({"role": "assistant"}, **message), "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 11, "completion_tokens": completion_tokens},
    }


def _model_answer(user_content: str) -> str:
    try:
        return json.dumps(js.model_reply(json.loads(user_content)))
    except (ValueError, TypeError, KeyError):
        return json.dumps({"judge": "ok"})


class ChatOpener:
    """
    A fake llm_client._open_no_redirect. It records the URL and the JSON body
    of each request. It gives the reply of self.make(body), or a correct
    answer. It sends nothing.
    """

    def __init__(self, make=None):
        self.calls: list[dict] = []
        self.make = make

    def __call__(self, request, timeout=None, local=None, *args, **kwargs):
        body = json.loads(request.data) if request.data else None
        self.calls.append({"url": request.full_url, "body": body})
        if self.make is not None:
            reply = self.make(body)
        else:
            user = [m for m in body["messages"] if m.get("role") == "user"][-1]["content"]
            reply = _reply({"content": _model_answer(user)}, "stop", 22)
        return cr14._FakeResponse(json.dumps(reply).encode())


class ChatServer(cr14.ModelServer):
    """A loopback chat server. It records each body and sends self.make(body)."""

    def __init__(self, ex, make=None):
        super().__init__(ex)
        self.bodies: list[dict] = []
        self.make = make
        srv = self

        def do_post(handler):
            length = int(handler.headers.get("Content-Length") or 0)
            raw = handler.rfile.read(length)
            srv.requests.append({"method": "POST", "path": handler.path, "headers": {k.lower(): v for k, v in handler.headers.items()}, "body_len": length})
            body = json.loads(raw)
            srv.bodies.append(body)
            if srv.make is not None:
                reply = srv.make(body)
            else:
                user = [m for m in body["messages"] if m.get("role") == "user"][-1]["content"]
                reply = _reply({"content": _model_answer(user)}, "stop", 22)
            data = json.dumps(reply).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)

        self.httpd.RequestHandlerClass.do_POST = do_post


@pytest.fixture
def chat(ex):
    srv = ChatServer(ex)
    cr14.allow_ports(ex, srv.port)
    try:
        yield srv
    finally:
        srv.stop()


def _real_model_path(ex) -> None:
    """Undo the fake model of the fixture: the real HTTP client runs."""
    ex.mp.setattr(engine, "complete_json_with_usage", cr14._REAL_COMPLETE)
    ex.mp.setattr(llm_client, "complete_json_with_usage", cr14._REAL_COMPLETE)
    ex.mp.setattr(llm_client, "_post_chat", cr14._REAL_POST_CHAT)


def _cfg(url: str, **kwargs) -> llm_client.LLMConfig:
    return llm_client.LLMConfig(base_url=url, model=MODEL, max_tokens=MAX_TOKENS, **kwargs)


def _gui_explain(ex, api, pid: str) -> dict:
    return base._explain(api, pid)


def _check_body_pair(with_effort: dict, without: dict) -> None:
    """K16: the two bodies differ only in reasoning_effort."""
    assert set(without) == BODY_KEYS, f"K16: the body of an other endpoint has the keys {sorted(without)}"
    assert set(with_effort) == BODY_KEYS | {"reasoning_effort"}, f"K16: the preset body has the keys {sorted(with_effort)}"
    rest = {k: v for k, v in with_effort.items() if k != "reasoning_effort"}
    assert rest == without, "K16: reasoning_effort is not the only change in the body"


# ===========================================================================
# K16. reasoning_effort "none" for the packaged Ollama preset only
# ===========================================================================


@pytest.mark.parametrize("url", [OLLAMA_URL, OLLAMA_URL + "/"], ids=["preset", "preset-slash"])
def test_k16_cli_path_sends_reasoning_effort_none_to_the_preset(ex, url) -> None:
    opener = ChatOpener()
    ex.mp.setattr(llm_client, "_open_no_redirect", opener)
    _real_model_path(ex)
    llm_client.complete_json(_cfg(url), "judge system", json.dumps({"judge": 1}))
    assert len(opener.calls) == 1, opener.calls
    body = opener.calls[0]["body"]
    assert body.get("reasoning_effort") == "none", f"K16: the body to {url} is {sorted(body)}"


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1:11434/v1", "http://localhost:11434", "http://localhost:11434/v1/judge", "https://judge-model.example.test/v1"],
)
def test_k16_other_endpoints_get_no_reasoning_effort(ex, url) -> None:
    opener = ChatOpener()
    ex.mp.setattr(llm_client, "_open_no_redirect", opener)
    _real_model_path(ex)
    llm_client.complete_json(_cfg(url), "judge system", json.dumps({"judge": 1}))
    body = opener.calls[0]["body"]
    assert "reasoning_effort" not in body, f"K16: the body to {url} has reasoning_effort"
    assert set(body) == BODY_KEYS, f"K16: the body to {url} has the keys {sorted(body)}"


def test_k16_preset_body_differs_only_in_reasoning_effort(ex) -> None:
    opener = ChatOpener()
    ex.mp.setattr(llm_client, "_open_no_redirect", opener)
    _real_model_path(ex)
    for url in (OLLAMA_URL, "http://127.0.0.1:11434/v1"):
        llm_client.complete_json(_cfg(url), "judge system", json.dumps({"judge": 1}))
    _check_body_pair(opener.calls[0]["body"], opener.calls[1]["body"])
    assert opener.calls[0]["body"]["reasoning_effort"] == "none"


@pytest.mark.parametrize("url", [OLLAMA_URL, OLLAMA_URL + "/"], ids=["preset", "preset-slash"])
def test_k16_gui_explain_sends_reasoning_effort_none_to_the_preset(ex, url) -> None:
    opener = ChatOpener()
    ex.mp.setattr(llm_client, "_open_no_redirect", opener)
    _real_model_path(ex)
    ex.use_env_endpoint(url, MODEL)
    api = ex.api(demo=True)
    base._scan_demo(api)
    end = _gui_explain(ex, api, DEMO_OWNER)
    assert end["state"] == "done", f"Explain to the preset: {end!r}"
    assert opener.calls, "Explain sent no request"
    assert opener.calls[-1]["url"].startswith(OLLAMA_URL), opener.calls[-1]["url"]
    body = opener.calls[-1]["body"]
    assert body.get("reasoning_effort") == "none", f"K16: the GUI body to {url} has the keys {sorted(body)}"


def test_k16_gui_explain_to_a_custom_loopback_endpoint_has_no_reasoning_effort(ex, chat) -> None:
    _real_model_path(ex)
    ex.use_env_endpoint(chat.url, MODEL)
    api = ex.api(demo=True)
    base._scan_demo(api)
    end = _gui_explain(ex, api, DEMO_OWNER)
    assert end["state"] == "done", end
    assert chat.bodies, "no chat request reached the server"
    assert "reasoning_effort" not in chat.bodies[-1], "K16: a custom endpoint got reasoning_effort"
    assert set(chat.bodies[-1]) == BODY_KEYS, sorted(chat.bodies[-1])


def test_k16_preset_url_comes_from_the_packaged_presets(ex, chat) -> None:
    """K16 on the wire: the "ollama" preset points to the loopback server."""
    real = config_loader.packaged_llm_presets()
    changed = {k: dict(v) for k, v in real.items()}
    changed["ollama"]["base_url"] = chat.url
    fake = lambda *a, **k: {k2: dict(v) for k2, v in changed.items()}  # noqa: E731
    ex.mp.setattr(config_loader, "packaged_llm_presets", fake)
    # A module that imports the function by its name gets the same fake.
    for module in (llm_client, engine):
        if hasattr(module, "packaged_llm_presets"):
            ex.mp.setattr(module, "packaged_llm_presets", fake)
    _real_model_path(ex)
    llm_client.complete_json(_cfg(chat.url), "judge system", json.dumps({"judge": 1}))
    llm_client.complete_json(_cfg(chat.url + "/"), "judge system", json.dumps({"judge": 1}))
    assert [b.get("reasoning_effort") for b in chat.bodies] == ["none", "none"], (
        f"K16: the request to the packaged preset URL has no reasoning_effort: {[sorted(b) for b in chat.bodies]}"
    )


# ===========================================================================
# K17. Empty content and finish_reason "length"
# ===========================================================================


def _reasoning_reply(field: str, finish_reason: str):
    def make(body):
        user = [m for m in body["messages"] if m.get("role") == "user"][-1]["content"]
        return _reply({"content": "", field: _model_answer(user)}, finish_reason)

    return make


def _k17_text_facts(text: str) -> None:
    assert str(MAX_TOKENS) in text, f"K17: the text does not give max_tokens ({MAX_TOKENS}): {text!r}"
    assert "max_tokens" in text, f"K17: the text does not name max_tokens: {text!r}"
    assert re.search(r"think", text, re.I), f"K17: the text does not say a thinking model can use the tokens: {text!r}"
    assert re.search(r"(turn|switch|set)[^.]*thinking[^.]*off|thinking[^.]*off|disable[^.]*thinking|turn off thinking", text, re.I), (
        f"K17: the text does not say to turn off thinking: {text!r}"
    )
    assert re.search(r"(raise|increase|larger|higher|more)[^.]*max_tokens|max_tokens[^.]*(raise|increase|larger|higher)", text, re.I), (
        f"K17: the text does not say to raise max_tokens: {text!r}"
    )


@pytest.mark.parametrize("field", ["reasoning", "reasoning_content"])
@pytest.mark.parametrize("content", ["", "   \n\t "], ids=["empty", "white-space"])
def test_k17_length_with_empty_content_is_an_error(ex, chat, field, content) -> None:
    def make(body):
        user = [m for m in body["messages"] if m.get("role") == "user"][-1]["content"]
        return _reply({"content": content, field: _model_answer(user)}, "length")

    chat.make = make
    _real_model_path(ex)
    with pytest.raises(llm_client.LLMError) as info:
        llm_client.complete_json(_cfg(chat.url), "judge system", json.dumps({"judge": 1}))
    _k17_text_facts(str(info.value))


@pytest.mark.parametrize("field", ["reasoning", "reasoning_content"])
def test_k17_gui_explain_does_not_use_the_reasoning_text(ex, chat, field) -> None:
    chat.make = _reasoning_reply(field, "length")
    _real_model_path(ex)
    ex.use_env_endpoint(chat.url, MODEL)
    api = ex.api(demo=True)
    base._scan_demo(api)
    end = _gui_explain(ex, api, DEMO_OWNER)
    assert end["state"] == "error", f"K17: Explain used the {field} text as the answer: {end!r}"
    assert api.principal(DEMO_OWNER).get("ai") is None, "K17: an AI result was saved from the reasoning text"
    assert re.search(r"think", end.get("error", ""), re.I), f"K17: the GUI error: {end.get('error')!r}"


def test_k17_empty_content_with_stop_keeps_the_cr13_behaviour(ex, chat) -> None:
    """CR-13 uses a JSON object in the reasoning field when content is empty."""
    chat.make = lambda body: _reply({"content": "", "reasoning": json.dumps({"judge": "from-reasoning"})}, "stop")
    _real_model_path(ex)
    got = llm_client.complete_json(_cfg(chat.url), "judge system", json.dumps({"judge": 1}))
    assert got == {"judge": "from-reasoning"}, f"K17: the CR-13 behaviour for finish_reason stop changed: {got!r}"


def test_k17_empty_content_with_stop_and_reasoning_content_keeps_the_cr13_error(ex, chat) -> None:
    """CR-13 does not read reasoning_content: empty content is an LLMError."""
    chat.make = lambda body: _reply({"content": "", "reasoning_content": json.dumps({"judge": "from-reasoning"})}, "stop")
    _real_model_path(ex)
    with pytest.raises(llm_client.LLMError) as info:
        llm_client.complete_json(_cfg(chat.url), "judge system", json.dumps({"judge": 1}))
    assert "from-reasoning" not in str(info.value)


# ===========================================================================
# K18. The "did not send correct JSON" error
# ===========================================================================

_TAIL = "judge-tail-" + "t" * 150 + "-judge-end-of-answer"


def _answer(head: str, filler: int = 600) -> str:
    return head + ("z" * filler) + _TAIL


def test_k18_cut_off_json_with_length(ex, chat) -> None:
    answer = _answer('{"capability_summary": ["judge')
    chat.make = lambda body: _reply({"content": answer}, "length")
    _real_model_path(ex)
    with pytest.raises(llm_client.LLMError) as info:
        llm_client.complete_json(_cfg(chat.url), "judge system", json.dumps({"judge": 1}))
    text = str(info.value)
    assert "length" in text, f"K18: the text does not give the finish_reason: {text!r}"
    assert answer[-200:] in text, f"K18: the text does not give the last 200 characters: {text[-400:]!r}"
    assert str(MAX_TOKENS) in text and re.search(r"token limit|max_tokens", text), f"K18: no token limit: {text!r}"
    assert re.search(r"not complete|incomplete|cut off|stopped", text, re.I), f"K18: the text does not say the JSON is cut off: {text!r}"
    assert "Use a larger model" not in text, f"K18: the text says 'Use a larger model' for length: {text!r}"


def test_k18_bad_json_with_stop(ex, chat) -> None:
    answer = _answer("judge: this is not JSON ")
    chat.make = lambda body: _reply({"content": answer}, "stop", 99)
    _real_model_path(ex)
    with pytest.raises(llm_client.LLMError) as info:
        llm_client.complete_json(_cfg(chat.url), "judge system", json.dumps({"judge": 1}))
    text = str(info.value)
    assert "did not send correct JSON" in text, f"K18: {text!r}"
    assert "stop" in text, f"K18: the text does not give the finish_reason: {text!r}"
    assert answer[-200:] in text, f"K18: the text does not give the last 200 characters: {text[-400:]!r}"


@pytest.mark.parametrize("finish", ["stop", "length"])
def test_k18_gui_error_has_no_key_and_no_tenant_id(ex, chat, finish) -> None:
    # The key and the tenant ID are in the last 200 characters of the answer.
    # The last 60 characters hold neither, so the test finds them in the text.
    end_part = "-judge-end-" + "e" * 49
    answer = "judge: no JSON " + "z" * 400 + f" key {ENV_KEY} tenant {TENANT} " + "w" * 40 + end_part
    assert ENV_KEY in answer[-200:] and TENANT in answer[-200:]
    chat.make = lambda body: _reply({"content": answer}, finish)
    _real_model_path(ex)
    ex.mp.setenv("LLM_API_KEY", ENV_KEY)
    ex.use_env_endpoint(chat.url, MODEL)
    api, status, _ = cr14._signed_in_api(ex)
    end = _gui_explain(ex, api, P_A)
    assert end["state"] == "error", end
    text = end.get("error") or ""
    assert chat.requests and chat.requests[-1]["headers"].get("authorization") == f"Bearer {ENV_KEY}", "judge: the key was not sent"
    assert ENV_KEY not in _dump([end, api.progress(), api.principal(P_A)]), "K18/E17: the GUI error holds the key"
    assert TENANT not in text.lower(), "K18/G5: the GUI error holds the tenant ID"
    assert finish in text, f"K18: the GUI error does not give the finish_reason: {text!r}"
    assert end_part in text, f"K18: the GUI error does not give the last 200 characters: {text[-400:]!r}"
    if finish == "length":
        assert "Use a larger model" not in text, f"K18: {text!r}"
        assert str(base._expected_cfg().max_tokens) in text, f"K18: the GUI error does not give max_tokens: {text!r}"
