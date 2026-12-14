"""
Stage 3c judge tests: the AI model setup (contract sections A1 to A4).

How the judge reads the contract
--------------------------------
- A1 "no usable model": the value of "model" is absent, empty or only
  spaces. "The comment no longer names a .env file": the packaged file does
  not have the text ".env".
- A2 "does not raise for any text": for a text that is not a correct URL,
  the tests fix only the type of the result, its order, and that the
  result does not have LLM_BASE_URL.
- A3 "the note": the lines on stderr that start with "Note:". A scan with a
  valid saved sign-in writes no other such line. The tests pin only the
  texts that the contract gives in backticks.
- A3 "names a setting": the note has the name of the variable, for example
  LLM_MODEL. "Shows the endpoint": the note has the URL without the
  user-info part.
- A3 "the text of the error": for a file that does not exist, the note has
  the name of that file.
- A3 "before the list of subscriptions": before the text "Available
  subscriptions" in the output, with stdout and stderr in one sequence.
- A4 "one line that shows the endpoint": one line of the output after the
  line "Report saved to" has `LLM_API_KEY is not set`, the word `remote`
  and the URL.
- A4 "no request": no HTTP request to a host that is not this machine.
- The tests answer each question of the CLI through builtins.input. Thus a
  test also knows the order of the questions.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3c_model_setup", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)

_BASE_URL = "LLM_BASE_URL"
_MODEL_NAME = "LLM_MODEL"
_API_KEY = "LLM_API_KEY"
_NAMES = [_BASE_URL, _MODEL_NAME, _API_KEY]

_REMOTE = "https://models.judge-remote.test/v1"
_LOCAL = "http://localhost:11434/v1"
_MODEL = "judge-model"
# A fake key. No test reads the key of the real environment.
_KEY = "judge-key-value-ZQ7-not-real"
_WITH_USER_INFO = "https://judgeuser:S3cretZQ@models.judge-remote.test/v1"
# Python reads a password with "#" as a part of the host name. Thus an "@"
# stays in the URL after the removal of the user-info part (ruling P6).
_AT_OUTSIDE_HOST = "https://judgeuser:S3cr#tZQ@models.judge-remote.test/v1"
_URL_PIECES = ("judgeuser", "S3cr", "tZQ", "judge-remote")
_ABSENT_FILE = "judge_absent_llm.json"

_NO_MODEL = "no AI model is configured"
_NOT_SET = "is not set"
_UNAVAILABLE = "AI enrichment unavailable"
_SKIPPED = "AI enrichment skipped."
_KEY_QUESTION = "Continue without a key? [y/N]"


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path)


@pytest.fixture
def demo_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, demo=True)


@pytest.fixture(params=["demo", "not_demo"])
def scan_env(request, monkeypatch, tmp_path):
    """Give an Env for a demo scan, and one for a scan with the fakes."""
    demo = request.param == "demo"
    for started in sb.env_fixture(request, monkeypatch, tmp_path, demo=demo, fake_azure=not demo):
        if not demo:
            started.sign_in()
        yield started


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _configure(env, config: Any = None, **variables: str) -> None:
    """
    Set the model configuration of a test.

    config is a dict for the file that ARRI_LLM_CONFIG names. "packaged"
    removes ARRI_LLM_CONFIG, so that ARRI reads the file in the package.
    "absent" makes ARRI_LLM_CONFIG name a file that does not exist.
    variables are the LLM_ variables of the environment.
    """
    if config == "packaged":
        env.mp.delenv("ARRI_LLM_CONFIG", raising=False)
    elif config == "absent":
        env.mp.setenv("ARRI_LLM_CONFIG", str(env.tmp / _ABSENT_FILE))
    else:
        path = env.tmp / "judge_llm_3c.json"
        path.write_text(json.dumps(config or {}), encoding="utf-8")
        env.mp.setenv("ARRI_LLM_CONFIG", str(path))
    for name, value in variables.items():
        env.mp.setenv(name, value)


class _Tee:
    """Send each write to the real stream and to one list of events."""

    def __init__(self, stream, name: str, events: list) -> None:
        self._stream = stream
        self._name = name
        self._events = events

    def write(self, text: str) -> int:
        self._events.append((self._name, text))
        return self._stream.write(text)

    def __getattr__(self, attr: str):
        return getattr(self._stream, attr)


class _Session:
    """
    Answer the questions of a scan, and record the output in order.

    key, select and proceed are the answers to the key question, to the
    question to select principals and to the question on the endpoint
    screen. A question that the class does not know is an error.
    asked: the kind of each question, in order.
    events: each write to stdout and stderr, in order.
    """

    def __init__(self, env, key: str = "n", select: str = "S", proceed: str = "n") -> None:
        import builtins

        self.answers = {"key": key, "select": select, "proceed": proceed}
        self.asked: list[str] = []
        self.prompts: list[str] = []
        self.events: list[tuple[str, str]] = []
        for name in ("stdout", "stderr"):
            env.mp.setattr(sys, name, _Tee(getattr(sys, name), name, self.events))
        env.mp.setattr(builtins, "input", self._input)

    def _input(self, prompt: str = "") -> str:
        sys.stdout.write(prompt)
        self.prompts.append(prompt)
        if "Select subscriptions" in prompt:
            kind, answer = "subscriptions", "0"
        elif "Continue without a key" in prompt:
            kind, answer = "key", self.answers["key"]
        elif prompt.strip() == ">":
            kind, answer = "select", self.answers["select"]
        elif "Proceed with AI enrichment" in prompt:
            kind, answer = "proceed", self.answers["proceed"]
        elif "Export report as PDF" in prompt or "Run remediation engine" in prompt:
            kind, answer = "after_the_ai_step", "N"
        else:
            raise AssertionError(f"judge: the test does not know this question: {prompt!r}")
        self.asked.append(kind)
        sys.stdout.write("\n")
        return answer

    def text(self) -> str:
        """Give the text of stdout and stderr in one sequence."""
        return "".join(text for _, text in self.events)


def _scan(env, capsys, *extra: str):
    argv = (["--demo"] if env.demo else []) + list(extra)
    return sb.run_cli(env, capsys, argv)


def _notes(run) -> list[str]:
    """Give the lines on stderr that start with "Note:"."""
    return [line for line in run.err.splitlines() if line.startswith("Note:")]


def _assert_scan_ok(run) -> None:
    assert run.exc is None, "the scan raised (a traceback for the user)\n" + run.detail()
    assert run.code == 0, run.detail()
    assert "Traceback" not in run.text
    assert "Report saved to" in run.out, "the scan did not complete\n" + run.detail()
    assert _KEY not in run.text, "the output shows the value of LLM_API_KEY"


# ===========================================================================
# A1: no default endpoint
# ===========================================================================


def _packaged_file() -> Path:
    import arri

    return Path(arri.__file__).resolve().parent / "config" / "llm.json"


def test_a1_packaged_config_gives_no_endpoint_and_no_model(env) -> None:
    from arri.config_loader import load_llm_defaults
    from arri.llm_client import configured_base_url

    _configure(env, "packaged")
    result = load_llm_defaults()

    assert configured_base_url(result, {}) == "", "the packaged file gives an endpoint"
    assert not str(result.get("model") or "").strip(), f"the packaged file gives a model: {result.get('model')!r}"
    for name in ("max_tokens", "temperature", "timeout_seconds", "pricing"):
        assert name in result, f"the packaged file lost the setting {name!r}"
    assert "presets" not in result, "the presets are examples, not settings"


def test_a1_packaged_file_keeps_the_presets_and_names_no_env_file() -> None:
    text = _packaged_file().read_text(encoding="utf-8")
    raw = json.loads(text)

    assert isinstance(raw.get("presets"), dict) and raw["presets"], "the list of example endpoints is gone"
    assert ".env" not in text, "the file still names a .env file. No code reads one."
    comment = _one_line(" ".join(raw.get("_comment") or []))
    assert _API_KEY in comment and "environment" in comment, (
        f"the comment does not say to set {_API_KEY} in the environment: {comment}"
    )


# ===========================================================================
# A2: what is missing
# ===========================================================================


def _missing(file_defaults: dict, variables: dict) -> list[str]:
    # The import is here, so that pytest can collect this file when the
    # function does not exist.
    from arri.llm_client import missing_settings

    return missing_settings(file_defaults, variables)


_A2_CASES = [
    ("nothing_set", {}, {}, [_BASE_URL, _MODEL_NAME]),
    ("only_a_key", {}, {_API_KEY: _KEY}, [_BASE_URL, _MODEL_NAME]),
    ("only_a_model_in_the_file", {"model": _MODEL}, {}, [_BASE_URL]),
    ("only_a_model_in_the_environment", {}, {_MODEL_NAME: _MODEL}, [_BASE_URL]),
    ("empty_texts", {"base_url": "", "model": "  "}, {_BASE_URL: "  ", _MODEL_NAME: " "}, [_BASE_URL, _MODEL_NAME]),
    ("remote_endpoint_only", {"base_url": _REMOTE}, {}, [_MODEL_NAME, _API_KEY]),
    ("remote_no_key", {"base_url": _REMOTE, "model": _MODEL}, {}, [_API_KEY]),
    ("remote_key_of_spaces", {"base_url": _REMOTE, "model": _MODEL}, {_API_KEY: "   "}, [_API_KEY]),
    ("remote_with_user_info", {"model": _MODEL}, {_BASE_URL: _WITH_USER_INFO}, [_API_KEY]),
    ("host_name_that_starts_with_digits", {"base_url": "https://10.example.com/v1", "model": _MODEL}, {}, [_API_KEY]),
    ("remote_key_no_model", {"base_url": _REMOTE}, {_API_KEY: _KEY}, [_MODEL_NAME]),
    ("remote_all_in_the_file_and_a_key", {"base_url": _REMOTE, "model": _MODEL}, {_API_KEY: _KEY}, []),
    ("remote_all_in_the_environment", {}, {_BASE_URL: _REMOTE, _MODEL_NAME: _MODEL, _API_KEY: _KEY}, []),
    ("localhost_no_key", {"base_url": _LOCAL, "model": _MODEL}, {}, []),
    ("loopback_ip_no_key", {"model": _MODEL}, {_BASE_URL: "http://127.0.0.1:8080/v1"}, []),
    ("ipv6_loopback_no_key", {"model": _MODEL}, {_BASE_URL: "http://[::1]:8080/v1"}, []),
    ("private_ip_no_key", {"base_url": "http://10.1.2.3:8000/v1", "model": _MODEL}, {}, []),
    ("local_no_model", {"base_url": _LOCAL}, {}, [_MODEL_NAME]),
]


@pytest.mark.parametrize("file_defaults, variables, expected", [case[1:] for case in _A2_CASES], ids=[c[0] for c in _A2_CASES])
def test_a2_missing_settings(file_defaults, variables, expected) -> None:
    before = (dict(file_defaults), dict(variables))
    result = _missing(file_defaults, variables)
    assert isinstance(result, list)
    assert result == expected
    assert _KEY not in repr(result), "the result has the value of the key"
    assert (file_defaults, variables) == before, "the function changed its arguments"


@pytest.mark.parametrize(
    "url",
    ["not a url", "http://[bad", "://", "http://host:notaport/v1", _AT_OUTSIDE_HOST, "https://", "éè @ # ?"],
    ids=["words", "bad_bracket", "no_scheme", "bad_port", "at_outside_the_host", "no_host", "odd_characters"],
)
@pytest.mark.parametrize("where", ["file", "environment"])
def test_a2_missing_settings_does_not_raise_for_a_bad_endpoint_text(url, where) -> None:
    file_defaults = {"base_url": url} if where == "file" else {}
    variables = {_BASE_URL: url} if where == "environment" else {}

    result = _missing(file_defaults, variables)

    assert isinstance(result, list)
    assert _BASE_URL not in result, "an endpoint text is set, so LLM_BASE_URL is not missing"
    assert _MODEL_NAME in result, "no model is set"
    assert result == [name for name in _NAMES if name in result], f"the order or the names are wrong: {result}"


# ===========================================================================
# A3: the note at the start of a scan
# ===========================================================================

# Each state: name, config file, variables, texts that the note must have
# (None: no note), texts that the note must not have.
_A3_STATES = [
    ("packaged_file", "packaged", {}, (_NO_MODEL, _BASE_URL, _MODEL_NAME, _API_KEY, "hosted endpoint"), (_NOT_SET,)),
    ("no_endpoint_no_model", {}, {}, (_NO_MODEL, _BASE_URL, _MODEL_NAME, _API_KEY, "hosted endpoint"), (_NOT_SET,)),
    (
        "no_endpoint_and_a_model",
        {"model": _MODEL},
        {},
        (_NO_MODEL, _BASE_URL, _API_KEY, "hosted endpoint"),
        (_MODEL_NAME,),
    ),
    (
        "remote_no_key",
        {},
        {_BASE_URL: _REMOTE, _MODEL_NAME: _MODEL},
        (_NOT_SET, _API_KEY, "remote", _REMOTE),
        (_NO_MODEL, _BASE_URL, _MODEL_NAME),
    ),
    (
        "remote_no_model_no_key",
        {"base_url": _REMOTE},
        {},
        (_NOT_SET, _MODEL_NAME, _API_KEY, "remote", _REMOTE),
        (_NO_MODEL, _BASE_URL),
    ),
    (
        "remote_key_no_model",
        {},
        {_BASE_URL: _REMOTE, _API_KEY: _KEY},
        (_NOT_SET, _MODEL_NAME),
        (_NO_MODEL, _BASE_URL, _API_KEY),
    ),
    ("local_no_model", {"base_url": _LOCAL}, {}, (_NOT_SET, _MODEL_NAME), (_NO_MODEL, _BASE_URL, _API_KEY)),
    (
        "endpoint_with_user_info",
        {"model": _MODEL},
        {_BASE_URL: _WITH_USER_INFO},
        (_NOT_SET, _API_KEY, "remote", _REMOTE),
        ("judgeuser", "S3cretZQ"),
    ),
    (
        "endpoint_with_an_at_outside_the_host",
        {"model": _MODEL},
        {_BASE_URL: _AT_OUTSIDE_HOST},
        (_NOT_SET, _API_KEY, "remote"),
        _URL_PIECES,
    ),
    ("config_file_does_not_exist", "absent", {}, (_UNAVAILABLE, _ABSENT_FILE), ()),
    ("remote_with_a_key", {}, {_BASE_URL: _REMOTE, _MODEL_NAME: _MODEL, _API_KEY: _KEY}, None, ()),
    ("local_no_key", {"base_url": _LOCAL, "model": _MODEL}, {}, None, ()),
]


@pytest.mark.parametrize("config, variables, has, has_not", [s[1:] for s in _A3_STATES], ids=[s[0] for s in _A3_STATES])
def test_a3_note_of_a_scan(scan_env, capsys, config, variables, has, has_not) -> None:
    env = scan_env
    _configure(env, config, **variables)
    _Session(env)

    run = _scan(env, capsys)

    _assert_scan_ok(run)
    notes = _notes(run)
    if has is None:
        assert notes == [], f"nothing is missing, but the scan wrote a note: {notes}"
        return
    assert len(notes) == 1, f"expected one line on stderr that starts with 'Note:', found {notes}\n" + run.detail()
    for text in has:
        assert text in notes[0], f"the note does not have {text!r}: {notes[0]}"
    for text in has_not:
        assert text not in notes[0], f"the note has {text!r}: {notes[0]}"
    if variables.get(_BASE_URL) in (_WITH_USER_INFO, _AT_OUTSIDE_HOST):
        secrets = ("judgeuser", "S3cretZQ") if variables[_BASE_URL] == _WITH_USER_INFO else _URL_PIECES
        for piece in secrets:
            assert piece not in run.text, f"the output shows the part {piece!r} of the endpoint URL\n" + run.detail()


def test_a3_note_comes_after_the_sign_in_and_before_the_subscriptions(scan_env, capsys) -> None:
    env = scan_env
    _configure(env, {})
    session = _Session(env)

    run = _scan(env, capsys)

    _assert_scan_ok(run)
    assert len(_notes(run)) == 1, run.detail()
    text = session.text()
    first = "DEMO MODE" if env.demo else "Signed in as"
    assert first in text and "Available subscriptions" in text, run.detail()
    note_at = text.index(_NO_MODEL)
    assert text.index(first) < note_at, f"the note comes before the line {first!r}\n" + run.detail()
    assert note_at < text.index("Available subscriptions"), "the note comes after the list of subscriptions\n" + run.detail()


def test_a3_quiet_keeps_the_note(scan_env, capsys) -> None:
    env = scan_env
    _configure(env, {}, **{_BASE_URL: _REMOTE, _MODEL_NAME: _MODEL})
    _Session(env)

    run = _scan(env, capsys, "--quiet")

    _assert_scan_ok(run)
    notes = _notes(run)
    assert len(notes) == 1, f"expected one note with --quiet, found {notes}\n" + run.detail()
    assert _NOT_SET in notes[0] and _API_KEY in notes[0], notes[0]


@pytest.mark.parametrize("command", ["login", "logout"])
def test_a3_login_and_logout_write_no_note(env, capsys, command) -> None:
    _configure(env, {})
    if command == "logout":
        env.sign_in()

    run = sb.run_cli(env, capsys, [command])

    assert run.exc is None and run.code == 0, run.detail()
    assert _notes(run) == [], f"`arri {command}` wrote a note: {_notes(run)}"
    assert _NO_MODEL not in run.text, run.detail()


# ===========================================================================
# A4: the AI step of the CLI
# ===========================================================================

_SELECTION_SCREEN = "AI ENRICHMENT SELECTION"
_ENDPOINT_SCREEN = "AI ENRICHMENT ENDPOINT"

# Each state: name, config file, variables, the text that the AI step prints.
_A4_NOT_USABLE = [
    ("config_file_does_not_exist", "absent", {}, _UNAVAILABLE),
    ("no_endpoint", {"model": _MODEL}, {}, None),
    ("no_model", {"base_url": _LOCAL}, {}, _UNAVAILABLE),
    ("at_outside_the_host", {"model": _MODEL}, {_BASE_URL: _AT_OUTSIDE_HOST, _API_KEY: _KEY}, _UNAVAILABLE),
    ("bad_number", {"base_url": _LOCAL, "model": _MODEL, "max_tokens": "many"}, {}, _UNAVAILABLE),
]


@pytest.mark.parametrize("config, variables, line", [s[1:] for s in _A4_NOT_USABLE], ids=[s[0] for s in _A4_NOT_USABLE])
def test_a4_no_question_when_the_configuration_is_not_usable(demo_env, capsys, config, variables, line) -> None:
    from arri.ai_enrichment import NO_MODEL_LINE

    env = demo_env
    _configure(env, config, **variables)
    session = _Session(env)

    run = _scan(env, capsys)

    _assert_scan_ok(run)
    assert (line or NO_MODEL_LINE) in run.out, f"the AI step did not print {(line or NO_MODEL_LINE)!r}\n" + run.detail()
    assert session.asked == ["subscriptions", "after_the_ai_step", "after_the_ai_step"], (
        f"the AI step asked a question, but the configuration is not usable: {session.prompts}"
    )
    assert _SELECTION_SCREEN not in run.out and _ENDPOINT_SCREEN not in run.out, run.detail()
    assert env.http_hosts == [], env.http_hosts


def _assert_key_line(session, run) -> None:
    """One line before the key question shows the endpoint."""
    text = session.text()
    step = text[text.index("Report saved to") : text.index(_KEY_QUESTION)]
    lines = [line for line in step.splitlines() if "LLM_API_KEY is not set" in line]
    assert len(lines) == 1, f"expected one line with 'LLM_API_KEY is not set' before the question, found {lines}\n" + run.detail()
    assert "remote" in lines[0] and _REMOTE in lines[0], f"the line does not show a remote endpoint: {lines[0]}"


@pytest.mark.parametrize(
    "answer, goes_on",
    [("y", True), (" Y ", True), ("n", False), ("", False), ("yes", False)],
    ids=["y", "upper_case_with_spaces", "n", "empty", "yes"],
)
def test_a4_key_question_for_a_remote_endpoint_with_no_key(demo_env, capsys, answer, goes_on) -> None:
    env = demo_env
    _configure(env, {}, **{_BASE_URL: _REMOTE, _MODEL_NAME: _MODEL})
    # After a "y", the test selects all principals and refuses on the
    # endpoint screen. Thus no test sends a request.
    session = _Session(env, key=answer, select="0", proceed="n")

    run = _scan(env, capsys)

    _assert_scan_ok(run)
    assert "key" in session.asked, f"the AI step did not ask {_KEY_QUESTION!r}: {session.prompts}\n" + run.detail()
    _assert_key_line(session, run)
    if goes_on:
        assert session.asked == ["subscriptions", "key", "select", "proceed", "after_the_ai_step", "after_the_ai_step"], (
            session.prompts
        )
        assert _ENDPOINT_SCREEN in run.out, run.detail()
    else:
        assert session.asked == ["subscriptions", "key", "after_the_ai_step", "after_the_ai_step"], session.prompts
        assert _SKIPPED in run.out, f"the AI step did not print {_SKIPPED!r}\n" + run.detail()
        assert _SELECTION_SCREEN not in run.out and _ENDPOINT_SCREEN not in run.out, run.detail()
    assert env.http_hosts == [], f"the AI step sent a request: {env.http_hosts}"


@pytest.mark.parametrize(
    "config, variables",
    [
        ({"base_url": _LOCAL, "model": _MODEL}, {}),
        ({}, {_BASE_URL: _REMOTE, _MODEL_NAME: _MODEL, _API_KEY: _KEY}),
    ],
    ids=["local_endpoint_no_key", "remote_endpoint_with_a_key"],
)
def test_a4_no_key_question_with_a_local_endpoint_or_with_a_key(demo_env, capsys, config, variables) -> None:
    env = demo_env
    _configure(env, config, **variables)
    session = _Session(env, select="S")

    run = _scan(env, capsys)

    _assert_scan_ok(run)
    assert session.asked == ["subscriptions", "select", "after_the_ai_step", "after_the_ai_step"], session.prompts
    assert _KEY_QUESTION not in run.text
    assert "LLM_API_KEY is not set" not in run.text, run.detail()
    assert _SKIPPED in run.out, run.detail()
    assert env.http_hosts == [], env.http_hosts


# ===========================================================================
# C: the error texts that named config/llm.json
# ===========================================================================

_USER_FILE = "ARRI_LLM_CONFIG"
_PACKAGED_NAME = "config/llm.json"


def _assert_names_the_user_file(text: str, *names: str) -> None:
    for name in names + (_USER_FILE,):
        assert name in text, f"the error text does not name {name}: {text}"
    assert _PACKAGED_NAME not in text, f"the error text tells the user to change {_PACKAGED_NAME}: {text}"


class _FakeHttp:
    """
    Put a fake in place of urllib.request.urlopen. No request goes out.

    result is the JSON object of the reply, or an exception to raise.
    calls: the URL of each request.
    """

    def __init__(self, env, result: Any) -> None:
        import urllib.request

        self.result = result
        self.calls: list[str] = []
        env.mp.setattr(urllib.request, "urlopen", self._urlopen)

    def _urlopen(self, request, *args: Any, **kwargs: Any):
        self.calls.append(getattr(request, "full_url", str(request)))
        if isinstance(self.result, BaseException):
            raise self.result
        return _FakeResponse(json.dumps(self.result).encode("utf-8"))


class _FakeResponse:
    def __init__(self, body: bytes) -> None:
        self._body = body
        self.status = 200

    def read(self, *args: Any) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


def _ask_the_model(env, result: Any) -> str:
    """Send one request through complete_json. Return the text of the LLMError."""
    from arri.llm_client import LLMConfig, LLMError, complete_json

    http = _FakeHttp(env, result)
    cfg = LLMConfig(base_url="http://127.0.0.1:9/v1", model=_MODEL, max_tokens=50, timeout_seconds=1)
    with pytest.raises(LLMError) as err:
        complete_json(cfg, "judge system", json.dumps({"judge": "question"}))
    assert len(http.calls) == 1, f"expected one request to the fake: {http.calls}"
    return str(err.value)


@pytest.mark.parametrize("file_defaults", [{}, {"model": _MODEL}], ids=["nothing_set", "only_a_model"])
def test_c1_no_endpoint_text_names_the_file_of_the_user(file_defaults) -> None:
    from arri.llm_client import LLMError, resolve_config

    with pytest.raises(LLMError) as err:
        resolve_config(file_defaults, {})

    _assert_names_the_user_file(str(err.value), _BASE_URL)


def test_c2_no_model_text_names_the_file_of_the_user() -> None:
    from arri.llm_client import LLMError, resolve_config

    with pytest.raises(LLMError) as err:
        resolve_config({"base_url": _LOCAL}, {})

    assert "No model is configured" in str(err.value), str(err.value)
    _assert_names_the_user_file(str(err.value), _MODEL_NAME)


def test_c2_scan_with_no_model_names_the_file_of_the_user(demo_env, capsys) -> None:
    env = demo_env
    _configure(env, {"base_url": _LOCAL})
    _Session(env)

    run = _scan(env, capsys)

    _assert_scan_ok(run)
    lines = [line for line in run.out.splitlines() if _UNAVAILABLE in line]
    assert len(lines) == 1, f"expected one line with {_UNAVAILABLE!r}, found {lines}\n" + run.detail()
    _assert_names_the_user_file(lines[0], _MODEL_NAME)
    assert _PACKAGED_NAME not in run.text, run.detail()


def test_c3_timeout_text_names_the_file_of_the_user(env) -> None:
    text = _ask_the_model(env, TimeoutError("judge: the model did not answer"))

    _assert_names_the_user_file(text, "timeout_seconds")


def test_c4_cut_reply_text_names_the_file_of_the_user(env) -> None:
    reply = {
        "choices": [{"index": 0, "message": {"role": "assistant", "content": ""}, "finish_reason": "length"}],
    }

    text = _ask_the_model(env, reply)

    _assert_names_the_user_file(text, "max_tokens")
