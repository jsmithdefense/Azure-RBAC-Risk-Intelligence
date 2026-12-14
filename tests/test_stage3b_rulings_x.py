"""
Stage 3b judge tests for section X of the contract (rulings X1 to X6).

Section X is the set of lead rulings on the second independent review. X7 is
about a comment in pyproject.toml, and it needs no test.

How the judge reads section X
-----------------------------
- X1 "an OSError whose traceback ends in a module of the package
  msal_extensions": the last frame of the traceback runs code of a module
  whose __name__ is "msal_extensions" or starts with "msal_extensions.". The
  tests compile a small function into a namespace with the __name__
  "msal_extensions.osx". They do not import the real module.
- X1 "the reason": the text of OSError(status) is the status number. Thus
  the stderr line and the error text must have that number.
- X1 "not a store error": the token request gives the same type of error and
  the same text as the library gave. No browser opens.
- X2 "each KeyboardInterrupt": the tests interrupt the cache clear before
  the browser, the store test, `arri logout`, a token request of a saved
  sign-in and a question of a scan. For a second interrupt, the first one
  is in the browser sign-in or at the write of the state file, and the
  second one is in the cache clear that follows it.
- X3 "each failure of the credential build or of authenticate()": the
  failure can come before the browser opens or after the browser sign-in
  worked. "Says that a token can remain": the text has the words "token"
  and "remain".
- X4: the tests use the full text of the ValueError of azure-identity
  1.27.1 (azure/identity/_persistent_cache.py). The words
  "allow_unencrypted_storage" and "chained exception" must be in no output
  and in no error text. The word "libsecret" must stay.
- X5 "tells the user to run the command again": the text has the word
  "again", and it does not have `arri login`.
- X6: the store files are in the temporary folder of the test. "Leaves no
  token and no account entry": each store file holds no entry of any kind.
  "Cannot be written": the store files are read-only (POSIX, not root).
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3b_rulings_x", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)

# The MCP helpers of the stage 3a MCP tests (call, call_ok, call_error).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_3b_x", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

import msal_extensions  # noqa: E402
from msal_extensions.persistence import FilePersistence  # noqa: E402

# The real methods of the store classes. Env blocks them in each test. The
# X6 tests put them back for store files in the temporary folder. This
# module loads before a test starts, so these are the real functions.
_REAL_STORE_METHODS = [
    (FilePersistence, "__init__", FilePersistence.__dict__["__init__"]),
    (FilePersistence, "save", FilePersistence.__dict__["save"]),
    (FilePersistence, "load", FilePersistence.__dict__["load"]),
    (msal_extensions.PersistedTokenCache, "__init__", msal_extensions.PersistedTokenCache.__dict__["__init__"]),
]

_ANALYZE = "azure_rbac_analyze"
_DEMO_SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
_LOGIN_HINT = "arri login"
_THIS_RUN = "this run only"


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path)


@pytest.fixture
def azure_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, fake_azure=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sign_in_steps(ident, mark: int = 0) -> list[str]:
    """Give the seam calls, the store tests and the sign-ins after mark, in order."""
    return [kind for kind in ident.kinds()[mark:] if kind in ("remove", "store_test", "authenticate")]


def _new_sign_ins(ident, mark: int = 0) -> list:
    """Give the objects that got an authenticate() call after mark, in order."""
    return [ident.instances[index] for kind, index, _ in ident.events[mark:] if kind == "authenticate"]


def _run_only_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if _THIS_RUN in line]


def _caught(call) -> BaseException:
    """
    Run call(). Return the error that it raises.

    A KeyboardInterrupt must not go out of a test, because it stops pytest.
    Thus the function catches each error.
    """
    try:
        result = call()
    except BaseException as exc:  # noqa: BLE001  (see the docstring)
        return exc
    pytest.fail(f"expected an error, but the call returned {result!r}")


def _raised(error: BaseException) -> BaseException:
    """Raise the error here. Its traceback then ends in this test module."""
    try:
        raise error
    except BaseException as exc:  # noqa: BLE001  (the caller uses the error)
        return exc


def _prepare_taxonomy_run(env) -> None:
    """Set the subscription id. Make a write of the taxonomy file an error."""
    generator = importlib.import_module("arri.role_taxonomy_generator")

    def no_write(*args, **kwargs):
        raise AssertionError("judge: the tool tried to write the taxonomy file")

    # A defect must not write the taxonomy into the package.
    env.mp.setattr(generator, "write_role_taxonomy_template", no_write)
    env.mp.setenv("AZURE_SUBSCRIPTION_ID", _DEMO_SUBSCRIPTION)


def _run_command(env, capsys, command: str):
    if command == "login":
        return sb.run_cli(env, capsys, ["login"])
    if command == "logout":
        return sb.run_cli(env, capsys, ["logout"])
    if command == "scan":
        return sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    if command == "build_taxonomy":
        _prepare_taxonomy_run(env)
        return sb.run_cli(env, capsys, [], module="arri.build_taxonomy")
    raise AssertionError(command)


def _assert_cancelled(run) -> None:
    """The result of ruling N8: one line with "cancelled", exit code 130."""
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 130, run.detail()
    lines = [line for line in (run.out + "\n" + run.err).splitlines() if "cancelled" in line]
    assert len(lines) == 1, f"expected one line with 'cancelled', found {lines}\n" + run.detail()
    assert "Traceback" not in run.text
    assert "KeyboardInterrupt" not in run.text


# ===========================================================================
# X1: an OSError from the token store
# ===========================================================================

# The source of a function that fails as msal_extensions/osx.py does.
_OSX_SOURCE = "def open_keychain(status):\n    raise OSError(status)\n"
_STATUS = sb.KEYCHAIN_STATUS


def _keychain_os_error() -> OSError:
    """
    Give OSError(status) with a traceback that ends in "msal_extensions.osx".

    The function compiles _OSX_SOURCE into a namespace that has that module
    name. It does not import the real module.
    """
    namespace: dict = {"__name__": "msal_extensions.osx"}
    exec(compile(_OSX_SOURCE, "judge_keychain_source", "exec"), namespace)
    try:
        namespace["open_keychain"](_STATUS)
    except OSError as exc:
        last = exc.__traceback__
        while last.tb_next is not None:
            last = last.tb_next
        assert last.tb_frame.f_globals["__name__"] == "msal_extensions.osx"
        return exc
    raise AssertionError("judge: the function did not raise")


def _wrapped_keychain_os_error() -> Exception:
    return sb.wrap_as_library(_keychain_os_error())


_STORE_OS_ERRORS = [_keychain_os_error, _wrapped_keychain_os_error]
_STORE_OS_IDS = ["OSError", "wrapped_OSError"]

# An OSError from a different place. Its traceback has no msal_extensions frame.
_OTHER_OS_ERRORS = [
    lambda: _raised(ConnectionError("judge: the network is down")),
    lambda: _raised(OSError(5, "judge: input/output error")),
    lambda: sb.wrap_as_library(_raised(ConnectionError("judge: the network is down"))),
]
_OTHER_OS_IDS = ["ConnectionError", "OSError", "wrapped_ConnectionError"]


def _assert_not_available(text: str, where: str) -> None:
    low = text.lower()
    assert "encrypt" in low and "not available" in low, (
        f"{where} does not say that encrypted token storage is not available: {text}"
    )
    assert str(_STATUS) in text, f"{where} does not have the reason (the status {_STATUS}): {text}"
    assert "Traceback" not in text


@pytest.mark.parametrize("make", _STORE_OS_ERRORS, ids=_STORE_OS_IDS)
def test_x1_scan_with_a_saved_sign_in_and_a_keychain_that_does_not_open(azure_env, capsys, make) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    mark = len(ident.events)
    ident.token_store_error = make

    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)

    assert run.exc is None and run.code == 0, run.detail()
    opened = _new_sign_ins(ident, mark)
    assert len(opened) == 1 and opened[0].persistent is False, (
        f"expected one browser sign-in, with the tokens in memory: {ident.events[mark:]}"
    )
    lines = _run_only_lines(run.err)
    assert len(lines) == 1, f"expected one stderr line with {_THIS_RUN!r}, found {lines}\n" + run.detail()
    assert str(_STATUS) in lines[0], f"the stderr line does not have the reason: {lines[0]!r}"
    assert len(run.lines_with("not saved")) == 1, run.detail()


@pytest.mark.parametrize("make", _STORE_OS_ERRORS, ids=_STORE_OS_IDS)
def test_x1_token_request_with_no_user_says_that_storage_is_not_available(env, make) -> None:
    env.sign_in()
    ident = env.identity
    signin = env.signin
    credential = signin.get_credential(interactive=False)
    opens = ident.browser_opens
    ident.token_store_error = make

    error = _caught(lambda: credential.get_token(sb.ARM_SCOPE))

    assert isinstance(error, signin.SignInError), f"expected SignInError, got {type(error).__name__}: {error}"
    _assert_not_available(str(error), "the error text")
    assert ident.browser_opens == opens, "a caller with no user opened a browser"


@pytest.mark.parametrize("make", _STORE_OS_ERRORS, ids=_STORE_OS_IDS)
def test_x1_tool_says_that_encrypted_storage_is_not_available(azure_env, make) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    opens = ident.browser_opens
    ident.token_store_error = make

    text = mt.call_error(_ANALYZE, {})

    _assert_not_available(text, "the tool error")
    assert ident.browser_opens == opens, "the MCP server opened a browser"


@pytest.mark.parametrize("interactive", [False, True], ids=["no_user", "interactive"])
@pytest.mark.parametrize("make", _OTHER_OS_ERRORS, ids=_OTHER_OS_IDS)
def test_x1_os_error_from_a_different_place_goes_to_the_caller(env, capsys, make, interactive) -> None:
    env.sign_in()
    ident = env.identity
    signin = env.signin
    credential = signin.get_credential(interactive=interactive)
    library_error = make()
    ident.token_store_error = lambda: library_error
    mark = len(ident.events)
    capsys.readouterr()

    error = _caught(lambda: credential.get_token(sb.ARM_SCOPE))

    assert not isinstance(error, signin.SignInError), f"ARRI changed the error to a sign-in error: {error}"
    assert type(error) is type(library_error), f"expected {type(library_error).__name__}, got {type(error).__name__}"
    assert str(error) == str(library_error)
    assert _new_sign_ins(ident, mark) == [], f"a browser sign-in started: {ident.events[mark:]}"
    assert _run_only_lines(capsys.readouterr().err) == []
    assert credential.saved is True
    assert env.state_file.is_file(), "the saved sign-in is gone"


# ===========================================================================
# X2: Ctrl-C at each point
# ===========================================================================

_SIGN_IN_COMMANDS = ["login", "scan", "build_taxonomy"]


@pytest.mark.parametrize("command", _SIGN_IN_COMMANDS)
def test_x2_ctrl_c_during_the_cache_clear_before_the_browser(azure_env, capsys, command) -> None:
    env = azure_env
    env.require_seam()
    ident = env.identity
    ident.remove_error = KeyboardInterrupt()

    run = _run_command(env, capsys, command)

    assert ident.remove_calls, "the command did not clear the cache before the sign-in\n" + run.detail()
    _assert_cancelled(run)
    assert ident.authenticate_calls() == [], "a browser sign-in started after Ctrl-C"
    assert not env.state_file.exists()
    assert env.azure_calls == [], env.azure_calls


@pytest.mark.parametrize("command", _SIGN_IN_COMMANDS)
def test_x2_ctrl_c_during_the_store_test(azure_env, capsys, command) -> None:
    env = azure_env
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    ident.store_error = KeyboardInterrupt

    run = _run_command(env, capsys, command)

    assert len(ident.store_calls) == 1, f"expected one store test: {ident.events}\n" + run.detail()
    _assert_cancelled(run)
    assert ident.authenticate_calls() == [], "a browser sign-in started after Ctrl-C"
    assert not env.state_file.exists()
    assert env.azure_calls == [], env.azure_calls


@pytest.mark.parametrize("signed_in", [False, True], ids=["not_signed_in", "signed_in"])
def test_x2_ctrl_c_during_logout(env, capsys, signed_in) -> None:
    env.require_seam()
    if signed_in:
        env.sign_in()
    ident = env.identity
    calls = len(ident.remove_calls)
    ident.remove_error = KeyboardInterrupt()

    run = _run_command(env, capsys, "logout")

    assert len(ident.remove_calls) > calls, "logout did not clear the cache\n" + run.detail()
    _assert_cancelled(run)
    assert "Signed out." not in run.out


@pytest.mark.parametrize("command", ["scan", "build_taxonomy"])
def test_x2_ctrl_c_during_a_token_request_of_a_saved_sign_in(azure_env, capsys, command) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    mark = len(ident.events)
    ident.token_store_error = KeyboardInterrupt

    run = _run_command(env, capsys, command)

    assert "get_token" in ident.kinds()[mark:], "the command made no token request\n" + run.detail()
    _assert_cancelled(run)
    assert _new_sign_ins(ident, mark) == [], "a browser sign-in started after Ctrl-C"
    assert env.azure_calls == [], env.azure_calls


def test_x2_ctrl_c_at_a_question_of_a_scan(azure_env, capsys) -> None:
    import builtins

    env = azure_env
    env.sign_in()
    asked: list[str] = []

    def interrupted_input(prompt: str = "") -> str:
        asked.append(prompt)
        raise KeyboardInterrupt()

    env.mp.setattr(builtins, "input", interrupted_input)

    run = _run_command(env, capsys, "scan")

    assert len(asked) == 1, f"expected that the scan stops at its first question: {asked}\n" + run.detail()
    _assert_cancelled(run)


def _second_interrupt(env, first: str) -> list[str]:
    """
    Make two interrupts. The first one is in the browser sign-in or at the
    write of the state file. The second one is in the cache clear that
    ARRI does after the first one.

    Return a list. It gets "second" when the second interrupt occurs.
    """
    ident = env.identity
    signin = env.signin
    fired: list[str] = []
    if first == "browser":
        ident.auth_error = KeyboardInterrupt()

        def first_came() -> bool:
            return "authenticate" in ident.kinds()

    elif first == "state_file_write":

        def write(record):
            fired.append("first")
            raise KeyboardInterrupt()

        env.mp.setattr(signin, "_write_state", write)

        def first_came() -> bool:
            return "first" in fired

    else:
        raise AssertionError(first)
    fake_remove = ident.remove_account

    def remove(record=None, *args, **kwargs):
        if first_came():
            fired.append("second")
            ident.remove_error = KeyboardInterrupt()
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(signin, "_remove_cached_account", remove)
    return fired


@pytest.mark.parametrize("first", ["browser", "state_file_write"])
@pytest.mark.parametrize("command", _SIGN_IN_COMMANDS)
def test_x2_second_ctrl_c_while_arri_handles_the_first(azure_env, capsys, command, first) -> None:
    env = azure_env
    env.require_seam()
    env.require_store_test()
    fired = _second_interrupt(env, first)

    run = _run_command(env, capsys, command)

    assert "second" in fired, (
        "ARRI did not clear the cache after the first Ctrl-C (rulings P3 and X3)\n" + run.detail()
    )
    _assert_cancelled(run)
    assert "Signed in as" not in run.out
    assert env.azure_calls == [], env.azure_calls


# ===========================================================================
# X3: a failed sign-in leaves no token
# ===========================================================================


def _no_username():
    from azure.core.exceptions import ClientAuthenticationError

    return ClientAuthenticationError(message="no username")


_FAILURES = [_no_username, lambda: RuntimeError("judge: the sign-in broke"), KeyboardInterrupt]
_FAILURE_IDS = ["ClientAuthenticationError", "RuntimeError", "KeyboardInterrupt"]
_FAIL_AT = ["credential_build", "authenticate_before_the_browser", "authenticate_after_the_browser"]


def _fail_the_saved_sign_in(env, where: str, make) -> None:
    """Make the persistent browser sign-in fail at one point."""
    ident = env.identity
    if where == "credential_build":
        cls = ident.credential_class
        real_init = cls.__init__

        def init(obj, **kwargs):
            # Only the credential of a new saved sign-in has the cache
            # options and no authentication record.
            if kwargs.get("cache_persistence_options") is not None and kwargs.get("authentication_record") is None:
                raise make()
            real_init(obj, **kwargs)

        env.mp.setattr(cls, "__init__", init)
    elif where == "authenticate_before_the_browser":
        ident.auth_error = make()
    elif where == "authenticate_after_the_browser":
        # The library saved the tokens. Then authenticate() fails.
        ident.save_error = make
    else:
        raise AssertionError(where)


def _expected_steps(where: str) -> list[str]:
    if where == "credential_build":
        return ["remove", "store_test", "remove"]
    return ["remove", "store_test", "authenticate", "remove"]


def _assert_sign_in_failure(env, error: BaseException, make) -> None:
    """The error type of a failed saved sign-in is the type of today."""
    signin = env.signin
    if make is KeyboardInterrupt:
        assert isinstance(error, signin.SignInCancelled), f"expected SignInCancelled, got {type(error).__name__}"
    else:
        assert isinstance(error, signin.SignInError), f"expected SignInError, got {type(error).__name__}: {error}"
        assert not isinstance(error, signin.EncryptedStorageError), (
            "the error is an EncryptedStorageError. A scan would then start a second browser sign-in."
        )


@pytest.mark.parametrize("where", _FAIL_AT)
@pytest.mark.parametrize("make", _FAILURES, ids=_FAILURE_IDS)
def test_x3_failed_login_is_followed_by_one_more_cache_removal(env, make, where) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    signin = env.signin
    _fail_the_saved_sign_in(env, where, make)

    error = _caught(signin.login)

    _assert_sign_in_failure(env, error, make)
    assert _sign_in_steps(ident) == _expected_steps(where), (
        f"expected one more _remove_cached_account call after the failure: {ident.events}"
    )
    assert ident.cache == set(), "a token of the failed sign-in stayed in the cache"
    assert not env.state_file.exists(), "a failed sign-in wrote a state file"
    assert signin.status()["signed_in"] is False


@pytest.mark.parametrize("start", ["not_signed_in", "revoked"])
@pytest.mark.parametrize("make", _FAILURES, ids=_FAILURE_IDS)
def test_x3_failed_sign_in_of_get_credential_is_followed_by_one_more_cache_removal(env, make, start) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    signin = env.signin
    if start == "revoked":
        env.sign_in()
        ident.revoked = True  # A silent token request now needs the user.
    mark = len(ident.events)
    _fail_the_saved_sign_in(env, "authenticate_after_the_browser", make)

    error = _caught(lambda: signin.get_credential(interactive=True))

    _assert_sign_in_failure(env, error, make)
    assert _sign_in_steps(ident, mark) == _expected_steps("authenticate_after_the_browser"), ident.events[mark:]
    assert ident.cache == set(), "a token of the failed sign-in stayed in the cache"
    assert not env.state_file.exists()


@pytest.mark.parametrize("make", _FAILURES, ids=_FAILURE_IDS)
def test_x3_removal_failure_after_a_failed_sign_in_does_not_change_the_error_type(env, make) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    signin = env.signin
    _fail_the_saved_sign_in(env, "authenticate_after_the_browser", make)
    fake_remove = ident.remove_account

    def fails_after_the_sign_in(record=None, *args, **kwargs):
        if "authenticate" in ident.kinds():
            ident.remove_error = RuntimeError("judge: the cache is locked")
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(signin, "_remove_cached_account", fails_after_the_sign_in)

    error = _caught(signin.login)

    _assert_sign_in_failure(env, error, make)
    assert _sign_in_steps(ident) == _expected_steps("authenticate_after_the_browser"), ident.events
    if make is not KeyboardInterrupt:
        low = str(error).lower()
        assert "token" in low and "remain" in low, f"the text does not say that a token can remain: {error}"
    assert not env.state_file.exists()


# ===========================================================================
# X4: no library advice about unencrypted storage
# ===========================================================================

# The full text of the ValueError of azure-identity 1.27.1
# (azure/identity/_persistent_cache.py).
_LIBRARY_TEXT = (
    "Cache encryption is impossible because libsecret dependencies are not installed or are unusable,"
    " for example because no display is available (as in an SSH session). The chained exception has"
    ' more information. Specify "allow_unencrypted_storage=True" to store the cache unencrypted'
    " instead of raising this exception."
)
_ADVICE = ("allow_unencrypted_storage", "chained exception")
_CAUSE_WORD = "libsecret"


def _library_error() -> Exception:
    """Give the encryption error as the library raises it: with a cause."""
    error = ValueError(_LIBRARY_TEXT)
    error.__cause__ = RuntimeError("judge: libsecret did not load")
    return error


def _wrapped_library_error() -> Exception:
    return sb.wrap_as_library(_library_error())


def _assert_no_advice(text: str, where: str) -> None:
    low = text.lower()
    for words in _ADVICE:
        assert words not in low, f"{where} has the library advice {words!r}: {text}"


def _assert_cause_without_advice(text: str, where: str) -> None:
    _assert_no_advice(text, where)
    assert _CAUSE_WORD in text, f"{where} does not keep the cause (the word {_CAUSE_WORD!r}): {text}"


def _refuse_with_the_library_error(ident, where: str) -> None:
    if where == "store_test":
        ident.store_error = _library_error
    elif where == "refused_before_the_browser":
        ident.auth_store_error = _wrapped_library_error
    elif where == "refused_after_the_browser":
        ident.save_error = _wrapped_library_error
    else:
        raise AssertionError(where)


_REFUSED_AT = ["store_test", "refused_before_the_browser", "refused_after_the_browser"]


@pytest.mark.parametrize("where", _REFUSED_AT)
def test_x4_login_error_has_the_cause_and_no_library_advice(env, where) -> None:
    env.require_seam()
    env.require_store_test()
    signin = env.signin
    _refuse_with_the_library_error(env.identity, where)

    with pytest.raises(signin.SignInError) as err:
        signin.login()

    _assert_cause_without_advice(str(err.value), "the error text of login()")
    if where == "store_test":
        assert isinstance(err.value, signin.EncryptedStorageError)
        _assert_cause_without_advice(err.value.reason, "the reason of the EncryptedStorageError")


@pytest.mark.parametrize("where", _REFUSED_AT)
def test_x4_login_command_has_the_cause_and_no_library_advice(env, capsys, where) -> None:
    env.require_seam()
    env.require_store_test()
    _refuse_with_the_library_error(env.identity, where)

    run = _run_command(env, capsys, "login")

    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    _assert_cause_without_advice(run.text, "the output of `arri login`")


@pytest.mark.parametrize("start", ["not_signed_in", "saved_sign_in"])
def test_x4_scan_has_the_cause_and_no_library_advice(azure_env, capsys, start) -> None:
    env = azure_env
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    if start == "not_signed_in":
        ident.store_error = _library_error
    else:
        env.sign_in()
        ident.token_store_error = _wrapped_library_error
    mark = len(ident.events)

    run = _run_command(env, capsys, "scan")

    assert run.exc is None and run.code == 0, run.detail()
    opened = _new_sign_ins(ident, mark)
    assert len(opened) == 1 and opened[0].persistent is False, ident.events[mark:]
    _assert_no_advice(run.text, "the output of the scan")
    lines = _run_only_lines(run.err)
    assert len(lines) == 1, f"expected one stderr line with {_THIS_RUN!r}, found {lines}\n" + run.detail()
    _assert_cause_without_advice(lines[0], "the stderr line before the sign-in")


def test_x4_storage_reason_of_the_credential_has_no_library_advice(env, capsys) -> None:
    env.require_seam()
    env.require_store_test()
    env.identity.store_error = _library_error

    credential = env.signin.get_credential(interactive=True)

    assert credential.saved is False
    _assert_cause_without_advice(str(credential.storage_reason), "storage_reason")
    _assert_no_advice(capsys.readouterr().err, "the stderr text")


def test_x4_logout_command_with_a_state_file_has_no_library_advice(env, capsys) -> None:
    env.sign_in()
    env.identity.remove_error = _library_error()

    run = _run_command(env, capsys, "logout")

    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    _assert_cause_without_advice(run.text, "the output of `arri logout`")


@pytest.mark.parametrize("make", [_library_error, _wrapped_library_error], ids=["ValueError", "wrapped_ValueError"])
def test_x4_tool_error_has_the_cause_and_no_library_advice(azure_env, make) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    opens = ident.browser_opens
    ident.token_store_error = make

    text = mt.call_error(_ANALYZE, {})

    _assert_cause_without_advice(text, "the tool error")
    assert ident.browser_opens == opens, "the MCP server opened a browser"


def test_x4_tool_error_for_an_unusable_state_file_has_no_library_advice(azure_env) -> None:
    env = azure_env
    env.sign_in()
    env.state_file.write_text("{ this is not JSON", encoding="utf-8")
    env.identity.remove_error = _library_error()

    text = mt.call_error(_ANALYZE, {})

    _assert_no_advice(text, "the tool error")


# ===========================================================================
# X5: the messages for a sign-in in memory
# ===========================================================================


def _persistence_error():
    from msal_extensions.persistence import PersistenceError

    return PersistenceError(message="judge reason: the token store did not open")


def _assert_run_again(text: str) -> None:
    assert _LOGIN_HINT not in text, f"the text tells the user to run `arri login`, but a sign-in cannot be saved: {text}"
    assert "again" in text.lower(), f"the text does not tell the user to run the command again: {text}"


def test_x5_azure_refuses_a_later_token_of_a_sign_in_in_memory(env) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    signin = env.signin
    ident.store_error = _persistence_error
    credential = signin.get_credential(interactive=True)
    assert credential.saved is False
    mark = len(ident.events)
    ident.revoked = True  # Azure now needs the user again.

    with pytest.raises(signin.SignInError) as err:
        credential.get_token(sb.ARM_SCOPE)

    _assert_run_again(str(err.value))
    assert _new_sign_ins(ident, mark) == [], "a second browser sign-in started"


def test_x5_azure_refuses_again_after_the_sign_in_in_memory(env) -> None:
    env.sign_in()
    ident = env.identity
    signin = env.signin
    credential = signin.get_credential(interactive=True)
    assert credential.saved is True
    mark = len(ident.events)
    # The token store stops. Azure also refuses the token after the new sign-in.
    ident.token_store_error = _persistence_error
    ident.revoked = True
    ident.stay_revoked = True

    with pytest.raises(signin.SignInError) as err:
        credential.get_token(sb.ARM_SCOPE)

    opened = _new_sign_ins(ident, mark)
    assert len(opened) == 1 and opened[0].persistent is False, ident.events[mark:]
    assert credential.saved is False
    _assert_run_again(str(err.value))


def test_x5_get_credential_with_a_refused_sign_in_in_memory(env) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    signin = env.signin
    ident.store_error = _persistence_error
    ident.revoked = True
    ident.stay_revoked = True

    with pytest.raises(signin.SignInError) as err:
        signin.get_credential(interactive=True)

    opened = _new_sign_ins(ident)
    assert len(opened) == 1 and opened[0].persistent is False, ident.events
    _assert_run_again(str(err.value))


def test_x5_scan_with_a_refused_sign_in_in_memory(azure_env, capsys) -> None:
    env = azure_env
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    ident.store_error = _persistence_error
    ident.revoked = True
    ident.stay_revoked = True

    run = _run_command(env, capsys, "scan")

    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert len(_new_sign_ins(ident)) == 1, ident.events
    _assert_run_again(run.text)
    assert env.azure_calls == [], env.azure_calls


# ===========================================================================
# X6: the store test against the real cache class
# ===========================================================================

_STORE_FILES = {False: "arri.nocae", True: "arri.cae"}


def _use_file_store(env, folder: Path) -> list[bool]:
    """
    Put the real _test_token_store back, with real PersistedTokenCache
    objects on real FilePersistence files in folder behind the loader of
    azure-identity. No Keychain and no network.

    Return a list. It gets the variant (is_cae) of each load.
    """
    import azure.identity._persistent_cache as persistent

    signin = env.signin
    # This call puts the real store test back. It also puts fake caches
    # behind the loader. The lines below replace them.
    env.use_real_store_test()
    fake_load = persistent._load_persistent_cache
    for cls, name, real in _REAL_STORE_METHODS:
        assert real.__name__ != "blocked", "judge: the test module did not get the real method"
        env.mp.setattr(cls, name, real)
    loads: list[bool] = []

    def load(options, is_cae: bool = False):
        assert getattr(options, "allow_unencrypted_storage", False) is False
        loads.append(bool(is_cae))
        location = folder / _STORE_FILES[bool(is_cae)]
        return msal_extensions.PersistedTokenCache(FilePersistence(str(location)))

    env.mp.setattr(persistent, "_load_persistent_cache", load)
    for name, value in list(vars(signin).items()):
        if value == fake_load:
            env.mp.setattr(signin, name, load)
    return loads


def _entries_in(folder: Path) -> dict[str, int]:
    """Give the number of entries of each kind in each store file that has one."""
    found: dict[str, int] = {}
    for name in _STORE_FILES.values():
        path = folder / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        data = json.loads(text) if text.strip() else {}
        for kind, items in data.items():
            if items:
                found[f"{name}:{kind}"] = len(items)
    return found


def _store_files(folder: Path) -> list[Path]:
    return [folder / name for name in _STORE_FILES.values() if (folder / name).is_file()]


def test_x6_first_run_passes_and_leaves_no_entry(env, tmp_path) -> None:
    folder = tmp_path / "judge_token_store"
    folder.mkdir()
    loads = _use_file_store(env, folder)

    assert env.signin._test_token_store() is None

    assert False in loads, f"the store test did not open the cache variant without CAE: {loads}"
    assert _store_files(folder), "the first run did not write the store"
    assert _entries_in(folder) == {}, f"the store test left an entry: {_entries_in(folder)}"


def test_x6_second_run_passes_again_and_leaves_no_entry(env, tmp_path) -> None:
    folder = tmp_path / "judge_token_store"
    folder.mkdir()
    _use_file_store(env, folder)
    signin = env.signin

    assert signin._test_token_store() is None
    files = _store_files(folder)
    assert files, "the first run did not write the store"
    assert signin._test_token_store() is None

    assert _store_files(folder) == files
    assert _entries_in(folder) == {}, f"the store test left an entry: {_entries_in(folder)}"


def test_x6_store_that_cannot_be_written_raises(env, tmp_path) -> None:
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("a read-only file does not stop a write for this user")
    folder = tmp_path / "judge_token_store"
    folder.mkdir()
    _use_file_store(env, folder)
    signin = env.signin
    assert signin._test_token_store() is None
    files = _store_files(folder)
    assert files, "the first run did not write the store"
    for path in files:
        path.chmod(0o400)
    try:
        error = _caught(signin._test_token_store)
    finally:
        for path in files:
            path.chmod(0o600)

    assert isinstance(error, Exception), f"expected an error of the write, got {type(error).__name__}"
    assert _entries_in(folder) == {}
