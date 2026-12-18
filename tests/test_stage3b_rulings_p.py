"""
Stage 3b judge tests for contract section P (rulings P1 to P9) and for
section Q (the rulings on the questions of the judge).

No test opens a browser, calls Azure, runs `az`, touches the Keychain or a
real token cache, or reads the real ~/.arri. Each in-process test uses
judge_support_3b.Env, as the tests of section S do: ARRI_STATE_DIR,
ARRI_REPORTS_DIR and HOME are temporary folders, a fake class is in place of
InteractiveBrowserCredential, the fake of arri.signin._remove_cached_account
is the seam for the token cache, and the fake of
arri.signin._test_token_store is the seam for the store test. The tests of
the real _remove_cached_account and of the real _test_token_store put token
caches in memory behind azure.identity._persistent_cache._load_persistent_cache.

The tests never read LLM_API_KEY. All ids have the demo placeholder form.

How the judge reads section P:
- P1 "the encryption error": the ValueError with the text of
  azure/identity/_persistent_cache.py 1.27.1 ("Cache encryption is
  impossible ..."). The tests give it in two ways. "seam": the fake of
  _remove_cached_account raises it. "loader": the real
  _remove_cached_account runs, and the loader raises it for the two cache
  variants.
- P1 "says that ARRI cannot open the encrypted token store in this session,
  and that a token can remain when the sign-in was saved in a different
  session": the text has "encrypt", "this session", "different session" and
  "remain".
- P1 "a state file existed": also a state file that logout() cannot read
  (ruling Q2).
- P1 "each other load error": PersistenceError and its subclasses,
  KeychainError (macOS only), OSError, RuntimeError, and a ValueError whose
  text does not name the encryption. Each one gives SignInError with
  "remain", also with no state file.
- P2 "one message that starts with Error:": the first output line starts
  with "Error:", and exactly one line starts with it. The test of the role
  list call lets get_credential work and makes the next token request raise.
- P3 "_write_state stops with KeyboardInterrupt": three cases. "before":
  the function raises at its start. "after": the function writes the file,
  then raises. "at_replace": the real function runs, and os.replace (or
  os.rename) raises when the target is signin.json. If a new _write_state
  uses neither call, the third case is skipped.
- P3 "one more time": exactly one seam call after the browser sign-in
  (ruling Q1).
- P4 (second form), the store test function: the real function runs with
  two msal_extensions PersistedTokenCache objects behind the loader. Each
  one has a store in memory. "One read": the function reads the store one
  time or more (a load() call of the store). "One write": it writes the
  store one time or more (a save() call). The tests do not fix which cache
  variants the function opens, so an error is set for the two variants.
  "Goes to the caller": the function raises the same error object.
- P4 "the test fails": the fake store test raises each raw error form of
  M1 and N9, and also a RuntimeError and an OSError ("each error of the
  test"). The wrapped forms are not used here, because the store test does
  not go through the token functions of azure-identity.
- P4 "the store refuses the save": authenticate() of the object with the
  persistent cache raises a storage error, raw or wrapped. Two cases:
  before the fake browser opens, and after the browser sign-in worked. The
  rule is the same for the two cases, because the ruling counts
  authenticate() calls.
- P4 "says that the sign-in is not saved, and tells the user to run the
  command again": the text has "not saved" and "again".
- P4 "one message": no traceback, exit code 1, and a reason text that is a
  sentence is in the output one time only.
- P4 "one line to stderr": a direct call writes exactly one line that is
  not empty to stderr, and nothing to stdout. The line is there before the
  in-memory object opens the browser. "The reason text": the text of the
  storage error. For KeychainError it is the exit status number. In a
  scan, stderr has exactly one line with "this run only", and stdout keeps
  its one line with "not saved".
- P4 "the count": each combination of a start condition, a store test
  result, a result of the save, an Azure answer to the sign-in, and an
  error of the token requests. The tests count the authenticate() calls
  and the browser sign-ins of the fake.
- P4 "the one private azure-identity name": the import statements of the
  package, and module names in string constants.
- P5 is void (ruling P9, second form). The file has no P5 test.
- P6 "no part of the URL value": the user name, the two parts of the
  password and the host name are not in the text. The three unsafe forms
  are the forms of the ruling. A URL with "@" in the path and no user-info
  is also not usable. A password with a literal "@" in the user-info part
  is removed with that part, so that URL is usable (ruling Q3).
- P6 MCP: azure_rbac_enrich gives a tool error for dry_run true and false.
- P6 CLI: a guarded `arri --demo` run with the unsafe URL in LLM_BASE_URL,
  or in a config file.
- P7 "an error from one entry": the removal of the entries of one account
  raises each time. The entries of a second account must go.
- P7 "the first error": the function raises the error object that came
  first. The tests do not fix the order of the variants.
- P7 "an error from one cache variant": a load error, or a search error.
  Ruling Q4: after a search error for one kind of entry, the other kinds of
  that variant are also removed.
- P8 "not usable": the cases of S2, N3 and N6, and a file with mode 000.
  No case is a sign-in that is too old (ruling P9).
- P8 "with no state file at all": the state folder is missing, or it is
  empty.
- Ruling Q5 (P8, the delete fails): signin.json is a folder that is not
  empty, or the state folder is read-only. get_credential raises
  SignInError with `arri login`, and not an OSError.
- P9 (second form) "the package does not read the variable": no string
  constant of the package (docstrings not included) has the text
  SIGNIN_MAX_AGE, and each value of the variable gives the same results.
- P9 "no help text and no message names it": also no text "12h" or "12
  hours" in the help texts and in the string constants of the package.
- P9 "whatever its signed_in_at time": hours old, months old, years old,
  and minutes to months in the future. Also the year 1 and the year 9999:
  each one is an ISO time with a time zone that can become a UTC time.
- P9 "the `arri login` line": one line has "Signed in as", the user name
  and the tenant. The output has `arri logout` and the word "Microsoft",
  and it has no "valid until".
- P9 build_taxonomy: the run stops at a token request that Azure refuses
  (ruling P2), so that it writes no file. Its message must not name the
  variable.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import json
import os
import re
from datetime import timedelta
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3b_rulings_p", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

# The MCP helpers of the stage 3a MCP tests (call, call_ok, call_error).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_3b_p", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

from arri.llm_client import LLMError, resolve_config, without_user_info  # noqa: E402

_ANALYZE = "azure_rbac_analyze"
_HIGH = "azure_rbac_most_access"  # v0.3.0: the renamed tool (CR-17 M1)
_EXPLAIN = "azure_rbac_explain_role"
_ENRICH = "azure_rbac_enrich"
_TOOLS = [(_ANALYZE, {}), (_HIGH, {"limit": 3}), (_EXPLAIN, {"role_name": "Owner"})]
_HOME_ACCOUNT = f"{sb.OBJECT_ID}.{sb.TENANT_ID}"
_SECOND_OBJECT_ID = "00000000-0000-0000-0000-0000000000b2"
_SECOND_HOME_ACCOUNT = f"{_SECOND_OBJECT_ID}.{sb.OTHER_TENANT_ID}"
_DEMO_SUBSCRIPTION = "00000000-0000-0000-0000-000000000001"
_LOGIN_HINT = "arri login"
_LOGOUT_HINT = "arri logout"

_FORMS = sb.cache_error_forms()
_FORM_IDS = [form.name for form in _FORMS]


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path)


@pytest.fixture
def azure_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, fake_azure=True)


@pytest.fixture
def demo_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, demo=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _steps(ident, mark: int = 0) -> list[str]:
    """Give the seam calls and the browser sign-ins after mark, in order."""
    return [kind for kind in ident.kinds()[mark:] if kind in ("remove", "browser")]


def _output_lines(run) -> list[str]:
    return (run.out + "\n" + run.err).splitlines()


def _raises_signin_error(env, interactive: bool = False) -> str:
    """get_credential must raise SignInError. Return the message."""
    signin = env.signin
    with pytest.raises(signin.SignInError) as err:
        signin.get_credential(interactive=interactive)
    return str(err.value)


def _state_dir_files(env) -> list[str]:
    """Give the names of the files in the state folder."""
    if not env.state_dir.is_dir():
        return []
    return sorted(p.name for p in env.state_dir.iterdir())


def _file_facts(path: Path) -> tuple[int, int, int]:
    """Give the size, the change time and the mode of a file."""
    info = os.stat(path)
    return info.st_size, info.st_mtime_ns, info.st_mode


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _break_state(env, case: str) -> None:
    """Change the good state file into a file that _read_state cannot use."""
    path = env.state_file
    state = env.read_state()
    if case == "empty_file":
        path.write_text("", encoding="utf-8")
        return
    if case == "not_json":
        path.write_text("{this is not JSON", encoding="utf-8")
        return
    if case == "json_list":
        path.write_text("[1, 2]", encoding="utf-8")
        return
    if case == "not_readable":
        os.chmod(path, 0o000)
        return
    if case == "no_record":
        del state["record"]
    elif case == "no_signed_in_at":
        del state["signed_in_at"]
    elif case == "time_is_not_a_time":
        state["signed_in_at"] = "yesterday"
    elif case == "time_cannot_become_utc":
        state["signed_in_at"] = "9999-12-31T23:59:59-14:00"
    elif case == "time_has_no_zone":
        state["signed_in_at"] = "2026-01-01T00:00:00"
    elif case == "record_is_not_a_record":
        state["record"] = "this is not a record"
    elif case == "record_field_is_a_number":
        record = json.loads(state["record"])
        record["username"] = 7
        state["record"] = json.dumps(record)
    else:
        raise AssertionError(case)
    path.write_text(json.dumps(state), encoding="utf-8")


def _make_readable(env) -> None:
    """Give the state file its mode back, so that pytest can remove it."""
    if env.state_file.exists():
        os.chmod(env.state_file, 0o600)


_UNUSABLE = [
    "empty_file", "not_json", "json_list", "no_record", "no_signed_in_at", "time_is_not_a_time",
    "time_cannot_become_utc", "time_has_no_zone", "record_is_not_a_record", "record_field_is_a_number",
    "not_readable",
]


def _skip_if_not_possible(case: str) -> None:
    if case == "not_readable" and (os.name != "posix" or _is_root()):
        pytest.skip("the case needs POSIX file modes and a user that is not root")


# -- The real _remove_cached_account with token caches in memory ------------


def _flaky_cache(log: list):
    """
    Give a token cache in memory that can fail.

    fail_for: a removal method name -> (home account id, error). Each call
      of that method for an entry of that account raises the error.
    fail_search: a credential type -> error. Each search of that type raises
      the error.
    Each error that the cache raises goes into log, in order.
    """
    import msal

    class FlakyCache(msal.SerializableTokenCache):
        def __init__(self) -> None:
            super().__init__()
            self.fail_for: dict = {}
            self.fail_search: dict = {}

        def _check(self, method: str, item) -> None:
            rule = self.fail_for.get(method)
            if rule is not None and item.get("home_account_id") == rule[0]:
                log.append(rule[1])
                raise rule[1]

        def remove_rt(self, rt_item):
            self._check("remove_rt", rt_item)
            return super().remove_rt(rt_item)

        def remove_at(self, at_item):
            self._check("remove_at", at_item)
            return super().remove_at(at_item)

        def remove_idt(self, idt_item):
            self._check("remove_idt", idt_item)
            return super().remove_idt(idt_item)

        def remove_account(self, account_item):
            self._check("remove_account", account_item)
            return super().remove_account(account_item)

        def search(self, credential_type, *args, **kwargs):
            error = self.fail_search.get(credential_type)
            if error is not None:
                log.append(error)
                raise error
            return super().search(credential_type, *args, **kwargs)

    return FlakyCache()


class _Loads:
    """
    Stand in for azure.identity._persistent_cache._load_persistent_cache.

    errors: a cache variant (False: nocae, True: cae) -> the error that the
    load of that variant raises. calls: the variant of each load, in order.
    """

    def __init__(self, caches) -> None:
        self.caches = caches
        self.errors: dict = {}
        self.calls: list[bool] = []

    def __call__(self, options=None, is_cae=False, *args, **kwargs):
        self.calls.append(bool(is_cae))
        cache = self.caches.load(options, is_cae)
        error = self.errors.get(bool(is_cae))
        if error is not None:
            raise error
        return cache


def _real_removal(env, errors: dict | None = None, flaky: bool = False):
    """
    Put the real _remove_cached_account back, with token caches in memory.

    Return (the fake caches, the loader, the error log of the caches). With
    flaky=True the two caches can fail (see _flaky_cache).
    """
    import azure.identity._persistent_cache as persistent

    caches = env.use_real_removal()
    log: list = []
    if flaky:
        caches.caches = {False: _flaky_cache(log), True: _flaky_cache(log)}
    loads = _Loads(caches)
    loads.errors.update(errors or {})
    env.mp.setattr(persistent, "_load_persistent_cache", loads)
    return caches, loads, log


def _fill(caches, variant: bool, accounts: int = 2) -> None:
    """Put one or two accounts into one cache variant."""
    caches.add_account(variant)
    if accounts > 1:
        caches.add_account(
            variant, object_id=_SECOND_OBJECT_ID, tenant_id=sb.OTHER_TENANT_ID, username="judge.other@example.test"
        )


def _left_in(caches, variant: bool) -> dict[str, int]:
    prefix = "cae." if variant else "nocae."
    return {name: count for name, count in caches.left().items() if name.startswith(prefix)}


def _removal_error(env, record=None) -> Exception:
    """Run the real _remove_cached_account. It must raise. Return the error."""
    try:
        result = env.signin._remove_cached_account(record)
    except Exception as exc:  # noqa: BLE001  (the test examines the error)
        return exc
    pytest.fail(f"_remove_cached_account raised no error. It returned {result!r}")


def _use_removal_error(env, how: str, make) -> None:
    """
    Make the cache removal fail with a load error.

    how "seam": the fake of _remove_cached_account raises the error.
    how "loader": the real _remove_cached_account runs, and the loader of
    azure-identity raises the error for the two cache variants.
    """
    if how == "seam":
        env.require_seam()
        env.identity.remove_error = make()
    elif how == "loader":
        _real_removal(env, errors={False: make(), True: make()})
    else:
        raise AssertionError(how)


_HOW = ["seam", "loader"]


# ===========================================================================
# P1: sign-out when this session cannot have an encrypted cache
# ===========================================================================


def _other_load_errors() -> list:
    """Give the load errors that keep the rule of N2 (ruling P1)."""
    forms = [
        form for form in _FORMS
        if not form.name.startswith("wrapped_") and form.name not in ("ValueError", "NotImplementedError")
    ]
    forms += [
        sb.ErrorForm("OSError", lambda: OSError("judge: the token store did not open"), None),
        sb.ErrorForm("RuntimeError", lambda: RuntimeError("judge: the cache is locked"), None),
        sb.ErrorForm("other_ValueError", lambda: ValueError("judge: the cache name is not correct"), None),
    ]
    return forms


_OTHER_ERRORS = _other_load_errors()
_OTHER_IDS = [form.name for form in _OTHER_ERRORS]


def _assert_other_session_text(text: str) -> None:
    low = text.lower()
    assert "encrypt" in low, f"the text does not name the encryption: {text}"
    assert "this session" in low, f"the text does not say that the store does not open in this session: {text}"
    assert "different session" in low, f"the text does not name a sign-in of a different session: {text}"
    assert "remain" in low, f"the text does not say that a token can remain: {text}"


def test_p1_removal_lets_the_encryption_error_go_to_the_caller(env) -> None:
    first, second = sb.cache_value_error(), sb.cache_value_error()
    _real_removal(env, errors={False: first, True: second})
    error = _removal_error(env)
    assert error is first or error is second, f"the function raised {error!r}, not the error of the load"
    assert type(error) is ValueError
    assert "encrypt" in str(error).lower()
    assert env.forbidden == [], f"the function used: {env.forbidden}"


@pytest.mark.parametrize("how", _HOW)
def test_p1_logout_with_no_state_file_and_no_encrypted_cache_returns_false(env, how) -> None:
    _use_removal_error(env, how, sb.cache_value_error)
    assert env.signin.logout() is False
    assert not env.state_file.exists()
    assert env.identity.browser_opens == 0


@pytest.mark.parametrize("how", _HOW)
def test_p1_logout_command_with_no_state_file_and_no_encrypted_cache(env, capsys, how) -> None:
    _use_removal_error(env, how, sb.cache_value_error)
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 0, run.detail()
    assert "Not signed in." in [line.strip() for line in run.out.splitlines()], run.detail()
    assert "Signed out." not in run.out
    assert "Traceback" not in run.text
    assert env.identity.browser_opens == 0


@pytest.mark.parametrize("state", ["good", "not_json"])
@pytest.mark.parametrize("how", _HOW)
def test_p1_logout_with_a_state_file_and_no_encrypted_cache_raises(env, how, state) -> None:
    env.sign_in()
    if state != "good":
        _break_state(env, state)
    _use_removal_error(env, how, sb.cache_value_error)
    signin = env.signin
    with pytest.raises(signin.SignInError) as err:
        signin.logout()
    _assert_other_session_text(str(err.value))
    assert not env.state_file.exists(), "logout did not delete the state file"
    assert env.identity.browser_opens == 1, "logout opened a browser"
    # The state file is gone. Thus the next sign-out finds nothing.
    assert signin.logout() is False


@pytest.mark.parametrize("how", _HOW)
def test_p1_logout_command_with_a_state_file_and_no_encrypted_cache_exits_1(env, capsys, how) -> None:
    env.sign_in()
    _use_removal_error(env, how, sb.cache_value_error)
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "Traceback" not in run.text
    _assert_other_session_text(run.text)
    assert "Signed out." not in run.out and "Not signed in." not in run.out, run.detail()
    assert not env.state_file.exists(), "logout did not delete the state file"


def test_p1_not_implemented_load_means_nothing_to_remove(env, capsys) -> None:
    _real_removal(
        env,
        errors={False: sb.cache_not_implemented_error(), True: sb.cache_not_implemented_error()},
    )
    signin = env.signin
    assert signin._remove_cached_account(None) is False
    assert signin.logout() is False
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None and run.code == 0, run.detail()
    assert "Not signed in." in [line.strip() for line in run.out.splitlines()], run.detail()

    signin.login()
    assert env.state_file.is_file()
    assert signin.logout() is True
    assert not env.state_file.exists()

    signin.login()
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None and run.code == 0, run.detail()
    assert "Signed out." in [line.strip() for line in run.out.splitlines()], run.detail()
    assert not env.state_file.exists()
    assert env.forbidden == [], f"the code used: {env.forbidden}"


@pytest.mark.parametrize("with_state", [False, True], ids=["no_state_file", "state_file"])
@pytest.mark.parametrize("how", _HOW)
@pytest.mark.parametrize("form", _OTHER_ERRORS, ids=_OTHER_IDS)
def test_p1_other_load_error_is_a_signin_error(env, form, how, with_state) -> None:
    if with_state:
        env.sign_in()
    _use_removal_error(env, how, form.make)
    signin = env.signin
    with pytest.raises(signin.SignInError) as err:
        signin.logout()
    low = str(err.value).lower()
    assert "remain" in low, f"the message does not say that a token may remain: {err.value}"
    assert not env.state_file.exists(), "the state file stayed after a cache failure"


def test_p1_logout_command_with_no_state_file_and_other_load_error_exits_1(env, capsys) -> None:
    _use_removal_error(env, "loader", lambda: OSError("judge: the token store did not open"))
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "remain" in run.text.lower(), run.detail()
    assert "Traceback" not in run.text
    assert "Not signed in." not in run.out


# ===========================================================================
# P2: build_taxonomy, token refused
# ===========================================================================

_REFUSED = "judge: Azure refused the token"


def _refused():
    from azure.core.exceptions import ClientAuthenticationError

    return ClientAuthenticationError(message=_REFUSED)


def _prepare_taxonomy_run(env) -> None:
    """Set the subscription id. Make a write of the taxonomy file an error."""
    generator = importlib.import_module("arri.role_taxonomy_generator")

    def no_write(*args, **kwargs):
        raise AssertionError("judge: the tool tried to write the taxonomy file")

    # A defect must not write the taxonomy into the package.
    env.mp.setattr(generator, "write_role_taxonomy_template", no_write)
    env.mp.setenv("AZURE_SUBSCRIPTION_ID", _DEMO_SUBSCRIPTION)


def _assert_one_error_message(run) -> None:
    assert run.exc is None, "the tool raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "Traceback" not in run.text
    lines = [line for line in _output_lines(run) if line.strip()]
    assert lines, "the tool printed no message"
    assert lines[0].startswith("Error:"), f"the message does not start with 'Error:': {lines[0]!r}"
    assert len(lines[0].strip()) > len("Error:"), "the message has no text"
    errors = [line for line in lines if line.startswith("Error:")]
    assert len(errors) == 1, f"expected one message, found {errors}"
    assert "Output written to" not in run.out
    assert "Generated taxonomy entries" not in run.out


def test_p2_build_taxonomy_get_credential_raises_client_authentication_error(env, capsys) -> None:
    env.require_seam()
    _prepare_taxonomy_run(env)

    def refuse(*args, **kwargs):
        raise _refused()

    env.mp.setattr(env.signin, "get_credential", refuse)
    run = sb.run_cli(env, capsys, [], module="arri.build_taxonomy")
    _assert_one_error_message(run)
    assert env.identity.browser_opens == 0


def test_p2_build_taxonomy_token_refused_in_get_credential(env, capsys) -> None:
    # The saved sign-in is valid, but Azure refuses the token request.
    env.sign_in()
    _prepare_taxonomy_run(env)
    env.identity.cache_error = _refused
    run = sb.run_cli(env, capsys, [], module="arri.build_taxonomy")
    _assert_one_error_message(run)
    assert env.identity.browser_opens == 1, "the tool opened a browser"


def test_p2_build_taxonomy_token_refused_in_the_role_list_call(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in()
    _prepare_taxonomy_run(env)
    signin = env.signin
    real = signin.get_credential

    def then_refuse(interactive):
        credential = real(interactive=interactive)
        # get_credential worked. Each later token request fails.
        env.identity.cache_error = _refused
        return credential

    env.mp.setattr(signin, "get_credential", then_refuse)
    run = sb.run_cli(env, capsys, [], module="arri.build_taxonomy")
    assert "role_definitions.list" in env.azure_calls, f"the tool did not ask for the role list: {env.azure_calls}"
    _assert_one_error_message(run)
    assert env.identity.browser_opens == 1, "the tool opened a browser"


# ===========================================================================
# P3: Ctrl-C at the state file write
# ===========================================================================

_WRITE_MODES = ["before", "after", "at_replace"]


def _interrupt_state_write(env, mode: str) -> list[str]:
    """
    Make the write of the state file stop with KeyboardInterrupt.

    "before": _write_state raises at its start.
    "after": _write_state writes the file, then raises.
    "at_replace": the real _write_state runs. os.replace and os.rename raise
    one time, when the target is the state file.
    Return a list. It gets one item when the interrupt occurs.
    """
    signin = env.signin
    fired: list[str] = []
    if mode == "before":

        def write(record):
            fired.append(mode)
            raise KeyboardInterrupt()

        env.mp.setattr(signin, "_write_state", write)
    elif mode == "after":
        real_write = signin._write_state

        def write(record):
            real_write(record)
            fired.append(mode)
            raise KeyboardInterrupt()

        env.mp.setattr(signin, "_write_state", write)
    elif mode == "at_replace":
        for name in ("replace", "rename"):
            real_move = getattr(os, name)

            def move(src, dst, *args, _real=real_move, **kwargs):
                if not fired and os.path.basename(os.fspath(dst)) == sb.STATE_FILE_NAME:
                    fired.append(mode)
                    raise KeyboardInterrupt()
                return _real(src, dst, *args, **kwargs)

            env.mp.setattr(os, name, move)
    else:
        raise AssertionError(mode)
    return fired


def _must_cancel(env, fired: list[str], mode: str, call) -> None:
    """
    Run call(). It must raise SignInCancelled.

    A plain KeyboardInterrupt must not go out of a test, because it stops
    pytest. Thus the function catches each error.
    """
    signin = env.signin
    try:
        result = call()
    except signin.SignInCancelled:
        assert fired, "SignInCancelled came, but the judge did not interrupt the state file write"
        return
    except BaseException as exc:  # noqa: BLE001  (see the docstring)
        pytest.fail(f"expected SignInCancelled, but the call raised {type(exc).__name__}: {exc}")
    if not fired and mode == "at_replace":
        pytest.skip("this _write_state uses neither os.replace nor os.rename")
    assert fired, "the sign-in did not call arri.signin._write_state"
    pytest.fail(f"expected SignInCancelled, but the call returned {result!r}")


def _skip_if_no_interrupt(run, fired: list[str], mode: str) -> None:
    if not fired and mode == "at_replace" and run.exc is None and run.code == 0:
        pytest.skip("this _write_state uses neither os.replace nor os.rename")
    assert fired, "the sign-in did not write the state file\n" + run.detail()


def _assert_cancelled(run) -> None:
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 130, run.detail()
    lines = [line for line in _output_lines(run) if "cancelled" in line]
    assert len(lines) == 1, f"expected one line with 'cancelled', found {lines}\n" + run.detail()
    assert "Traceback" not in run.text
    assert "KeyboardInterrupt" not in run.text


def _assert_no_sign_in_left(env) -> None:
    assert not env.state_file.exists(), "a state file stayed after Ctrl-C"
    assert _state_dir_files(env) == [], f"files stayed in the state folder: {_state_dir_files(env)}"
    assert env.identity.cache == set(), "the token of the new sign-in stayed in the cache"
    assert env.signin.status()["signed_in"] is False


@pytest.mark.parametrize("signed_in_before", [False, True], ids=["first_sign_in", "second_sign_in"])
@pytest.mark.parametrize("mode", _WRITE_MODES)
def test_p3_login_ctrl_c_at_the_state_file_write(env, mode, signed_in_before) -> None:
    env.require_seam()
    if signed_in_before:
        env.sign_in()
    ident = env.identity
    mark = len(ident.events)
    opens = ident.browser_opens
    fired = _interrupt_state_write(env, mode)
    _must_cancel(env, fired, mode, env.signin.login)
    assert _steps(ident, mark) == ["remove", "browser", "remove"], (
        f"expected one cache removal, one browser sign-in, then one more cache removal: {ident.events[mark:]}"
    )
    assert ident.browser_opens == opens + 1
    _assert_no_sign_in_left(env)


@pytest.mark.parametrize(
    "error",
    [RuntimeError("judge: the cache is locked"), OSError("judge: the keychain failed"), sb.cache_value_error()],
    ids=["RuntimeError", "OSError", "encryption_ValueError"],
)
@pytest.mark.parametrize("mode", ["before", "after"])
def test_p3_removal_failure_after_ctrl_c_does_not_change_the_result(env, mode, error) -> None:
    env.require_seam()
    ident = env.identity
    fake_remove = ident.remove_account

    def fails_after_the_browser(record=None, *args, **kwargs):
        if "browser" in ident.kinds():
            ident.remove_error = error
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(env.signin, "_remove_cached_account", fails_after_the_browser)
    fired = _interrupt_state_write(env, mode)
    _must_cancel(env, fired, mode, env.signin.login)
    assert _steps(ident) == ["remove", "browser", "remove"], ident.summary()
    assert not env.state_file.exists(), "a state file stayed after Ctrl-C"
    assert _state_dir_files(env) == [], f"files stayed in the state folder: {_state_dir_files(env)}"
    assert env.signin.status()["signed_in"] is False


@pytest.mark.parametrize("bad_state_file", [False, True], ids=["not_signed_in", "state_file_not_usable"])
@pytest.mark.parametrize("mode", _WRITE_MODES)
def test_p3_get_credential_ctrl_c_at_the_state_file_write(env, mode, bad_state_file) -> None:
    env.require_seam()
    if bad_state_file:
        env.sign_in()
        _break_state(env, "not_json")
    ident = env.identity
    mark = len(ident.events)
    fired = _interrupt_state_write(env, mode)
    _must_cancel(env, fired, mode, lambda: env.signin.get_credential(interactive=True))
    assert _steps(ident, mark) == ["remove", "browser", "remove"], ident.events[mark:]
    assert ident.token_calls() == [], "a token request came after Ctrl-C"
    _assert_no_sign_in_left(env)


@pytest.mark.parametrize("mode", _WRITE_MODES)
def test_p3_login_command_ctrl_c_at_the_state_file_write(env, capsys, mode) -> None:
    env.require_seam()
    fired = _interrupt_state_write(env, mode)
    run = sb.run_cli(env, capsys, ["login"])
    _skip_if_no_interrupt(run, fired, mode)
    _assert_cancelled(run)
    assert "Signed in as" not in run.out
    assert _steps(env.identity) == ["remove", "browser", "remove"], env.identity.summary()
    _assert_no_sign_in_left(env)


@pytest.mark.parametrize("start", ["not_signed_in", "state_file_not_usable", "revoked"])
@pytest.mark.parametrize("mode", ["before", "after"])
def test_p3_scan_ctrl_c_at_the_state_file_write(azure_env, capsys, mode, start) -> None:
    env = azure_env
    env.require_seam()
    if start != "not_signed_in":
        env.sign_in()
    if start == "state_file_not_usable":
        _break_state(env, "not_json")
    if start == "revoked":
        env.identity.revoked = True
    ident = env.identity
    mark = len(ident.events)
    fired = _interrupt_state_write(env, mode)
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    _skip_if_no_interrupt(run, fired, mode)
    _assert_cancelled(run)
    assert _steps(ident, mark) == ["remove", "browser", "remove"], ident.events[mark:]
    assert "Available subscriptions" not in run.out
    assert env.azure_calls == [], env.azure_calls
    _assert_no_sign_in_left(env)


# ===========================================================================
# P4 (second form): one browser sign-in per command, at most
# ===========================================================================

_THIS_RUN = "this run only"

# The errors of the store test: the raw forms of rulings M1 and N9.
_STORE_FORMS = sb.store_test_error_forms()
_STORE_IDS = [form.name for form in _STORE_FORMS]
# Each error of the store test counts as "encrypted storage is not
# available". Thus the tests add two errors that no ruling names.
_ALL_STORE_FORMS = _STORE_FORMS + [
    sb.ErrorForm(
        "RuntimeError",
        lambda: RuntimeError("judge reason: the store test did not complete"),
        "judge reason: the store test did not complete",
    ),
    sb.ErrorForm(
        "OSError",
        lambda: OSError("judge reason: the store file is locked"),
        "judge reason: the store file is locked",
    ),
]
_ALL_STORE_IDS = [form.name for form in _ALL_STORE_FORMS]
# The errors that the read or the write of a token store can give.
_IO_FORMS = [
    form for form in _ALL_STORE_FORMS if form.name not in ("ValueError", "NotImplementedError", "PersistenceNotFound")
]
_IO_IDS = [form.name for form in _IO_FORMS]

# The conditions before a sign-in of an interactive caller.
_STARTS = ["not_signed_in", "state_file_not_usable", "revoked"]
# Where the token store refuses the save: authenticate() raises the storage
# error before the browser opens, or after the browser sign-in worked.
_WHERE = ["refused_before_the_browser", "refused_after_the_browser"]


def _prepare_start(env, start: str) -> None:
    """Make the condition before a sign-in of an interactive caller."""
    env.require_seam()
    env.require_store_test()
    if start == "not_signed_in":
        return
    env.sign_in()
    if start == "state_file_not_usable":
        _break_state(env, "not_json")
    elif start == "revoked":
        env.identity.revoked = True  # A silent token request now needs the user.
    elif start != "valid":
        raise AssertionError(start)


def _sign_in_steps(ident, mark: int = 0) -> list[str]:
    """Give the seam calls, the store tests and the sign-ins after mark, in order."""
    return [kind for kind in ident.kinds()[mark:] if kind in ("remove", "store_test", "authenticate")]


def _new_sign_ins(ident, mark: int = 0) -> list:
    """Give the objects that got an authenticate() call after mark, in order."""
    return [ident.instances[index] for kind, index, _ in ident.events[mark:] if kind == "authenticate"]


def _refuse_the_save(ident, where: str, make) -> None:
    if where == "refused_before_the_browser":
        ident.auth_store_error = make
    elif where == "refused_after_the_browser":
        ident.save_error = make
    else:
        raise AssertionError(where)


def _wrapped_persistence_error():
    return sb.wrap_as_library(_persistence_error())


def _quiet(call):
    """
    Run call(). Return its result, or None when it raises.

    A KeyboardInterrupt must not go out of a test, because it stops pytest.
    """
    try:
        return call()
    except Exception:  # noqa: BLE001  (the test counts the sign-ins only)
        return None
    except BaseException as exc:  # noqa: BLE001  (see the docstring)
        pytest.fail(f"the call raised {type(exc).__name__}: {exc}")


class _BrowserWatch:
    """
    Record the stdout and stderr text at each browser sign-in of the fake.

    opens: one item for each browser sign-in: (the object uses the
    persistent cache, the stdout text until then, the stderr text until
    then).
    """

    def __init__(self, env, capsys) -> None:
        self.capsys = capsys
        self.out = ""
        self.err = ""
        self.opens: list[tuple[bool, str, str]] = []
        cls = env.identity.credential_class
        real_browser = cls._browser
        watch = self

        def browser(obj):
            watch.read()
            watch.opens.append((obj.persistent, watch.out, watch.err))
            real_browser(obj)

        env.mp.setattr(cls, "_browser", browser)
        capsys.readouterr()

    def read(self) -> tuple[str, str]:
        out, err = self.capsys.readouterr()
        self.out += out
        self.err += err
        return self.out, self.err


def _run_only_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if _THIS_RUN in line]


def _assert_reason_line(form, err_text: str, where: str) -> str:
    """The stderr text has one line with the reason and "this run only"."""
    lines = _run_only_lines(err_text)
    assert len(lines) == 1, f"expected one stderr line with {_THIS_RUN!r} {where}, found {lines}: {err_text!r}"
    reason = sb.storage_reason(form)
    assert reason in lines[0], f"the stderr line does not have the reason text {reason!r}: {lines[0]!r}"
    return lines[0]


def _assert_one_message(run, form) -> None:
    """The command gives one message with the reason text, and no traceback."""
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert "Traceback" not in run.text
    reason = sb.storage_reason(form)
    assert reason in run.text, f"the output does not have the reason text {reason!r}\n" + run.detail()
    if " " in reason:
        # The reason is a sentence. One message has it one time.
        assert run.text.count(reason) == 1, "the command gave the message more than one time\n" + run.detail()


def _assert_save_refused_text(form, text: str) -> None:
    reason = sb.storage_reason(form)
    assert reason in text, f"the text does not have the reason text {reason!r}: {text}"
    low = text.lower()
    assert "not saved" in low, f"the text does not say that the sign-in is not saved: {text}"
    assert "again" in low, f"the text does not tell the user to run the command again: {text}"


# -- The store test function, with a token store in memory -------------------


def _store_caches(env, content: str | None = "{}"):
    """
    Put the real _test_token_store back. Put two token caches behind the
    loader of azure-identity. Each cache is a msal_extensions
    PersistedTokenCache, as the real cache "arri" is, but its store is an
    object in memory. Thus a read of the store is a load() call, and a write
    is a save() call.

    content: the text in each store at the start. None: the store has no
    item yet.
    Return (the fake caches, the loader, the two stores by cache variant).
    """
    import time as time_module

    import azure.identity._persistent_cache as persistent
    import msal
    import msal_extensions
    import msal_extensions.token_cache as token_cache_module
    from msal_extensions.persistence import BasePersistence, PersistenceNotFound

    class MemoryStore(BasePersistence):
        is_encrypted = True

        def __init__(self, location: Path) -> None:
            self.location = str(location)
            self.content = content
            self.modified = time_module.time()
            self.loads = 0
            self.saves: list[str] = []
            self.load_error: Exception | None = None
            self.save_error: Exception | None = None

        def save(self, content):
            if self.save_error is not None:
                raise self.save_error
            self.saves.append(content)
            self.content = content
            self.modified = time_module.time()

        def load(self):
            self.loads += 1
            if self.load_error is not None:
                raise self.load_error
            if self.content is None:
                raise PersistenceNotFound(location=self.location)
            return self.content

        def time_last_modified(self):
            if self.content is None:
                raise PersistenceNotFound(location=self.location)
            return self.modified

        def get_location(self):
            return self.location

    class StoreCache(msal_extensions.PersistedTokenCache):
        # Env blocks PersistedTokenCache.__init__, because the real one can
        # open the real store. This __init__ sets the same attributes
        # (msal-extensions 1.3.1) for a store in memory.
        def __init__(self, store) -> None:
            msal.SerializableTokenCache.__init__(self)
            self._lock_location = store.get_location() + ".lockfile"
            self._persistence = store
            self._last_sync = 0
            self.is_encrypted = store.is_encrypted

    # PersistedTokenCache.search waits and tries again after a read error.
    # The tests do not wait.
    quick_time = type("QuickTime", (), {"time": staticmethod(time_module.time), "sleep": staticmethod(lambda s: None)})
    env.mp.setattr(token_cache_module, "time", quick_time)

    caches = env.use_real_store_test()
    folder = env.tmp / "token_store"
    folder.mkdir()
    stores = {variant: MemoryStore(folder / f"arri.{_variant_label(variant)}") for variant in (False, True)}
    caches.caches = {variant: StoreCache(stores[variant]) for variant in (False, True)}
    loads = _Loads(caches)
    env.mp.setattr(persistent, "_load_persistent_cache", loads)
    return caches, loads, stores


def _variant_label(variant: bool) -> str:
    return "cae" if variant else "nocae"


def _stored_entries(stores) -> dict[str, int]:
    """Count the token and account entries in the text of each store."""
    counts: dict[str, int] = {}
    for variant, store in stores.items():
        data = json.loads(store.content) if store.content else {}
        for kind in ("AccessToken", "RefreshToken", "IdToken", "Account"):
            if data.get(kind):
                counts[f"{_variant_label(variant)}.{kind}"] = len(data[kind])
    return counts


def _store_test_error(env) -> Exception:
    """Run the real _test_token_store. It must raise. Return the error."""
    try:
        result = env.signin._test_token_store()
    except Exception as exc:  # noqa: BLE001  (the test examines the error)
        return exc
    pytest.fail(f"_test_token_store raised no error. It returned {result!r}")


@pytest.mark.parametrize("content", ["{}", None], ids=["empty_store", "no_store_item_yet"])
def test_p4_store_test_reads_and_writes_and_leaves_no_entry(env, content) -> None:
    caches, loads, stores = _store_caches(env, content)

    assert env.signin._test_token_store() is None

    assert caches.loads, "the store test did not open the token cache"
    for name, unencrypted, _ in caches.loads:
        assert name == sb.CACHE_NAME, f"the store test opened the cache {name!r}"
        assert unencrypted is False, "the store test allows unencrypted token storage"
    used = [stores[variant] for variant in sorted(set(loads.calls))]
    if content is not None:
        assert sum(store.loads for store in used) >= 1, "the store test did not read the token store"
    assert sum(len(store.saves) for store in used) >= 1, "the store test did not write the token store"
    assert _stored_entries(stores) == {}, f"the store test left entries: {_stored_entries(stores)}"
    # No MSAL application, no credential and no network request.
    assert env.forbidden == [], f"the store test used: {env.forbidden}"
    assert env.identity.instances == [], "the store test built a credential"
    assert env.http_hosts == [], f"the store test made a network request: {env.http_hosts}"


@pytest.mark.parametrize("form", _ALL_STORE_FORMS, ids=_ALL_STORE_IDS)
def test_p4_store_test_lets_a_load_error_go_to_the_caller(env, form) -> None:
    # A NotImplementedError is also an error here: the platform has no
    # persistent cache, so ARRI cannot save a sign-in.
    caches, loads, stores = _store_caches(env)
    error = form.make()
    loads.errors.update({False: error, True: error})

    raised = _store_test_error(env)

    assert raised is error, f"the store test raised {raised!r}, not the error of the load"
    assert all(store.saves == [] for store in stores.values()), "the store test wrote a store that did not open"


@pytest.mark.parametrize("form", _IO_FORMS, ids=_IO_IDS)
def test_p4_store_test_lets_a_read_error_go_to_the_caller(env, form) -> None:
    caches, loads, stores = _store_caches(env)
    error = form.make()
    for store in stores.values():
        store.load_error = error

    raised = _store_test_error(env)

    assert raised is error, f"the store test raised {raised!r}, not the error of the read"
    assert _stored_entries(stores) == {}


@pytest.mark.parametrize("form", _IO_FORMS, ids=_IO_IDS)
def test_p4_store_test_lets_a_write_error_go_to_the_caller(env, form) -> None:
    caches, loads, stores = _store_caches(env)
    error = form.make()
    for store in stores.values():
        store.save_error = error

    raised = _store_test_error(env)

    assert raised is error, f"the store test raised {raised!r}, not the error of the write"
    assert _stored_entries(stores) == {}


def _private_identity_names(tree: ast.AST) -> set[str]:
    """Give each private azure-identity name that a module imports."""
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            parts = (node.module or "").split(".")
            if parts[:2] != ["azure", "identity"]:
                continue
            private_module = any(part.startswith("_") for part in parts)
            for alias in node.names:
                if private_module or alias.name.startswith("_"):
                    found.add(f"{node.module}.{alias.name}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts[:2] == ["azure", "identity"] and any(part.startswith("_") for part in parts):
                    found.add(alias.name)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # A module name in a text, for importlib.import_module().
            text = node.value
            if re.fullmatch(r"azure\.identity(\.\w+)+", text) and any(p.startswith("_") for p in text.split(".")):
                found.add(text)
    return found


def test_p4_load_persistent_cache_is_the_one_private_azure_identity_name() -> None:
    permitted = {"azure.identity._persistent_cache._load_persistent_cache", "azure.identity._persistent_cache"}
    bad = []
    for path in sb.package_sources():
        names = _private_identity_names(ast.parse(path.read_text(encoding="utf-8")))
        rel = str(path.relative_to(sb.PKG))
        for name in sorted(names):
            if rel != "signin.py" or name not in permitted:
                bad.append(f"{rel}: {name}")
    assert not bad, f"the package uses a private azure-identity name that the contract does not permit: {bad}"


# -- The order in a saved sign-in --------------------------------------------


@pytest.mark.parametrize("seam_fails", [False, True], ids=["removal_works", "removal_fails"])
@pytest.mark.parametrize("signed_in_before", [False, True], ids=["first_sign_in", "second_sign_in"])
def test_p4_login_clears_the_cache_then_tests_the_store_then_signs_in(env, signed_in_before, seam_fails) -> None:
    env.require_seam()
    env.require_store_test()
    if signed_in_before:
        env.sign_in()
    ident = env.identity
    if seam_fails:
        # Ruling M3: a cache failure in this step is not an error.
        ident.remove_error = RuntimeError("judge: the cache is locked")
    mark = len(ident.events)
    calls = len(ident.store_calls)

    env.signin.login()

    assert _sign_in_steps(ident, mark) == ["remove", "store_test", "authenticate"], (
        f"expected one cache removal, one store test, then one browser sign-in: {ident.events[mark:]}"
    )
    # The module calls the function with no argument.
    assert ident.store_calls[calls:] == [((), {})], ident.store_calls[calls:]
    assert _new_sign_ins(ident, mark)[0].persistent is True
    assert env.state_file.is_file()
    assert env.signin.status()["signed_in"] is True


@pytest.mark.parametrize("start", _STARTS)
def test_p4_get_credential_clears_the_cache_then_tests_the_store_then_signs_in(env, start) -> None:
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    calls = len(ident.store_calls)

    cred = env.signin.get_credential(interactive=True)

    assert _sign_in_steps(ident, mark) == ["remove", "store_test", "authenticate"], (
        f"expected one cache removal, one store test, then one browser sign-in: {ident.events[mark:]}"
    )
    assert ident.store_calls[calls:] == [((), {})], ident.store_calls[calls:]
    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert ident.last_token_instance().persistent is True
    assert env.signin.status()["signed_in"] is True
    assert len(_new_sign_ins(ident, mark)) == 1


# -- The store test fails ----------------------------------------------------


@pytest.mark.parametrize("signed_in_before", [False, True], ids=["first_sign_in", "second_sign_in"])
@pytest.mark.parametrize("form", _ALL_STORE_FORMS, ids=_ALL_STORE_IDS)
def test_p4_login_opens_no_browser_when_the_store_test_fails(env, form, signed_in_before) -> None:
    env.require_seam()
    env.require_store_test()
    if signed_in_before:
        env.sign_in()
    ident = env.identity
    mark = len(ident.events)
    opens = ident.browser_opens
    ident.store_error = form.make
    signin = env.signin

    with pytest.raises(signin.EncryptedStorageError) as err:
        signin.login()

    assert _sign_in_steps(ident, mark) == ["remove", "store_test"], (
        f"expected one cache removal, one store test and no browser sign-in: {ident.events[mark:]}"
    )
    assert ident.browser_opens == opens, "a browser opened"
    text = str(err.value)
    assert "encrypt" in text.lower(), f"the text does not name encrypted storage: {text}"
    reason = sb.storage_reason(form)
    assert reason in text, f"the text does not have the reason text {reason!r}: {text}"
    assert not env.state_file.exists(), "a state file is there, but the token store does not operate"
    assert signin.status()["signed_in"] is False


@pytest.mark.parametrize("form", _ALL_STORE_FORMS, ids=_ALL_STORE_IDS)
def test_p4_login_command_exits_1_when_the_store_test_fails(env, capsys, form) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    ident.store_error = form.make

    run = sb.run_cli(env, capsys, ["login"])

    assert run.code == 1, run.detail()
    _assert_one_message(run, form)
    assert "encrypt" in run.text.lower(), "the message does not name encrypted storage\n" + run.detail()
    assert "Signed in as" not in run.out
    assert ident.authenticate_calls() == [], f"`arri login` opened a browser: {ident.summary()}"
    assert ident.store_calls == [((), {})], ident.store_calls
    # `arri login` does no sign-in for one run only.
    assert _run_only_lines(run.text) == [], run.detail()
    assert not env.state_file.exists()


@pytest.mark.parametrize("start", _STARTS)
@pytest.mark.parametrize("form", _STORE_FORMS, ids=_STORE_IDS)
def test_p4_scan_does_one_memory_sign_in_when_the_store_test_fails(azure_env, capsys, form, start) -> None:
    env = azure_env
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    ident.store_error = form.make

    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)

    assert run.exc is None and run.code == 0, run.detail()
    opened = _new_sign_ins(ident, mark)
    assert len(opened) == 1, f"expected exactly one browser sign-in: {ident.events[mark:]}"
    assert opened[0].persistent is False, "the browser sign-in does not keep the tokens in memory"
    assert _sign_in_steps(ident, mark) == ["remove", "store_test", "authenticate"], ident.events[mark:]
    # The line before the sign-in is on stderr. The line of the CLI after
    # the sign-in stays (rulings N9 and O2).
    _assert_reason_line(form, run.err, "in the scan")
    lines = run.lines_with("not saved")
    assert len(lines) == 1, f"expected one stdout line with 'not saved', found {lines}\n" + run.detail()
    assert "Available subscriptions" in run.out, run.detail()
    assert ident.last_token_instance().persistent is False
    assert ident.cache == set(), "a token went into the persistent cache"
    if start == "not_signed_in":
        assert not env.state_file.exists(), "a state file was written with no usable token store"


# -- The store test passes, and the store refuses the save -------------------


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_p4_login_does_not_sign_in_again_when_the_store_refuses_the_save(env, form, where) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    _refuse_the_save(ident, where, form.make)
    signin = env.signin

    with pytest.raises(signin.SignInError) as err:
        signin.login()

    assert not isinstance(err.value, signin.EncryptedStorageError), (
        "the error is an EncryptedStorageError. A scan would then start a second browser sign-in."
    )
    assert _sign_in_steps(ident) == ["remove", "store_test", "authenticate", "remove"], (
        f"expected one browser sign-in, then one more cache removal: {ident.events}"
    )
    _assert_save_refused_text(form, str(err.value))
    assert not env.state_file.exists(), "a state file was written, but the sign-in is not saved"
    assert _state_dir_files(env) == [], f"files stayed in the state folder: {_state_dir_files(env)}"
    assert ident.cache == set(), "an entry of the sign-in stayed in the token cache"
    assert signin.status()["signed_in"] is False


@pytest.mark.parametrize(
    "error",
    [RuntimeError("judge: the cache is locked"), OSError("judge: the keychain failed"), sb.cache_value_error()],
    ids=["RuntimeError", "OSError", "encryption_ValueError"],
)
@pytest.mark.parametrize("signed_in_before", [False, True], ids=["first_sign_in", "second_sign_in"])
@pytest.mark.parametrize("where", _WHERE)
def test_p4_removal_failure_after_a_refused_save_does_not_change_the_result(
    env, where, signed_in_before, error
) -> None:
    env.require_seam()
    env.require_store_test()
    if signed_in_before:
        env.sign_in()
    ident = env.identity
    mark = len(ident.events)
    form = next(form for form in _FORMS if form.name == "wrapped_PersistenceEncryptionError")
    _refuse_the_save(ident, where, form.make)
    fake_remove = ident.remove_account

    def fails_after_the_sign_in(record=None, *args, **kwargs):
        if "authenticate" in ident.kinds()[mark:]:
            ident.remove_error = error
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(env.signin, "_remove_cached_account", fails_after_the_sign_in)
    signin = env.signin

    with pytest.raises(signin.SignInError) as err:
        signin.login()

    assert not isinstance(err.value, signin.EncryptedStorageError)
    assert _sign_in_steps(ident, mark) == ["remove", "store_test", "authenticate", "remove"], ident.events[mark:]
    _assert_save_refused_text(form, str(err.value))
    assert not env.state_file.exists(), "a state file is there, but the sign-in is not saved"
    assert signin.status()["signed_in"] is False


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("start", _STARTS)
def test_p4_get_credential_does_not_sign_in_again_when_the_store_refuses_the_save(env, capsys, start, where) -> None:
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    form = next(form for form in _FORMS if form.name == "wrapped_PersistenceError")
    _refuse_the_save(ident, where, form.make)
    signin = env.signin
    capsys.readouterr()

    with pytest.raises(signin.SignInError) as err:
        signin.get_credential(interactive=True)

    assert not isinstance(err.value, signin.EncryptedStorageError)
    assert _sign_in_steps(ident, mark) == ["remove", "store_test", "authenticate", "remove"], ident.events[mark:]
    assert _new_sign_ins(ident, mark)[0].persistent is True
    _assert_save_refused_text(form, str(err.value))
    out, err_text = capsys.readouterr()
    assert out == "", f"the sign-in wrote to stdout: {out!r}"
    assert _run_only_lines(err_text) == [], f"the line of an in-memory sign-in is there: {err_text!r}"
    assert ident.cache == set()
    if start == "not_signed_in":
        assert not env.state_file.exists(), "a state file is there, but the sign-in is not saved"


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_p4_login_command_exits_1_when_the_store_refuses_the_save(env, capsys, form, where) -> None:
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    _refuse_the_save(ident, where, form.make)

    run = sb.run_cli(env, capsys, ["login"])

    assert run.code == 1, run.detail()
    _assert_one_message(run, form)
    _assert_save_refused_text(form, run.text)
    assert "Signed in as" not in run.out
    assert len(ident.authenticate_calls()) == 1, f"expected exactly one browser sign-in: {ident.summary()}"
    assert _run_only_lines(run.text) == [], run.detail()
    assert not env.state_file.exists()


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_p4_scan_exits_1_when_the_store_refuses_the_save(azure_env, capsys, form, where) -> None:
    env = azure_env
    env.require_seam()
    env.require_store_test()
    ident = env.identity
    _refuse_the_save(ident, where, form.make)

    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)

    assert run.code == 1, run.detail()
    _assert_one_message(run, form)
    _assert_save_refused_text(form, run.text)
    opened = _new_sign_ins(ident)
    assert len(opened) == 1, f"expected exactly one browser sign-in: {ident.summary()}"
    assert opened[0].persistent is True
    # No in-memory sign-in started. Thus its two lines are not there.
    assert _run_only_lines(run.text) == [], run.detail()
    assert "Signed in as" not in run.out
    assert "Available subscriptions" not in run.out
    assert env.azure_calls == [], f"Azure calls after a sign-in that is not saved: {env.azure_calls}"
    assert not env.state_file.exists()


@pytest.mark.parametrize("where", _WHERE)
@pytest.mark.parametrize("start", ["state_file_not_usable", "revoked"])
def test_p4_scan_with_a_state_file_exits_1_when_the_store_refuses_the_save(azure_env, capsys, start, where) -> None:
    env = azure_env
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    form = next(form for form in _FORMS if form.name == "wrapped_PersistenceError")
    _refuse_the_save(ident, where, form.make)

    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)

    assert run.code == 1, run.detail()
    _assert_one_message(run, form)
    _assert_save_refused_text(form, run.text)
    assert len(_new_sign_ins(ident, mark)) == 1, f"expected exactly one browser sign-in: {ident.events[mark:]}"
    assert _run_only_lines(run.text) == [], run.detail()
    assert "Available subscriptions" not in run.out
    assert env.azure_calls == [], env.azure_calls


# -- The line before an in-memory sign-in ------------------------------------


@pytest.mark.parametrize("start", _STARTS)
@pytest.mark.parametrize("form", _ALL_STORE_FORMS, ids=_ALL_STORE_IDS)
def test_p4_memory_sign_in_after_the_store_test_writes_one_stderr_line_first(env, capsys, form, start) -> None:
    # The path of _interactive_sign_in.
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    ident.store_error = form.make
    watch = _BrowserWatch(env, capsys)

    cred = env.signin.get_credential(interactive=True)
    out, err = watch.read()

    assert [persistent for persistent, _, _ in watch.opens] == [False], (
        f"expected one browser sign-in, with the tokens in memory: {ident.events[mark:]}"
    )
    line = _assert_reason_line(form, watch.opens[0][2], "before the browser sign-in")
    assert out == "", f"the sign-in wrote to stdout: {out!r}"
    assert [text for text in err.splitlines() if text.strip()] == [line], f"expected one stderr line: {err!r}"
    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert ident.last_token_instance().persistent is False
    assert len(_new_sign_ins(ident, mark)) == 1, ident.events[mark:]
    if start == "not_signed_in":
        assert not env.state_file.exists()


@pytest.mark.parametrize("when", ["in_get_credential", "at_a_later_token_request"])
@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_p4_memory_sign_in_at_a_token_request_writes_one_stderr_line_first(env, capsys, form, when) -> None:
    # The path of SignedInCredential._request: the saved sign-in is valid,
    # but the token store is not usable at the token request.
    env.sign_in()
    ident = env.identity
    if when == "in_get_credential":
        ident.token_store_error = form.make
        mark = len(ident.events)
        watch = _BrowserWatch(env, capsys)
        cred = env.signin.get_credential(interactive=True)
    else:
        cred = env.signin.get_credential(interactive=True)
        ident.token_store_error = form.make
        mark = len(ident.events)
        watch = _BrowserWatch(env, capsys)
        assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    out, err = watch.read()

    assert [persistent for persistent, _, _ in watch.opens] == [False], (
        f"expected one browser sign-in, with the tokens in memory: {ident.events[mark:]}"
    )
    line = _assert_reason_line(form, watch.opens[0][2], "before the browser sign-in")
    assert out == "", f"the sign-in wrote to stdout: {out!r}"
    assert [text for text in err.splitlines() if text.strip()] == [line], f"expected one stderr line: {err!r}"
    # The next token requests of this run need no browser.
    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert cred.get_token("https://graph.microsoft.com/.default").token == sb.FAKE_TOKEN
    assert ident.last_token_instance().persistent is False
    assert len(_new_sign_ins(ident, mark)) == 1, ident.events[mark:]
    out, err = watch.read()
    assert len(_run_only_lines(err)) == 1, f"the line came a second time: {err!r}"


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_p4_scan_with_a_saved_sign_in_and_no_usable_store_has_the_stderr_line(azure_env, capsys, form) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    mark = len(ident.events)
    ident.token_store_error = form.make

    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)

    assert run.exc is None and run.code == 0, run.detail()
    _assert_reason_line(form, run.err, "in the scan")
    # Rulings N9 and O2: the line of the CLI after the sign-in stays.
    lines = run.lines_with("not saved")
    assert len(lines) == 1, f"expected one stdout line with 'not saved', found {lines}\n" + run.detail()
    opened = _new_sign_ins(ident, mark)
    assert len(opened) == 1 and opened[0].persistent is False, ident.events[mark:]


def test_p4_saved_sign_in_writes_no_memory_line(env, capsys) -> None:
    env.require_seam()
    watch = _BrowserWatch(env, capsys)
    env.signin.get_credential(interactive=True)
    env.signin.get_credential(interactive=True)
    env.signin.get_credential(interactive=False)
    out, err = watch.read()
    assert [persistent for persistent, _, _ in watch.opens] == [True]
    assert out == "", f"the sign-in wrote to stdout: {out!r}"
    assert _run_only_lines(err) == [], err
    assert env.state_file.is_file()


# -- The count ----------------------------------------------------------------

_COUNT_STORE = ["store_ok", "store_test_fails"]
_COUNT_SAVE = ["save_ok", "refused_before_the_browser", "refused_after_the_browser", "bad_tenant"]
_COUNT_AZURE = ["azure_ok", "azure_refuses_the_sign_in"]
_COUNT_TOKEN = ["token_ok", "token_store_error", "revoked", "always_revoked", "token_store_error_and_always_revoked"]
_COUNT_WHEN = ["from_the_start", "after_get_credential"]


def _set_sign_in_errors(ident, store: str, save: str, azure: str) -> None:
    """Set the store errors and the Azure errors of a browser sign-in."""
    from azure.core.exceptions import ClientAuthenticationError

    if store == "store_test_fails":
        ident.store_error = _persistence_error
    if save in _WHERE:
        _refuse_the_save(ident, save, _wrapped_persistence_error)
    elif save == "bad_tenant":
        ident.auth_store_error = sb.bad_tenant_error
    if azure == "azure_refuses_the_sign_in":
        ident.auth_error = ClientAuthenticationError("judge: Azure refused the sign-in")


def _set_token_errors(ident, token: str) -> None:
    """Set the store errors and the Azure errors of a token request."""
    if "token_store_error" in token:
        ident.token_store_error = _wrapped_persistence_error
    if "revoked" in token:
        ident.revoked = True  # AuthenticationRequiredError.
    if "always_revoked" in token:
        ident.stay_revoked = True  # Azure does not accept a new sign-in.


def _assert_one_sign_in_at_most(ident, mark: int) -> int:
    kinds = ident.kinds()[mark:]
    count = kinds.count("authenticate")
    assert count <= 1, f"expected one browser sign-in at most, found {count}: {ident.events[mark:]}"
    # A token request must not open the browser by itself.
    assert kinds.count("browser") <= 1, f"the browser opened more than one time: {ident.events[mark:]}"
    return count


_COUNT_CASES = [
    (start, store, save, azure, token, when)
    for start in ("not_signed_in", "state_file_not_usable", "valid")
    for store in _COUNT_STORE
    for save in _COUNT_SAVE
    for azure in _COUNT_AZURE
    for token in _COUNT_TOKEN
    for when in _COUNT_WHEN
    # With no token error, the two times are the same case.
    if not (token == "token_ok" and when == "after_get_credential")
]


@pytest.mark.parametrize(
    "start, store, save, azure, token, when", _COUNT_CASES, ids=["-".join(case) for case in _COUNT_CASES]
)
def test_p4_get_credential_and_its_token_requests_sign_in_one_time_at_most(
    env, start, store, save, azure, token, when
) -> None:
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    _set_sign_in_errors(ident, store, save, azure)
    if when == "from_the_start":
        _set_token_errors(ident, token)

    cred = _quiet(lambda: env.signin.get_credential(interactive=True))
    if cred is not None:
        _set_token_errors(ident, token)
        _quiet(lambda: cred.get_token(sb.ARM_SCOPE))
        _quiet(lambda: cred.get_token_info(sb.ARM_SCOPE))
        _quiet(lambda: cred.get_token("https://graph.microsoft.com/.default"))

    _assert_one_sign_in_at_most(ident, mark)


_LOGIN_COUNT_CASES = [
    (start, store, save, azure)
    for start in ("not_signed_in", "valid")
    for store in _COUNT_STORE
    for save in _COUNT_SAVE
    for azure in _COUNT_AZURE
]


@pytest.mark.parametrize(
    "start, store, save, azure", _LOGIN_COUNT_CASES, ids=["-".join(case) for case in _LOGIN_COUNT_CASES]
)
def test_p4_login_signs_in_one_time_at_most(env, start, store, save, azure) -> None:
    _prepare_start(env, start)
    ident = env.identity
    mark = len(ident.events)
    _set_sign_in_errors(ident, store, save, azure)

    _quiet(env.signin.login)

    count = _assert_one_sign_in_at_most(ident, mark)
    if store == "store_test_fails":
        assert count == 0, f"a browser opened, but the store test failed: {ident.events[mark:]}"


# ===========================================================================
# P5 is void (ruling P9, second form): no sign-in is too old. This part has
# only the helpers for a cache clear that fails (P7 and P8).
# ===========================================================================


def _persistence_error():
    from msal_extensions.persistence import PersistenceError

    return PersistenceError(message="judge reason: the token store did not open")


_CLEAR_ERRORS = [
    ("RuntimeError", lambda: RuntimeError("judge: the cache is locked")),
    ("OSError", lambda: OSError("judge: the keychain failed")),
    ("encryption_ValueError", sb.cache_value_error),
    ("PersistenceError", _persistence_error),
]
_CLEAR_IDS = [name for name, _ in _CLEAR_ERRORS]
_CLEAR_MAKERS = [make for _, make in _CLEAR_ERRORS]


def _assert_token_can_remain(text: str, with_login: bool) -> None:
    low = text.lower()
    assert "token" in low and "remain" in low, f"the text does not say that a token can remain: {text}"
    assert _LOGOUT_HINT in text, f"the text does not name `arri logout`: {text}"
    if with_login:
        assert _LOGIN_HINT in text, f"the text does not name `arri login`: {text}"


# ===========================================================================
# P6: a base URL that is not safe to show
# ===========================================================================

# These values are dummies. They are not the user name, the password or the
# host of a real service.
_URL_USER = "judgeurluser"
_URL_HOST = "judgehostzq.test"
_UNSAFE_PASSWORDS = {"hash": "S3cr#tZQ", "slash": "S3cr/tZQ", "question": "S3cr?tZQ"}
_UNSAFE_KINDS = sorted(_UNSAFE_PASSWORDS)
_URL_PIECES = (_URL_USER, "S3cr", "tZQ", "judgehostzq")
_SECRET_PIECES = (_URL_USER, "S3cr", "tZQ")
_MODEL = js.FAKE_MODEL_NAME


def _unsafe_url(kind: str) -> str:
    return f"http://{_URL_USER}:{_UNSAFE_PASSWORDS[kind]}@{_URL_HOST}:8080/v1"


def _assert_no_url_piece(text: str, where: str, pieces=_URL_PIECES) -> None:
    for piece in pieces:
        assert piece not in text, f"a part of the endpoint URL ({piece!r}) is in {where}: {text[-1500:]}"


def _assert_unsafe_url_text(text: str) -> None:
    low = text.lower()
    assert "LLM_BASE_URL" in text, f"the text does not name LLM_BASE_URL: {text}"
    assert "base_url" in text, f"the text does not name base_url: {text}"
    assert "@" in text and "host" in low, f"the text does not say that an @ is outside the host part: {text}"
    assert "password" in low, f"the text does not name the password: {text}"
    assert "not used" in low, f"the text does not say that a password in the URL is not used: {text}"
    assert "remove" in low, f"the text does not say that the password must be removed: {text}"
    _assert_no_url_piece(text, "the error text")


def _config_inputs(url: str, via: str) -> tuple[dict, dict]:
    """Give (file_defaults, env) for resolve_config. The env has no API key."""
    if via == "env":
        return {"model": _MODEL}, {"LLM_BASE_URL": url}
    return {"base_url": url, "model": _MODEL}, {}


@pytest.mark.parametrize("via", ["env", "file"])
@pytest.mark.parametrize("kind", _UNSAFE_KINDS)
def test_p6_resolve_config_refuses_a_url_with_an_at_sign_outside_the_host(kind, via) -> None:
    file_defaults, env_values = _config_inputs(_unsafe_url(kind), via)
    with pytest.raises(LLMError) as err:
        resolve_config(file_defaults, env_values)
    _assert_unsafe_url_text(str(err.value))


@pytest.mark.parametrize("via", ["env", "file"])
def test_p6_resolve_config_refuses_an_at_sign_in_the_path(via) -> None:
    # This URL has no user-info part. The "@" is still in the URL.
    file_defaults, env_values = _config_inputs(f"http://{_URL_HOST}:8080/v1/S3cr@tZQ", via)
    with pytest.raises(LLMError) as err:
        resolve_config(file_defaults, env_values)
    _assert_unsafe_url_text(str(err.value))


_SAFE_URLS = [
    ("plain", "http://127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
    ("user_info", f"http://{_URL_USER}:S3crXtZQ@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
    ("percent_40_in_password", f"http://{_URL_USER}:S3cr%40tZQ@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
    ("percent_40_in_user", f"http://{_URL_USER}%40example.test:S3crXtZQ@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
    ("at_sign_in_password", f"http://{_URL_USER}:S3cr@tZQ@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
    ("percent_40_in_path", "http://127.0.0.1:8080/v1%40x", "http://127.0.0.1:8080/v1%40x"),
]


@pytest.mark.parametrize("via", ["env", "file"])
@pytest.mark.parametrize("url, expected", [(u, e) for _, u, e in _SAFE_URLS], ids=[n for n, _, _ in _SAFE_URLS])
def test_p6_resolve_config_accepts_a_safe_url(url, expected, via) -> None:
    file_defaults, env_values = _config_inputs(url, via)
    cfg = resolve_config(file_defaults, env_values)
    assert cfg.base_url == expected
    assert cfg.host == "127.0.0.1"
    assert "@" not in cfg.base_url
    _assert_no_url_piece(cfg.base_url + " " + cfg.describe_endpoint(), "the configuration", _SECRET_PIECES)


@pytest.mark.parametrize("kind", _UNSAFE_KINDS)
def test_p6_without_user_info_is_unchanged_for_the_unsafe_forms(kind) -> None:
    # Python reads these URLs with the password in the host part. Thus
    # without_user_info finds no user-info part, and the URL comes back.
    url = _unsafe_url(kind)
    assert without_user_info(url) == url


@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
        (f"http://{_URL_USER}:S3crXtZQ@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
        (f"http://{_URL_USER}@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
        (f"http://{_URL_USER}:S3cr%40tZQ@127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1"),
        (f"https://{_URL_USER}:S3cr@tZQ@{_URL_HOST}/v1?x=1", f"https://{_URL_HOST}/v1?x=1"),
        ("http://127.0.0.1:8080/v1%40x", "http://127.0.0.1:8080/v1%40x"),
        ("", ""),
    ],
)
def test_p6_without_user_info_is_unchanged_for_other_urls(url, expected) -> None:
    assert without_user_info(url) == expected


def _model_run(extra_env: dict | None = None, llm_config: dict | None = None):
    """Run `python -m arri.model_run --out <base>/out/run.json --principals 1`."""

    def args_fn(base: Path) -> list[str]:
        return ["--out", str(base / "out" / "run.json"), "--principals", "1"]

    return sb.run_module("arri.model_run", args_fn, llm_config=llm_config, extra_env=extra_env)


def _out_files_text(run) -> str:
    """Give the text of each file that the tool wrote into the out folder."""
    parts = []
    for path in sorted(run.out_dir.rglob("*")):
        if path.is_file():
            parts.append(path.name + "\n" + path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def _assert_unsafe_model_run(run) -> None:
    assert run.returncode == 2, run.detail()
    assert "Traceback" not in run.text, run.detail()
    assert run.text.strip(), "the tool printed no message"
    for label, text in (("stdout", run.stdout), ("stderr", run.stderr), ("the output file", _out_files_text(run))):
        _assert_no_url_piece(text, label)
    bad = js.bad_network_events(run.events) + [e for e in run.events if e["kind"] == "loopback"]
    assert not bad, f"the tool tried a request or built a credential: {bad[:5]}"


@pytest.mark.parametrize("via", ["env", "file"])
@pytest.mark.parametrize("kind", _UNSAFE_KINDS)
def test_p6_model_run_exits_2_and_shows_no_part_of_the_url(kind, via) -> None:
    url = _unsafe_url(kind)
    if via == "env":
        run = _model_run(extra_env={"LLM_BASE_URL": url, "LLM_MODEL": _MODEL})
    else:
        run = _model_run(llm_config={"base_url": url, "model": _MODEL})
    _assert_unsafe_model_run(run)
    assert "LLM_BASE_URL" in run.text and "base_url" in run.text, (
        "the message does not name LLM_BASE_URL and base_url\n" + run.detail()
    )


@pytest.mark.parametrize("kind", _UNSAFE_KINDS)
def test_p6_model_run_with_a_second_config_error_shows_no_part_of_the_url(kind) -> None:
    # The config has two errors. The contract does not tell which message
    # comes. No message can show a part of the URL.
    run = _model_run(llm_config={"base_url": _unsafe_url(kind), "model": _MODEL, "max_tokens": "abc"})
    _assert_unsafe_model_run(run)


def test_p6_model_run_with_a_percent_encoded_at_sign_works() -> None:
    with sb.UsageModel() as model:
        port = model.port
        url = f"http://{_URL_USER}:S3cr%40tZQ@127.0.0.1:{port}/v1"
        run = _model_run(extra_env={"LLM_BASE_URL": url, "LLM_MODEL": _MODEL})
        requests = len(model.requests)
    assert run.returncode == 0, run.detail()
    assert requests == 1, f"expected one model request, found {requests}"
    out_path = run.out_dir / "run.json"
    assert out_path.is_file(), "the tool wrote no output file\n" + run.detail()
    out = json.loads(out_path.read_text(encoding="utf-8"))
    assert out["endpoint_host"] == "127.0.0.1", out["endpoint_host"]
    assert [p["ok"] for p in out["principals"]] == [True], out["principals"]
    for label, text in (("stdout", run.stdout), ("stderr", run.stderr), ("the output file", _out_files_text(run))):
        _assert_no_url_piece(text, label, _SECRET_PIECES)
    assert not js.bad_network_events(run.events, port), js.bad_network_events(run.events, port)[:5]


def _set_endpoint(env, url: str, via: str) -> None:
    """Give the MCP server an endpoint, as an operator does."""
    if via == "env":
        env.mp.setenv("LLM_BASE_URL", url)
        env.mp.setenv("LLM_MODEL", _MODEL)
    else:
        path = env.tmp / "llm_unsafe.json"
        path.write_text(json.dumps({"base_url": url, "model": _MODEL}), encoding="utf-8")
        env.mp.setenv("ARRI_LLM_CONFIG", str(path))


@pytest.mark.parametrize("dry_run", [True, False], ids=["dry_run", "run"])
@pytest.mark.parametrize("via", ["env", "file"])
@pytest.mark.parametrize("kind", _UNSAFE_KINDS)
def test_p6_enrich_tool_gives_an_error_with_no_part_of_the_url(demo_env, kind, via, dry_run) -> None:
    env = demo_env
    path = sb.place_demo_report(env.reports)
    before = path.read_bytes()
    _set_endpoint(env, _unsafe_url(kind), via)

    ok, data = mt.call(_ENRICH, {"report_id": path.stem, "dry_run": dry_run})
    text = data if isinstance(data, str) else json.dumps(data)

    _assert_no_url_piece(text, "the tool result")
    assert not ok, f"the tool gave a result for a URL that is not usable: {text[:500]}"
    assert "LLM_BASE_URL" in text, f"the tool error does not name LLM_BASE_URL: {text}"
    assert path.read_bytes() == before, "the tool changed the report file"
    assert set(js.snapshot(env.reports)) == {path.name}, "the tool wrote a file"


# The answers of a demo run with a model endpoint: subscriptions 0 (all),
# principal 1, then N for each question that follows. The last line is not
# read when the AI step asks no consent question.
_CLI_INPUT = js.SUBS_ALL + "1\nN\nN\nN\n"


@pytest.mark.parametrize(
    "kind, via",
    [("hash", "env"), ("slash", "env"), ("question", "env"), ("hash", "file")],
    ids=["hash_env", "slash_env", "question_env", "hash_file"],
)
def test_p6_cli_shows_no_part_of_the_url(kind, via) -> None:
    url = _unsafe_url(kind)
    if via == "env":
        run = sb.run_demo(_CLI_INPUT, extra_env={"LLM_BASE_URL": url, "LLM_MODEL": _MODEL})
    else:
        run = sb.run_demo(_CLI_INPUT, llm_config={"base_url": url, "model": _MODEL})
    for label, text in (("stdout", run.stdout), ("stderr", run.stderr)):
        _assert_no_url_piece(text, label)
    assert "Traceback" not in run.stdout + run.stderr, run.detail()
    assert run.returncode == 0, run.detail()
    bad = js.bad_network_events(run.events) + [e for e in run.events if e["kind"] == "loopback"]
    assert not bad, f"the CLI tried a request or built a credential: {bad[:5]}"


# ===========================================================================
# P7: the cache clear does all the work that it can
# ===========================================================================

_REMOVALS = [
    ("remove_rt", "refresh_token"),
    ("remove_at", "access_token"),
    ("remove_idt", "id_token"),
    ("remove_account", "account"),
]


def _variant_name(variant: bool) -> str:
    return "cae" if variant else "nocae"


@pytest.mark.parametrize("variant", [False, True], ids=["nocae", "cae"])
@pytest.mark.parametrize("method, label", _REMOVALS, ids=[label for _, label in _REMOVALS])
def test_p7_error_from_one_entry_does_not_stop_the_other_entries(env, method, label, variant) -> None:
    caches, loads, log = _real_removal(env, flaky=True)
    _fill(caches, False)
    _fill(caches, True)
    error = RuntimeError("judge: this entry cannot be removed")
    caches.caches[variant].fail_for[method] = (_HOME_ACCOUNT, error)

    raised = _removal_error(env)

    assert raised is error, f"the function raised {raised!r}, not the first error"
    # Only the one entry stays. Each other entry of the two variants is gone.
    assert caches.left() == {f"{_variant_name(variant)}.{label}": 1}, f"entries in the cache: {caches.left()}"
    assert set(loads.calls) == {False, True}, f"the loads: {loads.calls}"
    assert env.forbidden == [], f"the function used: {env.forbidden}"


def test_p7_two_errors_raise_the_first_one(env) -> None:
    caches, loads, log = _real_removal(env, flaky=True)
    _fill(caches, False)
    _fill(caches, True)
    in_nocae = RuntimeError("judge: an entry of the nocae variant cannot be removed")
    in_cae = OSError("judge: an entry of the cae variant cannot be removed")
    caches.caches[False].fail_for["remove_rt"] = (_HOME_ACCOUNT, in_nocae)
    caches.caches[True].fail_for["remove_account"] = (_SECOND_HOME_ACCOUNT, in_cae)

    raised = _removal_error(env)

    assert in_nocae in log and in_cae in log, f"the function did not try each entry: {log}"
    assert raised is log[0], f"the function raised {raised!r}. The first error was {log[0]!r}"
    assert caches.left() == {"nocae.refresh_token": 1, "cae.account": 1}, f"entries in the cache: {caches.left()}"


_LOAD_ERRORS = [
    ("OSError", lambda: OSError("judge: the token store did not open")),
    ("PersistenceError", _persistence_error),
    ("encryption_ValueError", sb.cache_value_error),
]


@pytest.mark.parametrize("variant", [False, True], ids=["nocae_fails", "cae_fails"])
@pytest.mark.parametrize("make", [make for _, make in _LOAD_ERRORS], ids=[name for name, _ in _LOAD_ERRORS])
def test_p7_load_error_does_not_stop_the_other_variant(env, make, variant) -> None:
    error = make()
    caches, loads, log = _real_removal(env, errors={variant: error})
    _fill(caches, False)
    _fill(caches, True)

    raised = _removal_error(env)

    assert raised is error, f"the function raised {raised!r}, not the error of the load"
    assert set(loads.calls) == {False, True}, f"the function did not load the two variants: {loads.calls}"
    assert _left_in(caches, not variant) == {}, f"entries stayed in the other variant: {caches.left()}"
    assert env.forbidden == [], f"the function used: {env.forbidden}"


@pytest.mark.parametrize("variant", [False, True], ids=["nocae_fails", "cae_fails"])
@pytest.mark.parametrize("label", ["refresh_token", "account"])
def test_p7_search_error_does_not_stop_the_other_variant(env, label, variant) -> None:
    import msal

    kinds = msal.TokenCache.CredentialType
    kind = {"refresh_token": kinds.REFRESH_TOKEN, "account": kinds.ACCOUNT}[label]
    caches, loads, log = _real_removal(env, flaky=True)
    _fill(caches, False)
    _fill(caches, True)
    error = RuntimeError("judge: the cache cannot list its entries")
    caches.caches[variant].fail_search[kind] = error

    raised = _removal_error(env)
    # The judge must count the entries. Thus the search must work again.
    caches.caches[variant].fail_search.clear()

    assert raised is error, f"the function raised {raised!r}, not the first error"
    assert _left_in(caches, not variant) == {}, f"entries stayed in the other variant: {caches.left()}"


@pytest.mark.parametrize("variant", [False, True], ids=["nocae", "cae"])
@pytest.mark.parametrize("label", [label for _, label in _REMOVALS])
def test_p7_search_error_for_one_kind_does_not_stop_the_other_kinds(env, label, variant) -> None:
    # Ruling Q4.
    import msal

    kinds = msal.TokenCache.CredentialType
    kind = {
        "refresh_token": kinds.REFRESH_TOKEN,
        "access_token": kinds.ACCESS_TOKEN,
        "id_token": kinds.ID_TOKEN,
        "account": kinds.ACCOUNT,
    }[label]
    caches, loads, log = _real_removal(env, flaky=True)
    _fill(caches, False)
    _fill(caches, True)
    error = RuntimeError("judge: the cache cannot list its entries")
    caches.caches[variant].fail_search[kind] = error

    raised = _removal_error(env)
    # The judge must count the entries. Thus the search must work again.
    caches.caches[variant].fail_search.clear()

    assert raised is error, f"the function raised {raised!r}, not the first error"
    # Only the entries of that one kind stay, for the two accounts.
    assert caches.left() == {f"{_variant_name(variant)}.{label}": 2}, f"entries in the cache: {caches.left()}"


@pytest.mark.parametrize("variant", [False, True], ids=["nocae_absent", "cae_absent"])
def test_p7_not_implemented_from_one_load_is_not_an_error(env, variant) -> None:
    caches, loads, log = _real_removal(env, errors={variant: sb.cache_not_implemented_error()})
    _fill(caches, not variant)
    assert env.signin._remove_cached_account(None) is True
    assert _left_in(caches, not variant) == {}, f"entries stayed in the cache: {caches.left()}"
    assert set(loads.calls) == {False, True}, f"the loads: {loads.calls}"
    # Nothing is left to remove. Thus the next result is False.
    assert env.signin._remove_cached_account(None) is False


def test_p7_not_implemented_load_does_not_hide_an_entry_error(env) -> None:
    caches, loads, log = _real_removal(env, errors={False: sb.cache_not_implemented_error()}, flaky=True)
    _fill(caches, True)
    error = OSError("judge: this entry cannot be removed")
    caches.caches[True].fail_for["remove_at"] = (_HOME_ACCOUNT, error)
    raised = _removal_error(env)
    assert raised is error, f"the function raised {raised!r}"
    assert caches.left() == {"cae.access_token": 1}, f"entries in the cache: {caches.left()}"


def test_p7_logout_removes_the_other_entries_and_says_that_a_token_may_remain(env) -> None:
    env.sign_in()
    caches, loads, log = _real_removal(env, flaky=True)
    _fill(caches, False)
    _fill(caches, True)
    caches.caches[False].fail_for["remove_rt"] = (_HOME_ACCOUNT, RuntimeError("judge: this entry cannot be removed"))
    signin = env.signin
    with pytest.raises(signin.SignInError) as err:
        signin.logout()
    assert "remain" in str(err.value).lower(), str(err.value)
    assert caches.left() == {"nocae.refresh_token": 1}, f"entries in the cache: {caches.left()}"
    assert not env.state_file.exists(), "logout did not delete the state file"


# ===========================================================================
# P8: a state file that exists but is not usable, with no user to ask
# ===========================================================================


@pytest.mark.parametrize("case", _UNUSABLE)
def test_p8_unusable_state_file_is_cleared_and_deleted(env, case) -> None:
    _skip_if_not_possible(case)
    env.sign_in()
    _break_state(env, case)
    ident = env.identity
    calls = len(ident.remove_calls)
    built = len(ident.instances)
    seen: list[bool] = []
    fake_remove = ident.remove_account

    def spy(record=None, *args, **kwargs):
        seen.append(env.state_file.exists())
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(env.signin, "_remove_cached_account", spy)
    try:
        message = _raises_signin_error(env, interactive=False)
        assert _LOGIN_HINT in message, message
        assert ident.remove_calls[calls:] == [None], f"expected one seam call with None: {ident.remove_calls[calls:]}"
        assert seen == [True], "the state file was deleted before the seam call"
        assert not env.state_file.exists(), "the state file that is not usable stayed"
        assert ident.cache == set(), "the token cache is not clear"
        assert len(ident.instances) == built, "get_credential(interactive=False) built a credential"
        assert ident.token_calls() == [], "get_credential(interactive=False) made a token request"
        assert ident.browser_opens == 1, "a browser opened with interactive=False"

        # Now there is no state file. Ruling L3: no cache call.
        message = _raises_signin_error(env, interactive=False)
        assert _LOGIN_HINT in message, message
        assert len(ident.remove_calls) == calls + 1, "a cache call came with no state file"
    finally:
        _make_readable(env)


@pytest.mark.parametrize("make", _CLEAR_MAKERS, ids=_CLEAR_IDS)
@pytest.mark.parametrize("case", ["not_json", "record_is_not_a_record", "time_is_not_a_time", "not_readable"])
def test_p8_unusable_state_file_stays_when_the_cache_clear_fails(env, case, make) -> None:
    _skip_if_not_possible(case)
    env.sign_in()
    _break_state(env, case)
    ident = env.identity
    calls = len(ident.remove_calls)
    built = len(ident.instances)
    before = _file_facts(env.state_file)
    ident.remove_error = make()
    try:
        for attempt in (1, 2):
            message = _raises_signin_error(env, interactive=False)
            _assert_token_can_remain(message, with_login=False)
            assert ident.remove_calls[calls:] == [None] * attempt, (
                f"call {attempt}: expected one more seam call with None: {ident.remove_calls[calls:]}"
            )
            assert env.state_file.exists(), "ARRI deleted the state file, but it could not clear the token cache"
            assert _file_facts(env.state_file) == before, "ARRI changed the state file"
            assert env.signin.status()["signed_in"] is False
        assert len(ident.instances) == built, "get_credential(interactive=False) built a credential"
        assert ident.browser_opens == 1, "a browser opened with interactive=False"

        # Now the cache can be cleared. Then the state file goes.
        ident.remove_error = None
        message = _raises_signin_error(env, interactive=False)
        assert _LOGIN_HINT in message, message
        assert ident.remove_calls[calls:] == [None] * 3
        assert not env.state_file.exists(), "the state file that is not usable stayed"
        assert ident.cache == set()
    finally:
        _make_readable(env)


@pytest.mark.parametrize("folder", ["missing", "empty"])
def test_p8_no_state_file_makes_no_cache_call(env, folder) -> None:
    env.require_seam()
    if folder == "empty":
        env.state_dir.mkdir(parents=True)
    ident = env.identity
    ident.cache.add("judge-account-with-no-state-file")
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    # Ruling L3 is unchanged: no cache call and no credential.
    assert ident.remove_calls == [], f"a cache call came with no state file: {ident.remove_calls}"
    assert ident.store_calls == [], "a test of the token store came with no state file"
    assert ident.instances == [], ident.summary()
    assert ident.cache == {"judge-account-with-no-state-file"}
    assert not env.state_file.exists()


@pytest.mark.parametrize("tool, args", _TOOLS)
def test_p8_tools_clear_an_unusable_state_file(azure_env, tool, args) -> None:
    env = azure_env
    env.sign_in()
    _break_state(env, "not_json")
    ident = env.identity
    calls = len(ident.remove_calls)
    text = mt.call_error(tool, args)
    assert _LOGIN_HINT in text, f"{tool}: the tool error does not name `arri login`: {text}"
    assert ident.remove_calls[calls:] == [None], ident.remove_calls[calls:]
    assert not env.state_file.exists(), "the state file that is not usable stayed"
    assert ident.cache == set()
    assert ident.browser_opens == 1, "the MCP server opened a browser"
    assert env.azure_calls == [], env.azure_calls


def test_p8_tool_says_that_a_token_can_remain_when_the_clear_fails(azure_env) -> None:
    env = azure_env
    env.sign_in()
    _break_state(env, "not_json")
    ident = env.identity
    calls = len(ident.remove_calls)
    ident.remove_error = RuntimeError("judge: the cache is locked")
    text = mt.call_error(_ANALYZE, {})
    _assert_token_can_remain(text, with_login=False)
    assert ident.remove_calls[calls:] == [None], ident.remove_calls[calls:]
    assert env.state_file.is_file(), "the state file is gone, but the token cache is not clear"
    assert ident.browser_opens == 1, "the MCP server opened a browser"
    assert env.azure_calls == [], env.azure_calls


# -- Ruling Q5: the cache clear worked, and the state file cannot be deleted --

_NO_DELETE = ["state_file_is_a_folder", "state_folder_is_read_only"]


def _block_the_delete(env, case: str) -> None:
    """Make a state file that is not usable and that cannot be deleted."""
    env.state_dir.mkdir(parents=True)
    if case == "state_file_is_a_folder":
        env.state_file.mkdir()
        (env.state_file / "judge.txt").write_text("judge", encoding="utf-8")
    elif case == "state_folder_is_read_only":
        if os.name != "posix" or _is_root():
            pytest.skip("the case needs POSIX file modes and a user that is not root")
        env.state_file.write_text("{this is not JSON", encoding="utf-8")
        os.chmod(env.state_dir, 0o500)
    else:
        raise AssertionError(case)


def _unblock_the_delete(env) -> None:
    """Give the state folder its mode back, so that pytest can remove it."""
    if env.state_dir.is_dir():
        os.chmod(env.state_dir, 0o700)


@pytest.mark.parametrize("case", _NO_DELETE)
def test_p8_state_file_that_cannot_be_deleted_still_gives_the_login_error(env, case) -> None:
    env.require_seam()
    _block_the_delete(env, case)
    ident = env.identity
    ident.cache.add(_HOME_ACCOUNT)
    try:
        # The call must raise SignInError. An OSError is a traceback.
        message = _raises_signin_error(env, interactive=False)
        assert _LOGIN_HINT in message, message
        assert "Traceback" not in message
        assert ident.remove_calls == [None], f"expected one seam call with None: {ident.remove_calls}"
        assert ident.cache == set(), "the token cache is not clear"
        assert ident.instances == [], "get_credential(interactive=False) built a credential"
        assert ident.browser_opens == 0
    finally:
        _unblock_the_delete(env)


@pytest.mark.parametrize("tool, args", _TOOLS)
def test_p8_tools_give_the_login_error_when_the_state_file_cannot_be_deleted(azure_env, tool, args) -> None:
    env = azure_env
    env.require_seam()
    _block_the_delete(env, "state_file_is_a_folder")
    text = mt.call_error(tool, args)
    assert _LOGIN_HINT in text, f"{tool}: the tool error does not name `arri login`: {text}"
    assert "Traceback" not in text
    assert env.identity.remove_calls == [None], env.identity.remove_calls
    assert env.identity.browser_opens == 0, "the MCP server opened a browser"
    assert env.azure_calls == [], env.azure_calls


# ===========================================================================
# P9 (second form): ARRI has no age limit for a sign-in
# ===========================================================================

_STATUS_KEYS = {"signed_in", "username", "tenant_id", "signed_in_at"}
_NOT_SIGNED_IN = {"signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None}
_GONE_NAMES = ["max_age", "MAX_AGE_ENV", "DEFAULT_MAX_AGE", "LONGEST_MAX_AGE"]
# The variable that had the maximum age. The package does not read it now.
_VARIABLE = "ARRI_SIGNIN_MAX_AGE"
_TWELVE_HOURS = re.compile(r"(?<![0-9A-Za-z])12 ?h(ours?)?\b", re.IGNORECASE)

# Values of the variable. Each one has no function. None: not set.
_VALUES = [None, "", "abc", "999999d", "1m", "12h", "0h", "91d"]
_VALUE_IDS = ["not_set", "empty", "abc", "999999d", "1m", "12h", "0h", "91d"]
_SOME_VALUES = [None, "abc", "1m"]
_SOME_VALUE_IDS = ["not_set", "abc", "1m"]

# The age of a saved sign-in. A negative age is a time in the future.
_ANY_AGE = [
    ("13_hours_old", timedelta(hours=13)),
    ("200_days_old", timedelta(days=200)),
    ("20_years_old", timedelta(days=7300)),
    ("5_minutes_in_the_future", -timedelta(minutes=5)),
    ("2_days_in_the_future", -timedelta(days=2)),
    ("400_days_in_the_future", -timedelta(days=400)),
]
_ANY_AGE_IDS = [name for name, _ in _ANY_AGE]
_ANY_AGES = [age for _, age in _ANY_AGE]


def _set_variable(env, value) -> None:
    if value is None:
        env.mp.delenv(_VARIABLE, raising=False)
    else:
        env.mp.setenv(_VARIABLE, value)


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _docstring_nodes(tree: ast.AST) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    found.add(id(body[0].value))
    return found


def _package_strings():
    """Give (file, line, text) for each string of the package that is not a docstring."""
    for path in sb.package_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = _docstring_nodes(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
                yield str(path.relative_to(sb.PKG)), node.lineno, node.value


# -- The variable and the names are gone -------------------------------------


@pytest.mark.parametrize("name", _GONE_NAMES)
def test_p9_names_of_the_maximum_age_do_not_exist(env, name) -> None:
    assert not hasattr(env.signin, name), f"arri.signin still has the name {name}"


def test_p9_package_does_not_name_the_variable() -> None:
    # The package cannot read the variable without its name. A docstring
    # is not a message, so the test does not examine the docstrings.
    bad = [f"{rel}:{line}" for rel, line, text in _package_strings() if "SIGNIN_MAX_AGE" in text]
    assert not bad, f"a string of the package names {_VARIABLE}: {bad}"


def test_p9_no_message_names_12_hours() -> None:
    bad = [
        f"{rel}:{line}: {_TWELVE_HOURS.search(text).group(0)!r}"
        for rel, line, text in _package_strings()
        if _TWELVE_HOURS.search(text)
    ]
    assert not bad, f"a string of the package names a time of 12 hours: {bad}"


@pytest.mark.parametrize(
    "module, argv",
    [(None, ["--help"]), (None, ["login", "--help"]), (None, ["logout", "--help"]), ("arri.build_taxonomy", ["--help"])],
    ids=["arri", "arri_login", "arri_logout", "build_taxonomy"],
)
def test_p9_help_text_does_not_name_the_variable(env, capsys, module, argv) -> None:
    run = sb.run_cli(env, capsys, argv, module=module)
    assert run.exc is None and run.code == 0, run.detail()
    assert run.out.strip(), "the command printed no help text"
    text = _one_line(run.text)
    assert "MAX_AGE" not in text, f"the help text names {_VARIABLE}: {text}"
    hit = _TWELVE_HOURS.search(text)
    assert hit is None, f"the help text has {hit.group(0)!r}: {text}"
    assert "valid until" not in text.lower()


# -- Each usable state file is a valid sign-in --------------------------------


@pytest.mark.parametrize("value", _SOME_VALUES, ids=_SOME_VALUE_IDS)
@pytest.mark.parametrize("age", _ANY_AGES, ids=_ANY_AGE_IDS)
def test_p9_status_of_a_usable_state_file_is_signed_in_whatever_its_time(env, age, value) -> None:
    env.sign_in()
    _set_variable(env, value)
    text = env.age_sign_in(age)
    before = env.state_file.read_bytes()

    status = env.signin.status()

    assert set(status) == _STATUS_KEYS, sorted(status)
    assert status["signed_in"] is True, status
    assert status["username"] == sb.USERNAME and status["tenant_id"] == sb.TENANT_ID, status
    assert sb.parse_utc(status["signed_in_at"]) == sb.parse_utc(text)
    assert env.state_file.read_bytes() == before, "status() changed the state file"


@pytest.mark.parametrize(
    "raw",
    ["0001-01-01T00:00:00+00:00", "9999-12-31T23:59:59+00:00", "0001-01-02T00:00:00+14:00", "9999-12-30T00:00:00-14:00"],
    ids=["year_1", "year_9999", "year_1_with_an_offset", "year_9999_with_an_offset"],
)
def test_p9_time_at_the_limit_of_the_calendar_is_a_usable_time(env, raw) -> None:
    # Each of these times is an ISO time with a time zone, and it can
    # become a UTC time. ARRI adds no maximum age to it now.
    env.sign_in()
    state = env.read_state()
    state["signed_in_at"] = raw
    env.state_file.write_text(json.dumps(state), encoding="utf-8")
    ident = env.identity
    mark = len(ident.events)

    status = env.signin.status()
    assert set(status) == _STATUS_KEYS, sorted(status)
    assert status["signed_in"] is True, status
    cred = env.signin.get_credential(interactive=False)
    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert "remove" not in ident.kinds()[mark:], "ARRI cleared the token cache of a valid sign-in"
    assert env.state_file.is_file()


def test_p9_status_is_signed_in_exactly_when_the_state_file_is_usable(env) -> None:
    signin = env.signin
    # No state file.
    assert signin.status() == _NOT_SIGNED_IN
    # A usable state file.
    env.sign_in()
    status = signin.status()
    assert set(status) == _STATUS_KEYS, sorted(status)
    assert status["signed_in"] is True
    # A state file that is not usable.
    for case in ("not_json", "no_signed_in_at", "time_is_not_a_time", "record_is_not_a_record"):
        env.sign_in()
        _break_state(env, case)
        assert signin.status() == _NOT_SIGNED_IN, case


@pytest.mark.parametrize("value", _SOME_VALUES, ids=_SOME_VALUE_IDS)
@pytest.mark.parametrize("age", _ANY_AGES, ids=_ANY_AGE_IDS)
def test_p9_get_credential_with_no_user_takes_a_sign_in_of_each_age(env, age, value) -> None:
    env.sign_in()
    _set_variable(env, value)
    env.age_sign_in(age)
    ident = env.identity
    before = env.state_file.read_bytes()
    mark = len(ident.events)

    cred = env.signin.get_credential(interactive=False)

    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert cred.username == sb.USERNAME
    served = ident.last_token_instance()
    assert served.persistent is True and served.no_auto is True
    kinds = ident.kinds()[mark:]
    # No path removes a sign-in because of its age.
    assert "remove" not in kinds, "ARRI cleared the token cache of a valid sign-in"
    assert "store_test" not in kinds and "authenticate" not in kinds and "browser" not in kinds, ident.events[mark:]
    assert env.state_file.read_bytes() == before, "ARRI changed the state file of a valid sign-in"
    assert ident.cache == {_HOME_ACCOUNT}


@pytest.mark.parametrize("value", _SOME_VALUES, ids=_SOME_VALUE_IDS)
@pytest.mark.parametrize("age", _ANY_AGES, ids=_ANY_AGE_IDS)
def test_p9_get_credential_with_a_user_opens_no_browser_for_a_sign_in_of_each_age(env, age, value) -> None:
    env.sign_in()
    _set_variable(env, value)
    env.age_sign_in(age)
    ident = env.identity
    before = env.state_file.read_bytes()
    mark = len(ident.events)

    cred = env.signin.get_credential(interactive=True)

    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    kinds = ident.kinds()[mark:]
    assert "authenticate" not in kinds and "browser" not in kinds, f"a browser opened: {ident.events[mark:]}"
    assert "remove" not in kinds, "ARRI cleared the token cache of a valid sign-in"
    assert ident.last_token_instance().persistent is True
    assert env.state_file.read_bytes() == before, "ARRI changed the state file of a valid sign-in"


# -- Each value of the variable changes nothing -------------------------------


@pytest.mark.parametrize("value", _VALUES, ids=_VALUE_IDS)
def test_p9_each_value_of_the_variable_changes_nothing_in_the_functions(env, value) -> None:
    env.sign_in()
    env.age_sign_in(timedelta(days=200))
    _set_variable(env, value)
    ident = env.identity
    signin = env.signin

    # No call raises, and the old sign-in stays valid.
    assert signin.status()["signed_in"] is True
    assert signin.get_credential(interactive=False).get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert signin.get_credential(interactive=True).get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert ident.browser_opens == 1, f"a browser opened for a valid sign-in: {ident.summary()}"
    assert signin.logout() is True
    assert signin.status() == _NOT_SIGNED_IN
    status = signin.login()
    assert set(status) == _STATUS_KEYS, sorted(status)
    assert status["signed_in"] is True
    assert ident.browser_opens == 2


@pytest.mark.parametrize("command", ["login", "logout", "scan"])
@pytest.mark.parametrize("value", ["abc", "999999d", "1m"])
def test_p9_each_value_of_the_variable_changes_nothing_in_the_commands(azure_env, capsys, value, command) -> None:
    env = azure_env
    env.sign_in()
    env.age_sign_in(timedelta(days=200))
    _set_variable(env, value)
    ident = env.identity

    argv = [] if command == "scan" else [command]
    run = sb.run_cli(env, capsys, argv, sb.SCAN_INPUT if command == "scan" else "")

    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 0, run.detail()
    assert "Traceback" not in run.text
    assert "MAX_AGE" not in run.text, f"the output names {_VARIABLE}\n" + run.detail()
    if command == "scan":
        assert ident.browser_opens == 1, f"the scan opened a browser for a valid sign-in: {ident.summary()}"
        assert "Available subscriptions" in run.out, run.detail()
    elif command == "login":
        assert ident.browser_opens == 2, ident.summary()
        assert env.signin.status()["signed_in"] is True
    else:
        assert not env.state_file.exists()


@pytest.mark.parametrize("value", ["abc", "999999d", "1m"])
def test_p9_build_taxonomy_does_not_read_the_variable(env, capsys, value) -> None:
    # The run stops at the token request (ruling P2). Thus it writes no
    # file. The message must be the message of that error, and it must not
    # name the variable.
    env.sign_in()
    env.age_sign_in(timedelta(days=200))
    _prepare_taxonomy_run(env)
    _set_variable(env, value)
    env.identity.cache_error = _refused
    run = sb.run_cli(env, capsys, [], module="arri.build_taxonomy")
    _assert_one_error_message(run)
    assert "MAX_AGE" not in run.text, f"the output names {_VARIABLE}\n" + run.detail()
    assert env.identity.token_calls(), "the tool did not ask for a token with the saved sign-in"
    assert env.identity.browser_opens == 1, "the tool opened a browser"


# -- The `arri login` line -----------------------------------------------------


@pytest.mark.parametrize("value", [None, "12h"], ids=["not_set", "12h"])
def test_p9_login_command_line_has_no_valid_until(env, capsys, value) -> None:
    env.require_seam()
    _set_variable(env, value)
    run = sb.run_cli(env, capsys, ["login"])
    assert run.exc is None and run.code == 0, run.detail()
    lines = run.lines_with("Signed in as")
    assert len(lines) == 1, f"expected one line with 'Signed in as', found {lines}\n" + run.detail()
    assert sb.USERNAME in lines[0] and sb.TENANT_ID in lines[0], lines[0]
    out = _one_line(run.out)
    assert "valid until" not in run.text.lower(), "the output has `valid until`\n" + run.detail()
    assert "None" not in run.out, "the output shows the value None\n" + run.detail()
    # The sign-in stays until `arri logout`, or until Microsoft or the
    # tenant ends it.
    assert _LOGOUT_HINT in out, "the output does not name `arri logout`\n" + run.detail()
    assert "Microsoft" in out, "the output does not say that Microsoft or the tenant can end the sign-in\n" + run.detail()
    assert "MAX_AGE" not in run.text, f"the output names {_VARIABLE}\n" + run.detail()
    assert not _TWELVE_HOURS.search(out), run.detail()


def test_p9_login_gives_a_status_with_four_values(env) -> None:
    env.require_seam()
    status = env.signin.login()
    assert set(status) == _STATUS_KEYS, sorted(status)
    assert status["signed_in"] is True and status["username"] == sb.USERNAME, status


# -- A token that Azure refuses ------------------------------------------------


@pytest.mark.parametrize("age", [timedelta(hours=13), timedelta(days=200)], ids=["13_hours_old", "200_days_old"])
def test_p9_refused_token_gives_one_new_sign_in_for_an_interactive_caller(env, age) -> None:
    env.sign_in()
    env.age_sign_in(age)
    ident = env.identity
    ident.revoked = True  # A silent token request now needs the user.
    mark = len(ident.events)

    cred = env.signin.get_credential(interactive=True)

    assert ident.kinds()[mark:].count("authenticate") == 1, f"expected one new browser sign-in: {ident.events[mark:]}"
    assert cred.get_token(sb.ARM_SCOPE).token == sb.FAKE_TOKEN
    assert env.signin.status()["signed_in"] is True
    assert ident.kinds()[mark:].count("authenticate") == 1


@pytest.mark.parametrize("age", [timedelta(hours=13), timedelta(days=200)], ids=["13_hours_old", "200_days_old"])
def test_p9_refused_token_needs_a_login_for_a_caller_with_no_user(env, age) -> None:
    env.sign_in()
    env.age_sign_in(age)
    ident = env.identity
    ident.revoked = True
    signin = env.signin
    cred = signin.get_credential(interactive=False)
    with pytest.raises(signin.SignInError) as err:
        cred.get_token(sb.ARM_SCOPE)
    assert _LOGIN_HINT in str(err.value), str(err.value)
    assert ident.browser_opens == 1, "a browser opened with interactive=False"


# -- The scan and the MCP tools -------------------------------------------------


def test_p9_scan_with_an_old_sign_in_opens_no_browser(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in(sb.OTHER_TENANT_ID)
    env.age_sign_in(timedelta(days=200))
    ident = env.identity
    calls = len(ident.remove_calls)
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    assert ident.browser_opens == 1, f"the scan opened a browser: {ident.summary()}"
    assert len(ident.remove_calls) == calls, "the scan cleared the token cache of a valid sign-in"
    lines = run.lines_with("Signed in as")
    assert len(lines) == 1 and sb.OTHER_TENANT_ID in lines[0], run.detail()
    assert "ARRI opens a browser" not in run.out, run.detail()
    assert "Available subscriptions" in run.out, run.detail()
    assert env.state_file.is_file()


@pytest.mark.parametrize("tool, args", _TOOLS)
def test_p9_tools_take_an_old_sign_in(azure_env, tool, args) -> None:
    env = azure_env
    env.sign_in()
    env.age_sign_in(timedelta(days=200))
    ident = env.identity
    calls = len(ident.remove_calls)
    mt.call_ok(tool, args)
    assert len(ident.remove_calls) == calls, "the tool cleared the token cache of a valid sign-in"
    assert env.state_file.is_file(), "the tool deleted the state file of a valid sign-in"
    assert ident.browser_opens == 1, "the MCP server opened a browser"
