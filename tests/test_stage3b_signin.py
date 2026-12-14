"""
Stage 3b judge tests for contract section S (sign-in), S1 to S8.

No test opens a browser, calls Azure, runs `az`, touches the Keychain or a
real token cache, or reads the real ~/.arri. Each in-process test uses
judge_support_3b.Env: ARRI_STATE_DIR, ARRI_REPORTS_DIR and HOME are temporary
folders, the stage 2 guard makes each real azure.identity credential class
raise, and a fake class is in place of InteractiveBrowserCredential (as
arri.signin sees it). The real token cache (msal-extensions), the browser and
the Keychain tools raise when code uses them, and the test then fails.

The seam for logout: the tests replace the module-level function
arri.signin._remove_cached_account(record) -> bool. The contract does not
tell how logout removes the account from the cache, so the tests see the
removal only through this function. The argument is the AuthenticationRecord
of the saved sign-in. The function returns True when it removed an account.

How the judge reads the contract:
- S1 "No module in arri names ...": the three names are not in the text of
  any .py file of the package, comments and docstrings included.
- S1 "the only module that imports azure.identity": an AST check of import
  statements, and of import_module / __import__ calls with a text argument.
- S2 "keys record and signed_in_at": the state file has exactly these two
  keys. `record` is the text that AuthenticationRecord.serialize() gives (a
  str), and AuthenticationRecord.deserialize() reads it. signed_in_at ends
  with "Z" or "+00:00".
- S2 modes: checked for a folder that login() made. Ruling L6: login() does
  not change the mode of a state folder that exists. The file is still 0600.
- S2 "missing, not JSON, or lacks a key": the tests add three near cases
  that also count as "not signed in" and not as an error: a JSON list, a
  signed_in_at that is not a time, and a record that is not a record.
- S2 state_dir(): the test for the default removes ARRI_STATE_DIR for one
  call of state_dir() only. HOME is a temporary folder then, and the call
  reads and writes nothing.
- S3 "Any other value": "12H" (upper case), "0m", "-1h", "1.5h", "12" and
  "1w" are errors. "shows the valid form": the message has an example such
  as 30m, 12h or 7d.
- S3 status(): for a missing or bad state file, the four other values are
  None. Ruling L6: for a sign-in that is too old, signed_in is False and the
  four other values are filled. expires_at is signed_in_at + max_age(), so
  it is then in the past.
- S4 login(): authenticate gets scopes as a keyword, as the real class
  needs. Without tenant_id, the credential gets no tenant_id (or None).
  Ruling L5: when the browser sign-in fails, login() raises SignInError and
  writes no state file.
- S4 logout(): the seam is called before the state file is deleted. Ruling
  L4: logout() returns True when a state file existed, whatever the cache
  held. The judge reads "a state file existed" to include a state file that
  is not valid JSON: logout() deletes it and returns True.
- S4 "says the token may remain in the cache": the message has "cache" and
  "remain".
- S5 valid sign-in: the object that answers get_token() was built with
  authentication_record (the saved record), the cache name "arri" and
  disable_automatic_authentication=True. The returned object can be a
  wrapper. The tests check it through get_token().
- S5 interactive=True, too old: exactly one call of the removal seam, then
  exactly one browser sign-in. An error from the seam is not an error.
- S5 "the encrypted cache is not available": the fake signals it as the
  real class does. An object that was built with cache_persistence_options
  raises the error of azure/identity/_persistent_cache.py (ValueError or
  NotImplementedError) from authenticate() and get_token(), before the
  browser opens. An object without cache_persistence_options operates in
  memory. Thus the code must find the condition through the credential.
  It must not examine the real cache.
- S5 interactive=False, ruling L3: with no valid sign-in, get_credential
  raises SignInError with `arri login`, and it builds no credential object
  (the tests count the objects of the fake class). The encryption case for
  a caller without a user is only this: a valid state file exists, and the
  token request raises ValueError or NotImplementedError. Then each MCP
  tool gives a tool error, and its text has "encrypt" and "not available".
  The CLI starts the in-memory fallback then: exactly one new browser
  sign-in, the `not saved` line, and exit code 0.
- S5 "a silent token request later raises AuthenticationRequiredError":
  the CLI does exactly one new browser sign-in and the scan ends with exit
  code 0. The MCP tool gives a tool error with `arri login` and opens no
  browser.
- S6 "prints one line": exactly one line of stdout has the text. "Before
  the subscription list": before the text "Available subscriptions".
- S6 "The old Run 'az login' message is gone": the text "az login" is not
  in the CLI output and not in main.py. The stricter reading is a second
  test: no .py file of the package has the text "az login".
- S6 "a clear message, exit code 1": exit code 1, some text, and no Python
  traceback (main() raises no exception other than SystemExit).
- S6 "--tenant on a scan is not added": `arri --tenant X --demo` does not
  run a scan and does not exit with code 0.
- S7, ruling L2: azure_rbac_get_high_risk gets no "summary". Outside demo
  mode its result has exactly the keys principals and signed_in_as. In demo
  mode it has exactly the key principals.
- S7 build_taxonomy: an AST check only. A run of its live path would write
  into the package.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import inspect
import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3b_signin", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

# The MCP helpers of the stage 3a MCP tests (call, call_ok, call_error).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_3b", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

_ANALYZE = "azure_rbac_analyze"
_HIGH = "azure_rbac_get_high_risk"
_EXPLAIN = "azure_rbac_explain_role"
_SUMMARY_KEYS = {"subscriptions_analyzed", "total_assignments", "unique_roles_assigned", "principals_found", "ai_enrichment"}
_SIGNED_IN_AS = {"username": sb.USERNAME, "tenant_id": sb.TENANT_ID}
_HOME_ACCOUNT = f"{sb.OBJECT_ID}.{sb.TENANT_ID}"
_LOGIN_HINT = "arri login"


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path)


@pytest.fixture
def azure_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, fake_azure=True)


@pytest.fixture
def demo_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, demo=True)


def _token(cred) -> str:
    """Ask the credential for an ARM token. Give the token text."""
    return cred.get_token(sb.ARM_SCOPE).token


def _assert_arm_token(env, cred):
    """The credential gives the fake token. Return the object that made it."""
    assert _token(cred) == sb.FAKE_TOKEN, "the credential did not give the token of the fake"
    return env.identity.last_token_instance()


def _options_ok(obj) -> None:
    from azure.identity import TokenCachePersistenceOptions

    options = obj.kwargs.get("cache_persistence_options")
    assert isinstance(options, TokenCachePersistenceOptions), (
        f"cache_persistence_options: {options!r} (it must be a TokenCachePersistenceOptions)"
    )
    assert options.name == sb.CACHE_NAME, f"the cache name is {options.name!r}"
    assert options.allow_unencrypted_storage is False


def _raises_signin_error(env, interactive: bool = False) -> str:
    """get_credential must raise SignInError. Return the message."""
    signin = env.signin
    with pytest.raises(signin.SignInError) as err:
        signin.get_credential(interactive=interactive)
    return str(err.value)


# ---------------------------------------------------------------------------
# S1: one module owns the credential
# ---------------------------------------------------------------------------


def test_s1_constants_and_error_class(env) -> None:
    signin = env.signin
    assert signin.CACHE_NAME == "arri"
    assert signin.ARM_SCOPE == "https://management.azure.com/.default"
    assert signin.STATE_DIR_ENV == "ARRI_STATE_DIR"
    assert signin.MAX_AGE_ENV == "ARRI_SIGNIN_MAX_AGE"
    assert issubclass(signin.SignInError, RuntimeError)


def test_s1_public_functions_and_parameters(env) -> None:
    signin = env.signin
    for name in ("state_dir", "max_age", "status", "login", "logout", "get_credential"):
        assert callable(getattr(signin, name, None)), f"arri.signin has no function {name}"
    assert list(inspect.signature(signin.get_credential).parameters) == ["interactive"]
    login = inspect.signature(signin.login).parameters
    assert list(login) == ["tenant_id"], list(login)
    assert login["tenant_id"].default is None
    for name in ("state_dir", "max_age", "status", "logout"):
        assert not inspect.signature(getattr(signin, name)).parameters, f"{name} has parameters"


def _identity_imports(tree: ast.AST) -> list[int]:
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(a.name == "azure.identity" or a.name.startswith("azure.identity.") for a in node.names):
                lines.append(node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            module = node.module or ""
            if module == "azure.identity" or module.startswith("azure.identity."):
                lines.append(node.lineno)
            if module == "azure" and any(a.name == "identity" for a in node.names):
                lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            if name in ("import_module", "__import__") and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("azure.identity"):
                    lines.append(node.lineno)
    return lines


def test_s1_only_signin_imports_azure_identity() -> None:
    assert (sb.PKG / "signin.py").is_file(), "src/arri/signin.py is missing (contract S1)"
    bad = []
    for path in sb.package_sources():
        lines = _identity_imports(ast.parse(path.read_text(encoding="utf-8")))
        rel = str(path.relative_to(sb.PKG))
        if rel == "signin.py":
            assert lines, "arri/signin.py does not import azure.identity"
        elif lines:
            bad.append(f"{rel}:{lines}")
    assert not bad, f"these modules import azure.identity: {bad}"


def test_s1_no_module_names_the_old_credentials() -> None:
    names = ("DefaultAzureCredential", "AzureCliCredential", "exclude_interactive_browser_credential")
    bad = []
    for path in sb.package_sources():
        text = path.read_text(encoding="utf-8")
        for name in names:
            if name in text:
                bad.append(f"{path.relative_to(sb.PKG)}: {name}")
    assert not bad, f"the package still names: {bad}"


# ---------------------------------------------------------------------------
# S2: the state file
# ---------------------------------------------------------------------------


def test_s2_state_dir_is_the_env_value(env) -> None:
    got = env.signin.state_dir()
    assert isinstance(got, Path)
    assert got == env.state_dir


def test_s2_state_dir_expands_tilde(env) -> None:
    env.mp.setenv(sb.STATE_DIR_ENV, "~/judge-state")
    assert env.signin.state_dir() == env.home / "judge-state"


def test_s2_state_dir_default_is_home_dot_arri(env) -> None:
    signin = env.signin
    # HOME is a temporary folder. state_dir() only makes a path.
    env.mp.delenv(sb.STATE_DIR_ENV)
    try:
        got = signin.state_dir()
    finally:
        env.mp.setenv(sb.STATE_DIR_ENV, str(env.state_dir))
    assert isinstance(got, Path)
    assert got == Path.home() / ".arri"
    assert got == env.home / ".arri", "state_dir() did not use the temporary HOME"
    assert not got.exists(), "state_dir() made the folder"


def test_s2_login_writes_record_and_time(env) -> None:
    from azure.identity import AuthenticationRecord

    env.require_seam()
    assert not env.state_dir.exists()
    before = datetime.now(timezone.utc) - timedelta(seconds=2)
    env.signin.login()
    after = datetime.now(timezone.utc) + timedelta(seconds=2)

    assert env.state_file == env.signin.state_dir() / "signin.json"
    assert env.state_file.is_file(), f"no state file {env.state_file}"
    state = env.read_state()
    assert set(state) == {"record", "signed_in_at"}, f"state file keys: {sorted(state)}"
    assert isinstance(state["record"], str), "record is not the text that serialize() gives"
    record = AuthenticationRecord.deserialize(state["record"])
    assert record.username == sb.USERNAME
    assert record.tenant_id == sb.TENANT_ID
    assert record.home_account_id == _HOME_ACCOUNT
    when = sb.parse_utc(state["signed_in_at"])
    assert before <= when <= after, f"signed_in_at {state['signed_in_at']} is not the time of the login"
    assert sb.FAKE_TOKEN not in env.state_file.read_text(encoding="utf-8"), "the state file holds a token"


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_s2_file_mode_600_and_folder_mode_700(env) -> None:
    old_umask = os.umask(0o022)
    try:
        env.sign_in()
        assert sb.file_mode(env.state_file) == 0o600, oct(sb.file_mode(env.state_file))
        assert sb.file_mode(env.state_dir) == 0o700, oct(sb.file_mode(env.state_dir))
        # A second sign-in writes the file again. The modes stay.
        env.signin.login()
        assert sb.file_mode(env.state_file) == 0o600, oct(sb.file_mode(env.state_file))
        assert sb.file_mode(env.state_dir) == 0o700, oct(sb.file_mode(env.state_dir))
    finally:
        os.umask(old_umask)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_s2_login_keeps_the_mode_of_a_folder_that_exists(env) -> None:
    # Ruling L6: ARRI does not change the mode of a state folder that exists.
    env.require_seam()
    env.state_dir.mkdir(parents=True)
    os.chmod(env.state_dir, 0o755)
    env.signin.login()
    assert env.state_file.is_file()
    assert sb.file_mode(env.state_dir) == 0o755, oct(sb.file_mode(env.state_dir))
    assert sb.file_mode(env.state_file) == 0o600, oct(sb.file_mode(env.state_file))


def _break_state(env, case: str) -> None:
    """Change the good state file into one bad case."""
    path = env.state_file
    state = env.read_state()
    if case == "missing":
        path.unlink()
    elif case == "empty_file":
        path.write_text("", encoding="utf-8")
    elif case == "not_json":
        path.write_text("{this is not JSON", encoding="utf-8")
    elif case == "json_list":
        path.write_text("[1, 2]", encoding="utf-8")
    elif case == "no_record":
        del state["record"]
        path.write_text(json.dumps(state), encoding="utf-8")
    elif case == "no_signed_in_at":
        del state["signed_in_at"]
        path.write_text(json.dumps(state), encoding="utf-8")
    elif case == "time_is_not_a_time":
        state["signed_in_at"] = "yesterday"
        path.write_text(json.dumps(state), encoding="utf-8")
    elif case == "record_is_not_a_record":
        state["record"] = "this is not a record"
        path.write_text(json.dumps(state), encoding="utf-8")
    else:
        raise AssertionError(case)


_BAD_STATE = [
    "missing", "empty_file", "not_json", "json_list", "no_record", "no_signed_in_at",
    "time_is_not_a_time", "record_is_not_a_record",
]


@pytest.mark.parametrize("case", _BAD_STATE)
def test_s2_bad_state_file_is_not_signed_in(env, case) -> None:
    env.sign_in()
    _break_state(env, case)
    opens = env.identity.browser_opens
    built = len(env.identity.instances)

    status = env.signin.status()  # It must not raise.
    assert status["signed_in"] is False, status

    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert env.identity.browser_opens == opens, "a browser opened with interactive=False"
    # Ruling L3: no probe and no credential.
    assert len(env.identity.instances) == built, "get_credential(interactive=False) built a credential"


@pytest.mark.parametrize("case", ["not_json", "no_signed_in_at", "record_is_not_a_record"])
def test_s2_bad_state_file_then_interactive_sign_in(env, case) -> None:
    env.sign_in()
    _break_state(env, case)
    opens = env.identity.browser_opens

    cred = env.signin.get_credential(interactive=True)
    assert env.identity.browser_opens == opens + 1, env.identity.summary()
    _assert_arm_token(env, cred)
    assert env.signin.status()["signed_in"] is True
    assert set(env.read_state()) == {"record", "signed_in_at"}


# ---------------------------------------------------------------------------
# S3: the maximum age
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        ("30m", timedelta(minutes=30)),
        ("1m", timedelta(minutes=1)),
        ("90m", timedelta(minutes=90)),
        ("12h", timedelta(hours=12)),
        ("1h", timedelta(hours=1)),
        ("7d", timedelta(days=7)),
        ("30d", timedelta(days=30)),
    ],
)
def test_s3_max_age_reads_the_value(env, value, expected) -> None:
    env.mp.setenv(sb.MAX_AGE_ENV, value)
    got = env.signin.max_age()
    assert isinstance(got, timedelta)
    assert got == expected


def test_s3_max_age_default_is_12_hours(env) -> None:
    signin = env.signin
    env.mp.delenv(sb.MAX_AGE_ENV, raising=False)
    assert signin.max_age() == timedelta(hours=12)
    env.mp.setenv(sb.MAX_AGE_ENV, "")
    assert signin.max_age() == timedelta(hours=12)


@pytest.mark.parametrize("value", ["0m", "0h", "0d", "-1h", "12", "h", "1.5h", "12H", "1w", "abc", "12hh", "h12", "12h30m"])
def test_s3_max_age_bad_value_is_value_error(env, value) -> None:
    env.mp.setenv(sb.MAX_AGE_ENV, value)
    with pytest.raises(ValueError) as err:
        env.signin.max_age()
    message = str(err.value)
    assert sb.MAX_AGE_ENV in message, message
    # The message shows the valid form with an example, such as 30m, 12h, 7d.
    assert re.search(r"\b[1-9][0-9]*[mhd]\b", message), f"the message shows no valid example: {message}"


@pytest.mark.parametrize(
    "setting, age, valid",
    [
        (None, timedelta(hours=11, minutes=55), True),
        (None, timedelta(hours=12, minutes=5), False),
        (None, timedelta(days=3), False),
        ("30m", timedelta(minutes=25), True),
        ("30m", timedelta(minutes=35), False),
        ("7d", timedelta(days=6, hours=23), True),
        ("7d", timedelta(days=7, minutes=5), False),
        ("1h", timedelta(hours=11), False),
    ],
)
def test_s3_sign_in_is_valid_inside_the_maximum_age(env, setting, age, valid) -> None:
    env.sign_in()
    if setting is not None:
        env.mp.setenv(sb.MAX_AGE_ENV, setting)
    env.age_sign_in(age)
    opens = env.identity.browser_opens

    assert env.signin.status()["signed_in"] is valid
    if valid:
        _assert_arm_token(env, env.signin.get_credential(interactive=False))
    else:
        assert _LOGIN_HINT in _raises_signin_error(env, interactive=False)
    assert env.identity.browser_opens == opens, "a browser opened"


@pytest.mark.parametrize("ahead", [timedelta(minutes=5), timedelta(days=2)])
def test_s3_future_sign_in_time_is_not_valid(env, ahead) -> None:
    env.sign_in()
    env.age_sign_in(-ahead)
    opens = env.identity.browser_opens
    assert env.signin.status()["signed_in"] is False
    assert _LOGIN_HINT in _raises_signin_error(env, interactive=False)
    assert env.identity.browser_opens == opens


_STATUS_KEYS = {"signed_in", "username", "tenant_id", "signed_in_at", "expires_at"}


def test_s3_status_of_a_valid_sign_in(env) -> None:
    env.sign_in()
    text = env.age_sign_in(timedelta(hours=2))
    status = env.signin.status()
    assert set(status) == _STATUS_KEYS, sorted(status)
    assert status["signed_in"] is True
    assert status["username"] == sb.USERNAME
    assert status["tenant_id"] == sb.TENANT_ID
    assert sb.parse_utc(status["signed_in_at"]) == sb.parse_utc(text)
    expires = sb.parse_utc(status["expires_at"])
    assert abs(expires - (sb.parse_utc(text) + timedelta(hours=12))) < timedelta(seconds=1), status


def test_s3_status_expires_at_follows_the_setting(env) -> None:
    env.sign_in()
    env.mp.setenv(sb.MAX_AGE_ENV, "7d")
    text = env.age_sign_in(timedelta(days=1))
    status = env.signin.status()
    assert status["signed_in"] is True
    assert abs(sb.parse_utc(status["expires_at"]) - (sb.parse_utc(text) + timedelta(days=7))) < timedelta(seconds=1)


def test_s3_status_with_no_state_file(env) -> None:
    status = env.signin.status()
    assert status == {
        "signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None, "expires_at": None,
    }
    assert not env.state_dir.exists(), "status() made the state folder"


def test_s3_status_of_an_old_sign_in(env) -> None:
    env.sign_in()
    text = env.age_sign_in(timedelta(hours=13))
    status = env.signin.status()
    assert set(status) == _STATUS_KEYS
    assert status["signed_in"] is False
    # Ruling L6: the four other values are still filled.
    assert status["username"] == sb.USERNAME
    assert status["tenant_id"] == sb.TENANT_ID
    assert sb.parse_utc(status["signed_in_at"]) == sb.parse_utc(text)
    expires = sb.parse_utc(status["expires_at"])
    assert abs(expires - (sb.parse_utc(text) + timedelta(hours=12))) < timedelta(seconds=1), status
    assert expires < datetime.now(timezone.utc), "expires_at of an old sign-in is not in the past"


def test_s3_status_builds_no_credential(env) -> None:
    env.sign_in()
    built = len(env.identity.instances)
    events = len(env.identity.events)
    env.signin.status()
    env.age_sign_in(timedelta(days=2))
    env.signin.status()
    env.state_file.unlink()
    env.signin.status()
    assert len(env.identity.instances) == built, "status() built a credential"
    assert len(env.identity.events) == events, env.identity.events[events:]


# ---------------------------------------------------------------------------
# S4: login and logout
# ---------------------------------------------------------------------------


def test_s4_login_builds_one_credential_and_authenticates(env) -> None:
    env.require_seam()
    env.signin.login()
    ident = env.identity
    calls = ident.authenticate_calls()
    assert len(calls) == 1, ident.summary()
    index, scopes = calls[0]
    assert scopes == [sb.ARM_SCOPE], f"authenticate scopes: {scopes}"
    obj = ident.instances[index]
    _options_ok(obj)
    assert obj.kwargs.get("tenant_id") is None, f"tenant_id: {obj.kwargs.get('tenant_id')!r}"
    assert ident.browser_opens == 1
    assert _HOME_ACCOUNT in ident.cache, "the sign-in did not use the persistent cache"


def test_s4_login_with_tenant(env) -> None:
    env.require_seam()
    status = env.signin.login(sb.OTHER_TENANT_ID)
    ident = env.identity
    index, _ = ident.authenticate_calls()[-1]
    assert ident.instances[index].kwargs.get("tenant_id") == sb.OTHER_TENANT_ID
    assert status["tenant_id"] == sb.OTHER_TENANT_ID
    assert env.signin.login(tenant_id=sb.TENANT_ID)["tenant_id"] == sb.TENANT_ID


def test_s4_login_returns_status(env) -> None:
    env.require_seam()
    result = env.signin.login()
    assert result == env.signin.status()
    assert set(result) == _STATUS_KEYS
    assert result["signed_in"] is True
    assert result["username"] == sb.USERNAME
    assert result["tenant_id"] == sb.TENANT_ID
    assert result["signed_in_at"] == env.read_state()["signed_in_at"]


def test_s4_login_failure_writes_no_state_file(env) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    env.require_seam()
    env.identity.auth_error = ClientAuthenticationError("judge: the sign-in did not complete")
    # Ruling L5: the error is SignInError.
    with pytest.raises(env.signin.SignInError):
        env.signin.login()
    assert not env.state_file.exists(), "a failed login wrote a state file"
    assert env.signin.status()["signed_in"] is False


def test_s4_logout_with_no_state_file_returns_false(env) -> None:
    env.require_seam()
    assert env.signin.logout() is False
    assert env.identity.browser_opens == 0
    assert not env.state_file.exists()


def test_s4_logout_removes_the_account_then_the_state_file(env) -> None:
    env.sign_in()
    seen: list[bool] = []
    fake_remove = env.identity.remove_account

    def spy(record=None, *args, **kwargs):
        seen.append(env.state_file.exists())
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(env.signin, "_remove_cached_account", spy)
    assert env.signin.logout() is True
    assert seen == [True], f"_remove_cached_account calls (state file present?): {seen}"
    assert not env.state_file.exists(), "logout did not delete the state file"
    record = env.identity.remove_calls[0]
    assert getattr(record, "username", None) == sb.USERNAME, f"the seam got {record!r}"
    assert getattr(record, "home_account_id", None) == _HOME_ACCOUNT
    assert _HOME_ACCOUNT not in env.identity.cache
    assert env.identity.browser_opens == 1, "logout opened a browser"
    assert env.signin.status()["signed_in"] is False


def test_s4_after_logout_get_credential_needs_a_login(env) -> None:
    env.sign_in()
    _assert_arm_token(env, env.signin.get_credential(interactive=False))
    assert env.signin.logout() is True
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert env.identity.browser_opens == 1
    # A second logout finds nothing.
    assert env.signin.logout() is False


def test_s4_logout_deletes_state_file_when_cache_has_no_account(env) -> None:
    env.sign_in()
    env.identity.cache.clear()  # The seam then returns False.
    # Ruling L4: a state file existed. Thus the result is True.
    assert env.signin.logout() is True
    assert not env.state_file.exists()
    assert len(env.identity.remove_calls) == 1
    assert env.signin.logout() is False


def test_s4_logout_with_a_bad_state_file_returns_true(env) -> None:
    # Ruling L4: "a state file existed" includes a file that is not JSON.
    env.sign_in()
    _break_state(env, "not_json")
    assert env.signin.logout() is True
    assert not env.state_file.exists(), "logout did not delete the bad state file"
    assert env.identity.browser_opens == 1, "logout opened a browser"
    assert env.signin.logout() is False


@pytest.mark.parametrize("error", [RuntimeError("judge: the cache is locked"), OSError("judge: the keychain failed")])
def test_s4_logout_cache_failure_raises_signin_error_and_deletes_state(env, error) -> None:
    env.sign_in()
    env.identity.remove_error = error
    signin = env.signin
    with pytest.raises(signin.SignInError) as err:
        signin.logout()
    low = str(err.value).lower()
    assert "cache" in low and "remain" in low, f"the message does not say that the token may remain in the cache: {err.value}"
    assert not env.state_file.exists(), "the state file stayed after a cache failure"
    assert _LOGIN_HINT in _raises_signin_error(env, interactive=False)


# ---------------------------------------------------------------------------
# S5: get_credential
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("interactive", [False, True])
def test_s5_valid_sign_in_gives_a_silent_credential(env, interactive) -> None:
    env.sign_in()
    env.age_sign_in(timedelta(hours=3))
    opens = env.identity.browser_opens
    removes = len(env.identity.remove_calls)

    cred = env.signin.get_credential(interactive=interactive)
    served = _assert_arm_token(env, cred)
    record = served.kwargs.get("authentication_record")
    assert record is not None, "the credential was not built from the saved record"
    assert record.username == sb.USERNAME and record.home_account_id == _HOME_ACCOUNT
    assert served.no_auto is True, "disable_automatic_authentication is not True"
    _options_ok(served)
    assert env.identity.browser_opens == opens, "a browser opened for a valid sign-in"
    assert len(env.identity.authenticate_calls()) == 1, env.identity.summary()
    assert len(env.identity.remove_calls) == removes, "a valid sign-in was cleared"
    # The credential also gives tokens for other scopes, without a browser.
    assert cred.get_token("https://graph.microsoft.com/.default").token == sb.FAKE_TOKEN
    assert env.identity.browser_opens == opens


def test_s5_not_signed_in_and_not_interactive_raises(env) -> None:
    env.require_seam()
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert env.identity.browser_opens == 0
    assert env.identity.authenticate_calls() == []
    assert not env.state_file.exists()
    # Ruling L3: no probe and no credential.
    assert env.identity.instances == [], f"get_credential(interactive=False) built a credential: {env.identity.summary()}"
    assert env.identity.events == [], env.identity.summary()


def test_s5_too_old_and_not_interactive_raises(env) -> None:
    env.sign_in()
    env.age_sign_in(timedelta(hours=13))
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert env.identity.browser_opens == 1
    assert len(env.identity.authenticate_calls()) == 1
    # Ruling L3: no probe and no credential. The one object is from login().
    assert len(env.identity.instances) == 1, f"get_credential(interactive=False) built a credential: {env.identity.summary()}"
    assert env.identity.token_calls() == [], "get_credential(interactive=False) made a token request"


def test_s5_not_signed_in_and_interactive_signs_in_once(env) -> None:
    env.require_seam()
    cred = env.signin.get_credential(interactive=True)
    ident = env.identity
    assert ident.browser_opens == 1, ident.summary()
    calls = ident.authenticate_calls()
    assert len(calls) == 1 and calls[0][1] == [sb.ARM_SCOPE], calls
    assert env.state_file.is_file(), "the sign-in wrote no state file"
    assert env.signin.status()["signed_in"] is True
    served = _assert_arm_token(env, cred)
    _options_ok(served)
    assert served.record is not None and served.record.username == sb.USERNAME
    assert ident.browser_opens == 1, "the token request opened a second browser"


@pytest.mark.parametrize("seam_fails", [False, True])
def test_s5_too_old_and_interactive_clears_then_signs_in(env, seam_fails) -> None:
    env.sign_in()
    old = sb.parse_utc(env.age_sign_in(timedelta(hours=13)))
    ident = env.identity
    if seam_fails:
        # A cache failure in this step is not an error.
        ident.remove_error = RuntimeError("judge: the cache is locked")
    mark = len(ident.events)

    cred = env.signin.get_credential(interactive=True)
    steps = [kind for kind in ident.kinds()[mark:] if kind in ("remove", "browser")]
    assert steps == ["remove", "browser"], f"expected one cache removal, then one browser sign-in: {ident.events[mark:]}"
    state = env.read_state()
    assert sb.parse_utc(state["signed_in_at"]) > old + timedelta(hours=12), "signed_in_at is not new"
    assert env.signin.status()["signed_in"] is True
    _assert_arm_token(env, cred)
    assert ident.browser_opens == 2


_CACHE_ERRORS = [sb.cache_value_error, sb.cache_not_implemented_error]


@pytest.mark.parametrize("make_error", _CACHE_ERRORS, ids=["ValueError", "NotImplementedError"])
def test_s5_no_encrypted_cache_interactive_uses_memory(env, make_error) -> None:
    env.require_seam()
    ident = env.identity
    ident.cache_error = make_error
    cred = env.signin.get_credential(interactive=True)
    served = _assert_arm_token(env, cred)
    assert served.persistent is False, "the credential is not an in-memory credential"
    assert ident.browser_opens == 1, f"expected exactly one browser sign-in: {ident.summary()}"
    assert not env.state_file.exists(), "a state file was written with no encrypted cache"
    assert ident.cache == set(), "a token went into the persistent cache"
    assert env.signin.status()["signed_in"] is False
    # A second token request in this run needs no browser.
    assert _token(cred) == sb.FAKE_TOKEN
    assert ident.browser_opens == 1


@pytest.mark.parametrize("make_error", _CACHE_ERRORS, ids=["ValueError", "NotImplementedError"])
def test_s5_no_sign_in_and_no_encrypted_cache_not_interactive_needs_a_login(env, make_error) -> None:
    # Ruling L3: with no valid sign-in, the error is the `arri login` error.
    # The code makes no probe, so it does not see the cache condition.
    env.require_seam()
    ident = env.identity
    ident.cache_error = make_error
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert ident.browser_opens == 0
    assert ident.authenticate_calls() == []
    assert ident.instances == [], f"get_credential(interactive=False) built a credential: {ident.summary()}"
    assert not env.state_file.exists()


# ---------------------------------------------------------------------------
# S6: the CLI
# ---------------------------------------------------------------------------


def _signed_in_line(run) -> str:
    lines = run.lines_with("Signed in as")
    assert len(lines) == 1, f"expected one line with 'Signed in as', found {lines}\n" + run.detail()
    return lines[0]


def _report_names(env) -> list[str]:
    files = sorted(env.reports.glob("rbac_risk_*.json")) if env.reports.is_dir() else []
    assert len(files) == 1, f"reports: {files}"
    return [p["name"] for p in json.loads(files[0].read_text(encoding="utf-8"))["principals"]]


def test_s6_login_prints_who_signed_in(env, capsys) -> None:
    env.require_seam()
    run = sb.run_cli(env, capsys, ["login"])
    assert run.exc is None and run.code == 0, run.detail()
    line = _signed_in_line(run)
    assert sb.USERNAME in line and sb.TENANT_ID in line, line
    assert env.identity.browser_opens == 1
    assert env.signin.status()["signed_in"] is True
    assert sb.FAKE_TOKEN not in run.text


def test_s6_login_with_tenant_option(env, capsys) -> None:
    env.require_seam()
    run = sb.run_cli(env, capsys, ["login", "--tenant", sb.OTHER_TENANT_ID])
    assert run.exc is None and run.code == 0, run.detail()
    line = _signed_in_line(run)
    assert sb.USERNAME in line and sb.OTHER_TENANT_ID in line, line
    index, _ = env.identity.authenticate_calls()[-1]
    assert env.identity.instances[index].kwargs.get("tenant_id") == sb.OTHER_TENANT_ID


def test_s6_login_failure_exits_1_with_a_message(env, capsys) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    env.require_seam()
    env.identity.auth_error = ClientAuthenticationError("judge: the sign-in did not complete")
    run = sb.run_cli(env, capsys, ["login"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert run.text.strip(), "the command printed no message"
    assert "Traceback" not in run.text
    assert "Signed in as" not in run.out
    assert not env.state_file.exists()


def test_s6_logout_prints_signed_out(env, capsys) -> None:
    env.sign_in()
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None and run.code == 0, run.detail()
    assert "Signed out." in [line.strip() for line in run.out.splitlines()], run.detail()
    assert not env.state_file.exists()
    assert len(env.identity.remove_calls) == 1


def test_s6_logout_when_not_signed_in(env, capsys) -> None:
    env.require_seam()
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None and run.code == 0, run.detail()
    assert "Not signed in." in [line.strip() for line in run.out.splitlines()], run.detail()
    assert "Signed out." not in run.out
    assert env.identity.browser_opens == 0


def test_s6_logout_cache_failure_exits_1(env, capsys) -> None:
    env.sign_in()
    env.identity.remove_error = RuntimeError("judge: the cache is locked")
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    low = run.text.lower()
    assert "cache" in low and "remain" in low, run.detail()
    assert "Traceback" not in run.text
    assert not env.state_file.exists()


def test_s6_scan_with_a_valid_sign_in(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in()
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    line = _signed_in_line(run)
    assert sb.USERNAME in line and sb.TENANT_ID in line, line
    listed = run.out.find("Available subscriptions")
    assert listed >= 0, run.detail()
    assert run.out.find("Signed in as") < listed, "the 'Signed in as' line is not before the subscription list"
    assert "az login" not in run.text
    assert "not saved" not in run.out
    assert env.identity.browser_opens == 1, "the scan opened a browser for a valid sign-in"
    assert "subscriptions.list" in env.azure_calls
    assert len(_report_names(env)) > 0
    assert sb.FAKE_TOKEN not in run.text


def test_s6_scan_signs_in_when_not_signed_in(azure_env, capsys) -> None:
    env = azure_env
    env.require_seam()
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    line = _signed_in_line(run)
    assert sb.USERNAME in line and sb.TENANT_ID in line, line
    assert run.out.find("Signed in as") < run.out.find("Available subscriptions")
    assert env.identity.browser_opens == 1, env.identity.summary()
    assert env.signin.status()["signed_in"] is True, "the scan did not save the sign-in"
    assert len(_report_names(env)) > 0


def test_s6_scan_signs_in_again_when_too_old(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in()
    env.age_sign_in(timedelta(hours=13))
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    _signed_in_line(run)
    assert env.identity.browser_opens == 2, env.identity.summary()
    assert env.signin.status()["signed_in"] is True


def test_s6_scan_sign_in_failure_exits_1(azure_env, capsys) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    env = azure_env
    env.require_seam()
    env.identity.auth_error = ClientAuthenticationError("judge: the sign-in did not complete")
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert run.text.strip(), "the command printed no message"
    assert "Traceback" not in run.text
    assert "az login" not in run.text, "the old 'az login' message is still there"
    assert "Available subscriptions" not in run.out
    assert not env.state_file.exists()
    assert env.azure_calls == [], f"Azure calls after a failed sign-in: {env.azure_calls}"


def test_s6_scan_revoked_token_gives_one_new_sign_in(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in()
    env.identity.revoked = True  # A silent token request now needs the user.
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    assert env.identity.browser_opens == 2, f"expected exactly one new browser sign-in: {env.identity.summary()}"
    assert "Available subscriptions" in run.out, run.detail()
    assert len(_report_names(env)) > 0
    assert "Traceback" not in run.text


@pytest.mark.parametrize("make_error", _CACHE_ERRORS, ids=["ValueError", "NotImplementedError"])
def test_s6_scan_with_no_encrypted_cache_prints_not_saved(azure_env, capsys, make_error) -> None:
    env = azure_env
    env.require_seam()
    env.identity.cache_error = make_error
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    lines = run.lines_with("not saved")
    assert len(lines) == 1, f"expected one line with 'not saved', found {lines}\n" + run.detail()
    assert env.identity.browser_opens == 1, env.identity.summary()
    assert not env.state_file.exists(), "a state file was written with no encrypted cache"
    assert env.identity.cache == set()
    assert len(_report_names(env)) > 0


@pytest.mark.parametrize("make_error", _CACHE_ERRORS, ids=["ValueError", "NotImplementedError"])
def test_s6_scan_valid_state_then_no_encrypted_cache_uses_memory(azure_env, capsys, make_error) -> None:
    # Ruling L3: a valid state file exists, and the token request raises the
    # encryption error of the library. The CLI starts the in-memory fallback.
    env = azure_env
    env.sign_in()
    ident = env.identity
    ident.cache_error = make_error
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    lines = run.lines_with("not saved")
    assert len(lines) == 1, f"expected one line with 'not saved', found {lines}\n" + run.detail()
    assert ident.browser_opens == 2, f"expected exactly one new browser sign-in: {ident.summary()}"
    assert ident.last_token_instance().persistent is False, "the tokens did not come from an in-memory credential"
    assert "Traceback" not in run.text
    assert len(_report_names(env)) > 0


def test_s6_tenant_option_is_not_on_the_scan(env, capsys) -> None:
    run = sb.run_cli(env, capsys, ["--tenant", sb.OTHER_TENANT_ID, "--demo"], sb.SCAN_INPUT)
    assert run.exc is None, run.detail()
    assert run.code not in (0, None), "`arri --tenant X --demo` ran\n" + run.detail()
    assert "Available subscriptions" not in run.out
    assert env.identity.instances == []


def test_s6_main_has_no_az_login_text() -> None:
    text = (sb.PKG / "main.py").read_text(encoding="utf-8")
    assert "az login" not in text, "main.py still has the 'az login' message"


def test_s6_package_has_no_az_login_text() -> None:
    # The stricter reading: no module tells the user to run `az login`.
    bad = [str(p.relative_to(sb.PKG)) for p in sb.package_sources() if "az login" in p.read_text(encoding="utf-8")]
    assert not bad, f"these modules still have the text 'az login': {bad}"


def test_s6_demo_reads_no_state_file_and_prints_no_signed_in_line() -> None:
    from azure.identity import AuthenticationRecord

    record = AuthenticationRecord(
        tenant_id=sb.TENANT_ID,
        client_id=sb.CLIENT_ID,
        authority=sb.AUTHORITY,
        home_account_id=_HOME_ACCOUNT,
        username=sb.USERNAME,
    )
    with tempfile.TemporaryDirectory() as tmp:
        state_dir = Path(tmp) / "state"
        state_dir.mkdir(mode=0o700)
        state_file = state_dir / sb.STATE_FILE_NAME
        state_file.write_text(
            json.dumps({"record": record.serialize(), "signed_in_at": datetime.now(timezone.utc).isoformat()}),
            encoding="utf-8",
        )
        before = state_file.read_bytes()
        run = js.run_demo(js.NO_MODEL_INPUT, llm_config=js.NO_MODEL_CONFIG, extra_env={sb.STATE_DIR_ENV: str(state_dir)})
        assert run.returncode == 0, run.detail()
        assert "Signed in as" not in run.stdout, run.detail()
        assert sb.USERNAME not in run.stdout
        assert not js.bad_network_events(run.events), js.bad_network_events(run.events)[:5]
        real = os.path.realpath(state_dir)
        opened = [
            e["detail"]["path"] for e in run.events
            if e["kind"] == "open" and os.path.realpath(e["detail"]["path"]).startswith(real)
        ]
        assert not opened, f"the demo opened a file in the state folder: {opened}"
        assert state_file.read_bytes() == before
        assert sorted(p.name for p in state_dir.iterdir()) == [sb.STATE_FILE_NAME]
        assert not (run.workdir.parent / "home" / ".arri").exists(), "the demo made ~/.arri"


# ---------------------------------------------------------------------------
# S7: the MCP server and the other callers
# ---------------------------------------------------------------------------


def _get_credential_calls(path: Path) -> list[object]:
    """Give the `interactive` value of each get_credential call in a file."""
    found: list[object] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
        if name != "get_credential":
            continue
        value: object = "?"
        for keyword in node.keywords:
            if keyword.arg == "interactive" and isinstance(keyword.value, ast.Constant):
                value = keyword.value.value
        if value == "?" and node.args and isinstance(node.args[0], ast.Constant):
            value = node.args[0].value
        found.append(value)
    return found


def test_s7_callers_pass_the_contract_value_of_interactive() -> None:
    api = _get_credential_calls(sb.PKG / "analysis_api.py")
    assert api and set(api) == {False}, f"analysis_api must call get_credential(interactive=False) only: {api}"
    assert _get_credential_calls(sb.PKG / "mcp_server.py") in ([], [False])
    taxonomy = _get_credential_calls(sb.PKG / "build_taxonomy.py")
    assert taxonomy and set(taxonomy) == {True}, f"build_taxonomy get_credential calls: {taxonomy}"
    scan = _get_credential_calls(sb.PKG / "main.py")
    assert scan and set(scan) == {True}, f"main.py get_credential calls: {scan}"


def test_s7_credential_outside_demo_is_silent(env) -> None:
    api = importlib.import_module("arri.analysis_api")
    env.sign_in()
    cred = api._credential()
    served = _assert_arm_token(env, cred)
    assert served.no_auto is True
    assert env.identity.browser_opens == 1


def test_s7_credential_outside_demo_needs_a_login(env) -> None:
    api = importlib.import_module("arri.analysis_api")
    signin = env.signin
    env.require_seam()
    with pytest.raises(signin.SignInError) as err:
        api._credential()
    assert _LOGIN_HINT in str(err.value)
    assert env.identity.browser_opens == 0


def test_s7_credential_in_demo_mode_is_the_demo_credential(demo_env) -> None:
    from arri import demo

    api = importlib.import_module("arri.analysis_api")
    env = demo_env
    env.sign_in()
    built = len(env.identity.instances)
    assert isinstance(api._credential(), demo.DemoCredential)
    assert len(env.identity.instances) == built, "demo mode built a credential"


@pytest.mark.parametrize(
    "tool, args",
    [(_ANALYZE, {}), (_HIGH, {"limit": 3}), (_EXPLAIN, {"role_name": "Owner"})],
)
def test_s7_tools_need_a_login_when_not_signed_in(azure_env, tool, args) -> None:
    env = azure_env
    env.require_seam()
    text = mt.call_error(tool, args)
    assert _LOGIN_HINT in text, f"{tool}: the tool error does not name `arri login`: {text}"
    assert env.identity.browser_opens == 0, "the MCP server opened a browser"
    assert env.identity.authenticate_calls() == []
    assert env.azure_calls == [], env.azure_calls
    assert js.snapshot(env.reports) == {}


@pytest.mark.parametrize(
    "tool, args",
    [(_ANALYZE, {}), (_HIGH, {"limit": 3}), (_EXPLAIN, {"role_name": "Owner"})],
)
def test_s7_tools_need_a_login_when_too_old(azure_env, tool, args) -> None:
    env = azure_env
    env.sign_in()
    env.age_sign_in(timedelta(hours=13))
    text = mt.call_error(tool, args)
    assert _LOGIN_HINT in text, f"{tool}: {text}"
    assert env.identity.browser_opens == 1, "the MCP server opened a browser"
    assert env.azure_calls == [], env.azure_calls


@pytest.mark.parametrize(
    "tool, args",
    [(_ANALYZE, {}), (_HIGH, {"limit": 3}), (_EXPLAIN, {"role_name": "Owner"})],
)
def test_s7_tools_give_login_error_when_token_is_revoked(azure_env, tool, args) -> None:
    env = azure_env
    env.sign_in()
    env.identity.revoked = True
    text = mt.call_error(tool, args)
    assert _LOGIN_HINT in text, f"{tool}: the tool error does not name `arri login`: {text}"
    assert env.identity.browser_opens == 1, "the MCP server opened a browser"
    assert len(env.identity.authenticate_calls()) == 1


@pytest.mark.parametrize("make_error", _CACHE_ERRORS, ids=["ValueError", "NotImplementedError"])
@pytest.mark.parametrize(
    "tool, args",
    [(_ANALYZE, {}), (_HIGH, {"limit": 3}), (_EXPLAIN, {"role_name": "Owner"})],
)
def test_s7_tools_say_encrypted_storage_is_not_available(azure_env, tool, args, make_error) -> None:
    # Ruling L3: a valid state file exists, and the token request raises the
    # encryption error of the library.
    env = azure_env
    env.sign_in()
    env.identity.cache_error = make_error
    text = mt.call_error(tool, args)
    low = text.lower()
    assert "encrypt" in low and "not available" in low, (
        f"{tool}: the tool error does not say that encrypted token storage is not available: {text}"
    )
    assert "Traceback" not in text
    assert env.identity.browser_opens == 1, "the MCP server opened a browser"
    assert len(env.identity.authenticate_calls()) == 1
    assert js.snapshot(env.reports) == {}


def test_s7_analyze_adds_signed_in_as(azure_env) -> None:
    env = azure_env
    env.sign_in()
    data = mt.call_ok(_ANALYZE, {"top_n": 5})
    assert set(data["summary"]) == _SUMMARY_KEYS | {"signed_in_as"}, sorted(data["summary"])
    assert data["summary"]["signed_in_as"] == _SIGNED_IN_AS
    assert data["summary"]["subscriptions_analyzed"] == 2
    assert len(data["principals"]) == 5
    assert env.identity.browser_opens == 1, "the MCP server opened a browser"
    assert all(obj.no_auto for obj in env.identity.instances[1:]), "a server credential could open a browser"
    assert sb.FAKE_TOKEN not in json.dumps(data)


def test_s7_get_high_risk_adds_signed_in_as(azure_env) -> None:
    env = azure_env
    env.sign_in()
    data = mt.call_ok(_HIGH, {"limit": 3})
    assert len(data["principals"]) == 3
    # Ruling L2: no summary. signed_in_as is a top-level key.
    assert set(data) == {"principals", "signed_in_as"}, sorted(data)
    assert data["signed_in_as"] == _SIGNED_IN_AS, data["signed_in_as"]
    assert env.identity.browser_opens == 1
    assert sb.FAKE_TOKEN not in json.dumps(data)


def test_s7_explain_role_works_with_a_valid_sign_in(azure_env) -> None:
    env = azure_env
    env.sign_in()
    data = mt.call_ok(_EXPLAIN, {"role_name": "Owner"})
    assert data["role_name"] == "Owner"
    assert data["classification"] == "privilege_escalation"
    assert env.identity.browser_opens == 1


def test_s7_demo_mode_summary_is_unchanged(demo_env) -> None:
    env = demo_env
    env.sign_in()
    built = len(env.identity.instances)
    data = mt.call_ok(_ANALYZE, {"top_n": 3})
    assert set(data["summary"]) == _SUMMARY_KEYS, sorted(data["summary"])
    high = mt.call_ok(_HIGH, {"limit": 3})
    assert set(high) == {"principals"}, sorted(high)
    assert len(env.identity.instances) == built, "demo mode built a credential"
