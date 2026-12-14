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
of the saved sign-in, or None when there is no readable state file (ruling
M2). The function returns True when it removed an entry. The tests of
ruling M2 run the real function, with two msal token caches in memory in
place of the persistent cache.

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
  N2 (it replaces L4): logout() always calls the seam, with the record or
  with None. It returns True when a state file existed or the seam returned
  True, and False with no state file and nothing in the cache. Ruling M4: a
  state file that is not valid JSON is deleted, and the seam gets None.
- S4 "says the token may remain in the cache": the message has "cache" and
  "remain".
- S5 valid sign-in: the object that answers get_token() was built with
  authentication_record (the saved record), the cache name "arri" and
  disable_automatic_authentication=True. The returned object can be a
  wrapper. The tests check it through get_token().
- S5 interactive=True, too old: exactly one call of the removal seam, then
  exactly one browser sign-in. An error from the seam is not an error.
  Ruling M3: login() makes that one call itself, before the browser.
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
- Rulings M1 and N9: each test of the encryption case runs for each error
  form of sb.cache_error_forms(): ValueError, NotImplementedError, the four
  msal-extensions PersistenceError classes and the macOS KeychainError, raw
  and as the __cause__ of ClientAuthenticationError. For the N9 classes
  "the message to the user includes the reason text of the cause" is read
  as: the text is in the MCP tool error, in the output of `arri login`,
  and in the output of a scan that starts the in-memory fallback. str() of
  a KeychainError is empty, so its reason text is its "message" attribute,
  and the tests look for the exit status number in the output.
- Ruling M1, an error that is not about encryption: the fake raises a
  wrapped ValueError with the "Invalid tenant ID" text of azure-identity
  at the place where the cache loads. `arri login` and a scan then exit
  with code 1, open no browser, and build no in-memory credential.
- Ruling M3: login() makes one seam call before the browser sign-in. The
  tests check the order of the fake events ("remove", then "browser").
- Ruling M5 is tested through a scan only: the object that opens the
  browser was built with the tenant_id of the old record.
- Rulings M7 and O1: no string constant of a .py file of the package
  (docstrings not included) tells the user to run an `az` command to sign
  in or to select a subscription: "az login", "az logout" or "az account".
  A text that names the file format of `az role definition list` is
  permitted. No string of rbac_collector.get_subscription_id has "az".
- Ruling N1: the seam call comes before the state file is deleted, as in
  logout().
- Ruling N2, "the state file cannot be written": three cases. The parent
  of the state folder is a file, signin.json is a folder, or the state
  folder is read-only. After the browser sign-in, at least one more seam
  call comes, and the fake cache is empty. A scan in that condition exits
  with code 1 (S6: a sign-in failure).
- Ruling N3: "a traceback" in status(), login and logout is read as: the
  CLI command raises no exception, and status() raises nothing, except
  that status() can raise the ValueError of max_age() for a bad
  ARRI_SIGNIN_MAX_AGE. The message of the maximum has "90".
- Ruling N6: such a record gives the status() of a missing state file
  (each other value is None).
- Ruling N7: both orders are usage errors: `arri --demo login` and
  `arri login --demo`.
- Ruling N8: exactly one line of stdout and stderr together has the text
  `cancelled` (lower case, as the contract writes it).
- Ruling N9, "arri.signin must import on every platform": a subprocess
  makes the import of msal_extensions.osx raise ImportError or OSError,
  then imports arri.signin and calls status().
- Ruling N10, build_taxonomy: the test runs the module as `python -m`
  does, in this process (runpy), with a sign-in that fails.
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
import subprocess
import sys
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
    # Ruling N2: logout() always calls the seam. With no state file it gets None.
    assert env.identity.remove_calls == [None], env.identity.remove_calls


def test_s4_logout_with_no_state_file_and_a_full_cache_returns_true(env) -> None:
    # Ruling N2: the result is True when the seam returned True.
    env.require_seam()
    env.identity.cache.add("judge-account-with-no-state-file")
    assert env.signin.logout() is True
    assert env.identity.remove_calls == [None], env.identity.remove_calls
    assert env.identity.cache == set()
    assert env.identity.browser_opens == 0
    assert env.signin.logout() is False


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
    # Ruling M3: login() made a seam call before. The last call is from logout().
    record = env.identity.remove_calls[-1]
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
    before = len(env.identity.remove_calls)
    # Ruling N2: a state file existed. Thus the result is True.
    assert env.signin.logout() is True
    assert not env.state_file.exists()
    assert len(env.identity.remove_calls) == before + 1
    assert env.signin.logout() is False


def test_s4_logout_with_a_bad_state_file_returns_true(env) -> None:
    # Rulings M4 and N2: logout() cannot read the file. It calls the seam
    # with None, deletes the file and returns True.
    env.sign_in()
    _break_state(env, "not_json")
    before = len(env.identity.remove_calls)
    assert env.signin.logout() is True
    assert env.identity.remove_calls[before:] == [None], env.identity.remove_calls[before:]
    assert env.identity.cache == set()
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


@pytest.mark.parametrize("seam_fails", [False, True])
def test_s5_too_old_and_not_interactive_raises(env, seam_fails) -> None:
    env.sign_in()
    env.age_sign_in(timedelta(hours=13))
    ident = env.identity
    before = len(ident.remove_calls)
    seen: list[bool] = []
    fake_remove = ident.remove_account

    def spy(record=None, *args, **kwargs):
        seen.append(env.state_file.exists())
        return fake_remove(record, *args, **kwargs)

    env.mp.setattr(env.signin, "_remove_cached_account", spy)
    if seam_fails:
        # A cache failure in this step is not an error.
        ident.remove_error = RuntimeError("judge: the cache is locked")
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert ident.browser_opens == 1
    assert len(ident.authenticate_calls()) == 1
    # Ruling L3: no probe and no credential. The one object is from login().
    assert len(ident.instances) == 1, f"get_credential(interactive=False) built a credential: {ident.summary()}"
    assert ident.token_calls() == [], "get_credential(interactive=False) made a token request"
    # Ruling N1: one seam call with the old record, then the state file goes.
    calls = ident.remove_calls[before:]
    assert len(calls) == 1, f"expected one seam call for the old sign-in: {calls}"
    assert getattr(calls[0], "home_account_id", None) == _HOME_ACCOUNT, f"the seam got {calls[0]!r}"
    assert seen == [True], "the state file was deleted before the seam call"
    assert not env.state_file.exists(), "the state file of the old sign-in stayed"
    if not seam_fails:
        assert ident.cache == set()
    assert env.signin.status() == {
        "signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None, "expires_at": None,
    }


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


# Rulings M1 and N9: each form of the "no encrypted storage" error.
_FORMS = sb.cache_error_forms()
_FORM_IDS = [form.name for form in _FORMS]


def _assert_reason(form, text: str, where: str) -> None:
    """Ruling N9: the user sees the reason text of the cause."""
    if form.reason is not None:
        assert form.reason in text, f"{where} does not have the reason text {form.reason!r}: {text[-1500:]}"


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_s5_no_encrypted_cache_interactive_uses_memory(env, form) -> None:
    env.require_seam()
    ident = env.identity
    ident.cache_error = form.make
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


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_s5_no_sign_in_and_no_encrypted_cache_not_interactive_needs_a_login(env, form) -> None:
    # Ruling L3: with no valid sign-in, the error is the `arri login` error.
    # The code makes no probe, so it does not see the cache condition.
    env.require_seam()
    ident = env.identity
    ident.cache_error = form.make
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
    before = len(env.identity.remove_calls)
    run = sb.run_cli(env, capsys, ["logout"])
    assert run.exc is None and run.code == 0, run.detail()
    assert "Signed out." in [line.strip() for line in run.out.splitlines()], run.detail()
    assert not env.state_file.exists()
    # Ruling M3: login() made one seam call before. logout made the last one.
    assert len(env.identity.remove_calls) == before + 1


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


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_s6_scan_with_no_encrypted_cache_prints_not_saved(azure_env, capsys, form) -> None:
    env = azure_env
    env.require_seam()
    env.identity.cache_error = form.make
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    lines = run.lines_with("not saved")
    assert len(lines) == 1, f"expected one line with 'not saved', found {lines}\n" + run.detail()
    _assert_reason(form, run.text, "the scan output")
    assert env.identity.browser_opens == 1, env.identity.summary()
    assert not env.state_file.exists(), "a state file was written with no encrypted cache"
    assert env.identity.cache == set()
    assert len(_report_names(env)) > 0


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_s6_scan_valid_state_then_no_encrypted_cache_uses_memory(azure_env, capsys, form) -> None:
    # Ruling L3: a valid state file exists, and the token request raises the
    # encryption error of the library. The CLI starts the in-memory fallback.
    env = azure_env
    env.sign_in()
    ident = env.identity
    ident.cache_error = form.make
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    lines = run.lines_with("not saved")
    assert len(lines) == 1, f"expected one line with 'not saved', found {lines}\n" + run.detail()
    _assert_reason(form, run.text, "the scan output")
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
    before = len(env.identity.remove_calls)
    text = mt.call_error(tool, args)
    assert _LOGIN_HINT in text, f"{tool}: {text}"
    # Ruling N1: the old sign-in is cleared.
    assert len(env.identity.remove_calls) == before + 1, env.identity.remove_calls[before:]
    assert not env.state_file.exists(), "the state file of the old sign-in stayed"
    assert env.identity.cache == set()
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


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
@pytest.mark.parametrize(
    "tool, args",
    [(_ANALYZE, {}), (_HIGH, {"limit": 3}), (_EXPLAIN, {"role_name": "Owner"})],
)
def test_s7_tools_say_encrypted_storage_is_not_available(azure_env, tool, args, form) -> None:
    # Ruling L3: a valid state file exists, and the token request raises the
    # encryption error of the library.
    env = azure_env
    env.sign_in()
    env.identity.cache_error = form.make
    text = mt.call_error(tool, args)
    low = text.lower()
    assert "encrypt" in low and "not available" in low, (
        f"{tool}: the tool error does not say that encrypted token storage is not available: {text}"
    )
    _assert_reason(form, text, f"the tool error of {tool}")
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


# ===========================================================================
# Rulings M (after the first build) and N (the independent review)
# ===========================================================================

_NOT_SIGNED_IN = {"signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None, "expires_at": None}
_OTHER_HOME_ACCOUNT = f"{sb.OBJECT_ID}.{sb.OTHER_TENANT_ID}"


def _steps(ident, mark: int = 0) -> list[str]:
    """Give the seam calls and the browser sign-ins after mark, in order."""
    return [kind for kind in ident.kinds()[mark:] if kind in ("remove", "browser")]


def _output_lines(run) -> list[str]:
    return (run.out + "\n" + run.err).splitlines()


# ---------------------------------------------------------------------------
# M1 and N9: the forms of the "no encrypted storage" error
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("form", _FORMS, ids=_FORM_IDS)
def test_m1_login_command_with_no_encrypted_cache_exits_1(env, capsys, form) -> None:
    # `arri login` saves a sign-in. Without encrypted storage it cannot.
    env.require_seam()
    env.identity.cache_error = form.make
    run = sb.run_cli(env, capsys, ["login"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "Traceback" not in run.text
    assert "encrypt" in run.text.lower(), "the message does not name encrypted storage\n" + run.detail()
    _assert_reason(form, run.text, "the output of `arri login`")
    assert "Signed in as" not in run.out
    assert not env.state_file.exists(), "a state file was written with no encrypted cache"
    assert env.identity.cache == set()


def test_m1_wrapped_error_not_about_encryption_fails_the_login_command(env, capsys) -> None:
    # A wrapped ValueError with a text that is not about encryption is a
    # normal sign-in failure.
    env.require_seam()
    ident = env.identity
    ident.cache_error = sb.bad_tenant_error
    run = sb.run_cli(env, capsys, ["login"])
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "encrypt" not in run.text.lower(), "the message names encrypted storage\n" + run.detail()
    assert "not saved" not in run.text
    assert ident.browser_opens == 0
    assert not env.state_file.exists()


def test_m1_wrapped_error_not_about_encryption_is_no_fallback_in_a_scan(azure_env, capsys) -> None:
    env = azure_env
    env.require_seam()
    ident = env.identity
    ident.cache_error = sb.bad_tenant_error
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "not saved" not in run.text, "the scan started the in-memory fallback\n" + run.detail()
    assert all(obj.persistent for obj in ident.instances), "the scan built an in-memory credential"
    assert ident.browser_opens == 0, ident.summary()
    assert "Available subscriptions" not in run.out
    assert not env.state_file.exists()
    assert env.azure_calls == [], env.azure_calls


def test_m1_wrapped_error_not_about_encryption_in_a_tool(azure_env) -> None:
    env = azure_env
    env.sign_in()
    env.identity.cache_error = sb.bad_tenant_error
    text = mt.call_error(_ANALYZE, {})
    assert "encrypt" not in text.lower(), f"the tool error names encrypted storage: {text}"
    assert env.identity.browser_opens == 1, "the MCP server opened a browser"


# ---------------------------------------------------------------------------
# M2: the real cache removal, with token caches in memory
# ---------------------------------------------------------------------------


def _record(tenant_id: str = sb.TENANT_ID):
    from azure.identity import AuthenticationRecord

    return AuthenticationRecord(
        tenant_id=tenant_id,
        client_id=sb.CLIENT_ID,
        authority=sb.AUTHORITY,
        home_account_id=f"{sb.OBJECT_ID}.{tenant_id}",
        username=sb.USERNAME,
    )


def _assert_loads(caches) -> None:
    assert {is_cae for _, _, is_cae in caches.loads} == {False, True}, (
        f"the function did not load the two cache variants (is_cae False and True): {caches.loads}"
    )
    for name, unencrypted, _ in caches.loads:
        assert name == sb.CACHE_NAME, f"the cache name is {name!r}"
        assert unencrypted is False, "the cache was loaded with unencrypted storage allowed"


@pytest.mark.parametrize("with_record", [True, False], ids=["record", "none"])
def test_m2_real_removal_clears_the_two_cache_variants(env, with_record) -> None:
    caches = env.use_real_removal()
    caches.add_account(False)
    caches.add_account(True)
    # The cache belongs to ARRI only. An entry of a different account goes too.
    caches.add_account(False, object_id="00000000-0000-0000-0000-0000000000b2", tenant_id=sb.OTHER_TENANT_ID,
                       username="judge.other@example.test")
    before = caches.entries()
    assert all(before.values()), f"the judge did not fill the caches: {before}"

    result = env.signin._remove_cached_account(_record() if with_record else None)
    assert result is True, f"the result is {result!r}"
    assert caches.left() == {}, f"entries stayed in the cache: {caches.left()}"
    _assert_loads(caches)
    assert env.forbidden == [], f"the function used: {env.forbidden}"


@pytest.mark.parametrize("variant", [False, True], ids=["nocae", "cae"])
def test_m2_real_removal_with_one_full_variant(env, variant) -> None:
    caches = env.use_real_removal()
    caches.add_account(variant)
    assert env.signin._remove_cached_account(_record()) is True
    assert caches.left() == {}, f"entries stayed in the cache: {caches.left()}"
    _assert_loads(caches)


@pytest.mark.parametrize("with_record", [True, False], ids=["record", "none"])
def test_m2_real_removal_of_an_empty_cache_returns_false(env, with_record) -> None:
    caches = env.use_real_removal()
    result = env.signin._remove_cached_account(_record() if with_record else None)
    assert result is False, f"the result is {result!r}"
    _assert_loads(caches)
    assert env.forbidden == [], f"the function used: {env.forbidden}"


def test_m2_logout_with_the_real_removal(env) -> None:
    caches = env.use_real_removal()
    env.signin.login()
    assert env.state_file.is_file()
    # The fake sign-in puts no token into these caches. The judge does it.
    caches.add_account(False)
    caches.add_account(True)
    assert env.signin.logout() is True
    assert caches.left() == {}, f"entries stayed in the cache: {caches.left()}"
    assert not env.state_file.exists()
    assert env.signin.logout() is False
    assert env.forbidden == [], f"the code used: {env.forbidden}"


# ---------------------------------------------------------------------------
# M3: one account at most
# ---------------------------------------------------------------------------


def test_m3_login_clears_the_cache_before_the_sign_in(env) -> None:
    env.require_seam()
    ident = env.identity
    ident.cache.add("judge-account-of-an-older-run")
    env.signin.login()
    assert _steps(ident) == ["remove", "browser"], ident.summary()
    assert ident.remove_calls == [None], f"with no state file the seam gets None: {ident.remove_calls}"
    assert ident.cache == {_HOME_ACCOUNT}, ident.cache


def test_m3_second_login_leaves_no_token_of_the_first_account(env) -> None:
    env.sign_in()
    ident = env.identity
    assert ident.cache == {_HOME_ACCOUNT}
    mark = len(ident.events)
    before = len(ident.remove_calls)
    status = env.signin.login(sb.OTHER_TENANT_ID)
    assert _steps(ident, mark) == ["remove", "browser"], ident.events[mark:]
    calls = ident.remove_calls[before:]
    assert getattr(calls[0], "home_account_id", None) == _HOME_ACCOUNT, f"the seam got {calls[0]!r}, not the old record"
    assert ident.cache == {_OTHER_HOME_ACCOUNT}, f"the cache holds: {ident.cache}"
    assert status["tenant_id"] == sb.OTHER_TENANT_ID


def test_m3_login_with_an_unreadable_state_file_gives_none_to_the_seam(env) -> None:
    env.sign_in()
    _break_state(env, "not_json")
    ident = env.identity
    mark = len(ident.events)
    before = len(ident.remove_calls)
    env.signin.login()
    assert _steps(ident, mark) == ["remove", "browser"], ident.events[mark:]
    assert ident.remove_calls[before:] == [None], ident.remove_calls[before:]
    assert env.signin.status()["signed_in"] is True


def test_m3_seam_failure_is_not_an_error_in_login(env) -> None:
    env.require_seam()
    ident = env.identity
    ident.remove_error = RuntimeError("judge: the cache is locked")
    status = env.signin.login()
    assert status["signed_in"] is True
    assert _steps(ident) == ["remove", "browser"], ident.summary()
    assert env.state_file.is_file()


# ---------------------------------------------------------------------------
# M5: the tenant of the old record
# ---------------------------------------------------------------------------


def _browser_tenant(ident):
    """Give the tenant_id argument of the object that opened the last browser."""
    opened = ident.browser_instances()
    assert opened, "no browser sign-in"
    return opened[-1].kwargs.get("tenant_id")


def test_m5_scan_keeps_the_tenant_when_too_old(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in(sb.OTHER_TENANT_ID)
    env.age_sign_in(timedelta(hours=13))
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    assert env.identity.browser_opens == 2, env.identity.summary()
    assert _browser_tenant(env.identity) == sb.OTHER_TENANT_ID, env.identity.summary()
    assert sb.OTHER_TENANT_ID in _signed_in_line(run)
    assert env.signin.status()["tenant_id"] == sb.OTHER_TENANT_ID


def test_m5_scan_keeps_the_tenant_when_revoked(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in(sb.OTHER_TENANT_ID)
    env.identity.revoked = True
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    assert env.identity.browser_opens == 2, env.identity.summary()
    assert _browser_tenant(env.identity) == sb.OTHER_TENANT_ID, env.identity.summary()


def test_m5_scan_keeps_the_tenant_in_the_memory_fallback(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in(sb.OTHER_TENANT_ID)
    ident = env.identity
    ident.cache_error = sb.cache_value_error
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    assert ident.browser_opens == 2, ident.summary()
    opened = ident.browser_instances()[-1]
    assert opened.persistent is False, "the new sign-in is not in memory"
    assert opened.kwargs.get("tenant_id") == sb.OTHER_TENANT_ID, ident.summary()


def test_m5_scan_with_no_old_record_uses_no_tenant(azure_env, capsys) -> None:
    env = azure_env
    env.require_seam()
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    assert _browser_tenant(env.identity) is None, env.identity.summary()


def test_m5_login_command_without_tenant_uses_no_tenant(env, capsys) -> None:
    env.sign_in(sb.OTHER_TENANT_ID)
    run = sb.run_cli(env, capsys, ["login"])
    assert run.exc is None and run.code == 0, run.detail()
    assert env.identity.browser_opens == 2
    assert _browser_tenant(env.identity) is None, "`arri login` used the tenant of the old record"
    assert sb.TENANT_ID in _signed_in_line(run)


# ---------------------------------------------------------------------------
# M7: no `az` command in a message
# ---------------------------------------------------------------------------

# Ruling O1: the commands of the Azure CLI that sign in or select a
# subscription. No message of the package can name one of them.
_AZ_SIGN_IN_COMMAND = re.compile(r"(?<![A-Za-z0-9_.-])az\s+(login|logout|account)\b")

# The command groups of the Azure CLI. The message of get_subscription_id
# can name none of them.
_AZ_COMMAND = re.compile(
    r"(?<![A-Za-z0-9_.-])az\s+(login|logout|account|ad|role|rest|group|resource|configure|upgrade|extension|"
    r"keyvault|vm|storage|deployment|provider|policy|lock|identity|monitor|network|webapp|functionapp|aks|acr|"
    r"sql|cosmosdb|tag|feature|find|interactive|version|cloud|config|graph|managementgroup|bicep|cli|command)\b"
)


def _docstrings(tree: ast.AST) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    found.add(id(body[0].value))
    return found


def test_m7_no_string_tells_the_user_to_run_an_az_sign_in_command() -> None:
    # Ruling O1: a help text can name `az role definition list` as the
    # origin of a file format. Thus the test looks only for the commands
    # that sign in or select a subscription.
    bad = []
    for path in sb.package_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docs = _docstrings(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
                hit = _AZ_SIGN_IN_COMMAND.search(node.value)
                if hit:
                    bad.append(f"{path.relative_to(sb.PKG)}:{node.lineno}: {hit.group(0)!r}")
    assert not bad, f"a string of the package tells the user to run an az sign-in or subscription command: {bad}"


def test_m7_get_subscription_id_has_no_az_text() -> None:
    tree = ast.parse((sb.PKG / "rbac_collector.py").read_text(encoding="utf-8"))
    functions = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "get_subscription_id"
    ]
    assert functions, "rbac_collector has no get_subscription_id"
    for function in functions:
        for node in ast.walk(function):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert not re.search(r"(?<![A-Za-z0-9_.-])az(?![A-Za-z0-9_])", node.value), (
                    f"get_subscription_id has the text: {node.value!r}"
                )


def test_m7_get_subscription_id_message_has_no_az_command(env) -> None:
    collector = importlib.import_module("arri.rbac_collector")
    env.mp.delenv("AZURE_SUBSCRIPTION_ID", raising=False)
    try:
        value = collector.get_subscription_id()
    except Exception as exc:  # noqa: BLE001  (the test examines the message)
        text = str(exc)
    else:
        text = str(value)
    assert not _AZ_COMMAND.search(text), f"the message names an az command: {text}"
    assert not re.search(r"(?<![A-Za-z0-9_.-])az\s", text), f"the message names az: {text}"


# ---------------------------------------------------------------------------
# N1: an expired sign-in is cleared in each path
# ---------------------------------------------------------------------------


def test_n1_status_is_read_only_for_an_old_sign_in(env) -> None:
    env.sign_in()
    env.age_sign_in(timedelta(days=3))
    before_text = env.state_file.read_text(encoding="utf-8")
    before_calls = len(env.identity.remove_calls)
    built = len(env.identity.instances)
    for _ in range(2):
        assert env.signin.status()["signed_in"] is False
    assert env.state_file.read_text(encoding="utf-8") == before_text, "status() changed the state file"
    assert len(env.identity.remove_calls) == before_calls, "status() called the cache removal"
    assert env.identity.cache == {_HOME_ACCOUNT}
    assert len(env.identity.instances) == built


def test_n1_valid_sign_in_is_not_cleared(env) -> None:
    env.sign_in()
    env.age_sign_in(timedelta(hours=11))
    before = len(env.identity.remove_calls)
    _assert_arm_token(env, env.signin.get_credential(interactive=False))
    assert len(env.identity.remove_calls) == before
    assert env.state_file.is_file()


# ---------------------------------------------------------------------------
# N2: a state file that cannot be written
# ---------------------------------------------------------------------------

_WRITE_CASES = ["parent_is_a_file", "state_file_is_a_folder", "folder_is_read_only"]


def _block_state_file(env, case: str) -> None:
    """Make the state file impossible to write."""
    if case == "parent_is_a_file":
        blocker = env.tmp / "blocker"
        blocker.write_text("judge: this is a file, not a folder", encoding="utf-8")
        env.state_dir = blocker / "state"
        env.mp.setenv(sb.STATE_DIR_ENV, str(env.state_dir))
    elif case == "state_file_is_a_folder":
        env.state_file.mkdir(parents=True)
        (env.state_file / "keep").write_text("judge", encoding="utf-8")
    elif case == "folder_is_read_only":
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("the root user can write into a read-only folder")
        env.state_dir.mkdir(parents=True)
        os.chmod(env.state_dir, 0o500)
    else:
        raise AssertionError(case)


def _unblock_state_file(env) -> None:
    if env.state_dir.is_dir():
        os.chmod(env.state_dir, 0o700)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file rules")
@pytest.mark.parametrize("case", _WRITE_CASES)
def test_n2_login_with_a_state_file_that_cannot_be_written(env, case) -> None:
    env.require_seam()
    _block_state_file(env, case)
    ident = env.identity
    signin = env.signin
    try:
        with pytest.raises(signin.SignInError):
            signin.login()
        steps = _steps(ident)
        assert steps[:2] == ["remove", "browser"], ident.summary()
        assert "remove" in steps[2:], f"login() did not clear the cache after the write failure: {ident.summary()}"
        assert ident.browser_opens == 1
        assert ident.cache == set(), "the token of the new sign-in stayed in the cache"
        assert signin.status()["signed_in"] is False
        assert not env.state_file.is_file()
    finally:
        _unblock_state_file(env)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file rules")
@pytest.mark.parametrize("case", _WRITE_CASES)
def test_n2_login_command_with_a_state_file_that_cannot_be_written(env, capsys, case) -> None:
    env.require_seam()
    _block_state_file(env, case)
    try:
        run = sb.run_cli(env, capsys, ["login"])
        assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
        assert run.code == 1, run.detail()
        assert run.text.strip(), "the command printed no message"
        assert "Traceback" not in run.text
        assert "Signed in as" not in run.out
        assert env.identity.cache == set(), "the token of the new sign-in stayed in the cache"
    finally:
        _unblock_state_file(env)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file rules")
def test_n2_scan_with_a_state_file_that_cannot_be_written_exits_1(azure_env, capsys) -> None:
    env = azure_env
    env.require_seam()
    _block_state_file(env, "parent_is_a_file")
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "Traceback" not in run.text
    assert env.identity.cache == set(), "the token of the new sign-in stayed in the cache"
    assert env.azure_calls == [], env.azure_calls


# ---------------------------------------------------------------------------
# N3: times that overflow
# ---------------------------------------------------------------------------

# Each value is not a time that the tool can use as "signed in now".
_OVERFLOW_TIMES = [
    "0001-01-01T00:00:00+14:00",
    "9999-12-31T23:59:59-14:00",
    "9999-12-31T23:59:59+00:00",
    "0001-01-01T00:00:00+00:00",
    1e308,
    99999999999999999999999999,
]
_OVERFLOW_IDS = ["before_year_1", "after_year_9999", "year_9999", "year_1", "float", "integer"]


def _set_raw_time(env, value) -> None:
    state = env.read_state()
    state["signed_in_at"] = value
    env.state_file.write_text(json.dumps(state), encoding="utf-8")


@pytest.mark.parametrize("value", _OVERFLOW_TIMES, ids=_OVERFLOW_IDS)
def test_n3_sign_in_time_that_overflows_is_not_signed_in(env, value) -> None:
    env.sign_in()
    _set_raw_time(env, value)
    opens = env.identity.browser_opens
    status = env.signin.status()  # It must not raise.
    assert set(status) == _STATUS_KEYS
    assert status["signed_in"] is False, status
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert env.identity.browser_opens == opens


@pytest.mark.parametrize("command", ["login", "logout", "scan"])
@pytest.mark.parametrize("value", _OVERFLOW_TIMES, ids=_OVERFLOW_IDS)
def test_n3_sign_in_time_that_overflows_gives_no_traceback(azure_env, capsys, value, command) -> None:
    env = azure_env
    env.sign_in()
    _set_raw_time(env, value)
    argv = [] if command == "scan" else [command]
    run = sb.run_cli(env, capsys, argv, sb.SCAN_INPUT if command == "scan" else "")
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert "Traceback" not in run.text
    assert run.code == 0, run.detail()
    if command == "logout":
        assert not env.state_file.exists()
    else:
        # The command signed in again.
        assert env.identity.browser_opens == 2, env.identity.summary()
        assert env.signin.status()["signed_in"] is True


@pytest.mark.parametrize(
    "value, expected",
    [("90d", timedelta(days=90)), ("2160h", timedelta(days=90)), ("129600m", timedelta(days=90))],
)
def test_n3_max_age_maximum_is_90_days(env, value, expected) -> None:
    env.mp.setenv(sb.MAX_AGE_ENV, value)
    assert env.signin.max_age() == expected


_TOO_LARGE = ["91d", "2161h", "129601m", "100000000000000000000d", "99999999999999999999999999999999m"]


@pytest.mark.parametrize("value", _TOO_LARGE)
def test_n3_max_age_above_the_maximum_is_value_error(env, value) -> None:
    env.mp.setenv(sb.MAX_AGE_ENV, value)
    with pytest.raises(ValueError) as err:
        env.signin.max_age()
    message = str(err.value)
    assert sb.MAX_AGE_ENV in message, message
    assert "90" in message, f"the message does not give the maximum: {message}"


@pytest.mark.parametrize("value", ["91d", "100000000000000000000d", "abc"])
def test_n3_status_with_a_bad_maximum_age_raises_value_error_only(env, value) -> None:
    env.sign_in()
    env.mp.setenv(sb.MAX_AGE_ENV, value)
    try:
        status = env.signin.status()
    except ValueError as exc:
        assert sb.MAX_AGE_ENV in str(exc), str(exc)
    else:
        assert set(status) == _STATUS_KEYS


@pytest.mark.parametrize("command", ["login", "logout", "scan"])
@pytest.mark.parametrize("value", ["91d", "100000000000000000000d", "abc"])
def test_n3_bad_maximum_age_gives_no_traceback(azure_env, capsys, value, command) -> None:
    env = azure_env
    env.sign_in()
    env.mp.setenv(sb.MAX_AGE_ENV, value)
    argv = [] if command == "scan" else [command]
    run = sb.run_cli(env, capsys, argv, sb.SCAN_INPUT if command == "scan" else "")
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert "Traceback" not in run.text
    if run.code != 0:
        assert sb.MAX_AGE_ENV in run.text, "the message does not name the variable\n" + run.detail()
    if command == "scan":
        # A scan cannot know if the sign-in is valid. It must not continue.
        assert run.code != 0, run.detail()
        assert env.azure_calls == [], env.azure_calls


# ---------------------------------------------------------------------------
# N5: the new sign-in keeps the request
# ---------------------------------------------------------------------------


def test_n5_scan_sign_in_uses_the_scopes_and_claims_of_the_error(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    ident.revoked = True
    ident.revoked_scopes = ("https://management.azure.com/user_impersonation",)
    ident.revoked_claims = '{"access_token": {"acrs": {"essential": true, "value": "c1"}}}'
    mark = len(ident.auth_details)
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    assert run.exc is None and run.code == 0, run.detail()
    new = ident.auth_details[mark:]
    assert len(new) == 1, f"expected exactly one new sign-in: {new}"
    assert new[0]["scopes"] == list(ident.revoked_scopes), f"the sign-in used the scopes {new[0]['scopes']}"
    assert new[0]["claims"] == ident.revoked_claims, f"the sign-in used the claims {new[0]['claims']!r}"
    assert ident.browser_opens == 2, ident.summary()
    # The request is tried again, and the scan continues.
    assert "Available subscriptions" in run.out, run.detail()
    assert len(_report_names(env)) > 0


# ---------------------------------------------------------------------------
# N6: the field types of the record
# ---------------------------------------------------------------------------

_RECORD_FIELDS = ["authority", "clientId", "homeAccountId", "tenantId", "username"]
_MISSING = object()


@pytest.mark.parametrize("bad", ["", 7, None, ["judge"], _MISSING], ids=["empty", "number", "null", "list", "missing"])
@pytest.mark.parametrize("field", _RECORD_FIELDS)
def test_n6_record_field_that_is_not_a_text_is_not_signed_in(env, field, bad) -> None:
    env.sign_in()
    state = env.read_state()
    record = json.loads(state["record"])
    assert field in record, f"the record of azure-identity has no field {field}: {sorted(record)}"
    if bad is _MISSING:
        del record[field]
    else:
        record[field] = bad
    state["record"] = json.dumps(record)
    env.state_file.write_text(json.dumps(state), encoding="utf-8")
    built = len(env.identity.instances)

    assert env.signin.status() == _NOT_SIGNED_IN  # It must not raise.
    message = _raises_signin_error(env, interactive=False)
    assert _LOGIN_HINT in message, message
    assert len(env.identity.instances) == built, "a credential was built from a bad record"


# ---------------------------------------------------------------------------
# N7: --demo with a command
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [["--demo", "login"], ["--demo", "logout"], ["login", "--demo"], ["logout", "--demo"],
     ["--demo", "login", "--tenant", sb.OTHER_TENANT_ID]],
    ids=["demo_login", "demo_logout", "login_demo", "logout_demo", "demo_login_tenant"],
)
def test_n7_demo_with_a_command_is_a_usage_error(env, capsys, argv) -> None:
    env.require_seam()
    env.identity.cache.add("judge-account")
    run = sb.run_cli(env, capsys, argv)
    assert run.exc is None, run.detail()
    assert run.code == 2, run.detail()
    assert env.identity.instances == [], "the command built a credential"
    assert env.identity.remove_calls == [], "the command called the cache removal"
    assert not env.state_file.exists()
    assert "Signed in as" not in run.out and "Signed out." not in run.out


def test_n7_demo_logout_keeps_the_sign_in(env, capsys) -> None:
    env.sign_in()
    before = len(env.identity.remove_calls)
    run = sb.run_cli(env, capsys, ["--demo", "logout"])
    assert run.code == 2, run.detail()
    assert env.state_file.is_file(), "`arri --demo logout` deleted the state file"
    assert len(env.identity.remove_calls) == before
    assert env.signin.status()["signed_in"] is True


# ---------------------------------------------------------------------------
# N8: Ctrl-C
# ---------------------------------------------------------------------------


def _assert_cancelled(run) -> None:
    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 130, run.detail()
    lines = [line for line in _output_lines(run) if "cancelled" in line]
    assert len(lines) == 1, f"expected one line with 'cancelled', found {lines}\n" + run.detail()
    assert "Traceback" not in run.text
    assert "KeyboardInterrupt" not in run.text


def test_n8_ctrl_c_in_the_login_command(env, capsys) -> None:
    env.require_seam()
    env.identity.auth_error = KeyboardInterrupt()
    run = sb.run_cli(env, capsys, ["login"])
    _assert_cancelled(run)
    assert "Signed in as" not in run.out
    assert not env.state_file.exists()


def test_n8_ctrl_c_in_a_scan(azure_env, capsys) -> None:
    env = azure_env
    env.require_seam()
    env.identity.auth_error = KeyboardInterrupt()
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    _assert_cancelled(run)
    assert not env.state_file.exists()
    assert "Available subscriptions" not in run.out
    assert env.azure_calls == [], env.azure_calls


def test_n8_ctrl_c_in_a_scan_with_an_old_sign_in(azure_env, capsys) -> None:
    env = azure_env
    env.sign_in()
    env.age_sign_in(timedelta(hours=13))
    env.identity.auth_error = KeyboardInterrupt()
    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)
    _assert_cancelled(run)
    assert env.signin.status()["signed_in"] is False
    assert env.azure_calls == [], env.azure_calls


# ---------------------------------------------------------------------------
# N9: arri.signin imports on each platform
# ---------------------------------------------------------------------------

_IMPORT_CODE = """
import importlib.abc
import sys


class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name == "msal_extensions.osx":
            raise {error}("judge: the macOS libraries are not on this platform")
        return None


sys.modules.pop("msal_extensions.osx", None)
sys.meta_path.insert(0, Block())
import arri.signin

print("judge-import-ok", arri.signin.status()["signed_in"])
"""


@pytest.mark.parametrize("error", ["ImportError", "OSError"])
def test_n9_signin_imports_without_the_macos_keychain_module(tmp_path, error) -> None:
    child_env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("AZURE_", "LLM_", "ARRI_", "MSI_", "IDENTITY_"))
    }
    child_env["HOME"] = str(tmp_path / "home")
    child_env["USERPROFILE"] = str(tmp_path / "home")
    child_env[sb.STATE_DIR_ENV] = str(tmp_path / "state")
    (tmp_path / "home").mkdir()
    (tmp_path / "cwd").mkdir()
    result = subprocess.run(
        [sys.executable, "-c", _IMPORT_CODE.format(error=error)],
        capture_output=True, text=True, timeout=120, env=child_env, cwd=str(tmp_path / "cwd"),
    )
    assert result.returncode == 0, f"arri.signin did not import:\n{result.stderr[-3000:]}"
    assert "judge-import-ok False" in result.stdout, result.stdout
    assert not (tmp_path / "state").exists()


# ---------------------------------------------------------------------------
# N10: python -m arri.build_taxonomy with a sign-in failure
# ---------------------------------------------------------------------------


def test_n10_build_taxonomy_sign_in_failure_exits_1(env, capsys) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    env.require_seam()
    # A defect must not write the taxonomy into the package.
    module = importlib.import_module("arri.build_taxonomy")
    writer = getattr(module, "write_role_taxonomy_template", None)
    if writer is not None:
        owner = importlib.import_module(writer.__module__)

        def no_write(*args, **kwargs):
            raise AssertionError("judge: the tool tried to write the taxonomy file")

        env.mp.setattr(owner, "write_role_taxonomy_template", no_write)
    env.mp.setenv("AZURE_SUBSCRIPTION_ID", "00000000-0000-0000-0000-000000000001")
    env.identity.auth_error = ClientAuthenticationError("judge: the sign-in did not complete")

    run = sb.run_cli(env, capsys, [], module="arri.build_taxonomy")
    assert run.exc is None, "the tool raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert run.text.strip(), "the tool printed no message"
    assert "Traceback" not in run.text
    assert "Output written to" not in run.out
    assert env.identity.browser_opens == 0
    assert not env.state_file.exists()
