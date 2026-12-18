"""
Shared helpers for the stage 3b judge tests. This file is not a test.

The helpers do these things:
- FakeIdentity: a fake of azure.identity.InteractiveBrowserCredential and of
  the token cache named "arri". The fake class records its constructor
  arguments and each call. It never opens a browser and never touches the
  Keychain. A test can tell it to raise a sign-in error, a cache-encryption
  error or AuthenticationRequiredError.
- Env: makes one in-process test safe. It sets ARRI_STATE_DIR,
  ARRI_REPORTS_DIR and HOME to temporary folders, installs the stage 2 guard
  (the real credential classes raise, the network is blocked except
  loopback), puts the fake class in place of the real one, and blocks the
  real token cache, the browser and the Keychain tools.
- Fake Azure clients (Env with fake_azure=True): the subscription client and
  the authorization client read the demo tenant of the package. Each call
  asks the credential for a token first, as the real clients do.
- UsageModel: a fake OpenAI-compatible model on 127.0.0.1 that can send a
  "usage" object.
- run_cli(): runs arri.main.main() in this process with a scripted stdin.
- run_module(): runs `python -m <module>` in a guarded subprocess.
- run_demo(): runs `arri --demo` in a guarded subprocess, with a temporary
  ARRI_STATE_DIR.
- cache_error_forms(): each form of the "no encrypted storage" error that
  the contract names (rulings M1 and N9), raw and wrapped.
- store_test_error_forms(): the errors that the fake store test raises
  (ruling P4, second form).
- The store test (ruling P4, second form): Env puts
  FakeIdentity.check_store in place of arri.signin._test_token_store. Thus
  no sign-in of a test opens the real token store. Env.use_real_store_test()
  puts the real function back, with token caches in memory behind the
  loader of azure-identity.
- FakeCaches: two msal token caches in memory, in place of the persistent
  cache "arri". Env.use_real_removal() puts them behind
  azure.identity._persistent_cache._load_persistent_cache, so that a test
  can run the real arri.signin._remove_cached_account (ruling M2). No test
  touches the Keychain.

The tests never read LLM_API_KEY. The helpers remove each LLM_ variable by
its name only.

All ids in this file have the demo placeholder form.
"""

from __future__ import annotations

import importlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]
PKG = ROOT / "src" / "arri"

_JS_FILE = ROOT / "tests" / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_3a_for_3b", _JS_FILE)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

# The contract values (S1, S2, S3).
ARM_SCOPE = "https://management.azure.com/.default"
CACHE_NAME = "arri"
STATE_DIR_ENV = "ARRI_STATE_DIR"
# Ruling P9: the package does not read this variable. The tests set it to
# show that it has no function.
MAX_AGE_ENV = "ARRI_SIGNIN_MAX_AGE"
STATE_FILE_NAME = "signin.json"

# Fake account data. Each id is a placeholder.
TENANT_ID = "00000000-0000-0000-0000-0000000000a1"
OTHER_TENANT_ID = "00000000-0000-0000-0000-0000000000a2"
CLIENT_ID = "00000000-0000-0000-0000-0000000000c1"
OBJECT_ID = "00000000-0000-0000-0000-0000000000b1"
USERNAME = "judge.user@example.test"
AUTHORITY = "login.microsoftonline.com"

# This text is not a token. The fake gives it where a real credential gives
# an access token. No state file and no output must hold it.
FAKE_TOKEN = "judge-fake-access-token-not-real"

# The texts that azure/identity/_persistent_cache.py (1.27.1) raises when it
# cannot encrypt the cache.
CACHE_ERROR_TEXT = (
    "Cache encryption is impossible because libsecret dependencies are not "
    "installed or are unusable, for example because no display is available "
    "(as in an SSH session)."
)
CACHE_NOT_IMPLEMENTED_TEXT = "A persistent cache is not available in this environment."


def cache_value_error() -> Exception:
    """Give the error of a Linux machine without a usable libsecret."""
    return ValueError(CACHE_ERROR_TEXT)


def cache_not_implemented_error() -> Exception:
    """Give the error of a platform without a persistent cache."""
    return NotImplementedError(CACHE_NOT_IMPLEMENTED_TEXT)


def wrap_as_library(cause: BaseException) -> Exception:
    """
    Give the error as a caller of azure-identity 1.27.1 gets it.

    authenticate() and the token requests have the decorator wrap_exceptions
    (azure/identity/_internal/decorators.py). It raises
    ClientAuthenticationError("Authentication failed: <text>") from the
    first error.
    """
    from azure.core.exceptions import ClientAuthenticationError

    error = ClientAuthenticationError(message="Authentication failed: {}".format(cause))
    error.__cause__ = cause
    return error


# The exit status of KeychainError in the tests (errSecInteractionNotAllowed).
KEYCHAIN_STATUS = -25308
# The text of a wrapped ValueError that is not about encryption.
BAD_TENANT_TEXT = (
    "Invalid tenant ID provided. You can locate your tenant ID by following the "
    "instructions listed here: https://learn.microsoft.com/partner-center/find-ids-and-domain-names"
)


class ErrorForm:
    """
    One form of the "encrypted storage is not available" error.

    name: the test id.
    make: a function that makes the exception. Give it to
      FakeIdentity.cache_error.
    reason: the reason text of the cause that the user must see (ruling N9),
      or None when the contract does not ask for it.
    """

    def __init__(self, name: str, make, reason: str | None):
        self.name = name
        self.make = make
        self.reason = reason

    def __repr__(self) -> str:
        return self.name


def _keychain_error_class():
    """Give msal_extensions.osx.KeychainError, or None on other platforms."""
    if sys.platform != "darwin":
        return None
    try:
        from msal_extensions.osx import KeychainError
    except Exception:
        return None
    return KeychainError


def cache_error_forms() -> list[ErrorForm]:
    """
    Give each error form of rulings M1 and N9, raw and wrapped.

    The KeychainError forms are in the list on macOS only: the class loads
    macOS libraries at import. To build the error object does not use the
    Keychain.
    """
    from msal_extensions.persistence import (
        PersistenceDecryptionError,
        PersistenceEncryptionError,
        PersistenceError,
        PersistenceNotFound,
    )

    raw: list[tuple[str, Any, str | None]] = [
        ("ValueError", cache_value_error, None),
        ("NotImplementedError", cache_not_implemented_error, None),
        (
            "PersistenceError",
            lambda: PersistenceError(message="judge reason: the token store did not open"),
            "judge reason: the token store did not open",
        ),
        (
            "PersistenceNotFound",
            lambda: PersistenceNotFound(message="judge reason: the token store is missing"),
            "judge reason: the token store is missing",
        ),
        (
            "PersistenceEncryptionError",
            lambda: PersistenceEncryptionError(message="judge reason: the token store cannot encrypt"),
            "judge reason: the token store cannot encrypt",
        ),
        (
            "PersistenceDecryptionError",
            lambda: PersistenceDecryptionError(message="judge reason: the token store cannot decrypt"),
            "judge reason: the token store cannot decrypt",
        ),
    ]
    keychain_error = _keychain_error_class()
    if keychain_error is not None:
        # str() of a KeychainError is empty. Its reason text is the
        # attribute "message", which starts with the exit status.
        raw.append(("KeychainError", lambda: keychain_error(KEYCHAIN_STATUS), str(KEYCHAIN_STATUS)))

    forms: list[ErrorForm] = []
    for name, make, reason in raw:
        forms.append(ErrorForm(name, make, reason))
        forms.append(ErrorForm(f"wrapped_{name}", (lambda make=make: wrap_as_library(make())), reason))
    return forms


def store_test_error_forms() -> list[ErrorForm]:
    """
    Give the errors that the fake of arri.signin._test_token_store raises
    (ruling P4, second form).

    The store test uses the token cache directly. It does not go through
    the token functions of azure-identity, so its errors are not wrapped in
    ClientAuthenticationError. Thus the list has the raw forms only.
    """
    return [form for form in cache_error_forms() if not form.name.startswith("wrapped_")]


def storage_reason(form: ErrorForm) -> str:
    """Give the reason text that the user must see for one error form."""
    if form.reason is not None:
        return form.reason
    if form.name.endswith("ValueError"):
        return CACHE_ERROR_TEXT
    return CACHE_NOT_IMPLEMENTED_TEXT


def bad_tenant_error() -> Exception:
    """Give a wrapped ValueError that is not about encryption (ruling M1)."""
    return wrap_as_library(ValueError(BAD_TENANT_TEXT))


# ---------------------------------------------------------------------------
# Fake identity
# ---------------------------------------------------------------------------


class FakeIdentity:
    """
    The fake of InteractiveBrowserCredential and of the token cache "arri".

    credential_class: put this class where the code expects
      azure.identity.InteractiveBrowserCredential.
    instances: each object that the code built, in order.
    events: a list of (kind, instance index, detail). The kinds are "init",
      "authenticate", "browser", "get_token", "remove" and "store_test".
    cache: the home account ids in the fake persistent cache.
    browser_opens: how many times a real credential would open the browser.

    Switches:
    auth_error: an exception. The browser sign-in raises it.
    cache_error: a function that makes an exception. An object that was
      built with cache_persistence_options raises it from authenticate(),
      get_token() and get_token_info(), before the browser opens. That is
      where the real class loads the persistent cache. An object without
      cache_persistence_options uses a cache in memory and operates.
    revoked: True makes each silent token request raise
      AuthenticationRequiredError until the next browser sign-in.
    revoked_scopes, revoked_claims: when set, that error has these scopes
      and these claims (ruling N5). If not, it has the scopes of the request
      and no claims.
    auth_store_error: a function that makes an exception. As cache_error,
      but only authenticate() raises it (before the browser opens).
    token_store_error: a function that makes an exception. As cache_error,
      but only the token requests raise it.
    save_error: a function that makes an exception. authenticate() of an
      object with cache_persistence_options raises it after the browser
      sign-in worked. That is the token store that refuses the save. The
      account can be in the fake cache then.
    stay_revoked: True keeps "revoked" after a browser sign-in. Azure then
      does not accept the new sign-in.
    remove_error: an exception. remove_account() raises it.
    remove_result: when not None, remove_account() returns this value.
    store_error: a function that makes an exception. check_store() raises
      it. That is a token store that does not operate (ruling P4).
    store_calls: the arguments of each check_store() call: (args, kwargs).
    auth_details: one dict for each authenticate() call: index, scopes,
      claims, and the tenant_id of the object.

    The model of the real class (azure-identity 1.27.1):
    - A silent token request works only when the object has a record and
      the account is in its cache. For a persistent object, the cache is the
      shared cache "arri". For an object in memory, it is its own sign-in.
    - With disable_automatic_authentication=True, a token request that
      needs the user raises AuthenticationRequiredError. Without it, the
      browser opens.
    """

    def __init__(self) -> None:
        self.instances: list[Any] = []
        self.events: list[tuple[str, int, Any]] = []
        self.cache: set[str] = set()
        self.browser_opens = 0
        self.auth_error: BaseException | None = None
        self.cache_error = None
        self.auth_store_error = None
        self.token_store_error = None
        self.save_error = None
        self.revoked = False
        self.stay_revoked = False
        self.revoked_scopes: tuple | None = None
        self.revoked_claims: str | None = None
        self.auth_details: list[dict] = []
        self.remove_error: Exception | None = None
        self.remove_result: bool | None = None
        self.remove_calls: list[Any] = []
        self.store_error = None
        self.store_calls: list[tuple[tuple, dict]] = []
        self.credential_class = _make_credential_class(self)

    # -- Read the records -------------------------------------------------

    def kinds(self) -> list[str]:
        return [kind for kind, _, _ in self.events]

    def authenticate_calls(self) -> list[tuple[int, Any]]:
        return [(idx, detail) for kind, idx, detail in self.events if kind == "authenticate"]

    def token_calls(self) -> list[tuple[int, Any]]:
        return [(idx, detail) for kind, idx, detail in self.events if kind == "get_token"]

    def last_token_instance(self):
        """Give the object that answered the last token request."""
        calls = self.token_calls()
        assert calls, "no fake credential got a token request"
        return self.instances[calls[-1][0]]

    def browser_instances(self) -> list[Any]:
        """Give the objects that opened the browser, in order."""
        return [self.instances[idx] for kind, idx, _ in self.events if kind == "browser"]

    def summary(self) -> str:
        return f"events={self.events} browser_opens={self.browser_opens}"

    # -- The seam for arri.signin._remove_cached_account -------------------

    def remove_account(self, record: Any = None, *args: Any, **kwargs: Any) -> bool:
        """
        Remove each account from the fake cache (ruling M2: the cache
        belongs to ARRI only, and the record can be None).

        The tests put this function in place of
        arri.signin._remove_cached_account.
        """
        self.remove_calls.append(record)
        self.events.append(("remove", -1, getattr(record, "username", None)))
        if self.remove_error is not None:
            raise self.remove_error
        found = bool(self.cache)
        self.cache.clear()
        if self.remove_result is not None:
            return self.remove_result
        return found


    # -- The seam for arri.signin._test_token_store ------------------------

    def check_store(self, *args: Any, **kwargs: Any) -> None:
        """
        The fake test of the encrypted token store (ruling P4, second
        form). It opens no token store.

        The tests put this function in place of
        arri.signin._test_token_store.
        """
        self.store_calls.append((args, dict(kwargs)))
        self.events.append(("store_test", -1, None))
        if self.store_error is not None:
            raise self.store_error()
        return None


def _make_credential_class(ctl: FakeIdentity):
    from azure.core.credentials import AccessToken
    from azure.identity import AuthenticationRecord, AuthenticationRequiredError

    try:
        from azure.core.credentials import AccessTokenInfo
    except ImportError:  # An old azure-core has no AccessTokenInfo.
        AccessTokenInfo = None

    class InteractiveBrowserCredential:
        """The judge fake. The name is the name of the real class."""

        _judge_fake = True

        def __init__(self, **kwargs: Any) -> None:
            # The real class accepts keyword arguments only.
            self.kwargs = dict(kwargs)
            self.index = len(ctl.instances)
            self.record = kwargs.get("authentication_record")
            if self.record is not None and not isinstance(self.record, AuthenticationRecord):
                raise TypeError(
                    "judge fake: authentication_record must be an "
                    f"azure.identity.AuthenticationRecord, not {type(self.record).__name__}"
                )
            self._signed_in_here = False
            self.closed = False
            ctl.instances.append(self)
            ctl.events.append(("init", self.index, sorted(kwargs)))

        # -- Facts about this object ---------------------------------------

        @property
        def persistent(self) -> bool:
            return self.kwargs.get("cache_persistence_options") is not None

        @property
        def no_auto(self) -> bool:
            return bool(self.kwargs.get("disable_automatic_authentication", False))

        # -- The fake sign-in ----------------------------------------------

        def _load_cache(self, where: str) -> None:
            if not self.persistent:
                return
            only_here = ctl.auth_store_error if where == "authenticate" else ctl.token_store_error
            for make in (ctl.cache_error, only_here):
                if make is not None:
                    raise make()

        def _browser(self) -> None:
            if ctl.auth_error is not None:
                raise ctl.auth_error
            ctl.browser_opens += 1
            ctl.events.append(("browser", self.index, None))
            tenant = self.kwargs.get("tenant_id") or TENANT_ID
            self.record = AuthenticationRecord(
                tenant_id=tenant,
                client_id=self.kwargs.get("client_id") or CLIENT_ID,
                authority=AUTHORITY,
                home_account_id=f"{OBJECT_ID}.{tenant}",
                username=USERNAME,
            )
            self._signed_in_here = True
            if self.persistent:
                ctl.cache.add(self.record.home_account_id)
            if not ctl.stay_revoked:
                ctl.revoked = False

        def authenticate(self, *, scopes=None, claims=None, **kwargs: Any):
            ctl.events.append(("authenticate", self.index, None if scopes is None else list(scopes)))
            ctl.auth_details.append(
                {
                    "index": self.index,
                    "scopes": None if scopes is None else list(scopes),
                    "claims": claims,
                    "tenant_id": self.kwargs.get("tenant_id"),
                }
            )
            self._load_cache("authenticate")
            self._browser()
            if ctl.save_error is not None and self.persistent:
                raise ctl.save_error()
            return self.record

        def _silent_ok(self) -> bool:
            if self.record is None or ctl.revoked:
                return False
            if self.persistent:
                return self.record.home_account_id in ctl.cache
            return self._signed_in_here

        def _token(self, scopes: tuple) -> None:
            ctl.events.append(("get_token", self.index, list(scopes)))
            if not scopes:
                raise ValueError("judge fake: get_token needs a scope")
            self._load_cache("token")
            if self._silent_ok():
                return
            if self.no_auto:
                if ctl.revoked:
                    raise AuthenticationRequiredError(ctl.revoked_scopes or scopes, claims=ctl.revoked_claims)
                raise AuthenticationRequiredError(scopes)
            self._browser()

        def get_token(self, *scopes: str, claims=None, tenant_id=None, enable_cae=False, **kwargs: Any):
            self._token(scopes)
            return AccessToken(FAKE_TOKEN, int(time.time()) + 3600)

        def get_token_info(self, *scopes: str, options=None):
            self._token(scopes)
            if AccessTokenInfo is None:
                return AccessToken(FAKE_TOKEN, int(time.time()) + 3600)
            return AccessTokenInfo(FAKE_TOKEN, int(time.time()) + 3600)

        def close(self) -> None:
            self.closed = True

        def __enter__(self):
            return self

        def __exit__(self, *exc: Any) -> None:
            self.close()

    return InteractiveBrowserCredential


# ---------------------------------------------------------------------------
# Fake token caches in memory (ruling M2)
# ---------------------------------------------------------------------------


def _b64(data: dict) -> str:
    import base64

    return base64.urlsafe_b64encode(json.dumps(data).encode("utf-8")).decode("ascii").rstrip("=")


class FakeCaches:
    """
    Two msal token caches in memory: the variants "arri.nocae" and
    "arri.cae" of the persistent cache.

    load() goes in place of
    azure.identity._persistent_cache._load_persistent_cache. It records
    each call in self.loads as (cache name, allow_unencrypted_storage,
    is_cae).
    """

    def __init__(self) -> None:
        import msal

        self.caches = {False: msal.SerializableTokenCache(), True: msal.SerializableTokenCache()}
        self.loads: list[tuple[Any, Any, bool]] = []

    def load(self, options: Any = None, is_cae: bool = False, *args: Any, **kwargs: Any):
        self.loads.append(
            (getattr(options, "name", None), getattr(options, "allow_unencrypted_storage", None), bool(is_cae))
        )
        return self.caches[bool(is_cae)]

    def add_account(self, is_cae: bool, object_id: str = OBJECT_ID, tenant_id: str = TENANT_ID,
                    username: str = USERNAME) -> str:
        """
        Put one account into a variant, as a sign-in does: an access token,
        a refresh token, an ID token and an account entry. The token texts
        are not real tokens. Return the home account id.
        """
        id_token = ".".join(
            [
                _b64({"alg": "none"}),
                _b64({"oid": object_id, "tid": tenant_id, "preferred_username": username, "sub": "judge"}),
                "judge-signature",
            ]
        )
        self.caches[bool(is_cae)].add(
            {
                "client_id": CLIENT_ID,
                "scope": [ARM_SCOPE],
                "token_endpoint": f"https://{AUTHORITY}/{tenant_id}/oauth2/v2.0/token",
                "environment": AUTHORITY,
                "response": {
                    "access_token": "judge-fake-at-not-real",
                    "refresh_token": "judge-fake-rt-not-real",
                    "id_token": id_token,
                    "expires_in": 3600,
                    "token_type": "Bearer",
                    "client_info": _b64({"uid": object_id, "utid": tenant_id}),
                },
            }
        )
        return f"{object_id}.{tenant_id}"

    def entries(self) -> dict[str, int]:
        """Count the token and account entries of each variant."""
        import msal

        kinds = msal.TokenCache.CredentialType
        counts: dict[str, int] = {}
        for is_cae, cache in self.caches.items():
            for label, kind in (
                ("access_token", kinds.ACCESS_TOKEN),
                ("refresh_token", kinds.REFRESH_TOKEN),
                ("id_token", kinds.ID_TOKEN),
                ("account", kinds.ACCOUNT),
            ):
                counts[f"{'cae' if is_cae else 'nocae'}.{label}"] = len(list(cache.search(kind)))
        return counts

    def left(self) -> dict[str, int]:
        """Give the entry kinds that are not empty."""
        return {name: count for name, count in self.entries().items() if count}


# ---------------------------------------------------------------------------
# Fake Azure clients (the demo tenant behind the real client classes)
# ---------------------------------------------------------------------------


class _TokenFirst:
    """Ask the credential for a token before each call, as a real client does."""

    def __init__(self, target: Any, credential: Any, calls: list[str], name: str):
        self._target = target
        self._credential = credential
        self._calls = calls
        self._name = name

    def __getattr__(self, attr: str):
        value = getattr(self._target, attr)
        if not callable(value):
            return value

        def call(*args: Any, **kwargs: Any):
            self._calls.append(f"{self._name}.{attr}")
            self._credential.get_token(ARM_SCOPE)
            return value(*args, **kwargs)

        return call


class _FakeSubscriptions:
    def __init__(self, credential: Any, calls: list[str]):
        self._credential = credential
        self._calls = calls

    def list(self, **kwargs: Any):
        # The real pager asks for a token when the caller reads the first
        # item. A generator does the same.
        from arri import demo

        self._calls.append("subscriptions.list")
        self._credential.get_token(ARM_SCOPE)
        for sub in demo.enumerate_subscriptions():
            yield SimpleNamespace(
                subscription_id=sub["id"],
                display_name=sub["name"],
                state=sub.get("state", "Enabled"),
            )


def install_fake_azure(mp, calls: list[str]) -> None:
    """
    Make the real Azure client classes read the demo tenant.

    The function changes the classes themselves. Thus it works for each
    import style of the code under test. No client makes a network call.
    """
    from azure.mgmt.authorization import AuthorizationManagementClient
    from azure.mgmt.subscription import SubscriptionClient

    from arri import demo

    def sub_init(obj, credential=None, *args: Any, **kwargs: Any) -> None:
        obj.subscriptions = _FakeSubscriptions(credential, calls)

    def authz_init(obj, credential=None, subscription_id: str = "", *args: Any, **kwargs: Any) -> None:
        inner = demo.DemoAuthorizationClient(credential, subscription_id)
        obj._judge_rd = _TokenFirst(inner.role_definitions, credential, calls, "role_definitions")
        obj._judge_ra = _TokenFirst(inner.role_assignments, credential, calls, "role_assignments")

    for cls, init in ((SubscriptionClient, sub_init), (AuthorizationManagementClient, authz_init)):
        mp.setattr(cls, "__init__", init)
        mp.setattr(cls, "close", lambda obj: None, raising=False)
        mp.setattr(cls, "__enter__", lambda obj: obj, raising=False)
        mp.setattr(cls, "__exit__", lambda obj, *exc: None, raising=False)
    mp.setattr(AuthorizationManagementClient, "role_definitions", property(lambda obj: obj._judge_rd))
    mp.setattr(AuthorizationManagementClient, "role_assignments", property(lambda obj: obj._judge_ra))


# ---------------------------------------------------------------------------
# The safe environment for one in-process test
# ---------------------------------------------------------------------------

# A program with one of these names must not start in a sign-in test.
_FORBIDDEN_PROGRAMS = {"az", "az.cmd", "security", "open", "xdg-open", "secret-tool", "osascript", "start"}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class Env:
    """
    Make one in-process stage 3b test safe.

    - Remove the Azure, LLM, ARRI, MSI, IDENTITY and proxy variables.
    - Set HOME to <tmp>/home, ARRI_STATE_DIR to <tmp>/state (the folder does
      not exist yet), ARRI_REPORTS_DIR to <tmp>/reports. Go to <tmp>/cwd.
    - Set ARRI_LLM_CONFIG to a file with no base_url (no model).
    - Install the stage 2 guard. Each real azure.identity credential class
      then raises when code builds one, and the guard records it. The
      network is blocked, except loopback.
    - Put the fake class in place of InteractiveBrowserCredential, in
      azure.identity and in arri.signin.
    - Make the real token cache (msal-extensions, the Keychain), the browser
      and the Keychain tools raise. Each attempt goes into self.forbidden.
    - Put FakeIdentity.remove_account in place of
      arri.signin._remove_cached_account, when that name exists.
    - Put FakeIdentity.check_store in place of
      arri.signin._test_token_store, also when that name does not exist yet.
    - With fake_azure=True, the Azure client classes read the demo tenant.
      Without it, an AuthorizationManagementClient raises.
    check() fails when the code did one of the forbidden things.
    """

    def __init__(self, monkeypatch, tmp_path: Path, demo: bool = False, fake_azure: bool = False):
        self.mp = monkeypatch
        self.tmp = Path(tmp_path)
        self.demo = demo
        self.fake_azure = fake_azure
        self.home = self.tmp / "home"
        self.state_dir = self.tmp / "state"
        self.reports = self.tmp / "reports"
        self.cwd = self.tmp / "cwd"
        self.log = self.tmp / "guard.log"
        self.identity = FakeIdentity()
        self.forbidden: list[str] = []
        self.http_hosts: list[str] = []
        self.azure_calls: list[str] = []
        self.authz_built: list[str] = []
        self.model = None
        self.seam_installed = False
        self.real_remove = None
        self.store_seam_installed = False
        self.real_store_test = None
        self._guard = None
        self._repo_before: set[str] = set()

    # -- Paths -------------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.state_dir / STATE_FILE_NAME

    # -- Start and stop ----------------------------------------------------

    def start(self) -> "Env":
        for key in list(os.environ):
            if key.startswith(("AZURE_", "LLM_", "ARRI_", "MSI_", "IDENTITY_")) or "proxy" in key.lower():
                self.mp.delenv(key, raising=False)
        self.mp.setenv("NO_PROXY", "*")
        self.mp.setenv("no_proxy", "*")
        self.home.mkdir(parents=True, exist_ok=True)
        self.cwd.mkdir(parents=True, exist_ok=True)
        self.mp.setenv("HOME", str(self.home))
        self.mp.setenv("USERPROFILE", str(self.home))
        self.mp.setenv(STATE_DIR_ENV, str(self.state_dir))
        self.mp.setenv("ARRI_REPORTS_DIR", str(self.reports))
        if self.demo:
            self.mp.setenv("ARRI_DEMO", "1")
        self.mp.chdir(self.cwd)
        self.use_no_model()

        self._repo_before = js._repo_files()
        self._guard = js.load_guard()
        self._guard.install(str(self.log), audit=False, allow_loopback=True)

        self._install_fake_identity()
        self._block_real_cache()
        self._block_browser_and_tools()
        self._block_http()
        if self.fake_azure:
            install_fake_azure(self.mp, self.azure_calls)
        else:
            from azure.mgmt.authorization import AuthorizationManagementClient

            built = self.authz_built

            def no_authz(obj, *args: Any, **kwargs: Any) -> None:
                built.append(type(obj).__name__)
                raise RuntimeError("judge: AuthorizationManagementClient was built")

            self.mp.setattr(AuthorizationManagementClient, "__init__", no_authz)
        return self

    def stop(self) -> None:
        if self._guard is not None:
            self._guard.uninstall()
            self._guard = None

    # -- Model configuration -----------------------------------------------

    def use_no_model(self) -> None:
        path = self.tmp / "llm_none.json"
        path.write_text(json.dumps(js.NO_MODEL_CONFIG), encoding="utf-8")
        self.mp.setenv("ARRI_LLM_CONFIG", str(path))

    def use_model(self, model, pricing: bool = False) -> None:
        self.model = model
        path = self.tmp / "llm_fake.json"
        path.write_text(json.dumps(model.llm_config(pricing=pricing)), encoding="utf-8")
        self.mp.setenv("ARRI_LLM_CONFIG", str(path))

    # -- The patches -------------------------------------------------------

    def _swap_class(self, module) -> None:
        """
        Put the fake class in each place of the module that holds the real
        class, or the fake class of an earlier test.
        """
        from azure.identity._credentials.browser import InteractiveBrowserCredential as real

        fake = self.identity.credential_class
        for name, value in list(vars(module).items()):
            if not isinstance(value, type) or value is fake:
                continue
            if value is real or getattr(value, "_judge_fake", False):
                self.mp.setattr(module, name, fake)

    def _prepare_signin(self, module) -> None:
        self._swap_class(module)
        if not self.seam_installed and hasattr(module, "_remove_cached_account"):
            current = module._remove_cached_account
            if not isinstance(getattr(current, "__self__", None), FakeIdentity):
                self.real_remove = current
            self.mp.setattr(module, "_remove_cached_account", self.identity.remove_account)
            self.seam_installed = True
        if not self.store_seam_installed:
            # The real store test opens the real token store. Thus the fake
            # goes in for each test. raising=False: the name can be absent
            # in a package that does not have the function yet.
            current = getattr(module, "_test_token_store", None)
            if current is not None and not isinstance(getattr(current, "__self__", None), FakeIdentity):
                self.real_store_test = current
            self.mp.setattr(module, "_test_token_store", self.identity.check_store, raising=False)
            self.store_seam_installed = True

    def use_real_removal(self) -> "FakeCaches":
        """
        Put the real arri.signin._remove_cached_account back, with two token
        caches in memory behind the loader of azure-identity (ruling M2).

        The real loader would open the Keychain. The function replaces it in
        azure.identity._persistent_cache, and in each module of arri that
        holds the real function as a global name. Return the fake caches.
        """
        import azure.identity._persistent_cache as persistent

        module = self.signin
        self.require_seam()
        assert self.real_remove is not None, "the judge could not find the real _remove_cached_account"
        caches = FakeCaches()
        real_load = persistent._load_persistent_cache
        self.mp.setattr(persistent, "_load_persistent_cache", caches.load)
        for name, value in list(vars(module).items()):
            if value is real_load:
                self.mp.setattr(module, name, caches.load)
        self.mp.setattr(module, "_remove_cached_account", self.real_remove)
        return caches

    def require_store_test(self) -> None:
        """Fail when arri.signin has no _test_token_store function."""
        self.signin
        assert callable(self.real_store_test), (
            "arri.signin has no module-level function _test_token_store() (ruling P4, second form). "
            "The judge tests replace that function, so that no sign-in opens a real token store."
        )

    def use_real_store_test(self) -> "FakeCaches":
        """
        Put the real arri.signin._test_token_store back, with two token
        caches in memory behind the loader of azure-identity.

        The real loader would open the Keychain. The function replaces it in
        azure.identity._persistent_cache, and in each module of arri that
        holds the real function as a global name. Return the fake caches. A
        test can put other caches behind the loader after this call.
        """
        import azure.identity._persistent_cache as persistent

        module = self.signin
        self.require_store_test()
        caches = FakeCaches()
        real_load = persistent._load_persistent_cache
        self.mp.setattr(persistent, "_load_persistent_cache", caches.load)
        for name, value in list(vars(module).items()):
            if value is real_load:
                self.mp.setattr(module, name, caches.load)
        self.mp.setattr(module, "_test_token_store", self.real_store_test)
        return caches

    def _install_fake_identity(self) -> None:
        import azure.identity as identity

        # The guard is installed. Thus the real class raises when code
        # builds it, and the guard records a "credential" event.
        self.mp.setattr(identity, "InteractiveBrowserCredential", self.identity.credential_class)
        try:
            signin = importlib.import_module("arri.signin")
        except ImportError:
            return
        self._prepare_signin(signin)

    def _forbid(self, label: str):
        forbidden = self.forbidden

        def blocked(*args: Any, **kwargs: Any):
            forbidden.append(label)
            raise RuntimeError(f"judge: {label} is not permitted in a test")

        return blocked

    def _block_real_cache(self) -> None:
        import msal
        import msal_extensions
        import msal_extensions.persistence as persistence

        for name in (
            "FilePersistence",
            "FilePersistenceWithDataProtection",
            "KeychainPersistence",
            "LibsecretPersistence",
        ):
            cls = getattr(persistence, name, None)
            if cls is None:
                continue
            for method in ("__init__", "save", "load"):
                self.mp.setattr(cls, method, self._forbid(f"msal_extensions {name}.{method}"))
        self.mp.setattr(
            msal_extensions.PersistedTokenCache, "__init__", self._forbid("msal_extensions PersistedTokenCache")
        )
        try:
            from msal_extensions import osx

            for method in ("get_generic_password", "set_generic_password"):
                self.mp.setattr(osx.Keychain, method, self._forbid(f"Keychain.{method}"))
        except Exception:
            pass  # The Keychain module loads on macOS only.
        for name in ("PublicClientApplication", "ConfidentialClientApplication"):
            self.mp.setattr(getattr(msal, name), "__init__", self._forbid(f"msal {name}"))

    def _block_browser_and_tools(self) -> None:
        import webbrowser

        for name in ("open", "open_new", "open_new_tab"):
            self.mp.setattr(webbrowser, name, self._forbid(f"webbrowser.{name}"))

        forbidden = self.forbidden
        real_init = subprocess.Popen.__init__

        def popen_init(obj, *rest: Any, **kwargs: Any):
            args = rest[0] if rest else kwargs.get("args", "")
            first = args if isinstance(args, (str, bytes, os.PathLike)) else (list(args) or [""])[0]
            words = os.fsdecode(first).split() if first else []
            program = os.path.basename(words[0]) if words else ""
            if program in _FORBIDDEN_PROGRAMS:
                forbidden.append(f"subprocess {program}")
                raise RuntimeError(f"judge: the program {program} is not permitted in a test")
            return real_init(obj, *rest, **kwargs)

        self.mp.setattr(subprocess.Popen, "__init__", popen_init)

    def _block_http(self) -> None:
        hosts = self.http_hosts
        real_urlopen = urllib.request.urlopen

        def urlopen(url, *args: Any, **kwargs: Any):
            target = getattr(url, "full_url", url)
            host = urllib.parse.urlparse(str(target)).hostname or ""
            if host in _LOOPBACK_HOSTS:
                return real_urlopen(url, *args, **kwargs)
            hosts.append(host)
            raise urllib.error.URLError("judge: the network is blocked")

        self.mp.setattr(urllib.request, "urlopen", urlopen)

        # CR-17 J32: an opener of build_opener() (for example the J20 opener
        # with no redirect) does not use urlopen. Block the same hosts in
        # OpenerDirector.open. A loopback request continues.
        real_open = urllib.request.OpenerDirector.open

        def opener_open(opener, fullurl, *args: Any, **kwargs: Any):
            target = getattr(fullurl, "full_url", fullurl)
            host = urllib.parse.urlparse(str(target)).hostname or ""
            if host in _LOOPBACK_HOSTS:
                return real_open(opener, fullurl, *args, **kwargs)
            hosts.append(host)
            raise urllib.error.URLError("judge: the network is blocked")

        self.mp.setattr(urllib.request.OpenerDirector, "open", opener_open)

    # -- Modules under test ------------------------------------------------

    @property
    def signin(self):
        """Give arri.signin, with the fake class in it."""
        try:
            module = importlib.import_module("arri.signin")
        except ImportError as exc:
            pytest.fail(f"the module arri.signin is missing (contract S1): {exc}")
        self._prepare_signin(module)
        return module

    def require_seam(self) -> None:
        """Fail when arri.signin has no _remove_cached_account function."""
        self.signin
        assert self.seam_installed, (
            "arri.signin has no module-level function _remove_cached_account(record) -> bool. "
            "The judge tests replace that function, so that logout never touches a real token cache."
        )

    # -- State file helpers --------------------------------------------------

    def sign_in(self, tenant_id: str | None = None) -> dict:
        """Do login() with the fake. Return the state file content."""
        self.require_seam()
        if tenant_id is None:
            self.signin.login()
        else:
            self.signin.login(tenant_id)
        assert self.state_file.is_file(), f"login() wrote no state file {self.state_file}"
        return self.read_state()

    def read_state(self) -> dict:
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def set_signed_in_at(self, when: datetime) -> str:
        """
        Write a new signed_in_at into the state file. Return the text.

        The text keeps the style of the old value: "Z" or "+00:00", and
        seconds or microseconds.
        """
        state = self.read_state()
        old = state["signed_in_at"]
        when = when.astimezone(timezone.utc)
        text = when.isoformat(timespec="microseconds" if "." in old else "seconds")
        if old.endswith("Z"):
            text = text.replace("+00:00", "Z")
        state["signed_in_at"] = text
        self.state_file.write_text(json.dumps(state), encoding="utf-8")
        return text

    def age_sign_in(self, age: timedelta) -> str:
        """Make the sign-in as old as age. A negative age is in the future."""
        return self.set_signed_in_at(datetime.now(timezone.utc) - age)

    # -- The final check -----------------------------------------------------

    def events(self) -> list[dict]:
        return js.load_guard().read_log(str(self.log))

    def check(self) -> None:
        port = self.model.port if self.model else None
        bad = js.bad_network_events(self.events(), port)
        if port is None:
            bad += [e for e in self.events() if e["kind"] == "loopback"]
        assert not bad, f"blocked network use, a real credential, or a bad loopback: {bad[:5]}"
        assert not self.forbidden, f"the code tried a forbidden thing: {self.forbidden[:5]}"
        allowed_hosts = {"graph.microsoft.com"} if self.fake_azure else set()
        other = sorted(set(self.http_hosts) - allowed_hosts)
        assert not other, f"the code tried an HTTP request to: {other}"
        assert not self.authz_built, f"code built an AuthorizationManagementClient: {self.authz_built}"

        from azure.identity import TokenCachePersistenceOptions

        for obj in self.identity.instances:
            options = obj.kwargs.get("cache_persistence_options")
            if options is None:
                continue
            assert isinstance(options, TokenCachePersistenceOptions), (
                f"cache_persistence_options is a {type(options).__name__}"
            )
            assert options.name == CACHE_NAME, f"the cache name is {options.name!r}, not {CACHE_NAME!r}"
            assert options.allow_unencrypted_storage is False, "a credential allows unencrypted token storage"

        assert not (self.home / ".IdentityService").exists(), "the code made a real token cache file in HOME"
        if self.state_file.is_file():
            text = self.state_file.read_text(encoding="utf-8", errors="replace")
            assert FAKE_TOKEN not in text, "the state file holds a token"
        new = sorted(js._repo_files() - self._repo_before)
        assert not new, f"the test wrote into the repository: {new[:10]}"
        left = sorted(str(p.relative_to(self.cwd)) for p in self.cwd.rglob("*"))
        assert not left, f"the code wrote into the working directory: {left[:10]}"


def env_fixture(request, monkeypatch, tmp_path, demo: bool = False, fake_azure: bool = False):
    """
    The body of a pytest fixture that gives a started Env.

    The final check runs only when the test body passed. Thus one bad test
    gives one failure, not a failure and an error.
    """
    failed_before = request.session.testsfailed
    env = Env(monkeypatch, tmp_path, demo=demo, fake_azure=fake_azure).start()
    try:
        yield env
    finally:
        env.stop()
    if request.session.testsfailed == failed_before:
        env.check()


def parse_utc(text: Any) -> datetime:
    """Read an ISO 8601 text that names UTC. Fail when it does not."""
    assert isinstance(text, str) and text, f"not an ISO 8601 text: {text!r}"
    assert text.endswith("Z") or text.endswith("+00:00"), f"the time {text!r} does not name UTC (Z or +00:00)"
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    assert value.utcoffset() == timedelta(0), text
    return value


def file_mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


# ---------------------------------------------------------------------------
# The CLI in this process
# ---------------------------------------------------------------------------


class CliRun:
    """The result of one run of arri.main.main() in this process."""

    def __init__(self, code, out: str, err: str, exc: BaseException | None):
        self.code = code
        self.out = out
        self.err = err
        self.exc = exc

    @property
    def text(self) -> str:
        return self.out + "\n" + self.err

    def detail(self) -> str:
        return (
            f"exit code={self.code!r} exception={self.exc!r}\n--- stdout (tail) ---\n{self.out[-3000:]}"
            f"\n--- stderr (tail) ---\n{self.err[-2000:]}"
        )

    def lines_with(self, needle: str) -> list[str]:
        return [line for line in self.out.splitlines() if needle in line]


def run_cli(env: Env, capsys, argv: list[str], stdin: str = "", module: str | None = None) -> CliRun:
    """
    Run arri.main.main() with the arguments and a scripted stdin.

    With module set, run that module as `python -m <module>` does, in this
    process (runpy), so that the fakes of Env stay in place.

    The exit code is 0 when main() returns. An exception that is not
    SystemExit goes into CliRun.exc: the real command would show a
    traceback then. A SystemExit with a text is exit code 1, and the text
    goes to stderr, as the interpreter does it.
    """
    import runpy
    import warnings

    main_module = importlib.import_module("arri.main")
    env.mp.setattr(sys, "argv", [module or "arri", *argv])
    env.mp.setattr(sys, "stdin", io.StringIO(stdin))
    capsys.readouterr()
    code: Any = 0
    exc: BaseException | None = None
    extra_err = ""
    # A command must not change ARRI_DEMO for the tests that come later.
    demo_before = os.environ.get("ARRI_DEMO")
    try:
        if module is None:
            main_module.main()
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", RuntimeWarning)
                runpy.run_module(module, run_name="__main__", alter_sys=True)
    except SystemExit as stop:
        code = stop.code
        if code is None:
            code = 0
        elif not isinstance(code, int):
            extra_err = f"{code}\n"
            code = 1
    except BaseException as error:  # noqa: BLE001  (the test reports it)
        code = None
        exc = error
    finally:
        if demo_before is None:
            os.environ.pop("ARRI_DEMO", None)
        else:
            os.environ["ARRI_DEMO"] = demo_before
    out, err = capsys.readouterr()
    return CliRun(code, out, err + extra_err, exc)


# Answers for a scan with no model: subscriptions 0 (all), PDF N. The last
# N was for the remediation question (removed in CR-18).
SCAN_INPUT = "0\nN\nN\n"


# ---------------------------------------------------------------------------
# Fake model with "usage"
# ---------------------------------------------------------------------------

DEFAULT_USAGE = {"prompt_tokens": 1234, "completion_tokens": 321, "total_tokens": 1555}


class UsageModel:
    """
    A fake OpenAI-compatible model server on 127.0.0.1.

    usage: the "usage" object of each reply. None means that the reply has
      no "usage" key.
    fail_ids: principal ids that get HTTP 500.
    reply_fn: an optional function. It gets the payload and gives the JSON
      object that the model sends. The default is the stage 3a model_reply().
    Each request goes into self.requests with the keys path,
    has_authorization, body and payload. The server never keeps the value
    of an Authorization header.
    """

    def __init__(self, usage: dict | None = DEFAULT_USAGE, fail_ids=(), reply_fn=None):
        self.usage = usage
        self.fail_ids = set(fail_ids)
        self.reply_fn = reply_fn or js.model_reply
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def llm_config(self, pricing: bool = False) -> dict:
        cfg = {
            "base_url": self.base_url,
            "model": js.FAKE_MODEL_NAME,
            "max_tokens": 777,
            "temperature": 0.0,
            "timeout_seconds": 30,
        }
        if pricing:
            cfg["pricing"] = {js.FAKE_MODEL_NAME: {"input_per_mtok": 1.5, "output_per_mtok": 4.0}}
        return cfg

    def __enter__(self) -> "UsageModel":
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # Keep the test output clean.
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                    user = [m for m in body["messages"] if m["role"] == "user"][-1]
                    payload = json.loads(user["content"])
                except Exception:
                    body, payload = None, None
                with owner._lock:
                    owner.requests.append(
                        {
                            "path": self.path,
                            "has_authorization": "authorization" in {k.lower() for k in self.headers},
                            "body": body,
                            "payload": payload,
                        }
                    )
                if self.path != "/v1/chat/completions" or not isinstance(payload, dict):
                    self._send(404, {"error": {"message": "judge fake: bad request"}})
                    return
                if payload.get("principal_id") in owner.fail_ids:
                    self._send(500, {"error": {"message": "judge fake failure"}})
                    return
                reply = {
                    "id": "judge",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": json.dumps(owner.reply_fn(payload))},
                            "finish_reason": "stop",
                        }
                    ],
                }
                if owner.usage is not None:
                    reply["usage"] = owner.usage
                self._send(200, reply)

            def _send(self, status: int, data) -> None:
                out = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()

    def ids(self) -> list[str]:
        with self._lock:
            return [r["payload"]["principal_id"] for r in self.requests if r["payload"]]


# ---------------------------------------------------------------------------
# A module in a guarded subprocess
# ---------------------------------------------------------------------------


class ModuleRun:
    """The result of one guarded `python -m <module>` run."""

    def __init__(self, returncode, stdout, stderr, events, base: Path, tmp):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.events = events
        self.base = base
        self.workdir = base / "work"
        self.home = base / "home"
        self.state_dir = base / "state"
        self.reports_dir = base / "reports"
        self.out_dir = base / "out"
        self._tmp = tmp  # Keep the folder while the object lives.

    @property
    def text(self) -> str:
        return self.stdout + "\n" + self.stderr

    def detail(self) -> str:
        return (
            f"rc={self.returncode}\n--- stdout (tail) ---\n{self.stdout[-3000:]}"
            f"\n--- stderr (tail) ---\n{self.stderr[-3000:]}"
        )


def run_module(
    module: str,
    args_fn,
    llm_config: dict | None = None,
    extra_env: dict | None = None,
    stdin: str = "",
) -> ModuleRun:
    """
    Run `python -m <module>` in a new temporary folder with the guard.

    args_fn gets the base folder and gives the argument list. Thus a test
    can name an output file in <base>/out.
    HOME, ARRI_STATE_DIR and ARRI_REPORTS_DIR are temporary folders. The
    guard lets connections go to 127.0.0.1 and ::1 only, and it makes each
    azure.identity credential class raise.
    """
    tmp = tempfile.TemporaryDirectory()
    base = Path(tmp.name)
    for name in ("work", "home", "cfg", "out"):
        (base / name).mkdir()
    log = base / "guard.log"

    env = js.clean_env()
    env.update(
        {
            "PYTHONPATH": str(js.GUARD_DIR),
            "PYTHONDONTWRITEBYTECODE": "1",
            "ARRI_TEST_GUARD": "1",
            "ARRI_TEST_GUARD_LOG": str(log),
            "ARRI_TEST_GUARD_ALLOW_LOOPBACK": "1",
            "ARRI_REPORTS_DIR": str(base / "reports"),
            STATE_DIR_ENV: str(base / "state"),
            "HOME": str(base / "home"),
            "NO_COLOR": "1",
        }
    )
    if llm_config is not None:
        cfg_path = base / "cfg" / "llm.json"
        cfg_path.write_text(json.dumps(llm_config), encoding="utf-8")
        env["ARRI_LLM_CONFIG"] = str(cfg_path)
    if extra_env:
        env.update(extra_env)

    try:
        result = subprocess.run(
            [sys.executable, "-m", module, *args_fn(base)],
            cwd=base / "work",
            env=env,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=240,
        )
    except Exception:
        tmp.cleanup()
        raise
    events = []
    if log.exists():
        events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]
    return ModuleRun(result.returncode, result.stdout, result.stderr, events, base, tmp)


# ---------------------------------------------------------------------------
# The demo CLI in a guarded subprocess
# ---------------------------------------------------------------------------


def run_demo(stdin: str, llm_config: dict | None = None, extra_env: dict | None = None):
    """
    Run `arri --demo` with the stage 3a helper, and set ARRI_STATE_DIR.

    The stage 3a helper sets HOME and ARRI_REPORTS_DIR to temporary folders.
    This function adds a temporary ARRI_STATE_DIR, so that no run can use
    the real sign-in state. The folder is run.state_dir.
    """
    state_tmp = tempfile.TemporaryDirectory()
    state_dir = Path(state_tmp.name) / "state"
    env = {STATE_DIR_ENV: str(state_dir)}
    env.update(extra_env or {})
    try:
        run = js.run_demo(stdin, llm_config=llm_config, extra_env=env)
    except Exception:
        state_tmp.cleanup()
        raise
    run.state_dir = state_dir
    run._state_tmp = state_tmp  # Keep the folder while the object lives.
    return run


_DEMO_REPORT: list[tuple[str, bytes]] = []


def demo_report_file() -> tuple[str, bytes]:
    """
    Run the CLI demo once with no model. Return the report file name and
    bytes. Later calls give the same report.
    """
    if not _DEMO_REPORT:
        run = run_demo(js.NO_MODEL_INPUT, llm_config=js.NO_MODEL_CONFIG)
        assert run.returncode == 0, run.detail()
        assert len(run.reports) == 1, f"expected one report, found {run.reports}\n" + run.detail()
        _DEMO_REPORT.append((run.reports[0].name, run.reports[0].read_bytes()))
    return _DEMO_REPORT[0]


def demo_report() -> dict:
    """Give the demo report as data."""
    return json.loads(demo_report_file()[1].decode("utf-8"))


def place_demo_report(reports_dir: Path) -> Path:
    """Copy the demo report into reports_dir. Return its path."""
    name, data = demo_report_file()
    reports_dir.mkdir(parents=True, exist_ok=True)
    target = reports_dir / name
    target.write_bytes(data)
    return target


def package_sources() -> list[Path]:
    """Give each Python source file of the arri package."""
    return sorted(p for p in PKG.rglob("*.py") if "__pycache__" not in p.parts)
