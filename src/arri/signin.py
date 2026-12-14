"""
The Azure sign-in of ARRI. This is the only module that imports azure.identity.

The user signs in with a browser (InteractiveBrowserCredential). ARRI keeps
two things after a sign-in:

- The tokens. They are in the persistent token cache of azure-identity with
  the name "arri": the macOS Keychain, Linux libsecret or Windows DPAPI.
  ARRI never stores a token itself, and it never permits unencrypted
  storage.
- The state file signin.json in the state folder (ARRI_STATE_DIR, or ~/.arri).
  It holds the authentication record (who signed in; no token) and the time
  of the sign-in.

These are the rules:

1. ARRI has no age limit for a sign-in. Each usable state file is a valid
   sign-in. Microsoft and the tenant decide how long a sign-in lasts. When
   Azure refuses the token of a saved sign-in, an interactive caller gets
   one new browser sign-in.
2. Only an interactive caller opens a browser: `arri login` and a CLI scan.
   The MCP server and the analysis API use get_credential(interactive=False).
   That call raises SignInError with the text `arri login` when no valid
   sign-in exists.
3. One command opens the browser for a sign-in one time at most. Before a
   browser opens for a sign-in that ARRI saves, ARRI tests the encrypted
   token store (_test_token_store). When the test fails, `arri login` stops
   with an error, and a scan does one browser sign-in that keeps the tokens
   in memory, for one run. No state file is written then. When the store
   passes the test and then refuses the save, the command stops with an
   error. It does not open a second browser.
4. The token cache "arri" belongs to ARRI only, and it holds one account at
   most. Each new sign-in and each sign-out removes all its tokens first.
5. This module prints nothing on stdout. The MCP server sends its data
   there. The module writes one line on stderr before each browser sign-in
   that keeps the tokens in memory. The CLI prints the other lines (see
   main.py).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, NamedTuple, NoReturn, Optional

from azure.core.exceptions import ClientAuthenticationError
from azure.identity import (
    AuthenticationRecord,
    AuthenticationRequiredError,
    InteractiveBrowserCredential,
    TokenCachePersistenceOptions,
)

# The name of the persistent token cache. Each credential uses it.
CACHE_NAME = "arri"

# The scope of Azure Resource Manager. The sign-in asks for a token for it.
ARM_SCOPE = "https://management.azure.com/.default"

# This variable gives the state folder. When it is not set, the folder is
# ~/.arri.
STATE_DIR_ENV = "ARRI_STATE_DIR"
STATE_FILE_NAME = "signin.json"

# The fields of a serialized authentication record. Each one must be a text
# that is not empty.
_RECORD_FIELDS = ("authority", "clientId", "homeAccountId", "tenantId", "username")

_LOGIN_HINT = "Run `arri login` in a terminal. Then try again."
# The hint for a sign-in in memory. `arri login` cannot save a sign-in on
# such a machine.
_AGAIN_HINT = "The sign-in of this run is in memory only. Run the command again."
_NO_ENCRYPTION = (
    "Encrypted token storage is not available on this machine. ARRI never "
    "stores a token unencrypted."
)
# The end of a message, when a cache clear after a sign-in also failed.
_MAY_REMAIN = (
    f" ARRI could also not clear the token cache '{CACHE_NAME}'. A token may "
    "remain in the cache. Run `arri logout`."
)

# The account entry that _test_token_store removes. No such entry exists.
_STORE_TEST_ACCOUNT = {
    "home_account_id": "arri-store-test",
    "environment": "arri-store-test.invalid",
    "realm": "arri-store-test",
}


class SignInError(RuntimeError):
    """The sign-in is absent, is not usable or did not work."""


class EncryptedStorageError(SignInError):
    """
    The encrypted token store is not usable, and no browser opened.

    Only the test of the token store before a saved sign-in gives this
    error (see _saved_sign_in). reason is the text of the library error. It
    tells the user the cause.
    """

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class SignInCancelled(KeyboardInterrupt):
    """
    The user pressed Ctrl-C during a sign-in: in the test of the token
    store, in the browser sign-in or in the write of the state file.

    This is a KeyboardInterrupt type. Thus no `except Exception` block
    between the sign-in and the CLI can catch it and continue the run.
    """


# ---------------------------------------------------------------------------
# The state file
# ---------------------------------------------------------------------------


class _State(NamedTuple):
    """The content of a good state file."""

    record: AuthenticationRecord
    signed_in_at: datetime


def state_dir() -> Path:
    """
    Give the state folder. Read the environment at each call.

    A "~" at the start of ARRI_STATE_DIR is the home folder. The function
    only makes a path. It does not make the folder.
    """
    value = os.environ.get(STATE_DIR_ENV, "").strip()
    if value:
        return Path(value).expanduser()
    return Path.home() / ".arri"


def _state_file() -> Path:
    return state_dir() / STATE_FILE_NAME


def _state_file_exists() -> bool:
    # os.path.exists gives False for each path that it cannot examine.
    return os.path.exists(_state_file())


def _read_state() -> Optional[_State]:
    """
    Read the state file. Return None when it is absent or not usable.

    A file that is not JSON, that lacks a key, or that has a bad record or a
    bad time is "not signed in". It is not an error. These are the rules for
    a good file:
    - "record" is the text of AuthenticationRecord.serialize(), and each of
      its five fields is a text that is not empty.
    - "signed_in_at" is an ISO 8601 text with a time zone. A time without a
      time zone has no clear meaning.
    - The time can become a UTC time. The time is information only: a
      sign-in has no age limit.
    """
    try:
        data = json.loads(_state_file().read_text(encoding="utf-8"))
        record_text = data["record"]
        when_text = data["signed_in_at"]
        if not isinstance(record_text, str) or not isinstance(when_text, str):
            return None
        fields = json.loads(record_text)
        if not isinstance(fields, dict):
            return None
        for name in _RECORD_FIELDS:
            if not isinstance(fields.get(name), str) or not fields[name].strip():
                return None
        record = AuthenticationRecord.deserialize(record_text)
        when = datetime.fromisoformat(when_text.replace("Z", "+00:00"))
        if when.tzinfo is None:
            return None
        # This call raises OverflowError when the UTC time is not in the
        # years 1 to 9999.
        when = when.astimezone(timezone.utc)
    except Exception:  # noqa: BLE001  (each bad file is "not signed in")
        return None
    return _State(record, when)


def _write_state(record: AuthenticationRecord) -> None:
    """
    Write the state file with the record and the current time.

    On POSIX, a new state folder gets the mode 0700 and the file gets the
    mode 0600. The mode of a folder that exists does not change. The record
    holds no token. A failure raises OSError.
    """
    folder = state_dir()
    if not folder.exists():
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    text = json.dumps(
        {
            "record": record.serialize(),
            "signed_in_at": datetime.now(timezone.utc).isoformat(),
        },
        indent=2,
    )
    # mkstemp makes the file with the mode 0600. os.replace then puts it in
    # place in one step. Thus a failure cannot leave half a state file.
    handle, tmp_name = tempfile.mkstemp(prefix=f".{STATE_FILE_NAME}.", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as tmp:
            tmp.write(text)
        os.replace(tmp_name, folder / STATE_FILE_NAME)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _delete_state() -> None:
    """Delete the state file. A file that is not there is not an error."""
    try:
        _state_file().unlink()
    except (FileNotFoundError, NotADirectoryError):
        pass


# ---------------------------------------------------------------------------
# The status
# ---------------------------------------------------------------------------


def status() -> dict[str, Any]:
    """
    Tell who is signed in. Read the state file only. Build no credential.

    signed_in is True exactly when the state file is usable. A sign-in has
    no age limit, so signed_in_at is information only. With no usable state
    file, signed_in is False and the other three values are None.

    The function changes nothing.
    """
    state = _read_state()
    if state is None:
        return {"signed_in": False, "username": None, "tenant_id": None, "signed_in_at": None}
    return {
        "signed_in": True,
        "username": state.record.username,
        "tenant_id": state.record.tenant_id,
        "signed_in_at": state.signed_in_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# The error of a token cache that is not usable
# ---------------------------------------------------------------------------


def _is_store_error(exc: BaseException) -> bool:
    """
    Tell if exc is a token-store error of msal-extensions.

    These errors are store errors:
    - PersistenceError and its subclasses.
    - KeychainError of msal_extensions.osx.
    - An OSError that msal-extensions raised itself. msal_extensions/osx.py
      raises a plain OSError(status) when the macOS Keychain does not open,
      for example in an SSH session. An OSError from a different place, for
      example a network error, is not a store error.
    """
    try:
        from msal_extensions.persistence import PersistenceError
    except Exception:  # noqa: BLE001  (without the library, no such error can come)
        return False
    if isinstance(exc, PersistenceError):
        return True
    # KeychainError is in msal_extensions.osx. That module loads macOS
    # libraries at import, so this module must not import it. An error of
    # that class can exist only when the library loaded the module itself.
    osx = sys.modules.get("msal_extensions.osx")
    keychain_error = getattr(osx, "KeychainError", None)
    if isinstance(keychain_error, type) and isinstance(exc, keychain_error):
        return True
    if not isinstance(exc, OSError) or exc.__traceback__ is None:
        return False
    # The last frame of the traceback is the code that raised the error.
    # Read the module name of that frame. A file path is not a safe sign.
    last = exc.__traceback__
    while last.tb_next is not None:
        last = last.tb_next
    module = str(last.tb_frame.f_globals.get("__name__") or "")
    return module == "msal_extensions" or module.startswith("msal_extensions.")


def _is_encryption_error(exc: BaseException) -> bool:
    """
    Tell if exc is the error of a cache that the library cannot encrypt.

    azure-identity 1.27.1 raises ValueError("Cache encryption is impossible
    ...") on Linux without a usable libsecret. A different ValueError can
    come from the same code, for example for a tenant id that is not
    correct. Thus the text of the error must name the encryption.
    """
    return isinstance(exc, ValueError) and "encrypt" in str(exc).lower()


def _storage_cause(exc: BaseException) -> Optional[BaseException]:
    """
    Find the error that tells "encrypted token storage is not available".
    Return None when exc is a different error.

    These errors have that meaning:
    - NotImplementedError: the platform has no persistent cache.
    - ValueError with a text about encryption: the library cannot encrypt
      the cache (Linux without a usable libsecret).
    - A store error of msal-extensions (see _is_store_error): the token
      store did not open, or the library cannot read or write it.

    The token functions of azure-identity 1.27.1 do not give these errors
    directly. They change each error to ClientAuthenticationError and keep
    the first error as the cause (wrap_exceptions in
    azure/identity/_internal/decorators.py). Thus this function examines the
    error and its cause.
    """
    if isinstance(exc, AuthenticationRequiredError):
        return None
    for error in (exc, exc.__cause__ if isinstance(exc, ClientAuthenticationError) else None):
        if error is None:
            continue
        if isinstance(error, NotImplementedError) or _is_store_error(error):
            return error
        if _is_encryption_error(error):
            return error
    return None


def _reason(cause: BaseException) -> str:
    """
    Give the reason text of a storage error, for the message to the user.

    str() of a KeychainError is empty. Its text is in the attribute
    "message", and its number is in "exit_status".

    The encryption error of azure-identity has more than one sentence. The
    first sentence gives the cause. The other sentences tell the reader to
    permit unencrypted storage, and ARRI never does that. Thus the function
    keeps only the first sentence of that error.
    """
    text = str(cause).strip()
    if _is_encryption_error(cause):
        first, end, _ = text.partition(". ")
        text = f"{first}." if end else text
    if not text:
        text = str(getattr(cause, "message", "") or "").strip()
    if not text and getattr(cause, "exit_status", None) is not None:
        text = f"exit status {cause.exit_status}"
    name = type(cause).__name__
    return f"{name}: {text}" if text else name


# ---------------------------------------------------------------------------
# The token cache
# ---------------------------------------------------------------------------


def _cache_options() -> TokenCachePersistenceOptions:
    """
    Give the options of the persistent cache "arri".

    allow_unencrypted_storage stays False (the default). Thus the library
    raises an error when it cannot encrypt the cache.
    """
    return TokenCachePersistenceOptions(name=CACHE_NAME)


def _open_cache(is_cae: bool) -> Any:
    """
    Open one variant of the persistent token cache "arri", as azure-identity
    does. Each error of the load goes to the caller.

    THIS FUNCTION IS THE ONLY PLACE THAT USES A PRIVATE NAME OF
    AZURE-IDENTITY. The name is from azure-identity 1.27.1:
    - azure.identity._persistent_cache._load_persistent_cache(options, is_cae)
      It gives the msal_extensions cache for a cache name. azure-identity
      keeps two caches for one name: "<name>.nocae", and "<name>.cae" for
      tokens with Continuous Access Evaluation.
    azure-identity has no public call that opens the cache or signs out.
    Examine this function when the azure-identity version changes. If the
    private name is gone, the import fails. Then logout tells the user that
    a token can remain, and a new sign-in is not saved.
    """
    from azure.identity._persistent_cache import _load_persistent_cache

    return _load_persistent_cache(_cache_options(), is_cae=is_cae)


def _remove_cached_account(record: Optional[AuthenticationRecord]) -> bool:
    """
    Remove each token and each account from the token cache "arri".

    The cache belongs to ARRI only, and it holds one account at most. Thus
    the function removes all entries, and it does not need the record.
    record can be None. The function removes the access tokens, the refresh
    tokens, the ID tokens and the account entries from the two variants of
    the cache.

    The function does all the work that it can. An error from one entry,
    from one kind of entry or from one variant does not stop the work on
    the others. After the last entry, the function raises the first error.
    Then the caller must tell the user that a token can remain. A variant
    that raises NotImplementedError at the load is not an error: the
    platform has no persistent cache, so there is nothing to remove.

    Return True when the function removed one entry or more and no error
    occurred.

    The function uses only public methods of msal.TokenCache: search,
    remove_rt, remove_at, remove_idt and remove_account. It builds no MSAL
    application object, and it makes no network request.

    The tests replace this function through the module attribute. Call it
    only as _remove_cached_account(...) in this module.
    """
    import msal

    kinds = msal.TokenCache.CredentialType
    removed = False
    errors: list[Exception] = []
    for is_cae in (False, True):
        try:
            cache = _open_cache(is_cae)
        except NotImplementedError:
            continue
        except Exception as exc:  # noqa: BLE001  (continue with the other variant)
            errors.append(exc)
            continue
        # Remove the refresh tokens first. They are the most valuable.
        for kind, remove in (
            (kinds.REFRESH_TOKEN, cache.remove_rt),
            (kinds.ACCESS_TOKEN, cache.remove_at),
            (kinds.ID_TOKEN, cache.remove_idt),
            (kinds.ACCOUNT, cache.remove_account),
        ):
            try:
                # Make the list first. Do not change the cache during the search.
                entries = list(cache.search(kind))
            except Exception as exc:  # noqa: BLE001  (continue with the other kinds)
                errors.append(exc)
                continue
            for entry in entries:
                try:
                    remove(entry)
                    removed = True
                except Exception as exc:  # noqa: BLE001  (continue with the other entries)
                    errors.append(exc)
    if errors:
        raise errors[0]
    return removed


def _test_token_store() -> None:
    """
    Test the encrypted token store before a browser opens.

    The function opens the two variants of the cache "arri", as
    _remove_cached_account does. In each variant it removes an account
    entry that does not exist. msal_extensions.PersistedTokenCache.modify
    reads the store and then writes it for each change (msal-extensions
    1.3.1). Thus each variant gets one read and one write, and the function
    leaves no token and no account entry. On a first run, the store has no
    item yet. Then there is nothing to read, and the test does only the
    write.

    Return None when the store works. Each error of the load, the read or
    the write goes to the caller. NotImplementedError is also an error
    here: without a persistent cache, ARRI cannot save a sign-in.

    The function uses only a public method of msal.TokenCache. It builds no
    MSAL application object, and it makes no network request.

    The tests replace this function through the module attribute. Call it
    only as _test_token_store() in this module.
    """
    import msal

    entry = dict(_STORE_TEST_ACCOUNT, authority_type=msal.TokenCache.AuthorityType.MSSTS)
    for is_cae in (False, True):
        _open_cache(is_cae).remove_account(entry)


def _clear_cache(record: Optional[AuthenticationRecord]) -> tuple[bool, Optional[Exception]]:
    """
    Call _remove_cached_account. Do not raise.

    Return (removed, failure). failure is the error of the call, or None.
    """
    try:
        return bool(_remove_cached_account(record)), None
    except Exception as exc:  # noqa: BLE001  (the caller decides what a failure means)
        return False, exc


def _clear_failed_sign_in() -> str:
    """
    Clear the token cache after a saved sign-in that failed. Do not raise.

    The library can save the tokens and fail after that. A token must not
    stay in the cache without a state file. Return the text to add to the
    message for the user: _MAY_REMAIN when the cache clear failed, or "".
    """
    _, failure = _clear_cache(None)
    return _MAY_REMAIN if failure is not None else ""


def _forget_sign_in(record: Optional[AuthenticationRecord]) -> Optional[Exception]:
    """
    Clear the token cache and delete the state file. Do not raise.

    This is the step before a new sign-in, and the step after Ctrl-C at the
    write of the state file. Return the error of the cache clear, or None.
    A failure to delete the state file is not an error here.
    """
    _, failure = _clear_cache(record)
    try:
        _delete_state()
    except OSError:
        pass
    return failure


# ---------------------------------------------------------------------------
# The credentials
# ---------------------------------------------------------------------------


def _silent_credential(record: AuthenticationRecord) -> Any:
    """
    Make a credential from a saved record. It never opens a browser.

    With disable_automatic_authentication=True, a token request that needs
    the user raises AuthenticationRequiredError.
    """
    return InteractiveBrowserCredential(
        authentication_record=record,
        cache_persistence_options=_cache_options(),
        disable_automatic_authentication=True,
    )


def _browser_sign_in(
    tenant_id: Optional[str],
    *,
    persistent: bool,
    scopes: Optional[Iterable[str]] = None,
    claims: Optional[str] = None,
) -> tuple[Any, AuthenticationRecord]:
    """
    Do one browser sign-in. Return the credential and the authentication
    record.

    persistent=True uses the encrypted token cache "arri". The caller tests
    the token store first (see _saved_sign_in). The store can still refuse
    the sign-in, before or after the browser opens. That error is a
    SignInError, and not an EncryptedStorageError. Thus no caller starts a
    second browser sign-in.

    With persistent=True, each failure and Ctrl-C is followed by one
    _remove_cached_account call, before the error goes to the caller. When
    that call fails, the error type does not change, and the text says that
    a token can remain.

    persistent=False keeps the tokens in the credential object, for this run
    only. That credential does not open a browser again by itself.

    scopes and claims are for a sign-in that Azure asked for in a token
    request. Without scopes, the sign-in asks for the Azure Resource Manager
    scope.

    Each failure becomes a SignInError. Ctrl-C becomes SignInCancelled.
    """
    kwargs: dict[str, Any] = {}
    if persistent:
        kwargs["cache_persistence_options"] = _cache_options()
    else:
        kwargs["disable_automatic_authentication"] = True
    if tenant_id:
        kwargs["tenant_id"] = tenant_id
    request: dict[str, Any] = {"scopes": list(scopes) if scopes else [ARM_SCOPE]}
    if claims:
        request["claims"] = claims

    try:
        credential = InteractiveBrowserCredential(**kwargs)
        return credential, credential.authenticate(**request)
    except KeyboardInterrupt:
        remain = _clear_failed_sign_in() if persistent else ""
        raise SignInCancelled(f"The sign-in was cancelled.{remain}") from None
    except Exception as exc:  # noqa: BLE001  (each failure is a sign-in failure)
        remain = _clear_failed_sign_in() if persistent else ""
        cause = _storage_cause(exc) if persistent else None
        if cause is None:
            raise SignInError(f"The browser sign-in did not complete.{remain} The cause: {exc}") from exc
        # The library gives no token in this condition. Thus the run cannot
        # continue without a second browser sign-in, and ARRI does not start
        # one.
        raise SignInError(
            "The encrypted token store did not accept the sign-in. The sign-in "
            f"is not saved. Run the command again.{remain} The cause: {_reason(cause)}"
        ) from exc


def _memory_sign_in(
    tenant_id: Optional[str],
    reason: str,
    scopes: Optional[Iterable[str]] = None,
    claims: Optional[str] = None,
) -> tuple[Any, AuthenticationRecord]:
    """
    Do one browser sign-in that keeps the tokens in memory, for this run
    only. Return the credential and the authentication record.

    reason is the reason text of the storage error. The function first
    writes one line on stderr, so that the user knows the cause before the
    browser opens. It writes nothing on stdout.
    """
    print(
        "Note: ARRI cannot save this sign-in. It keeps the tokens in memory, for "
        f"this run only. The cause: {' '.join(reason.split())}",
        file=sys.stderr,
    )
    return _browser_sign_in(tenant_id, persistent=False, scopes=scopes, claims=claims)


def _saved_sign_in(
    tenant_id: Optional[str],
    scopes: Optional[Iterable[str]] = None,
    claims: Optional[str] = None,
) -> AuthenticationRecord:
    """
    Clear the old sign-in, test the token store, do one browser sign-in and
    write the state file. The browser opens one time at most.

    These are the steps:
    1. Clear the cache with one _remove_cached_account call, and delete the
       old state file. The cache holds one account at most. Thus a second
       sign-in as a different account leaves no token of the first one. A
       failure of this step is not an error.
    2. Test the encrypted token store with one _test_token_store call. Each
       error of the test raises EncryptedStorageError. No browser opened
       then.
    3. Do the browser sign-in. Each failure of this step is followed by
       one more _remove_cached_account call (see _browser_sign_in). When
       the store refuses the save, the error is a SignInError.
    4. Write the state file.

    A new token must not stay in the cache without a state file. Thus,
    when step 4 fails, the function clears the cache again and raises
    SignInError. When Ctrl-C stops step 4, the function clears the cache
    again, deletes the state file and raises SignInCancelled.
    """
    old = _read_state()
    _forget_sign_in(old.record if old else None)
    try:
        _test_token_store()
    except KeyboardInterrupt:
        raise SignInCancelled("The sign-in was cancelled.") from None
    except Exception as exc:  # noqa: BLE001  (each error means that the store is not usable)
        reason = _reason(_storage_cause(exc) or exc)
        raise EncryptedStorageError(
            f"{_NO_ENCRYPTION} Thus ARRI cannot save a sign-in here. A scan "
            f"with `arri` asks for one browser sign-in for that run. "
            f"The cause: {reason}",
            reason,
        ) from exc

    _, record = _browser_sign_in(tenant_id, persistent=True, scopes=scopes, claims=claims)
    try:
        _write_state(record)
    except KeyboardInterrupt:
        failure = _forget_sign_in(record)
        raise SignInCancelled(
            "The sign-in was cancelled. It is not saved." + (_MAY_REMAIN if failure is not None else "")
        ) from None
    except OSError as exc:
        _, failure = _clear_cache(record)
        message = (
            f"The browser sign-in worked, but ARRI could not write the state file "
            f"{_state_file()}: {exc}. The sign-in is not saved."
        )
        if failure is not None:
            message += (
                f" ARRI could also not remove the new token from the token cache "
                f"'{CACHE_NAME}'. A token may remain in the cache. Correct the state "
                f"folder ({STATE_DIR_ENV}), then run `arri logout`."
            )
        raise SignInError(message) from exc
    return record


def _interactive_sign_in(
    tenant_id: Optional[str],
    scopes: Optional[Iterable[str]] = None,
    claims: Optional[str] = None,
) -> tuple[Any, AuthenticationRecord, Optional[str]]:
    """
    Do one browser sign-in for an interactive caller. The browser opens one
    time at most.

    Return (credential, record, storage_reason). storage_reason is None when
    the sign-in is saved. When the test of the token store fails, no browser
    opened yet. Then the one browser sign-in keeps the tokens in memory, and
    storage_reason tells why. Each other failure goes to the caller.
    """
    try:
        record = _saved_sign_in(tenant_id, scopes, claims)
    except EncryptedStorageError as exc:
        credential, record = _memory_sign_in(tenant_id, exc.reason, scopes, claims)
        return credential, record, exc.reason
    return _silent_credential(record), record, None


class SignedInCredential:
    """
    The credential that get_credential returns. Give it to an Azure client.

    It sends each token request to the azure-identity credential. It changes
    the two errors of a sign-in that is not usable:
    - AuthenticationRequiredError: Azure needs the user again, for example
      because Microsoft revoked the token.
    - The token cache is not usable (see _storage_cause).
    A caller that is not interactive gets a SignInError for each of them. An
    interactive caller gets one new browser sign-in, and the request then
    continues. For a token cache that is not usable, that sign-in keeps the
    tokens in memory.

    One object starts one browser sign-in at most. The sign-in before
    get_credential made the object counts, and a sign-in that failed counts
    also. After that, each of the two errors gives a SignInError.

    username and tenant_id tell who is signed in. saved is False when the
    tokens are only in memory. storage_reason then tells why the encrypted
    storage is not available. If not, it is None.
    """

    def __init__(
        self,
        inner: Any,
        record: AuthenticationRecord,
        *,
        interactive: bool,
        storage_reason: Optional[str],
        fresh: bool,
    ) -> None:
        self._inner = inner
        self._record = record
        self._interactive = interactive
        self.storage_reason = storage_reason
        # True when a browser sign-in for this object started, also one that
        # failed. One object does not open the browser two times.
        self._sign_in_started = fresh

    @property
    def username(self) -> str:
        return self._record.username

    @property
    def tenant_id(self) -> str:
        return self._record.tenant_id

    @property
    def saved(self) -> bool:
        return self.storage_reason is None

    def get_token(self, *scopes: str, **kwargs: Any) -> Any:
        return self._request("get_token", scopes, kwargs)

    def get_token_info(self, *scopes: str, options: Any = None) -> Any:
        return self._request("get_token_info", scopes, {"options": options})

    def close(self) -> None:
        self._inner.close()

    def __enter__(self) -> "SignedInCredential":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _request(self, method: str, scopes: tuple[str, ...], kwargs: dict[str, Any]) -> Any:
        if not scopes:
            raise ValueError(f"{method} needs one scope or more")
        try:
            return getattr(self._inner, method)(*scopes, **kwargs)
        except AuthenticationRequiredError as exc:
            if not self._interactive or self._sign_in_started:
                raise SignInError(f"Azure needs a new sign-in for {self.username}. {self._hint()}") from exc
            self._sign_in_started = True
            # Azure tells which scopes and which claims it needs. The new
            # sign-in must ask for them. If not, the same request can fail
            # again, for example for a Conditional Access rule.
            self._replace(
                *_interactive_sign_in(
                    self.tenant_id,
                    scopes=tuple(getattr(exc, "scopes", None) or ()) or scopes,
                    claims=getattr(exc, "claims", None),
                )
            )
        except Exception as exc:  # noqa: BLE001  (each other error goes to the caller)
            # Only a credential with the persistent cache can have this
            # condition.
            cause = _storage_cause(exc) if self.saved else None
            if cause is None:
                raise
            reason = _reason(cause)
            if not self._interactive:
                raise SignInError(
                    f"{_NO_ENCRYPTION} Thus the saved sign-in is not usable here. "
                    f"A scan with `arri` in a terminal asks for one browser sign-in "
                    f"for that run. The cause: {reason}"
                ) from exc
            if self._sign_in_started:
                raise SignInError(f"{_NO_ENCRYPTION} The cause: {reason}") from exc
            self._sign_in_started = True
            credential, record = _memory_sign_in(self.tenant_id, reason)
            self._replace(credential, record, reason)

        # One new browser sign-in is done. Try the request one more time.
        try:
            return getattr(self._inner, method)(*scopes, **kwargs)
        except AuthenticationRequiredError as exc:
            raise SignInError(f"Azure did not accept the new sign-in for {self.username}. {self._hint()}") from exc

    def _hint(self) -> str:
        """
        Give the last sentences of a SignInError of a token request.

        With the tokens in memory only, a sign-in cannot be saved on this
        machine. Thus the text does not name `arri login` then.
        """
        return _LOGIN_HINT if self.saved else _AGAIN_HINT

    def _replace(self, inner: Any, record: AuthenticationRecord, storage_reason: Optional[str]) -> None:
        self._inner = inner
        self._record = record
        self.storage_reason = storage_reason


# ---------------------------------------------------------------------------
# The public functions
# ---------------------------------------------------------------------------


def login(tenant_id: Optional[str] = None) -> dict[str, Any]:
    """
    Sign in with a browser and save the sign-in. Return status().

    The function first removes the old sign-in: the tokens in the cache and
    the state file. Then it tests the encrypted token store. tenant_id
    limits the sign-in to one tenant. Without it, the sign-in uses no
    tenant id, also when the old sign-in had one.

    The browser opens one time at most. These are the failures:
    - The test of the token store fails: EncryptedStorageError. No browser
      opened.
    - The browser sign-in fails: SignInError.
    - The token store refuses the save, or the state file cannot be
      written: the function clears the cache again and raises SignInError.
    - Ctrl-C: SignInCancelled.
    No failure leaves a state file.
    """
    _saved_sign_in(tenant_id)
    return status()


def logout() -> bool:
    """
    Remove all tokens from the token cache and delete the state file.

    The function always clears the cache, also when there is no state file
    or when it cannot read the state file. Return True when a state file
    existed or the cache held an entry. Return False when there was nothing
    to remove.

    When the cache cannot be cleared, the state file is still deleted, and
    the function raises SignInError: a token may remain in the cache.

    One cache error is special: this session cannot have an encrypted cache
    (see _is_encryption_error). Then this session did not save a token.
    With no state file, there is nothing to remove, and the function
    returns False. With a state file, a different session possibly saved
    the sign-in. The function deletes the state file and raises SignInError.
    """
    existed = _state_file_exists()
    state = _read_state()
    removed, failure = _clear_cache(state.record if state else None)

    delete_failure: Optional[OSError] = None
    try:
        _delete_state()
    except OSError as exc:
        delete_failure = exc

    if failure is not None:
        done = "The sign-in state is deleted, but " if existed and delete_failure is None else ""
        if _is_encryption_error(failure):
            if not existed:
                return False
            raise SignInError(
                f"{done}ARRI cannot open the encrypted token store in this session. "
                f"If the sign-in was saved in a different session, a token can remain "
                f"in the token cache '{CACHE_NAME}'. Run `arri logout` again in a "
                f"session that can open the token store. The cause: {_reason(failure)}"
            ) from failure
        raise SignInError(
            f"{done}ARRI could not remove the tokens from the token cache "
            f"'{CACHE_NAME}'. A token may remain in the cache. "
            f"The cause: {type(failure).__name__}: {failure}"
        ) from failure
    if delete_failure is not None:
        raise SignInError(
            f"The token cache is clear, but ARRI could not delete the state file "
            f"{_state_file()}: {delete_failure}"
        ) from delete_failure
    return existed or removed


def _refuse_unusable_state() -> NoReturn:
    """
    Handle a state file that exists but is not usable, for a caller with no
    user to ask. Always raise SignInError.

    The record is not known. The function clears the cache with one
    _remove_cached_account call:
    - The call works: delete the state file. The error text has
      `arri login`. A state file that cannot be deleted does not change the
      error.
    - The call fails: keep the state file. Thus the next call tries the
      cache clear again. The error text says that a token can remain, and
      it has `arri logout`.
    """
    _, failure = _clear_cache(None)
    if failure is not None:
        raise SignInError(
            "The state file of the saved Azure sign-in is not usable, and ARRI "
            f"could not clear the token cache '{CACHE_NAME}'. A token may remain "
            "in the cache. Run `arri logout` in a terminal, then `arri login`. "
            f"The cause: {_reason(failure)}"
        ) from failure
    try:
        _delete_state()
    except OSError:
        pass
    raise SignInError(
        "The state file of the saved Azure sign-in was not usable. ARRI cleared "
        f"its token cache. {_LOGIN_HINT}"
    )


def get_credential(interactive: bool) -> SignedInCredential:
    """
    Give the credential for the Azure clients.

    A usable state file is a valid sign-in, whatever its time. It gives a
    credential from the saved record. No browser opens.

    Without a valid sign-in:
    - interactive=False raises SignInError with the text `arri login`. The
      function builds no credential then. With no state file, it makes no
      cache call. With a state file that is not usable, it clears the token
      cache first (see _refuse_unusable_state).
    - interactive=True clears the old sign-in and does one browser sign-in.

    With interactive=True the function also asks for one token before it
    returns. Thus a revoked token or a cache that is not usable shows here,
    and username, tenant_id and saved of the result are final. When Azure
    refuses the token of the saved sign-in, the one new browser sign-in
    uses the tenant of that sign-in.

    For one call with interactive=True and all later token requests on its
    result, the browser opens for a sign-in one time at most.
    """
    state = _read_state()

    if not interactive:
        if state is None:
            if _state_file_exists():
                _refuse_unusable_state()
            raise SignInError(f"ARRI is not signed in to Azure. {_LOGIN_HINT}")
        return SignedInCredential(
            _silent_credential(state.record), state.record, interactive=False, storage_reason=None, fresh=False
        )

    if state is not None:
        credential = SignedInCredential(
            _silent_credential(state.record), state.record, interactive=True, storage_reason=None, fresh=False
        )
    else:
        inner, record, reason = _interactive_sign_in(None)
        credential = SignedInCredential(inner, record, interactive=True, storage_reason=reason, fresh=True)

    credential.get_token(ARM_SCOPE)
    return credential
