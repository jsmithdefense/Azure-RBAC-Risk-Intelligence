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

1. A sign-in is valid for a maximum age (ARRI_SIGNIN_MAX_AGE, default 12
   hours). After that time, ARRI asks for a new browser sign-in, although
   the token cache can still hold a usable token.
2. Only an interactive caller opens a browser: `arri login` and a CLI scan.
   The MCP server and the analysis API use get_credential(interactive=False).
   That call raises SignInError with the text `arri login` when no valid
   sign-in exists.
3. When the machine cannot encrypt the token cache, an interactive caller
   gets a credential with a cache in memory, for one run. No state file is
   written then.
4. The token cache "arri" belongs to ARRI only, and it holds one account at
   most. Each new sign-in and each sign-out removes all its tokens first.
5. This module prints nothing. The MCP server sends its data on stdout. The
   CLI prints the lines (see main.py).
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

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

# This variable gives the maximum age of a sign-in: a positive integer and a
# unit m, h or d. The value cannot be more than 90 days.
MAX_AGE_ENV = "ARRI_SIGNIN_MAX_AGE"
DEFAULT_MAX_AGE = timedelta(hours=12)
LONGEST_MAX_AGE = timedelta(days=90)
_MAX_AGE_RE = re.compile(r"([1-9][0-9]*)([mhd])")
_MAX_AGE_UNITS = {"m": "minutes", "h": "hours", "d": "days"}

# The fields of a serialized authentication record. Each one must be a text
# that is not empty.
_RECORD_FIELDS = ("authority", "clientId", "homeAccountId", "tenantId", "username")

_LOGIN_HINT = "Run `arri login` in a terminal. Then try again."
_NO_ENCRYPTION = (
    "Encrypted token storage is not available on this machine. ARRI never "
    "stores a token unencrypted."
)


class SignInError(RuntimeError):
    """The sign-in is absent, is too old or did not work."""


class EncryptedStorageError(SignInError):
    """
    The machine cannot encrypt the persistent token cache.

    reason is the text of the library error. It tells the user the cause.
    """

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class SignInCancelled(KeyboardInterrupt):
    """
    The user pressed Ctrl-C during the browser sign-in.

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
    - The time can become a UTC time, and the latest expiry time is a time
      that Python can hold.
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
        when = when.astimezone(timezone.utc)
        # This sum raises OverflowError for a time near the year 9999. Then
        # the expiry time has no value.
        when + LONGEST_MAX_AGE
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
# The maximum age
# ---------------------------------------------------------------------------


def max_age() -> timedelta:
    """
    Give the maximum age of a sign-in. Read the environment at each call.

    The form of ARRI_SIGNIN_MAX_AGE is a positive integer and a unit m, h or
    d. The maximum is 90 days. Not set or empty means 12 hours. Any other
    value raises ValueError.
    """
    raw = os.environ.get(MAX_AGE_ENV, "")
    if not raw.strip():
        return DEFAULT_MAX_AGE
    match = _MAX_AGE_RE.fullmatch(raw.strip())
    try:
        if match is None:
            raise ValueError(raw)
        # A very large number raises ValueError in int() or OverflowError in
        # timedelta().
        value = timedelta(**{_MAX_AGE_UNITS[match.group(2)]: int(match.group(1))})
        if value > LONGEST_MAX_AGE:
            raise ValueError(raw)
    except (ValueError, OverflowError):
        shown = raw if len(raw) <= 40 else f"{raw[:37]}..."
        raise ValueError(
            f"{MAX_AGE_ENV} must be a positive integer and a unit m, h or d, "
            f"for example 30m, 12h or 7d. The maximum is 90d (90 days). "
            f"Its value is {shown!r}."
        ) from None
    return value


def _is_valid(state: Optional[_State], limit: timedelta) -> bool:
    """Return True when the sign-in is not older than the maximum age."""
    if state is None:
        return False
    age = datetime.now(timezone.utc) - state.signed_in_at
    # A sign-in time in the future is not valid.
    return timedelta(0) <= age < limit


def status() -> dict[str, Any]:
    """
    Tell who is signed in. Read the state file only. Build no credential.

    signed_in is True only for a sign-in that is not older than the maximum
    age. For a sign-in that is too old, signed_in is False and the other four
    values are still there. With no usable state file, they are None.

    The function changes nothing. A bad ARRI_SIGNIN_MAX_AGE raises
    ValueError.
    """
    limit = max_age()
    state = _read_state()
    if state is None:
        return {
            "signed_in": False,
            "username": None,
            "tenant_id": None,
            "signed_in_at": None,
            "expires_at": None,
        }
    return {
        "signed_in": _is_valid(state, limit),
        "username": state.record.username,
        "tenant_id": state.record.tenant_id,
        "signed_in_at": state.signed_in_at.isoformat(),
        "expires_at": (state.signed_in_at + limit).isoformat(),
    }


# ---------------------------------------------------------------------------
# The error of a token cache that is not usable
# ---------------------------------------------------------------------------


def _is_store_error(exc: BaseException) -> bool:
    """Tell if exc is a token-store error of msal-extensions."""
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
    return isinstance(keychain_error, type) and isinstance(exc, keychain_error)


def _storage_cause(exc: BaseException) -> Optional[BaseException]:
    """
    Find the error that tells "encrypted token storage is not available".
    Return None when exc is a different error.

    These errors have that meaning:
    - NotImplementedError: the platform has no persistent cache.
    - ValueError with a text about encryption: the library cannot encrypt
      the cache (Linux without a usable libsecret).
    - PersistenceError and KeychainError of msal-extensions: the token store
      did not open, or the library cannot read or write it.

    The token functions of azure-identity 1.27.1 do not give these errors
    directly. They change each error to ClientAuthenticationError and keep
    the first error as the cause (wrap_exceptions in
    azure/identity/_internal/decorators.py). Thus this function examines the
    error and its cause.

    A different ValueError can come in the same wrapper, for example for a
    tenant id that is not correct. Thus the text of a ValueError must name
    the encryption.
    """
    if isinstance(exc, AuthenticationRequiredError):
        return None
    for error in (exc, exc.__cause__ if isinstance(exc, ClientAuthenticationError) else None):
        if error is None:
            continue
        if isinstance(error, NotImplementedError) or _is_store_error(error):
            return error
        if isinstance(error, ValueError) and "encrypt" in str(error).lower():
            return error
    return None


def _reason(cause: BaseException) -> str:
    """
    Give the reason text of a storage error, for the message to the user.

    str() of a KeychainError is empty. Its text is in the attribute
    "message", and its number is in "exit_status".
    """
    text = str(cause).strip()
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


def _remove_cached_account(record: Optional[AuthenticationRecord]) -> bool:
    """
    Remove each token and each account from the token cache "arri".

    The cache belongs to ARRI only, and it holds one account at most. Thus
    the function removes all entries, and it does not need the record.
    record can be None. The function removes the access tokens, the refresh
    tokens, the ID tokens and the account entries from the two variants of
    the cache.

    Return True when the function removed one entry or more. An error goes
    to the caller. Then the caller must tell the user that a token can
    remain.

    azure-identity has no public sign-out call. Thus this function opens the
    cache as azure-identity does, and then uses only public methods of
    msal.TokenCache: search, remove_rt, remove_at, remove_idt and
    remove_account. It builds no MSAL application object, and it makes no
    network request.

    THIS FUNCTION IS THE ONLY PLACE THAT USES A PRIVATE NAME OF
    AZURE-IDENTITY. The name is from azure-identity 1.27.1:
    - azure.identity._persistent_cache._load_persistent_cache(options, is_cae)
      It gives the msal_extensions cache for a cache name. azure-identity
      keeps two caches for one name: "<name>.nocae", and "<name>.cae" for
      tokens with Continuous Access Evaluation.
    Examine this function when the azure-identity version changes. If the
    private name is gone, the import fails, and logout tells the user that a
    token can remain.

    The tests replace this function through the module attribute. Call it
    only as _remove_cached_account(...) in this module.
    """
    import msal
    from azure.identity._persistent_cache import _load_persistent_cache

    kinds = msal.TokenCache.CredentialType
    removed = False
    for is_cae in (False, True):
        try:
            cache = _load_persistent_cache(_cache_options(), is_cae=is_cae)
        except NotImplementedError:
            # This platform has no persistent cache. Thus ARRI never saved a
            # token here, and there is nothing to remove.
            continue
        # Remove the refresh tokens first. They are the most valuable.
        for kind, remove in (
            (kinds.REFRESH_TOKEN, cache.remove_rt),
            (kinds.ACCESS_TOKEN, cache.remove_at),
            (kinds.ID_TOKEN, cache.remove_idt),
            (kinds.ACCOUNT, cache.remove_account),
        ):
            # Make the list first. Do not change the cache during the search.
            for entry in list(cache.search(kind)):
                remove(entry)
                removed = True
    return removed


def _clear_cache(record: Optional[AuthenticationRecord]) -> tuple[bool, Optional[Exception]]:
    """
    Call _remove_cached_account. Do not raise.

    Return (removed, failure). failure is the error of the call, or None.
    """
    try:
        return bool(_remove_cached_account(record)), None
    except Exception as exc:  # noqa: BLE001  (the caller decides what a failure means)
        return False, exc


def _forget_sign_in(state: Optional[_State]) -> None:
    """
    Clear the token cache and delete the state file. Do not raise.

    This is the step before a new sign-in, and the step for a sign-in that
    is too old. A failure here is not an error: a new sign-in writes a new
    state file, and the next sign-in or sign-out clears the cache again.
    """
    _clear_cache(state.record if state else None)
    try:
        _delete_state()
    except OSError:
        pass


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

    persistent=True uses the encrypted token cache "arri". The library loads
    that cache before the browser opens. When the cache is not usable, the
    error is EncryptedStorageError, and no browser opened.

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
        raise SignInCancelled("The sign-in was cancelled.") from None
    except Exception as exc:  # noqa: BLE001  (each failure is a sign-in failure)
        cause = _storage_cause(exc) if persistent else None
        if cause is not None:
            reason = _reason(cause)
            raise EncryptedStorageError(
                f"{_NO_ENCRYPTION} Thus ARRI cannot save a sign-in here. A scan "
                f"with `arri` asks for one browser sign-in for that run. "
                f"The cause: {reason}",
                reason,
            ) from exc
        raise SignInError(f"The browser sign-in did not complete: {exc}") from exc


def _saved_sign_in(
    tenant_id: Optional[str],
    scopes: Optional[Iterable[str]] = None,
    claims: Optional[str] = None,
) -> AuthenticationRecord:
    """
    Clear the old sign-in, do one browser sign-in and write the state file.

    The cache holds one account at most. Thus the function clears the cache
    before the browser opens, with one _remove_cached_account call. A second
    sign-in as a different account then leaves no token of the first one.

    When the state file cannot be written, the new token must not stay in
    the cache without a state file. The function clears the cache again and
    raises SignInError.
    """
    _forget_sign_in(_read_state())
    _, record = _browser_sign_in(tenant_id, persistent=True, scopes=scopes, claims=claims)
    try:
        _write_state(record)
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
    Do one browser sign-in for an interactive caller.

    Return (credential, record, storage_reason). storage_reason is None when
    the sign-in is saved. When the machine cannot encrypt the cache, the
    credential keeps the tokens in memory, and storage_reason tells why.
    """
    try:
        record = _saved_sign_in(tenant_id, scopes, claims)
    except EncryptedStorageError as exc:
        credential, record = _browser_sign_in(tenant_id, persistent=False, scopes=scopes, claims=claims)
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
    continues.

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
        # True when this object already did a browser sign-in. One object
        # does not open the browser two times.
        self._signed_in_here = fresh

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
            if not self._interactive or self._signed_in_here:
                raise SignInError(f"Azure needs a new sign-in for {self.username}. {_LOGIN_HINT}") from exc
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
            if self._signed_in_here:
                raise SignInError(f"{_NO_ENCRYPTION} The cause: {reason}") from exc
            credential, record = _browser_sign_in(self.tenant_id, persistent=False)
            self._replace(credential, record, reason)

        # One new browser sign-in is done. Try the request one more time.
        try:
            return getattr(self._inner, method)(*scopes, **kwargs)
        except AuthenticationRequiredError as exc:
            raise SignInError(f"Azure did not accept the new sign-in for {self.username}. {_LOGIN_HINT}") from exc

    def _replace(self, inner: Any, record: AuthenticationRecord, storage_reason: Optional[str]) -> None:
        self._inner = inner
        self._record = record
        self.storage_reason = storage_reason
        self._signed_in_here = True


# ---------------------------------------------------------------------------
# The public functions
# ---------------------------------------------------------------------------


def login(tenant_id: Optional[str] = None) -> dict[str, Any]:
    """
    Sign in with a browser and save the sign-in. Return status().

    The function first removes the old sign-in: the tokens in the cache and
    the state file. tenant_id limits the sign-in to one tenant. Without it,
    the sign-in uses no tenant id, also when the old sign-in had one.

    When the sign-in fails, the function raises SignInError and writes no
    state file. When the machine cannot encrypt the token cache, the error
    is EncryptedStorageError. When the state file cannot be written, the
    function removes the new token from the cache and raises SignInError.
    Ctrl-C raises SignInCancelled.
    """
    # Read the maximum age first. Thus a bad value stops the sign-in before
    # the browser opens.
    max_age()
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


def get_credential(interactive: bool) -> SignedInCredential:
    """
    Give the credential for the Azure clients.

    A valid sign-in gives a credential from the saved record. No browser
    opens.

    Without a valid sign-in:
    - interactive=False raises SignInError with the text `arri login`. The
      function builds no credential then. When the saved sign-in is too
      old, the function first removes it: the tokens in the cache and the
      state file. Thus a token does not stay in the cache after its maximum
      age.
    - interactive=True clears the old sign-in and does one browser sign-in.
      The new sign-in uses the tenant of the old sign-in, if there was one.

    With interactive=True the function also asks for one token before it
    returns. Thus a revoked token or a cache that is not usable shows here,
    and username, tenant_id and saved of the result are final.
    """
    limit = max_age()
    state = _read_state()
    valid = _is_valid(state, limit)

    if not interactive:
        if state is None:
            raise SignInError(f"ARRI is not signed in to Azure. {_LOGIN_HINT}")
        if not valid:
            _forget_sign_in(state)
            # A sign-in time in the future is also not valid.
            raise SignInError(
                f"The Azure sign-in of {state.record.username} is not valid now. It "
                f"is older than the maximum age ({MAX_AGE_ENV}), or its time is not "
                f"correct. ARRI removed it. {_LOGIN_HINT}"
            )
        return SignedInCredential(
            _silent_credential(state.record), state.record, interactive=False, storage_reason=None, fresh=False
        )

    if valid:
        credential = SignedInCredential(
            _silent_credential(state.record), state.record, interactive=True, storage_reason=None, fresh=False
        )
    else:
        # Keep the tenant of the old sign-in. Thus a scan after the maximum
        # age does not go to a different tenant silently.
        inner, record, reason = _interactive_sign_in(state.record.tenant_id if state else None)
        credential = SignedInCredential(inner, record, interactive=True, storage_reason=reason, fresh=True)

    credential.get_token(ARM_SCOPE)
    return credential
