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
4. This module prints nothing. The MCP server sends its data on stdout. The
   CLI prints the lines (see main.py).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, NamedTuple, Optional

from azure.core.exceptions import AzureError, ClientAuthenticationError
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
# unit m, h or d.
MAX_AGE_ENV = "ARRI_SIGNIN_MAX_AGE"
DEFAULT_MAX_AGE = timedelta(hours=12)
_MAX_AGE_RE = re.compile(r"([1-9][0-9]*)([mhd])")
_MAX_AGE_UNITS = {"m": "minutes", "h": "hours", "d": "days"}

_LOGIN_HINT = "Run `arri login` in a terminal. Then try again."
_NO_ENCRYPTION = (
    "Encrypted token storage is not available on this machine. ARRI never "
    "stores a token unencrypted."
)


class SignInError(RuntimeError):
    """The sign-in is absent, is too old or did not work."""


class EncryptedStorageError(SignInError):
    """The machine cannot encrypt the persistent token cache."""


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


def _read_state() -> Optional[_State]:
    """
    Read the state file. Return None when it is absent or not usable.

    A file that is not JSON, that lacks a key, or that has a bad record or a
    bad time is "not signed in". It is not an error.
    """
    try:
        data = json.loads(_state_file().read_text(encoding="utf-8"))
        record = AuthenticationRecord.deserialize(data["record"])
        when = datetime.fromisoformat(str(data["signed_in_at"]).replace("Z", "+00:00"))
    except Exception:  # noqa: BLE001  (each bad file is "not signed in")
        return None
    # A time without a time zone has no clear meaning. Do not accept it.
    if when.tzinfo is None or not record.username or not record.home_account_id:
        return None
    return _State(record, when.astimezone(timezone.utc))


def _write_state(record: AuthenticationRecord) -> None:
    """
    Write the state file with the record and the current time.

    On POSIX, a new state folder gets the mode 0700 and the file gets the
    mode 0600. The mode of a folder that exists does not change. The record
    holds no token.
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
    _state_file().unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# The maximum age
# ---------------------------------------------------------------------------


def max_age() -> timedelta:
    """
    Give the maximum age of a sign-in. Read the environment at each call.

    The form of ARRI_SIGNIN_MAX_AGE is a positive integer and a unit m, h or
    d. Not set or empty means 12 hours. Any other value raises ValueError.
    """
    raw = os.environ.get(MAX_AGE_ENV, "")
    if not raw.strip():
        return DEFAULT_MAX_AGE
    match = _MAX_AGE_RE.fullmatch(raw.strip())
    try:
        if match is None:
            raise ValueError(raw)
        return timedelta(**{_MAX_AGE_UNITS[match.group(2)]: int(match.group(1))})
    except (ValueError, OverflowError):
        raise ValueError(
            f"{MAX_AGE_ENV} must be a positive integer and a unit m, h or d, "
            f"for example 30m, 12h or 7d. Its value is {raw!r}."
        ) from None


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
# The credentials
# ---------------------------------------------------------------------------


def _cache_options() -> TokenCachePersistenceOptions:
    """
    Give the options of the persistent cache "arri".

    allow_unencrypted_storage stays False (the default). Thus the library
    raises an error when it cannot encrypt the cache.
    """
    return TokenCachePersistenceOptions(name=CACHE_NAME)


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


def _cannot_encrypt(exc: BaseException) -> bool:
    """
    Tell if an error of a persistent credential means that the library
    cannot encrypt the token cache.

    The library raises ValueError or NotImplementedError when it loads a
    persistent cache that it cannot encrypt. The token functions of
    azure-identity 1.27.1 do not give that error directly. They change each
    error to ClientAuthenticationError and keep the first error as the cause.
    Thus this function examines the error and its cause.

    A different ValueError can come in the same wrapper, for example for a
    tenant name that does not exist. Thus, for a wrapped ValueError, the
    text must also name the encryption.
    """
    if isinstance(exc, (ValueError, NotImplementedError)):
        return True
    if not isinstance(exc, ClientAuthenticationError) or isinstance(exc, AuthenticationRequiredError):
        return False
    cause = exc.__cause__
    if isinstance(cause, NotImplementedError):
        return True
    return isinstance(cause, ValueError) and "encrypt" in str(cause).lower()


def _authenticate(credential: Any, persistent: bool) -> AuthenticationRecord:
    """
    Do the browser sign-in. Return the authentication record.

    Each failure becomes a SignInError. A persistent credential loads the
    token cache before the browser opens. When the library cannot encrypt
    the cache, the error is EncryptedStorageError.
    """
    try:
        return credential.authenticate(scopes=[ARM_SCOPE])
    except (ValueError, NotImplementedError, AzureError) as exc:
        if persistent and _cannot_encrypt(exc):
            raise EncryptedStorageError(
                f"{_NO_ENCRYPTION} Thus ARRI cannot save a sign-in here. A scan "
                f"with `arri` asks for one browser sign-in for that run. ({exc})"
            ) from exc
        raise SignInError(f"The browser sign-in did not complete: {exc}") from exc


def _login(tenant_id: Optional[str]) -> AuthenticationRecord:
    """Do the browser sign-in with the persistent cache. Write the state file."""
    kwargs: dict[str, Any] = {"cache_persistence_options": _cache_options()}
    if tenant_id:
        kwargs["tenant_id"] = tenant_id
    record = _authenticate(InteractiveBrowserCredential(**kwargs), persistent=True)
    _write_state(record)
    return record


def _memory_sign_in(tenant_id: Optional[str]) -> tuple[Any, AuthenticationRecord]:
    """
    Do the browser sign-in with a token cache in memory.

    This is for a machine that cannot encrypt the persistent cache. The
    tokens stay in the credential object, for this run only. The function
    writes no state file.
    """
    kwargs: dict[str, Any] = {"disable_automatic_authentication": True}
    if tenant_id:
        kwargs["tenant_id"] = tenant_id
    credential = InteractiveBrowserCredential(**kwargs)
    return credential, _authenticate(credential, persistent=False)


def _remove_cached_account(record: AuthenticationRecord) -> bool:
    """
    Remove the account of the record from the token cache "arri".

    Return True when the function removed an account. An error goes to the
    caller. Then the caller must tell the user that a token can remain.

    azure-identity has no public sign-out call. Thus this function opens the
    cache as azure-identity does, and uses the public sign-out call of MSAL
    (PublicClientApplication.remove_account). MSAL reads the authority
    metadata from the network when it makes the application object. Thus
    this function needs the network.

    THIS FUNCTION IS THE ONLY PLACE THAT USES PRIVATE NAMES OF AZURE-IDENTITY.
    The names are from azure-identity 1.27.1:
    - azure.identity._persistent_cache._load_persistent_cache(options, is_cae)
      It gives the msal_extensions cache for a cache name. azure-identity
      keeps two caches for one name: "<name>.nocae", and "<name>.cae" for
      tokens with Continuous Access Evaluation.
    Examine this function when the azure-identity version changes. If a
    private name is gone, the import fails, and logout tells the user that a
    token can remain.

    The tests replace this function through the module attribute. Call it
    only as _remove_cached_account(...) in this module.
    """
    import msal
    from azure.identity._persistent_cache import _load_persistent_cache

    removed = False
    for is_cae in (False, True):
        cache = _load_persistent_cache(_cache_options(), is_cae=is_cae)
        app = msal.PublicClientApplication(
            client_id=record.client_id,
            authority=f"https://{record.authority}/{record.tenant_id}",
            token_cache=cache,
        )
        for account in app.get_accounts(username=record.username):
            if account.get("home_account_id") == record.home_account_id:
                app.remove_account(account)
                removed = True
    return removed


def _clear_sign_in(strict: bool) -> bool:
    """
    Remove the account from the token cache. Then delete the state file.

    Return True when a state file existed. The state file is always deleted,
    also when the cache removal fails. With strict=True, a cache failure then
    raises SignInError.
    """
    if not _state_file().exists():
        return False

    state = _read_state()
    failure: Optional[BaseException] = None
    if state is not None:
        try:
            _remove_cached_account(state.record)
        except Exception as exc:  # noqa: BLE001  (each failure has the same result)
            failure = exc
    _delete_state()

    if failure is not None and strict:
        raise SignInError(
            "The sign-in state is deleted, but ARRI could not remove the account "
            f"from the token cache '{CACHE_NAME}'. A token may remain in the cache. "
            f"The cause: {type(failure).__name__}: {failure}"
        ) from failure
    return True


def _interactive_sign_in(tenant_id: Optional[str]) -> tuple[Any, AuthenticationRecord, bool]:
    """
    Clear the old sign-in and do one browser sign-in.

    Return (credential, record, saved). saved is False when the machine
    cannot encrypt the cache. Then the credential keeps the tokens in memory.
    """
    _clear_sign_in(strict=False)
    try:
        record = _login(tenant_id)
    except EncryptedStorageError:
        credential, record = _memory_sign_in(tenant_id)
        return credential, record, False
    return _silent_credential(record), record, True


class SignedInCredential:
    """
    The credential that get_credential returns. Give it to an Azure client.

    It sends each token request to the azure-identity credential. It changes
    the two errors of a sign-in that is not usable:
    - AuthenticationRequiredError: Azure needs the user again, for example
      because Microsoft revoked the token.
    - The library cannot encrypt the persistent token cache (see
      _cannot_encrypt).
    A caller that is not interactive gets a SignInError for each of them. An
    interactive caller gets one new browser sign-in, and the request then
    continues.

    username and tenant_id tell who is signed in. saved is False when the
    tokens are only in memory.
    """

    def __init__(
        self,
        inner: Any,
        record: AuthenticationRecord,
        *,
        interactive: bool,
        saved: bool,
        fresh: bool,
    ) -> None:
        self._inner = inner
        self._record = record
        self._interactive = interactive
        self.saved = saved
        # True when this object already did a browser sign-in. One object
        # does not open the browser two times.
        self._signed_in_here = fresh

    @property
    def username(self) -> str:
        return self._record.username

    @property
    def tenant_id(self) -> str:
        return self._record.tenant_id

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
            self._replace(*_interactive_sign_in(self.tenant_id))
        except (ValueError, NotImplementedError, ClientAuthenticationError) as exc:
            # Only a credential with the persistent cache can have this
            # condition. Each other error goes to the caller as it is.
            if not (self.saved and _cannot_encrypt(exc)):
                raise
            if not self._interactive:
                raise SignInError(
                    f"{_NO_ENCRYPTION} Thus the saved sign-in is not usable here. "
                    f"A scan with `arri` in a terminal asks for one browser sign-in "
                    f"for that run. ({exc})"
                ) from exc
            if self._signed_in_here:
                raise SignInError(f"{_NO_ENCRYPTION} ({exc})") from exc
            self._replace(*_memory_sign_in(self.tenant_id), False)

        # One new browser sign-in is done. Try the request one more time.
        try:
            return getattr(self._inner, method)(*scopes, **kwargs)
        except AuthenticationRequiredError as exc:
            raise SignInError(f"Azure did not accept the new sign-in for {self.username}. {_LOGIN_HINT}") from exc

    def _replace(self, inner: Any, record: AuthenticationRecord, saved: bool) -> None:
        self._inner = inner
        self._record = record
        self.saved = saved
        self._signed_in_here = True


# ---------------------------------------------------------------------------
# The public functions
# ---------------------------------------------------------------------------


def login(tenant_id: Optional[str] = None) -> dict[str, Any]:
    """
    Sign in with a browser and save the sign-in. Return status().

    tenant_id limits the sign-in to one tenant. When the sign-in fails, the
    function raises SignInError and writes no state file. When the machine
    cannot encrypt the token cache, the error is EncryptedStorageError.
    """
    # Read the maximum age first. Thus a bad value stops the sign-in before
    # the browser opens.
    max_age()
    _login(tenant_id)
    return status()


def logout() -> bool:
    """
    Remove the account from the token cache and delete the state file.

    Return True when a state file existed, and False when there was none.
    When the account cannot be removed from the cache, the state file is
    still deleted, and the function raises SignInError: a token may remain
    in the cache.
    """
    return _clear_sign_in(strict=True)


def get_credential(interactive: bool) -> SignedInCredential:
    """
    Give the credential for the Azure clients.

    A valid sign-in gives a credential from the saved record. No browser
    opens.

    Without a valid sign-in:
    - interactive=False raises SignInError with the text `arri login`. The
      function builds no credential then.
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
            raise SignInError(
                f"The Azure sign-in of {state.record.username} is older than the "
                f"maximum age ({MAX_AGE_ENV}). {_LOGIN_HINT}"
            )
        return SignedInCredential(
            _silent_credential(state.record), state.record, interactive=False, saved=True, fresh=False
        )

    if valid:
        credential = SignedInCredential(
            _silent_credential(state.record), state.record, interactive=True, saved=True, fresh=False
        )
    else:
        # Keep the tenant of the old sign-in. Thus a scan after the maximum
        # age does not go to a different tenant silently.
        inner, record, saved = _interactive_sign_in(state.record.tenant_id if state else None)
        credential = SignedInCredential(inner, record, interactive=True, saved=saved, fresh=True)

    credential.get_token(ARM_SCOPE)
    return credential
