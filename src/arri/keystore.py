"""
The store for the API key of the AI model. Only the GUI uses it.

The key goes into the secret store of the operating system, through
msal-extensions (azure-identity already needs that library):
- macOS: a Keychain item with the service name "ARRI" and the account name
  "llm-api-key". This item is not the item of the token cache.
- Windows: a file that DPAPI encrypts for the current user.
- Linux: libsecret, with an ARRI schema.

The location files of the store are in the ARRI state folder
(arri.signin.state_dir()).

These are the rules:
1. The CLI and the MCP server do not import this module. They read the key
   only from LLM_API_KEY.
2. The functions get the store object only from _persistence(). Thus a test
   replaces that one attribute and never touches a real store.
3. A store failure raises KeyStoreError. The message never holds the key.
4. msal-extensions has no delete operation. Thus delete_api_key() writes an
   empty value, and load_api_key() gives None for an empty value.
"""

from __future__ import annotations

import sys
from typing import Any, Optional

from . import signin

# The names of the Keychain item (macOS).
SERVICE_NAME = "ARRI"
ACCOUNT_NAME = "llm-api-key"
# The schema of the libsecret item (Linux).
SCHEMA_NAME = "arri.llm_api_key"
SCHEMA_ATTRIBUTES = {"application": "ARRI", "item": ACCOUNT_NAME}
# The files in the state folder. On macOS and Linux the file only tells the
# time of the last change. On Windows the file holds the encrypted key.
SIGNAL_FILE_NAME = "api_key_store.signal"
WINDOWS_FILE_NAME = "api_key_store.bin"


class KeyStoreError(RuntimeError):
    """The secret store of the operating system cannot save, read or delete the key."""


def _store_name() -> str:
    """Give the name of the secret store of this system, for a message."""
    if sys.platform.startswith("darwin"):
        return "macOS Keychain"
    if sys.platform.startswith("win"):
        return "Windows data protection store (DPAPI)"
    return "secret store (libsecret)"


def _persistence() -> Any:
    """
    Make the msal-extensions persistence object for the API key.

    The object has the methods save, load, time_last_modified and
    get_location. A system with no usable store raises an error here or at
    the first save or load.
    """
    import msal_extensions.persistence as persistence

    folder = signin.state_dir()
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    if sys.platform.startswith("darwin"):
        return persistence.KeychainPersistence(
            str(folder / SIGNAL_FILE_NAME),
            service_name=SERVICE_NAME,
            account_name=ACCOUNT_NAME,
        )
    if sys.platform.startswith("win"):
        return persistence.FilePersistenceWithDataProtection(str(folder / WINDOWS_FILE_NAME))
    if sys.platform.startswith("linux"):
        return persistence.LibsecretPersistence(
            str(folder / SIGNAL_FILE_NAME),
            schema_name=SCHEMA_NAME,
            attributes=dict(SCHEMA_ATTRIBUTES),
        )
    raise KeyStoreError(f"ARRI has no secret store for the platform {sys.platform}.")


def _is_not_found(exc: BaseException) -> bool:
    """Tell if exc is the msal-extensions error for a store with no saved value."""
    try:
        from msal_extensions.persistence import PersistenceNotFound
    except Exception:  # noqa: BLE001  (without the library, no such error can come)
        return False
    return isinstance(exc, PersistenceNotFound)


def _error(action: str, exc: BaseException, key: Optional[str] = None) -> KeyStoreError:
    """
    Make the KeyStoreError for a failed action.

    The text of the cause can repeat the content (for example the key). Thus
    the function removes the key from that text.
    """
    cause = str(exc).strip()
    if key:
        cause = cause.replace(key, "(key)")
    detail = f"{type(exc).__name__}: {cause}" if cause else type(exc).__name__
    return KeyStoreError(f"ARRI cannot {action} the API key in the {_store_name()}. The cause: {detail}")


def load_api_key() -> Optional[str]:
    """Give the saved API key, or None when no key is saved."""
    try:
        store = _persistence()
        value = store.load()
    except KeyStoreError:
        raise
    except Exception as exc:  # noqa: BLE001  (each store failure is one error type)
        if _is_not_found(exc):
            return None
        raise _error("read", exc) from None
    if not isinstance(value, str) or not value.strip():
        return None
    return value


def save_api_key(key: str) -> None:
    """Save the API key in the secret store. Replace a key that is there."""
    if not isinstance(key, str) or not key.strip():
        raise KeyStoreError("The API key is empty. ARRI saved nothing.")
    try:
        store = _persistence()
        store.save(key)
    except KeyStoreError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _error("save", exc, key) from None


def delete_api_key() -> None:
    """
    Delete the saved API key. A missing key is not an error.

    msal-extensions has no delete operation. Thus the function writes an
    empty value over the key.
    """
    try:
        store = _persistence()
        try:
            current = store.load()
        except Exception as exc:  # noqa: BLE001
            if _is_not_found(exc):
                return
            raise
        if isinstance(current, str) and not current:
            return
        store.save("")
    except KeyStoreError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise _error("delete", exc) from None
