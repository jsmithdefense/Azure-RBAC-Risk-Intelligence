"""
Shared pytest set-up for all tests.

CR-13 (Explain and model setup) adds files in the ARRI state folder: the
user model settings file and the location files of the API key store. No
test reads or writes the real ~/.arri. Thus this autouse fixture sets
ARRI_STATE_DIR to a new temporary folder for each test (the contract
allows it, "Rules for all agents").

A test can still set or remove ARRI_STATE_DIR with its own monkeypatch.
The fixture does not make the folder. arri.signin.state_dir() only makes
a path, and some tests examine a folder that does not exist yet.

No test reads or writes a real secret store (the macOS Keychain, DPAPI or
libsecret). Thus a second autouse fixture replaces keystore._persistence
(the one way to the store, keystore rule 2) with an empty in-memory store
for each test. A test can put its own store on that attribute. The real
function stays on the attribute __wrapped__ of the stub, for the tests that
examine it with guards on the real store classes.
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _arri_temporary_state_dir(monkeypatch, tmp_path_factory):
    base = tmp_path_factory.mktemp("arri_state_root")
    monkeypatch.setenv("ARRI_STATE_DIR", str(base / "state"))
    yield


class _MemoryPersistence:
    """An empty in-memory store with the methods of a msal-extensions persistence."""

    def __init__(self, location: str):
        self._value = None
        self._time = 0.0
        self._location = location

    def save(self, content: str) -> None:
        import time

        self._value = content
        self._time = time.time()

    def load(self):
        return self._value

    def time_last_modified(self) -> float:
        return self._time

    def get_location(self) -> str:
        return self._location


@pytest.fixture(autouse=True)
def _arri_no_real_secret_store(monkeypatch, tmp_path_factory):
    try:
        from arri import keystore
    except ImportError:
        yield
        return
    real = keystore._persistence
    store = _MemoryPersistence(str(tmp_path_factory.mktemp("arri_key_store") / "signal"))

    def _memory_persistence(*args, **kwargs):
        return store

    _memory_persistence.__wrapped__ = real
    monkeypatch.setattr(keystore, "_persistence", _memory_persistence)
    yield
