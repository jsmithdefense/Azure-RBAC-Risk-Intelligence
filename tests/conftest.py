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
"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _arri_temporary_state_dir(monkeypatch, tmp_path_factory):
    base = tmp_path_factory.mktemp("arri_state_root")
    monkeypatch.setenv("ARRI_STATE_DIR", str(base / "state"))
    yield
