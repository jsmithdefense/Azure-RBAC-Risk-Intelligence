"""
Judge test for the lead ruling T1 (v0.2.0): no test reads or writes the
real ~/.arri folder.

The stage 3a Isolation removes each ARRI_ variable, also the ARRI_STATE_DIR
of tests/conftest.py. T1: after that, it sets ARRI_STATE_DIR to a new
folder under its temporary path. This guard fails if, during a test that
uses Isolation, signin.state_dir() is the real ~/.arri folder or a folder
in it. The real home folder comes from the password database, not from
HOME. The test does not open ~/.arri.
"""

from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_SUPPORT = _HERE / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_t1_support", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = js
_spec.loader.exec_module(js)

from arri import signin  # noqa: E402


def test_t1_isolation_state_dir_is_not_the_real_home_state(monkeypatch, tmp_path) -> None:
    # Make the worst case: no ARRI_STATE_DIR before the start.
    monkeypatch.delenv("ARRI_STATE_DIR", raising=False)
    iso = js.Isolation(monkeypatch, tmp_path).start()
    try:
        state = Path(signin.state_dir())
        assert not js.under_real_home_state(state), (
            "T1: during a test with Isolation, signin.state_dir() is the real ~/.arri"
        )
        assert state.expanduser().resolve().is_relative_to(Path(tmp_path).resolve()), (
            f"T1: the state folder is not under the tmp path of the test: {state}"
        )
        assert os.environ.get("ARRI_STATE_DIR"), "T1: Isolation did not set ARRI_STATE_DIR"
    finally:
        iso.stop()
    iso.check()


def test_t1_child_env_has_a_temporary_state_dir() -> None:
    # clean_env() removes the ARRI_ variables. T1: it must add a temporary
    # ARRI_STATE_DIR, so that a child process does not use the real ~/.arri.
    value = js.clean_env().get("ARRI_STATE_DIR", "")
    assert value, "T1: clean_env() gives no ARRI_STATE_DIR"
    assert not js.under_real_home_state(Path(value)), "T1: clean_env() gives the real ~/.arri"
