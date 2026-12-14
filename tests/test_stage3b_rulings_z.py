"""
Stage 3b judge tests for section Z of the contract (rulings Z1 and Z2).

How the judge reads section Z
-----------------------------
- Z1 "finds no enabled subscription": the subscription list is empty, or
  its only subscription has a state that is not "Enabled".
- Z1 "tells the user": the tests pin only these texts in the output:
  "No active subscriptions found", "arri login --tenant", "tenant" and
  "personal Microsoft account". The tests ignore line breaks.
- Z1 "a demo run is unchanged": a demo run with an empty demo tenant still
  stops with "No active subscriptions found", and it has no sign-in hint.
- Z2: the help text of `arri login` has "personal Microsoft account" and
  does not have "home tenant". The tests ignore line breaks and case for
  "home tenant".
"""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3b_rulings_z", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)

_NO_SUBSCRIPTIONS = "No active subscriptions found"
_TENANT_HINT = "arri login --tenant"
_PERSONAL = "personal Microsoft account"
_DISABLED = [{"id": "00000000-0000-0000-0000-000000000001", "name": "Judge disabled subscription", "state": "Disabled"}]


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path)


@pytest.fixture
def azure_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, fake_azure=True)


@pytest.fixture
def demo_env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, demo=True)


def _one_line(text: str) -> str:
    return " ".join(text.split())


def _set_subscriptions(env, subscriptions: list) -> None:
    """
    Make the demo tenant give these subscriptions.

    The fake subscription client of the tests reads the demo tenant. Thus
    this change is also the answer of Azure in a scan that is not a demo.
    """
    demo = importlib.import_module("arri.demo")
    env.mp.setattr(demo, "enumerate_subscriptions", lambda *args, **kwargs: [dict(sub) for sub in subscriptions])


@pytest.mark.parametrize("subscriptions", [[], _DISABLED], ids=["empty_list", "only_a_disabled_subscription"])
def test_z1_scan_with_no_enabled_subscription_names_a_different_tenant(azure_env, capsys, subscriptions) -> None:
    env = azure_env
    env.sign_in()
    ident = env.identity
    opens = ident.browser_opens
    _set_subscriptions(env, subscriptions)

    run = sb.run_cli(env, capsys, [], sb.SCAN_INPUT)

    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    assert "subscriptions.list" in env.azure_calls, f"the scan did not ask for the subscriptions: {env.azure_calls}"
    text = _one_line(run.text)
    assert "Traceback" not in text
    assert _NO_SUBSCRIPTIONS in text, run.detail()
    assert _TENANT_HINT in text, f"the output does not have `{_TENANT_HINT}`\n" + run.detail()
    assert _PERSONAL in text, f"the output does not name a {_PERSONAL}\n" + run.detail()
    # The line "Signed in as" also has the word "tenant". Thus examine only
    # the text after the message, without the command.
    advice = text.split(_NO_SUBSCRIPTIONS, 1)[1].replace(_TENANT_HINT, "")
    assert "tenant" in advice, "the output does not name a different tenant\n" + run.detail()
    assert ident.browser_opens == opens, "the scan opened a browser"
    assert env.state_file.is_file(), "the saved sign-in is gone"


def test_z1_demo_run_with_no_subscription_has_no_sign_in_hint(demo_env, capsys) -> None:
    env = demo_env
    _set_subscriptions(env, [])

    run = sb.run_cli(env, capsys, ["--demo"], sb.SCAN_INPUT)

    assert run.exc is None, "the command raised (a traceback for the user)\n" + run.detail()
    assert run.code == 1, run.detail()
    text = _one_line(run.text)
    assert _NO_SUBSCRIPTIONS in text, run.detail()
    assert "arri login" not in text, "a demo run tells the user to sign in\n" + run.detail()
    assert _PERSONAL not in text, run.detail()
    assert env.identity.instances == [], "a demo run built a credential"


def test_z1_demo_run_with_subscriptions_has_no_sign_in_hint(demo_env, capsys) -> None:
    env = demo_env

    run = sb.run_cli(env, capsys, ["--demo"], sb.SCAN_INPUT)

    assert run.exc is None and run.code == 0, run.detail()
    text = _one_line(run.text)
    assert _NO_SUBSCRIPTIONS not in text, run.detail()
    assert _TENANT_HINT not in text, run.detail()
    assert _PERSONAL not in text, run.detail()


def test_z2_login_help_names_a_personal_microsoft_account(env, capsys) -> None:
    run = sb.run_cli(env, capsys, ["login", "--help"])

    assert run.exc is None and run.code == 0, run.detail()
    text = _one_line(run.text)
    assert "--tenant" in text, "the help text does not have the --tenant option\n" + run.detail()
    assert _PERSONAL in text, f"the help text does not name a {_PERSONAL}: {text}"
    assert "home tenant" not in text.lower(), f"the help text still names the home tenant: {text}"
