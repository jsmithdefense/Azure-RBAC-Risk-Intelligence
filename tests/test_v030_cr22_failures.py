"""
Judge tests for v0.3.0, CR-22, section "Failures" (F1 to F6).

No test calls Azure, Microsoft Graph or a model. The errors are real
exceptions of azure-core with a fake HTTP reply. The message of each one
holds a marker and an object ID. No output can show them.

How the judge reads the contract (judge choices, for the builder):
- F1: an error in the preview read of the role definitions does not stop the
  scan. CR-20 N5 still gives the fallback and the notice.
- F1: an error in a later page of a list is an error of the same read.
- F4: a ClientAuthenticationError of the SDK has an HTTP status when Azure
  gave a reply. The kinds auth_code and auth_no_code of the F1 tests are F4.
- F5: the list can fail before the first item or after it.
- F3: the key of the count in the summary of run_analysis has the name of the
  report key, subscriptions_skipped.
- F3: the count is the same when the user selects some of the subscriptions.
- F3: the GUI gives the line also when no subscription is Enabled.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent / "fixtures" / "cr22" / "judge_support.py"
_NAME = "_arri_judge_cr22_support"
if _NAME in sys.modules:
    c22 = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _PATH)
    c22 = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = c22
    _spec.loader.exec_module(c22)

cs, js, pid = c22.cs, c22.js, c22.pid

gui = c22.load("_arri_judge_cr17_gui_base", c22.TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).
S1, S2, S3 = c22.S1, c22.S2, c22.S3
KINDS = sorted(set(c22.REASONS) - set(c22.AUTH_KINDS))
WHERE = ["assignments", "later_page", "definitions"]


def _want(sub: str, kind: str) -> str:
    return c22.read_error(c22.SUB_NAMES[sub], sub, kind)


def _graph(tenant):
    return cs.graph_for(tenant)


def _error_class():
    from arri import main

    found = getattr(main, "SubscriptionReadError", None)
    assert found is not None, "F1: main has no SubscriptionReadError"
    return found


def _no_report(folder) -> None:
    found = [p.name for p in folder.rglob("*") if p.is_file()] if folder.is_dir() else []
    assert not found, f"F1: the failed scan wrote {found}"


# ===========================================================================
# F1. A read of one subscription fails
# ===========================================================================


def test_f1_the_exception_class() -> None:
    assert issubclass(_error_class(), RuntimeError)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("sub", [S1, S3], ids=["first", "later"])
def test_f1_run_scan_raises_the_exact_text(monkeypatch, tmp_path, sub, kind) -> None:
    from arri import analysis_api

    tenant = c22.failing(sub, kind)
    reports = cs.seams(monkeypatch, tmp_path, tenant)
    with pytest.raises(_error_class()) as info:
        analysis_api.run_analysis(None, save_report=True)
    assert str(info.value) == _want(sub, kind), f"F1: {info.value}"
    assert info.value.__cause__ is tenant.error, "F1: the cause is not the original exception"
    _no_report(reports)


@pytest.mark.parametrize("where", WHERE)
def test_f1_each_read_of_the_subscription(monkeypatch, tmp_path, where) -> None:
    from arri import analysis_api

    reports = cs.seams(monkeypatch, tmp_path, c22.failing(S2, "forbidden", where))
    with pytest.raises(_error_class()) as info:
        analysis_api.run_analysis(None, save_report=True)
    assert str(info.value) == _want(S2, "forbidden"), f"F1: {where}: {info.value}"
    _no_report(reports)


def test_f1_the_preview_read_still_has_its_fallback(monkeypatch, tmp_path) -> None:
    tenant = c22.failing(S2, "forbidden", "preview")
    run = cs.scan(monkeypatch, tmp_path, tenant)
    assert run.result["summary"]["condition_note"] == cs.NOTE, "F1/N5: the notice"
    assert run.principal(c22.P(1))["access_tier"] == "change_access"
    c22.no_raw_text(json.dumps(run.result) + json.dumps(run.report), "the result")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("sub", [S1, S3], ids=["first", "later"])
def test_f1_cli(monkeypatch, tmp_path, capsys, sub, kind) -> None:
    _error_class()
    tenant = c22.failing(sub, kind)
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, _graph(tenant))
    assert run.code == 1, f"F2: the exit code is {run.code}"
    assert _want(sub, kind) in c22.flat(run.out + run.err), f"F1: {run.err or run.out}"
    assert "Traceback" not in run.out + run.err, "F2: a traceback shows"
    c22.no_raw_text(run.out + run.err, "the CLI")
    assert not run.reports, f"F1: the CLI wrote {run.reports}"


@pytest.mark.parametrize("sub", [S1, S3], ids=["first", "later"])
@pytest.mark.parametrize("kind", ["forbidden", "throttled", "network"])
def test_f1_mcp_tools(monkeypatch, tmp_path, sub, kind) -> None:
    reports = cs.seams(monkeypatch, tmp_path, c22.failing(sub, kind))
    for tool in ("azure_rbac_analyze", "azure_rbac_most_access"):
        out = cs.mcp(lambda c, tool=tool: c.call_tool(tool, {}, raise_on_error=False))
        text = " ".join(getattr(x, "text", "") or "" for x in out.content)
        assert out.is_error, f"F1: {tool} gave no error"
        assert _want(sub, kind) in text, f"F1: {tool}: {text}"
        c22.no_raw_text(text, tool)
    _no_report(reports)


@pytest.mark.parametrize("sub", [S1, S3], ids=["first", "later"])
@pytest.mark.parametrize("kind", ["forbidden", "throttled", "network"])
def test_f1_gui_job(ctx, sub, kind) -> None:
    tenant = c22.failing(sub, kind)
    api = c22.gui_api(ctx, tenant, _graph(tenant))
    gui._sub_list(api.list_subscriptions())
    assert api.start_scan(list(c22.SUB_NAMES))["ok"] is True
    end = gui._wait(api)
    assert end["state"] == "error", f"F1: the job ended with {end}"
    # The GUI puts "The scan did not complete: " before the text, as before.
    assert end["error"].endswith(_want(sub, kind)), f"F1: {end['error']}"
    c22.no_raw_text(json.dumps(end), "the GUI")
    assert api.results().get("ok") is False, "F1: the failed scan gave a result"
    _no_report(ctx.reports)


# ===========================================================================
# F2. The sign-in fails during the scan
# ===========================================================================


def _cli_sign_in_error(monkeypatch, tmp_path, capsys, tenant, at_the_list: bool):
    if at_the_list:
        def broken():
            raise c22.azure_error("sign_in")

        tenant.subscription_list = broken
    return js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, _graph(tenant))


def _error_line(run) -> str:
    lines = [x.strip() for x in (run.out + "\n" + run.err).splitlines() if c22.SIGN_IN_PREFIX in x]
    assert len(lines) == 1, f"F2: the CLI shows {len(lines)} sign-in errors; the code is {run.code}"
    return lines[0]


@pytest.mark.parametrize("sub", [S1, S3], ids=["first", "later"])
@pytest.mark.parametrize("where", WHERE)
def test_f2_cli_gives_the_text_of_the_subscription_list(monkeypatch, tmp_path, capsys, sub, where) -> None:
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir()
    old = _cli_sign_in_error(monkeypatch, tmp_path / "a", capsys, c22.failing(sub, "sign_in"), True)
    new = _cli_sign_in_error(monkeypatch, tmp_path / "b", capsys, c22.failing(sub, "sign_in", where), False)
    assert _error_line(new) == _error_line(old), f"F2: {_error_line(new)!r}"
    assert old.code == new.code == 1, f"F2: the exit codes are {old.code} and {new.code}"
    assert "Traceback" not in new.out + new.err, "F2: a traceback shows"
    assert "could not read the subscription" not in new.out + new.err, "F2: this is not the F1 error"
    assert not new.reports, f"F2: the CLI wrote {new.reports}"


def test_f2_run_scan_does_not_hide_the_sign_in_error(monkeypatch, tmp_path) -> None:
    from azure.core.exceptions import ClientAuthenticationError

    from arri import analysis_api

    reports = cs.seams(monkeypatch, tmp_path, c22.failing(S2, "sign_in"))
    with pytest.raises(Exception) as info:
        analysis_api.run_analysis(None, save_report=True)
    assert "could not read the subscription" not in str(info.value), f"F1: {info.value!r}"
    chain = [info.value, info.value.__cause__, info.value.__context__]
    assert any(isinstance(e, ClientAuthenticationError) for e in chain), f"F2: {info.value!r}"
    _no_report(reports)


# ===========================================================================
# F4. Azure refuses the token for one subscription
# ===========================================================================


@pytest.mark.parametrize("where", WHERE)
@pytest.mark.parametrize("kind", c22.AUTH_KINDS)
@pytest.mark.parametrize("sub", [S1, S3], ids=["first", "later"])
def test_f4_a_401_names_the_subscription(monkeypatch, tmp_path, sub, kind, where) -> None:
    from arri import analysis_api

    tenant = c22.failing(sub, kind, where)
    reports = cs.seams(monkeypatch, tmp_path, tenant)
    with pytest.raises(_error_class()) as info:
        analysis_api.run_analysis(None, save_report=True)
    assert str(info.value) == _want(sub, kind), f"F4: {info.value}"
    assert info.value.__cause__ is tenant.error, "F4: the cause is not the original exception"
    _no_report(reports)


@pytest.mark.parametrize("kind", c22.AUTH_KINDS)
def test_f4_cli(monkeypatch, tmp_path, capsys, kind) -> None:
    tenant = c22.failing(S2, kind)
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, _graph(tenant))
    assert _want(S2, kind) in c22.flat(run.out + run.err), f"F4: the CLI (exit code {run.code}): {run.err or run.out[-800:]}"
    assert run.code == 1, f"F4: the exit code is {run.code}"
    assert c22.SIGN_IN_PREFIX not in run.out + run.err, "F4: the CLI shows the text of the sign-in"
    c22.no_raw_text(run.out + run.err, "the CLI")
    assert not run.reports, f"F4: the CLI wrote {run.reports}"


def test_f4_mcp_and_gui(ctx, monkeypatch, tmp_path) -> None:
    tenant = c22.failing(S2, "auth_code")
    api = c22.gui_api(ctx, tenant, _graph(tenant))
    gui._sub_list(api.list_subscriptions())
    assert api.start_scan(list(c22.SUB_NAMES))["ok"] is True
    end = gui._wait(api)
    assert end["state"] == "error" and end["error"].endswith(_want(S2, "auth_code")), f"F4: the GUI: {end}"
    c22.no_raw_text(json.dumps(end), "the GUI")
    cs.seams(monkeypatch, tmp_path / "mcp", c22.failing(S2, "auth_code"))
    text = _tool_error("azure_rbac_analyze")
    assert _want(S2, "auth_code") in text, f"F4: the MCP tool: {text}"
    c22.no_raw_text(text, "the MCP tool")


# ===========================================================================
# F5. The subscription list fails, or explain_role
# ===========================================================================

LIST_KINDS = ["forbidden", "network", "no_code", "throttled"]


def _tool_error(tool: str, **arguments) -> str:
    out = cs.mcp(lambda c: c.call_tool(tool, arguments, raise_on_error=False))
    assert out.is_error, f"F5: {tool} gave no error"
    return " ".join(getattr(x, "text", "") or "" for x in out.content)


@pytest.mark.parametrize("kind", LIST_KINDS)
def test_f5_cli_the_subscription_list(monkeypatch, tmp_path, capsys, kind) -> None:
    tenant = c22.broken_list(monkeypatch, kind)
    try:
        run = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, js.FakeGraph())
    except type(c22.azure_error(kind)) as exc:
        pytest.fail(f"F5: the CLI stops with a traceback of {type(exc).__name__}")
    assert c22.list_error(kind) in c22.flat(run.out + run.err), f"F5: {run.err or run.out}"
    assert run.code == 1, f"F5: the exit code is {run.code}"
    c22.no_raw_text(run.out + run.err, "the CLI")
    assert not run.reports


@pytest.mark.parametrize("kind", LIST_KINDS)
def test_f5_gui_the_subscription_list(ctx, kind) -> None:
    out = c22.gui_api(ctx, c22.broken_list(ctx.mp, kind), js.FakeGraph()).list_subscriptions()
    assert out["ok"] is False and out["error"] == c22.list_error(kind), f"F5: {out}"


def test_f5_gui_the_list_fails_at_the_scan(ctx) -> None:
    """The first list is good. The list at the start of the scan fails."""
    tenant = c22.broken_list(ctx.mp, "network")
    broken = tenant.subscription_list
    tenant.subscription_list = lambda: [dict(s) for s in tenant.subscriptions]
    api = c22.gui_api(ctx, tenant, _graph(tenant))
    gui._sub_list(api.list_subscriptions())
    tenant.subscription_list = broken
    assert api.start_scan([S1])["ok"] is True
    end = gui._wait(api)
    assert end["state"] == "error" and end["error"].endswith(c22.list_error("network")), f"F5: {end}"


@pytest.mark.parametrize("kind", LIST_KINDS)
def test_f5_mcp_the_subscription_list(monkeypatch, tmp_path, kind) -> None:
    cs.seams(monkeypatch, tmp_path, c22.broken_list(monkeypatch, kind))
    for tool, args in (("azure_rbac_analyze", {}), ("azure_rbac_most_access", {}), ("azure_rbac_explain_role", {"role_name": "Reader"})):
        text = _tool_error(tool, **args)
        assert c22.list_error(kind) in text, f"F5: {tool}: {text}"
        c22.no_raw_text(text, tool)


def test_f5_a_sign_in_error_of_the_list_keeps_its_text(monkeypatch, tmp_path, capsys) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, c22.broken_list(monkeypatch, "sign_in"), js.FakeGraph())
    assert run.code == 1 and "judge: the sign-in expired" in _error_line(run), f"F5: {run.err}"
    assert "could not list the subscriptions" not in run.out + run.err, "F5: this is an error of the sign-in"


@pytest.mark.parametrize("kind", LIST_KINDS)
def test_f5_explain_role(monkeypatch, tmp_path, kind) -> None:
    from arri import analysis_api

    tenant = c22.failing(S2, kind, "definitions")
    cs.seams(monkeypatch, tmp_path, tenant)
    want = c22.role_error("judge-sub-two", S2, kind)
    with pytest.raises(Exception) as info:
        analysis_api.explain_role("Reader", S2)
    assert str(info.value) == want, f"F5: {type(info.value).__name__}"
    text = _tool_error("azure_rbac_explain_role", role_name="Reader", subscription_id=S2)
    assert want in text, f"F5: the MCP tool: {text}"
    c22.no_raw_text(text, "azure_rbac_explain_role")


# ===========================================================================
# F6. Azure refuses the token for the subscription list, or for explain_role
# ===========================================================================


@pytest.mark.parametrize("kind", c22.AUTH_KINDS)
def test_f6_cli_the_subscription_list(monkeypatch, tmp_path, capsys, kind) -> None:
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, c22.broken_list(monkeypatch, kind), js.FakeGraph())
    assert c22.list_error(kind) in c22.flat(run.out + run.err), f"F6: {run.err or run.out}"
    assert run.code == 1, f"F6: the exit code is {run.code}"
    assert c22.SIGN_IN_PREFIX not in run.out + run.err and "network connection" not in run.out + run.err, f"F6: {run.err}"
    c22.no_raw_text(run.out + run.err, "the CLI")


@pytest.mark.parametrize("kind", c22.AUTH_KINDS)
def test_f6_gui_the_subscription_list(ctx, kind) -> None:
    out = c22.gui_api(ctx, c22.broken_list(ctx.mp, kind), js.FakeGraph()).list_subscriptions()
    assert out["ok"] is False and out["error"] == c22.list_error(kind), f"F6: {out}"


@pytest.mark.parametrize("kind", c22.AUTH_KINDS)
def test_f6_mcp_the_subscription_list(monkeypatch, tmp_path, kind) -> None:
    cs.seams(monkeypatch, tmp_path, c22.broken_list(monkeypatch, kind))
    for tool, args in (("azure_rbac_analyze", {}), ("azure_rbac_most_access", {}), ("azure_rbac_explain_role", {"role_name": "Reader"})):
        text = _tool_error(tool, **args)
        assert c22.list_error(kind) in text, f"F6: {tool}: {text}"
        c22.no_raw_text(text, tool)


@pytest.mark.parametrize("kind", c22.AUTH_KINDS)
def test_f6_explain_role(monkeypatch, tmp_path, kind) -> None:
    from arri import analysis_api

    cs.seams(monkeypatch, tmp_path, c22.failing(S2, kind, "definitions"))
    want = c22.role_error("judge-sub-two", S2, kind)
    with pytest.raises(Exception) as info:
        analysis_api.explain_role("Reader", S2)
    assert str(info.value) == want, f"F6: {type(info.value).__name__}"
    text = _tool_error("azure_rbac_explain_role", role_name="Reader", subscription_id=S2)
    assert want in text, f"F6: the MCP tool: {text}"
    c22.no_raw_text(text, "azure_rbac_explain_role")


def test_f6_without_a_status_the_texts_stay(ctx, monkeypatch, tmp_path) -> None:
    """The text of the CLI is in test_f5_a_sign_in_error_of_the_list_keeps_its_text."""
    from azure.core.exceptions import ClientAuthenticationError

    from arri import analysis_api

    out = c22.gui_api(ctx, c22.broken_list(ctx.mp, "sign_in"), js.FakeGraph()).list_subscriptions()
    assert out == {"ok": False, "error": "ARRI cannot list the subscriptions: judge: the sign-in expired"}, f"F6: {out}"
    cs.seams(monkeypatch, tmp_path / "role", c22.failing(S2, "sign_in", "definitions"))
    with pytest.raises(ClientAuthenticationError) as info:
        analysis_api.explain_role("Reader", S2)
    assert "judge: the sign-in expired" in str(info.value), f"F6: {info.value}"


# ===========================================================================
# F3. Subscriptions with an other state
# ===========================================================================


@pytest.mark.parametrize(
    ("states", "enabled", "skipped"),
    [
        (["Enabled", "Disabled", "Enabled", "Warned", "PastDue", "Deleted"], 2, 4),
        (["Enabled"], 1, 0),
        (["Disabled"], 0, 1),
        ([], 0, 0),
    ],
)
def test_f3_enumerate_subscriptions(monkeypatch, states, enabled, skipped) -> None:
    import azure.mgmt.subscription as package

    from arri import rbac_collector

    monkeypatch.setattr(package, "SubscriptionClient", c22.fake_subscription_client(states))
    found = rbac_collector.enumerate_subscriptions(js.FakeCredential())
    assert isinstance(found, list) and len(found) == enabled, found
    assert all(s["state"] == "Enabled" and set(s) == {"id", "name", "state"} for s in found), found
    assert getattr(found, "skipped", None) == skipped, f"F3: the attribute skipped is {getattr(found, 'skipped', None)}"


def _tenant(skipped=None, subs: int = 2):
    tenant = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")][:subs])
    if subs:
        tenant.add(c22.P(1), "User", "Owner", js.sub_scope(S1))
    return tenant if skipped is None else c22.with_skipped(tenant, skipped)


@pytest.mark.parametrize("skipped", [None, 0, 1, 4])
def test_f3_summary_and_report(monkeypatch, tmp_path, skipped) -> None:
    tenant = _tenant(skipped)
    result, report, _ = c22.scan(monkeypatch, tmp_path, tenant, _graph(tenant), save_report=True)
    assert result["summary"].get("subscriptions_skipped") == (skipped or 0), f"F3: {result['summary']}"
    assert report["metadata"].get("subscriptions_skipped") == (skipped or 0), f"F3: {report['metadata']}"
    assert result["summary"]["subscriptions_analyzed"] == 2, "F3: a skipped subscription counts as analyzed"


def test_f3_the_count_stays_when_the_user_selects_one(monkeypatch, tmp_path) -> None:
    from arri import analysis_api

    cs.seams(monkeypatch, tmp_path, _tenant(3))
    summary = analysis_api.run_analysis([S1], save_report=False)["summary"]
    assert (summary["subscriptions_analyzed"], summary.get("subscriptions_skipped")) == (1, 3), f"F3: {summary}"


def test_f3_mcp_result(monkeypatch, tmp_path) -> None:
    cs.seams(monkeypatch, tmp_path, _tenant(2))
    data, _ = cs.mcp_tool("azure_rbac_analyze")
    assert data["summary"].get("subscriptions_skipped") == 2, f"F3: {data['summary']}"


@pytest.mark.parametrize("skipped", [None, 0, 1, 4])
def test_f3_cli_line_below_the_list(monkeypatch, tmp_path, capsys, skipped) -> None:
    tenant = _tenant(skipped)
    run = js.run_cli_fake(monkeypatch, tmp_path, capsys, tenant, _graph(tenant))
    text = run.out + run.err
    if not skipped:
        assert "state is not Enabled" not in text, "F3: a line with no skipped subscription"
    else:
        line = c22.skipped_line(skipped)
        assert c22.flat(run.out).count(line) == 1, f"F3: {run.out[:1500]}"
        rows = [m.start() for m in re.finditer(r"(?m)^.*\bjudge-sub-(?:one|two)\b", run.out)][:2]
        at = run.out.index(line.split(",")[0])
        assert len(rows) == 2 and at > rows[-1], "F3: the line is not below the list"
        assert at < run.out.index("TENANT-LEVEL ACCESS SUMMARY"), "F3: the line comes after the scan"
    assert run.report()["metadata"].get("subscriptions_skipped") == (skipped or 0), "F3: the report"


@pytest.mark.parametrize("skipped", [None, 0, 1, 3])
def test_f3_no_enabled_subscription(monkeypatch, tmp_path, capsys, skipped) -> None:
    from arri import analysis_api

    tenant = _tenant(skipped, subs=0)
    reports = cs.seams(monkeypatch, tmp_path, tenant)
    with pytest.raises(RuntimeError) as info:
        analysis_api.run_analysis(None, save_report=True)
    assert analysis_api.NO_SUBSCRIPTIONS_TEXT in str(info.value)
    (tmp_path / "cli").mkdir()
    run = js.run_cli_fake(monkeypatch, tmp_path / "cli", capsys, tenant, js.FakeGraph())
    for label, text in (("run_analysis", str(info.value)), ("the CLI", run.out + run.err)):
        if skipped:
            assert c22.skipped_line(skipped) in c22.flat(text), f"F3: {label}: {text}"
        else:
            assert "state is not Enabled" not in text, f"F3: {label}: {text}"
    _no_report(reports)


@pytest.mark.parametrize("skipped", [None, 0, 1, 4])
def test_f3_gui_bridge(ctx, skipped) -> None:
    tenant = _tenant(skipped)
    out = c22.gui_api(ctx, tenant, _graph(tenant)).list_subscriptions()
    assert out["ok"] is True and len(out["subscriptions"]) == 2, out
    assert out.get("skipped") == (skipped or 0) and not isinstance(out["skipped"], bool), f"F3: {out}"


def test_f3_gui_bridge_with_no_enabled_subscription(ctx) -> None:
    """The bridge gives the number or the line, so that the page can show it."""
    tenant = _tenant(2, subs=0)
    out = c22.gui_api(ctx, tenant, js.FakeGraph()).list_subscriptions()
    if out.get("ok") is True:
        assert (out["subscriptions"], out.get("skipped")) == ([], 2), f"F3: {out}"
    else:
        assert c22.skipped_line(2) in out["error"], f"F3: {out}"


def test_f3_demo_has_no_skipped_subscription(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    assert run.result["summary"].get("subscriptions_skipped") == 0, f"F3: {run.result['summary']}"
