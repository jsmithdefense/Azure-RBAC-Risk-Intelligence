"""
Stage 3a judge tests for contract section F (fixes from the independent code
review), F1 to F7.

The tests run in-process with judge_support.Isolation (no user Azure, LLM or
ARRI variables, ARRI_REPORTS_DIR in a temporary folder, the stage 2 guard
with loopback only, no AuthorizationManagementClient), or in a guarded
`arri --demo` subprocess. A fake model on 127.0.0.1 takes the model calls.
No test calls Azure, uses the real network, or reads LLM_API_KEY.

How the judge reads the contract:
- F1 "no model call": urllib.request.urlopen and OpenerDirector.open are
  replaced with recorders that fail the test. The test does not depend only
  on the guard. "The model name ... still come from ... the config file":
  with only LLM_BASE_URL set, the model is the model of the packaged
  config/llm.json.
- F2 "wrong shape": a JSON list body, "choices" that is a string, and a
  choice that is a string. "content that is not a string": a list and a
  number. "written to the report file before the next model call starts":
  when the fake model gets a request, it reads the report file. Each
  principal that was done before must already be in the file.
- F3 "names the folder": the message holds the folder path (as set, or
  resolved). Two failure cases: a folder with mode 0o500 (skipped as root)
  and a path that is a file.
- F4: the PDF bytes hold no "/URI". The markup text shows as plain text in
  the decoded page streams. reportlab can split escaped text into more than
  one text operator, so the check joins the text of all operators first. The bad strings go into every subscription name
  in the report, into a subscription id on the title page, and into a
  principal name.
- F5: the host table uses clear cases only. Edge cases where the result of
  `ipaddress` changes between Python versions (IPv4-mapped IPv6,
  100.64.0.0/10, link-local) are not in the table.
- F6: the contract gives no signature for save_enrichment. Thus the tests
  check that it exists, and test its behavior through enrich_report, which
  saves each principal (F2). A failure is injected in os.replace. To make
  the race of two threads certain, os.replace waits 0.2 s before it
  operates.
- F7: with resolve_names=False, every Group in the saved report has
  member_count None, equal to group_member_count in the tool result. With
  resolve_names=True they are equal too.
"""

from __future__ import annotations

import copy
import importlib
import importlib.util
import json
import os
import threading
import time
import urllib.request
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_SUPPORT = _HERE / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_3a_fixes", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

# Use the MCP helpers of the stage 3a MCP tests (call, call_ok, call_error).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_3a", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

from arri.llm_client import LLMConfig, LLMError  # noqa: E402

_ANALYZE = "azure_rbac_analyze"
_ENRICH = "azure_rbac_enrich"
_EXPORT = "azure_rbac_export_pdf"
_NO_MODEL = "No AI model is configured"


def _engine():
    return importlib.import_module("arri.engine")


@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


def _fake_cfg(fake) -> LLMConfig:
    return LLMConfig(base_url=fake.base_url, model=js.FAKE_MODEL_NAME, max_tokens=777, timeout_seconds=30)


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _done(path: Path) -> set[str]:
    """Give the ids of the principals that have a capability_summary in the file."""
    try:
        data = _read(path)
    except Exception:
        return {"<unreadable>"}
    return {p["id"] for p in data["principals"] if p.get("capability_summary")}


# ---------------------------------------------------------------------------
# F1: the MCP server sends only to an endpoint the operator set
# ---------------------------------------------------------------------------


class _NoHttp:
    """Recorders for urllib. A call is a test failure."""

    def __init__(self, mp):
        self.calls: list[str] = []
        calls = self.calls

        def urlopen(url, *args, **kwargs):
            calls.append(getattr(url, "full_url", str(url)))
            raise AssertionError("judge: urllib.request.urlopen was called")

        def opener_open(self_, url, *args, **kwargs):
            calls.append(getattr(url, "full_url", str(url)))
            raise AssertionError("judge: OpenerDirector.open was called")

        mp.setattr(urllib.request, "urlopen", urlopen)
        mp.setattr(urllib.request.OpenerDirector, "open", opener_open)


def _assert_no_model_error(iso, report_id: str) -> None:
    http = _NoHttp(iso.mp)
    for dry_run in (True, False):
        text = mt.call_error(_ENRICH, {"report_id": report_id, "dry_run": dry_run})
        assert _NO_MODEL in text, f"dry_run={dry_run}: {text}"
        assert "LLM_BASE_URL" in text, f"dry_run={dry_run}: the error does not name LLM_BASE_URL: {text}"
    assert http.calls == [], f"an HTTP request was made: {http.calls}"
    for p in _read(iso.reports / f"{report_id}.json")["principals"]:
        assert "capability_summary" not in p


def test_f1_default_install_has_no_model(iso) -> None:
    path, _ = mt._report(iso)
    # Default install: no LLM_ variable (Isolation removes them) and no
    # ARRI_LLM_CONFIG. The packaged config/llm.json has a base_url, but it
    # does not count for the MCP server.
    iso.mp.delenv("ARRI_LLM_CONFIG", raising=False)
    _assert_no_model_error(iso, path.stem)


def test_f1_empty_llm_base_url_has_no_model(iso) -> None:
    path, _ = mt._report(iso)
    iso.mp.delenv("ARRI_LLM_CONFIG", raising=False)
    iso.mp.setenv("LLM_BASE_URL", "")
    _assert_no_model_error(iso, path.stem)


@pytest.mark.parametrize("body", [{"model": "m"}, {"base_url": "", "model": "m"}, {"base_url": "   ", "model": "m"}])
def test_f1_config_file_without_base_url_has_no_model(iso, body) -> None:
    path, _ = mt._report(iso)
    cfg = iso.tmp / "llm_judge.json"
    cfg.write_text(json.dumps(body), encoding="utf-8")
    iso.mp.setenv("ARRI_LLM_CONFIG", str(cfg))
    _assert_no_model_error(iso, path.stem)


def test_f1_llm_base_url_with_llm_model_is_a_model(iso) -> None:
    # Stage 3c, A1: the packaged config/llm.json gives no model. Thus the
    # operator sets LLM_MODEL together with LLM_BASE_URL.
    path, report = mt._report(iso)
    iso.mp.delenv("ARRI_LLM_CONFIG", raising=False)
    model_name = js.FAKE_MODEL_NAME
    with js.FakeModel() as fake:
        iso.fake = fake
        iso.mp.setenv("LLM_BASE_URL", fake.base_url)
        iso.mp.setenv("LLM_MODEL", model_name)
        plan = mt.call_ok(_ENRICH, {"report_id": path.stem, "principal_ids": [js.DEMO_OWNER_ID]})
        assert plan["model"] == model_name, f"plan model {plan['model']!r}"
        assert fake.base_url in plan["endpoint"], plan["endpoint"]
        assert fake.requests == []
        data = mt.call_ok(_ENRICH, {"report_id": path.stem, "principal_ids": [js.DEMO_OWNER_ID], "dry_run": False})
        assert data["errors"] == {}, data["errors"]
        assert [r["body"]["model"] for r in fake.requests] == [model_name]


def test_f1_config_file_with_base_url_is_a_model(iso) -> None:
    path, _ = mt._report(iso)
    with js.FakeModel() as fake:
        iso.use_model(fake)
        plan = mt.call_ok(_ENRICH, {"report_id": path.stem})
        assert plan["model"] == js.FAKE_MODEL_NAME
        assert fake.requests == []


def test_f1_prompt_works_in_default_install(iso) -> None:
    path, _ = mt._report(iso)
    iso.mp.delenv("ARRI_LLM_CONFIG", raising=False)
    http = _NoHttp(iso.mp)
    text = mt._prompt_text(mt._prompt({"report_id": path.stem}))
    assert mt.INSIGHT_PROMPT in text
    assert http.calls == []


def test_f1_cli_has_no_model_with_the_packaged_file() -> None:
    # Stage 3c, A1: no ARRI_LLM_CONFIG and no LLM_ variable: the CLI has no
    # model. It prints the "no model" line, and it does not show the selection.
    run = js.run_demo(js.SUBS_ALL + "N\nN\n", llm_config=None)
    assert run.returncode == 0, run.detail()
    assert "AI ENRICHMENT SELECTION" not in run.stdout, run.detail()
    assert _NO_MODEL in run.stdout, run.detail()
    assert not js.bad_network_events(run.events)


# ---------------------------------------------------------------------------
# F2: a bad model reply is a per-principal error
# ---------------------------------------------------------------------------

_BAD_MODES = ["non_json_body", "json_list_body", "choices_not_list", "choice_not_dict", "content_list", "content_number"]


@pytest.mark.parametrize("mode", _BAD_MODES)
def test_f2_complete_json_raises_llmerror(iso, mode) -> None:
    from arri.llm_client import complete_json

    pid = js.DEMO_STACKER_ID
    with js.FakeModel(reply_modes={pid: mode}) as fake:
        iso.fake = fake
        with pytest.raises(LLMError):
            complete_json(_fake_cfg(fake), "judge system", json.dumps({"principal_id": pid}))
        assert len(fake.requests) == 1


@pytest.mark.parametrize("mode", _BAD_MODES)
def test_f2_enrich_report_bad_reply_for_second_principal(iso, mode) -> None:
    engine = _engine()
    path, _ = mt._report(iso)
    ids = [js.DEMO_OWNER_ID, js.DEMO_STACKER_ID, js.DEMO_CI_ID]
    with js.FakeModel(reply_modes={js.DEMO_STACKER_ID: mode}) as fake:
        iso.fake = fake
        result = engine.enrich_report(str(path), ids, _fake_cfg(fake))
        assert len(fake.requests) == 3
    assert set(result["errors"]) == {js.DEMO_STACKER_ID}, result["errors"]
    assert str(result["errors"][js.DEMO_STACKER_ID]).strip()
    assert sorted(result["enriched"]) == sorted([js.DEMO_OWNER_ID, js.DEMO_CI_ID])
    assert _done(path) == {js.DEMO_OWNER_ID, js.DEMO_CI_ID}, _done(path)


def test_f2_each_result_is_saved_before_next_call(iso) -> None:
    engine = _engine()
    path, _ = mt._report(iso)
    ids = [js.DEMO_OWNER_ID, js.DEMO_STACKER_ID, js.DEMO_CI_ID]
    seen: list[tuple[str, set[str]]] = []

    def on_request(payload):
        seen.append((payload["principal_id"], _done(path)))

    with js.FakeModel(reply_modes={js.DEMO_STACKER_ID: "non_json_body"}, on_request=on_request) as fake:
        iso.fake = fake
        engine.enrich_report(str(path), ids, _fake_cfg(fake))
    order = [pid for pid, _ in seen]
    assert sorted(order) == sorted(ids), order
    ok_before: set[str] = set()
    for pid, in_file in seen:
        assert ok_before <= in_file, (
            f"when the call for {pid} started, the file had {sorted(in_file)}, "
            f"but these were done: {sorted(ok_before)}"
        )
        if pid != js.DEMO_STACKER_ID:
            ok_before.add(pid)


def test_f2_other_exception_does_not_lose_earlier_results(iso) -> None:
    engine = _engine()
    path, _ = mt._report(iso)
    real = engine.enrich_principal
    at_failure: list[set[str]] = []

    def flaky(report_principal, sub_id_to_name, cfg):
        if report_principal["id"] == js.DEMO_CI_ID:
            at_failure.append(_done(path))
            raise RuntimeError("judge: a non-LLMError failure")
        return real(report_principal, sub_id_to_name, cfg)

    iso.mp.setattr(engine, "enrich_principal", flaky)
    ids = [js.DEMO_OWNER_ID, js.DEMO_STACKER_ID, js.DEMO_CI_ID]
    with js.FakeModel() as fake:
        iso.fake = fake
        result = engine.enrich_report(str(path), ids, _fake_cfg(fake))
    assert at_failure, "enrich_report did not call engine.enrich_principal for the third principal"
    assert {js.DEMO_OWNER_ID, js.DEMO_STACKER_ID} <= at_failure[0], (
        f"earlier results were not in the file before the failure: {sorted(at_failure[0])}"
    )
    assert set(result["errors"]) == {js.DEMO_CI_ID}, result["errors"]
    assert "judge: a non-LLMError failure" in str(result["errors"][js.DEMO_CI_ID])
    assert _done(path) == {js.DEMO_OWNER_ID, js.DEMO_STACKER_ID}


def test_f2_mcp_enrich_bad_reply_is_not_a_tool_error(iso) -> None:
    path, _ = mt._report(iso)
    with js.FakeModel(reply_modes={js.DEMO_STACKER_ID: "content_list"}) as fake:
        iso.use_model(fake)
        data = mt.call_ok(
            _ENRICH,
            {"report_id": path.stem, "principal_ids": [js.DEMO_OWNER_ID, js.DEMO_STACKER_ID], "dry_run": False},
        )
    assert set(data["errors"]) == {js.DEMO_STACKER_ID}, data["errors"]
    assert data["enriched"] == [js.DEMO_OWNER_ID]


# ---------------------------------------------------------------------------
# F3: reports folder
# ---------------------------------------------------------------------------


def test_f3_reports_dir_expands_tilde(iso) -> None:
    engine = _engine()
    home = iso.tmp / "home"
    home.mkdir()
    iso.mp.setenv("HOME", str(home))
    iso.mp.setenv("ARRI_REPORTS_DIR", "~/arri-reports")
    assert engine.reports_dir() == home / "arri-reports", engine.reports_dir()


def test_f3_analyze_writes_to_tilde_folder(iso) -> None:
    home = iso.tmp / "home"
    home.mkdir()
    iso.mp.setenv("HOME", str(home))
    iso.mp.setenv("ARRI_REPORTS_DIR", "~/arri-reports")
    data = mt.call_ok(_ANALYZE, {"top_n": 2})
    assert data.get("report_id"), data.get("report_error")
    path = mt._resolve(data["report_path"])
    assert path.parent.resolve() == (home / "arri-reports").resolve(), path
    assert path.is_file()
    assert not (iso.cwd / "~").exists(), "a folder named '~' was made"
    assert "report_error" not in data


def _assert_report_error(data: dict, folder: Path) -> None:
    assert set(mt._ANALYZE_TODAY_KEYS) <= set(data), sorted(data)
    assert data["principals"], "the analysis is missing"
    assert data.get("report_id") is None and "report_id" in data, data.get("report_id")
    assert data.get("report_path") is None and "report_path" in data, data.get("report_path")
    message = data.get("report_error")
    assert isinstance(message, str) and message.strip(), f"report_error: {message!r}"
    names = {str(folder), str(folder.resolve()), os.path.realpath(folder)}
    assert any(n in message for n in names), f"report_error does not name {folder}: {message}"


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root can write a 0o500 folder")
def test_f3_analyze_unwritable_folder(iso) -> None:
    folder = iso.tmp / "locked"
    folder.mkdir()
    iso.mp.setenv("ARRI_REPORTS_DIR", str(folder))
    os.chmod(folder, 0o500)
    try:
        data = mt.call_ok(_ANALYZE, {"top_n": 2})
    finally:
        os.chmod(folder, 0o700)
    _assert_report_error(data, folder)
    assert list(folder.iterdir()) == []


def test_f3_analyze_folder_is_a_file(iso) -> None:
    target = iso.tmp / "not-a-folder"
    target.write_text("judge", encoding="utf-8")
    iso.mp.setenv("ARRI_REPORTS_DIR", str(target))
    data = mt.call_ok(_ANALYZE, {"top_n": 2})
    _assert_report_error(data, target)
    assert target.read_text(encoding="utf-8") == "judge"


def test_f3_analyze_success_has_no_report_error(iso) -> None:
    data = mt.call_ok(_ANALYZE, {"top_n": 2})
    assert "report_error" not in data, data.get("report_error")
    assert data["report_id"] and data["report_path"]


# ---------------------------------------------------------------------------
# F4: PDF escaping
# ---------------------------------------------------------------------------

_LINK = '<a href="http://example.invalid">x</a>'
_IMG = '<img src="x">'


def _replace_values(value, old: str, new: str):
    if isinstance(value, dict):
        return {k: _replace_values(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_values(v, old, new) for v in value]
    if value == old:
        return new
    return value


def _bad_report(iso, text: str, where: str) -> Path:
    path, report = mt._report(iso)
    if where == "sub_name":
        report = _replace_values(report, "demo-sub-prod", text)
        # Role subscriptions hold names in a list. Replace there too.
        for r in report.get("role_classifications", []):
            if "subscriptions" in r:
                r["subscriptions"] = sorted(text if s == "demo-sub-prod" else s for s in r["subscriptions"])
    elif where == "sub_id":
        report["metadata"]["subscriptions_analyzed"][0]["id"] = text
    elif where == "principal_name":
        report["principals"][0]["name"] = text
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


@pytest.mark.parametrize("where", ["sub_name", "sub_id", "principal_name"])
def test_f4_link_markup_makes_no_link(iso, where) -> None:
    from arri.pdf_report import generate_pdf_report

    path = _bad_report(iso, _LINK, where)
    pdf = mt._resolve(generate_pdf_report(str(path)))
    data = pdf.read_bytes()
    assert data.startswith(b"%PDF")
    assert b"/URI" not in data, f"{where}: the PDF has a link annotation"
    # reportlab can split escaped text at each angle bracket. Thus the check
    # uses the joined text of all text operators.
    assert _LINK in js.pdf_joined_text(data), f"{where}: the markup is not shown as text"


@pytest.mark.parametrize("where", ["sub_name", "sub_id", "principal_name"])
def test_f4_img_markup_does_not_fail(iso, where) -> None:
    from arri.pdf_report import generate_pdf_report

    path = _bad_report(iso, _IMG, where)
    pdf = mt._resolve(generate_pdf_report(str(path)))
    data = pdf.read_bytes()
    assert data.startswith(b"%PDF")
    # reportlab can split escaped text at each angle bracket. Thus the check
    # uses the joined text of all text operators.
    assert _IMG in js.pdf_joined_text(data), f"{where}: the markup is not shown as text"


def test_f4_mcp_export_with_markup(iso) -> None:
    path = _bad_report(iso, _LINK, "sub_name")
    data = mt.call_ok(_EXPORT, {"report_id": path.stem})
    pdf = mt._resolve(data["pdf_path"]).read_bytes()
    assert pdf.startswith(b"%PDF") and b"/URI" not in pdf
    path = _bad_report(iso, _IMG, "sub_name")
    mt.call_ok(_EXPORT, {"report_id": path.stem})


# ---------------------------------------------------------------------------
# F5: local and loopback endpoints
# ---------------------------------------------------------------------------

# host part of the URL -> (is_loopback, is_local)
_HOSTS = [
    ("localhost", True, True),
    ("LocalHost", True, True),
    ("127.0.0.1", True, True),
    ("127.5.6.7", True, True),
    ("[::1]", True, True),
    ("0.0.0.0", True, True),
    ("host.docker.internal", True, True),
    ("10.1.2.3", False, True),
    ("192.168.1.5", False, True),
    ("172.16.0.1", False, True),
    ("172.31.255.254", False, True),
    ("[fd00::1]", False, True),
    ("172.32.0.1", False, False),
    ("8.8.8.8", False, False),
    ("10.example.com", False, False),
    ("192.168.evil.io", False, False),
    ("172.16.evil.io", False, False),
    ("127.0.0.1.nip.io", False, False),
    ("localhost.evil.com", False, False),
    ("openrouter.ai", False, False),
]


@pytest.mark.parametrize("host,loopback,local", _HOSTS)
def test_f5_is_loopback_and_is_local(host, loopback, local) -> None:
    cfg = LLMConfig(base_url=f"http://{host}:8000/v1", model="m")
    assert hasattr(LLMConfig, "is_loopback"), "LLMConfig has no is_loopback"
    assert cfg.is_loopback is loopback, f"{host}: is_loopback={cfg.is_loopback}"
    assert cfg.is_local is local, f"{host}: is_local={cfg.is_local}"


@pytest.mark.parametrize("host,loopback,local", _HOSTS)
def test_f5_plan_data_leaves_machine(iso, host, loopback, local) -> None:
    engine = _engine()
    _, report = mt._report(iso)
    cfg = LLMConfig(base_url=f"http://{host}:8000/v1", model="m")
    plan = engine.enrichment_plan(report, [js.DEMO_OWNER_ID], cfg)
    assert plan["is_local"] is local, f"{host}: is_local={plan['is_local']}"
    assert plan["data_leaves_machine"] is (not loopback), f"{host}: data_leaves_machine={plan['data_leaves_machine']}"
    net = [e for e in iso.events() if e["kind"] in ("connect", "getaddrinfo", "loopback")]
    assert not net, f"the plan used the network: {net[:3]}"


@pytest.mark.parametrize(
    "host,local",
    [("192.168.1.5", True), ("10.example.com", False), ("192.168.evil.io", False)],
)
def test_f5_cli_note_line_follows_is_local(host, local) -> None:
    url = f"http://{host}:8000/v1"
    # Stage 3c, A4: a remote endpoint with no key gives one more question.
    # A fake key keeps the questions of this test the same.
    run = js.run_demo(
        js.SUBS_ALL + "1\nn\nN\nN\n",
        llm_config={"base_url": url, "model": "judge-lan"},
        extra_env={"LLM_API_KEY": "judge-dummy-key-not-a-secret-3a"},
    )
    assert run.returncode == 0, run.detail()
    net = [e for e in run.events if e["kind"] in ("connect", "getaddrinfo", "loopback", "credential")]
    assert not net, f"input n still used the network: {net[:3]}"
    where = "local address" if local else "remote"
    assert f"  judge-lan via {url} ({where})" in run.stdout, js.ai_block(run.stdout)
    note = "  Note: principal names, role names, and scope paths will be sent to this endpoint."
    assert (note in run.stdout) is (not local), js.ai_block(run.stdout)


# ---------------------------------------------------------------------------
# F6: safe report update
# ---------------------------------------------------------------------------


def test_f6_save_enrichment_exists() -> None:
    engine = _engine()
    assert callable(getattr(engine, "save_enrichment", None)), "arri.engine has no save_enrichment"


def test_f6_failed_replace_keeps_old_file(iso) -> None:
    engine = _engine()
    path, _ = mt._report(iso)
    before = path.read_bytes()
    calls: list[tuple[str, str]] = []

    def broken_replace(src, dst, *args, **kwargs):
        calls.append((os.fspath(src), os.fspath(dst)))
        raise OSError("judge: os.replace failed")

    iso.mp.setattr(os, "replace", broken_replace)
    with js.FakeModel() as fake:
        iso.fake = fake
        try:
            engine.enrich_report(str(path), [js.DEMO_OWNER_ID], _fake_cfg(fake))
        except Exception:
            pass  # F6 does not say if the failure is raised or recorded.
        assert len(fake.requests) == 1
    assert calls, "the report was not written through os.replace"
    src, dst = calls[0]
    assert Path(dst).resolve() == path.resolve(), f"os.replace target {dst}"
    assert Path(src).resolve().parent == path.resolve().parent, f"the temporary file {src} is not in the same folder"
    assert Path(src).resolve() != path.resolve()
    assert path.read_bytes() == before, "a failed write changed the old report file"
    json.loads(path.read_text(encoding="utf-8"))


def test_f6_two_threads_keep_both_results(iso) -> None:
    engine = _engine()
    path, _ = mt._report(iso)
    real_replace = os.replace
    replaced: list[str] = []

    def slow_replace(src, dst, *args, **kwargs):
        # Make the time between read and replace long, so that a save
        # without a lock loses the other thread's result.
        replaced.append(os.fspath(dst))
        time.sleep(0.2)
        return real_replace(src, dst, *args, **kwargs)

    iso.mp.setattr(os, "replace", slow_replace)
    results: dict[str, object] = {}

    with js.FakeModel() as fake:
        iso.fake = fake
        cfg = _fake_cfg(fake)
        start = threading.Barrier(2)

        def work(pid: str) -> None:
            start.wait()
            try:
                results[pid] = engine.enrich_report(str(path), [pid], cfg)
            except Exception as exc:  # The test reports it below.
                results[pid] = exc

        threads = [threading.Thread(target=work, args=(pid,)) for pid in (js.DEMO_OWNER_ID, js.DEMO_CI_ID)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
    assert len(results) == 2, f"a thread did not end: {sorted(results)}"
    # Without os.replace the race is not made certain. Thus the test needs it.
    hits = [d for d in replaced if Path(d).resolve() == path.resolve()]
    assert len(hits) >= 2, f"the two saves did not use os.replace on the report: {replaced}"
    for pid, res in results.items():
        assert isinstance(res, dict), f"enrich_report for {pid} raised: {res!r}"
        assert res["enriched"] == [pid], res
    assert _done(path) == {js.DEMO_OWNER_ID, js.DEMO_CI_ID}, (
        f"one thread lost the other's result: {sorted(_done(path))}"
    )


# ---------------------------------------------------------------------------
# F7: member count
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("resolve", [False, True])
def test_f7_member_count_matches_tool_result(iso, resolve) -> None:
    data = mt.call_ok(_ANALYZE, {"top_n": 100, "resolve_names": resolve})
    saved = _read(mt._resolve(data["report_path"]))
    tool = {p["principal_id"]: p for p in data["principals"]}
    groups = [p for p in saved["principals"] if p["type"] == "Group"]
    assert groups, "the demo report has no Group"
    for g in groups:
        expected = tool[g["id"]]["group_member_count"]
        assert g["member_count"] == expected, (
            f"{g['name']}: report member_count {g['member_count']!r}, tool group_member_count {expected!r}"
        )
        if not resolve:
            assert g["member_count"] is None, f"{g['name']}: member_count {g['member_count']!r}"
        else:
            # CR-17 P5, D1 (J11): a count that is not known is null, never 0.
            count = g["member_count"]
            assert count is None or (isinstance(count, int) and not isinstance(count, bool)), (
                f"{g['name']}: member_count {count!r}"
            )
    if resolve:
        # CR-17 D1: the demo has a group with a known count and a group with
        # an unknown count.
        counts = [g["member_count"] for g in groups]
        assert any(isinstance(c, int) for c in counts), counts
        assert any(c is None for c in counts), counts
