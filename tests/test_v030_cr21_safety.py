"""
Judge tests for v0.3.0, CR-21: private report files (Q2) and the tenant ID in
the results of the MCP server (Q3), and long names and failed writes (Q4). The
prompt rule Q1 is in
tests/test_v030_cr20_outputs.py, with the rule N17.

No test calls Azure, Microsoft Graph or a model.

How the judge reads the contract (judge choices, for the builder):
- Q2, "never readable by others during the write": the umask is 0. The judge
  looks at the files of the folder after each Python and C call of the write.
  Each file there (also a temporary file) must have no bit for the group or
  for others from the moment that it exists. A file that was there before can
  keep its old mode only while it has its old content.
- Q2, GUI: the PDF at the path of the save dialog is also a report file that
  ARRI writes. It has mode 600 too.
- Q3: an orphan with no tenant ID keeps its full command, as in the CLI.
- Q3, "each tenant ID": the case is not important, as in the CLI (J12).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cs = _load("_arri_judge_cr20_support", _TESTS / "fixtures" / "cr20" / "judge_support.py")
gui = _load("_arri_judge_cr17_gui_base", _TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

js, pid = cs.js, cs.pid
S1, S2 = cs.S1, cs.S2
posix_only = pytest.mark.skipif(os.name == "nt", reason="Q2: Windows keeps its behavior")


# ===========================================================================
# Q2. Private report files
# ===========================================================================


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.stat(path).st_mode)


@contextmanager
def _umask(value: int):
    before = os.umask(value)
    try:
        yield
    finally:
        os.umask(before)


@contextmanager
def _watch(folder: Path):
    """
    Look at each file of the folder after each call of this thread.

    Give a list. It gets one text for each file that others can read and that
    does not have its old content.
    """
    old = {p.name: p.read_bytes() for p in folder.iterdir() if p.is_file()} if folder.is_dir() else {}
    open_files: list[str] = []
    active = [True]

    def look(frame, event, arg):
        if not active[0] or event not in ("return", "c_return", "c_exception"):
            return
        active[0] = False
        try:
            for entry in os.scandir(folder) if folder.is_dir() else ():
                mode = stat.S_IMODE(entry.stat(follow_symlinks=False).st_mode)
                if not entry.is_file() or not mode & 0o077:
                    continue
                if entry.name in old and Path(entry.path).read_bytes() == old[entry.name]:
                    continue
                text = f"{entry.name} has mode {mode:o}"
                if text not in open_files:
                    open_files.append(text)
        except FileNotFoundError:
            pass  # The file moved between the list and the look.
        finally:
            active[0] = True

    before = sys.getprofile()
    sys.setprofile(look)
    try:
        yield open_files
    finally:
        sys.setprofile(before)


def _scan_for_files(monkeypatch, tmp_path: Path) -> js.Run:
    t = cs.CondTenant([(S1, "judge-sub-one")])
    t.add(pid("21"), "User", cs.OWNER, js.sub_scope(S1))
    t.add(pid("22"), "User", cs.KV_ADMIN, js.sub_scope(S1))
    return cs.scan(monkeypatch, tmp_path, t)


@posix_only
@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077])
def test_q2_json_report_has_mode_600(monkeypatch, tmp_path, umask) -> None:
    with _umask(umask):
        run = _scan_for_files(monkeypatch, tmp_path)
    assert _mode(run.report_path) == 0o600, f"Q2: the JSON report has mode {_mode(run.report_path):o}"
    assert [p.name for p in run.report_path.parent.iterdir()] == [run.report_path.name], "Q2: an other file stays"


@posix_only
def test_q2_json_report_is_never_open(monkeypatch, tmp_path) -> None:
    from arri import analysis_api

    real, found = analysis_api.write_report, []

    def watched(*args, **kwargs):
        with _watch(tmp_path / "reports") as open_files:
            out = real(*args, **kwargs)
        found.append(open_files)
        return out

    monkeypatch.setattr(analysis_api, "write_report", watched)
    with _umask(0):
        _scan_for_files(monkeypatch, tmp_path)
    assert found == [[]], f"Q2: others could read the JSON report during the write: {found}"


@posix_only
@pytest.mark.parametrize("old_mode", [0o600, 0o644, 0o666])
@pytest.mark.parametrize("umask", [0o000, 0o022])
def test_q2_json_report_after_the_ai_step(monkeypatch, tmp_path, umask, old_mode) -> None:
    from arri import engine

    run = _scan_for_files(monkeypatch, tmp_path)
    os.chmod(run.report_path, old_mode)
    results = {pid("21"): "Capability Summary:\n- judge text\n\nIf Compromised:\n- judge text"}
    with _umask(umask), _watch(run.report_path.parent) as open_files:
        engine.save_enrichment(run.report_path, results, model="judge-model")
    saved = json.loads(run.report_path.read_text(encoding="utf-8"))
    assert any(p.get("ai_model") == "judge-model" for p in saved["principals"]), "judge: the AI step saved nothing"
    assert _mode(run.report_path) == 0o600, f"Q2: after the AI step, the report has mode {_mode(run.report_path):o}"
    assert not open_files, f"Q2: others could read a file during the AI step: {open_files}"
    assert len(list(run.report_path.parent.iterdir())) == 1, "Q2: a temporary file stays"


@posix_only
@pytest.mark.parametrize("old_mode", [None, 0o644])
@pytest.mark.parametrize("umask", [0o000, 0o022])
def test_q2_pdf(monkeypatch, tmp_path, umask, old_mode) -> None:
    from arri import pdf_report

    run = _scan_for_files(monkeypatch, tmp_path)
    os.chmod(run.report_path, 0o600)
    target = run.report_path.with_suffix(".pdf")
    if old_mode is not None:
        target.write_bytes(b"judge: an old PDF")
        os.chmod(target, old_mode)
    with _umask(umask), _watch(run.report_path.parent) as open_files:
        made = Path(pdf_report.generate_pdf_report(str(run.report_path)))
    assert made == target and made.read_bytes()[:5] == b"%PDF-", made
    assert _mode(made) == 0o600, f"Q2: the PDF has mode {_mode(made):o}"
    assert not open_files, f"Q2: others could read the PDF during the write: {open_files}"
    assert sorted(p.suffix for p in made.parent.iterdir()) == [".json", ".pdf"], "Q2: a temporary file stays"


@posix_only
def test_q2_cli_demo(monkeypatch, tmp_path, capsys) -> None:
    with _umask(0):
        out = js.run_cli_demo(monkeypatch, tmp_path, capsys)
    (report,) = out.reports
    assert _mode(report) == 0o600, f"Q2: the report of the CLI has mode {_mode(report):o}"


@posix_only
@pytest.mark.parametrize("mode", [0o755, 0o700, 0o770])
def test_q2_the_mode_of_the_folder_stays(monkeypatch, tmp_path, mode) -> None:
    from arri import engine, pdf_report

    reports = tmp_path / "reports"
    reports.mkdir()
    os.chmod(reports, mode)
    run = _scan_for_files(monkeypatch, tmp_path)
    engine.save_enrichment(run.report_path, {pid("21"): "Capability Summary:\n- x"}, model="judge-model")
    pdf_report.generate_pdf_report(str(run.report_path))
    assert _mode(reports) == mode, f"Q2: the mode of the folder changed to {_mode(reports):o}"


@posix_only
def test_q2_a_new_folder_follows_the_umask(monkeypatch, tmp_path) -> None:
    with _umask(0o022):
        run = _scan_for_files(monkeypatch, tmp_path)
    assert _mode(run.report_path.parent) == 0o755, f"Q2: the new folder has mode {_mode(run.report_path.parent):o}"


@posix_only
@pytest.mark.parametrize("old_mode", [None, 0o644])
def test_q2_gui_export(ctx, old_mode) -> None:
    target = ctx.tmp / "export" / "judge.pdf"
    target.parent.mkdir()
    if old_mode is not None:
        target.write_bytes(b"judge: an old PDF")
        os.chmod(target, old_mode)
    with _umask(0):
        api = ctx.api(demo=True, save_dialog=lambda name: str(target))
        gui._demo_scan(api)
        with _watch(target.parent) as open_files:
            result = api.export_pdf()
    assert result == {"ok": True, "path": str(target)}, result
    assert target.read_bytes()[:5] == b"%PDF-"
    assert _mode(target) == 0o600, f"Q2: the exported PDF has mode {_mode(target):o}"
    assert not open_files, f"Q2: others could read the exported PDF during the write: {open_files}"
    for path in ctx.reports.iterdir():
        assert _mode(path) == 0o600, f"Q2: {path.suffix} of the GUI scan has mode {_mode(path):o}"


# ===========================================================================
# Q4. Long file names, and a write that fails
# ===========================================================================

# The letter of a long name. The second one has 2 bytes in UTF-8.
LONG = {"ascii": "j", "two_bytes": "\u00f8"}


def _long_name(kind: str, start: str, end: str) -> str:
    """Give a file name of 250 bytes."""
    letter = LONG[kind]
    free = 250 - len(start) - len(end)
    size = len(letter.encode("utf-8"))
    name = start + "j" * (free % size) + letter * (free // size) + end
    assert len(name.encode("utf-8")) == 250, f"judge: {len(name.encode('utf-8'))} bytes"
    return name


@contextmanager
def _disk_full(limit: int):
    """Each write after this number of bytes of a file fails with OSError."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (soft, hard))


def _names(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []


_AI = {pid("21"): "Capability Summary:\n- judge text"}


@posix_only
@pytest.mark.parametrize("kind", list(LONG))
def test_q4_long_name_of_a_report(monkeypatch, tmp_path, kind) -> None:
    from arri import engine, pdf_report

    run = _scan_for_files(monkeypatch, tmp_path)
    report = run.report_path.rename(run.report_path.with_name(_long_name(kind, "rbac_risk_", ".json")))
    engine.save_enrichment(report, _AI, model="judge-model")
    assert "judge-model" in report.read_text(encoding="utf-8")
    made = Path(pdf_report.generate_pdf_report(str(report)))
    assert made == report.with_suffix(".pdf") and made.read_bytes()[:5] == b"%PDF-"
    assert _mode(report) == _mode(made) == 0o600
    assert len(_names(report.parent)) == 2, "Q4: a temporary file stays"


@posix_only
@pytest.mark.parametrize("kind", list(LONG))
def test_q4_long_name_of_the_gui_export(ctx, kind) -> None:
    target = ctx.tmp / "export" / _long_name(kind, "", ".pdf")
    target.parent.mkdir()
    api = ctx.api(demo=True, save_dialog=lambda name: str(target))
    gui._demo_scan(api)
    assert api.export_pdf() == {"ok": True, "path": str(target)}
    assert target.read_bytes()[:5] == b"%PDF-" and _mode(target) == 0o600
    assert len(_names(target.parent)) == 1, "Q4: a temporary file stays"


@pytest.fixture
def report_args(monkeypatch, tmp_path):
    """Run one scan. Give its report, and the arguments of its write_report call."""
    from arri import analysis_api

    real, calls = analysis_api.write_report, []
    monkeypatch.setattr(analysis_api, "write_report", lambda *a, **k: calls.append(a) or real(*a, **k))
    run = _scan_for_files(monkeypatch, tmp_path)
    (args,) = calls
    return run, args


@posix_only
@pytest.mark.parametrize("limit", [0, 100])
def test_q4_a_failed_write_of_the_json_report(monkeypatch, tmp_path, report_args, limit) -> None:
    from arri import report_writer

    _, args = report_args
    folder = tmp_path / "other-reports"
    monkeypatch.setenv("ARRI_REPORTS_DIR", str(folder))
    with pytest.raises(OSError), _disk_full(limit):
        report_writer.write_report(*args)
    assert _names(folder) == [], f"Q4: these files stay after a failed write: {_names(folder)}"
    # The next write is good.
    path = Path(report_writer.write_report(*args))
    assert json.loads(path.read_text(encoding="utf-8"))["metadata"]["report_id"] == path.stem
    assert _names(folder) == [path.name]


@posix_only
def test_q4_a_failed_move_of_the_json_report(monkeypatch, tmp_path, report_args) -> None:
    from arri import report_writer

    _, args = report_args
    folder = tmp_path / "other-reports"
    monkeypatch.setenv("ARRI_REPORTS_DIR", str(folder))

    def fail(*a, **k):
        raise OSError("judge: the move failed")

    for name in ("replace", "rename", "link"):
        monkeypatch.setattr(os, name, fail)
    try:
        path = Path(report_writer.write_report(*args))
    except OSError:
        assert _names(folder) == [], "Q4: a file stays after a failed move"
    else:  # ARRI does not move the file.
        json.loads(path.read_text(encoding="utf-8"))
        assert _names(folder) == [path.name]


def _fail_replace(monkeypatch, folder: Path) -> None:
    """Each os.replace into this folder fails."""
    real = os.replace

    def replace(src, dst, **kwargs):
        if Path(dst).resolve().parent == folder.resolve():
            raise OSError("judge: the move failed")
        return real(src, dst, **kwargs)

    monkeypatch.setattr(os, "replace", replace)


@posix_only
@pytest.mark.parametrize("failure", ["full_0", "full_100", "move"])
def test_q4_a_failed_ai_step_and_a_failed_pdf(monkeypatch, tmp_path, report_args, failure) -> None:
    from arri import engine, pdf_report

    run, _ = report_args
    folder, before = run.report_path.parent, run.report_path.read_bytes()
    old_pdf = run.report_path.with_suffix(".pdf")
    for with_old in (False, True):
        if with_old:
            old_pdf.write_bytes(b"judge: an old PDF")
        names = _names(folder)
        for step in (
            lambda: engine.save_enrichment(run.report_path, _AI, model="judge-model"),
            lambda: pdf_report.generate_pdf_report(str(run.report_path)),
        ):
            with monkeypatch.context() as mp, pytest.raises(OSError):
                if failure == "move":
                    _fail_replace(mp, folder)
                    step()
                else:
                    with _disk_full(int(failure[5:])):
                        step()
            assert _names(folder) == names, f"Q4: {failure}: the files are {_names(folder)}"
            assert run.report_path.read_bytes() == before, "Q4: the old report changed"
    assert old_pdf.read_bytes() == b"judge: an old PDF", "Q4: the old PDF changed"


@posix_only
@pytest.mark.parametrize("failure", ["full", "move"])
@pytest.mark.parametrize("old", [False, True], ids=["no_old_file", "old_file"])
def test_q4_a_failed_gui_export(ctx, failure, old) -> None:
    target = ctx.tmp / "export" / "judge.pdf"
    target.parent.mkdir()
    if old:
        target.write_bytes(b"judge: an old PDF")
    api = ctx.api(demo=True, save_dialog=lambda name: str(target))
    gui._demo_scan(api)
    if failure == "move":
        _fail_replace(ctx.mp, target.parent)
        result = api.export_pdf()
    else:
        with _disk_full(100):
            result = api.export_pdf()
        assert [Path(n).suffix for n in _names(ctx.reports)] == [".json"], f"Q4: {_names(ctx.reports)}"
    assert result["ok"] is False and result["error"], result
    assert _names(target.parent) == (["judge.pdf"] if old else []), f"Q4: {_names(target.parent)}"
    if old:
        assert target.read_bytes() == b"judge: an old PDF", "Q4: the old file changed"


# ===========================================================================
# Q3. The tenant ID in the MCP results
# ===========================================================================

P_ROOT, P_SUB, GONE_ROOT, GONE_SUB = (pid(n) for n in ("31", "32", "33", "34"))
ROOT = js.mg_scope(js.TENANT)
ROOT_UPPER = js.mg_scope(js.TENANT.upper())
_TENANT_RE = re.compile(re.escape(js.TENANT), re.I)


@pytest.fixture
def mcp_tenant(monkeypatch, tmp_path):
    t = cs.CondTenant([(S1, "judge-sub-one"), (S2, "judge-sub-two")])
    t.root_id = t.add(P_ROOT, "User", cs.OWNER, ROOT, visible_in=[S1, S2])
    t.add(P_ROOT, "User", cs.READER, ROOT_UPPER, visible_in=[S1])
    t.add(P_SUB, "User", cs.CONTRIBUTOR, js.sub_scope(S1))
    t.gone_root_id = t.add(GONE_ROOT, "User", cs.READER, ROOT_UPPER, visible_in=[S1, S2])
    t.gone_sub_id = t.add(GONE_SUB, "User", cs.READER, js.sub_scope(S2, "rg-a"))
    # The two other principals give HTTP 404 at each Graph endpoint.
    graph = js.FakeGraph().user(P_ROOT, "judge-root-owner").user(P_SUB, "judge-sub-user")
    t.reports = cs.seams(monkeypatch, tmp_path, t, graph)
    return t


@pytest.mark.parametrize("name, args", [("azure_rbac_analyze", {"top_n": 100}), ("azure_rbac_most_access", {"limit": 100})])
def test_q3_no_tenant_id_in_the_result(mcp_tenant, name, args) -> None:
    data, texts = cs.mcp_tool(name, **args)
    assert not _TENANT_RE.search(json.dumps(data)), f"Q3: the data of {name} holds the tenant ID"
    assert not _TENANT_RE.search(texts), f"Q3: the text of {name} holds the tenant ID"
    signed_in = data["signed_in_as"] if name.endswith("most_access") else data["summary"]["signed_in_as"]
    assert signed_in == {"username": "judge-user", "tenant_id": js.TENANT_MASK}, signed_in
    (root,) = [p for p in data["principals"] if p["principal_id"] == P_ROOT]
    owner, reader = root["assignments"]
    assert (owner["scope"], reader["scope"]) == (js.mask_tenant(ROOT), js.mask_tenant(ROOT_UPPER)), root
    assert owner["assignment_id"] == js.mask_tenant(mcp_tenant.root_id), owner
    assert owner["scope_display_name"] == "Tenant root group" and owner["found_in_subscriptions"] == [S1, S2], owner
    (other,) = [p for p in data["principals"] if p["principal_id"] == P_SUB]
    assert other["assignments"][0]["scope"] == js.sub_scope(S1), "Q3: an other ID changed"


def test_q3_orphans_of_analyze(mcp_tenant) -> None:
    data, _ = cs.mcp_tool("azure_rbac_analyze", top_n=100)
    orphans = {o["principal_id"]: o for o in data["orphaned_assignments"]}
    assert set(orphans) == {GONE_ROOT, GONE_SUB}, orphans
    root = orphans[GONE_ROOT]
    assert root["remove_command"] == js.TENANT_ID_IN_REPORT_TEXT, root
    assert root["scope"] == js.mask_tenant(ROOT_UPPER) and root["assignment_id"] == js.mask_tenant(mcp_tenant.gone_root_id), root
    other = orphans[GONE_SUB]
    assert other["remove_command"] == js.remove_command(mcp_tenant.gone_sub_id), f"Q3: {other}"
    assert other["assignment_id"] == mcp_tenant.gone_sub_id


def test_q3_the_report_file_keeps_the_tenant_id(mcp_tenant) -> None:
    data, _ = cs.mcp_tool("azure_rbac_analyze", top_n=100)
    path = mcp_tenant.reports / f"{data['report_id']}.json"
    assert Path(data["report_path"]).resolve() == path.resolve(), data["report_path"]
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["metadata"]["tenant_id"] == js.TENANT
    (gone,) = [o for o in report["orphaned_assignments"] if o["principal_id"] == GONE_ROOT]
    assert gone["remove_command"] == js.remove_command(mcp_tenant.gone_root_id), gone


def test_q3_run_analysis_keeps_the_tenant_id(mcp_tenant) -> None:
    from arri import analysis_api

    cs.mcp_tool("azure_rbac_analyze", top_n=100)  # A mask must not change a shared object.
    result = analysis_api.run_analysis(None, top_n=100)
    assert result["summary"]["signed_in_as"]["tenant_id"] == js.TENANT, result["summary"]
    (root,) = [p for p in result["principals"] if p["principal_id"] == P_ROOT]
    assert root["assignments"][0]["scope"] == ROOT and root["assignments"][0]["assignment_id"] == mcp_tenant.root_id
    (gone,) = [o for o in result["orphaned_assignments"] if o["principal_id"] == GONE_ROOT]
    assert gone["remove_command"] == js.remove_command(mcp_tenant.gone_root_id), gone


def test_q3_demo_mode_does_not_change(monkeypatch, tmp_path) -> None:
    run = js.run_demo_analysis(monkeypatch, tmp_path, save_report=False)
    data, _ = cs.mcp_tool("azure_rbac_most_access", limit=100)
    assert data["principals"] == json.loads(json.dumps(run.result["principals"])), "Q3: the demo data changed"
    assert js.TENANT_MASK not in json.dumps(data) and "signed_in_as" not in data
