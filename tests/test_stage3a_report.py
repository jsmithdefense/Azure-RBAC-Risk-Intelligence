"""
Stage 3a judge tests for contract section R (the report file).

Each test runs `arri --demo` in a subprocess with the stage 2 guard (loopback
only) and no model, so the CLI asks no AI question. The tests read the
report JSON. No test calls Azure or uses the network.

How the judge reads the contract:
- "The report keeps every key it has today. Additions only": a new report
  has today's keys plus exactly the two additions (metadata.report_id and
  role_classifications[].subscriptions). No other key is added. The test
  holds today's key sets as literals (main at eea85961).
- "subscriptions: a sorted list of subscription names where that role is
  assigned": all assignments in the selected subscriptions count, not only
  those of the top 10 principals in the report. The judge finds them with
  arri.analysis_api.run_analysis(top_n=100) in demo mode, which returns all
  12 demo principals.
- "Two reports in the same second do not overwrite": the test makes files
  for the current second and the next 60 seconds (local time and UTC) before
  the run. The new report must not change them, and its name must end in
  _1 (base name taken) or _2 (base and _1 taken).
- "write_report returns the path as today": when ARRI_REPORTS_DIR is not set,
  the printed path is exactly "reports/<file>.json" (relative), as today.
  When it is set, the printed path (relative to the working directory, or
  absolute) must lead to the written file.
"""

from __future__ import annotations

import importlib.util
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_3a_report", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

# The key sets of v0.3.0 (CR-17 R1 to R5). The score and severity keys are
# removed. The principal and assignment sets are the keys that must be there;
# other keys are allowed (for example found_in_subscriptions, S4).
_TOP_KEYS = {"metadata", "subscriptions", "principals", "role_classifications", "orphaned_assignments", "all_principals"}  # CR-22 S2
_META_KEYS = {"generated_timestamp", "subscriptions_analyzed", "total_assignments", "unique_roles", "report_format", "ranking"}
# CR-22 S2, F3
_META_KEYS |= {"principals_shown", "subscriptions_skipped"}
_PRINCIPAL_KEYS = {
    "rank", "name", "type", "id", "resolution", "member_count", "access_tier", "breadth", "spread",
    "assignment_count", "access_summary", "capabilities", "assignments",
}
_ASSIGNMENT_KEYS = {
    "assignment_id", "role", "classification", "access_tier", "triggering_action", "basis", "source",
    "scope", "scope_type", "subscription_id", "direct_user",
}
_REMOVED_KEYS = {"severity", "score", "cumulative_score", "riskiest_role", "scoring", "subscription_risk_ranking"}
# CR-20 N13 adds access_tier and condition.
_ROLE_KEYS = {"role", "bucket", "triggering_action", "access_tier", "condition"}


def _run(stdin: str = js.NO_MODEL_INPUT, **kwargs):
    run = js.run_demo(stdin, llm_config=js.NO_MODEL_CONFIG, **kwargs)
    assert run.returncode == 0, run.detail()
    bad = js.bad_network_events(run.events)
    assert not bad, f"blocked network use or a credential: {bad[:5]}"
    return run


def _saved_path(run) -> str:
    match = re.search(r"^Report saved to (.+)$", run.stdout, re.MULTILINE)
    assert match, "the CLI did not print 'Report saved to'\n" + run.detail()
    return match.group(1).strip()


def _resolve(run, printed: str) -> Path:
    path = Path(printed)
    return path if path.is_absolute() else run.workdir / path


# ---------------------------------------------------------------------------
# Folder
# ---------------------------------------------------------------------------


def test_cli_writes_report_to_reports_dir_env() -> None:
    run = _run(reports_outside_cwd=True)
    assert len(run.reports) == 1, f"reports in ARRI_REPORTS_DIR: {run.reports}\n" + run.detail()
    assert not (run.workdir / "reports").exists(), (
        "the report went to <cwd>/reports, not to ARRI_REPORTS_DIR: "
        f"{sorted(p.name for p in (run.workdir / 'reports').iterdir())}"
    )
    printed = _resolve(run, _saved_path(run))
    assert printed.resolve() == run.reports[0].resolve(), (
        f"'Report saved to' names {printed}, but the report is {run.reports[0]}"
    )


def test_default_return_path_is_relative_reports() -> None:
    run = _run(reports_env=False)
    files = sorted((run.workdir / "reports").glob("rbac_risk_*.json"))
    assert len(files) == 1, files
    assert _saved_path(run) == str(Path("reports") / files[0].name), _saved_path(run)


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


def test_report_keys_are_todays_plus_additions() -> None:
    run = _run()
    report = run.report()
    assert set(report) == _TOP_KEYS, f"top-level keys: {sorted(report)}"
    # v0.3.0 (CR-17 R1) removes the key "scoring" of stage 3b.
    assert _META_KEYS | {"report_id"} <= set(report["metadata"]), f"metadata keys: {sorted(report['metadata'])}"
    assert not (_REMOVED_KEYS & set(report["metadata"])), f"metadata keys: {sorted(report['metadata'])}"
    for p in report["principals"]:
        assert _PRINCIPAL_KEYS <= set(p), f"principal keys of {p.get('name')}: {sorted(p)}"
        assert not (_REMOVED_KEYS & set(p)), f"principal keys of {p.get('name')}: {sorted(p)}"
        for a in p["assignments"]:
            assert _ASSIGNMENT_KEYS <= set(a), f"assignment keys: {sorted(a)}"
            assert not (_REMOVED_KEYS & set(a)), f"assignment keys: {sorted(a)}"
    for r in report["role_classifications"]:
        assert set(r) == _ROLE_KEYS | {"subscriptions"}, f"role_classifications keys: {sorted(r)}"


def test_metadata_report_id_is_file_stem() -> None:
    run = _run()
    path = run.reports[-1]
    report = json.loads(path.read_text(encoding="utf-8"))
    rid = report["metadata"].get("report_id")
    assert rid == path.stem, f"metadata.report_id {rid!r}, file stem {path.stem!r}"
    assert js.REPORT_ID_RE.match(rid), rid


def _expected_role_subscriptions(monkeypatch) -> dict[str, list[str]]:
    for key in ("AZURE_SUBSCRIPTION_ID", "ARRI_REPORTS_DIR"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ARRI_DEMO", "1")
    from arri.analysis_api import run_analysis

    guard = js.load_guard()
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "guard.log"
        guard.install(str(log), allow_loopback=False)
        try:
            result = run_analysis(None, top_n=100, resolve_names=False)
        finally:
            guard.uninstall()
        events = guard.read_log(str(log))
    assert not js.bad_network_events(events), events[:5]
    assert result["summary"]["principals_found"] == len(result["principals"]), "top_n=100 did not return all"
    names = {s["id"]: s["name"] for s in result["subscriptions"]}
    roles: dict[str, set[str]] = {}
    for p in result["principals"]:
        for a in p["assignments"]:
            roles.setdefault(a["role_name"], set()).add(names[a["subscription_id"]])
    return {role: sorted(subs) for role, subs in roles.items()}


def test_role_classifications_subscriptions(monkeypatch) -> None:
    expected = _expected_role_subscriptions(monkeypatch)
    report = _run().report()
    actual = {}
    for r in report["role_classifications"]:
        subs = r.get("subscriptions")
        assert isinstance(subs, list), f"{r['role']}: subscriptions is {type(subs).__name__}"
        assert subs == sorted(subs), f"{r['role']}: subscriptions not sorted: {subs}"
        actual[r["role"]] = subs
    assert actual == expected, f"role subscriptions:\n actual   {actual}\n expected {expected}"
    assert any(len(v) == 2 for v in actual.values()), "the demo should have a role on both subscriptions"


def test_role_subscriptions_only_selected() -> None:
    # Input 1: only the first subscription.
    report = _run(stdin="1\nN\nN\n").report()
    selected = [s["name"] for s in report["metadata"]["subscriptions_analyzed"]]
    assert len(selected) == 1, selected
    for r in report["role_classifications"]:
        assert r.get("subscriptions") == selected, f"{r['role']}: {r.get('subscriptions')}"


# ---------------------------------------------------------------------------
# Same second
# ---------------------------------------------------------------------------


def _stamps() -> list[str]:
    now_local = datetime.now()
    now_utc = datetime.now(timezone.utc)
    out = set()
    for base in (now_local, now_utc):
        for delta in range(-2, 61):
            out.add((base + timedelta(seconds=delta)).strftime("%Y%m%d_%H%M%S"))
    return sorted(out)


def _sentinel(name: str) -> bytes:
    return json.dumps({"judge_sentinel": name}).encode("utf-8")


def _taken(suffixes: list[str]):
    made: dict[str, bytes] = {}

    def prepare(reports_dir: Path) -> None:
        reports_dir.mkdir(parents=True, exist_ok=True)
        for stamp in _stamps():
            for suffix in suffixes:
                name = f"rbac_risk_{stamp}{suffix}.json"
                (reports_dir / name).write_bytes(_sentinel(name))
                made[name] = _sentinel(name)

    return prepare, made


@pytest.mark.parametrize("taken,expected_suffix", [([""], "_1"), (["", "_1"], "_2")])
def test_same_second_report_does_not_overwrite(taken, expected_suffix) -> None:
    prepare, made = _taken(taken)
    run = _run(prepare=prepare)
    for name, data in made.items():
        assert (run.reports_dir / name).read_bytes() == data, f"the run overwrote {name}"
    new = [p for p in run.reports if p.name not in made]
    assert len(new) == 1, f"new report files: {[p.name for p in new]}\n" + run.detail()
    stem = new[0].stem
    match = re.fullmatch(r"rbac_risk_([0-9]{8}_[0-9]{6})(_[0-9]+)?", stem)
    assert match, f"bad report name {stem}"
    assert f"rbac_risk_{match.group(1)}.json" in made, f"{stem}: the base name was free"
    assert (match.group(2) or "") == expected_suffix, f"report name {stem}, expected suffix {expected_suffix}"
    report = json.loads(new[0].read_text(encoding="utf-8"))
    assert report["metadata"].get("report_id") == stem
    assert _resolve(run, _saved_path(run)).resolve() == new[0].resolve()
