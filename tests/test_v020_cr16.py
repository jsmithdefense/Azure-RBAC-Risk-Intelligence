"""
Judge tests for v0.2.0 change request CR-16 (rulings W1 to W14): the
click-through GUI. This file also has the page test of CR-15 I5 (the AI
section of the page), because it uses the same page harness.

The page tests run app.js of the package in Node.js with
tests/gui/cr16_page_harness.js: a fake DOM built from index.html, and
tests/gui/fake_api.js as the API of the page (with the query flags of each
test, for example "?fast=1"). They skip when Node.js is not installed. The
Python tests use the seams of tests/test_v020_explain.py (the "ex"
fixture). No test calls a real model, a provider, Azure or a real key
store. No test runs `arri login`, `arri logout` or `az`.

How the judge reads the contract (assumptions where a ruling is silent):
- The new controls have no element id in the contract. The harness finds
  them by their text: the step bar (the six step names in order), "Back",
  "Next", "Skip AI", "Summarize with AI (N)", "Stop",
  "Continue", "Cancel", "Set up the AI model", "Go to the report",
  "Export PDF", "Sign out". A button text can have more words after these
  words (for example "Stop after this principal").
- W1: "marks the current step" is aria-current (not "false") or a class
  name with "current" or "active". "Marks the steps that are done" is a
  class name or an attribute value with "done" or "complete", or the text
  "done" or a check mark. "Not needed" is the text or a class name with
  "not needed", "not-needed" or "skipped".
- W2: the ids of CR-12 to CR-14 stay, except "ai-actions": I5 removes the
  remediation actions from the page. The test of "one step at a time"
  examines the CR-12 sections #start, #subs, #settings and #results.
- W3: before the sign-in, no visible Next button is enabled.
- W5: "Set up the AI model" goes to step 3. If the page asks the W11
  question first, the test clicks Continue.
- W8: the summed tokens can show with or without a group separator. The
  summed cost is a number within 0.005 of the sum (0.0126 for three
  remote plans of the fake).
- W9: the contract does not say where the run ends (step 5 or step 6).
  The tests go to the step that they need with Back or Next.
- W9: the progress line "Summarizing k of N: <name>" can show for a short
  time only. The harness records each text that the page writes.
- W12: the step bar can have no button; then only Back and Next are
  checked.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from arri import engine, pdf_report

_ROOT = Path(__file__).resolve().parent.parent
_WEB = _ROOT / "src" / "arri" / "gui" / "web"
_APP_JS = _WEB / "app.js"
_INDEX_HTML = _WEB / "index.html"
_FAKE_JS = _ROOT / "tests" / "gui" / "fake_api.js"
_HARNESS = _ROOT / "tests" / "gui" / "cr16_page_harness.js"
_APP_PY = _ROOT / "src" / "arri" / "gui" / "app.py"

_BASE_PATH = Path(__file__).resolve().parent / "test_v020_explain.py"
_BASE_NAME = "_arri_judge_v020_explain_base"
if _BASE_NAME in sys.modules:
    base = sys.modules[_BASE_NAME]
else:
    _base_spec = importlib.util.spec_from_file_location(_BASE_NAME, _BASE_PATH)
    base = importlib.util.module_from_spec(_base_spec)
    sys.modules[_BASE_NAME] = base
    _base_spec.loader.exec_module(base)

ex = base.ex
_assert_ok = base._assert_ok
_explain = base._explain
_demo_api = base._demo_api
_scan_demo = base._scan_demo
_flow_texts = base._flow_texts
_strip_js_comments = base._strip_js_comments
_readme_gui_section = base._readme_gui_section
API_METHODS = base.API_METHODS
DEMO_OWNER = base.DEMO_OWNER
DEMO_STACKER = base.DEMO_STACKER
DEMO_CI = base.DEMO_CI

STEP_NAMES = ["Sign in", "Subscriptions", "AI model", "Scan", "Insight", "Report"]

# The CR-12 to CR-14 element ids at 2ce241c3 (W2). "ai-actions" is not in
# the list (I5). CR-17 J29 renames "scoring-basis" to "ranking-basis".
OLD_IDS = [
    "demo-banner", "who", "open-settings", "error", "error-text", "error-close", "settings", "settings-close",
    "set-provider", "set-url", "set-url-state", "set-model", "set-model-state", "load-models", "set-model-list",
    "models-status", "set-key", "set-key-status", "set-endpoint-label", "set-overrides", "settings-save",
    "settings-clear-key", "settings-status", "start", "start-text", "tenant", "sign-in", "sign-out-box", "sign-out",
    "subs", "check-all", "sub-list", "sub-empty", "scan", "refresh-subs", "sub-count", "progress", "progress-title",
    "progress-bar", "progress-message", "results", "sum-subs", "sum-assignments", "sum-roles", "sum-principals",
    "ranking-basis", "ranking-body", "export", "principal-body", "export-status", "detail", "detail-name",
    "detail-meta", "explain", "detail-close", "confirm", "confirm-endpoint", "confirm-leaves", "confirm-key",
    "confirm-size", "confirm-send", "confirm-cancel", "detail-body", "ai-section", "ai-label", "ai-summary",
]

# The CSP of index.html at 2ce241c3 (W13).
CSP = (
    "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'none'"
)
# The pywebview settings of app.py at 2ce241c3 (W13).
SECURE_SETTINGS = {
    "ALLOW_FILE_URLS": False,
    "ALLOW_DOWNLOADS": False,
    "OPEN_EXTERNAL_LINKS_IN_BROWSER": True,
    "REMOTE_DEBUGGING_PORT": None,
    "IGNORE_SSL_ERRORS": False,
}
WINDOW_KWARGS = {"title": "ARRI", "width": 1180, "height": 800, "min_size": (860, 580), "text_select": True}
START_KWARGS = {"debug": False, "private_mode": True, "http_server": True}

# The fake data of tests/gui/fake_api.js, in ARRI order (v0.3.0, CR-17: rank
# order; demo-contributor and demo-group have the same rank 3).
FAKE_NAMES = ["demo-owner", "demo-ci-pipeline", "demo-contributor", "demo-group", "demo-stacker"]
FAKE_IDS = [
    "00000000-0000-0000-0000-000000000011",
    "00000000-0000-0000-0000-000000000018",
    "00000000-0000-0000-0000-000000000012",
    "00000000-0000-0000-0000-000000000016",
]
FAKE_ASSIGNMENTS = [3, 2, 1, 1, 4]
FAKE_SUB_IDS = ["00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002"]
FAKE_MODEL = "fake-model"
FAKE_LOCAL_ENDPOINT = "fake-model via http://localhost:11434/v1 (local address)"
FAKE_REMOTE_ORIGIN = "https://fake-model.example.test"
# explain_plan() of the fake: 1200 + 150 for each assignment in, 400 out,
# 0.0042 USD for a remote endpoint.
SUM_IN_3 = sum(1200 + 150 * n for n in FAKE_ASSIGNMENTS[:3])
SUM_OUT_3 = 3 * 400
SUM_COST_3 = 3 * 0.0042

LOCAL_LINE = "A local model can take a minute or more for each principal."
W11_TEXT = "A new scan makes a new report. Export the PDF first if you want to keep this insight."
AI_LABEL = f"AI output from {FAKE_MODEL}. Check it before you act."

NEXT = r"^next\b"
BACK = r"^(←\s*)?back\b"
SKIP_AI = r"^skip ai\b"
# CR-19 (L1): the count makes the difference from the button of one principal.
EXPLAIN_TICKED = r"^summarize with ai \(\d+\)"
STOP = r"^stop\b"
CONTINUE = r"^continue\b"
CANCEL = r"^cancel\b"
SETUP_AI = r"^set up the ai model\b"
GO_REPORT = r"^go to the report\b"
EXPORT = r"^export pdf\b"
SIGN_OUT = r"^sign out$"


# ---------------------------------------------------------------------------
# The page harness
# ---------------------------------------------------------------------------


def _run_page(tmp_path: Path, query: str, steps: list[dict], timeout: int = 90) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is not installed; the page test needs it")
    cfg = tmp_path / "judge_cr16_page.json"
    cfg.write_text(json.dumps({"query": query, "steps": steps}), encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "NODE_OPTIONS": ""}
    result = subprocess.run(
        [node, str(_HARNESS), str(_APP_JS), str(_INDEX_HTML), str(_FAKE_JS), str(cfg)],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert result.returncode == 0, f"the page harness failed:\n{result.stderr[-3000:]}"
    lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
    assert lines, f"the page harness gave no result:\n{result.stdout[-2000:]}"
    out = json.loads(lines[-1])
    assert not out["violations"], f"W13: the page set HTML: {out['violations'][:3]}"
    return out


def _calls(out: dict, name: str) -> list[dict]:
    return [c for c in out["calls"] if c["name"] == name]


def _settle(ms: int = 600, label: str = "settle") -> dict:
    return {"do": "settle", "ms": ms, "label": label}


def _click(match: str) -> dict:
    return {"do": "user_click", "match": match}


def _wait_current(step: str, timeout: int = 8000) -> dict:
    return {"do": "wait_for", "current": step, "timeout": timeout, "label": f"current step {step}"}


def _snap(label: str) -> dict:
    return {"do": "snap", "label": label}


# Demo mode: step 2 -> 3 -> (Skip AI) 4 -> Scan -> 5.
TO_STEP3 = [_settle(400), _click(NEXT), _wait_current("AI model")]
TO_STEP4 = TO_STEP3 + [_click(SKIP_AI), _wait_current("Scan")]
TO_STEP5 = TO_STEP4 + [{"do": "user_click", "id": "scan"}, _wait_current("Insight"), _settle(500)]
# From step 5: Summarize with AI (N), then Send, then the run ends.
RUN_3 = [
    _click(EXPLAIN_TICKED),
    {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm panel"},
    {"do": "user_click", "id": "confirm-send"},
    {"do": "wait_for", "calls": {"explain": 3}, "timeout": 15000, "label": "three explain calls"},
    _settle(900, "run end"),
]
BACK_TO_5 = [{"do": "if_current", "step": "Report", "then": [_click(BACK), _wait_current("Insight")]}]
GO_TO_6 = [{"do": "if_not_current", "step": "Report", "then": [_click(NEXT), _wait_current("Report")]}]


def _steps(snap: dict) -> dict:
    steps = snap["steps"]
    assert steps["found"], "W1: the page has no step bar with the six step names in order"
    return steps


def _item(snap: dict, name: str) -> dict:
    item = next(i for i in _steps(snap)["items"] if i["name"] == name)
    assert item["found"], f"W1: the step bar has no item for {name!r}"
    return item


def _current(snap: dict) -> list[str]:
    return _steps(snap)["current"]


def _button(snap: dict, pattern: str) -> dict | None:
    re_ = re.compile(pattern, re.I)
    hits = [b for b in snap["buttons"] if re_.search(b["text"])]
    return hits[0] if hits else None


def _no_timeouts(out: dict) -> None:
    assert not out["timeouts"], f"the page did not reach a step of the flow: {out['timeouts']} (missing {out['missing']}, disabled {out['disabled']})"


# ===========================================================================
# W1. The step bar
# ===========================================================================


def test_w1_step_bar_has_six_steps_in_order(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", [_settle(400), _snap("start")])
    steps = _steps(out["snaps"]["start"])
    assert steps["visible"], "W1: the step bar does not show"
    missing = [i["name"] for i in steps["items"] if not i["found"]]
    assert not missing, f"W1: the step bar has no item for {missing}"
    third = _item(out["snaps"]["start"], "AI model")
    assert re.search(r"AI model", third["text"]), third


def test_w1_demo_starts_at_step_2_and_step_1_is_not_needed(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", [_settle(400), _snap("start")])
    snap = out["snaps"]["start"]
    assert _current(snap) == ["Subscriptions"], f"W1: the current step in demo mode is {_current(snap)}"
    assert _item(snap, "Sign in")["not_needed"], f"W1: step 1 does not show as not needed in demo mode: {_item(snap, 'Sign in')}"


def test_w1_signin_mode_starts_at_step_1(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1&mode=signin", [_settle(400), _snap("start")])
    snap = out["snaps"]["start"]
    assert _current(snap) == ["Sign in"], f"W1: the current step before the sign-in is {_current(snap)}"
    assert not _item(snap, "Sign in")["not_needed"], "W1: step 1 shows as not needed out of demo mode"
    assert snap["visible"]["start"], "W3: step 1 does not show the sign-in box"


def test_w1_done_steps_are_marked(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + [_snap("five")])
    _no_timeouts(out)
    snap = out["snaps"]["five"]
    assert _current(snap) == ["Insight"], _current(snap)
    for name in ("Subscriptions", "Scan"):
        assert _item(snap, name)["done"], f"W1: the done step {name!r} has no done mark: {_item(snap, name)}"
    for name in ("Insight", "Report"):
        assert not _item(snap, name)["done"], f"W1: the step {name!r} is marked done too early"


# ===========================================================================
# W2. One step at a time, Back and Next, ids, API methods, header button
# ===========================================================================


def test_w2_one_step_at_a_time_with_back_and_next(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP3 + [_snap("three"), _click(BACK), _wait_current("Subscriptions"), _snap("two")])
    _no_timeouts(out)
    two, three = out["snaps"]["two"], out["snaps"]["three"]
    assert two["visible"]["subs"] and two["visible"]["sub-list"], "W2: step 2 does not show the subscription list"
    for hidden in ("start", "settings", "results"):
        assert not two["visible"][hidden], f"W2: step 2 also shows #{hidden}"
    assert three["visible"]["settings"], "W2/W5: step 3 does not show the AI model settings"
    for hidden in ("sub-list", "start", "results"):
        assert not three["visible"][hidden], f"W2: step 3 also shows #{hidden}"
    assert _button(two, NEXT), "W2: step 2 has no Next button"
    assert _button(three, BACK), "W2: step 3 has no Back button"


def test_w2_old_ids_stay() -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    ids = set(re.findall(r'\bid\s*=\s*"([^"]+)"', html))
    missing = [i for i in OLD_IDS if i not in ids]
    assert not missing, f"W2: index.html lost the ids {missing}"


def test_w2_page_uses_only_the_17_api_methods() -> None:
    text = _strip_js_comments(_APP_JS.read_text(encoding="utf-8"))
    used = set(re.findall(r"\bapi\s*\.\s*([A-Za-z_]\w*)\s*\(", text))
    used |= set(re.findall(r"""\bapi\s*\[\s*['"`]([A-Za-z_]\w*)['"`]\s*\]""", text))
    assert len(API_METHODS) == 17
    assert used <= API_METHODS, f"W2: the page calls methods that are not in the API: {sorted(used - API_METHODS)}"


def test_w2_ai_model_settings_button_stays_in_the_header(tmp_path) -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    header = re.search(r"<header\b.*?</header>", html, re.S)
    assert header and re.search(r'id="open-settings"[^>]*>\s*AI model settings\s*<', header.group(0)), (
        "W2: the 'AI model settings' button is not in the header"
    )
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + [_snap("five")])
    assert out["snaps"]["five"]["visible"]["open-settings"], "W2: the header button does not show at step 5"


# ===========================================================================
# W3. Step 1
# ===========================================================================


def test_w3_next_is_enabled_only_after_the_sign_in(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&mode=signin",
        [
            _settle(400),
            _snap("before"),
            {"do": "user_click", "id": "sign-in"},
            {"do": "wait_for", "enabled": NEXT, "timeout": 6000, "label": "Next enabled"},
            _settle(400),
            _snap("after"),
        ],
    )
    before, after = out["snaps"]["before"], out["snaps"]["after"]
    nxt = _button(before, NEXT)
    assert not (nxt and not nxt["disabled"]), f"W3: Next is enabled before the sign-in: {nxt}"
    assert before["visible"]["sign-in"], "W3: step 1 has no Sign in button"
    assert len(_calls(out, "sign_in")) == 1, "judge: the sign-in did not start"
    _no_timeouts(out)
    assert _button(after, NEXT) and not _button(after, NEXT)["disabled"], "W3: Next is not enabled after the sign-in"


# ===========================================================================
# W4. Step 2
# ===========================================================================


def test_w4_next_needs_one_subscription(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        [
            _settle(400),
            _snap("all"),
            {"do": "check", "id": "check-all", "value": False},
            _snap("none"),
            {"do": "check_sub", "index": 1, "value": True},
            _snap("one"),
        ],
    )
    nxt = {k: _button(out["snaps"][k], NEXT) for k in ("all", "none", "one")}
    assert nxt["all"] and not nxt["all"]["disabled"], f"W4: Next is not enabled with all subscriptions: {nxt['all']}"
    assert not (nxt["none"] and not nxt["none"]["disabled"]), f"W4: Next is enabled with no subscription: {nxt['none']}"
    assert nxt["one"] and not nxt["one"]["disabled"], f"W4: Next is not enabled with one subscription: {nxt['one']}"


# ===========================================================================
# W5. Step 3
# ===========================================================================


def test_w5_step3_holds_the_settings_and_skip_ai_goes_to_step4(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP3 + [_snap("three"), _click(SKIP_AI), _wait_current("Scan"), _snap("four")])
    _no_timeouts(out)
    three, four = out["snaps"]["three"], out["snaps"]["four"]
    assert three["settings_visible"], "W5: step 3 does not show the AI model settings"
    assert three["provider"] is not None, "W5: step 3 has no provider list"
    for pattern, label in ((r"^load models$", "Load models"), (r"^save$", "Save"), (SKIP_AI, "Skip AI")):
        assert _button(three, pattern), f"W5: step 3 has no {label!r} button"
    assert _current(four) == ["Scan"], f"W5: Skip AI does not go to step 4: {_current(four)}"
    assert four["visible"]["scan"], "W6: step 4 has no Scan button"
    assert not four["visible"]["sub-list"], "W2: step 4 also shows the subscription list"


def test_w5_ai_off_offers_setup_and_report(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&model=none",
        TO_STEP5 + [_snap("five"), _click(GO_REPORT), _wait_current("Report"), _snap("six")],
    )
    five, six = out["snaps"]["five"], out["snaps"]["six"]
    assert "AI is off" in five["page_text"], "W5: step 5 does not say 'AI is off' with no usable endpoint"
    assert _button(five, SETUP_AI), "W5: step 5 has no 'Set up the AI model' button"
    assert _button(five, GO_REPORT), "W5: step 5 has no 'Go to the report' button"
    _no_timeouts(out)
    assert _current(six) == ["Report"], _current(six)
    assert _button(six, EXPORT), "W10: step 6 has no Export PDF button"


def test_w5_set_up_the_ai_model_goes_to_step3(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&model=none",
        TO_STEP5
        + [
            _click(SETUP_AI),
            {"do": "flush"},
            {"do": "if_not_current", "step": "AI model", "then": [_click(CONTINUE)]},
            _wait_current("AI model"),
            _snap("three"),
        ],
    )
    _no_timeouts(out)
    assert out["snaps"]["three"]["settings_visible"], "W5: 'Set up the AI model' does not show the settings"


# ===========================================================================
# W6. Step 4
# ===========================================================================


def test_w6_scan_goes_to_step5(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + [_snap("five")])
    _no_timeouts(out)
    scans = _calls(out, "start_scan")
    assert len(scans) == 1 and sorted(scans[0]["args"][0]) == sorted(FAKE_SUB_IDS), f"W6: start_scan calls {scans}"
    snap = out["snaps"]["five"]
    assert _current(snap) == ["Insight"], _current(snap)
    assert snap["visible"]["results"], "W7: step 5 does not show the results"


# ===========================================================================
# W7. Step 5: the table and the tick boxes
# ===========================================================================


def test_w7_first_three_are_ticked_and_the_count_follows_the_ticks(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + [_snap("start"), {"do": "tick", "index": 0, "value": False}, _snap("two"),
                    {"do": "tick", "index": 4, "value": True}, _snap("again")],
    )
    _no_timeouts(out)
    start = out["snaps"]["start"]
    rows = start["rows"]
    assert len(rows) >= 5, f"W7: the principals table has {len(rows)} rows"
    assert all(r["box"] for r in rows), "W7: a principal row has no tick box"
    assert [r["checked"] for r in rows[:5]] == [True, True, True, False, False], f"W7: the first ticks: {[r['checked'] for r in rows]}"
    for i, name in enumerate(FAKE_NAMES):
        # v0.3.0 (CR-17 G1): the Rank column comes before the name.
        assert name in rows[i]["text"], f"W7: row {i} is not {name} (ARRI order): {rows[i]['text']!r}"
    for label, count in (("start", 3), ("two", 2), ("again", 3)):
        b = _button(out["snaps"][label], EXPLAIN_TICKED)
        assert b, f"W8: no 'Summarize with AI (N)' button ({label})"
        assert f"({count})" in b["text"], f"W8: the button text is {b['text']!r}, expected the count ({count})"
    assert [r["checked"] for r in out["snaps"]["again"]["rows"][:5]] == [False, True, True, False, True]
    assert not out["snaps"]["two"]["visible"]["detail"], "W7: a click on a tick box opened the detail"


def test_w7_row_click_opens_the_detail_with_its_assignments(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + [{"do": "open_row", "index": 1}, _settle(300), _snap("detail")])
    snap = out["snaps"]["detail"]
    assert snap["visible"]["detail"], "W7: a row click does not open the detail"
    assert snap["detail_rows"] == FAKE_ASSIGNMENTS[1], f"W7: the detail has {snap['detail_rows']} assignment rows"
    assert [c["args"] for c in _calls(out, "principal")][-1] == [FAKE_IDS[1]], "W7: the detail is not of the clicked row"


# ===========================================================================
# W8. The plan and the confirm panel
# ===========================================================================


def _numbers(text: str) -> list[float]:
    return [float(n.replace(",", "").replace(" ", "").replace(" ", "")) for n in re.findall(r"\d[\d,  ]*(?:\.\d+)?", text)]


def test_w8_plan_for_each_ticked_principal_then_the_panel(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + [_click(EXPLAIN_TICKED), {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm"},
                    _snap("confirm"), {"do": "user_click", "id": "confirm-cancel"}, _settle(800), _snap("cancel")],
    )
    plans = [c["args"] for c in _calls(out, "explain_plan")]
    assert sorted(a[0] for a in plans) == sorted(FAKE_IDS[:3]) and len(plans) == 3, f"W8: explain_plan calls {plans}"
    _no_timeouts(out)
    snap = out["snaps"]["confirm"]
    text = snap["confirm_text"]
    assert FAKE_LOCAL_ENDPOINT in text, f"W8: the panel does not show the endpoint: {text!r}"
    assert "local address" in text, f"W8: the panel does not say local address: {text!r}"
    assert re.search(r"no (API )?key|not send (the|a|any) (API )?key|without (a|an|the) (API )?key", text, re.I), (
        f"W8: the panel does not say that no key is sent: {text!r}"
    )
    nums = _numbers(text)
    assert 3 in nums, f"W8: the panel does not show the count 3: {text!r}"
    assert SUM_IN_3 in nums and SUM_OUT_3 in nums, f"W8: the panel does not show the summed tokens {SUM_IN_3} and {SUM_OUT_3}: {text!r}"
    assert "no cost estimate" in text, f"W8: the panel does not say 'no cost estimate': {text!r}"
    assert LOCAL_LINE in text, f"W8: the panel has no line {LOCAL_LINE!r}: {text!r}"
    assert not _calls(out, "explain"), "W8: explain() ran before Send"
    assert not out["snaps"]["cancel"]["confirm_visible"], "W8: Cancel does not close the panel"


def test_w8_remote_panel_names_where_the_key_goes_and_the_cost(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&model=remote&key=env",
        TO_STEP5 + [_click(EXPLAIN_TICKED), {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm"}, _snap("confirm")],
    )
    _no_timeouts(out)
    text = out["snaps"]["confirm"]["confirm_text"]
    assert "remote" in text, f"W8: the panel does not say remote: {text!r}"
    assert re.search(r"\bkey\b", text, re.I) and FAKE_REMOTE_ORIGIN in text, f"W8: the panel does not name where the key goes: {text!r}"
    assert any(abs(n - SUM_COST_3) <= 0.005 for n in _numbers(text) if n < 1), f"W8: the panel does not show the summed cost {SUM_COST_3}: {text!r}"


def test_w8_panel_shows_also_for_a_confirmed_endpoint(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + RUN_3 + BACK_TO_5 + [
            {"do": "tick", "index": 3, "value": True},
            _click(EXPLAIN_TICKED),
            {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "second confirm"},
            _snap("second"),
        ],
    )
    _no_timeouts(out)
    assert out["snaps"]["second"]["confirm_visible"], "W8: the panel does not show for a confirmed endpoint"
    assert len(_calls(out, "explain")) == 3, f"W8: explain() ran before the second Send: {len(_calls(out, 'explain'))}"


# ===========================================================================
# W9. The run
# ===========================================================================


def test_w9_one_principal_at_a_time_with_progress(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + RUN_3)
    _no_timeouts(out)
    calls = _calls(out, "explain")
    assert sorted(c["args"][0] for c in calls) == sorted(FAKE_IDS[:3]) and len(calls) == 3, f"W9: explain calls {[c['args'] for c in calls]}"
    bad = [c for c in calls if not (isinstance(c.get("result"), dict) and c["result"].get("ok") is True)]
    assert not bad, f"W9: an explain() call did not wait for the job before it: {bad}"
    writes = " | ".join(out["writes"])
    for k, name in enumerate(FAKE_NAMES[:3], 1):
        assert re.search(rf"Summarizing {k} of 3: {re.escape(name)}\b", writes), (
            f"W9: the page did not show 'Summarizing {k} of 3: {name}'"
        )


def test_w9_stop_ends_the_run_after_the_current_principal(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + [
            _click(EXPLAIN_TICKED),
            {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm"},
            {"do": "user_click", "id": "confirm-send"},
            {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"},
            _snap("running"),
            _click(STOP),
            _settle(1500, "after stop"),
            _snap("after"),
        ],
    )
    _no_timeouts(out)
    stop = _button(out["snaps"]["running"], STOP)
    assert stop, "W9: no Stop button while the run goes on"
    assert re.search(r"(?i)\bafter\b", stop["text"]), f"W9: the Stop text does not say that it stops after the current principal: {stop['text']!r}"
    assert "stop" not in [m.lower() for m in out["disabled"]], out["disabled"]
    assert len(_calls(out, "explain")) == 1, f"W9: Stop did not end the run after the current principal: {len(_calls(out, 'explain'))} calls"


def test_w9_failed_principal_does_not_stop_the_run(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1&fail=explain_one", TO_STEP5 + RUN_3 + GO_TO_6 + [_settle(400), _snap("six")])
    _no_timeouts(out)
    assert len(_calls(out, "explain")) == 3, f"W9: a failed principal stopped the run: {len(_calls(out, 'explain'))} calls"
    text = out["snaps"]["six"]["page_text"]
    # v0.3.0 (CR-17): the second ticked principal is demo-ci-pipeline (rank order).
    assert "Fake model failure for demo-ci-pipeline." in text, f"W9/W10: step 6 does not keep the error of the failed principal: {text[-600:]!r}"
    for name in FAKE_NAMES[:3]:
        assert name in text, f"W10: step 6 does not list {name}"


def test_w9_endpoint_changed_stops_the_run(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&fail=endpoint_changed",
        TO_STEP5 + [
            _click(EXPLAIN_TICKED),
            {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm"},
            {"do": "user_click", "id": "confirm-send"},
            {"do": "wait_for", "calls": {"explain": 2}, "timeout": 10000, "label": "second explain"},
            _settle(1500, "after the error"),
        ],
    )
    _no_timeouts(out)
    assert len(_calls(out, "explain")) == 2, f"W9: the run went on after the E15 error: {len(_calls(out, 'explain'))} calls"


# ===========================================================================
# W10. Step 6
# ===========================================================================


def test_w10_step6_lists_the_insight_and_exports(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + RUN_3 + GO_TO_6 + [_settle(300), _snap("six"), _click(EXPORT), _settle(400)])
    _no_timeouts(out)
    six = out["snaps"]["six"]
    assert _current(six) == ["Report"], _current(six)
    for name in FAKE_NAMES[:3]:
        assert name in six["page_text"], f"W10: step 6 does not list {name}"
    assert len(_calls(out, "export_pdf")) == 1, "W10: Export PDF does not call export_pdf()"


def _gui_pdf_names(ex, monkeypatch, fail_for: str | None = None) -> tuple[dict, list[str]]:
    target = ex.tmp / "export" / "w10.pdf"
    target.parent.mkdir(exist_ok=True)
    ex.use_env_endpoint()
    api = _demo_api(ex, save_dialog=lambda name: str(target))
    for pid in (DEMO_OWNER, DEMO_STACKER):
        if pid == fail_for:
            ex.model.exc = base.llm_client.LLMError("judge failure for one principal")
        end = _explain(api, pid)
        ex.model.exc = None
        assert end["state"] == ("error" if pid == fail_for else "done"), end
    captured: list[str] = []
    real = pdf_report.SimpleDocTemplate

    class Recording(real):
        def build(self, flowables, *args, **kwargs):
            captured.extend(_flow_texts(flowables))
            return super().build(flowables, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "SimpleDocTemplate", Recording)
    exported = api.export_pdf()
    # v0.3.0 (CR-17) can add a section, so the judge finds the AI section by
    # its words, not by its number.
    heads = [i for i, t in enumerate(captured) if re.match(r"^Section \d+: AI\b", t)]
    section = captured[heads[0]:] if heads else []
    return exported, section


def test_w10_pdf_holds_each_explained_principal(ex, monkeypatch) -> None:
    exported, section = _gui_pdf_names(ex, monkeypatch)
    assert exported.get("ok") is True, exported
    for name in ("demo-owner", "demo-stacker"):
        assert name in section, f"W10: the PDF Section 5 has no {name}: {section[:12]}"


def test_w10_pdf_with_a_failed_principal_is_allowed(ex, monkeypatch) -> None:
    exported, section = _gui_pdf_names(ex, monkeypatch, fail_for=DEMO_STACKER)
    assert exported.get("ok") is True, f"W10: export_pdf() with a failed principal: {exported}"
    assert "demo-owner" in section and "demo-stacker" not in section, section[:12]


# ===========================================================================
# W11. The question before a new scan (changed by R7 of the CR-16 review)
# ===========================================================================


def test_w11_scan_asks_first_and_a_new_scan_clears_the_insight(tmp_path) -> None:
    # R7: Back asks nothing. A click on Scan while results exist asks first.
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + RUN_3 + BACK_TO_5 + [
            _click(BACK),
            _settle(300),
            _snap("back"),
            _wait_current("Scan"),
            {"do": "user_click", "id": "scan"},
            _settle(300),
            _snap("asked"),
            _click(CANCEL),
            _settle(400),
            _snap("cancel"),
            {"do": "user_click", "id": "scan"},
            _settle(300),
            _click(CONTINUE),
            _wait_current("Insight"),
            _settle(600),
            _snap("new"),
        ],
    )
    back, asked, cancel, new = (out["snaps"][k] for k in ("back", "asked", "cancel", "new"))
    assert W11_TEXT not in back["page_text"], "W11/R7: Back from step 5 asks the question"
    assert W11_TEXT in asked["page_text"], f"W11/R7: Scan with results does not ask first: {asked['page_text'][-400:]!r}"
    assert _button(asked, CONTINUE) and _button(asked, CANCEL), "W11: the question has no Continue and Cancel"
    assert W11_TEXT not in cancel["page_text"] and _current(cancel) == ["Scan"], "W11/R7: Cancel did not close the question"
    _no_timeouts(out)
    assert len(_calls(out, "start_scan")) == 2, "W11: Continue did not start one new scan (or Cancel started one)"
    assert "(fake AI text)" not in new["page_text"], "W11: the insight of the old report still shows after a new scan"


# ===========================================================================
# W12. Sign out from any step; no navigation while a job runs
# ===========================================================================


def test_w12_sign_out_from_step5_returns_to_step1(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&mode=signin",
        [
            _settle(400),
            {"do": "user_click", "id": "sign-in"},
            {"do": "wait_for", "enabled": NEXT, "timeout": 6000, "label": "signed in"},
            _click(NEXT),
            _wait_current("Subscriptions"),
            _settle(300),
        ]
        + TO_STEP5[1:]
        + [_snap("five"), _click(SIGN_OUT), _settle(500), _snap("out")],
    )
    _no_timeouts(out)
    five, after = out["snaps"]["five"], out["snaps"]["out"]
    so = _button(five, SIGN_OUT)
    assert so and not so["disabled"], "W12: no Sign out at step 5"
    assert len(_calls(out, "sign_out")) == 1, "W12: Sign out did not call sign_out()"
    assert _current(after) == ["Sign in"], f"W12: Sign out does not return to step 1: {_current(after)}"
    assert after["visible"]["start"] and not after["visible"]["results"], "W12/K4: the results still show after Sign out"


def _nav_disabled(snap: dict) -> list[str]:
    bad = []
    for pattern, label in ((BACK, "Back"), (NEXT, "Next")):
        b = _button(snap, pattern)
        if b and not b["disabled"]:
            bad.append(label)
    for b in _steps(snap)["buttons"]:
        if not b["disabled"]:
            bad.append(f"step bar {b['text']!r}")
    return bad


def test_w12_navigation_is_disabled_while_a_job_runs(tmp_path) -> None:
    # No fast flag: each job step of the fake takes 700 ms.
    out = _run_page(
        tmp_path,
        "",
        [
            _settle(500),
            _click(NEXT),
            _wait_current("AI model"),
            _click(SKIP_AI),
            _wait_current("Scan"),
            {"do": "user_click", "id": "scan"},
            {"do": "wait", "ms": 150},
            _snap("scanning"),
            _wait_current("Insight", 15000),
            _settle(500),
            _click(EXPLAIN_TICKED),
            {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm"},
            {"do": "user_click", "id": "confirm-send"},
            {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"},
            {"do": "wait", "ms": 150},
            _snap("explaining"),
            _click(STOP),
            _settle(1500),
        ],
        timeout=120,
    )
    _no_timeouts(out)
    for label in ("scanning", "explaining"):
        bad = _nav_disabled(out["snaps"][label])
        assert not bad, f"W12: these controls are enabled while the job runs ({label}): {bad}"


# ===========================================================================
# W13 and I5. Text only; the AI section
# ===========================================================================


def test_i5_w7_ai_section_shows_the_two_headings_and_the_label(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + RUN_3 + BACK_TO_5 + [{"do": "open_row", "index": 0}, _settle(400), _snap("detail")])
    _no_timeouts(out)
    snap = out["snaps"]["detail"]
    assert snap["visible"]["detail"] and snap["ai_visible"], "I5/W7: the detail does not show the insight after a run"
    text = snap["ai_text"]
    assert AI_LABEL in text, f"I5: the AI label is missing: {text!r}"
    assert "Capability summary" in text and "If compromised" in text, f"I5: the two headings are missing: {text!r}"
    cap, comp = text.index("Capability summary"), text.index("If compromised")
    assert cap < comp, text
    assert "demo-owner can change Owner resources (fake AI text)." in text[cap:comp], f"I5: the capability text: {text!r}"
    assert "An attacker who controls demo-owner could use Owner at" in text[comp:], f"I5: the if-compromised text: {text!r}"
    page = snap["page_text"]
    for bad in ("Recommended Actions", "Remediation actions (read only)"):
        assert bad not in page, f"I5: the page shows {bad!r}"


def test_i5_page_files_have_no_action_texts() -> None:
    for path in (_INDEX_HTML, _APP_JS):
        text = path.read_text(encoding="utf-8")
        for bad in ("Recommended Actions", "Remediation actions (read only)"):
            assert bad not in text, f"I5: {path.name} still has {bad!r}"
    text = base._page_text()
    assert "AI output from" in text and "Check it before you act." in text, "I5: the AI label is gone"


def test_w13_insight_markup_shows_as_text(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1&html=1", TO_STEP5 + RUN_3 + BACK_TO_5 + [{"do": "open_row", "index": 0}, _settle(400), _snap("detail")])
    _no_timeouts(out)
    text = out["snaps"]["detail"]["ai_text"]
    assert "<img src=x onerror=alert(1)><b>bold</b>" in text, f"W13: the markup of the insight does not show as text: {text!r}"
    made = set(out["created_tags"])
    assert not made & {"IMG", "SCRIPT", "IFRAME", "OBJECT", "EMBED"}, f"W13: the page made the elements {sorted(made)}"


def test_w13_csp_is_unchanged() -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    m = re.search(r'http-equiv="Content-Security-Policy"\s+content="([^"]*)"', html)
    assert m and m.group(1) == CSP, f"W13: the CSP changed: {m.group(1) if m else None!r}"


def _literal(node):
    return ast.literal_eval(node)


def test_w13_pywebview_settings_are_unchanged() -> None:
    tree = ast.parse(_APP_PY.read_text(encoding="utf-8"))
    settings, window, start = {}, None, None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Subscript):
            sub = node.targets[0]
            if isinstance(sub.value, ast.Attribute) and sub.value.attr == "settings":
                settings[_literal(sub.slice)] = _literal(node.value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "create_window":
                window = {kw.arg: kw.value for kw in node.keywords}
            if node.func.attr == "start":
                start = {kw.arg: _literal(kw.value) for kw in node.keywords}
    assert settings == SECURE_SETTINGS, f"W13: the pywebview settings changed: {settings}"
    assert window is not None and start == START_KWARGS, f"W13: webview.start changed: {start}"
    got = {k: _literal(v) for k, v in window.items() if k in WINDOW_KWARGS}
    assert got == WINDOW_KWARGS and set(window) == set(WINDOW_KWARGS) | {"url", "js_api"}, f"W13: create_window changed: {sorted(window)}"


# ===========================================================================
# W14. README
# ===========================================================================


def test_w14_readme_walks_through_the_six_steps_to_the_pdf() -> None:
    section = _readme_gui_section()
    pos = 0
    for name in STEP_NAMES:
        i = section.find(name, pos)
        assert i >= 0, f"W14: the GUI section does not name the step {name!r} in the order of W1"
        pos = i + len(name)
    assert re.search(r"(?i)\bsix steps\b|\b6 steps\b", section), "W14: the GUI section does not say six steps"
    assert "PDF" in section[pos:], "W14: the walk-through does not end with the PDF"
