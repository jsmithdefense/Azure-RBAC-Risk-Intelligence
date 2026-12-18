"""
Judge tests for the review fixes R1 to R7 of v0.2.0 CR-16 (the click-through
GUI), after the build at ae5d8376.

The page tests run app.js of the package in Node.js with
tests/gui/cr16_page_harness.js and tests/gui/fake_api.js (the helpers of
tests/test_v020_cr16.py). They skip when Node.js is not installed. The API
tests use the "ex" fixture of tests/test_v020_explain.py: a fake model, a
fake key store and a temporary state folder. No test calls a real model, a
provider, Azure or a real key store. No test runs `arri login`,
`arri logout` or `az`.

How the judge reads the rulings (assumptions where a ruling is silent):
- R1: the header button is "open-settings" (W2 keeps the CR-12 ids). The
  settings buttons are "load-models", "settings-save" and
  "settings-clear-key". The page has no separate "Save key" button (Save
  also saves the key); a button with the text "Save key" is examined if
  the page adds one. A settings button that is hidden is not a fault: the
  user cannot click it. The header button must be disabled.
- R1 (API): "a busy text" is a non-empty text about a job that runs. The
  tests do not pin the exact words.
- R2: the tests change the settings in the fake when the first explain job
  ends: the model name, or the endpoint (to an other endpoint that is
  confirmed). The run must make no second explain() call and must show
  the R2 text.
- R3: "a new scan" cannot cancel an open batch confirm by itself: the user
  must go to step 4 first, and Back or the step bar cancels the confirm.
  Thus the tests examine Back, Next and the step bar, not a new scan. "Send
  does nothing later" is examined with a click on the hidden Send button.
- R4: the tests do not examine the failed list for the principal whose
  progress() failed. They examine the principals that were not run.
- R6: Scan and Explain are hidden in step 6. The tests examine their
  disabled state also when they are hidden.
- R7: the tests do not examine the element id of the question; they find it
  by its text and by the Continue and Cancel buttons.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_API_PY = _ROOT / "src" / "arri" / "gui" / "api.py"
_APP_JS = _ROOT / "src" / "arri" / "gui" / "web" / "app.js"
_FAKE_JS = _ROOT / "tests" / "gui" / "fake_api.js"


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


base = _load("_arri_judge_v020_explain_base", Path(__file__).resolve().parent / "test_v020_explain.py")
page = _load("_arri_judge_v020_cr16_page", Path(__file__).resolve().parent / "test_v020_cr16.py")

# The fixture and the helpers. Only names that do not start with "test_",
# so that pytest does not collect the CR-16 tests two times.
ex = base.ex
_demo_api = base._demo_api
_wait = base._wait
_wait_for = base._wait_for
_strip_js_comments = base._strip_js_comments
DEMO_OWNER = base.DEMO_OWNER
LOCAL_URL = base.LOCAL_URL
REMOTE_URL = base.REMOTE_URL
MODEL = base.MODEL
STORE_KEY = base.STORE_KEY

_run_page = page._run_page
_calls = page._calls
_settle = page._settle
_click = page._click
_wait_current = page._wait_current
_snap = page._snap
_steps = page._steps
_current = page._current
_button = page._button
_no_timeouts = page._no_timeouts
_nav_disabled = page._nav_disabled
TO_STEP4 = page.TO_STEP4
TO_STEP5 = page.TO_STEP5
RUN_3 = page.RUN_3
BACK_TO_5 = page.BACK_TO_5
GO_TO_6 = page.GO_TO_6
FAKE_IDS = page.FAKE_IDS
FAKE_NAMES = page.FAKE_NAMES
W11_TEXT = page.W11_TEXT
NEXT = page.NEXT
BACK = page.BACK
EXPLAIN_TICKED = page.EXPLAIN_TICKED
CONTINUE = page.CONTINUE
CANCEL = page.CANCEL
SETUP_AI = page.SETUP_AI
EXPORT = page.EXPORT
SIGN_OUT = page.SIGN_OUT

R2_TEXT = "The AI settings changed. Summarize the ticked principals again to see a new confirm."
# The principal of row 4 (index 4) of the fake (not ticked at the start). In
# v0.3.0 (CR-17) the rank order puts demo-stacker in that row.
CONTRIBUTOR_ID = "00000000-0000-0000-0000-000000000017"

OPEN_SETTINGS = [{"do": "user_click", "id": "open-settings"}, _settle(300, "settings open")]
OPEN_BATCH = [_click(EXPLAIN_TICKED), {"do": "wait_for", "visible": "confirm", "timeout": 8000, "label": "batch confirm"}]
SEND = [{"do": "user_click", "id": "confirm-send"}]
# A click on Send also when it is hidden: R3 says Send does nothing later.
SEND_LATER = [{"do": "click", "id": "confirm-send"}, _settle(900, "after the late Send")]
SIGNED_IN_STEP2 = [
    _settle(400),
    {"do": "user_click", "id": "sign-in"},
    {"do": "wait_for", "enabled": NEXT, "timeout": 6000, "label": "signed in"},
    _click(NEXT),
    _wait_current("Subscriptions"),
    _settle(300),
]


def _assert_flow(out: dict, label: str) -> None:
    assert not out["timeouts"], (
        f"{label}: the page did not reach a step of the flow: {out['timeouts']} "
        f"(missing {out['missing']}, disabled {out['disabled']})"
    )


# ===========================================================================
# R1. The settings are locked while the page is busy
# ===========================================================================

SETTINGS_BUTTONS = ("load-models", "settings-save", "settings-clear-key")


def _settings_not_locked(snap: dict) -> list[str]:
    states = snap["button_states"]
    bad = []
    head = states.get("open-settings")
    if head is None or not head["disabled"]:
        bad.append("the header button 'AI model settings'")
    for id_, st in states.items():
        named = id_ in SETTINGS_BUTTONS or re.match(r"(?i)^save key\b", st["text"])
        if named and st["visible"] and not st["disabled"]:
            bad.append(f"{st['text']!r} ({id_})")
    return bad


# The flows: the steps before the busy state (with the settings open), the
# step that makes the page busy, a wait, and the steps to the end.
_R1_FLOWS = {
    "scan": (
        "?fast=1",
        TO_STEP4 + OPEN_SETTINGS,
        [{"do": "user_click", "id": "scan"}, {"do": "wait", "ms": 60}],
        [_wait_current("Insight"), _settle(500)],
    ),
    "planning": (
        "?fast=1&slow=explain_plan",
        TO_STEP5 + OPEN_SETTINGS,
        [_click(EXPLAIN_TICKED), {"do": "wait", "ms": 300}],
        [{"do": "wait_for", "visible": "confirm", "timeout": 10000, "label": "confirm after the plans"}, _settle(300)],
    ),
    "run": (
        "?fast=1",
        TO_STEP5 + OPEN_SETTINGS,
        OPEN_BATCH + SEND + [{"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"}],
        [{"do": "wait_for", "calls": {"explain": 3}, "timeout": 15000, "label": "three explain calls"}, _settle(900)],
    ),
    "export": (
        "?fast=1&slow=export_pdf",
        TO_STEP5 + GO_TO_6 + OPEN_SETTINGS,
        [_click(EXPORT), {"do": "wait", "ms": 300}],
        [{"do": "wait_for", "text": "PDF saved to", "timeout": 6000, "label": "export end"}, _settle(300)],
    ),
    "sign-out": (
        "?fast=1&mode=signin&slow=sign_out",
        SIGNED_IN_STEP2 + OPEN_SETTINGS,
        [_click(SIGN_OUT), {"do": "wait", "ms": 300}],
        [_wait_current("Sign in", 6000), _settle(300)],
    ),
}


@pytest.mark.parametrize("kind", list(_R1_FLOWS))
def test_r1_settings_are_locked_while_the_page_is_busy(tmp_path, kind) -> None:
    query, before, busy, after = _R1_FLOWS[kind]
    out = _run_page(tmp_path, query, before + [_snap("idle")] + busy + [_snap("busy")] + after + [_snap("after")])
    idle = out["snaps"]["idle"]
    assert idle["settings_visible"], f"R1 ({kind}): the judge flow did not open the settings"
    assert not idle["button_states"]["open-settings"]["disabled"], f"R1 ({kind}): the header button is disabled before the page is busy"
    assert not idle["button_states"]["settings-save"]["disabled"], f"R1 ({kind}): Save is disabled before the page is busy"
    bad = _settings_not_locked(out["snaps"]["busy"])
    assert not bad, f"R1 ({kind}): these settings controls are enabled while the page is busy: {bad}"
    _assert_flow(out, f"R1 ({kind})")
    assert not out["snaps"]["after"]["button_states"]["open-settings"]["disabled"], (
        f"R1 ({kind}): the header button stays disabled after the page is not busy"
    )


def _held_explain(ex):
    """Start an explain job and hold it in the fake model call."""
    api = _demo_api(ex)
    base._assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings() before the job")
    base._assert_ok(api.save_api_key(STORE_KEY), "save_api_key() before the job")
    ex.model.gate = ex.gate()
    base._assert_ok(api.explain_plan(DEMO_OWNER), "explain_plan()")
    base._assert_ok(api.explain(DEMO_OWNER, True), "explain()")
    _wait_for(api, lambda p: p.get("state") == "explaining" and len(ex.model.calls) == 1)
    return api


def _store_state(ex) -> tuple:
    user_file = ex.user_file.read_bytes() if ex.user_file.exists() else None
    return user_file, ex.store.content, ex.store.saves


_R1_API_CALLS = {
    "save_model_settings": lambda api: api.save_model_settings(REMOTE_URL, "judge-other-model"),
    "save_api_key": lambda api: api.save_api_key("judge-other-fake-key-456"),
    "clear_api_key": lambda api: api.clear_api_key(),
}


@pytest.mark.parametrize("method", list(_R1_API_CALLS))
def test_r1_api_refuses_the_settings_while_a_job_runs(ex, method) -> None:
    api = _held_explain(ex)
    settings_before = api.model_settings()
    stores_before = _store_state(ex)
    res = _R1_API_CALLS[method](api)
    busy_error = (
        isinstance(res, dict)
        and res.get("ok") is False
        and isinstance(res.get("error"), str)
        and re.search(r"(?i)\b(job|running|busy|wait)\b", res["error"]) is not None
    )
    still = api.model_settings()
    stores_after = _store_state(ex)
    ex.model.gate.set()
    end = _wait(api)
    assert end["state"] == "done", f"the held explain job did not end in done: {end}"
    assert busy_error, f"R1: {method}() while a job runs must give {{ok: false, error: <a busy text>}}: {res!r}"
    assert "judge-other-fake-key-456" not in json.dumps(res), f"R1: the busy error of {method}() holds the key"
    assert still == settings_before, f"R1: {method}() changed the settings while a job runs: {settings_before} -> {still}"
    assert stores_after == stores_before, f"R1: {method}() changed the user file or the key store while a job runs"
    # After the job, the same call works. Thus the busy state was the cause.
    base._assert_ok(_R1_API_CALLS[method](api), f"{method}() after the job")


# ===========================================================================
# R2. A run reads the settings before each explain() call
# ===========================================================================


def test_r2_run_reads_the_settings_before_each_explain(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1", TO_STEP5 + RUN_3)
    _no_timeouts(out)
    names = [c["name"] for c in out["calls"]]
    explains = [i for i, n in enumerate(names) if n == "explain"]
    assert len(explains) == 3, f"the run made {len(explains)} explain() calls"
    plans = [i for i, n in enumerate(names) if n == "explain_plan"]
    anchors = [max(plans)] + explains[:-1]
    for k, (start, end) in enumerate(zip(anchors, explains), 1):
        assert "model_settings" in names[start + 1:end], (
            f"R2: the page did not read model_settings() before explain() call {k}: {names[start + 1:end]}"
        )


@pytest.mark.parametrize("change", ["model", "endpoint"])
def test_r2_changed_settings_stop_the_run(tmp_path, change) -> None:
    out = _run_page(
        tmp_path,
        f"?fast=1&change={change}",
        TO_STEP5 + OPEN_BATCH + SEND + [
            {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"},
            _settle(1500, "after the change"),
            _snap("stop"),
        ],
    )
    _no_timeouts(out)
    count = len(_calls(out, "explain"))
    assert count == 1, f"R2 ({change}): the run went to an other principal after the settings changed: {count} explain() calls"
    stop = out["snaps"]["stop"]
    assert R2_TEXT in stop["page_text"], f"R2 ({change}): the page does not show {R2_TEXT!r}: {stop['error_text']!r}"


# ===========================================================================
# R3. A batch confirm is cancelled by the other actions
# ===========================================================================


def _assert_cancelled(out: dict, label: str) -> None:
    _assert_flow(out, label)
    assert not out["snaps"]["cancelled"]["confirm_visible"], f"R3 ({label}): the batch confirm still shows"
    assert not _calls(out, "explain"), f"R3 ({label}): Send after the cancel started explain(): {[c['args'] for c in _calls(out, 'explain')]}"


_R3_ACTIONS = {
    "open the detail": ("?fast=1", TO_STEP5 + OPEN_BATCH, [{"do": "open_row", "index": 4}, _settle(400)]),
    "close the detail": (
        "?fast=1",
        TO_STEP5 + [{"do": "open_row", "index": 4}, _settle(400)] + OPEN_BATCH,
        [{"do": "user_click", "id": "detail-close"}, _settle(300)],
    ),
    "Back": ("?fast=1", TO_STEP5 + OPEN_BATCH, [_click(BACK), _settle(400)]),
    "Next": ("?fast=1", TO_STEP5 + OPEN_BATCH, [_click(NEXT), _wait_current("Report"), _settle(300)]),
    "step bar": ("?fast=1", TO_STEP5 + OPEN_BATCH, [{"do": "step_click", "name": "AI model"}, _settle(400)]),
    "Sign out": (
        "?fast=1&mode=signin",
        SIGNED_IN_STEP2 + TO_STEP5[1:] + OPEN_BATCH,
        [_click(SIGN_OUT), _settle(500)],
    ),
}


@pytest.mark.parametrize("action", list(_R3_ACTIONS))
def test_r3_action_cancels_an_open_batch_confirm(tmp_path, action) -> None:
    query, before, act = _R3_ACTIONS[action]
    out = _run_page(tmp_path, query, before + act + [_snap("cancelled")] + SEND_LATER)
    _assert_cancelled(out, action)


def test_r3_single_confirm_cancels_an_open_batch(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + [{"do": "open_row", "index": 4}, _settle(400)] + OPEN_BATCH + [
            {"do": "user_click", "id": "explain"},
            _settle(400),
            _snap("single"),
        ] + SEND + [_settle(1500, "after Send")],
    )
    _assert_flow(out, "R3 (single after batch)")
    assert out["snaps"]["single"]["confirm_visible"], "R3: the single confirm does not show"
    ids = [c["args"][0] for c in _calls(out, "explain")]
    assert ids == [CONTRIBUTOR_ID], f"R3: Send of the single confirm did not explain only that principal: {ids}"


def test_r3_batch_confirm_cancels_an_open_single(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + [
            {"do": "open_row", "index": 4},
            _settle(400),
            {"do": "user_click", "id": "explain"},
            {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "single confirm"},
        ] + OPEN_BATCH + [_settle(400)] + SEND + [
            {"do": "wait_for", "calls": {"explain": 3}, "timeout": 15000, "label": "three explain calls"},
            _settle(900, "run end"),
        ],
    )
    _assert_flow(out, "R3 (batch after single)")
    ids = [c["args"][0] for c in _calls(out, "explain")]
    assert sorted(ids) == sorted(FAKE_IDS[:3]) and CONTRIBUTOR_ID not in ids, (
        f"R3: Send of the batch confirm explained the principal of the single confirm: {ids}"
    )


# ===========================================================================
# R4. A failed progress() stops the run
# ===========================================================================


_R4_TEXTS = {"fail": "Fake progress failure.", "reject": "Fake progress failure (no answer).", "none": None}


@pytest.mark.parametrize("mode", list(_R4_TEXTS))
def test_r4_failed_progress_stops_the_run(tmp_path, mode) -> None:
    out = _run_page(
        tmp_path,
        f"?fast=1&progress={mode}",
        TO_STEP5 + OPEN_BATCH + SEND + [
            {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"},
            _settle(1500, "after the progress failure"),
            _snap("stop"),
        ] + GO_TO_6 + [_settle(400), _snap("six")],
    )
    _no_timeouts(out)
    count = len(_calls(out, "explain"))
    assert count == 1, f"R4 ({mode}): the run did not stop when progress() failed: {count} explain() calls"
    error = out["snaps"]["stop"]["error_text"]
    assert error, f"R4 ({mode}): the page shows no error when progress() failed"
    want = _R4_TEXTS[mode]
    if want:
        assert want in error, f"R4 ({mode}): the page does not show the error of progress(): {error!r}"
    six = out["snaps"]["six"]["page_text"]
    for name in FAKE_NAMES[1:3]:
        assert name not in six, f"R4 ({mode}): step 6 lists {name} (not run) as failed: {six[-600:]!r}"


# ===========================================================================
# R5. The run stops only on the exact E15 texts and the R2 text
# ===========================================================================


def _api_e15_texts() -> list[str]:
    tree = ast.parse(_API_PY.read_text(encoding="utf-8"))
    texts = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if re.match(r"The AI model (endpoint|settings) changed\b", node.value):
                texts.append(node.value)
    return sorted(set(texts))


def _js_literal_text(path: Path) -> str:
    text = _strip_js_comments(path.read_text(encoding="utf-8"))
    # Join "a" + "b" (a text over two lines) into one literal.
    return re.sub(r"([\"'])\s*\+\s*\1", "", text)


def test_r5_api_has_the_two_e15_texts() -> None:
    texts = _api_e15_texts()
    assert any("endpoint changed" in t for t in texts) and any("settings changed" in t for t in texts), (
        f"R5: gui/api.py does not have the two E15 texts: {texts}"
    )


def test_r5_page_pins_the_e15_texts_to_the_api() -> None:
    js = _js_literal_text(_APP_JS)
    missing = [t for t in _api_e15_texts() if f'"{t}"' not in js and f"'{t}'" not in js]
    assert not missing, f"R5: app.js does not hold these E15 texts of gui/api.py as text: {missing}"
    assert f'"{R2_TEXT}"' in js or f"'{R2_TEXT}'" in js, f"R5: app.js does not hold the R2 text {R2_TEXT!r}"


def test_r5_page_does_not_match_a_pattern_on_the_error_text() -> None:
    js = _strip_js_comments(_APP_JS.read_text(encoding="utf-8"))
    hits = re.findall(r"/[^/\n]*(?:endpoint changed|settings changed)[^/\n]*/[a-z]*", js, re.I)
    assert not hits, f"R5: app.js matches the error text with a pattern: {hits}"


def test_r5_fake_holds_the_e15_texts_of_the_api() -> None:
    # A check of the judge files: the fake gives the same texts as gui/api.py.
    js = _js_literal_text(_FAKE_JS)
    missing = [t for t in _api_e15_texts() if f'"{t}"' not in js]
    assert not missing, f"judge: tests/gui/fake_api.js does not hold these E15 texts: {missing}"


def test_r5_exact_e15_text_of_the_job_stops_the_run(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&fail=settings_changed",
        TO_STEP5 + OPEN_BATCH + SEND + [
            {"do": "wait_for", "calls": {"explain": 2}, "timeout": 10000, "label": "second explain"},
            _settle(1500, "after the error"),
        ],
    )
    _no_timeouts(out)
    count = len(_calls(out, "explain"))
    assert count == 2, f"R5: the run went on after the E15 text of the job: {count} explain() calls"


@pytest.mark.parametrize("flag", ["server_endpoint_changed", "server_settings_changed", "server_call_endpoint_changed"])
def test_r5_model_server_text_does_not_stop_the_run(tmp_path, flag) -> None:
    out = _run_page(tmp_path, f"?fast=1&fail={flag}", TO_STEP5 + RUN_3)
    count = len(_calls(out, "explain"))
    assert count == 3, f"R5 ({flag}): a model server text stopped the run: {count} explain() calls"
    _no_timeouts(out)


# ===========================================================================
# R6. The page is busy while export_pdf runs
# ===========================================================================


def test_r6_navigation_and_jobs_are_disabled_while_the_export_runs(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1&mode=signin&slow=export_pdf",
        SIGNED_IN_STEP2 + TO_STEP5[1:] + GO_TO_6 + [
            _settle(300),
            _click(EXPORT),
            {"do": "wait", "ms": 300},
            _snap("busy"),
            {"do": "wait_for", "text": "PDF saved to", "timeout": 6000, "label": "export end"},
            _settle(300),
            _snap("after"),
        ],
    )
    _no_timeouts(out)
    busy = out["snaps"]["busy"]
    assert _current(busy) == ["Report"], _current(busy)
    bad = _nav_disabled(busy)
    so = _button(busy, SIGN_OUT)
    if not so or not so["disabled"]:
        bad.append("Sign out")
    states = busy["button_states"]
    for id_ in ("scan", "explain"):
        if id_ in states and not states[id_]["disabled"]:
            bad.append(f"{states[id_]['text']!r} ({id_})")
    for id_, st in states.items():
        if re.match(EXPLAIN_TICKED, st["text"], re.I) and not st["disabled"]:
            bad.append(f"{st['text']!r} ({id_})")
    assert not bad, f"R6: these controls are enabled while export_pdf() runs: {bad}"
    after = out["snaps"]["after"]
    back = _button(after, BACK)
    assert back and not back["disabled"], "R6: Back stays disabled after the export"
    so = _button(after, SIGN_OUT)
    assert so and not so["disabled"], "R6: Sign out stays disabled after the export"


# ===========================================================================
# R7. The W11 question shows on Scan, not on a move between steps
# ===========================================================================


def test_r7_back_and_the_step_bar_ask_nothing_and_keep_the_results(tmp_path) -> None:
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + RUN_3 + BACK_TO_5 + [
            _click(BACK),
            _settle(300),
            _snap("back"),
            {"do": "step_click", "name": "AI model"},
            _settle(300),
            _snap("bar"),
            {"do": "step_click", "name": "Insight"},
            _settle(400),
            _snap("again"),
            {"do": "open_row", "index": 0},
            _settle(400),
            _snap("detail"),
        ],
    )
    back, bar, again, detail = (out["snaps"][k] for k in ("back", "bar", "again", "detail"))
    assert W11_TEXT not in back["page_text"], "R7: Back from step 5 asks the W11 question"
    assert _current(back) == ["Scan"], f"R7: Back from step 5 does not go to step 4: {_current(back)}"
    _assert_flow(out, "R7")
    assert W11_TEXT not in bar["page_text"] and _current(bar) == ["AI model"], (
        f"R7: the step bar jump to step 3 asks or does not move: {_current(bar)}"
    )
    assert _current(again) == ["Insight"] and len(again["rows"]) >= 5, "R7: the results do not stay after the moves"
    assert "(fake AI text)" in detail["ai_text"], "R7: the insight does not stay after the moves"
    assert len(_calls(out, "start_scan")) == 1, "R7: a move between steps started a scan"


def test_r7_set_up_the_ai_model_asks_nothing(tmp_path) -> None:
    out = _run_page(tmp_path, "?fast=1&model=none", TO_STEP5 + [_click(SETUP_AI), _settle(300), _snap("three")])
    _no_timeouts(out)
    three = out["snaps"]["three"]
    assert W11_TEXT not in three["page_text"], "R7: 'Set up the AI model' asks the W11 question"
    assert _current(three) == ["AI model"], f"R7: 'Set up the AI model' does not go to step 3: {_current(three)}"


@pytest.mark.parametrize("with_insight", [True, False], ids=["with-insight", "results-only"])
def test_r7_scan_with_results_asks_first_and_cancel_starts_nothing(tmp_path, with_insight) -> None:
    run = RUN_3 + BACK_TO_5 if with_insight else []
    out = _run_page(
        tmp_path,
        "?fast=1",
        TO_STEP5 + run + [
            _click(BACK),
            _settle(300),
            _snap("back"),
            _wait_current("Scan"),
            {"do": "user_click", "id": "scan"},
            _settle(300),
            _snap("asked"),
            _click(CANCEL),
            _settle(500),
            _snap("cancel"),
            _click(NEXT),
            _wait_current("Insight"),
            {"do": "open_row", "index": 0},
            _settle(400),
            _snap("kept"),
        ],
    )
    assert W11_TEXT not in out["snaps"]["back"]["page_text"], "R7: Back from step 5 asks the W11 question"
    _assert_flow(out, "R7")
    asked, cancel, kept = out["snaps"]["asked"], out["snaps"]["cancel"], out["snaps"]["kept"]
    assert W11_TEXT in asked["page_text"], f"R7: Scan with results does not ask first: {asked['page_text'][-400:]!r}"
    assert _button(asked, CONTINUE) and _button(asked, CANCEL), "R7: the question has no Continue and Cancel"
    bad = _nav_disabled(asked)
    assert not bad, f"R7: these controls are enabled while the question is open: {bad}"
    assert W11_TEXT not in cancel["page_text"] and _current(cancel) == ["Scan"], "R7: Cancel does not close the question"
    assert len(_calls(out, "start_scan")) == 1, "R7: the question or Cancel started a scan"
    assert len(kept["rows"]) >= 5, "R7: the results do not stay after Cancel"
    if with_insight:
        assert "(fake AI text)" in kept["ai_text"], "R7: the insight does not stay after Cancel"
