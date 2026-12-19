"""
Judge tests for v0.3.0, CR-22: the page of the GUI (S5, S10, S12, F3).

Node.js runs app.js with the fake DOM of tests/gui/cr16_page_harness.js and
the fake API tests/gui/fake_api.js. No test opens a window or a browser.

How the judge reads the contract (judge choices, for the builder):
- S5: with no principal, the page shows no count line and no button.
- S5 "the keyboard focus goes to the first new row": the focus is on the row
  or on a control in the row, and that element can have the focus.
- S5 "keeps the order": the rows have the same names in the same order. A
  row can get the mark of the AI summary.
"""

from __future__ import annotations

import importlib.util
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

page = c22.load("_arri_judge_cr16_page", c22.TESTS / "test_v020_cr16.py")
MORE = {"do": "user_click", "id": "show-more"}
FOCUS = {"do": "focus", "id": "show-more"}


def _snap(label: str) -> dict:
    return page._snap(label)


def _run(tmp_path, query: str, steps: list) -> dict:
    """Run the page. Without the new elements, each run would stop in the harness; this gives the reason."""
    text = (c22.SRC / "gui" / "web" / "index.html").read_text(encoding="utf-8")
    missing = [i for i in ("principal-count", "show-more", "subs-skipped") if f'id="{i}"' not in text]
    assert not missing, f"S5/F3: index.html has no element {missing}"
    return page._run_page(tmp_path, query, steps)


def _go(tmp_path, query: str, steps: list) -> dict:
    out = _run(tmp_path, "?fast=1" + query, page.TO_STEP5 + steps)
    page._no_timeouts(out)
    return out["snaps"]


def _names(snap: dict) -> list[list[str]]:
    """The text of each row up to the resolution, without the mark "AI"."""
    return [re.sub(r"\bAI\b", "", r["text"]).split(" Resolved ")[0].split() for r in snap["rows"]]


def _ticks(snap: dict) -> list[int]:
    return [i for i, r in enumerate(snap["rows"]) if r["checked"]]


def _count(snap: dict) -> str:
    item = snap["cr22"]["count"]
    assert item is not None, "S5: the page has no element #principal-count"
    return item["text"] if item["visible"] else ""


def _button(snap: dict) -> str | None:
    """The text of the button, or None when it does not show."""
    state = snap["button_states"].get("show-more")
    assert state is not None, "S5: the page has no button #show-more"
    return state["text"] if state["visible"] else None


def _page_line(shown: int, n: int) -> str:
    if n == 1:
        return "Showing the only principal."
    if shown == n:
        return f"Showing all {n} principals."
    end = " The report file lists all of them." if shown == 50 else ""
    return f"Showing {shown} of {n} principals.{end}"


# ===========================================================================
# S5. The rows, the line and the button
# ===========================================================================


@pytest.mark.parametrize("n", [1, 3, 10, 11, 15, 20, 21, 50, 51, 99])
def test_s5_texts_and_buttons(tmp_path, n) -> None:
    most = min(n, 50)
    views = [min(10, most)]
    while views[-1] < most:
        views.append(min(views[-1] + 10, most))
    steps = [_snap("v0")]
    for k in range(1, len(views)):
        steps += [MORE, _snap(f"v{k}")]
    snaps = _go(tmp_path, f"&principals={n}", steps)
    for k, shown in enumerate(views):
        snap = snaps[f"v{k}"]
        assert len(snap["rows"]) == shown, f"S5: view {k} of {n} principals has {len(snap['rows'])} rows, not {shown}"
        assert _count(snap) == _page_line(shown, n), f"S5: view {k} of {n}: {_count(snap)!r}"
        left = most - shown
        assert _button(snap) == (f"Show {min(10, left)} more" if left else None), f"S5: view {k} of {n}: {_button(snap)!r}"


def test_s5_no_principal(tmp_path) -> None:
    snap = _go(tmp_path, "&principals=0", [_snap("five")])["five"]
    assert snap["rows"] == [] and _button(snap) is None
    assert _count(snap) == "", f"S5: {_count(snap)!r}"


def test_s5_the_rows_are_in_rank_order(tmp_path) -> None:
    snaps = _go(tmp_path, "&principals=23", [_snap("a"), MORE, _snap("b"), MORE, _snap("c")])
    c = _names(snaps["c"])
    assert len({" ".join(x) for x in c}) == 23, "S5: a row shows two times"
    assert _names(snaps["a"]) == c[:10] and _names(snaps["b"]) == c[:20], "S5: Show more changed the rows before"
    ranks = [int(x[0]) for x in c]
    assert ranks == sorted(ranks), f"S5: the ranks are {ranks}"


def test_s5_focus(tmp_path) -> None:
    """The focus stays on the button, and goes to the first new row when the button goes away."""
    snaps = _go(tmp_path, "&principals=25", [FOCUS, MORE, _snap("more"), MORE, _snap("last")])
    focus = snaps["more"]["cr22"]["focus"]
    assert focus["id"] == "show-more" and focus["visible"], f"S5: the focus is at {focus}"
    focus = snaps["last"]["cr22"]["focus"]
    assert _button(snaps["last"]) is None, "judge: the button still shows"
    assert focus["row"] == 20, f"S5: the focus is not in the first new row: {focus}"
    assert focus["visible"] and focus["focusable"], f"S5: the element cannot have the focus: {focus}"


def test_s5_the_focus_of_a_mouse_click(tmp_path) -> None:
    """Some web views do not give a button the focus when a user clicks it."""
    snaps = _go(tmp_path, "&principals=21", [MORE, _snap("more"), MORE, _snap("last")])
    assert snaps["more"]["cr22"]["focus"]["id"] == "show-more", snaps["more"]["cr22"]["focus"]
    assert snaps["last"]["cr22"]["focus"]["row"] == 20, snaps["last"]["cr22"]["focus"]


def test_s5_show_more_keeps_the_ticks_and_the_open_detail(tmp_path) -> None:
    steps = [
        _snap("start"),
        {"do": "tick", "index": 0, "value": False},
        {"do": "tick", "index": 6, "value": True},
        {"do": "open_row", "index": 4},
        page._settle(300),
        _snap("before"),
        MORE,
        _snap("after"),
        {"do": "tick", "index": 14, "value": True},
        MORE,
        _snap("end"),
    ]
    snaps = _go(tmp_path, "&principals=30", steps)
    assert _ticks(snaps["start"]) == [0, 1, 2], f"S5: the first ticks are {_ticks(snaps['start'])}"
    before, after, end = snaps["before"], snaps["after"], snaps["end"]
    assert before["visible"]["detail"] and before["detail_rows"] == 4, "judge: the detail of demo-stacker is not open"
    assert _ticks(before) == _ticks(after) == [1, 2, 6], f"S5: the ticks are {_ticks(after)}"
    assert after["visible"]["detail"] and after["detail_rows"] == 4, "S5: Show more closed the open detail"
    assert _ticks(end) == [1, 2, 6, 14] and end["visible"]["detail"], f"S5: the ticks are {_ticks(end)}"
    assert page._button(end, page.EXPLAIN_TICKED)["text"].endswith("(4)"), "S5: the count of the AI button"


def test_s5_a_refresh_after_an_ai_summary_keeps_the_view(tmp_path) -> None:
    run = [
        page._click(page.EXPLAIN_TICKED),
        {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm panel"},
        {"do": "user_click", "id": "confirm-send"},
        {"do": "wait_for", "calls": {"explain": 2}, "timeout": 15000, "label": "two explain calls"},
        page._settle(900, "run end"),
    ]
    ticks = [{"do": "tick", "index": i, "value": i in (10, 17)} for i in (0, 1, 2, 10, 17)]
    steps = [MORE, *ticks, _snap("before"), *run, *page.BACK_TO_5, _snap("after")]
    out = _run(tmp_path, "?fast=1&principals=35", page.TO_STEP5 + steps)
    page._no_timeouts(out)
    before, after = out["snaps"]["before"], out["snaps"]["after"]
    sent = [c["args"][0] for c in page._calls(out, "explain")]
    assert len(sent) == 2 and len(page._calls(out, "results")) >= 2, f"judge: explain {sent}, or no refresh"
    assert _ticks(before) == [10, 17]
    assert len(after["rows"]) == 20, f"S5: the refresh shows {len(after['rows'])} rows, not 20"
    assert _ticks(after) == [10, 17], f"S5: the ticks after the refresh are {_ticks(after)}"
    assert _names(after) == _names(before), "S5: the refresh changed the order"
    assert (_count(after), _button(after)) == ("Showing 20 of 35 principals.", "Show 10 more")
    marked = [i for i, r in enumerate(after["rows"]) if re.search(r"\bAI\b", r["text"])]
    assert marked == [10, 17], f"S5: the rows with the AI mark are {marked}"


def test_s5_the_default_run_sends_the_first_three_only(tmp_path) -> None:
    out = _run(tmp_path, "?fast=1&principals=51", page.TO_STEP5 + [MORE, MORE, *page.RUN_3])
    page._no_timeouts(out)
    assert [c["args"][0] for c in page._calls(out, "explain")] == page.FAKE_IDS[:3]


def test_s5_the_detail_of_a_new_row(tmp_path) -> None:
    out = _run(
        tmp_path,
        "?fast=1&principals=20",
        page.TO_STEP5 + [MORE, {"do": "open_row", "index": 19}, page._settle(300), _snap("detail")],
    )
    page._no_timeouts(out)
    (call,) = page._calls(out, "principal")
    assert call["result"]["ok"] is True and call["result"]["principal"]["display_name"] == "demo-extra-20", call
    assert out["snaps"]["detail"]["visible"]["detail"]


def test_s5_a_new_scan_goes_back_to_10(tmp_path) -> None:
    steps = [
        MORE,
        {"do": "tick", "index": 0, "value": False},
        {"do": "tick", "index": 15, "value": True},
        _snap("first"),
        page._click(page.BACK),
        page._wait_current("Scan"),
        {"do": "user_click", "id": "scan"},
        page._settle(300),
        page._click(page.CONTINUE),
        {"do": "wait_for", "calls": {"start_scan": 2}, "timeout": 8000, "label": "second scan"},
        page._wait_current("Insight"),
        page._settle(500),
        _snap("second"),
    ]
    snaps = _go(tmp_path, "&principals=35", steps)
    assert len(snaps["first"]["rows"]) == 20
    second = snaps["second"]
    assert len(second["rows"]) == 10, f"S5: the new scan shows {len(second['rows'])} rows"
    assert _ticks(second) == [0, 1, 2], f"S5: the ticks are {_ticks(second)}"
    assert (_count(second), _button(second)) == ("Showing 10 of 35 principals.", "Show 10 more")
    # A tick of the earlier scan on a row that does not show would count here.
    assert page._button(second, page.EXPLAIN_TICKED)["text"].endswith("(3)"), "S5: a row that does not show is ticked"


def test_s5_the_button_is_off_only_with_the_table(tmp_path) -> None:
    """While a run is active, the button can be off only if the tick boxes are off."""
    steps = [
        _snap("idle"),
        page._click(page.EXPLAIN_TICKED),
        {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm panel"},
        {"do": "user_click", "id": "confirm-send"},
        {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain call"},
        _snap("busy"),
    ]
    start = [*page.TO_STEP4, {"do": "user_click", "id": "scan"}, page._wait_current("Insight", 30000), page._settle(500)]
    out = _run(tmp_path, "?principals=30&slow=explain_plan", start + steps)
    page._no_timeouts(out)
    idle, busy = out["snaps"]["idle"], out["snaps"]["busy"]
    assert idle["button_states"]["show-more"]["disabled"] is False
    off = busy["button_states"]["show-more"]["disabled"]
    boxes = {r["box_disabled"] for r in busy["rows"]}
    assert not off or boxes == {True}, f"S5: the button is off, but the tick boxes are {boxes}"


# ===========================================================================
# S10 and S12. The report file is not there
# ===========================================================================


def test_s10_an_absent_key_counts_as_true(tmp_path) -> None:
    steps = [_snap("v0")]
    for k in range(1, 5):
        steps += [MORE, _snap(f"v{k}")]
    snaps = _go(tmp_path, "&principals=51&report=absent", steps)
    got = [_count(snaps[f"v{k}"]) for k in range(5)]
    assert got == [_page_line(shown, 51) for shown in (10, 20, 30, 40, 50)], f"S10: {got}"


@pytest.mark.parametrize("n", [0, 1, 3, 11, 50, 51])
def test_s12_each_view_tells_that_the_report_file_is_not_there(tmp_path, n) -> None:
    views = list(range(10, min(n, 50), 10)) + [min(n, 50)]
    steps = [_snap("v0")]
    for k in range(1, len(views)):
        steps += [MORE, _snap(f"v{k}")]
    snaps = _go(tmp_path, f"&principals={n}&report=unsaved", steps)
    got = [_count(snaps[f"v{k}"]) for k in range(len(views))]
    lines = [_page_line(shown, n).replace(" The report file lists all of them.", "") for shown in views]
    want = [f"{line} ARRI could not write the report file." for line in lines] if n else [""]
    assert got == want, f"S12: {got}"


# ===========================================================================
# F3. The subscriptions step
# ===========================================================================


@pytest.mark.parametrize("skipped", [0, 1, 4])
@pytest.mark.parametrize("subs", ["", "&subs=none"], ids=["two", "none"])
def test_f3_the_line_in_the_subscriptions_step(tmp_path, skipped, subs) -> None:
    out = _run(tmp_path, f"?fast=1&skipped={skipped}{subs}", [page._settle(400), _snap("two")])
    snap = out["snaps"]["two"]
    item = snap["cr22"]["skipped"]
    assert item is not None, "F3: the page has no element #subs-skipped"
    if skipped:
        assert item["visible"] and item["text"] == c22.skipped_line(skipped), f"F3: {item}"
    else:
        assert not item["visible"] or item["text"] == "", f"F3: {item}"
        assert "state is not Enabled" not in snap["page_text"]
