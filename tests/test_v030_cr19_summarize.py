"""
Judge tests for CR-19 (v0.3.0): the Explain button becomes "Summarize with
AI" with a three-star icon (rulings L1 to L5). The author of these tests did
not write the product code.

The page tests run app.js and index.html in Node.js with the harness
tests/gui/cr16_page_harness.js and the fake API tests/gui/fake_api.js. They
read the two buttons after real changes of the page state. The API tests use
the demo tenant and a fake model. Nothing here reaches Azure, Microsoft Graph,
a model or a secret store.

How the tests read the contract:
- L1: the visible text is the text of the button without the hidden parts and
  without the SVG. The label has the same text with one space between words.
- L2: a star shape is one <polygon>, or one subpath of a <path>, with four or
  more segments. The size of a shape is the size of the box around its points.
  The large star has an area of 1.5 times the area of each small star, or
  more. The test reads no <use> element and no transform.
- L2: currentColor can be an attribute of the SVG or a rule of style.css.
- L3: a text is a string with a space or with a capital letter. A string such
  as "explain-ticked" or "explaining" is a name, and L4 keeps it.
- L5: the README can use "explained" for a past run. It has no "Explain" as
  the name of a step or a button.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib.util
import re
import sys
import threading
from pathlib import Path

import pytest

from arri import engine

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_WEB = _ROOT / "src" / "arri" / "gui" / "web"
_INDEX_HTML = _WEB / "index.html"
_APP_JS = _WEB / "app.js"
_STYLE_CSS = _WEB / "style.css"
_API_PY = _ROOT / "src" / "arri" / "gui" / "api.py"
_MCP_PY = _ROOT / "src" / "arri" / "mcp_server.py"
_FAKE_JS = _TESTS / "gui" / "fake_api.js"
_README = _ROOT / "README.md"


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


cr20 = _load("_arri_judge_cr20_support", _TESTS / "fixtures" / "cr20" / "judge_support.py")
page = _load("_arri_judge_cr19_cr16_pages", _TESTS / "test_v020_cr16.py")
base = page.base
ex = base.ex

_run_page = page._run_page
_snap = page._snap
_settle = page._settle
_click = page._click
_calls = page._calls
_wait_current = page._wait_current
_no_timeouts = page._no_timeouts
TO_STEP5 = page.TO_STEP5

BUTTONS = ("explain", "explain-ticked")
ONE = "Summarize with AI"
AGAIN = "Summarize again with AI"
TICKED = "Summarize with AI ({})"

ENDPOINT_CHANGED = (
    "The AI model endpoint changed after the confirm step. Click Summarize with AI again to see where "
    "the data goes. ARRI sent nothing."
)
MODEL_SETTINGS_CHANGED = "The AI model settings changed. Click Summarize with AI again."
RUN_SETTINGS_CHANGED = "The AI settings changed. Summarize the ticked principals again to see a new confirm."

# The state at 9f74fcc5, before CR-19 (L4).
INSIGHT_PROMPT_SHA256 = "2d20e0b2ea9d7fb160191eae396b37880020366dca0da577c600c7faac858231"
MCP_DESCRIPTION = (
    "Explain what a specific Azure role can actually do: its capability classification, full permission set, "
    "and a plain-English summary. Fast -- does not run a full analysis. Read-only. "
)
JS_FUNCTIONS = {
    "updateExplainTicked", "onExplain", "startExplain", "afterExplain", "onExplainTicked", "explainInRun",
}

SEND_ONE = [
    {"do": "user_click", "id": "explain"},
    {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm of one principal"},
    _snap("confirm_one"),
    {"do": "user_click", "id": "confirm-send"},
    {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "one explain call"},
    _settle(700, "end of one job"),
]
OPEN_BATCH = [
    {"do": "user_click", "id": "explain-ticked"},
    {"do": "wait_for", "visible": "confirm", "timeout": 5000, "label": "confirm of the ticked principals"},
    _snap("confirm_batch"),
]


def _open(index: int, label: str) -> list[dict]:
    return [{"do": "open_row", "index": index}, _settle(400), _snap(label)]


def _tick(index: int, value: bool) -> dict:
    return {"do": "tick", "index": index, "value": value}


# ---------------------------------------------------------------------------
# The parts of a button
# ---------------------------------------------------------------------------


def _walk(node: dict):
    yield node
    for child in node.get("children", []):
        yield from _walk(child)


def _text(node: dict) -> str:
    """Give the text that a user sees and a screen reader reads."""
    if "text" in node:
        return node["text"]
    if node["tag"] == "svg" or node["hidden"] or node["attrs"].get("aria-hidden") == "true":
        return ""
    return "".join(_text(c) for c in node["children"])


def _label(button: dict) -> str:
    return re.sub(r"\s+", " ", _text(button)).strip()


def _button(snap: dict, button_id: str) -> dict:
    button = snap["cr19"]["buttons"][button_id]
    assert button, f"L4: the page has no #{button_id}"
    return button


def _svgs(button: dict) -> list[dict]:
    return [n for n in _walk(button) if n.get("tag") == "svg"]


_NUMBER = r"[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?"
_ARGS = {"M": 2, "L": 2, "H": 1, "V": 1, "C": 6, "S": 4, "Q": 4, "T": 2, "A": 7}


def _subpaths(d: str) -> list[tuple[list[tuple[float, float]], int]]:
    """Give the end points and the number of segments of each subpath."""
    found: list[tuple[list[tuple[float, float]], int]] = []
    x = y = sx = sy = 0.0
    points: list[tuple[float, float]] = []
    count = 0
    for command, text in re.findall(r"([MmLlHhVvCcSsQqTtAaZz])([^MmLlHhVvCcSsQqTtAaZz]*)", d):
        up, relative = command.upper(), command.islower()
        if up == "Z":
            x, y = sx, sy
            continue
        if up == "A":
            # The two flags of an arc can have no space after them.
            arc = rf"({_NUMBER})[\s,]*({_NUMBER})[\s,]*({_NUMBER})[\s,]*([01])[\s,]*([01])[\s,]*({_NUMBER})[\s,]*({_NUMBER})"
            groups = [[float(v) for v in g] for g in re.findall(arc, text)]
        else:
            numbers = [float(v) for v in re.findall(_NUMBER, text)]
            size = _ARGS[up]
            assert numbers and len(numbers) % size == 0, f"judge: cannot read the path command {command}{text}"
            groups = [numbers[i : i + size] for i in range(0, len(numbers), size)]
        for index, group in enumerate(groups):
            if up == "H":
                x = group[0] + (x if relative else 0)
            elif up == "V":
                y = group[0] + (y if relative else 0)
            else:
                x, y = group[-2] + (x if relative else 0), group[-1] + (y if relative else 0)
            if up == "M" and index == 0:
                if count:
                    found.append((points, count))
                points, count, sx, sy = [(x, y)], 0, x, y
            else:
                if not points:
                    points = [(x, y)]
                points.append((x, y))
                count += 1
    if count:
        found.append((points, count))
    return found


def _shapes(svg: dict) -> list[tuple[list[tuple[float, float]], int]]:
    shapes = []
    for node in _walk(svg):
        if node.get("tag") == "polygon":
            numbers = [float(v) for v in re.findall(_NUMBER, node["attrs"].get("points", ""))]
            points = list(zip(numbers[::2], numbers[1::2]))
            shapes.append((points, len(points)))
        elif node.get("tag") == "path":
            shapes.extend(_subpaths(node["attrs"].get("d", "")))
    return shapes


def _box(points) -> tuple[float, float, float, float]:
    xs, ys = [p[0] for p in points], [p[1] for p in points]
    return min(xs), min(ys), max(xs), max(ys)


def _assert_icon(button: dict, where: str) -> None:
    """Check the L2 rules that a change of the label can break."""
    svgs = _svgs(button)
    assert len(svgs) == 1, f"L2 ({where}): the button has {len(svgs)} <svg> elements, expected 1"
    svg = svgs[0]
    assert svg["attrs"].get("aria-hidden") == "true", f"L2 ({where}): the icon has no aria-hidden=\"true\""
    assert svg["attrs"].get("focusable") == "false", f"L2 ({where}): the icon has no focusable=\"false\""
    assert not svg["hidden"], f"L2 ({where}): the icon is hidden"
    assert len(_shapes(svg)) == 3, f"L2 ({where}): the icon has {len(_shapes(svg))} shapes, expected 3"
    nodes = list(_walk(button))
    first_text = next((i for i, n in enumerate(nodes) if n.get("text", "").strip()), None)
    assert first_text is not None, f"L1 ({where}): the button has no label"
    assert nodes.index(svg) < first_text, f"L2 ({where}): the icon is not before the label"


# ---------------------------------------------------------------------------
# L1 and L2. The labels and the icon after real changes of the page state
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def flow(tmp_path_factory) -> dict:
    """One session: ticks, one result, an other principal and a new scan."""
    out = _run_page(
        tmp_path_factory.mktemp("cr19_flow"),
        "?fast=1",
        [_settle(400), _snap("start")]
        + TO_STEP5
        + [_snap("scan"), _tick(0, False), _snap("untick_one"), _tick(1, False), _tick(2, False), _snap("untick_all"),
           _tick(4, True), _snap("tick_one")]
        + _open(3, "open")
        + SEND_ONE
        + [_snap("result")]
        + _open(1, "other")
        + _open(3, "back_to_result")
        + [
            _click(page.BACK),
            _wait_current("Scan"),
            {"do": "user_click", "id": "scan"},
            _settle(300),
            _click(page.CONTINUE),
            _wait_current("Insight"),
            _settle(600),
            _snap("new_scan"),
        ]
        + _open(3, "open_after_new_scan"),
    )
    _no_timeouts(out)
    assert len(_calls(out, "explain")) == 1 and len(_calls(out, "start_scan")) == 2, "judge: the flow did not run"
    return out


@pytest.fixture(scope="module")
def run_flow(tmp_path_factory) -> dict:
    """The run of the three ticked principals, with a snapshot in the run."""
    out = _run_page(
        tmp_path_factory.mktemp("cr19_run"),
        "",
        TO_STEP5[:-2]
        + [_wait_current("Insight", 15000), _settle(500)]
        + OPEN_BATCH
        + [
            {"do": "user_click", "id": "confirm-send"},
            {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"},
            {"do": "wait", "ms": 150},
            _snap("running"),
            {"do": "wait_for", "calls": {"explain": 3}, "timeout": 20000, "label": "three explain calls"},
            _settle(3500, "run end"),
        ]
        + page.BACK_TO_5
        + _open(0, "after_run"),
        timeout=120,
    )
    _no_timeouts(out)
    return out


@pytest.mark.parametrize(
    ("label", "expected"),
    [("start", 0), ("scan", 3), ("untick_one", 2), ("untick_all", 0), ("tick_one", 1), ("new_scan", 3)],
)
def test_l1_ticked_button_names_the_count(flow, label, expected) -> None:
    text = _label(_button(flow["snaps"][label], "explain-ticked"))
    assert text == TICKED.format(expected), f"L1 ({label}): #explain-ticked shows {text!r}"


def test_l1_ticked_button_count_is_the_number_of_ticks_in_each_state(flow, run_flow) -> None:
    for out in (flow, run_flow):
        for label, snap in out["snaps"].items():
            ticks = sum(1 for r in snap["rows"] if r["checked"])
            text = _label(_button(snap, "explain-ticked"))
            assert text == TICKED.format(ticks), f"L1 ({label}): {ticks} ticks, and the button shows {text!r}"


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("start", ONE),
        ("open", ONE),
        ("confirm_one", ONE),
        ("result", AGAIN),
        ("other", ONE),
        ("back_to_result", AGAIN),
        ("open_after_new_scan", ONE),
    ],
)
def test_l1_button_of_one_principal(flow, label, expected) -> None:
    text = _label(_button(flow["snaps"][label], "explain"))
    assert text == expected, f"L1 ({label}): #explain shows {text!r}"


def test_l1_button_of_one_principal_after_a_run(run_flow) -> None:
    snap = run_flow["snaps"]["after_run"]
    assert snap["ai_visible"], "judge: the detail shows no AI result after the run"
    assert _label(_button(snap, "explain")) == AGAIN, "L1: #explain does not say that a result exists"


@pytest.mark.parametrize("button_id", BUTTONS)
def test_l2_icon_stays_after_each_change_of_the_state(flow, run_flow, button_id) -> None:
    for out in (flow, run_flow):
        for label, snap in out["snaps"].items():
            _assert_icon(_button(snap, button_id), f"#{button_id}, {label}")


@pytest.mark.parametrize("button_id", BUTTONS)
def test_l2_icon_does_not_change(flow, run_flow, button_id) -> None:
    icons = {
        repr(_svgs(_button(snap, button_id))) for out in (flow, run_flow) for snap in out["snaps"].values()
    }
    assert "[]" not in icons and len(icons) == 1, f"L2: the icon of #{button_id} changes with the state: {icons}"


@pytest.mark.parametrize("button_id", BUTTONS)
def test_l2_one_large_star_and_two_small_stars(flow, button_id) -> None:
    svg = (_svgs(_button(flow["snaps"]["start"], button_id)) or [None])[0]
    assert svg, f"L2: #{button_id} has no icon"
    tags = [n["tag"] for n in _walk(svg) if "tag" in n]
    extra = sorted(set(tags) - {"svg", "g", "path", "polygon"})
    assert not extra, f"L2: the icon of #{button_id} has other elements than the three stars: {extra}"
    shapes = _shapes(svg)
    assert len(shapes) == 3, f"L2: the icon of #{button_id} has {len(shapes)} shapes, expected 3"
    for points, segments in shapes:
        assert segments >= 4, f"L2: a shape of #{button_id} with {segments} segments is not a star"
    boxes = [_box(points) for points, _ in shapes]
    areas = sorted((b[2] - b[0]) * (b[3] - b[1]) for b in boxes)
    assert areas[0] > 0, f"L2: a star of #{button_id} has no size: {boxes}"
    assert areas[2] >= 1.5 * areas[1], f"L2: #{button_id} has no star that is larger than the two others: {areas}"
    view = [float(v) for v in re.findall(_NUMBER, svg["attrs"].get("viewbox", ""))]
    assert len(view) == 4, f"L2: the icon of #{button_id} has no viewBox"
    for b in boxes:
        inside = (
            b[0] >= view[0] - 0.5 and b[1] >= view[1] - 0.5
            and b[2] <= view[0] + view[2] + 0.5 and b[3] <= view[1] + view[3] + 0.5
        )
        assert inside, f"L2: a star of #{button_id} is outside the viewBox {view}: {b}"


def _css_paint(svg: dict) -> list[tuple[str, str]]:
    """Give the fill and the stroke of the style.css rules for the icon."""
    css = re.sub(r"/\*.*?\*/", " ", _STYLE_CSS.read_text(encoding="utf-8"), flags=re.S)
    names = {c for n in _walk(svg) if "tag" in n for c in n["attrs"].get("class", "").split()}
    found = []
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        if not re.search(r"(?<![\w.#-])svg\b", selector) and not any(
            re.search(rf"\.{re.escape(n)}(?![\w-])", selector) for n in names
        ):
            continue
        found += re.findall(r"(?<![\w-])(fill|stroke)\s*:\s*([^;]+)", body)
    return [(k, v.strip()) for k, v in found]


@pytest.mark.parametrize("button_id", BUTTONS)
def test_l2_icon_uses_current_color_only(flow, button_id) -> None:
    svg = (_svgs(_button(flow["snaps"]["start"], button_id)) or [None])[0]
    assert svg, f"L2: #{button_id} has no icon"
    paint = [
        (k, n["attrs"][k]) for n in _walk(svg) if "tag" in n for k in ("fill", "stroke") if k in n["attrs"]
    ] + _css_paint(svg)
    values = [v.lower() for _, v in paint]
    assert "currentcolor" in values, f"L2: the icon of #{button_id} does not use currentColor: {paint}"
    other = [p for p in paint if p[1].lower() not in ("currentcolor", "none", "inherit")]
    assert not other, f"L2: the icon of #{button_id} has a color of its own: {other}"


@pytest.mark.parametrize("button_id", BUTTONS)
def test_l2_accessible_name_is_the_label(flow, run_flow, button_id) -> None:
    for out in (flow, run_flow):
        for label, snap in out["snaps"].items():
            button = _button(snap, button_id)
            assert _svgs(button), f"L2 ({label}): #{button_id} has no icon"
            for node in _walk(button):
                if "tag" not in node:
                    continue
                assert node["tag"] not in ("title", "desc", "text"), f"L2 ({label}): <{node['tag']}> in #{button_id}"
                named = {"aria-label", "aria-labelledby", "title"} & set(node["attrs"])
                assert not named, f"L2 ({label}): {sorted(named)} in #{button_id} changes the accessible name"


def test_l2_no_inline_style_external_file_emoji_or_icon_font(flow) -> None:
    html = re.sub(r"<!--.*?-->", " ", _INDEX_HTML.read_text(encoding="utf-8"), flags=re.S)
    css = _STYLE_CSS.read_text(encoding="utf-8")
    js = base._strip_js_comments(_APP_JS.read_text(encoding="utf-8"))
    for button_id in BUTTONS:
        button = _button(flow["snaps"]["start"], button_id)
        assert _svgs(button), f"L2: #{button_id} has no icon"
        for node in _walk(button):
            if "tag" in node:
                assert node["tag"] not in ("img", "image", "use", "style", "i"), f"L2: <{node['tag']}> in #{button_id}"
                bad = {"style", "src", "href", "xlink:href"} & set(node["attrs"])
                assert not bad, f"L2: {sorted(bad)} in #{button_id}"
    assert not re.search(r"<style\b|<[^>]*\sstyle\s*=", html), "L2: index.html has an inline style"
    policy = re.search(r'http-equiv="Content-Security-Policy"\s+content="([^"]*)"', html)
    assert policy and policy.group(1) == page.CSP, "L2: the CSP of the page changed"
    assert not re.search(r"@font-face|@import", css), "L2: style.css loads a font or an other file"
    # Star and sparkle characters, also as a CSS or a JS escape.
    star = r"[\u2605\u2606\u2721-\u274b\u2b50\U0001f31f\U0001f320\U0001f4ab]"
    escape = r"(?i)(?:\\u?\{?0*|&#x)(?:2605|2606|272[1-9a-f]|273[0-9a-f]|274[0-9a-b]|2b50|1f31f|1f320|1f4ab)\b"
    for name, text in (("index.html", html), ("app.js", js), ("style.css", css)):
        assert not re.search(star, text) and not re.search(escape, text), f"L2: {name} has a star character"


# ---------------------------------------------------------------------------
# L3. The other visible texts
# ---------------------------------------------------------------------------

# A string that is a name (an id, a method, a state, a key), not a text.
_NAME = re.compile(r"[#.]?[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*\Z")


def _js_strings(path: Path) -> list[str]:
    text = base._strip_js_comments(path.read_text(encoding="utf-8"))
    return [m[1:-1] for m in re.findall(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\.)*`', text)]


def _api_strings() -> list[str]:
    tree = ast.parse(_API_PY.read_text(encoding="utf-8"))
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            docs.add(id(node.value))
    return [
        n.value for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs
    ]


def _old_word(strings: list[str]) -> list[str]:
    return [s for s in strings if re.search(r"(?i)explain", s) and not _NAME.match(s)]


def test_l3_index_html_has_no_explain_text() -> None:
    html = re.sub(r"<!--.*?-->", " ", _INDEX_HTML.read_text(encoding="utf-8"), flags=re.S)
    texts = [t.strip() for t in re.findall(r">([^<]+)<", html) if t.strip()]
    texts += re.findall(r'\s(?:title|aria-label|placeholder|alt|label)="([^"]*)"', html)
    old = [t for t in texts if re.search(r"(?i)\bexplain", t)]
    assert not old, f"L3: index.html still shows: {old}"
    assert "Tick the principals to summarize." in re.sub(r"\s+", " ", html), "L3: the hint under the table"


@pytest.mark.parametrize("name", ["app.js", "api.py", "fake_api.js"])
def test_l3_scripts_have_no_explain_text(name) -> None:
    strings = {
        "app.js": lambda: _js_strings(_APP_JS),
        "api.py": _api_strings,
        "fake_api.js": lambda: _js_strings(_FAKE_JS),
    }[name]()
    assert len(strings) > 50, f"judge: found only {len(strings)} strings in {name}"
    old = _old_word(strings)
    assert not old, f"L3: {name} still has these texts: {old}"


def test_l3_page_shows_no_explain_text_in_the_flows(flow, run_flow) -> None:
    for out in (flow, run_flow):
        texts = list(out["writes"]) + [s["page_text"] for s in out["snaps"].values()]
        old = [t[:160] for t in texts if re.search(r"(?i)\bexplain", t)]
        assert not old, f"L3: the page shows {old[:5]}"


@pytest.mark.parametrize(
    "query",
    ["?fast=1&fail=explain", "?fast=1&fail=endpoint_changed", "?fast=1&fail=settings_changed",
     "?fast=1&change=model", "?fast=1&progress=reject"],
)
def test_l3_page_shows_no_explain_text_when_a_run_fails(tmp_path, query) -> None:
    out = _run_page(
        tmp_path,
        query,
        TO_STEP5 + OPEN_BATCH + [
            {"do": "user_click", "id": "confirm-send"},
            {"do": "wait_for", "calls": {"explain": 1}, "timeout": 5000, "label": "first explain"},
            _settle(1200, "run end"),
            _snap("end"),
        ],
    )
    _no_timeouts(out)
    texts = list(out["writes"]) + [s["page_text"] for s in out["snaps"].values()]
    old = [t[:160] for t in texts if re.search(r"(?i)\bexplain", t)]
    assert not old, f"L3 ({query}): the page shows {old[:5]}"


@pytest.mark.parametrize(
    ("query", "calls", "text"),
    [
        ("?fast=1&fail=endpoint_changed", 2, ENDPOINT_CHANGED),
        ("?fast=1&fail=settings_changed", 2, MODEL_SETTINGS_CHANGED),
        ("?fast=1&change=model", 1, RUN_SETTINGS_CHANGED),
    ],
)
def test_l3_text_that_stops_a_run(tmp_path, query, calls, text) -> None:
    out = _run_page(
        tmp_path,
        query,
        TO_STEP5 + OPEN_BATCH + [
            {"do": "user_click", "id": "confirm-send"},
            {"do": "wait_for", "calls": {"explain": calls}, "timeout": 8000, "label": "explain calls"},
            _settle(1200, "run end"),
            _snap("end"),
        ],
    )
    _no_timeouts(out)
    assert len(_calls(out, "explain")) == calls, f"L3/L4: the text did not stop the run: {query}"
    assert text in out["snaps"]["end"]["error_text"], f"L3: the page shows {out['snaps']['end']['error_text']!r}"


def test_l3_progress_title_and_run_line(run_flow) -> None:
    texts = run_flow["snaps"]["running"]["cr19"]["texts"]
    assert texts["title"] == "AI summary", f"L3: the progress title is {texts['title']!r}"
    assert texts["run_line"] == f"Summarizing 1 of 3: {page.FAKE_NAMES[0]}", f"L3: the run line is {texts['run_line']!r}"
    for k, name in enumerate(page.FAKE_NAMES[:3], 1):
        assert f"Summarizing {k} of 3: {name}" in run_flow["writes"], f"L3: no run line for principal {k}"


def test_l3_confirm_count(flow, run_flow) -> None:
    one = flow["snaps"]["confirm_one"]["cr19"]["texts"]["confirm_count"]
    three = run_flow["snaps"]["confirm_batch"]["cr19"]["texts"]["confirm_count"]
    assert one == "Principals to summarize: 1.", f"L3: the confirm count is {one!r}"
    assert three == "Principals to summarize: 3.", f"L3: the confirm count is {three!r}"


def _hold_the_worker(ex, change_url: str | None = None) -> threading.Event:
    """Hold the job before it reads its settings, then let it go on."""
    module = base._gui_api_module()
    real = module.llm_client.resolve_config
    main = threading.current_thread()
    gate = ex.gate()

    def resolve(*args, **kwargs):
        cfg = real(*args, **kwargs)
        if threading.current_thread() is main:
            return cfg
        gate.wait(10)
        return dataclasses.replace(cfg, base_url=change_url) if change_url else cfg

    ex.mp.setattr(module.llm_client, "resolve_config", resolve)
    return gate


def test_l3_l4_api_job_messages_and_state(ex) -> None:
    ex.use_env_endpoint()
    api = base._demo_api(ex)
    worker = _hold_the_worker(ex)
    ex.model.gate = ex.gate()
    base._assert_ok(api.explain_plan(base.DEMO_OWNER), "explain_plan()")
    assert api.explain(base.DEMO_OWNER, True) == {"ok": True}
    first = base._progress(api)
    assert (first["state"], first["message"]) == ("explaining", "Starting the AI summary"), first
    worker.set()
    waiting = base._wait_for(api, lambda p: p["message"] != first["message"])
    assert waiting["state"] == "explaining", f"L4: the job state changed: {waiting}"
    assert waiting["message"] == f"Waiting for the model ({base.MODEL}) to summarize demo-owner.", waiting
    ex.model.gate.set()
    end = base._wait(api)
    assert (end["state"], end["message"]) == ("done", "AI summary complete."), end


def test_l3_api_text_when_the_endpoint_changes_after_the_plan(ex) -> None:
    ex.use_env_endpoint(base.LOCAL_URL)
    api = base._demo_api(ex)
    base._assert_ok(api.explain_plan(base.DEMO_OWNER), "explain_plan()")
    ex.mp.setenv("LLM_BASE_URL", base.OTHER_LOCAL_URL)
    refused = api.explain(base.DEMO_OWNER, True)
    assert refused == {"ok": False, "error": ENDPOINT_CHANGED}, refused
    assert not ex.model.calls


def test_l3_api_text_when_the_settings_change_in_the_job(ex) -> None:
    ex.use_env_endpoint(base.LOCAL_URL)
    api = base._demo_api(ex)
    _hold_the_worker(ex, base.OTHER_LOCAL_URL).set()
    end = base._explain(api, base.DEMO_OWNER, True)
    assert (end["state"], end["error"]) == ("error", MODEL_SETTINGS_CHANGED), end
    assert not ex.model.calls


def test_l3_api_text_when_the_job_fails(ex) -> None:
    ex.use_env_endpoint()
    api = base._demo_api(ex)

    def fail(*args, **kwargs):
        raise RuntimeError("judge failure")

    ex.mp.setattr(engine, "enrich_report", fail)
    end = base._explain(api, base.DEMO_OWNER, True)
    assert end["state"] == "error", end
    assert end["error"].startswith("The AI summary did not complete: ") and "judge failure" in end["error"], end


def test_l3_api_text_when_the_plan_fails(ex) -> None:
    ex.use_env_endpoint()
    api = base._demo_api(ex)

    def fail(*args, **kwargs):
        raise RuntimeError("judge failure")

    ex.mp.setattr(engine, "enrichment_plan", fail)
    result = api.explain_plan(base.DEMO_OWNER)
    assert result["ok"] is False, result
    text = "ARRI cannot make the plan for the AI summary: "
    assert result["error"].startswith(text) and "judge failure" in result["error"], result


# ---------------------------------------------------------------------------
# L4. The behavior and the names stay
# ---------------------------------------------------------------------------


def test_l4_names_stay(ex) -> None:
    html = _INDEX_HTML.read_text(encoding="utf-8")
    js = base._strip_js_comments(_APP_JS.read_text(encoding="utf-8"))
    for button_id in BUTTONS:
        assert len(re.findall(rf'<button\b[^>]*\bid="{button_id}"', html)) == 1, f"L4: no button #{button_id}"
    functions = set(re.findall(r"\bfunction\s+([A-Za-z_$][\w$]*)", js))
    assert JS_FUNCTIONS <= functions, f"L4: app.js has no {sorted(JS_FUNCTIONS - functions)}"
    for call in (r"\bapi\.explain\(", r"\bapi\.explain_plan\(", r"\.explained\b", r'"explaining"'):
        assert re.search(call, js), f"L4: app.js does not use {call}"
    ex.use_env_endpoint()
    api = base._demo_api(ex)
    assert callable(api.explain) and callable(api.explain_plan)
    base._explain(api, base.DEMO_OWNER, True)
    flags = {p["principal_id"]: p["explained"] for p in api.results()["principals"]}
    assert flags[base.DEMO_OWNER] is True and sum(flags.values()) == 1, f"L4: the key explained: {flags}"


def test_l4_prompt_and_mcp_tool_do_not_change() -> None:
    # T1: CR-20 N17 and CR-21 Q1 add two rules. Each other character stays.
    found = cr20.old_prompt_sha256(engine.INSIGHT_PROMPT)
    assert found == INSIGHT_PROMPT_SHA256, "L4: INSIGHT_PROMPT changed"
    tree = ast.parse(_MCP_PY.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        words = {k.arg: k.value for k in node.keywords}
        name = words.get("name")
        if isinstance(name, ast.Constant) and name.value == "azure_rbac_explain_role":
            texts = [n.value for n in ast.walk(words["description"]) if isinstance(n, ast.Constant)]
            assert MCP_DESCRIPTION in texts, f"L4: the description of the MCP tool changed: {texts}"
            return
    pytest.fail("L4: the MCP tool azure_rbac_explain_role is not there")


# ---------------------------------------------------------------------------
# L5. The README
# ---------------------------------------------------------------------------


def _readme() -> str:
    return _README.read_text(encoding="utf-8")


def _slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def test_l5_section_heading_and_links() -> None:
    text = _readme()
    headings = re.findall(r"(?m)^#{1,6}\s+(.+?)\s*$", text)
    assert re.search(r"(?m)^### Summarize with AI\s*$", base._readme_gui_section()), "L5: no section in Desktop GUI"
    assert not [h for h in headings if re.match(r"(?i)explain\b", h)], "L5: the README has an Explain heading"
    links = re.findall(r"\]\(#([^)\s]+)\)", text)
    assert "explain" not in links, "L5: a link goes to #explain"
    assert links.count("summarize-with-ai") >= 2, f"L5: links to the section: {links}"
    slugs = {_slug(h) for h in headings}
    assert not [link for link in links if link not in slugs], f"L5: a link has no heading: {links}"


def test_l5_text_names_the_new_labels() -> None:
    m = re.search(r"(?ms)^### Summarize with AI\s*$(.*?)(?=^#{1,3}\s)", _readme())
    assert m, "L5: the README has no section ### Summarize with AI"
    section = m.group(1)
    assert re.search(r"\*\*Summarize with AI(?::)?\*\*", section), "L5: the section does not name the button of one principal"
    assert re.search(r"Summarize with AI \(", section), "L5: the section does not name the button of the ticked principals"
    assert re.search(r"Summarizing \w+ of \w+: ", section), "L5: the section does not give the new progress line"


def test_l5_no_text_names_explain_as_a_step_or_a_button() -> None:
    old = [line[:160] for line in _readme().splitlines() if re.search(r"\bExplain(?:ing)?\b", line)]
    assert not old, f"L5: the README still names Explain: {old}"
    assert not re.search(r"(?i)\bclick\W+(?:\w+\W+){0,2}explain\b", _readme()), "L5: the README tells the user to click Explain"
