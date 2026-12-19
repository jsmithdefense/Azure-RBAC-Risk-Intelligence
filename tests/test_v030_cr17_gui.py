"""
Judge tests for v0.3.0, CR-17 section G (the GUI) and the GUI parts of A9,
F1, O3, O4, R6 and X4.

The page tests run the page in Node.js with the fake DOM of
tests/gui/cr16_page_harness.js and the fake API tests/gui/fake_api.js. The
Python tests run GuiApi in demo mode. No test calls Azure, Microsoft Graph
or a model.

How the judge reads the contract (judge choices, for the builder):
- G4: GuiApi.results() gives the keys ok, summary, subscriptions (R2
  items), ranking_basis (the A9 line), principals, orphaned_assignments
  and unresolved_principal_count. tests/gui/fake_api.js gives the same
  keys. The keys of each item are in tests/gui/README.md.
- G1: the header texts are static in index.html. The principals table is
  the table of the tbody "principal-body", the detail table the table of
  "detail-body". The subscriptions table is the other table with a
  "Subscription" header.
- G2: the Orphans block shows on the step "Insight" (the step with the
  scan results, CR-16). The command is text on the page. No button of the
  page has the word "delete" or "remove".
- G3 (lead ruling J6): with a tie at rank 3, the page ticks the first 3
  rows in the A3 key 4 order (display name, then ID). Never more than 3.
  Rows 3 and 4 of the fake (demo-contributor, demo-group) have rank 3.
- J5: the page shows the A4 sentence and the L7 note. The note names the
  L7 page ("groups, not users") and gives its link: the L7 URL as text, or
  a "Microsoft Learn" source button (the page shows sources so, CR-13).
- R6 (GUI): GuiApi.export_pdf() of a scan whose saved report is an older
  report gives {ok: false, error: <the R6 text>}.
"""

from __future__ import annotations

import html.parser
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_SUPPORT = _TESTS / "fixtures" / "cr17" / "judge_support.py"
_NAME = "_arri_judge_cr17_support"
if _NAME in sys.modules:
    js = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _SUPPORT)
    js = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = js
    _spec.loader.exec_module(js)


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cr16 = _load("_arri_judge_cr17_cr16_pages", _TESTS / "test_v020_cr16.py")
gui = _load("_arri_judge_cr17_gui_base", _TESTS / "test_v020_gui.py")
ctx = gui.ctx  # The isolation fixture of the GUI tests (no Keychain, no sign-in).

_INDEX = _TESTS.parent / "src" / "arri" / "gui" / "web" / "index.html"
_FAKE = _TESTS / "gui" / "fake_api.js"
ORPHAN_ID = js.pid("1d")
FAKE_ORDER = [
    "demo-owner",
    "demo-ci-pipeline",
    "demo-contributor",
    "demo-group",
    "demo-stacker",
    js.NOT_FOUND_NAME,
    "demo-backup-identity",
    "demo-network-team",
    "demo-user-alice",
    "demo-auditor",  # CR-22 R1: the read only tier is last.
    js.pid("1e"),
]
FAKE_RANKS = [1, 2, 3, 3, 5, 6, 7, 8, 8, 10, 11]
RES_LABEL = {"resolved": "Resolved", "not_found": js.NOT_FOUND_NAME, "unresolved": js.COULD_NOT_CHECK}


# ===========================================================================
# G1. The table headers in index.html
# ===========================================================================


class _Tables(html.parser.HTMLParser):
    """Collect the th texts and the tbody id of each table."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[dict] = []
        self._th: list[str] | None = None
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "table":
            self.tables.append({"th": [], "body": None})
        elif tag == "th" and self.tables:
            self._th = []
        elif tag == "tbody" and self.tables:
            self.tables[-1]["body"] = a.get("id")

    def handle_endtag(self, tag):
        if tag == "th" and self._th is not None:
            self.tables[-1]["th"].append(" ".join("".join(self._th).split()))
            self._th = None

    def handle_data(self, data):
        if self._th is not None:
            self._th.append(data)


def _tables() -> list[dict]:
    parser = _Tables()
    parser.feed(_INDEX.read_text(encoding="utf-8"))
    return parser.tables


def _table(body: str) -> list[str]:
    hits = [t for t in _tables() if t["body"] == body]
    assert len(hits) == 1, f"G1: index.html has {len(hits)} tables with the tbody {body!r}"
    return [h for h in hits[0]["th"] if h and h.lower() != "tick"]


def test_g1_principal_table_headers() -> None:
    want = ["Rank", "Name", "Type", "Resolution", "Access", "Other capabilities", "Assignments"]  # CR-22 T2
    assert _table("principal-body") == want, f"G1: the principal table headers are {_table('principal-body')}"


def test_g1_detail_table_headers() -> None:
    want = ["Role", "Class", "Tier", "Action that decided the class", "Scope type", "Scope", "Subscription", "Source"]
    assert _table("detail-body") == want, f"G1: the detail table headers are {_table('detail-body')}"


def test_g1_subscription_table_headers() -> None:
    hits = [t for t in _tables() if t["body"] not in ("principal-body", "detail-body") and "Subscription" in t["th"]]
    assert len(hits) == 1, f"G1: index.html has {len(hits)} subscription tables"
    th = " | ".join(hits[0]["th"])
    assert not re.search(r"\brank\b|score", th, re.I), f"G1: the subscription table has a rank or a score: {th}"
    for pattern in (r"\bassignments\b", r"\bprincipals\b", r"change access", r"full control", r"owner", r"direct user"):
        assert re.search(pattern, th, re.I), f"G1/R2: the subscription table has no header for {pattern!r}: {th}"


def test_g1_old_order_text_is_gone() -> None:
    text = _INDEX.read_text(encoding="utf-8")
    assert "ARRI order: severity first" not in text, "G1: the old order text is still in index.html"
    assert not re.search(r">\s*(Severity|Score|Riskiest role|Risk score)\s*<", text), "G1/X4: index.html has an old header"


# ===========================================================================
# G1 to G3 on the page (the fake API)
# ===========================================================================


@pytest.fixture(scope="module")
def page(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("cr17_page")
    out = cr16._run_page(tmp, "?fast=1", cr16.TO_STEP5 + [cr16._snap("five"), {"do": "open_row", "index": 0}, cr16._settle(300), cr16._snap("detail")])
    cr16._no_timeouts(out)
    return out


def test_g1_page_shows_the_ranking_basis(page) -> None:
    text = page["snaps"]["five"]["page_text"]
    assert "ARRI order: severity first" not in text
    js.assert_ranking_basis(text, "G1/A9: the page")


def test_g1_page_rows_in_rank_order(page) -> None:
    rows = page["snaps"]["five"]["rows"]
    # CR-22 S5: the page shows the first 10 rows before a click on Show more.
    assert len(rows) == 10 < len(FAKE_ORDER), f"G1: the page shows {len(rows)} rows"
    for i, (name, rank) in enumerate(zip(FAKE_ORDER[:10], FAKE_RANKS)):
        text = " ".join(rows[i]["text"].split())
        assert name in text, f"G1: row {i} is not {name}: {text!r}"
        assert re.match(rf"^{rank}\b", text), f"G1: row {i} does not start with the rank {rank}: {text!r}"


def test_g1_page_rows_show_resolution_access_and_capabilities(page) -> None:
    rows = page["snaps"]["five"]["rows"]
    data = _fake_principals()
    for row, p in zip(rows, data):
        text = " ".join(row["text"].split())
        assert RES_LABEL[p["resolution"]] in text, f"G1/P6: row of {p['display_name']!r} has not {RES_LABEL[p['resolution']]!r}: {text!r}"
        assert p["access_summary"] in text, f"G1: row of {p['display_name']!r} has not its access: {text!r}"
        for cap in p["capabilities"]:
            assert cap in text, f"G1: row of {p['display_name']!r} has not the capability {cap}: {text!r}"
        assert not re.search(r"severity|\bscore\b|critical", text, re.I), f"G1/X4: {text!r}"


def test_g1_page_shows_the_owner_flag(page) -> None:
    text = page["snaps"]["five"]["page_text"]
    assert re.search(r"single[ _]owner", text, re.I) or js.POLICY_SINGLE in text, "G1/F1: the page does not show the owner flag"


def test_g1_page_detail_rows(page) -> None:
    snap = page["snaps"]["detail"]
    assert snap["visible"]["detail"], "G1: a row click does not open the detail"
    assert snap["detail_rows"] == 3, f"G1: the detail of demo-owner has {snap['detail_rows']} rows"


def test_g3_default_ticks_are_the_top_3_by_rank(page) -> None:
    rows = page["snaps"]["five"]["rows"]
    checked = [r["checked"] for r in rows]
    assert sum(checked) == 3, f"J6: {sum(checked)} rows are ticked: {checked}"
    assert checked[:4] == [True, True, True, False], f"J6: the first ticks are {checked}"
    # demo-contributor comes before demo-group by name (A3 key 4).
    assert "demo-contributor" in rows[2]["text"] and "demo-group" in rows[3]["text"], [r["text"] for r in rows[:4]]


def test_j5_page_shows_the_equal_rank_sentence(page) -> None:
    text = " ".join(page["snaps"]["five"]["page_text"].split())
    assert js.EQUAL_RANK_TEXT in text, f"J5/A4: the page does not show {js.EQUAL_RANK_TEXT!r}"


def test_j5_page_shows_the_l7_note(page) -> None:
    snap = page["snaps"]["five"]
    text = " ".join(snap["page_text"].split())
    assert re.search(r"groups,? not users", text, re.I), "J5/F2: the page does not show the L7 note"
    link = js.L7_URL in text or any(re.search(r"microsoft learn", b["text"], re.I) for b in snap["buttons"])
    assert link, "J5/F2: the L7 note has no link to the L7 page"


def test_x4_page_text_has_no_old_labels(page) -> None:
    for label in ("five", "detail"):
        text = page["snaps"][label]["page_text"]
        hit = re.search(r"severity|risk score|riskiest|\bScore\b", text, re.I)
        assert not hit, f"X4: the page ({label}) has {hit.group(0)!r}"


# ===========================================================================
# G2. The Orphans block
# ===========================================================================


def _fake_data() -> dict:
    text = _FAKE.read_text(encoding="utf-8")
    start = text.index("var DATA = ") + len("var DATA = ")
    end = text.index("\n  };\n", start) + len("\n  }")
    return json.loads(text[start:end])


def _fake_principals() -> list[dict]:
    return _fake_data()["principals"]


def test_g2_orphans_block(page) -> None:
    snap = page["snaps"]["five"]
    text = " ".join(snap["page_text"].split())
    assert js.ORPHAN_HEADING in text, "G2/O3: the page has no orphan heading"
    assert js.ORPHAN_NOTE in text, "G2/O3: the page has not the O3 note"
    for o in _fake_data()["orphaned_assignments"]:
        assert js.remove_command(o["assignment_id"]) in text, "G2/O2: the page has not the command as text"
        assert o["role"] in text and o["scope"] in text, "G2/O1: the page has not the orphan row"
    assert js.unresolved_line_re(1).search(text), "G2/O3: the page has not the count line"
    bad = [b["text"] for b in snap["buttons"] if re.search(r"delete|remove", b["text"], re.I)]
    assert not bad, f"G2: the page has a delete button: {bad}"


def test_g2_no_orphans_with_unresolved(tmp_path) -> None:
    out = cr16._run_page(tmp_path, "?fast=1&orphans=none", cr16.TO_STEP5 + [cr16._snap("five")])
    cr16._no_timeouts(out)
    text = " ".join(out["snaps"]["five"]["page_text"].split())
    assert js.NO_ORPHANS_TEXT in text, "G2/O4: the page has no O4 text"
    assert js.unresolved_line_re(1).search(text), "G2/O4: the page has not the count line"
    assert "az role assignment delete" not in text


def test_g2_no_orphans_and_none_unresolved(tmp_path) -> None:
    out = cr16._run_page(tmp_path, "?fast=1&orphans=none&unresolved=0", cr16.TO_STEP5 + [cr16._snap("five")])
    cr16._no_timeouts(out)
    text = " ".join(out["snaps"]["five"]["page_text"].split())
    assert js.NO_ORPHANS_TEXT in text, "G2/O4: the page has no O4 text"
    assert "could not be checked" not in text.lower(), "G2/O4: the count line shows with no unresolved principal"


# ===========================================================================
# G4. GuiApi keys (demo mode) and the fake API keys
# ===========================================================================

G4_RESULT_KEYS = {
    "ok", "summary", "subscriptions", "ranking_basis", "principals", "orphaned_assignments", "unresolved_principal_count",
    "report_saved",  # CR-22 S10
}
G4_SUB_KEYS = {"id", "name", "assignment_count", "principal_count", "change_access_principals", "full_control_principals", "owner_count", "owner_flags", "direct_user_assignments"}
G4_PRINCIPAL_KEYS = {
    "principal_id",
    "display_name",
    "principal_type",
    "rank",
    "resolution",
    "group_member_count",
    "access_tier",
    "breadth",
    "spread",
    "assignment_count",
    "access_summary",
    "capabilities",
}
G4_ASSIGNMENT_KEYS = {
    "role_name",
    "condition",  # CR-20 N12
    "classification",
    "access_tier",
    "triggering_action",
    "basis",
    "source",
    "classification_source",
    "scope",
    "scope_type",
    "scope_display_name",
    "subscription_id",
    "assignment_id",
    "direct_user",
}
G4_ORPHAN_KEYS = {"assignment_id", "principal_id", "principal_type", "role", "role_definition_id", "scope", "scope_type", "subscription_id", "remove_command"}


def test_g4_fake_api_follows_the_keys() -> None:
    data = _fake_data()
    assert set(data) == {"subscriptions", "summary", "ranking", "ranking_basis", "principals", "orphaned_assignments", "unresolved_principal_count"}
    for s in data["ranking"]:
        assert set(s) == G4_SUB_KEYS
    for p in data["principals"]:
        assert set(p) == G4_PRINCIPAL_KEYS | {"assignments"}
        for a in p["assignments"]:
            assert set(a) == G4_ASSIGNMENT_KEYS
    for o in data["orphaned_assignments"]:
        assert set(o) == G4_ORPHAN_KEYS


def test_g4_gui_api_results_keys_demo(ctx) -> None:
    api = ctx.api(demo=True)
    gui._demo_scan(api)
    result = api.results()
    assert result.get("ok") is True, result
    assert set(result) == G4_RESULT_KEYS, f"G4: results() keys {sorted(result)}"
    assert isinstance(result["ranking_basis"], str)
    js.assert_ranking_basis(result["ranking_basis"], "G4: results() ranking_basis")
    assert result["subscriptions"] and result["principals"]
    for s in result["subscriptions"]:
        assert set(s) == G4_SUB_KEYS, f"G4: a subscription item has {sorted(s)}"
    for p in result["principals"]:
        assert set(p) == G4_PRINCIPAL_KEYS | {"explained"}, f"G4: a principal item has {sorted(p)}"
    assert [p["rank"] for p in result["principals"]] == sorted(p["rank"] for p in result["principals"])
    assert result["orphaned_assignments"], "D1/G4: the demo has an orphan"
    for o in result["orphaned_assignments"]:
        assert set(o) == G4_ORPHAN_KEYS, f"G4: an orphan item has {sorted(o)}"
    assert isinstance(result["unresolved_principal_count"], int) and result["unresolved_principal_count"] >= 1
    detail = api.principal(result["principals"][0]["principal_id"])
    assert detail.get("ok") is True, detail
    for a in detail["assignments"]:
        assert set(a) == G4_ASSIGNMENT_KEYS, f"G4: an assignment item has {sorted(a)}"


def test_g4_gui_api_has_no_old_keys() -> None:
    from arri.gui import api as gui_api

    text = Path(gui_api.__file__).read_text(encoding="utf-8")
    for word in ("scoring_basis", "subscription_risk_ranking", "cumulative_score", "riskiest_role", "total_score"):
        assert word not in text, f"G4: gui/api.py still names {word}"


# ===========================================================================
# R6. The GUI export of an older report
# ===========================================================================


def test_r6_gui_export_refuses_an_old_report(ctx) -> None:
    target = ctx.tmp / "export" / "old.pdf"
    target.parent.mkdir()
    api = ctx.api(demo=True, save_dialog=lambda suggested: str(target))
    gui._demo_scan(api)
    saved = sorted(ctx.reports.glob("rbac_risk_*.json"))
    assert len(saved) == 1, f"judge: the demo scan saved {saved}"
    saved[0].write_text(json.dumps(js.old_report(js.pid("01"))), encoding="utf-8")
    out = api.export_pdf()
    assert out.get("ok") is False, f"R6: the GUI export gave {out!r}"
    assert js.OLD_REPORT_TEXT in str(out.get("error")), f"R6: the GUI export gave {out!r}"
    assert not target.exists(), "R6: the GUI made a PDF from an old report"
