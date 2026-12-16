"""
Judge tests for v0.3.0, CR-17 section D (the demo tenant).

The tests read the demo only through the public demo path
(analysis_api.run_analysis with ARRI_DEMO=1). They do not read
src/arri/demo/tenant.json. No test calls Azure or Microsoft Graph.

How the judge reads the contract (judge choices, for the builder):
- D2 "Owner above Contributor above Reader": each principal whose first
  assignment (A6 order) is Owner ranks above each principal whose first
  assignment is Contributor, and that one above each principal whose first
  assignment is Reader.
- D1 "a demo group with a known member count and one with an unknown
  count": two principals of the type Group, one with an int
  group_member_count and one with None.
- D1 "no Graph call": a fake Graph records no request in a demo run.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from collections import Counter
from pathlib import Path

import pytest

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "cr17" / "judge_support.py"
_NAME = "_arri_judge_cr17_support"
if _NAME in sys.modules:
    js = sys.modules[_NAME]
else:
    _spec = importlib.util.spec_from_file_location(_NAME, _SUPPORT)
    js = importlib.util.module_from_spec(_spec)
    sys.modules[_NAME] = js
    _spec.loader.exec_module(js)

GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
DEMO_ID = re.compile(r"^00000000-0000-0000-0000-0000000000[0-9a-f]{2}$")


@pytest.fixture
def demo(monkeypatch, tmp_path):
    graph = js.FakeGraph()
    js.install_graph(monkeypatch, graph)
    run = js.run_demo_analysis(monkeypatch, tmp_path)
    run.graph = graph
    return run


def test_d2_a_tie_with_competition_ranks(demo) -> None:
    ranks = [p["rank"] for p in demo.result["principals"]]
    assert ranks == sorted(ranks) and ranks[0] == 1, f"A4: the demo ranks are {ranks}"
    counts = Counter(ranks)
    assert any(c >= 2 for c in counts.values()), f"D2/A4: the demo has no tie: {ranks}"
    distinct = sorted(counts)
    for r, nxt in zip(distinct, distinct[1:]):
        assert nxt == r + counts[r], f"A4: after rank {r} ({counts[r]} times) comes {nxt}: {ranks}"
    assert [p["rank"] for p in demo.report["principals"]] == ranks


def test_d2_owner_above_contributor_above_reader(demo) -> None:
    first = {}
    for p in demo.result["principals"]:
        first.setdefault(p["assignments"][0]["role_name"], []).append(p["rank"])
    for role in ("Owner", "Contributor", "Reader"):
        assert role in first, f"D2/A5: no demo principal has {role} as its first assignment: {sorted(first)}"
    assert max(first["Owner"]) < min(first["Contributor"]), f"D2/A5: Owner {first['Owner']}, Contributor {first['Contributor']}"
    assert max(first["Contributor"]) < min(first["Reader"]), f"D2/A5: Contributor {first['Contributor']}, Reader {first['Reader']}"


def test_d2_orphan_in_the_ranking_and_the_orphan_list(demo) -> None:
    for source, items, id_key, name_key in (
        ("result", demo.result["principals"], "principal_id", "display_name"),
        ("report", demo.report["principals"], "id", "name"),
    ):
        gone = [p for p in items if p.get("resolution") == "not_found"]
        assert len(gone) >= 1, f"D1/P7: the {source} ranking has no not_found principal"
        for p in gone:
            assert p[name_key] == js.NOT_FOUND_NAME
    gone_ids = {p["id"] for p in demo.report["principals"] if p["resolution"] == "not_found"}
    for data in (demo.report, demo.result):
        orphans = data["orphaned_assignments"]
        assert {o["principal_id"] for o in orphans} == gone_ids, f"D2/P7: orphans {orphans}"
        assert any(o["role"] == "Contributor" and o["scope_type"] == "resource_group" for o in orphans), f"D1: orphans {orphans}"


def test_d1_management_group_reader(demo) -> None:
    hits = [
        a
        for p in demo.result["principals"]
        for a in p["assignments"]
        if a["scope_type"] == "management_group" and a["role_name"] == "Reader"
    ]
    assert len(hits) == 1, f"D1/S4: the demo has {len(hits)} Reader assignments at a management group"
    name = hits[0]["scope"].rstrip("/").rsplit("/", 1)[-1]
    assert hits[0]["scope_display_name"] == name, f"S2: the demo management group shows {hits[0]['scope_display_name']!r}"
    assert hits[0]["scope_display_name"] != "Tenant root group"


def test_d1_unresolved_principal(demo) -> None:
    hits = [p for p in demo.result["principals"] if p["resolution"] == "unresolved"]
    assert hits, "D1: the demo has no unresolved principal"
    for p in hits:
        assert p["display_name"] == p["principal_id"], f"P6: {p['display_name']!r}"
    assert demo.report["metadata"]["unresolved_principal_count"] == len(hits)


def test_d1_groups_with_known_and_unknown_counts(demo) -> None:
    groups = [p for p in demo.result["principals"] if p["principal_type"] == "Group"]
    counts = [p["group_member_count"] for p in groups]
    assert any(isinstance(c, int) and not isinstance(c, bool) for c in counts), f"D1: no demo group has a known count: {counts}"
    assert any(c is None for c in counts), f"D1: no demo group has an unknown count: {counts}"


def test_d1_single_owner_subscription(demo) -> None:
    flags = [f.get("flag") for s in demo.report["subscriptions"] for f in s["owner_flags"]]
    assert "single_owner" in flags, f"D1/F1: no demo subscription has the single_owner flag: {flags}"


def test_d1_placeholder_ids_only(demo) -> None:
    role_guids = {g.lower() for g in js.builtin_roles()}
    for data, label in ((demo.report, "report"), (demo.result, "result")):
        found = {g.lower() for g in GUID.findall(json.dumps(data))}
        bad = sorted(g for g in found if not DEMO_ID.match(g) and g not in role_guids)
        assert not bad, f"D1: the demo {label} has IDs that are not of the demo form: {bad}"


def test_d1_no_graph_call(demo) -> None:
    assert not demo.graph.requests, f"D1: the demo made Graph requests: {demo.graph.requests[:3]}"
