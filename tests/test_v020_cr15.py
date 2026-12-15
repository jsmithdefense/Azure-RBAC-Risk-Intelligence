"""
Judge tests for v0.2.0 change request CR-15 (rulings I1 to I8): the
insight-only Explain of the GUI. The page test of I5 is in
tests/test_v020_cr16.py, because it uses the page harness of CR-16.

The tests use the seams of tests/test_v020_explain.py: the "ex" fixture
(judge_support.Isolation with the network guard, ARRI_STATE_DIR in a
temporary folder, a fake key store, guards on the real key stores, a fake
browser). The model is a fake: engine.complete_json_with_usage and
llm_client.complete_json_with_usage are replaced, and llm_client._post_chat
raises. The tests call no real model, no provider, no Azure and no real
key store. They never run `arri login`, `arri logout` or `az`. They read no
real LLM_API_KEY: the fake keys are judge values.

I6 and I7 compare with the output of the code at 2ce241c3, before CR-15:
tests/fixtures/v020_cr15/cli_section5.json holds the AI text that
engine.enrich_report (CLI and MCP mode) saved for two demo principals with
the fixed fake reply js.model_reply(), and the Section 5 text of the PDF of
that report. It holds no actions, because the actions have scope paths
(tests/test_fixture_hygiene.py). The tests make the expected actions with
the sanitizer from the same fake reply. The judge made the file with the code at
2ce241c3.

How the judge reads the contract (assumptions where a ruling is silent):
- I1: the prompt rules are checked by their words: the two keys, "3 to 5",
  "2 to 4", role and scope, attacker, only the input, no recommendation,
  no remediation, no steps, no command, no business impact, copy the names
  exactly, never invent an identifier, only the JSON object. The prompt can
  name the forbidden keys (for example "do not add recommended_actions").
- I2: the input estimate is estimate_tokens(INSIGHT_PROMPT) plus
  estimate_tokens of the payload JSON (as for the full mode now).
- I3: "the same blank-line layout as now". The capability part is exactly
  the text of today. A blank line comes before "If Compromised:". After
  the heading, a blank line is allowed or not (the two headings of today
  differ). No two blank lines follow each other, and the text has no blank
  line at the end. The items of if_compromised are strings.
- I3: "empty or missing" covers a missing key, an empty list and null.
- I4: the GUI mode is checked by the prompt that the fake model gets
  (INSIGHT_PROMPT) and by the saved empty actions, not by a call argument.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import inspect
import json
import re
import sys
import threading
from pathlib import Path

import pytest

from arri import ai_enrichment, engine, llm_client

_ROOT = Path(__file__).resolve().parent.parent
_FIXTURE = _ROOT / "tests" / "fixtures" / "v020_cr15" / "cli_section5.json"

# Load the CR-13 judge module by its path, under the name that the other
# v0.2.0 judge files use. Thus the files share one copy.
_BASE_PATH = Path(__file__).resolve().parent / "test_v020_explain.py"
_BASE_NAME = "_arri_judge_v020_explain_base"
if _BASE_NAME in sys.modules:
    base = sys.modules[_BASE_NAME]
else:
    _base_spec = importlib.util.spec_from_file_location(_BASE_NAME, _BASE_PATH)
    base = importlib.util.module_from_spec(_base_spec)
    sys.modules[_BASE_NAME] = base
    _base_spec.loader.exec_module(base)

# The fixture of the CR-13 judge. pytest finds a fixture by its name.
ex = base.ex

js = base.js
_assert_ok = base._assert_ok
_wait = base._wait
_explain = base._explain
_demo_api = base._demo_api
_demo_report = base._demo_report
_pdf_texts = base._pdf_texts
_flow_texts = base._flow_texts
_expected_cfg = base._expected_cfg
_readme_gui_section = base._readme_gui_section

DEMO_OWNER = base.DEMO_OWNER
DEMO_STACKER = base.DEMO_STACKER
DEMO_CI = base.DEMO_CI
LOCAL_URL = base.LOCAL_URL
MODEL = base.MODEL

# The SYSTEM_PROMPT at 2ce241c3 (I1: it does not change).
SYSTEM_PROMPT_SHA256 = "8b76f8a80e3a0b123c53795a79ea69159a1791e5c4fdff52c974045d063ede2a"
FULL_OUTPUT_TOKENS = 900

NO_ANALYSIS_LINE = "- No if-compromised analysis was returned."
FAKE_KEY = "judge-fake-cr15-key-987"
ACTION_TITLE = "Judge action that must not show"
REMEDIATION_TITLE = "Judge remediation that must not show"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _fixture() -> dict:
    return json.loads(_FIXTURE.read_text(encoding="utf-8"))


def _insight_prompt() -> str:
    prompt = getattr(engine, "INSIGHT_PROMPT", None)
    assert isinstance(prompt, str) and prompt.strip(), "I1: engine.INSIGHT_PROMPT is missing or empty"
    return prompt


def _insight_output_tokens() -> int:
    value = getattr(engine, "OUTPUT_TOKENS_PER_INSIGHT", None)
    assert isinstance(value, int) and not isinstance(value, bool), (
        f"I2: engine.OUTPUT_TOKENS_PER_INSIGHT is missing or not an int: {value!r}"
    )
    return value


def _caps(payload: dict) -> list[str]:
    first = payload["assignments"][0]
    return [
        f"{payload['principal_name']} can change the resources of {first['role_name']}.",
        "It acts across the scope of the assignment.",
    ]


def _items(payload: dict) -> list[str]:
    out = []
    for a in payload["assignments"][:2]:
        out.append(
            f"An attacker who controls {payload['principal_name']} could use {a['role_name']} "
            f"at {a['scope']} to change the resources there."
        )
    return out


class InsightModel:
    """
    A fake complete_json_with_usage. It records the system prompt and the
    payload of each call. Its reply has the two insight keys, and also the
    keys of the full mode, which the insight mode must ignore (I3).
    """

    def __init__(self, if_compromised="items", key: str | None = None, fail_for: str | None = None):
        self.calls: list[dict] = []
        self.if_compromised = if_compromised
        self.key = key
        self.fail_for = fail_for

    def __call__(self, cfg, system_prompt, user_content):
        payload = json.loads(user_content)
        self.calls.append({"cfg": cfg, "system": system_prompt, "payload": payload, "thread": threading.current_thread()})
        if self.fail_for and payload["principal_id"] == self.fail_for:
            raise llm_client.LLMError("judge insight model failure")
        caps = _caps(payload)
        reply = {
            "capability_summary": caps[:1] + ["   "] + caps[1:],
            "recommended_actions": [
                {"priority": "HIGH", "effort": "Low", "title": ACTION_TITLE, "why": "Judge why.", "steps": ["Judge step"], "validation": "Judge check."}
            ],
            "remediation_actions": [
                {"priority": "HIGH", "effort": "Low", "title": REMEDIATION_TITLE, "action_type": "manual_review_required", "description": "Judge."}
            ],
        }
        if self.if_compromised == "items":
            reply["if_compromised"] = _items(payload)
        elif self.if_compromised != "missing":
            reply["if_compromised"] = self.if_compromised
        if self.key:
            reply["capability_summary"].append(f"The endpoint repeats the key {self.key} here.")
            if isinstance(reply.get("if_compromised"), list):
                reply["if_compromised"] = list(reply["if_compromised"]) + [f"An attacker could reuse {self.key}."]
        return reply, {"prompt_tokens": 11, "completion_tokens": 22}


def _use_model(ex, model) -> None:
    ex.mp.setattr(engine, "complete_json_with_usage", model)
    ex.mp.setattr(llm_client, "complete_json_with_usage", model)


def _cfg(api_key: str | None = None) -> llm_client.LLMConfig:
    return llm_client.LLMConfig(base_url=LOCAL_URL, model=MODEL, api_key=api_key)


def _entry(report_path: Path, pid: str) -> dict:
    return next(p for p in engine.load_report(report_path)["principals"] if p["id"] == pid)


def _want_actions(report_path: Path, pid: str) -> list:
    """The actions of the full mode of today for the fixed fake reply."""
    report = engine.load_report(report_path)
    entry = next(p for p in report["principals"] if p["id"] == pid)
    payload = engine.build_principal_payload(entry, engine.subscription_names(report))
    return engine.sanitize_remediation_actions(js.model_reply(payload)["remediation_actions"], entry["type"])


# A remediation action for a saved CLI entry. The PDF does not print it.
_PLACEHOLDER_ACTIONS = [{"action_type": "manual_review_required", "title": "Judge placeholder", "description": "Judge."}]


def _assert_insight_text(text: str, caps: list[str], items: list[str], label: str) -> None:
    """I3: the saved text layout of the insight mode (see the module text)."""
    assert isinstance(text, str), f"{label}: the text is not a str: {text!r}"
    cap_block = "Capability Summary:\n" + "\n\n".join(f"- {c}" for c in caps)
    assert text.startswith(cap_block + "\n\nIf Compromised:\n"), (
        f"{label}: the text does not start with the capability part of today and a blank line before "
        f"'If Compromised:':\n{text}"
    )
    lines = [line for line in text.splitlines() if line.strip()]
    want = ["Capability Summary:"] + [f"- {c}" for c in caps] + ["If Compromised:"] + [f"- {i}" for i in items]
    assert lines == want, f"{label}: the lines of the text:\n{lines}\nexpected:\n{want}"
    assert "\n\n\n" not in text, f"{label}: two blank lines follow each other:\n{text!r}"
    assert text == text.rstrip(), f"{label}: the text ends with white space: {text!r}"


def _section5(texts: list[str]) -> list[str]:
    heads = [i for i, t in enumerate(texts) if t.startswith("Section 5")]
    assert heads, f"the PDF has no Section 5: {texts[-20:]}"
    return texts[heads[0]:]


# ===========================================================================
# I1. INSIGHT_PROMPT
# ===========================================================================


def test_i1_insight_prompt_asks_for_exactly_the_two_keys() -> None:
    prompt = _insight_prompt()
    for key in ("capability_summary", "if_compromised"):
        assert key in prompt, f"I1: INSIGHT_PROMPT does not name the key {key}"
    assert re.search(r"(?i)\bexactly\b[^.]{0,60}\b(two|2)\b[^.]{0,20}\bkeys?\b|\b(two|2) keys\b", prompt), (
        "I1: INSIGHT_PROMPT does not ask for exactly two keys"
    )
    assert re.search(r"(?i)\bJSON object\b", prompt), "I1: INSIGHT_PROMPT does not ask for a JSON object"
    assert re.search(r"(?i)\b3 to 5\b", prompt), "I1: INSIGHT_PROMPT does not ask for 3 to 5 sentences"
    assert re.search(r"(?i)\b2 to 4\b", prompt), "I1: INSIGHT_PROMPT does not ask for 2 to 4 items"
    assert re.search(r"(?i)\brole\b", prompt) and re.search(r"(?i)\bscope\b", prompt), (
        "I1: INSIGHT_PROMPT does not say that each item names a role and a scope"
    )
    assert re.search(r"(?i)\battacker\b", prompt), "I1: INSIGHT_PROMPT does not say what an attacker could do"
    assert prompt != engine.SYSTEM_PROMPT, "I1: INSIGHT_PROMPT is the SYSTEM_PROMPT"


@pytest.mark.parametrize(
    "label, pattern",
    [
        ("use only the input", r"\bonly\b[^.]{0,40}\binput\b"),
        ("no recommendations", r"\b(no|not|never|do not)\b[^.]{0,60}\brecommendations?\b"),
        ("no remediation", r"\bremediation\b"),
        ("no steps", r"\bsteps\b"),
        ("no commands", r"\bcommands?\b"),
        ("no business impact", r"\bbusiness\b"),
        ("copy names exactly", r"\bexactly\b"),
        ("never invent an identifier", r"\binvent\b[^.]{0,40}\bidentifiers?\b|\bidentifiers?\b[^.]{0,40}\binvent"),
        ("return only the JSON object", r"\bonly\b[^.]{0,20}\bJSON\b"),
    ],
)
def test_i1_insight_prompt_rules(label, pattern) -> None:
    prompt = _insight_prompt()
    assert re.search(pattern, prompt, re.I), f"I1: INSIGHT_PROMPT has no rule '{label}'"


def test_i1_insight_prompt_asks_for_no_action_keys() -> None:
    prompt = _insight_prompt()
    for key in ("recommended_actions", "remediation_actions", "action_type"):
        for m in re.finditer(re.escape(key), prompt):
            line = prompt[prompt.rfind("\n", 0, m.start()) + 1: prompt.find("\n", m.end()) if prompt.find("\n", m.end()) >= 0 else len(prompt)]
            assert re.search(r"(?i)\b(no|not|never|do not|without|ignore)\b", line), (
                f"I1: INSIGHT_PROMPT asks for the key {key}: {line!r}"
            )


def test_i1_system_prompt_is_unchanged() -> None:
    digest = hashlib.sha256(engine.SYSTEM_PROMPT.encode("utf-8")).hexdigest()
    assert digest == SYSTEM_PROMPT_SHA256, "I1/I7: engine.SYSTEM_PROMPT changed"
    assert engine.OUTPUT_TOKENS_PER_PRINCIPAL == FULL_OUTPUT_TOKENS, "I2: OUTPUT_TOKENS_PER_PRINCIPAL changed"


# ===========================================================================
# I2. enrichment_plan(..., mode)
# ===========================================================================


def test_i2_signatures_have_mode_with_full_as_default() -> None:
    for fn in (engine.enrichment_plan, engine.enrich_report):
        params = inspect.signature(fn).parameters
        assert "mode" in params, f"I2/I3: {fn.__name__} has no parameter mode"
        assert params["mode"].default == "full", f"I2/I3: the default mode of {fn.__name__} is {params['mode'].default!r}"


def test_i2_output_tokens_per_insight_is_at_most_500() -> None:
    value = _insight_output_tokens()
    assert 0 < value <= 500, f"I2: OUTPUT_TOKENS_PER_INSIGHT is {value}"


def test_i2_insight_plan_uses_the_insight_prompt_and_constant(ex) -> None:
    report_path = _demo_report(ex)
    report = engine.load_report(report_path)
    ids = [DEMO_OWNER, DEMO_CI]
    plan = engine.enrichment_plan(report, ids, _cfg(), mode="insight")
    names = engine.subscription_names(report)
    by_id = {p["id"]: p for p in report["principals"]}
    prompt_tokens = llm_client.estimate_tokens(_insight_prompt())
    out = _insight_output_tokens()
    assert [p["id"] for p in plan["principals"]] == ids, plan["principals"]
    for item in plan["principals"]:
        payload = json.dumps(engine.build_principal_payload(by_id[item["id"]], names), ensure_ascii=True)
        assert item["input_tokens"] == prompt_tokens + llm_client.estimate_tokens(payload), (
            f"I2: the input estimate of {item['id']} does not use INSIGHT_PROMPT: {item}"
        )
        assert item["output_tokens"] == out, f"I2: the output estimate is not OUTPUT_TOKENS_PER_INSIGHT: {item}"
    assert not ex.model.calls, "I2: the plan called the model"


def test_i2_default_and_full_plan_are_as_now(ex) -> None:
    report_path = _demo_report(ex)
    report = engine.load_report(report_path)
    names = engine.subscription_names(report)
    by_id = {p["id"]: p for p in report["principals"]}
    default = engine.enrichment_plan(report, [DEMO_OWNER], _cfg())
    full = engine.enrichment_plan(report, [DEMO_OWNER], _cfg(), mode="full")
    assert default == full, "I2: mode='full' does not give the default plan"
    payload = json.dumps(engine.build_principal_payload(by_id[DEMO_OWNER], names), ensure_ascii=True)
    item = default["principals"][0]
    assert item["input_tokens"] == llm_client.estimate_tokens(engine.SYSTEM_PROMPT) + llm_client.estimate_tokens(payload), item
    assert item["output_tokens"] == FULL_OUTPUT_TOKENS, item
    assert set(default) == {"endpoint", "model", "is_local", "data_leaves_machine", "principals", "estimated_cost_usd"}, sorted(default)


# ===========================================================================
# I3. enrich_report(..., mode="insight")
# ===========================================================================


def test_i3_one_call_per_principal_with_the_insight_prompt(ex) -> None:
    report_path = _demo_report(ex)
    model = InsightModel()
    _use_model(ex, model)
    out = engine.enrich_report(report_path, [DEMO_OWNER, DEMO_CI], _cfg(), mode="insight")
    assert out["enriched"] == [DEMO_OWNER, DEMO_CI] and not out["errors"], out
    assert len(model.calls) == 2, f"I3: {len(model.calls)} model calls for 2 principals"
    assert [c["payload"]["principal_id"] for c in model.calls] == [DEMO_OWNER, DEMO_CI]
    for call in model.calls:
        assert call["system"] == _insight_prompt(), "I3: the insight call does not use INSIGHT_PROMPT"


def test_i3_insight_text_layout_and_empty_actions(ex) -> None:
    report_path = _demo_report(ex)
    model = InsightModel()
    _use_model(ex, model)
    out = engine.enrich_report(report_path, [DEMO_OWNER], _cfg(), mode="insight")
    assert out["enriched"] == [DEMO_OWNER], out
    payload = model.calls[0]["payload"]
    entry = _entry(report_path, DEMO_OWNER)
    _assert_insight_text(entry["capability_summary"], _caps(payload), _items(payload), "I3")
    assert out["summaries"][DEMO_OWNER] == entry["capability_summary"], "I3: the returned summary is not the saved text"
    assert entry.get("remediation_actions") == [], f"I3: remediation_actions is not []: {entry.get('remediation_actions')!r}"
    assert entry.get("ai_model") == MODEL, f"I3: ai_model is {entry.get('ai_model')!r}"


def test_i3_action_keys_of_the_reply_are_ignored(ex) -> None:
    report_path = _demo_report(ex)
    _use_model(ex, InsightModel())
    engine.enrich_report(report_path, [DEMO_OWNER], _cfg(), mode="insight")
    entry = _entry(report_path, DEMO_OWNER)
    text = json.dumps(entry)
    for bad in (ACTION_TITLE, REMEDIATION_TITLE, "Recommended Actions", "Judge step"):
        assert bad not in text, f"I3: the insight result holds {bad!r} from the action keys of the reply"


@pytest.mark.parametrize("value", ["missing", [], None], ids=["missing", "empty", "null"])
def test_i3_no_if_compromised_gives_the_fixed_line(ex, value) -> None:
    report_path = _demo_report(ex)
    model = InsightModel(if_compromised=value)
    _use_model(ex, model)
    out = engine.enrich_report(report_path, [DEMO_OWNER], _cfg(), mode="insight")
    assert out["enriched"] == [DEMO_OWNER] and not out["errors"], out
    text = _entry(report_path, DEMO_OWNER)["capability_summary"]
    _assert_insight_text(text, _caps(model.calls[0]["payload"]), [NO_ANALYSIS_LINE[2:]], f"I3 ({value!r})")


def test_i3_insight_text_has_no_key(ex) -> None:
    report_path = _demo_report(ex)
    model = InsightModel(key=FAKE_KEY)
    _use_model(ex, model)
    out = engine.enrich_report(report_path, [DEMO_OWNER], _cfg(api_key=FAKE_KEY), mode="insight")
    assert out["enriched"] == [DEMO_OWNER], out
    raw = report_path.read_text(encoding="utf-8")
    assert FAKE_KEY not in raw, "I3 (E17): the saved report holds the API key"
    assert FAKE_KEY not in json.dumps(out), "I3 (E21): the return value holds the API key"
    text = _entry(report_path, DEMO_OWNER)["capability_summary"]
    assert "(key)" in text.split("If Compromised:")[0] and "(key)" in text.split("If Compromised:")[1], (
        f"I3: the key is not replaced with (key) in the two parts: {text!r}"
    )


def test_i3_one_failed_principal_does_not_stop_the_others(ex) -> None:
    report_path = _demo_report(ex)
    _use_model(ex, InsightModel(fail_for=DEMO_OWNER))
    out = engine.enrich_report(report_path, [DEMO_OWNER, DEMO_CI], _cfg(), mode="insight")
    assert out["enriched"] == [DEMO_CI], out
    assert "judge insight model failure" in out["errors"].get(DEMO_OWNER, ""), out
    assert not _entry(report_path, DEMO_OWNER).get("capability_summary"), "I3: the failed principal changed the file"


def test_i3_i7_default_mode_saves_the_text_and_actions_of_today(ex) -> None:
    fx = _fixture()
    report_path = _demo_report(ex)
    seen: list[str] = []
    real = ex.model

    def recording(cfg, system_prompt, user_content):
        seen.append(system_prompt)
        return real(cfg, system_prompt, user_content)

    _use_model(ex, recording)
    out = engine.enrich_report(report_path, fx["principals"], _cfg())
    assert out["enriched"] == fx["principals"], out
    assert seen and all(s == engine.SYSTEM_PROMPT for s in seen), "I3/I7: the default mode does not use SYSTEM_PROMPT"
    for pid in fx["principals"]:
        entry = _entry(report_path, pid)
        want = fx["ai"][pid]
        assert entry["capability_summary"] == want["capability_summary"], f"I3/I7: the full text of {pid} changed"
        assert entry["remediation_actions"] == _want_actions(report_path, pid), f"I3/I7: the actions of {pid} changed"
        assert entry["ai_model"] == want["ai_model"]


# ===========================================================================
# I4. The GUI uses the insight mode
# ===========================================================================


def test_i4_explain_plan_gives_the_insight_estimate(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    plan = api.explain_plan(DEMO_OWNER)
    _assert_ok(plan, "explain_plan()")
    report = engine.load_report(ex.report_path())
    want = engine.enrichment_plan(report, [DEMO_OWNER], _expected_cfg(), mode="insight")
    assert plan["output_tokens"] == _insight_output_tokens() == want["principals"][0]["output_tokens"], plan
    assert plan["input_tokens"] == want["principals"][0]["input_tokens"], (
        f"I4: explain_plan() does not give the insight input estimate: {plan['input_tokens']} != "
        f"{want['principals'][0]['input_tokens']}"
    )


def test_i4_explain_sends_the_insight_prompt_and_saves_no_actions(ex) -> None:
    ex.use_env_endpoint()
    model = InsightModel()
    _use_model(ex, model)
    api = _demo_api(ex)
    end = _explain(api, DEMO_OWNER)
    assert end["state"] == "done", end
    assert len(model.calls) == 1, f"I4: {len(model.calls)} model calls"
    assert model.calls[0]["system"] == _insight_prompt(), "I4: the GUI Explain does not use INSIGHT_PROMPT"
    entry = _entry(ex.report_path(), DEMO_OWNER)
    assert entry.get("remediation_actions") == [], f"I4: the GUI saved actions: {entry.get('remediation_actions')!r}"
    payload = model.calls[0]["payload"]
    _assert_insight_text(entry["capability_summary"], _caps(payload), _items(payload), "I4")


def test_i4_principal_ai_has_summary_and_model_only(ex) -> None:
    ex.use_env_endpoint()
    _use_model(ex, InsightModel())
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    detail = api.principal(DEMO_OWNER)
    _assert_ok(detail, "principal()")
    ai = detail["ai"]
    assert isinstance(ai, dict) and set(ai) == {"summary", "model"}, f"I4: principal()['ai'] keys: {ai!r}"
    assert isinstance(ai["summary"], str) and isinstance(ai["model"], str)
    assert ai["summary"] == _entry(ex.report_path(), DEMO_OWNER)["capability_summary"], "I4: ai.summary is not the saved text"
    assert "If Compromised:" in ai["summary"], ai["summary"]
    assert ai["model"] == MODEL
    flags = {p["principal_id"]: p["explained"] for p in api.results()["principals"]}
    assert flags[DEMO_OWNER] is True and flags[DEMO_STACKER] is False, f"I4: results() explained flags: {flags}"


def test_i4_ai_has_no_actions_key_with_a_full_reply(ex) -> None:
    """A reply with action keys (the fake of CR-13) still gives ai without actions."""
    ex.use_env_endpoint()
    api = _demo_api(ex)
    assert _explain(api, DEMO_OWNER)["state"] == "done"
    ai = api.principal(DEMO_OWNER)["ai"]
    assert "actions" not in ai, f"I4: principal()['ai'] has the key actions: {sorted(ai)}"


# ===========================================================================
# I6. PDF Section 5
# ===========================================================================


def test_i6_cli_report_with_actions_gives_the_section5_of_today(ex, monkeypatch) -> None:
    fx = _fixture()
    report_path = _demo_report(ex)
    for pid in fx["principals"]:
        item = fx["ai"][pid]
        engine.save_enrichment(report_path, {pid: (item["capability_summary"], _PLACEHOLDER_ACTIONS)}, model=item["ai_model"])
    texts, pdf = _pdf_texts(monkeypatch, report_path)
    assert pdf.read_bytes()[:5] == b"%PDF-"
    assert _section5(texts) == fx["section5"], (
        "I6: Section 5 of a CLI report with actions is not the text of today:\n" + "\n".join(_section5(texts))
    )


def test_i6_insight_report_section5_has_the_two_sub_headings(ex, monkeypatch) -> None:
    report_path = _demo_report(ex)
    model = InsightModel()
    _use_model(ex, model)
    engine.enrich_report(report_path, [DEMO_OWNER], _cfg(), mode="insight")
    payload = model.calls[0]["payload"]
    texts, _ = _pdf_texts(monkeypatch, report_path)
    section = _section5(texts)
    assert "Recommended Actions" not in section, f"I6: Section 5 prints an empty Recommended Actions: {section}"
    assert "Capability Summary" in section and "If Compromised" in section, f"I6: the sub-headings: {section}"
    cap, comp = section.index("Capability Summary"), section.index("If Compromised")
    assert cap < comp, section
    for c in _caps(payload):
        assert f"- {c}" in section[cap:comp], f"I6: the capability line {c!r} is not under its heading: {section}"
    for i in _items(payload):
        assert f"- {i}" in section[comp:], f"I6: the if-compromised line {i!r} is not under its heading: {section}"
    assert "If Compromised:" not in section and "Capability Summary:" not in section, (
        f"I6: a heading line of the text shows as a line: {section}"
    )


def test_i6_sub_headings_only_with_lines_and_in_order(ex, monkeypatch) -> None:
    report_path = _demo_report(ex)
    only_cap = "Capability Summary:\n- Judge capability only."
    # The text has the three headings in an other order. The PDF order is fixed.
    all_three = (
        "Capability Summary:\n- Judge cap line.\n\n"
        "Recommended Actions:\n\n1. [HIGH | Effort: Low] Judge rec line\n\n"
        "If Compromised:\n- Judge comp line."
    )
    engine.save_enrichment(report_path, {DEMO_OWNER: (only_cap, [])}, model=MODEL)
    engine.save_enrichment(report_path, {DEMO_CI: (all_three, [])}, model=MODEL)
    texts, _ = _pdf_texts(monkeypatch, report_path)
    section = _section5(texts)
    owner = section.index("demo-owner")
    ci = section.index("demo-ci-pipeline")
    first, second = (section[owner:ci], section[ci:]) if owner < ci else (section[owner:], section[ci:owner])
    assert first.count("Capability Summary") == 1 and "- Judge capability only." in first, first
    assert "Recommended Actions" not in first and "If Compromised" not in first, (
        f"I6: an empty sub-heading prints for a text with capability lines only: {first}"
    )
    heads = [t for t in second if t in ("Capability Summary", "If Compromised", "Recommended Actions")]
    assert heads == ["Capability Summary", "If Compromised", "Recommended Actions"], f"I6: the order of the sub-headings: {heads}"
    for head, line in (("Capability Summary", "- Judge cap line."), ("If Compromised", "- Judge comp line."),
                       ("Recommended Actions", "1. [HIGH | Effort: Low] Judge rec line")):
        start = second.index(head)
        nxt = [second.index(h) for h in heads if second.index(h) > start]
        part = second[start:min(nxt) if nxt else len(second)]
        assert line in part, f"I6: {line!r} is not under {head!r}: {second}"


# ===========================================================================
# I7. The CLI and the MCP server do not change
# ===========================================================================


def test_i7_cli_and_mcp_modules_do_not_use_the_insight_mode() -> None:
    for path in (_ROOT / "src" / "arri" / "ai_enrichment.py", _ROOT / "src" / "arri" / "mcp_server.py",
                 _ROOT / "src" / "arri" / "main.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("INSIGHT_PROMPT", "OUTPUT_TOKENS_PER_INSIGHT"):
                pytest.fail(f"I7: {path.name} uses engine.{node.attr}")
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and kw.value.value != "full":
                        pytest.fail(f"I7: {path.name} calls with mode={kw.value.value!r} (line {node.lineno})")
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and arg.value == "insight":
                        pytest.fail(f"I7: {path.name} passes 'insight' (line {node.lineno})")


def test_i7_cli_enrich_principal_uses_the_full_prompt(ex) -> None:
    report_path = _demo_report(ex)
    report = engine.load_report(report_path)
    seen: list[str] = []
    real = ex.model

    def recording(cfg, system_prompt, user_content):
        seen.append(system_prompt)
        return real(cfg, system_prompt, user_content)

    _use_model(ex, recording)
    owner = next(p for p in report["principals"] if p["id"] == DEMO_OWNER)
    summary, actions = engine.enrich_principal(owner, engine.subscription_names(report), _cfg())
    assert seen == [engine.SYSTEM_PROMPT], "I7: the CLI call does not use SYSTEM_PROMPT"
    assert summary == _fixture()["ai"][DEMO_OWNER]["capability_summary"], "I7: the CLI text changed"
    assert actions, "I7: the CLI lost its remediation actions"


def test_i7_mcp_enrich_uses_the_full_prompt_and_keeps_the_actions(ex) -> None:
    mcp_server = pytest.importorskip("arri.mcp_server")
    report_path = _demo_report(ex)
    ex.use_env_endpoint()
    seen: list[str] = []
    real = ex.model

    def recording(cfg, system_prompt, user_content):
        seen.append(system_prompt)
        return real(cfg, system_prompt, user_content)

    _use_model(ex, recording)
    out = mcp_server._enrich(report_path.stem, [DEMO_OWNER], False)
    assert out["enriched"] == [DEMO_OWNER], out
    assert seen == [engine.SYSTEM_PROMPT], "I7: the MCP enrich does not use SYSTEM_PROMPT"
    entry = _entry(report_path, DEMO_OWNER)
    assert entry["remediation_actions"] == _want_actions(report_path, DEMO_OWNER), "I7: the MCP actions changed"
    plan = mcp_server._enrich(report_path.stem, [DEMO_OWNER], True)
    assert plan["principals"][0]["output_tokens"] == FULL_OUTPUT_TOKENS, f"I7: the MCP plan changed: {plan}"


def test_i7_cli_ai_step_source_names_no_insight_mode() -> None:
    """The CLI AI step calls enrichment_plan and enrich_principal with no insight mode."""
    src = inspect.getsource(ai_enrichment.run_ai_enrichment)
    assert "enrichment_plan(" in src and "enrich_principal(" in src, "I7: the CLI AI step no longer uses the engine"
    assert "insight" not in src.lower(), "I7: the CLI AI step names the insight mode"


# ===========================================================================
# I8. README
# ===========================================================================


def _gui_explain_text() -> str:
    return _readme_gui_section()


def test_i8_readme_gui_explain_gives_insight_only() -> None:
    section = _gui_explain_text()
    sentences = re.split(r"(?<=[.!?])\s+|\n\s*[-*]\s+|\n\n", section)
    assert re.search(r"(?i)\binsight\b", section), "I8: the GUI section does not say that Explain gives insight"
    assert any(re.search(r"(?i)\bExplain\b", s) and re.search(r"(?i)\binsight\b", s) for s in sentences), (
        "I8: no sentence says that Explain in the GUI gives insight"
    )
    assert re.search(r"(?i)what the principal can do|what (it|this principal) can do", section), (
        "I8: the GUI section does not say that the insight tells what the principal can do"
    )
    assert re.search(r"(?i)\battacker\b", section) or re.search(r"(?i)if compromised", section), (
        "I8: the GUI section does not say how an attacker could use the access"
    )
    assert any(
        re.search(r"(?i)recommendations?", s) and re.search(r"(?i)later release|later version|future release", s)
        for s in sentences
    ), "I8: the GUI section does not say that recommendations may come in a later release"
    assert any(
        re.search(r"(?i)recommendations?", s) and re.search(r"(?i)\brisk\b", s) for s in sentences
    ), "I8: the GUI section does not tie the later recommendations to a measured reduction of risk"
    assert any(
        re.search(r"\bCLI\b", s) and re.search(r"(?i)\bactions?\b", s) for s in sentences
    ), "I8: the GUI section does not say that the CLI AI step keeps its actions"


def test_i8_readme_gui_no_longer_shows_actions_in_the_panel() -> None:
    section = _gui_explain_text()
    assert not re.search(r"(?i)remediation actions show as a read-only list", section), (
        "I8: the README still says the GUI shows the remediation actions"
    )
    assert not re.search(r"(?i)panel then shows[^.]*recommended actions", section), (
        "I8: the README still says the GUI panel shows the recommended actions"
    )
