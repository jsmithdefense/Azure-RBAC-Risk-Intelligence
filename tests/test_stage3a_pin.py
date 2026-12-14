"""
Stage 3a judge pin tests (contract section P).

These tests record the AI step of today's CLI (main at eea85961). They must
pass on that code without a change, and they must still pass after the
engine refactor.

The tests use only public behavior. Each test runs `arri --demo` in a
subprocess with the stage 2 guard and scripted input. The guard lets
connections go to 127.0.0.1 and ::1 only. A fake model server
(tests/fixtures/stage3a/judge_support.py) listens on 127.0.0.1 and records
each request. ARRI_LLM_CONFIG points the CLI at it. The tests then read the
report JSON and the requests that the fake model got.

No test calls Azure, uses the real network, or reads LLM_API_KEY.

Start the tests from the root of the repository, after an editable install:

    .venv/bin/python -m pytest -q tests/test_stage3a_pin.py

How the judge reads the contract:
- "the sanitizer drops a bad action and fixes principal_type": today's
  sanitizer does not change parameters.principal_type. It changes a
  convert_to_pim_eligible action by the principal's type: for a
  ServicePrincipal it becomes manual_review_required (no parameters, no
  validation, a fixed description); for a User it gets "requires" with the
  PIM license. The pin records that behavior. The fake model always sends the
  correct principal_type in parameters, so the pin does not fix the result for
  a wrong value.
- "the JSON payload sent to the model (keys and values)": the pin records the
  full request body, the exact user message text (json.dumps with
  ensure_ascii=True and indent=2), and a literal golden payload for
  demo-owner.
- "the system prompt sent": equal to arri.ai_enrichment.SYSTEM_PROMPT, and
  the sha256 of that text equals today's value. Thus the refactor cannot
  change the prompt without a failed pin.
- "the endpoint and cost lines": the pin records the full AI block of the
  output, from "AI ENRICHMENT SELECTION" to the PDF question. Only the report
  path in the last line is normalized: it must equal the path in the
  "Report saved to" line.
- The tests set ARRI_REPORTS_DIR to <workdir>/reports. Today's code ignores
  it and writes to <workdir>/reports, so the result is the same before and
  after stage 3a.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
from functools import lru_cache
from pathlib import Path

_SUPPORT = Path(__file__).resolve().parent / "fixtures" / "stage3a" / "judge_support.py"
_spec = importlib.util.spec_from_file_location("_arri_judge_support_3a", _SUPPORT)
js = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(js)

from arri.ai_enrichment import SYSTEM_PROMPT  # noqa: E402

_RULE = "=" * 90

# Selection 1,2,3: demo-owner (User), demo-stacker (User, the fake model
# fails for it), demo-ci-pipeline (ServicePrincipal).
_FULL_INPUT = js.SUBS_ALL + "1,2,3\ny\nN\nN\n"


def _input_tokens(payload: dict) -> int:
    # Today's estimate: four characters for one token, of the system prompt
    # and of the compact payload JSON.
    return max(1, len(SYSTEM_PROMPT) // 4) + max(1, len(json.dumps(payload, ensure_ascii=True)) // 4)


def _saved_path(stdout: str) -> str:
    match = re.search(r"^Report saved to (.+)$", stdout, re.MULTILINE)
    assert match, "the CLI did not print 'Report saved to'"
    return match.group(1).strip()


@lru_cache(maxsize=1)
def _full_run():
    """Run the full AI step once. Return the run and the fake model."""
    fake = js.FakeModel(fail_ids={js.DEMO_STACKER_ID})
    with fake:
        run = js.run_demo(_FULL_INPUT, llm_config=fake.llm_config(pricing=True))
    return run, fake


def _assert_clean(run, fake=None) -> None:
    assert run.returncode == 0, run.detail()
    bad = js.bad_network_events(run.events, fake.port if fake else None)
    assert not bad, f"blocked network, other port, or a credential: {bad[:5]}"


# ---------------------------------------------------------------------------
# The requests that the model gets
# ---------------------------------------------------------------------------


def test_pin_one_request_per_selected_principal() -> None:
    run, fake = _full_run()
    _assert_clean(run, fake)
    ids = [r["payload"]["principal_id"] for r in fake.requests]
    assert ids == [js.DEMO_OWNER_ID, js.DEMO_STACKER_ID, js.DEMO_CI_ID], ids
    for r in fake.requests:
        assert r["path"] == "/v1/chat/completions", r["path"]
        assert r["has_authorization"] is False, "an Authorization header was sent with no key set"


def test_pin_request_body_shape() -> None:
    run, fake = _full_run()
    for r in fake.requests:
        body = r["body"]
        assert set(body) == {"model", "max_tokens", "temperature", "messages", "response_format"}, sorted(body)
        assert body["model"] == js.FAKE_MODEL_NAME
        assert body["max_tokens"] == 777
        assert body["temperature"] == 0.0
        assert body["response_format"] == {"type": "json_object"}
        assert body["messages"] == [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(r["payload"], ensure_ascii=True, indent=2)},
        ], "the messages are not [system prompt, indented ASCII JSON payload]"


def test_pin_system_prompt_is_todays_text() -> None:
    run, fake = _full_run()
    for r in fake.requests:
        assert r["body"]["messages"][0]["content"] == SYSTEM_PROMPT
    digest = hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest()
    assert digest == js.SYSTEM_PROMPT_SHA256, "arri.ai_enrichment.SYSTEM_PROMPT changed"


def test_pin_demo_owner_payload_golden() -> None:
    run, fake = _full_run()
    owner = fake.requests[0]["payload"]
    assert owner == js.DEMO_OWNER_PAYLOAD
    assert list(owner) == list(js.DEMO_OWNER_PAYLOAD), f"payload key order: {list(owner)}"
    assert [list(a) for a in owner["assignments"]] == [
        list(a) for a in js.DEMO_OWNER_PAYLOAD["assignments"]
    ], "assignment key order changed"


def test_pin_each_payload_matches_report_principal() -> None:
    run, fake = _full_run()
    report = run.report()
    by_id = {p["id"]: p for p in report["principals"]}
    names = js.sub_names(report)
    for r in fake.requests:
        payload = r["payload"]
        expected = js.expected_payload(by_id[payload["principal_id"]], names)
        assert payload == expected, f"payload for {payload['principal_name']} differs"
        assert list(payload) == list(expected)


# ---------------------------------------------------------------------------
# The report after the step
# ---------------------------------------------------------------------------


def test_pin_report_summary_and_actions() -> None:
    run, fake = _full_run()
    report = run.report()
    by_id = {p["id"]: p for p in report["principals"]}
    names = js.sub_names(report)
    for pid in (js.DEMO_OWNER_ID, js.DEMO_CI_ID):
        principal = by_id[pid]
        payload = js.expected_payload(principal, names)
        assert principal.get("capability_summary") == js.expected_summary_text(payload), (
            f"capability_summary of {principal['name']}:\n{principal.get('capability_summary')}"
        )
        assert principal.get("remediation_actions") == js.expected_actions(payload), (
            f"remediation_actions of {principal['name']}: {principal.get('remediation_actions')}"
        )


def test_pin_sanitizer_drops_bad_action_and_obeys_principal_type() -> None:
    run, fake = _full_run()
    by_id = {p["id"]: p for p in run.report()["principals"]}

    owner = by_id[js.DEMO_OWNER_ID]["remediation_actions"]
    assert all(isinstance(a, dict) for a in owner), "a non-dict action was kept"
    assert len(owner) == 3, owner
    pim_user = [a for a in owner if a.get("title") == "Make it eligible"]
    assert pim_user and pim_user[0]["action_type"] == "convert_to_pim_eligible"
    assert pim_user[0]["requires"] == js.PIM_LICENSE

    ci = by_id[js.DEMO_CI_ID]
    assert ci["type"] == "ServicePrincipal"
    pim_sp = [a for a in ci["remediation_actions"] if a.get("title") == "Make it eligible"]
    assert pim_sp, ci["remediation_actions"]
    assert pim_sp[0]["action_type"] == "manual_review_required"
    assert "parameters" not in pim_sp[0] and "validation" not in pim_sp[0]
    assert pim_sp[0]["description"] == js.NO_PIM_DESCRIPTION


def test_pin_failed_principal_and_others_unchanged() -> None:
    run, fake = _full_run()
    report = run.report()
    for p in report["principals"]:
        if p["id"] in (js.DEMO_OWNER_ID, js.DEMO_CI_ID):
            continue
        assert "capability_summary" not in p, f"{p['name']} got a capability_summary"
        assert "remediation_actions" not in p, f"{p['name']} got remediation_actions"
    assert "  Error enriching demo-stacker: " in run.stdout


# ---------------------------------------------------------------------------
# The printed lines
# ---------------------------------------------------------------------------


def _summary_lines(payload: dict) -> list[str]:
    return js.expected_summary_text(payload).split("\n")


def test_pin_full_ai_block_lines() -> None:
    run, fake = _full_run()
    _assert_clean(run, fake)
    report = run.report()
    by_id = {p["id"]: p for p in report["principals"]}
    names = js.sub_names(report)
    payloads = [js.expected_payload(by_id[i], names) for i in (js.DEMO_OWNER_ID, js.DEMO_STACKER_ID, js.DEMO_CI_ID)]
    owner, stacker, ci = payloads

    total_in = sum(_input_tokens(p) for p in payloads)
    cost = total_in / 1_000_000 * 1.5 + 3 * 900 / 1_000_000 * 4.0
    url = fake.base_url

    selection = [
        "AI ENRICHMENT SELECTION",
        _RULE,
    ] + [
        f"{i}. {p['name']} | Severity = {p['severity']} | Score = {p['cumulative_score']}"
        for i, p in enumerate(report["principals"], 1)
    ] + [
        "",
        "Select principals to enrich:",
        "  - Enter comma-separated numbers (e.g., 1,3,5)",
        "  - Enter 0 for all",
        "  - Enter S to skip",
        "> ",
        "AI ENRICHMENT ENDPOINT",
        _RULE,
        f"  {js.FAKE_MODEL_NAME} via {url} (local - data stays on your network)",
        "",
        "Estimated size per selected principal:",
    ] + [
        f"  - {p['principal_name']}: ~{_input_tokens(p)} input tok + ~900 output tok"
        for p in payloads
    ] + [
        "",
        f"Total estimated cost ({js.FAKE_MODEL_NAME}, 3 principal(s)): ${cost:.6f}",
        "Proceed with AI enrichment? [y/N]: ",
        "AI ENRICHMENT SUMMARY",
        _RULE,
        "[1/3] Enriching demo-owner ...",
    ] + _summary_lines(owner) + [
        "  -> Generated 3 structured remediation action(s).",
        "",
        "[2/3] Enriching demo-stacker ...",
        f"  Error enriching demo-stacker: {url}/chat/completions gave the answer HTTP 500. "
        'The endpoint says: {"error": {"message": "judge fake failure"}}',
        "[3/3] Enriching demo-ci-pipeline ...",
    ] + _summary_lines(ci) + [
        "  -> Generated 3 structured remediation action(s).",
        "",
        f"Updated report with capability summaries: {_saved_path(run.stdout)}",
        "",
    ]
    assert len(report["principals"]) == 10
    actual = js.ai_block(run.stdout).split("\n")
    expected = selection
    assert actual == expected, (
        "the AI block changed. First difference at line "
        + str(next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b), min(len(actual), len(expected))))
        + "\n--- actual ---\n" + "\n".join(actual)
    )


def _consent_screen_lines(run, endpoint_line: str, note: bool, cost_line: str, ids: list[str]) -> None:
    report = run.report()
    by_id = {p["id"]: p for p in report["principals"]}
    names = js.sub_names(report)
    payloads = [js.expected_payload(by_id[i], names) for i in ids]
    expected = [
        "AI ENRICHMENT ENDPOINT",
        _RULE,
        endpoint_line,
    ]
    if note:
        expected.append("  Note: principal names, role names, and scope paths will be sent to this endpoint.")
    expected += ["", "Estimated size per selected principal:"]
    expected += [
        f"  - {p['principal_name']}: ~{_input_tokens(p)} input tok + ~900 output tok" for p in payloads
    ]
    expected += ["", cost_line, "Proceed with AI enrichment? [y/N]: AI enrichment cancelled."]
    block = js.ai_block(run.stdout)
    start = block.find("AI ENRICHMENT ENDPOINT")
    actual = block[start:].split("\n")[: len(expected)]
    assert actual == expected, "\n--- actual ---\n" + "\n".join(actual)
    for p in report["principals"]:
        assert "capability_summary" not in p and "remediation_actions" not in p


# A fake key for the tests with a remote endpoint. No test reads the key of
# the real environment.
_FAKE_KEY_ENV = {"LLM_API_KEY": "judge-dummy-key-not-a-secret-3a"}


def test_pin_remote_endpoint_lines_and_n_sends_nothing() -> None:
    url = "https://judge-remote.invalid/v1"
    cfg = {
        "base_url": url,
        "model": js.FAKE_MODEL_NAME,
        "pricing": {js.FAKE_MODEL_NAME: {"input_per_mtok": 1.5, "output_per_mtok": 4.0}},
    }
    # Stage 3c, A4: a remote endpoint with no key gives one more question.
    # A fake key keeps the questions of this test the same.
    run = js.run_demo(js.SUBS_ALL + "1,3\nn\nN\nN\n", llm_config=cfg, extra_env=_FAKE_KEY_ENV)
    _assert_clean(run)
    assert _FAKE_KEY_ENV["LLM_API_KEY"] not in run.stdout + run.stderr, "the output shows the value of the key"
    net = [e for e in run.events if e["kind"] in ("connect", "getaddrinfo", "loopback")]
    assert not net, f"input n still tried the network: {net[:5]}"

    report = run.report()
    by_id = {p["id"]: p for p in report["principals"]}
    names = js.sub_names(report)
    total_in = sum(_input_tokens(js.expected_payload(by_id[i], names)) for i in (js.DEMO_OWNER_ID, js.DEMO_CI_ID))
    cost = total_in / 1_000_000 * 1.5 + 2 * 900 / 1_000_000 * 4.0
    _consent_screen_lines(
        run,
        f"  {js.FAKE_MODEL_NAME} via {url} (remote)",
        True,
        f"Total estimated cost ({js.FAKE_MODEL_NAME}, 2 principal(s)): ${cost:.6f}",
        [js.DEMO_OWNER_ID, js.DEMO_CI_ID],
    )


def test_pin_remote_no_price_line() -> None:
    url = "https://judge-remote.invalid/v1"
    run = js.run_demo(
        js.SUBS_ALL + "1\nn\nN\nN\n",
        llm_config={"base_url": url, "model": js.FAKE_MODEL_NAME},
        extra_env=_FAKE_KEY_ENV,
    )
    _assert_clean(run)
    _consent_screen_lines(
        run,
        f"  {js.FAKE_MODEL_NAME} via {url} (remote)",
        True,
        f"Estimated cost: none (no price configured for {js.FAKE_MODEL_NAME})",
        [js.DEMO_OWNER_ID],
    )


def test_pin_local_n_sends_nothing() -> None:
    fake = js.FakeModel()
    with fake:
        run = js.run_demo(js.SUBS_ALL + "0\nn\nN\nN\n", llm_config=fake.llm_config(pricing=False))
    _assert_clean(run, fake)
    assert fake.requests == [], f"input n sent {len(fake.requests)} request(s)"
    loop = [e for e in run.events if e["kind"] == "loopback"]
    assert not loop, f"input n opened a connection: {loop[:3]}"
    ids = [p["id"] for p in run.report()["principals"]]
    _consent_screen_lines(
        run,
        f"  {js.FAKE_MODEL_NAME} via {fake.base_url} (local - data stays on your network)",
        False,
        "Estimated cost: none (local endpoint)",
        ids,
    )


# ---------------------------------------------------------------------------
# Prompt order (contract U: CLI prompts and order are unchanged)
# ---------------------------------------------------------------------------

_SUBS_PROMPT = "Select subscriptions to analyze (comma-separated numbers, or 0 for all): "
_AI_PROMPT = "\n> "
_CONSENT_PROMPT = "Proceed with AI enrichment? [y/N]: "
_PDF_PROMPT = "Export report as PDF? [y/N]: "
_REM_PROMPT = "Run remediation engine? [y/N]: "


def _in_order(text: str, needles: list[str]) -> None:
    at = 0
    for needle in needles:
        found = text.find(needle, at)
        assert found >= 0, f"prompt {needle!r} is missing or out of order"
        at = found + len(needle)


def test_pin_prompt_order_full_step() -> None:
    run, fake = _full_run()
    _in_order(run.stdout, [_SUBS_PROMPT, "Report saved to", _AI_PROMPT, _CONSENT_PROMPT, _PDF_PROMPT, _REM_PROMPT])
    for prompt in (_SUBS_PROMPT, _CONSENT_PROMPT, _PDF_PROMPT, _REM_PROMPT):
        assert run.stdout.count(prompt) == 1, f"{prompt!r} shows {run.stdout.count(prompt)} times"


def test_pin_skip_prints_skipped_and_sends_nothing() -> None:
    fake = js.FakeModel()
    with fake:
        run = js.run_demo(js.SUBS_ALL + "S\nN\nN\n", llm_config=fake.llm_config())
    _assert_clean(run, fake)
    assert fake.requests == []
    _in_order(run.stdout, [_SUBS_PROMPT, _AI_PROMPT, "AI enrichment skipped.", _PDF_PROMPT, _REM_PROMPT])
    assert _CONSENT_PROMPT not in run.stdout


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 3a pin assertions passed")
