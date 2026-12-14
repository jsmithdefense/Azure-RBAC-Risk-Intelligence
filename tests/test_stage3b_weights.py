"""
Stage 3b judge tests for contract section W (weights), W1 to W3.

The in-process tests use judge_support_3b.Env in demo mode: no Azure, no
network except loopback, ARRI_REPORTS_DIR, ARRI_STATE_DIR and HOME in
temporary folders. The CLI tests run `arri --demo` in a guarded subprocess.
Each custom weights file is in a temporary folder.

How the judge reads the contract:
- W1 "Unset or empty: the packaged file": custom_weights is False then.
  load_risk_config() reads ARRI_RISK_WEIGHTS at each call.
- W1 "Each value is an integer or a float": a float stays a float in
  RiskConfig (25.5 is not changed to 25).
- W1 "Keys that start with _ are ignored": at the top level and in a
  section. Such a key can have a text value, and it is not in RiskConfig.
- W1 "A bad file: ValueError that names the file, the section and the
  key": the message has the file name, the section name and the key name.
  For a missing section, or a section that is not an object, the message has
  the file name and the section name. For a file that is not JSON, or not a
  JSON object, the message has the file name.
- W1 "The CLI prints such an error as one clear message and exits with
  code 1": `arri --demo` with a bad ARRI_RISK_WEIGHTS gives exit code 1 and
  no traceback, and the output has the same names. "The MCP tools return it
  as a tool error": azure_rbac_analyze, azure_rbac_get_high_risk and
  azure_rbac_explain_role, in demo mode.
- W2 metadata.scoring has exactly the four keys of the contract. Each
  ordering_sources item has exactly the keys claim and url. "The path of the
  custom file is never written": the report text has no folder name and no
  file name of the custom file.
- W2 notes: one note has "principal" and "modifier" and "judgment". One
  note has "cumulative" and "judgment". ("judgement" also counts.)
- W2 "Every other report key stays as it is": the key sets of stage 3a,
  and "scoring" in metadata. The custom weights change the scores.
- W2, ruling M6: the claim of the Security Exposure Management source (the
  item whose url has "security-exposure-management") has the text "at
  subscription scope, containing a critical resource".
- W1, ruling N4: a value out of its range, a value that is not finite, and
  a threshold section that does not have critical > high > medium, each
  give the ValueError of a bad file. For a bad value the message names the
  file, the section and the key. For a bad order it names the file and the
  section. A number that Python cannot read (an integer of 5000 digits)
  gives a ValueError that names the file. 0 and 1000000 are permitted, and
  -1000000 is permitted in principal_modifiers.
- W3 "one line that contains `tool judgment`, before the AI step starts":
  exactly one line of stdout has the text. It comes before "AI ENRICHMENT
  SELECTION", or before the "No AI model is configured" line. Without
  custom weights, stdout does not have the text "custom weights".
- W3 PDF: the test removes all white space from the PDF text before the
  search, because reportlab can break a line between two words. The note
  comes from metadata.scoring of the report JSON only: the test sets
  custom_weights in the JSON against the environment, and the PDF follows
  the JSON. Without custom weights the PDF does not have "custom weights".
"""

from __future__ import annotations

import copy
import dataclasses
import importlib
import importlib.util
import json
import re
import tempfile
from functools import lru_cache
from pathlib import Path

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_3b_weights", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_3b_w", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

_ENV = "ARRI_RISK_WEIGHTS"
_SECTIONS = [
    "role_weights", "scope_weights", "principal_modifiers", "severity_thresholds", "cumulative_severity_thresholds",
]
_URLS = [
    "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
    "https://learn.microsoft.com/azure/defender-for-cloud/recommendations-reference-identity-access",
    "https://learn.microsoft.com/security-exposure-management/predefined-classification-rules-and-levels",
]
_TOOL = "tool judgment"
_CUSTOM = "custom weights"
_FILE_NAME = "judge_weights_3b_zq.json"
_FOLDER_NAME = "judge_cfg_3b_zq"

# The key sets of a stage 3a report (tests/test_stage3a_report.py).
_TOP_KEYS = {"metadata", "subscription_risk_ranking", "principals", "role_classifications"}
_META_KEYS = {"generated_timestamp", "subscriptions_analyzed", "total_assignments", "unique_roles", "report_id"}
_PRINCIPAL_KEYS = {
    "name", "type", "id", "member_count", "severity", "cumulative_score", "riskiest_role", "assignments",
}
_ASSIGNMENT_KEYS = {
    "severity", "score", "role", "classification", "triggering_action", "basis", "source",
    "scope", "scope_type", "subscription_id",
}
_ROLE_KEYS = {"role", "bucket", "triggering_action", "subscriptions"}


@pytest.fixture
def env(request, monkeypatch, tmp_path):
    yield from sb.env_fixture(request, monkeypatch, tmp_path, demo=True)


def _loader():
    return importlib.import_module("arri.config_loader")


def _packaged() -> dict:
    return json.loads((sb.PKG / "config" / "risk_weights.json").read_text(encoding="utf-8"))


def _sections(data: dict) -> dict:
    """Give the five sections without the keys that start with "_"."""
    return {
        name: {k: v for k, v in data[name].items() if not k.startswith("_")}
        for name in _SECTIONS
    }


def _custom_data() -> dict:
    """Give a correct custom file: the packaged weights with other values."""
    data = copy.deepcopy(_packaged())
    data["role_weights"]["privilege_escalation"] = 60
    data["scope_weights"]["subscription"] = 30
    data["principal_modifiers"]["Group"] = 7
    data["severity_thresholds"]["critical"] = 80
    data["cumulative_severity_thresholds"]["medium"] = 85
    return data


def _write(folder: Path, data, name: str = _FILE_NAME) -> Path:
    target = folder / _FOLDER_NAME
    target.mkdir(parents=True, exist_ok=True)
    path = target / name
    path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2), encoding="utf-8")
    return path


def _use(env, data, name: str = _FILE_NAME) -> Path:
    path = _write(env.tmp, data, name)
    env.mp.setenv(_ENV, str(path))
    return path


# ---------------------------------------------------------------------------
# W1: the override
# ---------------------------------------------------------------------------


def test_w1_env_name_and_config_field() -> None:
    loader = _loader()
    assert loader.RISK_WEIGHTS_ENV == _ENV
    fields = {f.name: f for f in dataclasses.fields(loader.RiskConfig)}
    assert "custom_weights" in fields, f"RiskConfig fields: {sorted(fields)}"


@pytest.mark.parametrize("value", [None, ""])
def test_w1_unset_or_empty_uses_the_packaged_file(env, value) -> None:
    if value is not None:
        env.mp.setenv(_ENV, value)
    cfg = _loader().load_risk_config()
    assert cfg.custom_weights is False
    packaged = _sections(_packaged())
    for name in _SECTIONS:
        assert getattr(cfg, name) == packaged[name], name


def test_w1_custom_file_replaces_the_packaged_weights(env) -> None:
    data = _custom_data()
    _use(env, data)
    cfg = _loader().load_risk_config()
    assert cfg.custom_weights is True
    for name in _SECTIONS:
        assert getattr(cfg, name) == _sections(data)[name], name
    assert cfg.role_weights["privilege_escalation"] == 60
    # The taxonomy still comes from the package.
    assert cfg.role_taxonomy, "the packaged role taxonomy is not loaded with custom weights"

    # The setting is read at each call.
    env.mp.delenv(_ENV)
    assert _loader().load_risk_config().custom_weights is False
    assert _loader().load_risk_config().role_weights["privilege_escalation"] == 50


def test_w1_tilde_in_the_path(env) -> None:
    data = _custom_data()
    path = env.home / _FILE_NAME
    path.write_text(json.dumps(data), encoding="utf-8")
    env.mp.setenv(_ENV, f"~/{_FILE_NAME}")
    cfg = _loader().load_risk_config()
    assert cfg.custom_weights is True
    assert cfg.scope_weights["subscription"] == 30


def test_w1_underscore_keys_are_ignored(env) -> None:
    data = _custom_data()
    data["_comment"] = "judge: a comment at the top level"
    data["_more"] = {"x": "y"}
    data["role_weights"]["_note"] = "judge: a comment in a section"
    data["scope_weights"]["_unit"] = True
    _use(env, data)
    cfg = _loader().load_risk_config()
    assert cfg.custom_weights is True
    assert "_note" not in cfg.role_weights
    assert "_unit" not in cfg.scope_weights
    assert cfg.role_weights == _sections(_custom_data())["role_weights"]


def test_w1_float_values_are_accepted_and_kept(env) -> None:
    data = _custom_data()
    data["role_weights"]["data_read"] = 25.5
    data["principal_modifiers"]["Group"] = 2.25
    _use(env, data)
    cfg = _loader().load_risk_config()
    assert cfg.role_weights["data_read"] == pytest.approx(25.5)
    assert cfg.principal_modifiers["Group"] == pytest.approx(2.25)
    assert cfg.role_weights["privilege_escalation"] == 60


def test_w1_missing_file_is_file_not_found(env) -> None:
    path = env.tmp / _FOLDER_NAME / "no_such_weights.json"
    env.mp.setenv(_ENV, str(path))
    with pytest.raises(FileNotFoundError) as err:
        _loader().load_risk_config()
    assert _ENV in str(err.value), str(err.value)


def _del(section: str, key: str | None = None):
    def change(data: dict) -> None:
        if key is None:
            del data[section]
        else:
            del data[section][key]

    return change


def _set(section: str, key: str | None, value):
    def change(data: dict) -> None:
        if key is None:
            data[section] = value
        else:
            data[section][key] = value

    return change


# (case, change, section, key). The key is None when the message cannot
# name one.
_BAD_FILES = [
    ("missing_section", _del("scope_weights"), "scope_weights", None),
    ("section_is_a_number", _set("severity_thresholds", None, 5), "severity_thresholds", None),
    ("section_is_a_list", _set("principal_modifiers", None, [1, 2]), "principal_modifiers", None),
    ("missing_key", _del("role_weights", "data_read"), "role_weights", "data_read"),
    ("missing_key_modifier", _del("principal_modifiers", "Unknown"), "principal_modifiers", "Unknown"),
    ("extra_key", _set("principal_modifiers", "Robot", 3), "principal_modifiers", "Robot"),
    ("extra_key_threshold", _set("cumulative_severity_thresholds", "extreme", 300), "cumulative_severity_thresholds", "extreme"),
    ("bool_value", _set("scope_weights", "resource", True), "scope_weights", "resource"),
    ("text_value", _set("role_weights", "read_only", "5"), "role_weights", "read_only"),
    ("null_value", _set("cumulative_severity_thresholds", "high", None), "cumulative_severity_thresholds", "high"),
    ("list_value", _set("severity_thresholds", "critical", [75]), "severity_thresholds", "critical"),
    ("object_value", _set("scope_weights", "subscription", {"v": 25}), "scope_weights", "subscription"),
]


def _bad_file(folder: Path, case: str) -> tuple[Path, str, str | None]:
    for name, change, section, key in _BAD_FILES:
        if name == case:
            data = _custom_data()
            change(data)
            return _write(folder, data), section, key
    raise AssertionError(case)


def _assert_names(message: str, path: Path, section: str | None, key: str | None) -> None:
    assert path.name in message, f"the message does not name the file {path.name}: {message}"
    if section is not None:
        assert section in message, f"the message does not name the section {section}: {message}"
    if key is not None:
        assert re.search(rf"(?<![A-Za-z0-9_]){re.escape(key)}(?![A-Za-z0-9_])", message), (
            f"the message does not name the key {key}: {message}"
        )


@pytest.mark.parametrize("case", [c[0] for c in _BAD_FILES])
def test_w1_bad_file_is_value_error_with_names(env, case) -> None:
    path, section, key = _bad_file(env.tmp, case)
    env.mp.setenv(_ENV, str(path))
    with pytest.raises(ValueError) as err:
        _loader().load_risk_config()
    _assert_names(str(err.value), path, section, key)


@pytest.mark.parametrize("text", ["{this is not JSON", "[1, 2, 3]", '"weights"', ""], ids=["not_json", "list", "text", "empty"])
def test_w1_file_that_is_not_a_json_object_is_value_error(env, text) -> None:
    path = _use(env, text)
    with pytest.raises(ValueError) as err:
        _loader().load_risk_config()
    _assert_names(str(err.value), path, None, None)


def test_w1_custom_weights_change_the_scores(env) -> None:
    api = importlib.import_module("arri.analysis_api")

    def owner_scores() -> dict:
        result = api.run_analysis(top_n=3)
        owner = [p for p in result["principals"] if p["display_name"] == "demo-owner"][0]
        return {a["role_name"]: a["score"] for a in owner["assignments"]}

    # Owner at a subscription, for a user: 50 + 25 + 0.
    assert owner_scores()["Owner"] == 75
    _use(env, _custom_data())
    # With the custom file: 60 + 30 + 0.
    assert owner_scores()["Owner"] == 90


@pytest.mark.parametrize("tool, args", [
    ("azure_rbac_analyze", {}),
    ("azure_rbac_get_high_risk", {"limit": 3}),
    ("azure_rbac_explain_role", {"role_name": "Owner"}),
])
def test_w1_mcp_tools_give_a_tool_error_for_a_bad_file(env, tool, args) -> None:
    path, section, key = _bad_file(env.tmp, "text_value")
    env.mp.setenv(_ENV, str(path))
    text = mt.call_error(tool, args)
    _assert_names(text, path, section, key)
    assert js.snapshot(env.reports) == {}, "a report was written with a bad weights file"


@pytest.mark.parametrize("tool, args", [
    ("azure_rbac_analyze", {}),
    ("azure_rbac_get_high_risk", {"limit": 3}),
    ("azure_rbac_explain_role", {"role_name": "Owner"}),
])
def test_w1_mcp_tools_give_a_tool_error_for_a_missing_file(env, tool, args) -> None:
    env.mp.setenv(_ENV, str(env.tmp / _FOLDER_NAME / "no_such_weights.json"))
    text = mt.call_error(tool, args)
    assert _ENV in text, text


def _cli(weights: str | None, stdin: str = js.NO_MODEL_INPUT, llm_config: dict | None = None):
    extra = {_ENV: weights} if weights is not None else None
    return sb.run_demo(stdin, llm_config=llm_config or js.NO_MODEL_CONFIG, extra_env=extra)


def _assert_cli_error(run) -> str:
    text = run.stdout + "\n" + run.stderr
    assert run.returncode == 1, run.detail()
    assert "Traceback" not in text, "the CLI showed a traceback\n" + run.detail()
    assert not run.reports, f"a report was written: {run.reports}"
    assert not js.bad_network_events(run.events), js.bad_network_events(run.events)[:5]
    return text


def test_w1_cli_missing_file_exits_1_with_one_message() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        run = _cli(str(Path(tmp) / "no_such_weights.json"))
        text = _assert_cli_error(run)
        assert _ENV in text, run.detail()


@pytest.mark.parametrize("case", ["missing_key", "bool_value", "extra_key"])
def test_w1_cli_bad_file_exits_1_with_one_message(case) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path, section, key = _bad_file(Path(tmp), case)
        run = _cli(str(path))
        text = _assert_cli_error(run)
        _assert_names(text, path, section, key)


# ---------------------------------------------------------------------------
# W2: the label in the report
# ---------------------------------------------------------------------------


class _Run:
    """One demo CLI run with its custom weights folder."""

    def __init__(self, run, weights: Path | None, tmp):
        self.run = run
        self.weights = weights
        self._tmp = tmp


@lru_cache(maxsize=1)
def _default_run():
    """`arri --demo` with the packaged weights and no model. PDF: y."""
    run = sb.run_demo(js.SUBS_ALL + "y\nN\n", llm_config=js.NO_MODEL_CONFIG)
    return _Run(run, None, None)


@lru_cache(maxsize=1)
def _custom_run():
    """`arri --demo` with a custom weights file and no model. PDF: y."""
    tmp = tempfile.TemporaryDirectory()
    weights = _write(Path(tmp.name), _custom_data())
    run = sb.run_demo(js.SUBS_ALL + "y\nN\n", llm_config=js.NO_MODEL_CONFIG, extra_env={_ENV: str(weights)})
    return _Run(run, weights, tmp)


def _ok(item):
    assert item.run.returncode == 0, item.run.detail()
    assert not js.bad_network_events(item.run.events), js.bad_network_events(item.run.events)[:5]
    return item.run


def _check_scoring(scoring, custom: bool) -> None:
    assert isinstance(scoring, dict), f"metadata.scoring: {scoring!r}"
    assert set(scoring) == {"weights_basis", "custom_weights", "ordering_sources", "notes"}, sorted(scoring)
    assert scoring["weights_basis"] == "tool_judgment"
    assert scoring["custom_weights"] is custom

    sources = scoring["ordering_sources"]
    assert isinstance(sources, list) and sources
    for item in sources:
        assert isinstance(item, dict) and set(item) == {"claim", "url"}, item
        assert isinstance(item["claim"], str) and item["claim"].strip(), item
        assert isinstance(item["url"], str) and item["url"].startswith("https://"), item
    urls = [item["url"] for item in sources]
    for url in _URLS:
        assert url in urls, f"ordering_sources does not have {url}"

    notes = scoring["notes"]
    assert isinstance(notes, list) and all(isinstance(n, str) and n.strip() for n in notes), notes
    low = [n.lower() for n in notes]
    judgment = re.compile(r"judge?ment")
    assert any("principal" in n and "modifier" in n and judgment.search(n) for n in low), (
        f"no note says that the principal-type modifiers are ARRI's own judgment: {notes}"
    )
    assert any("cumulative" in n and judgment.search(n) for n in low), (
        f"no note says that the cumulative score is ARRI's own judgment: {notes}"
    )


def test_w2_cli_report_has_the_scoring_block() -> None:
    report = _ok(_default_run()).report()
    _check_scoring(report["metadata"].get("scoring"), custom=False)


def test_w2_every_other_report_key_stays() -> None:
    report = _ok(_default_run()).report()
    assert set(report) == _TOP_KEYS, sorted(report)
    assert set(report["metadata"]) == _META_KEYS | {"scoring"}, sorted(report["metadata"])
    for p in report["principals"]:
        assert set(p) == _PRINCIPAL_KEYS, sorted(p)
        for a in p["assignments"]:
            assert set(a) == _ASSIGNMENT_KEYS, sorted(a)
    for r in report["role_classifications"]:
        assert set(r) == _ROLE_KEYS, sorted(r)


def test_w2_custom_weights_report() -> None:
    item = _custom_run()
    run = _ok(item)
    report = run.report()
    _check_scoring(report["metadata"].get("scoring"), custom=True)
    assert set(report["metadata"]) == _META_KEYS | {"scoring"}, sorted(report["metadata"])

    # The path of the custom file is never written.
    text = run.reports[-1].read_text(encoding="utf-8")
    for part in (str(item.weights), _FILE_NAME, _FOLDER_NAME):
        assert part not in text, f"the report has the text {part!r} of the custom file path"

    # The custom weights are in use: Owner at a subscription is 60 + 30 + 0.
    owner = [p for p in report["principals"] if p["name"] == "demo-owner"][0]
    scores = {a["role"]: a["score"] for a in owner["assignments"]}
    assert scores["Owner"] == 90, scores


def test_w2_default_and_custom_reports_have_the_same_sources_and_notes() -> None:
    default = _ok(_default_run()).report()["metadata"]["scoring"]
    custom = _ok(_custom_run()).report()["metadata"]["scoring"]
    assert default["ordering_sources"] == custom["ordering_sources"]


def test_w2_mcp_report_has_the_scoring_block(env) -> None:
    data = mt.call_ok("azure_rbac_analyze", {"top_n": 3})
    report = json.loads((env.reports / f"{data['report_id']}.json").read_text(encoding="utf-8"))
    _check_scoring(report["metadata"].get("scoring"), custom=False)
    assert set(report["metadata"]) == _META_KEYS | {"scoring"}


def test_w2_mcp_report_with_custom_weights(env) -> None:
    path = _use(env, _custom_data())
    data = mt.call_ok("azure_rbac_analyze", {"top_n": 3})
    report_file = env.reports / f"{data['report_id']}.json"
    report = json.loads(report_file.read_text(encoding="utf-8"))
    _check_scoring(report["metadata"].get("scoring"), custom=True)
    text = report_file.read_text(encoding="utf-8") + json.dumps(data)
    for part in (str(path), _FILE_NAME, _FOLDER_NAME):
        assert part not in text, f"the report or the tool result has the text {part!r} of the custom file path"


# ---------------------------------------------------------------------------
# W3: the label in the output
# ---------------------------------------------------------------------------


def _label_line(stdout: str) -> tuple[str, int]:
    lines = [line for line in stdout.splitlines() if _TOOL in line]
    assert len(lines) == 1, f"expected one line with {_TOOL!r}, found {lines}"
    return lines[0], stdout.find(_TOOL)


def test_w3_cli_line_before_the_no_model_line() -> None:
    run = _ok(_default_run())
    line, at = _label_line(run.stdout)
    assert _CUSTOM not in run.stdout, "the output says 'custom weights' with the packaged weights"
    ai_at = run.stdout.find("No AI model is configured")
    assert ai_at >= 0, run.detail()
    assert at < ai_at, "the label line is not before the AI step\n" + run.detail()


def test_w3_cli_line_before_the_ai_selection() -> None:
    # A base_url is configured, so the CLI shows the selection. S skips it.
    run = sb.run_demo(
        js.SUBS_ALL + "S\nN\nN\n", llm_config={"base_url": "http://127.0.0.1:9/v1", "model": js.FAKE_MODEL_NAME}
    )
    assert run.returncode == 0, run.detail()
    line, at = _label_line(run.stdout)
    assert _CUSTOM not in run.stdout
    ai_at = run.stdout.find("AI ENRICHMENT SELECTION")
    assert ai_at >= 0, run.detail()
    assert at < ai_at, "the label line is not before the AI step\n" + run.detail()


def test_w3_cli_line_names_custom_weights() -> None:
    item = _custom_run()
    run = _ok(item)
    line, at = _label_line(run.stdout)
    assert _CUSTOM in line, f"the label line does not say {_CUSTOM!r}: {line}"
    assert at < run.stdout.find("No AI model is configured")
    for part in (_FILE_NAME, _FOLDER_NAME):
        assert part not in run.stdout, f"the output shows the custom file path ({part})"


def _pdf_words(data: bytes) -> str:
    """Give the PDF text with no white space."""
    return re.sub(r"\s+", "", js.pdf_joined_text(data))


def _pdf_of(run) -> bytes:
    files = sorted(run.reports_dir.glob("*.pdf"))
    assert len(files) == 1, f"PDF files: {files}\n" + run.detail()
    data = files[0].read_bytes()
    assert data.startswith(b"%PDF")
    assert "AzureRBACRiskReport" in _pdf_words(data), "the judge cannot read the text of the PDF"
    return data


def test_w3_cli_pdf_has_the_scoring_note() -> None:
    words = _pdf_words(_pdf_of(_ok(_default_run())))
    assert _TOOL.replace(" ", "") in words, "the PDF has no note with 'tool judgment'"
    assert _CUSTOM.replace(" ", "") not in words, "the PDF says 'custom weights' with the packaged weights"


def test_w3_cli_pdf_names_custom_weights() -> None:
    words = _pdf_words(_pdf_of(_ok(_custom_run())))
    assert _TOOL.replace(" ", "") in words
    assert _CUSTOM.replace(" ", "") in words, "the PDF does not say 'custom weights'"
    assert _FILE_NAME not in words and _FOLDER_NAME not in words, "the PDF shows the custom file path"


def _scoring_block(custom: bool) -> dict:
    return {
        "weights_basis": "tool_judgment",
        "custom_weights": custom,
        "ordering_sources": [{"claim": f"Judge claim {i}.", "url": url} for i, url in enumerate(_URLS, 1)],
        "notes": [
            "The principal-type modifiers are the own judgment of ARRI.",
            "The cumulative score (a sum per principal) is the own judgment of ARRI.",
        ],
    }


@pytest.mark.parametrize("custom", [True, False])
def test_w3_pdf_note_comes_from_the_report_json_only(env, custom) -> None:
    from arri.pdf_report import generate_pdf_report

    path = sb.place_demo_report(env.reports)
    report = json.loads(path.read_text(encoding="utf-8"))
    report["metadata"]["scoring"] = _scoring_block(custom)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    # The environment says the opposite of the report. The PDF must follow
    # the report.
    if not custom:
        _use(env, _custom_data())

    out = Path(generate_pdf_report(str(path)))
    pdf = out if out.is_absolute() else Path.cwd() / out
    words = _pdf_words(pdf.read_bytes())
    assert "AzureRBACRiskReport" in words, "the judge cannot read the text of the PDF"
    assert _TOOL.replace(" ", "") in words, "the PDF has no note with 'tool judgment'"
    if custom:
        assert _CUSTOM.replace(" ", "") in words, "the PDF does not say 'custom weights'"
    else:
        assert _CUSTOM.replace(" ", "") not in words, "the PDF took 'custom weights' from the environment"


def test_w3_mcp_results_and_taxonomy_do_not_change(env) -> None:
    _use(env, _custom_data())
    data = mt.call_ok("azure_rbac_analyze", {"top_n": 3})
    assert set(data) == {
        "summary", "subscriptions", "subscription_risk_ranking", "role_classifications", "principals",
        "report_id", "report_path",
    }, sorted(data)
    assert set(data["summary"]) == {
        "subscriptions_analyzed", "total_assignments", "unique_roles_assigned", "principals_found", "ai_enrichment",
    }, sorted(data["summary"])

    async def go(c):
        return json.loads((await c.read_resource("azure-rbac://taxonomy"))[0].text)

    taxonomy = mt._mcp(go)
    assert set(taxonomy) == {"ordering", "weights_basis", "classifications"}, sorted(taxonomy)
    assert taxonomy["weights_basis"] == "tool_judgment"
    weights = {c["name"]: c["risk_weight"] for c in taxonomy["classifications"]}
    assert weights["privilege_escalation"] == 60, "the taxonomy resource does not show the custom weight"


# ===========================================================================
# Rulings M6 and N4
# ===========================================================================


def test_m6_exposure_management_claim_text() -> None:
    sources = sb.demo_report()["metadata"]["scoring"]["ordering_sources"]
    claims = [item["claim"] for item in sources if "security-exposure-management" in item["url"]]
    assert len(claims) == 1, f"expected one Security Exposure Management source: {sources}"
    assert "at subscription scope, containing a critical resource" in claims[0], claims[0]


def _raw_file(folder: Path, section: str, key: str, literal: str) -> Path:
    """
    Write a custom file with one value as a JSON literal, for example NaN or
    1e400. json.dumps cannot write each of these literals.
    """
    marker = "JUDGE_LITERAL_MARKER"
    data = _custom_data()
    data[section][key] = marker
    text = json.dumps(data, indent=2).replace(f'"{marker}"', literal)
    assert literal in text
    return _write(folder, text)


# (case, section, key, JSON literal)
_BAD_NUMBERS = [
    ("nan", "role_weights", "data_read", "NaN"),
    ("infinity", "scope_weights", "resource", "Infinity"),
    ("minus_infinity", "principal_modifiers", "Group", "-Infinity"),
    ("float_too_large", "role_weights", "read_only", "1e400"),
    ("float_too_small", "principal_modifiers", "User", "-1e400"),
    ("integer_of_400_digits", "severity_thresholds", "critical", "9" * 400),
    ("role_weight_below_0", "role_weights", "privilege_escalation", "-1"),
    ("role_weight_small_below_0", "role_weights", "read_only", "-0.5"),
    ("role_weight_above_the_maximum", "role_weights", "data_write", "1000001"),
    ("scope_weight_below_0", "scope_weights", "subscription", "-5"),
    ("scope_weight_above_the_maximum", "scope_weights", "resource_group", "1000000.5"),
    ("modifier_below_the_minimum", "principal_modifiers", "ServicePrincipal", "-1000001"),
    ("modifier_above_the_maximum", "principal_modifiers", "ManagedIdentity", "1000001"),
    ("threshold_below_0", "severity_thresholds", "medium", "-1"),
    ("threshold_above_the_maximum", "severity_thresholds", "critical", "2000000"),
    ("cumulative_threshold_below_0", "cumulative_severity_thresholds", "medium", "-1"),
    ("cumulative_threshold_above_the_maximum", "cumulative_severity_thresholds", "critical", "1000001"),
]


@pytest.mark.parametrize("case, section, key, literal", _BAD_NUMBERS, ids=[c[0] for c in _BAD_NUMBERS])
def test_n4_value_out_of_range_is_value_error_with_names(env, case, section, key, literal) -> None:
    path = _raw_file(env.tmp, section, key, literal)
    env.mp.setenv(_ENV, str(path))
    with pytest.raises(ValueError) as err:
        _loader().load_risk_config()
    _assert_names(str(err.value), path, section, key)


def test_n4_number_that_python_cannot_read_is_value_error(env) -> None:
    # Python refuses to read an integer of more than 4300 digits.
    path = _raw_file(env.tmp, "role_weights", "data_read", "7" * 5000)
    env.mp.setenv(_ENV, str(path))
    with pytest.raises(ValueError) as err:
        _loader().load_risk_config()
    _assert_names(str(err.value), path, None, None)


# (case, section, critical, high, medium)
_BAD_ORDERS = [
    ("critical_equal_to_high", "severity_thresholds", 60, 60, 40),
    ("high_equal_to_medium", "severity_thresholds", 75, 40, 40),
    ("high_above_critical", "severity_thresholds", 60, 75, 40),
    ("medium_above_high", "severity_thresholds", 75, 40, 60),
    ("all_equal", "severity_thresholds", 0, 0, 0),
    ("cumulative_critical_equal_to_high", "cumulative_severity_thresholds", 120, 120, 80),
    ("cumulative_medium_above_high", "cumulative_severity_thresholds", 150, 80, 120),
    ("cumulative_reversed", "cumulative_severity_thresholds", 80, 120, 150),
]


@pytest.mark.parametrize("case, section, critical, high, medium", _BAD_ORDERS, ids=[c[0] for c in _BAD_ORDERS])
def test_n4_threshold_order_is_value_error(env, case, section, critical, high, medium) -> None:
    data = _custom_data()
    data[section].update(critical=critical, high=high, medium=medium)
    path = _use(env, data)
    with pytest.raises(ValueError) as err:
        _loader().load_risk_config()
    _assert_names(str(err.value), path, section, None)


def test_n4_values_at_the_limits_are_permitted(env) -> None:
    data = _custom_data()
    data["role_weights"]["read_only"] = 0
    data["role_weights"]["privilege_escalation"] = 1000000
    data["scope_weights"]["resource"] = 0
    data["scope_weights"]["subscription"] = 1000000
    data["principal_modifiers"]["User"] = -1000000
    data["principal_modifiers"]["ServicePrincipal"] = 1000000
    data["principal_modifiers"]["Group"] = -2.5
    data["severity_thresholds"].update(critical=1000000, high=1, medium=0)
    data["cumulative_severity_thresholds"].update(critical=1000000, high=999999.5, medium=0)
    _use(env, data)
    cfg = _loader().load_risk_config()
    assert cfg.custom_weights is True
    assert cfg.role_weights["read_only"] == 0 and cfg.role_weights["privilege_escalation"] == 1000000
    assert cfg.scope_weights["resource"] == 0 and cfg.scope_weights["subscription"] == 1000000
    assert cfg.principal_modifiers["User"] == -1000000
    assert cfg.principal_modifiers["ServicePrincipal"] == 1000000
    assert cfg.principal_modifiers["Group"] == pytest.approx(-2.5)
    assert cfg.severity_thresholds["medium"] == 0
    assert cfg.cumulative_severity_thresholds["high"] == pytest.approx(999999.5)


@pytest.mark.parametrize("literal", ["1e400", "NaN", "9" * 400, "7" * 5000], ids=["1e400", "nan", "400_digits", "5000_digits"])
def test_n4_cli_number_too_large_exits_1_with_one_message(literal) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = _raw_file(Path(tmp), "role_weights", "data_read", literal)
        run = _cli(str(path))
        text = _assert_cli_error(run)
        assert path.name in text, text[-2000:]


@pytest.mark.parametrize("literal", ["1e400", "9" * 400])
def test_n4_mcp_tool_error_for_a_number_too_large(env, literal) -> None:
    path = _raw_file(env.tmp, "scope_weights", "subscription", literal)
    env.mp.setenv(_ENV, str(path))
    text = mt.call_error("azure_rbac_analyze", {})
    assert path.name in text, text
    assert "Traceback" not in text
