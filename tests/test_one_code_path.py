"""
This test examines resolve_role_classification (contract rule 11) and the
places that must call it. It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_one_code_path
"""

from __future__ import annotations

import json
from pathlib import Path

from arri.role_taxonomy_generator import resolve_role_classification

_ROOT = Path(__file__).resolve().parent.parent
_FIXTURE = Path(__file__).parent / "fixtures" / "learn_builtin_roles.json"
ROLES = {r["roleName"]: r for r in json.loads(_FIXTURE.read_text(encoding="utf-8"))}


def test_definition_beats_analyst_taxonomy() -> None:
    out = resolve_role_classification(ROLES["Owner"], "Owner", {"Owner": "read_only"})
    assert out["bucket"] == "privilege_escalation", f"got {out['bucket']}"
    assert out["classification_source"] == "inferred_from_permissions"
    assert out["basis"] == "microsoft_rule"
    assert out["source"].startswith("https://learn.microsoft.com/")


def test_taxonomy_file_used_when_no_definition() -> None:
    out = resolve_role_classification(None, "Some Role", {"Some Role": "data_read"})
    assert out["bucket"] == "data_read", f"got {out['bucket']}"
    assert out["classification_source"] == "taxonomy_file"
    assert out["basis"] == "tool_judgment"
    assert out["source"] is None


def test_unknown_when_neither() -> None:
    out = resolve_role_classification(None, "Ghost Role", {"Other": "data_read"})
    assert out["bucket"] == "custom_or_unknown", f"got {out['bucket']}"
    assert out["classification_source"] == "unknown"
    assert out["basis"] == "tool_judgment"
    assert out["source"] is None


def test_output_keeps_explain_keys() -> None:
    out = resolve_role_classification(ROLES["Reader"], "Reader", {})
    for key in ("bucket", "trigger", "basis", "source", "classification_source"):
        assert key in out, f"missing key {key}"


def test_main_and_analysis_api_call_it() -> None:
    for name in ("main.py", "analysis_api.py"):
        text = (_ROOT / "src" / "arri" / name).read_text(encoding="utf-8")
        assert "resolve_role_classification" in text, f"src/{name} must call resolve_role_classification"


def test_analysis_api_has_no_name_overrides() -> None:
    text = (_ROOT / "src" / "arri" / "analysis_api.py").read_text(encoding="utf-8")
    assert "ROLE_NAME_OVERRIDES" not in text, "src/analysis_api.py must not use ROLE_NAME_OVERRIDES"


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
    print("ok - one code path assertions passed")
