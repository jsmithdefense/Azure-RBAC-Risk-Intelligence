"""
This test examines the basis and source fields in the outputs (contract
rule 13). It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_output_basis

explain_role needs Azure clients. So this test checks its source text only.
"""

from __future__ import annotations

import ast
from pathlib import Path

from arri.analysis_api import _assignment_to_dict
from arri.config_loader import load_risk_config
from arri.mcp_server import capability_taxonomy
from arri.models import RoleAssignmentRecord
from arri.risk_model import score_records

_ROOT = Path(__file__).resolve().parent.parent
_BASES = {"microsoft_rule", "microsoft_documented", "tool_judgment"}


def _scored(role_name: str):
    record = RoleAssignmentRecord(
        subscription_id="sub123",
        scope="/subscriptions/sub123",
        scope_type="subscription",
        principal_id="p1",
        principal_type="User",
        role_definition_id="/subscriptions/sub123/providers/Microsoft.Authorization/roleDefinitions/x",
        role_name=role_name,
    )
    return score_records([record], load_risk_config())[0]


def test_assignment_dict_carries_basis_and_source() -> None:
    out = _assignment_to_dict(_scored("Owner"))
    assert "basis" in out and "source" in out, f"keys: {sorted(out)}"
    assert out["basis"] in _BASES, f"got {out['basis']!r}"
    if out["basis"] == "tool_judgment":
        assert out["source"] is None
    else:
        assert out["source"].startswith("https://learn.microsoft.com/")


def test_explain_role_returns_basis_and_source() -> None:
    # Source-text check: explain_role needs Azure clients.
    text = (_ROOT / "src" / "arri" / "analysis_api.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "explain_role")
    body = ast.get_source_segment(text, fn)
    assert "resolve_role_classification" in body, "explain_role must call resolve_role_classification"
    assert '"basis"' in body or "**" in body, "explain_role output must carry basis"
    assert '"source"' in body or "**" in body, "explain_role output must carry source"


def test_taxonomy_resource_states_weights_basis() -> None:
    # v0.3.0 (CR-17 M2) removes the weights and their basis from the resource.
    import json

    out = capability_taxonomy()
    assert "weights_basis" not in out, f"got {out.get('weights_basis')!r}"
    assert "security_visibility" not in json.dumps(out)


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
    print("ok - output basis assertions passed")
