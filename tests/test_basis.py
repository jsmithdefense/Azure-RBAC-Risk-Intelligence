"""
This test examines explain_role_basis and the credential citations
(contract rules 9 and 10). It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_basis

Learn pages behind the expected values:
- Owner, User Access Administrator: "Privileged administrator role definition",
  https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition
- Storage Account Key Operator Service Role (listkeys/action):
  https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/storage
"""

from __future__ import annotations

import json
from pathlib import Path

from arri.role_taxonomy_generator import (
    CREDENTIAL_OPERATIONS,
    classify_role_definition,
    explain_role_basis,
)

_FIXTURE = Path(__file__).parent / "fixtures" / "learn_builtin_roles.json"
ROLES = {r["roleName"]: r for r in json.loads(_FIXTURE.read_text(encoding="utf-8"))}
_LEARN = "https://learn.microsoft.com/"
_BASES = {"microsoft_rule", "microsoft_documented", "tool_judgment"}


def test_shape_for_every_fixture_role() -> None:
    for name, role in ROLES.items():
        out = explain_role_basis(role)
        for key in ("bucket", "trigger", "basis", "source"):
            assert key in out, f"{name}: missing key {key}"
        assert out["basis"] in _BASES, f"{name}: bad basis {out['basis']!r}"
        assert isinstance(out["trigger"], str), f"{name}: trigger must be a string"
        assert out["bucket"] == classify_role_definition(role), (
            f"{name}: bucket {out['bucket']} differs from classify_role_definition"
        )
        if out["basis"] == "tool_judgment":
            assert out["source"] is None, f"{name}: tool_judgment must have source None"
        else:
            assert isinstance(out["source"], str) and out["source"].startswith(_LEARN), (
                f"{name}: {out['basis']} needs a learn.microsoft.com source, got {out['source']!r}"
            )


def test_owner_and_uaa_are_microsoft_rule() -> None:
    for name in ("Owner", "User Access Administrator"):
        out = explain_role_basis(ROLES[name])
        assert out["bucket"] == "privilege_escalation", f"{name}: {out['bucket']}"
        assert out["basis"] == "microsoft_rule", f"{name}: {out['basis']}"
        assert out["source"].startswith(_LEARN), f"{name}: {out['source']}"


def test_reader_is_microsoft_rule() -> None:
    out = explain_role_basis(ROLES["Reader"])
    assert out["bucket"] == "read_only"
    assert out["basis"] == "microsoft_rule", f"got {out['basis']}"
    assert out["source"].startswith(_LEARN)


def test_monitoring_reader_is_tool_judgment() -> None:
    # It holds Microsoft.Support/*. The housekeeping list is a tool decision.
    out = explain_role_basis(ROLES["Monitoring Reader"])
    assert out["bucket"] == "read_only"
    assert out["basis"] == "tool_judgment", f"got {out['basis']}"
    assert out["source"] is None


def test_key_operator_is_microsoft_documented() -> None:
    out = explain_role_basis(ROLES["Storage Account Key Operator Service Role"])
    assert out["basis"] == "microsoft_documented", f"got {out['basis']}"
    assert out["source"].startswith(_LEARN), f"got {out['source']!r}"
    assert "listkeys" in out["trigger"].lower() or "regeneratekey" in out["trigger"].lower(), (
        f"trigger should be the credential action, got {out['trigger']!r}"
    )


def test_empty_custom_role_is_unknown_tool_judgment() -> None:
    for role in ({"roleName": "Custom", "permissions": []},
                 {"roleName": "Custom", "permissions": [{"actions": [], "notActions": [],
                                                         "dataActions": [], "notDataActions": []}]}):
        out = explain_role_basis(role)
        assert out["bucket"] == "custom_or_unknown", f"got {out['bucket']}"
        assert out["basis"] == "tool_judgment"
        assert out["source"] is None


_KV_SOURCE = "https://learn.microsoft.com/azure/role-based-access-control/permissions/security#microsoftkeyvault"


def test_key_vault_secrets_user_is_credential_access() -> None:
    # Rules 14 and 15. Learn: getSecret/action "Gets the value of a secret."
    out = explain_role_basis(ROLES["Key Vault Secrets User"])
    assert out["bucket"] == "credential_access", f"got {out['bucket']}"
    assert out["basis"] == "microsoft_documented", f"got {out['basis']}"
    assert "getsecret" in out["trigger"].lower(), f"got {out['trigger']!r}"
    assert out["source"] == _KV_SOURCE, f"got {out['source']!r}"


def test_credential_roles_from_learn() -> None:
    # Learn pages: built-in-roles/security and built-in-roles/containers.
    for name in (
        "Key Vault Secrets User",
        "Key Vault Certificate User",
        "Storage Account Key Operator Service Role",
        "Azure Kubernetes Service Cluster Admin Role",
    ):
        out = explain_role_basis(ROLES[name])
        assert out["bucket"] == "credential_access", f"{name}: got {out['bucket']}"
        assert out["basis"] == "microsoft_documented", f"{name}: got {out['basis']}"
        assert out["source"].startswith(_LEARN), f"{name}: got {out['source']!r}"


def test_key_vault_reader_is_not_documented() -> None:
    # Key Vault Reader reads metadata only. That is not a credential read.
    out = explain_role_basis(ROLES["Key Vault Reader"])
    assert out["basis"] != "microsoft_documented", f"got {out['basis']}"
    assert out["bucket"] == "data_read", f"got {out['bucket']}"


def test_credential_operations_are_full_and_cited() -> None:
    assert CREDENTIAL_OPERATIONS, "the credential list must not be empty"
    for op, url in CREDENTIAL_OPERATIONS.items():
        assert op == op.lower(), f"{op}: key must be lower case"
        assert op.count("/") >= 2, f"{op}: key must be a full operation string"
        assert isinstance(url, str) and url.startswith("https://learn.microsoft.com/"), (
            f"{op}: citation must start with https://learn.microsoft.com/, got {url!r}"
        )
    for op in ("microsoft.storage/storageaccounts/listkeys/action",
               "microsoft.keyvault/vaults/secrets/getsecret/action"):
        assert op in CREDENTIAL_OPERATIONS, f"{op} must be listed"


if __name__ == "__main__":
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
    print("ok - basis assertions passed")
