"""
This test examines the data files. It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_fixture_hygiene

A file in data/ or tests/fixtures/ must not contain a real subscription ID or
tenant ID. Plain action strings such as Microsoft.Resources/subscriptions/read
are allowed.

The demo fixtures in src/arri/demo/ have a stricter rule (stage 2, S8). Each
GUID in them must be one of these:
- a placeholder 00000000-0000-0000-0000-0000000000NN (NN: two hex digits);
- the ID of a built-in role in src/arri/data/azure_builtin_roles.json.
A GUID after /subscriptions/ must be a placeholder.
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_SUBSCRIPTION_PATH = re.compile(r"/subscriptions/" + _GUID)
_TENANT_FIELD = re.compile(r'"tenantId"\s*:\s*"' + _GUID + '"', re.IGNORECASE)
_ANY_GUID = re.compile(_GUID)
_SUBSCRIPTION_GUID = re.compile(r"/subscriptions/(" + _GUID + ")", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"^00000000-0000-0000-0000-0000000000[0-9a-fA-F]{2}$")
_DEMO = _ROOT / "src" / "arri" / "demo"
_BUILTIN_ROLES = _ROOT / "src" / "arri" / "data" / "azure_builtin_roles.json"


def _files() -> list[Path]:
    found: list[Path] = []
    for folder in (_ROOT / "src" / "arri" / "data", _ROOT / "tests" / "fixtures"):
        if folder.is_dir():
            found.extend(p for p in folder.rglob("*") if p.is_file())
    return found


def test_no_subscription_guid_paths() -> None:
    bad = []
    for path in _files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        hits = _SUBSCRIPTION_PATH.findall(text)
        if hits:
            bad.append(f"{path.relative_to(_ROOT)} ({len(hits)} hits)")
    assert not bad, f"files contain /subscriptions/<GUID>: {bad}"


def test_no_tenant_guid_fields() -> None:
    bad = []
    for path in _files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        hits = _TENANT_FIELD.findall(text)
        if hits:
            bad.append(f"{path.relative_to(_ROOT)} ({len(hits)} hits)")
    assert not bad, f"files contain a GUID tenantId field: {bad}"


def _builtin_role_ids() -> set[str]:
    roles = json.loads(_BUILTIN_ROLES.read_text(encoding="utf-8"))
    return {r["name"].lower() for r in roles if r.get("name")}


def _demo_files() -> list[Path]:
    return [
        p for p in sorted(_DEMO.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    ]


def _demo_violations(name: str, text: str, builtin_ids: set[str]) -> list[str]:
    """Return one line for each GUID that the demo rule does not allow."""
    bad = []
    for guid in _ANY_GUID.findall(text):
        if not _PLACEHOLDER.match(guid) and guid.lower() not in builtin_ids:
            bad.append(f"{name}: GUID {guid[:8]}...")
    for guid in _SUBSCRIPTION_GUID.findall(text):
        if not _PLACEHOLDER.match(guid):
            bad.append(f"{name}: /subscriptions/{guid[:8]}...")
    return bad


def test_demo_rule_catches_planted_ids() -> None:
    # Make the GUID at run time. Thus no real-looking GUID is in this file.
    planted = str(uuid.uuid4())
    ids = _builtin_role_ids()
    assert _demo_violations("x", f'{{"id": "{planted}"}}', ids), "the rule missed a GUID"
    path_hits = _demo_violations("x", f"/subscriptions/{planted.upper()}/x", ids)
    assert any("/subscriptions/" in b for b in path_hits), "the rule missed a subscription path"
    near = "00000000-0000-0000-0000-000000000123"
    assert _demo_violations("x", near, ids), "the rule accepted a wrong placeholder form"
    owner = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
    ok = f"/subscriptions/00000000-0000-0000-0000-0000000000a1/roleDefinitions/{owner}"
    assert not _demo_violations("x", ok, ids), "the rule rejected allowed IDs"


def test_demo_fixtures_use_only_placeholders_and_builtin_role_ids() -> None:
    files = _demo_files()
    assert files, f"no demo fixtures in {_DEMO.relative_to(_ROOT)}"
    ids = _builtin_role_ids()
    bad = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        bad.extend(_demo_violations(str(path.relative_to(_ROOT)), text, ids))
    assert not bad, f"demo fixtures contain forbidden IDs: {bad[:10]}"


if __name__ == "__main__":
    test_no_subscription_guid_paths()
    test_no_tenant_guid_fields()
    test_demo_rule_catches_planted_ids()
    test_demo_fixtures_use_only_placeholders_and_builtin_role_ids()
    print("ok - fixture hygiene assertions passed")
