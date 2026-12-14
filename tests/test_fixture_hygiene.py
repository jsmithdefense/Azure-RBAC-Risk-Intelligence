"""
This test examines the data files. It does not call Azure.

Start the test from the root of the repository:

    python -m tests.test_fixture_hygiene

A file in data/ or tests/fixtures/ must not contain a real subscription ID or
tenant ID. Plain action strings such as Microsoft.Resources/subscriptions/read
are allowed.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_GUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_SUBSCRIPTION_PATH = re.compile(r"/subscriptions/" + _GUID)
_TENANT_FIELD = re.compile(r'"tenantId"\s*:\s*"' + _GUID + '"', re.IGNORECASE)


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


if __name__ == "__main__":
    test_no_subscription_guid_paths()
    test_no_tenant_guid_fields()
    print("ok - fixture hygiene assertions passed")
