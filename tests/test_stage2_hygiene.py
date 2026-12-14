"""
Stage 2 judge tests for contract S8 (fixture hygiene) and for the IDs in the
demo fixture files (contract S2).

These tests read files. They do not call Azure and do not use the network.

Start the tests from the root of the repository:

    .venv/bin/python -m tests.test_stage2_hygiene

pytest also finds these tests.

The rule (S8): a file under src/arri/demo/ must not contain a GUID that is
not a placeholder of the S2 form and not a built-in role definition ID from
data/azure_builtin_roles.json. It must not contain /subscriptions/ followed by
a GUID that is not a placeholder.

The self-test makes a temporary folder and writes a random GUID into it at run
time. Thus no real-looking GUID is in a committed file.

How the judge reads the contract:
- The built-in role list is src/arri/data/azure_builtin_roles.json. If that
  file is absent, the test uses data/azure_builtin_roles.json at the
  repository root.
- S2 "Role definition IDs are the real built-in IDs": the demo files must
  contain the built-in ID of each role that S2 names (Owner, Contributor, Key
  Vault Secrets User, Storage Blob Data Contributor, Reader). Each GUID after
  "roleDefinitions/" must be a built-in role ID.
- S8 says that tests/test_fixture_hygiene.py "also scans src/arri/demo/". The
  judge cannot run the builder's test against a planted file without writing a
  GUID into the package. Thus this file checks that the builder's test names
  the demo folder, and runs the judge's own copy of the rule.
"""

from __future__ import annotations

import json
import re
import tempfile
import uuid
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_DEMO = _ROOT / "src" / "arri" / "demo"

_GUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_PLACEHOLDER = re.compile(r"^00000000-0000-0000-0000-0000000000[0-9a-fA-F]{2}$")
_SUB_PATH = re.compile(r"/subscriptions/(" + _GUID.pattern + ")", re.IGNORECASE)
_ROLE_DEF = re.compile(r"roleDefinitions/(" + _GUID.pattern + ")", re.IGNORECASE)

_S2_ROLES = [
    "Owner",
    "Contributor",
    "Key Vault Secrets User",
    "Storage Blob Data Contributor",
    "Reader",
]


def _builtin_file() -> Path:
    for path in (
        _ROOT / "src" / "arri" / "data" / "azure_builtin_roles.json",
        _ROOT / "data" / "azure_builtin_roles.json",
    ):
        if path.is_file():
            return path
    raise AssertionError("azure_builtin_roles.json is missing")


@lru_cache(maxsize=1)
def _builtin_roles() -> dict[str, str]:
    """Return role name -> lower-case role definition GUID."""
    data = json.loads(_builtin_file().read_text(encoding="utf-8"))
    return {r["roleName"]: r["name"].lower() for r in data if r.get("roleName") and r.get("name")}


def _builtin_ids() -> set[str]:
    return set(_builtin_roles().values())


def _files(folder: Path) -> list[Path]:
    return [
        p for p in sorted(folder.rglob("*"))
        if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
    ]


def hygiene_violations(folder: Path, builtin_ids: set[str]) -> list[str]:
    """Return one line for each forbidden GUID in the files of folder."""
    bad: list[str] = []
    for path in _files(folder):
        text = path.read_text(encoding="utf-8", errors="ignore")
        for guid in _GUID.findall(text):
            if _PLACEHOLDER.match(guid) or guid.lower() in builtin_ids:
                continue
            bad.append(f"{path.name}: GUID {guid[:8]}...")
        for guid in _SUB_PATH.findall(text):
            if not _PLACEHOLDER.match(guid):
                bad.append(f"{path.name}: /subscriptions/{guid[:8]}...")
    return bad


def _random_guid() -> str:
    # Make a GUID that is not a placeholder. Do this at run time only.
    while True:
        guid = str(uuid.uuid4())
        if not _PLACEHOLDER.match(guid):
            return guid


# ---------------------------------------------------------------------------
# Self-test of the rule
# ---------------------------------------------------------------------------


def test_rule_catches_planted_guid() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "planted.json").write_text(
            json.dumps({"principal_id": _random_guid()}), encoding="utf-8"
        )
        assert hygiene_violations(folder, _builtin_ids()), "the rule missed a planted GUID"


def test_rule_catches_planted_subscription_path() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "planted.py").write_text(
            f'SCOPE = "/subscriptions/{_random_guid().upper()}/resourceGroups/rg"\n',
            encoding="utf-8",
        )
        bad = hygiene_violations(folder, _builtin_ids())
        assert any("/subscriptions/" in b for b in bad), f"the rule missed a subscription path: {bad}"


def test_rule_allows_placeholders_and_builtin_ids() -> None:
    owner = _builtin_roles()["Owner"]
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        sub = "00000000-0000-0000-0000-0000000000a1"
        (folder / "ok.json").write_text(
            json.dumps(
                {
                    "subscription": sub,
                    "tenant": "00000000-0000-0000-0000-0000000000FF",
                    "role": f"/subscriptions/{sub}/providers/Microsoft.Authorization"
                    f"/roleDefinitions/{owner.upper()}",
                }
            ),
            encoding="utf-8",
        )
        bad = hygiene_violations(folder, _builtin_ids())
        assert not bad, f"the rule rejected allowed IDs: {bad}"


def test_rule_rejects_wrong_placeholder_form() -> None:
    # Only the last two hex digits may change. These look close but are not
    # of the S2 form.
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "near.json").write_text(
            json.dumps(
                [
                    "00000000-0000-0000-0000-000000000123",
                    "10000000-0000-0000-0000-000000000001",
                ]
            ),
            encoding="utf-8",
        )
        bad = hygiene_violations(folder, _builtin_ids())
        assert len(bad) == 2, f"the rule accepted a wrong placeholder form: {bad}"


# ---------------------------------------------------------------------------
# The rule on the committed demo fixtures
# ---------------------------------------------------------------------------


def test_demo_fixtures_exist() -> None:
    assert _DEMO.is_dir(), "src/arri/demo/ is missing"
    assert _files(_DEMO), "src/arri/demo/ has no files"


def test_demo_fixtures_pass_hygiene() -> None:
    bad = hygiene_violations(_DEMO, _builtin_ids())
    assert not bad, f"src/arri/demo/ has forbidden IDs: {bad[:10]}"


def test_demo_role_definition_ids_are_builtin() -> None:
    ids = _builtin_ids()
    text = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in _files(_DEMO))
    bad = sorted({g for g in _ROLE_DEF.findall(text) if g.lower() not in ids})
    assert not bad, f"roleDefinitions IDs that are not built-in: {[g[:8] for g in bad]}"
    lower = text.lower()
    roles = _builtin_roles()
    missing = [name for name in _S2_ROLES if roles[name] not in lower]
    assert not missing, f"the demo files do not contain the built-in ID of: {missing}"


def test_stage1_hygiene_test_scans_demo() -> None:
    source = (_ROOT / "tests" / "test_fixture_hygiene.py").read_text(encoding="utf-8")
    assert re.search(r"""["']demo["']|arri/demo|/\s*["']demo["']""", source), (
        "tests/test_fixture_hygiene.py does not scan src/arri/demo/"
    )
    assert "azure_builtin_roles" in source, (
        "tests/test_fixture_hygiene.py does not allow built-in role IDs from azure_builtin_roles.json"
    )


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 hygiene assertions passed")
