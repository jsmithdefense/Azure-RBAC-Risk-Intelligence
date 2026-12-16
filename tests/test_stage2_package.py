"""
Stage 2 judge tests for contract S1: the package and the commands.

These tests do not call Azure and do not use the network.

Start the tests from the root of the repository, after an editable install:

    .venv/bin/pip install -e .
    .venv/bin/python -m tests.test_stage2_package

pytest also finds these tests.

How the judge reads the contract (S1, S3):
- "Package data" means that the files live in the import package, under
  src/arri/. The contract says "config/llm.json in the package" (S3) and
  "src/arri/demo/" (S8). Thus this test expects src/arri/config/*.json,
  src/arri/data/azure_builtin_roles.json and src/arri/demo/.
- With a setuptools build backend, the package-data globs in pyproject.toml
  (or MANIFEST.in) must cover these files. Other backends (hatchling, flit,
  pdm) include all files in the package by default. If the build backend is
  importable here, the test also builds a wheel and reads its file list.
- "run_mcp_server.py still starts the server" means: the file runs from any
  directory and answers an MCP initialize request on stdio.
- "arri-mcp --help" must exit 0 (S7 runs it in CI). The test closes stdin, so
  a server that ignores --help and reads stdin also ends.
"""

from __future__ import annotations

import fnmatch
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import tomllib
import zipfile
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_PKG = _ROOT / "src" / "arri"
_BIN = Path(sys.executable).parent

_IMPORT_SRC = re.compile(r"^\s*(import\s+src\b|from\s+src(\.|\s+import\b))", re.MULTILINE)

# These files must be in the package. The paths are relative to src/arri/.
_REQUIRED_DATA = [
    "config/llm.json",
    # v0.3.0 (CR-17 X1) removes config/risk_weights.json.
    "config/role_taxonomy.json",
    "data/azure_builtin_roles.json",
]


def _pyproject() -> dict:
    path = _ROOT / "pyproject.toml"
    assert path.is_file(), "pyproject.toml is missing at the repository root"
    with path.open("rb") as handle:
        return tomllib.load(handle)


def _demo_files() -> list[str]:
    demo = _PKG / "demo"
    assert demo.is_dir(), "src/arri/demo/ is missing"
    out = []
    for path in sorted(demo.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        out.append(path.relative_to(_PKG).as_posix())
    return out


def _clean_env() -> dict:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("AZURE_", "LLM_", "ARRI_", "PYTHON"))
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["NO_COLOR"] = "1"
    # T1: the filter removes ARRI_STATE_DIR. Give the child a temporary
    # state folder, never the real ~/.arri.
    env["ARRI_STATE_DIR"] = _temp_state_dir()
    return env


def _temp_state_dir() -> str:
    value = os.environ.get("ARRI_STATE_DIR", "").strip()
    if value and not value.startswith("~"):
        return value
    return tempfile.mkdtemp(prefix="arri-judge-state-")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _req_name(line: str) -> str:
    return _norm(re.split(r"[\s<>=!~;\[@]", line.strip(), maxsplit=1)[0])


# ---------------------------------------------------------------------------
# Layout and imports
# ---------------------------------------------------------------------------


def test_package_is_src_arri() -> None:
    assert (_PKG / "__init__.py").is_file(), "src/arri/__init__.py is missing"
    for name in ("main.py", "mcp_server.py", "remediation_engine.py"):
        assert (_PKG / name).is_file(), f"src/arri/{name} is missing"
    left = sorted(p.name for p in (_ROOT / "src").glob("*.py"))
    assert not left, f"modules are still directly under src/: {left}"


def test_no_module_imports_src() -> None:
    assert _PKG.is_dir(), "src/arri/ is missing"
    bad = []
    for path in sorted(_PKG.rglob("*.py")):
        if _IMPORT_SRC.search(path.read_text(encoding="utf-8")):
            bad.append(str(path.relative_to(_ROOT)))
    assert not bad, f"these modules import src: {bad}"


def test_root_files_and_stage1_tests_do_not_import_src() -> None:
    files = [_ROOT / "run_mcp_server.py"]
    files += [
        p
        for p in sorted((_ROOT / "tests").glob("*.py"))
        if not p.name.startswith("test_stage2_")
    ]
    bad = [
        str(p.relative_to(_ROOT))
        for p in files
        if p.is_file() and _IMPORT_SRC.search(p.read_text(encoding="utf-8"))
    ]
    assert not bad, f"these files still import src: {bad}"


def test_import_arri_from_outside_repo() -> None:
    # Start Python in a temporary directory. Thus the repository root is not on
    # sys.path, and only the installed package can satisfy the import.
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import arri, arri.main, arri.mcp_server, arri.remediation_engine; "
                "print(arri.__file__)",
            ],
            cwd=tmp,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=120,
        )
    assert result.returncode == 0, f"import arri failed: {result.stderr[-2000:]}"
    location = Path(result.stdout.strip().splitlines()[-1]).resolve()
    assert location == (_PKG / "__init__.py").resolve(), (
        f"arri imports from {location}, not from src/arri (editable install expected)"
    )


# ---------------------------------------------------------------------------
# pyproject.toml
# ---------------------------------------------------------------------------


def test_pyproject_project_table() -> None:
    project = _pyproject().get("project", {})
    assert project.get("name") == "arri", f"project.name: {project.get('name')!r}"
    assert project.get("requires-python") == ">=3.11", (
        f"requires-python: {project.get('requires-python')!r}"
    )


def test_pyproject_console_scripts() -> None:
    scripts = _pyproject().get("project", {}).get("scripts", {})
    assert scripts.get("arri") == "arri.main:main", f"arri script: {scripts.get('arri')!r}"
    assert scripts.get("arri-mcp") == "arri.mcp_server:main", (
        f"arri-mcp script: {scripts.get('arri-mcp')!r}"
    )


def test_pyproject_dependencies_match_requirements() -> None:
    deps = _pyproject().get("project", {}).get("dependencies", [])
    have = {_req_name(d) for d in deps}
    want = set()
    for line in (_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line and not line.startswith("-"):
            want.add(_req_name(line))
    missing = sorted(want - have)
    assert not missing, f"requirements.txt names not in project.dependencies: {missing}"


def test_package_data_files_are_in_package() -> None:
    for rel in _REQUIRED_DATA:
        assert (_PKG / rel).is_file(), f"src/arri/{rel} is missing"
    files = _demo_files()
    assert files, "src/arri/demo/ has no fixture files"


def _patterns(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _covered(rel: str, patterns: list[str]) -> bool:
    candidates = [rel, f"arri/{rel}", f"src/arri/{rel}"]
    for pattern in patterns:
        pattern = pattern.replace("**/", "*").replace("/**", "/*")
        for cand in candidates:
            if fnmatch.fnmatch(cand, pattern):
                return True
    return False


def test_package_data_is_declared_for_setuptools() -> None:
    data = _pyproject()
    backend = data.get("build-system", {}).get("build-backend", "")
    if not backend.startswith("setuptools"):
        # hatchling, flit and pdm include each file in the package by default.
        return
    setuptools_cfg = data.get("tool", {}).get("setuptools", {})
    package_data = setuptools_cfg.get("package-data", {})
    patterns: list[str] = []
    for key in ("arri", "*", ""):
        patterns += _patterns(package_data.get(key))
    manifest = _ROOT / "MANIFEST.in"
    manifest_text = manifest.read_text(encoding="utf-8") if manifest.is_file() else ""

    required = _REQUIRED_DATA + _demo_files()
    missing = []
    for rel in required:
        if rel.endswith(".py"):
            continue
        if _covered(rel, patterns):
            continue
        folder = rel.split("/", 1)[0]
        if setuptools_cfg.get("include-package-data", True) and re.search(
            rf"(recursive-include|graft)\s+src/arri(/{folder})?\b", manifest_text
        ):
            continue
        missing.append(rel)
    assert not missing, f"package data does not cover: {missing}"


def test_wheel_contains_package_data_when_backend_available() -> None:
    backend = _pyproject().get("build-system", {}).get("build-backend", "")
    module = backend.split(":", 1)[0]
    try:
        importlib.import_module(module)
    except Exception:
        # The backend is not installed in this interpreter, and the test must
        # not use the network. The static test above covers this case.
        print(f"  note: build backend {module!r} not importable; wheel check not run")
        return
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [
                sys.executable, "-m", "pip", "wheel", str(_ROOT),
                "--no-deps", "--no-build-isolation", "--no-index", "-w", tmp,
            ],
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=600,
        )
        assert result.returncode == 0, f"wheel build failed: {result.stderr[-2000:]}"
        wheels = list(Path(tmp).glob("arri-*.whl"))
        assert wheels, "no arri wheel was built"
        names = set(zipfile.ZipFile(wheels[0]).namelist())
    required = _REQUIRED_DATA + _demo_files()
    missing = [rel for rel in required if f"arri/{rel}" not in names]
    assert not missing, f"wheel does not contain: {missing}"


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _script(name: str) -> Path:
    path = _BIN / name
    if not path.exists() and os.name == "nt":
        path = _BIN / f"{name}.exe"
    assert path.exists(), f"console script {name} is missing in {_BIN} (pip install -e .)"
    return path


def test_arri_help_exits_zero() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [str(_script("arri")), "--help"],
            cwd=tmp,
            env=_clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
        )
    assert result.returncode == 0, f"arri --help: rc {result.returncode}\n{result.stderr[-2000:]}"
    assert "--demo" in result.stdout, "arri --help does not list --demo"
    assert "--allow-remove-assignments" in result.stdout, (
        "arri --help does not list --allow-remove-assignments"
    )


def test_arri_mcp_help_exits_zero() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        result = subprocess.run(
            [str(_script("arri-mcp")), "--help"],
            cwd=tmp,
            env=_clean_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=120,
        )
    assert result.returncode == 0, (
        f"arri-mcp --help: rc {result.returncode}\n{result.stderr[-2000:]}"
    )


def _mcp_initialize(cmd: list[str]) -> dict:
    """Start an MCP stdio server, send initialize, and return the response."""
    env = _clean_env()
    env["ARRI_DEMO"] = "1"
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.Popen(
            cmd,
            cwd=tmp,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            request = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "arri-judge", "version": "0"},
                },
            }
            proc.stdin.write(json.dumps(request) + "\n")
            proc.stdin.flush()
            lines: list[str] = []
            reader = threading.Thread(target=lambda: lines.append(proc.stdout.readline()))
            reader.daemon = True
            reader.start()
            reader.join(60)
            proc.stdin.close()
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(10)
        stderr = proc.stderr.read()
    assert lines and lines[0].strip(), f"no initialize response. stderr: {stderr[-2000:]}"
    return json.loads(lines[0])


def test_run_mcp_server_wrapper_starts_server() -> None:
    wrapper = _ROOT / "run_mcp_server.py"
    assert wrapper.is_file(), "run_mcp_server.py is missing at the repository root"
    response = _mcp_initialize([sys.executable, str(wrapper)])
    info = response.get("result", {}).get("serverInfo", {})
    assert info.get("name") == "arri", f"server name: {info.get('name')!r}"


def test_arri_mcp_script_starts_server() -> None:
    response = _mcp_initialize([str(_script("arri-mcp"))])
    info = response.get("result", {}).get("serverInfo", {})
    assert info.get("name") == "arri", f"server name: {info.get('name')!r}"


def _run_all() -> None:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 package assertions passed")
