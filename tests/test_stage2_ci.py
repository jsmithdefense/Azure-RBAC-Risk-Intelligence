"""
Stage 2 judge tests for contract S7: the CI workflow in .github/workflows/ci.yml.

These tests read the workflow file. They do not run it and do not use the
network.

Start the tests from the root of the repository:

    .venv/bin/python -m tests.test_stage2_ci

pytest also finds these tests. The tests need PyYAML. The project venv has it.

How the judge reads the contract:
- The job IDs are not in the contract. Thus the tests find each job by what it
  does: the tests job runs the test suite; the install job runs pipx install
  and both --help commands; the demo job runs arri --demo; the gitleaks job
  runs the gitleaks binary.
- "input 0, S, N, N" means that the demo job sends the lines 0, S, N and N to
  stdin, in this order. The test accepts printf with \n escapes, a here-doc,
  or a file with one answer for each line.
- "outbound network blocked": the demo job uses one of these known methods:
  unshare -n (or --net), a container with network none, iptables or
  ip6tables, nft, ufw, or firejail --net=none. A plain environment variable
  is not sufficient.
- "the gitleaks binary": no step uses gitleaks/gitleaks-action. The job
  downloads a release from github.com/gitleaks/gitleaks and runs it. "Full
  history" means the checkout has fetch-depth 0 and the scan is not a
  --no-git or dir scan. "The repo's .gitleaks.toml" means that the command
  names .gitleaks.toml.
- "Record the source in a YAML comment": for each action that a step uses, a
  comment line in the file names github.com/<owner>/<repo>. For the gitleaks
  download, a comment line names github.com/gitleaks/gitleaks.
- The brief says CI runs on each push and each pull request. The test checks
  both triggers.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_CI = _ROOT / ".github" / "workflows" / "ci.yml"


@lru_cache(maxsize=1)
def _text() -> str:
    assert _CI.is_file(), ".github/workflows/ci.yml is missing"
    return _CI.read_text(encoding="utf-8")


@lru_cache(maxsize=1)
def _doc() -> dict:
    import yaml

    data = yaml.safe_load(_text())
    assert isinstance(data, dict), "ci.yml is not a YAML mapping"
    return data


def _jobs() -> dict:
    jobs = _doc().get("jobs")
    assert isinstance(jobs, dict) and jobs, "ci.yml has no jobs"
    return jobs


def _steps(job: dict) -> list[dict]:
    return [s for s in job.get("steps", []) or [] if isinstance(s, dict)]


def _run_text(job: dict) -> str:
    return "\n".join(str(s.get("run", "")) for s in _steps(job))


def _job_text(job: dict) -> str:
    import yaml

    return yaml.safe_dump(job, sort_keys=False)


def _find(predicate, label: str) -> list[tuple[str, dict]]:
    found = [(name, job) for name, job in _jobs().items() if predicate(job)]
    assert found, f"no CI job {label}"
    return found


def _python_versions(job: dict) -> set[str]:
    versions: set[str] = set()
    matrix = (job.get("strategy") or {}).get("matrix") or {}
    for key, value in matrix.items() if isinstance(matrix, dict) else []:
        if "python" in str(key).lower():
            for v in value if isinstance(value, list) else [value]:
                versions.add(str(v))
    for step in _steps(job):
        if "setup-python" in str(step.get("uses", "")):
            v = (step.get("with") or {}).get("python-version")
            if v is not None and "${{" not in str(v):
                versions.add(str(v))
    return versions


# ---------------------------------------------------------------------------
# Triggers
# ---------------------------------------------------------------------------


def test_triggers_push_and_pull_request() -> None:
    doc = _doc()
    # PyYAML reads the key "on" as the boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        on = [on]
    keys = set(on) if isinstance(on, (list, dict)) else set()
    assert {"push", "pull_request"} <= keys, f"CI triggers: {sorted(map(str, keys))}"


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _runs_tests(job: dict) -> bool:
    run = _run_text(job)
    return "pytest" in run or re.search(r"python\s+-m\s+tests\.", run) is not None


def test_tests_job_on_311_and_315() -> None:
    versions: set[str] = set()
    for _, job in _find(_runs_tests, "runs the tests"):
        versions |= _python_versions(job)
    assert {"3.11", "3.15"} <= versions, f"test Python versions: {sorted(versions)}"


def test_tests_job_installs_editable() -> None:
    runs = "\n".join(_run_text(job) for _, job in _find(_runs_tests, "runs the tests"))
    assert re.search(r"pip\s+install\s+(.*\s)?-e\s+\.", runs) or "pip install --editable ." in runs, (
        "the tests job does not run pip install -e ."
    )


def _is_install(job: dict) -> bool:
    run = _run_text(job)
    return "pipx install" in run and "arri --help" in run and "arri-mcp --help" in run


def test_install_job_uses_pipx_and_help() -> None:
    for name, job in _find(_is_install, "runs pipx install, arri --help and arri-mcp --help"):
        run = _run_text(job)
        checkout_path = (
            r"""["']?(\.|\./|\$\{\{\s*github\.workspace\s*\}\}|\$\{?GITHUB_WORKSPACE\}?)/?["']?"""
        )
        assert re.search(r"pipx\s+install\s+(--?\S+\s+)*" + checkout_path + r"(\s|$)", run), (
            f"job {name}: pipx must install from the checkout"
        )
        assert any("actions/checkout" in str(s.get("uses", "")) for s in _steps(job)), (
            f"job {name}: no checkout step"
        )


# v0.3.0: the demo asks for the subscriptions (0) and the PDF (N). With no
# model it asks no AI question (an S answer is still accepted), and CR-18
# K3 removed the remediation question.
_DEMO_INPUT = re.compile(
    r"0\s*(\\n|\n)\s*(S\s*(\\n|\n)\s*)?N", re.IGNORECASE
)
_NET_BLOCK = re.compile(
    r"unshare\b[^\n]*(\s-\w*n\w*\b|--net)|--network[ =]none|network:\s*none|ip6?tables|\bnft\b|\bufw\b|firejail\s+--net=none",
)


def _is_demo(job: dict) -> bool:
    return "arri --demo" in _run_text(job)


def test_demo_job_input_and_network_block() -> None:
    found = _find(_is_demo, "runs arri --demo")
    ok_input = False
    ok_block = False
    for _, job in found:
        text = _job_text(job)
        run = _run_text(job)
        ok_input = ok_input or bool(_DEMO_INPUT.search(run))
        ok_block = ok_block or bool(_NET_BLOCK.search(text))
    assert ok_input, "the demo job does not send 0 and N to arri --demo"
    assert ok_block, "the demo job does not block outbound network"


def _is_gitleaks(job: dict) -> bool:
    return "gitleaks" in _run_text(job)


def test_gitleaks_job_binary_full_history_config() -> None:
    for name, job in _find(_is_gitleaks, "runs gitleaks"):
        for step in _steps(job):
            assert "gitleaks/gitleaks-action" not in str(step.get("uses", "")), (
                f"job {name}: use the gitleaks binary, not gitleaks-action"
            )
        checkouts = [s for s in _steps(job) if "actions/checkout" in str(s.get("uses", ""))]
        assert checkouts, f"job {name}: no checkout step"
        depth = [(s.get("with") or {}).get("fetch-depth") for s in checkouts]
        assert all(str(d) == "0" for d in depth), f"job {name}: fetch-depth must be 0, got {depth}"
        run = _run_text(job)
        assert "github.com/gitleaks/gitleaks/releases/download" in run, (
            f"job {name}: gitleaks is not downloaded from its official release page"
        )
        assert re.search(r"gitleaks\s+(detect|git)\b", run), f"job {name}: no gitleaks detect/git scan"
        assert "--no-git" not in run and not re.search(r"gitleaks\s+dir\b", run), (
            f"job {name}: the scan must read the git history"
        )
        assert ".gitleaks.toml" in run, f"job {name}: the scan does not name .gitleaks.toml"
    assert (_ROOT / ".gitleaks.toml").is_file(), ".gitleaks.toml is missing"


# ---------------------------------------------------------------------------
# Version sources
# ---------------------------------------------------------------------------


def test_actions_are_pinned_and_sourced() -> None:
    comments = "\n".join(
        line for line in _text().splitlines() if line.lstrip().startswith("#") or " #" in line
    )
    missing = []
    for job in _jobs().values():
        for step in _steps(job):
            uses = str(step.get("uses", ""))
            if not uses or uses.startswith(("./", "docker://")):
                continue
            assert "@" in uses, f"action is not pinned to a version: {uses}"
            repo = "/".join(uses.split("@", 1)[0].split("/")[:2])
            if f"github.com/{repo}" not in comments:
                missing.append(repo)
    assert not missing, f"no source comment (github.com/<owner>/<repo>) for: {sorted(set(missing))}"


def test_gitleaks_download_is_sourced() -> None:
    comments = "\n".join(
        line for line in _text().splitlines() if line.lstrip().startswith("#") or " #" in line
    )
    assert "github.com/gitleaks/gitleaks" in comments, "no source comment for the gitleaks download"


def _run_all() -> None:
    tests = [v for k, v in globals().items() if k.startswith("test_") and callable(v)]
    for test in tests:
        test()
        print(f"ok - {test.__name__}")


if __name__ == "__main__":
    _run_all()
    print("ok - stage 2 CI assertions passed")
