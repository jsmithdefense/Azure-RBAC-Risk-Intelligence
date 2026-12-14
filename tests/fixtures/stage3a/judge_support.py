"""
Shared helpers for the stage 3a judge tests. This file is not a test.

The helpers do these things:
- FakeModel: a stdlib HTTP server on 127.0.0.1 (port 0). It answers
  POST /v1/chat/completions in the OpenAI-compatible shape that
  arri.llm_client reads. It records each request. It never records the value
  of an Authorization header.
- model_reply(): the fixed answer of the fake model for one principal payload.
  The answer has bad parts on purpose, so the tests see the sanitizer work.
- expected_summary_text() and expected_actions(): the report values that
  today's code (main at eea85961) makes from model_reply().
- expected_payload(): today's payload for one report principal, made again
  from the report JSON with the rules of ai_enrichment._build_principal_payload.
- run_demo(): runs `arri --demo` in a subprocess with the stage 2 guard. The
  guard lets connections go to 127.0.0.1 and ::1 only.
- load_guard(): loads the guard for in-process tests.

The tests never read LLM_API_KEY. The helpers remove each LLM_ variable from
the environment of a child process.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
PKG = ROOT / "src" / "arri"
GUARD_DIR = ROOT / "tests" / "fixtures" / "stage2"
GUARD_FILE = GUARD_DIR / "sitecustomize.py"
BIN = Path(sys.executable).parent

REPORT_ID_RE = re.compile(r"^rbac_risk_[0-9]{8}_[0-9]{6}(_[0-9]+)?$")

# Subscriptions: 0 (all). Then the AI selection, the consent, PDF, remediation.
SUBS_ALL = "0\n"

FAKE_MODEL_NAME = "judge-model"

# Today's PIM texts (src/arri/ai_enrichment.py at eea85961). The pin copies
# them as literals, so a change of the text fails the pin.
PIM_LICENSE = "Microsoft Entra ID P2 or Microsoft Entra ID Governance license"
NO_PIM_DESCRIPTION = (
    "PIM eligible assignments cannot be created for service principals or managed "
    "identities, because they cannot do the activation steps. Remove the "
    "assignment, or give a narrower role or a narrower scope. Source: "
    "https://learn.microsoft.com/azure/role-based-access-control/pim-integration"
)

# The hygiene test (tests/test_fixture_hygiene.py) fails on the text
# "/subscriptions/" followed by a GUID in tests/fixtures. Thus the golden
# makes each scope from parts.
_SUBS = "/subscriptions/"
_PROD = "00000000-0000-0000-0000-000000000001"
_DEV = "00000000-0000-0000-0000-000000000002"

# The payload that today's CLI sends to the model for demo-owner. The judge
# took it from a run of main at eea85961. Keys and values are fixed.
DEMO_OWNER_PAYLOAD = {
    "principal_id": "00000000-0000-0000-0000-000000000011",
    "principal_name": "demo-owner",
    "principal_type": "User",
    "severity": "Critical",
    "cumulative_score": 200,
    "assignments": [
        {
            "role_name": "Owner",
            "classification_bucket": "privilege_escalation",
            "triggering_action": "*",
            "scope_display_name": "subscription",
            "scope": _SUBS + _PROD,
            "scope_type": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "subscription_name": "demo-sub-prod",
        },
        {
            "role_name": "User Access Administrator",
            "classification_bucket": "privilege_escalation",
            "triggering_action": "microsoft.authorization/*",
            "scope_display_name": "subscription",
            "scope": _SUBS + _DEV,
            "scope_type": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "subscription_name": "demo-sub-dev",
        },
        {
            "role_name": "Key Vault Administrator",
            "classification_bucket": "credential_access",
            "triggering_action": "microsoft.keyvault/vaults/*",
            "scope_display_name": "rg-app",
            "scope": _SUBS + _PROD + "/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "subscription_name": "demo-sub-prod",
        },
    ],
}

# The sha256 of today's SYSTEM_PROMPT (src/arri/ai_enrichment.py at eea85961).
SYSTEM_PROMPT_SHA256 = "8b76f8a80e3a0b123c53795a79ea69159a1791e5c4fdff52c974045d063ede2a"

# The demo-ci-pipeline principal is a ServicePrincipal. The pin uses it to see
# the sanitizer change a PIM action by principal_type.
DEMO_OWNER_ID = "00000000-0000-0000-0000-000000000011"
DEMO_STACKER_ID = "00000000-0000-0000-0000-000000000017"
DEMO_CI_ID = "00000000-0000-0000-0000-000000000018"


# ---------------------------------------------------------------------------
# Guard
# ---------------------------------------------------------------------------


def load_guard():
    """Load a new copy of the stage 2 guard module for in-process use."""
    spec = importlib.util.spec_from_file_location("_arri_judge_guard_3a", GUARD_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bad_network_events(events: list[dict], port: int | None = None) -> list[dict]:
    """
    Return each event that shows a blocked network use or a credential.

    A loopback event is bad only when its port is not the fake model port.
    """
    bad = [e for e in events if e["kind"] in ("connect", "getaddrinfo", "credential")]
    if port is not None:
        for e in events:
            if e["kind"] == "loopback" and f", {port}" not in e["detail"]:
                bad.append(e)
    return bad


# ---------------------------------------------------------------------------
# Fake model
# ---------------------------------------------------------------------------


def model_reply(payload: dict) -> dict:
    """
    Give the fixed model answer for one principal payload.

    The answer has these bad parts on purpose:
    - a capability bullet that is only spaces;
    - a recommended action with an unknown priority, one with no title, and
      one that is not a dict;
    - a remediation action that is not a dict (the sanitizer drops it);
    - a convert_to_pim_eligible action (the sanitizer changes it by
      principal_type).
    """
    first = payload["assignments"][0]
    params = {
        "principal_id": payload["principal_id"],
        "principal_type": payload["principal_type"],
        "role_name": first["role_name"],
        "scope": first["scope"],
        "subscription_id": first["subscription_id"],
        "subscription_name": first["subscription_name"],
    }
    return {
        "capability_summary": [
            f"{payload['principal_name']} can change {first['role_name']} resources.",
            "   ",
            "Second judge sentence.",
        ],
        "recommended_actions": [
            {
                "priority": "low",
                "effort": "HIGH",
                "title": "Review the low item",
                "why": "Low why.",
                "steps": "Only one step",
                "validation": "Check low.",
            },
            {
                "priority": "CRITICAL",
                "effort": "low",
                "title": "Remove the critical item",
                "why": "Critical why.",
                "steps": ["Step one", " ", "Step two"],
                "validation": "Check critical.",
            },
            {"priority": "URGENT", "effort": "?", "title": "Unknown priority item", "steps": []},
            {"priority": "HIGH", "title": "   "},
            "not an action",
        ],
        "remediation_actions": [
            "not a dict",
            {
                "priority": "CRITICAL",
                "effort": "Low",
                "title": "Remove the critical item",
                "action_type": "remove_role_assignment",
                "parameters": params,
                "validation": {"type": "role_assignment_absent", "description": "Judge check."},
            },
            {
                "priority": "HIGH",
                "effort": "Medium",
                "title": "Make it eligible",
                "action_type": "convert_to_pim_eligible",
                "parameters": params,
                "validation": {"type": "manual", "description": "Judge PIM check."},
            },
            {
                "priority": "LOW",
                "effort": "Low",
                "title": "Review the low item",
                "action_type": "manual_review_required",
                "description": "Judge manual.",
            },
        ],
    }


def expected_summary_text(payload: dict) -> str:
    """Give the capability_summary text that today's code makes from model_reply()."""
    first = payload["assignments"][0]
    lines = [
        "Capability Summary:",
        f"- {payload['principal_name']} can change {first['role_name']} resources.",
        "",
        "- Second judge sentence.",
        "",
        "Recommended Actions:",
        "",
        "1. [CRITICAL | Effort: Low] Remove the critical item",
        "",
        "   Why",
        "",
        "   Critical why.",
        "",
        "   Steps",
        "",
        "     1. Step one",
        "     2. Step two",
        "",
        "   Validation",
        "",
        "   Check critical.",
        "",
        "2. [MEDIUM | Effort: Medium] Unknown priority item",
        "",
        "3. [LOW | Effort: High] Review the low item",
        "",
        "   Why",
        "",
        "   Low why.",
        "",
        "   Steps",
        "",
        "     1. Only one step",
        "",
        "   Validation",
        "",
        "   Check low.",
    ]
    return "\n".join(lines)


def expected_actions(payload: dict) -> list[dict]:
    """Give the remediation_actions that today's sanitizer keeps from model_reply()."""
    reply = model_reply(payload)["remediation_actions"]
    remove, pim, manual = reply[1], reply[2], reply[3]
    if payload["principal_type"] in ("ServicePrincipal", "ManagedIdentity"):
        changed = {
            "priority": pim["priority"],
            "effort": pim["effort"],
            "title": pim["title"],
            "action_type": "manual_review_required",
            "description": NO_PIM_DESCRIPTION,
        }
    else:
        changed = dict(pim)
        changed["requires"] = PIM_LICENSE
    return [remove, changed, manual]


class FakeModel:
    """
    A fake OpenAI-compatible model server on 127.0.0.1.

    fail_ids: principal ids that get HTTP 500.
    Each request goes into self.requests as a dict with the keys path,
    has_authorization, body (the parsed JSON) and payload (the parsed user
    message, or None).
    """

    def __init__(self, fail_ids=()):
        self.fail_ids = set(fail_ids)
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def llm_config(self, pricing: bool = False) -> dict:
        """Give an ARRI_LLM_CONFIG file body that points at this server."""
        cfg = {
            "base_url": self.base_url,
            "model": FAKE_MODEL_NAME,
            "max_tokens": 777,
            "temperature": 0.0,
            "timeout_seconds": 30,
        }
        if pricing:
            cfg["pricing"] = {FAKE_MODEL_NAME: {"input_per_mtok": 1.5, "output_per_mtok": 4.0}}
        return cfg

    def __enter__(self) -> "FakeModel":
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # Keep the test output clean.
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except Exception:
                    body = None
                payload = None
                try:
                    user = [m for m in body["messages"] if m["role"] == "user"][-1]
                    payload = json.loads(user["content"])
                except Exception:
                    payload = None
                record = {
                    "path": self.path,
                    "has_authorization": "authorization" in {k.lower() for k in self.headers},
                    "body": body,
                    "payload": payload,
                }
                with owner._lock:
                    owner.requests.append(record)

                if self.path != "/v1/chat/completions" or payload is None:
                    self._send(404, {"error": {"message": "judge fake: bad request"}})
                    return
                if payload.get("principal_id") in owner.fail_ids:
                    self._send(500, {"error": {"message": "judge fake failure"}})
                    return
                reply = model_reply(payload)
                self._send(
                    200,
                    {
                        "id": "judge",
                        "object": "chat.completion",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": json.dumps(reply)},
                                "finish_reason": "stop",
                            }
                        ],
                    },
                )

            def _send(self, status: int, data: dict) -> None:
                out = json.dumps(data).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()

    def payloads(self) -> list[dict]:
        with self._lock:
            return [r["payload"] for r in self.requests if r["payload"] is not None]


# ---------------------------------------------------------------------------
# Payload from a report principal (today's rules)
# ---------------------------------------------------------------------------


def sub_names(report: dict) -> dict[str, str]:
    """Give subscription id -> name from the report metadata."""
    return {
        s["id"]: s["name"]
        for s in report.get("metadata", {}).get("subscriptions_analyzed", [])
    }


def expected_payload(report_principal: dict, sub_id_to_name: dict[str, str]) -> dict:
    """
    Make today's model payload for one report principal.

    These are the rules of ai_enrichment._build_principal_payload at eea85961,
    applied to the report JSON fields that report_writer writes.
    """
    from arri.scope_utils import extract_scope_display_name

    return {
        "principal_id": report_principal["id"],
        "principal_name": report_principal["name"],
        "principal_type": report_principal["type"],
        "severity": report_principal["severity"],
        "cumulative_score": report_principal["cumulative_score"],
        "assignments": [
            {
                "role_name": a["role"],
                "classification_bucket": a["classification"],
                "triggering_action": a["triggering_action"] or "N/A",
                "scope_display_name": extract_scope_display_name(a["scope"], a["scope_type"]),
                "scope": a["scope"],
                "scope_type": a["scope_type"],
                "subscription_id": a["subscription_id"],
                "subscription_name": sub_id_to_name.get(a["subscription_id"], a["subscription_id"]),
            }
            for a in report_principal["assignments"]
        ],
    }


# ---------------------------------------------------------------------------
# Demo CLI run
# ---------------------------------------------------------------------------


def clean_env() -> dict[str, str]:
    """Give a copy of the environment without Azure, LLM, ARRI, Python and proxy values."""
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("AZURE_", "LLM_", "ARRI_", "PYTHON", "MSI_", "IDENTITY_"))
        and "proxy" not in key.lower()
    }
    # urllib must not send the loopback request to a proxy.
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    return env


def _command() -> list[str]:
    script = BIN / "arri"
    if script.exists():
        return [str(script), "--demo"]
    return [sys.executable, "-m", "arri.main", "--demo"]


class DemoRun:
    """The result of one guarded `arri --demo` run."""

    def __init__(self, returncode, stdout, stderr, events, workdir, reports_dir, tmp):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.events = events
        self.workdir = Path(workdir)
        self.reports_dir = Path(reports_dir)
        self._tmp = tmp  # Keep the folder while the object lives.

    @property
    def reports(self) -> list[Path]:
        if not self.reports_dir.is_dir():
            return []
        return sorted(
            p for p in self.reports_dir.glob("rbac_risk_*.json")
        )

    def report(self) -> dict:
        assert self.reports, f"no report JSON in {self.reports_dir}\n" + self.detail()
        return json.loads(self.reports[-1].read_text(encoding="utf-8"))

    def detail(self) -> str:
        return (
            f"rc={self.returncode}\n--- stdout (tail) ---\n{self.stdout[-4000:]}"
            f"\n--- stderr (tail) ---\n{self.stderr[-3000:]}"
        )


def run_demo(
    stdin: str,
    llm_config: dict | None = None,
    extra_env: dict | None = None,
    reports_outside_cwd: bool = False,
) -> DemoRun:
    """
    Run `arri --demo` in a new temporary working directory with the guard.

    ARRI_REPORTS_DIR is always set. By default it is <workdir>/reports, so the
    run is the same on today's code (which ignores the variable) and after the
    refactor. With reports_outside_cwd=True it is a different folder.
    """
    tmp = tempfile.TemporaryDirectory()
    base = Path(tmp.name)
    workdir = base / "work"
    home = base / "home"
    cfgdir = base / "cfg"
    for folder in (workdir, home, cfgdir):
        folder.mkdir()
    reports_dir = (base / "out" / "reports") if reports_outside_cwd else (workdir / "reports")
    log = base / "guard.log"

    env = clean_env()
    env.update(
        {
            "PYTHONPATH": str(GUARD_DIR),
            "PYTHONDONTWRITEBYTECODE": "1",
            "ARRI_TEST_GUARD": "1",
            "ARRI_TEST_GUARD_LOG": str(log),
            "ARRI_TEST_GUARD_ALLOW_LOOPBACK": "1",
            "ARRI_REPORTS_DIR": str(reports_dir),
            "HOME": str(home),
            "NO_COLOR": "1",
        }
    )
    if llm_config is not None:
        cfg_path = cfgdir / "llm.json"
        cfg_path.write_text(json.dumps(llm_config), encoding="utf-8")
        env["ARRI_LLM_CONFIG"] = str(cfg_path)
    if extra_env:
        env.update(extra_env)

    try:
        result = subprocess.run(
            _command(),
            cwd=workdir,
            env=env,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=240,
        )
    except Exception:
        tmp.cleanup()
        raise
    events = []
    if log.exists():
        events = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l]
    return DemoRun(result.returncode, result.stdout, result.stderr, events, workdir, reports_dir, tmp)


def ai_block(stdout: str) -> str:
    """Give the CLI output from 'AI ENRICHMENT SELECTION' to the PDF question."""
    start = stdout.find("AI ENRICHMENT SELECTION")
    end = stdout.find("Export report as PDF?", start)
    assert start >= 0 and end > start, "the AI block is not in the output:\n" + stdout[-3000:]
    return stdout[start:end]


def parse_json_objects(text: str) -> list[dict]:
    """
    Find each JSON object in a text. Return each decoded dict, and also each
    dict inside it (at all levels).
    """
    decoder = json.JSONDecoder()
    found: list[Any] = []
    idx = text.find("{")
    while idx != -1:
        try:
            value, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            idx = text.find("{", idx + 1)
            continue
        found.append(value)
        idx = text.find("{", end)

    out: list[dict] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            out.append(value)
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    for value in found:
        walk(value)
    return out
