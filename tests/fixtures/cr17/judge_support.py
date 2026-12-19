"""
Shared helpers for the CR-17 judge tests (v0.3.0). This file is not a test.

The helpers give fakes only. No helper calls Azure, Microsoft Graph, a model
or a key store. No helper opens a network connection.

- FakeTenant: subscriptions, role assignments and the built-in role
  definitions of src/arri/data/azure_builtin_roles.json. Its client class
  replaces AuthorizationManagementClient. A management-group or root
  assignment comes back from the list of each subscription that it covers,
  with the same role assignment ID (contract S4, L2).
- FakeGraph: a fake Microsoft Graph v1.0. It answers per endpoint (users,
  groups, servicePrincipals) and per principal ID: 200 with a JSON object,
  an HTTP error (401, 403, 404, 429, 500), a time-out, a network error, or a
  200 reply that is not JSON. Each endpoint that has no answer for an ID
  gives HTTP 404. It records each request.
- FakeCredential and NoTokenCredential: the sign-in of a fake run.
- run_fake(): runs arri.analysis_api.run_analysis on a FakeTenant and a
  FakeGraph, outside demo mode.
- run_demo_analysis(): runs run_analysis in demo mode.
- run_cli_demo(): runs `arri --demo` in this process with scripted input.
- pdf_texts(): the texts of the flowables of one PDF export.
- the texts and the URLs of the contract.

Graph seam (judge choice): ARRI sends each Graph request through
urllib.request, as today. The fake replaces urllib.request.urlopen and the
global opener of urllib.request. Thus `urllib.request.urlopen(...)` and
`from urllib.request import urlopen` both reach the fake.

Azure seam (judge choice, as in the v0.2.0 tests): run_fake replaces
analysis_api._credential, analysis_api._client_factory and
analysis_api.enumerate_subscriptions.

IDs: only the demo form 00000000-0000-0000-0000-0000000000NN. The literal
text of this file has no "/subscriptions/" path with an ID (the fixture
hygiene test scans tests/fixtures). The code makes these paths at run time.
"""

from __future__ import annotations

import builtins
import email.message
import http.client
import io
import json
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

_ROOT = Path(__file__).resolve().parents[3]
_BUILTIN_ROLES = _ROOT / "src" / "arri" / "data" / "azure_builtin_roles.json"

# ---------------------------------------------------------------------------
# IDs and texts of the contract
# ---------------------------------------------------------------------------


def pid(nn: str) -> str:
    """Give the demo-form ID with the last two hex digits nn."""
    assert re.fullmatch(r"[0-9a-f]{2}", nn), nn
    return f"00000000-0000-0000-0000-0000000000{nn}"


TENANT = pid("f0")
SUB_PATH = "/" + "subscriptions" + "/"
MG_PATH = "/providers/Microsoft.Management/managementGroups/"

ROLE_GUIDS = {
    "Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "Contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
    "Reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    "User Access Administrator": "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
    "Role Based Access Control Administrator": "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
    "Key Vault Secrets User": "4633458b-17de-408a-b874-0445c86b69e6",
    "Storage Blob Data Contributor": "ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    "Storage Blob Data Reader": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
    "Monitoring Reader": "43d0d8ad-25c7-4714-9337-8ba259a9fe05",
}
# A role definition ID that is in no role list. Its role is UNKNOWN_ROLE,
# thus its class is custom_or_unknown.
UNKNOWN_ROLE_GUID = pid("ee")

L1_URL = "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition"
L5_URL = "https://learn.microsoft.com/azure/role-based-access-control/role-assignments#role-assignments-with-identity-not-found"
L7_URL = "https://learn.microsoft.com/azure/role-based-access-control/best-practices#assign-roles-to-groups-not-users"
DEFENDER_URL = "https://learn.microsoft.com/azure/defender-for-cloud/recommendations-reference-identity-access"
# CR-22 O3: the source of the owner flags is the Defender for Cloud page.
L6_URL = DEFENDER_URL
EXPOSURE_URL = "https://learn.microsoft.com/security-exposure-management/predefined-classification-rules-and-levels"

POLICY_TOO_MANY = "A maximum of 3 owners should be designated for your subscription"
POLICY_SINGLE = "There should be more than one owner assigned to your subscription"

EQUAL_RANK_TEXT = "Equal rank means the same access by ARRI's keys."
ORPHAN_HEADING = "Assignments of deleted principals (Identity not found)"
ORPHAN_NOTE = (
    "Microsoft does not remove these automatically. They can still grant access while tokens are "
    "valid. ARRI lists an assignment here only when Microsoft Graph answered 'not found' for its "
    "principal as a user, a group and a service principal."
)
NO_ORPHANS_TEXT = "No assignments of deleted principals found."
NOT_FOUND_NAME = "Identity not found"
COULD_NOT_CHECK = "Could not check"
NOT_CLASSIFIED_TEXT = "Not classified: review the actions"
NO_OWNER_TEXT = "No Owner that still exists is visible to this sign-in."
OLD_REPORT_TEXT = "This report was made by an older ARRI version. Run a new scan."
WEIGHTS_LINE = "ARRI_RISK_WEIGHTS is no longer used: ARRI ranks by access, not by a score."
S3_README = (
    "Management-group and root assignments show only as ARRI finds them through the "
    "subscriptions that you scan."
)

# Judge choice: the scope_type labels of the access summary (A8).
SCOPE_LABELS = {
    "root": "root",
    "management_group": "management group",
    "subscription": "subscription",
    "resource_group": "resource group",
    "resource": "resource",
}
BREADTH_ORDER = ("root", "management_group", "subscription", "resource_group", "resource")
# CR-20 N6 adds limited_change_access. CR-22 R1 adds read_only.
TIER_ORDER = ("change_access", "full_control", "limited_change_access", "other", "read_only")


def unresolved_line_re(count: int) -> re.Pattern:
    """
    The O3 count line, checked by its facts (lead ruling J4): the count, the
    noun in the singular for 1 and in the plural for other counts, "could
    not be checked", and then a statement about orphans in the same line.
    """
    noun = "principal" if count == 1 else "principals"
    return re.compile(rf"\b{count} {noun} could not be checked\b[^\n]{{0,120}}\borphans?\b", re.I)


def remove_command(assignment_id: str) -> str:
    """The O2 removal command. CR-22 T4 puts the ID in double quotes."""
    return f'az role assignment delete --ids "{assignment_id}"'


def assert_ranking_basis(text: str, label: str) -> None:
    """
    Check the facts of the A9 line. The contract allows other text with the
    same facts. Thus the judge checks the facts, not the exact words.
    """
    assert isinstance(text, str) and text.strip(), f"{label}: no ranking-basis line"
    low = " ".join(text.split()).lower()
    facts = {
        "change access first": r"change access",
        "full control": r"full control",
        "wider scope": r"wider scope",
        "more scopes": r"more scopes",
        "privileged administrator roles": r"privileged administrator",
        "scope hierarchy": r"scope hierarchy",
        "ARRI's choice": r"arri'?s choice|choice of arri",
        "no group expansion": r"group members",
        "no PIM eligible assignments": r"pim eligible",
        "no deny assignments": r"deny assignments",
        # CR-20 N16: ARRI ranks by a condition only when it is a list of roles.
        "which conditions count": r"by a condition only when the condition is a list of the roles",
        "the limited tier": r"only within a condition",
        # CR-22 R4: the last tier.
        "the read only tier": r"principals that can only read",
    }
    missing = [name for name, pattern in facts.items() if not re.search(pattern, low)]
    assert not missing, f"{label}: the ranking-basis line has not these A9 facts {missing}: {text!r}"
    assert low.index("change access") < low.index("full control"), f"{label}: change access must come first: {text!r}"


# ---------------------------------------------------------------------------
# The fake tenant
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def builtin_roles() -> dict[str, dict[str, Any]]:
    """Give the built-in role definitions by lower-case GUID."""
    roles = json.loads(_BUILTIN_ROLES.read_text(encoding="utf-8"))
    return {r["name"].lower(): r for r in roles if r.get("name") and r.get("roleName")}


def sub_scope(sub: str, *rest: str) -> str:
    """Give the scope of a subscription, a resource group or a resource."""
    scope = SUB_PATH + sub
    if rest:
        scope += "/resourceGroups/" + rest[0]
    if len(rest) > 1:
        scope += "/providers/" + rest[1]
    return scope


def mg_scope(name: str) -> str:
    return MG_PATH + name


@dataclass
class FakeAssignment:
    name: str
    scope: str
    principal_id: str
    principal_type: Optional[str]
    role_guid: str
    visible_in: list[str]
    # J19: a test can give its own assignment ID (for example "").
    id_override: Optional[str] = None

    @property
    def id(self) -> str:
        if self.id_override is not None:
            return self.id_override
        base = "" if self.scope == "/" else self.scope.rstrip("/")
        return f"{base}/providers/Microsoft.Authorization/roleAssignments/{self.name}"


class FakeTenant:
    """Fake subscriptions and role assignments. Add assignments with add()."""

    def __init__(self, subscriptions: list[tuple[str, str]], extra_roles: Optional[dict[str, dict]] = None):
        self.subscriptions = [{"id": sid, "name": name, "state": "Enabled"} for sid, name in subscriptions]
        self.assignments: list[FakeAssignment] = []
        self.listed_scopes: list[str] = []
        self.definition_lists: list[str] = []
        # GUID -> a role definition in the export shape (custom roles of a test).
        self.extra_roles = dict(extra_roles or {})
        self._next = 0x40

    def _name(self) -> str:
        assert self._next <= 0xDF, "judge: too many fake assignments"
        name = pid(f"{self._next:02x}")
        self._next += 1
        return name

    def add(
        self,
        principal_id: str,
        principal_type: Optional[str],
        role: str,
        scope: str,
        visible_in: Optional[list[str]] = None,
        role_guid: Optional[str] = None,
        assignment_id: Optional[str] = None,
    ) -> str:
        """
        Add one role assignment. Give its role assignment ID.

        role is a built-in role name, or "UNKNOWN" for a role definition ID
        that no list holds. A scope at or below a subscription is visible in
        that subscription. A management-group or root scope needs visible_in.
        """
        if role_guid is None:
            role_guid = UNKNOWN_ROLE_GUID if role == "UNKNOWN" else ROLE_GUIDS[role]
        if visible_in is None:
            m = re.match(r"^/subscriptions/([^/]+)", scope, re.I)
            assert m, f"judge: give visible_in for the scope {scope}"
            visible_in = [m.group(1)]
        item = FakeAssignment(self._name(), scope, principal_id, principal_type, role_guid, list(visible_in), assignment_id)
        self.assignments.append(item)
        return item.id

    def subscription_list(self) -> list[dict[str, str]]:
        return [dict(s) for s in self.subscriptions]

    def _definitions(self, sub: str) -> list[SimpleNamespace]:
        out = []
        roles = dict(builtin_roles())
        roles.update({k.lower(): v for k, v in self.extra_roles.items()})
        for guid, role in roles.items():
            out.append(
                SimpleNamespace(
                    id=f"{SUB_PATH}{sub}/providers/Microsoft.Authorization/roleDefinitions/{guid}",
                    name=guid,
                    role_name=role["roleName"],
                    role_type=role.get("roleType", "BuiltInRole"),
                    description=role.get("description"),
                    permissions=role.get("permissions") or [],
                )
            )
        return out

    def client_class(self):
        tenant = self

        class _Definitions:
            def __init__(self, sub: str):
                self._sub = sub

            def list(self, scope: str, filter: Optional[str] = None, **kwargs: Any):
                tenant.definition_lists.append(scope)
                return iter(tenant._definitions(self._sub))

        class _Assignments:
            def __init__(self, sub: str):
                self._sub = sub

            def list_for_scope(self, scope: str, filter: Optional[str] = None, **kwargs: Any):
                tenant.listed_scopes.append(scope)
                m = re.match(r"^/subscriptions/([^/]+)$", scope.rstrip("/"), re.I)
                assert m, f"judge: ARRI listed assignments at a scope that is not a subscription: {scope}"
                sub = m.group(1).lower()
                out = []
                for a in tenant.assignments:
                    if sub not in [v.lower() for v in a.visible_in]:
                        continue
                    out.append(
                        SimpleNamespace(
                            id=a.id,
                            name=a.name,
                            scope=a.scope,
                            principal_id=a.principal_id,
                            principal_type=a.principal_type,
                            role_definition_id=f"{SUB_PATH}{sub}/providers/Microsoft.Authorization/roleDefinitions/{a.role_guid}",
                        )
                    )
                return iter(out)

            def list_for_subscription(self, filter: Optional[str] = None, **kwargs: Any):
                return self.list_for_scope(SUB_PATH + self._sub)

            def delete(self, *args: Any, **kwargs: Any):
                raise AssertionError("judge: ARRI tried to delete a role assignment")

        class FakeAuthorizationClient:
            def __init__(self, credential: Any = None, subscription_id: str = "", *args: Any, **kwargs: Any):
                self.role_definitions = _Definitions(subscription_id)
                self.role_assignments = _Assignments(subscription_id)

        return FakeAuthorizationClient


# ---------------------------------------------------------------------------
# The fake Microsoft Graph
# ---------------------------------------------------------------------------

GRAPH_KINDS = ("users", "groups", "servicePrincipals")
KIND_OF_TYPE = {"User": "users", "Group": "groups", "ServicePrincipal": "servicePrincipals"}


class _Response:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status
        self.code = status
        self.headers = email.message.Message()

    def read(self, *args: Any) -> bytes:
        return self._body

    def getcode(self) -> int:
        return self.status

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


class FakeGraph:
    """
    A fake Graph v1.0. Each answer is one of:
      ("json", obj)   HTTP 200 with the JSON text of obj
      ("http", code)  an HTTPError with that code
      ("timeout",)    a TimeoutError
      ("urlerror",)   a URLError (network error)
      ("bad_json",)   HTTP 200 with a body that is not JSON
      ("text", text)  HTTP 200 with a plain text body (for $count)
    An endpoint without an answer for an ID gives ("http", 404).
    """

    def __init__(self):
        self.answers: dict[tuple[str, str], tuple] = {}
        self.count_answers: dict[str, tuple] = {}
        self.requests: list[dict[str, Any]] = []

    # Set up ----------------------------------------------------------------

    def set(self, kind: str, principal_id: str, answer: tuple) -> "FakeGraph":
        assert kind in GRAPH_KINDS, kind
        self.answers[(kind, principal_id.lower())] = answer
        return self

    def user(self, principal_id: str, name: str) -> "FakeGraph":
        return self.set("users", principal_id, ("json", {"id": principal_id, "displayName": name}))

    def group(self, principal_id: str, name: str, count: Any = None) -> "FakeGraph":
        self.set("groups", principal_id, ("json", {"id": principal_id, "displayName": name}))
        if count is not None:
            self.count_answers[principal_id.lower()] = ("text", str(count)) if isinstance(count, int) else count
        return self

    def sp(self, principal_id: str, name: str) -> "FakeGraph":
        return self.set("servicePrincipals", principal_id, ("json", {"id": principal_id, "displayName": name}))

    def everywhere(self, principal_id: str, answer: tuple) -> "FakeGraph":
        for kind in GRAPH_KINDS:
            self.set(kind, principal_id, answer)
        return self

    # Reads -------------------------------------------------------------------

    def object_requests(self, principal_id: Optional[str] = None) -> list[dict[str, Any]]:
        return [
            r
            for r in self.requests
            if not r["count"] and (principal_id is None or r["id"].lower() == principal_id.lower())
        ]

    def kinds_for(self, principal_id: str) -> list[str]:
        return [r["kind"] for r in self.object_requests(principal_id)]

    def count_requests(self, group_id: Optional[str] = None) -> list[dict[str, Any]]:
        return [r for r in self.requests if r["count"] and (group_id is None or r["id"].lower() == group_id.lower())]

    # The transport -------------------------------------------------------------

    def urlopen(self, url: Any, data: Any = None, timeout: Any = None, *args: Any, **kwargs: Any):
        full = url.full_url if hasattr(url, "full_url") else str(url)
        headers = dict(url.header_items()) if hasattr(url, "header_items") else {}
        parsed = urllib.parse.urlsplit(full)
        assert parsed.hostname == "graph.microsoft.com", f"judge: a request to a host that is not Graph: {full}"
        path = urllib.parse.unquote(parsed.path)
        m = re.match(r"^/v1\.0/(users|groups|servicePrincipals)/([^/]+)(/members/\$count)?/?$", path)
        assert m, f"judge: a Graph request that the fake does not know: {full}"
        kind, oid, count = m.group(1), m.group(2), bool(m.group(3))
        self.requests.append({"kind": kind, "id": oid, "count": count, "url": full, "headers": headers})
        if count:
            answer = self.count_answers.get(oid.lower(), ("http", 404))
        else:
            answer = self.answers.get((kind, oid.lower()), ("http", 404))
        return self._answer(full, answer)

    @staticmethod
    def _answer(full: str, answer: tuple):
        what = answer[0]
        if what == "json":
            return _Response(json.dumps(answer[1]).encode("utf-8"))
        if what == "text":
            return _Response(str(answer[1]).encode("utf-8"))
        if what == "bad_json":
            return _Response(b"<html>judge: not JSON</html>")
        if what == "http":
            code = int(answer[1])
            body = json.dumps({"error": {"code": "judge", "message": f"judge HTTP {code}"}}).encode("utf-8")
            headers = email.message.Message()
            if code == 429:
                # J21: ARRI waits for Retry-After before one retry. A wait of
                # 0 s keeps the tests fast.
                headers["Retry-After"] = "0"
            raise urllib.error.HTTPError(full, code, f"judge HTTP {code}", headers, io.BytesIO(body))
        if what == "timeout":
            raise TimeoutError("judge: timed out")
        if what == "urlerror":
            raise urllib.error.URLError("judge: network is down")
        raise AssertionError(f"judge: unknown answer {answer!r}")


class _FakeOpener:
    def __init__(self, graph: FakeGraph):
        self._graph = graph

    def open(self, url: Any, data: Any = None, timeout: Any = None, *args: Any, **kwargs: Any):
        return self._graph.urlopen(url, data, timeout)


def install_graph(monkeypatch, graph: FakeGraph, block_sockets: bool = True) -> None:
    """
    Send each urllib.request request to the fake Graph. Block sockets.

    Give block_sockets=False under the GUI isolation (the ctx fixture of the
    GUI tests). Its guard already blocks sockets, and it stops before the
    monkeypatch fixture undoes. A socket patch here would then put back the
    guard function after the guard stops, and the next test gets a blocked
    loopback.
    """
    monkeypatch.setattr(urllib.request, "urlopen", graph.urlopen)
    monkeypatch.setattr(urllib.request, "_opener", _FakeOpener(graph))
    # J20: ARRI can make its own opener (for example with no redirect). The
    # fake opener does not follow a redirect.
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: _FakeOpener(graph))
    if block_sockets:
        block_network(monkeypatch)


def block_network(monkeypatch) -> None:
    def _blocked(*args: Any, **kwargs: Any):
        raise AssertionError("judge: a test opened a network connection")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


class FakeCredential:
    """A sign-in with a fake Graph token. It is not an Azure credential."""

    username = "judge-user"
    tenant_id = TENANT
    saved = True
    storage_reason = None

    def __init__(self):
        self.token_requests: list[tuple] = []

    def get_token(self, *scopes: str, **kwargs: Any):
        self.token_requests.append(scopes)
        return SimpleNamespace(token="judge-graph-token", expires_on=4102444800)


class NoTokenCredential(FakeCredential):
    """A sign-in that gets no Graph token."""

    def get_token(self, *scopes: str, **kwargs: Any):
        from azure.core.exceptions import ClientAuthenticationError

        self.token_requests.append(scopes)
        raise ClientAuthenticationError("judge: no Graph token")


# ---------------------------------------------------------------------------
# Runs
# ---------------------------------------------------------------------------

_ENV_TO_CLEAR = (
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "ARRI_LLM_CONFIG",
    "AZURE_SUBSCRIPTION_ID",
    "ARRI_RISK_WEIGHTS",
    "ARRI_DEMO",
    "ARRI_MCP_MAX_PRINCIPALS",
)


def clean_env(monkeypatch, tmp_path: Path) -> Path:
    """Remove the user variables. Give a temporary reports folder."""
    for name in _ENV_TO_CLEAR:
        monkeypatch.delenv(name, raising=False)
    reports = tmp_path / "reports"
    monkeypatch.setenv("ARRI_REPORTS_DIR", str(reports))
    monkeypatch.setenv("ARRI_STATE_DIR", str(tmp_path / "state"))
    return reports


@dataclass
class Run:
    result: dict
    report: Optional[dict]
    report_path: Optional[Path]
    graph: Optional[FakeGraph]
    tenant: Optional[FakeTenant]
    progress: list = field(default_factory=list)

    def principal(self, principal_id: str, source: str = "result") -> dict:
        items = self.result["principals"] if source == "result" else self.report["principals"]
        key = "principal_id" if source == "result" else "id"
        hits = [p for p in items if str(p.get(key, "")).lower() == principal_id.lower()]
        assert len(hits) == 1, f"judge: principal {principal_id} is {len(hits)} times in the {source}"
        return hits[0]

    def rp(self, principal_id: str) -> dict:
        """The report principal."""
        return self.principal(principal_id, "report")


def run_fake(
    monkeypatch,
    tmp_path: Path,
    tenant: FakeTenant,
    graph: FakeGraph,
    *,
    top_n: int = 100,
    save_report: bool = True,
    credential: Any = None,
) -> Run:
    """Run analysis_api.run_analysis on the fakes. Outside demo mode."""
    from arri import analysis_api

    clean_env(monkeypatch, tmp_path)
    cred = credential if credential is not None else FakeCredential()
    factory = tenant.client_class()
    monkeypatch.setattr(analysis_api, "_credential", lambda *a, **k: cred)
    monkeypatch.setattr(analysis_api, "_client_factory", lambda *a, **k: factory)
    monkeypatch.setattr(analysis_api, "enumerate_subscriptions", lambda *a, **k: tenant.subscription_list())
    install_graph(monkeypatch, graph)
    progress: list = []
    result = analysis_api.run_analysis(
        None,
        top_n=top_n,
        resolve_names=True,
        save_report=save_report,
        progress=lambda cur, total, msg: progress.append((cur, total, str(msg))),
    )
    report = None
    path = None
    if save_report:
        assert result.get("report_path"), f"judge: no report was saved: {result.get('report_error')!r}"
        path = Path(result["report_path"])
        report = json.loads(path.read_text(encoding="utf-8"))
    return Run(result, report, path, graph, tenant, progress)


def run_demo_analysis(monkeypatch, tmp_path: Path, *, top_n: int = 100, save_report: bool = True) -> Run:
    """Run analysis_api.run_analysis in demo mode (the public demo path)."""
    from arri import analysis_api

    clean_env(monkeypatch, tmp_path)
    monkeypatch.setenv("ARRI_DEMO", "1")
    block_network(monkeypatch)
    progress: list = []
    result = analysis_api.run_analysis(
        None,
        top_n=top_n,
        save_report=save_report,
        progress=lambda cur, total, msg: progress.append((cur, total, str(msg))),
    )
    report = None
    path = None
    if save_report:
        assert result.get("report_path"), f"judge: no report was saved: {result.get('report_error')!r}"
        path = Path(result["report_path"])
        report = json.loads(path.read_text(encoding="utf-8"))
    return Run(result, report, path, None, None, progress)


@dataclass
class CliRun:
    code: Any
    out: str
    err: str
    reports: list[Path]

    def report(self) -> dict:
        found = [p for p in self.reports if p.name.startswith("rbac_risk_")]
        assert len(found) == 1, f"judge: the CLI saved {len(found)} reports"
        return json.loads(found[0].read_text(encoding="utf-8"))


def run_cli_demo(monkeypatch, tmp_path: Path, capsys, *, model: bool = False, env: Optional[dict] = None) -> CliRun:
    """
    Run `arri --demo` in this process. The answers: all subscriptions, skip
    the AI step, no PDF, no remediation. model=True sets a loopback model
    endpoint, so the AI step lists the principals. No model call occurs: the
    answer is S, and the engine call raises.
    """
    from arri import engine
    from arri import main as main_mod

    reports = clean_env(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    monkeypatch.chdir(work)
    if model:
        monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
        monkeypatch.setenv("LLM_MODEL", "judge-model")
    for key, value in (env or {}).items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["arri", "--demo"])

    def fake_input(prompt: str = "") -> str:
        text = str(prompt).lower()
        if "pdf" in text:
            return "N"
        if "remediation" in text:
            return "N"
        if "subscription" in text:
            return "0"
        if "without a key" in text:
            return "n"
        return "S"

    def no_model(*args: Any, **kwargs: Any):
        raise AssertionError("judge: the CLI called the model")

    monkeypatch.setattr(builtins, "input", fake_input)
    monkeypatch.setattr(engine, "complete_json_with_usage", no_model)
    block_network(monkeypatch)
    capsys.readouterr()
    code = None
    try:
        main_mod.main()
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    found = sorted(reports.glob("*.json")) if reports.is_dir() else []
    return CliRun(code, out, err, found)


def run_cli_fake(
    monkeypatch,
    tmp_path: Path,
    capsys,
    tenant: FakeTenant,
    graph: FakeGraph,
    *,
    credential: Any = None,
    model: Optional["FakeModelCalls"] = None,
    prompts: Optional[list] = None,
    argv: tuple = (),
) -> CliRun:
    """
    Run `arri` (not demo mode) in this process on the fakes. The answers are
    the same as in run_cli_demo. The sign-in, the subscription list, the
    authorization client and Microsoft Graph are fakes. No browser opens, and
    no test reads the Keychain.

    With model, a loopback model endpoint is set, the AI step selects all
    principals (0) and says yes, and the fake model gives each reply. No
    request goes to an endpoint.

    argv: more arguments of the command, for example ("--quiet",) (CR-22 S3).
    """
    from arri import engine
    from arri import main as main_mod

    reports = clean_env(monkeypatch, tmp_path)
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    monkeypatch.chdir(work)
    monkeypatch.setattr(sys, "argv", ["arri", *argv])
    cred = credential if credential is not None else FakeCredential()
    monkeypatch.setattr(
        main_mod.signin,
        "status",
        lambda *a, **k: {"signed_in": True, "username": cred.username, "tenant_id": cred.tenant_id, "signed_in_at": None},
    )
    monkeypatch.setattr(main_mod.signin, "get_credential", lambda *a, **k: cred)
    monkeypatch.setattr(main_mod, "enumerate_subscriptions", lambda *a, **k: tenant.subscription_list())
    monkeypatch.setattr(main_mod, "AuthorizationManagementClient", tenant.client_class())
    if model is not None:
        monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
        monkeypatch.setenv("LLM_MODEL", "judge-model")

    def fake_input(prompt: str = "") -> str:
        if prompts is not None:
            # CR-18 K3: a test reads each input prompt.
            prompts.append(str(prompt))
        text = str(prompt).lower()
        if "pdf" in text or "remediation" in text:
            return "N"
        if "subscription" in text:
            return "0"
        if "without a key" in text:
            return "n"
        if model is not None and "proceed" in text:
            return "y"
        return "0" if model is not None else "S"

    def no_model(*args: Any, **kwargs: Any):
        raise AssertionError("judge: the CLI called the model")

    monkeypatch.setattr(builtins, "input", fake_input)
    monkeypatch.setattr(engine, "complete_json_with_usage", model if model is not None else no_model)
    install_graph(monkeypatch, graph)
    capsys.readouterr()
    code = None
    try:
        main_mod.main()
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    found = sorted(reports.glob("*.json")) if reports.is_dir() else []
    return CliRun(code, out, err, found)


# ---------------------------------------------------------------------------
# J12: the tenant ID part of a scope or an assignment ID
# ---------------------------------------------------------------------------

TENANT_MASK = "<tenant-id>"
TENANT_ID_IN_REPORT_TEXT = "The full assignment ID is in the report file. It holds your tenant ID."


def mask_tenant(text: str, tenant: str = TENANT) -> str:
    """Put <tenant-id> in place of the tenant ID (case is not important)."""
    return re.sub(re.escape(tenant), TENANT_MASK, text, flags=re.IGNORECASE)


# ---------------------------------------------------------------------------
# PDF text
# ---------------------------------------------------------------------------


def _flow_texts(flowables) -> list[str]:
    out: list[str] = []
    for item in flowables or []:
        if isinstance(item, str):
            out.append(" ".join(item.split()))
        elif isinstance(item, (list, tuple)):
            out.extend(_flow_texts(item))
        elif hasattr(item, "getPlainText"):
            out.append(" ".join(item.getPlainText().split()))
        elif hasattr(item, "_cellvalues"):
            for row in item._cellvalues:
                out.extend(_flow_texts(row))
    return out


def pdf_texts(monkeypatch, report_path: Path) -> list[str]:
    """Export the PDF of one report. Give the text of each flowable."""
    from arri import pdf_report

    captured: list[str] = []
    real = pdf_report.SimpleDocTemplate

    class Recording(real):
        def build(self, flowables, *args, **kwargs):
            captured.extend(_flow_texts(flowables))
            return super().build(flowables, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "SimpleDocTemplate", Recording)
    out = Path(pdf_report.generate_pdf_report(str(report_path)))
    assert out.read_bytes()[:5] == b"%PDF-", "judge: the export made no PDF file"
    return captured


def _is_heading_style(style: Any) -> bool:
    """True when the style or one of its parents is Title or HeadingN."""
    seen = 0
    while style is not None and seen < 20:
        name = str(getattr(style, "name", ""))
        if name == "Title" or re.fullmatch(r"Heading\d", name):
            return True
        style = getattr(style, "parent", None)
        seen += 1
    return False


def _flow_headings(flowables) -> list[str]:
    out: list[str] = []
    for item in flowables or []:
        if isinstance(item, (list, tuple)):
            out.extend(_flow_headings(item))
        elif hasattr(item, "_content"):
            out.extend(_flow_headings(item._content))
        elif hasattr(item, "getPlainText") and _is_heading_style(getattr(item, "style", None)):
            out.append(" ".join(item.getPlainText().split()))
    return out


def pdf_headings(monkeypatch, report_path: Path) -> list[str]:
    """Export the PDF of one report. Give the text of each title and section title."""
    from arri import pdf_report

    captured: list[str] = []
    real = pdf_report.SimpleDocTemplate

    class Recording(real):
        def build(self, flowables, *args, **kwargs):
            captured.extend(_flow_headings(flowables))
            return super().build(flowables, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "SimpleDocTemplate", Recording)
    out = Path(pdf_report.generate_pdf_report(str(report_path)))
    assert out.read_bytes()[:5] == b"%PDF-", "judge: the export made no PDF file"
    return captured


# J13: the product name and the report file name keep the word "risk".
PRODUCT_NAME = "Azure RBAC Risk Intelligence"


def joined(texts: list[str]) -> str:
    return " ".join(" ".join(t.split()) for t in texts)


# ---------------------------------------------------------------------------
# An older report (report_format absent)
# ---------------------------------------------------------------------------


def old_report(sub: str) -> dict:
    """A report of ARRI v0.2.0: no report_format, with the old score fields."""
    scope = SUB_PATH + sub
    return {
        "metadata": {
            "generated_timestamp": "2026-12-01T10:00:00",
            "subscriptions_analyzed": [{"name": "judge-old-sub", "id": sub}],
            "total_assignments": 1,
            "unique_roles": 1,
            "scoring": {"weights_basis": "tool_judgment", "custom_weights": False, "ordering_sources": [], "notes": []},
            "report_id": "rbac_risk_20261201_100000",
        },
        "subscription_risk_ranking": [
            {"id": sub, "name": "judge-old-sub", "total_score": 75, "assignment_count": 1, "principal_count": 1}
        ],
        "principals": [
            {
                "name": "judge-old-owner",
                "type": "User",
                "id": pid("a1"),
                "member_count": None,
                "severity": "Critical",
                "cumulative_score": 75,
                "riskiest_role": "Owner",
                "assignments": [
                    {
                        "severity": "Critical",
                        "score": 75,
                        "role": "Owner",
                        "classification": "privilege_escalation",
                        "triggering_action": "*",
                        "basis": "microsoft_rule",
                        "source": L1_URL,
                        "scope": scope,
                        "scope_type": "subscription",
                        "subscription_id": sub,
                    }
                ],
            }
        ],
        "role_classifications": [
            {"role": "Owner", "bucket": "privilege_escalation", "triggering_action": "*", "subscriptions": ["judge-old-sub"]}
        ],
    }


# ---------------------------------------------------------------------------
# J18: a fake model at the seam engine.complete_json_with_usage
# ---------------------------------------------------------------------------


class FakeModelCalls:
    """
    A fake for engine.complete_json_with_usage(cfg, system_prompt, payload_text).
    It records the payload text of each call and gives one reply. The reply
    texts can hold a value (for example the tenant ID), so a test can see if
    ARRI masks the model output.
    """

    def __init__(self, echo: str = "", actions: bool = False):
        self.payloads: list[str] = []
        self.systems: list[str] = []
        self.echo = echo
        # CR-18 K1: with actions=True, the reply also holds action keys.
        # ARRI must ignore them.
        self.actions = actions
        self._lock = __import__("threading").Lock()

    def __call__(self, cfg: Any, system_prompt: Any, payload_text: Any, *args: Any, **kwargs: Any):
        with self._lock:
            self.payloads.append(str(payload_text))
            self.systems.append(str(system_prompt))
        text = f"judge summary at {self.echo}" if self.echo else "judge summary"
        reply: dict[str, Any] = {
            "capability_summary": [text],
            "if_compromised": [text],
            "recommended_actions": [],
            "remediation_actions": [],
        }
        if self.actions:
            reply["recommended_actions"] = [
                {
                    "priority": "High",
                    "effort": "Low",
                    "title": JUDGE_ACTION_TITLE,
                    "why": "judge why",
                    "steps": ["judge step"],
                    "validation": "judge validation",
                }
            ]
            reply["remediation_actions"] = [
                {
                    "action_type": "remove_role_assignment",
                    "title": JUDGE_ACTION_TITLE,
                    "priority": "High",
                    "effort": "Low",
                    "parameters": {"scope": "/subscriptions/" + pid("01"), "role_name": "Owner"},
                }
            ]
            reply["action_type"] = "remove_role_assignment"
        return reply, None


# The title of the fake model actions (CR-18 K1). No ARRI output shows it.
JUDGE_ACTION_TITLE = "judge-action-title-k1"


# ---------------------------------------------------------------------------
# J20 and J21: a fake HTTPS wire under the real urllib
# ---------------------------------------------------------------------------

GRAPH_HOST = "graph.microsoft.com"
OTHER_HOST = "judge-other.invalid"


class _WireSock:
    def __init__(self, data: bytes):
        self._data = data

    def makefile(self, *args: Any, **kwargs: Any):
        return io.BytesIO(self._data)


class WireGraph:
    """
    A fake for http.client.HTTPSConnection. The real urllib.request opener
    (and each handler that ARRI adds, for example for redirects) runs on top
    of it. Thus a test sees each request on the wire: the host, the path and
    the headers. A route gives a list of answers (status, headers, body). The
    last answer repeats. A path without a route gives HTTP 404.
    """

    def __init__(self):
        self.routes: dict[tuple[str, str], list[tuple[int, dict, bytes]]] = {}
        self.requests: list[dict[str, Any]] = []

    def on(self, path: str, *answers: tuple[int, dict, bytes], host: str = GRAPH_HOST) -> "WireGraph":
        self.routes[(host, path)] = list(answers)
        return self

    @staticmethod
    def json(obj: Any, status: int = 200) -> tuple[int, dict, bytes]:
        return (status, {"Content-Type": "application/json"}, json.dumps(obj).encode("utf-8"))

    @staticmethod
    def text(value: str) -> tuple[int, dict, bytes]:
        return (200, {"Content-Type": "text/plain"}, value.encode("utf-8"))

    @staticmethod
    def status(code: int, headers: Optional[dict] = None) -> tuple[int, dict, bytes]:
        body = json.dumps({"error": {"code": "judge", "message": f"judge HTTP {code}"}}).encode("utf-8")
        return (code, dict(headers or {}), body)

    def answer(self, host: str, path: str) -> tuple[int, dict, bytes]:
        queue = self.routes.get((host, path))
        if not queue:
            return self.status(404)
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def to(self, host: str, path: Optional[str] = None) -> list[dict[str, Any]]:
        return [r for r in self.requests if r["host"] == host and (path is None or r["path"] == path)]


def install_wire(monkeypatch, wire: WireGraph) -> None:
    """Put the fake wire under urllib. No proxy. Block sockets."""
    class Connection:
        debuglevel = 0
        default_port = 443
        _http_vsn = 11
        _http_vsn_str = "HTTP/1.1"

        def __init__(self, host: str, port: Any = None, timeout: Any = None, *args: Any, **kwargs: Any):
            self.host = str(host).split(":")[0]
            self.sock = None
            self._request: Optional[tuple] = None

        def set_debuglevel(self, level: Any) -> None:
            pass

        def set_tunnel(self, host: str, port: Any = None, headers: Any = None) -> None:
            raise AssertionError(f"judge: a proxy tunnel to {host}")

        def request(self, method: str, url: str, body: Any = None, headers: Any = None, **kwargs: Any) -> None:
            self._request = (method, url, dict(headers or {}))

        def getresponse(self):
            method, url, headers = self._request
            path = urllib.parse.unquote(urllib.parse.urlsplit(url).path)
            wire.requests.append({"host": self.host, "method": method, "path": path, "url": url, "headers": headers})
            status, extra, body = wire.answer(self.host, path)
            lines = [f"HTTP/1.1 {status} judge"]
            lines += [f"{k}: {v}" for k, v in extra.items()]
            lines += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
            response = http.client.HTTPResponse(_WireSock("\r\n".join(lines).encode("latin-1") + body), method=method)
            response.begin()
            return response

        def close(self) -> None:
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    monkeypatch.setattr(urllib.request, "getproxies", lambda: {})
    monkeypatch.setattr(urllib.request, "_opener", None)
    block_network(monkeypatch)


class SleepRecorder:
    """A fake time.sleep. It records each wait and does not wait."""

    def __init__(self):
        self.waits: list[float] = []

    def __call__(self, seconds: Any) -> None:
        self.waits.append(float(seconds))


def install_sleep(monkeypatch) -> SleepRecorder:
    """
    Replace time.sleep, also in each arri module that holds its own name for
    it (judge choice: ARRI waits with time.sleep).
    """
    fake = SleepRecorder()
    real = time.sleep
    monkeypatch.setattr(time, "sleep", fake)
    for name, mod in list(sys.modules.items()):
        if (name == "arri" or name.startswith("arri.")) and getattr(mod, "sleep", None) is real:
            monkeypatch.setattr(mod, "sleep", fake)
    return fake
