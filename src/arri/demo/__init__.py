"""
This module is the demo tenant. `arri --demo` and `arri-mcp` with ARRI_DEMO=1
use it in place of Azure.

The module reads two files in the package:
- demo/tenant.json: the fake subscriptions, principals and role assignments.
- data/azure_builtin_roles.json: the real built-in role definitions.

The module gives the same interface as the Azure parts that the analysis
uses. Thus main.py and analysis_api.py use the same analysis code in demo
mode and in a real run. Only the source of the data changes.

Rules for this module:
1. It makes no network connection.
2. It does not build an azure.identity credential. DemoCredential is a plain
   object. It cannot get a token.
3. A delete changes only the data in memory. It does not change a file.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

from ..config_loader import PACKAGE_DIR

DEMO_DIR = Path(__file__).resolve().parent
TENANT_FILE = DEMO_DIR / "tenant.json"
BUILTIN_ROLES_FILE = PACKAGE_DIR / "data" / "azure_builtin_roles.json"

# The environment variable that starts demo mode in the MCP server.
DEMO_ENV = "ARRI_DEMO"

_PLACEHOLDER = re.compile(r"^00000000-0000-0000-0000-0000000000[0-9a-f]{2}$")


class DemoCredential:
    """
    The credential of demo mode. It is not an Azure credential.

    No demo part needs a token. If a part asks for a token, that part is a
    defect. Thus get_token raises an error.
    """

    def get_token(self, *scopes: str, **kwargs: Any):
        raise RuntimeError("Demo mode has no Azure token. No Azure call is possible.")


# ---------------------------------------------------------------------------
# Load the fixture files
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _builtin_roles() -> dict[str, dict[str, Any]]:
    """Return the built-in role definitions by lower-case GUID."""
    roles = json.loads(BUILTIN_ROLES_FILE.read_text(encoding="utf-8"))
    return {r["name"].lower(): r for r in roles if r.get("name") and r.get("roleName")}


def _check_placeholder(value: str, label: str) -> None:
    if not _PLACEHOLDER.match(value):
        raise ValueError(f"demo tenant: {label} {value!r} is not a placeholder ID")


@lru_cache(maxsize=1)
def _tenant_file() -> dict[str, Any]:
    """
    Read demo/tenant.json and examine it.

    Each ID must be a placeholder. Each role definition must be a built-in
    role, and the role name in the file must agree with the built-in role.
    A bad fixture stops the demo with an error. It does not give wrong data.
    """
    data = json.loads(TENANT_FILE.read_text(encoding="utf-8"))
    builtins = _builtin_roles()

    for sub in data["subscriptions"]:
        _check_placeholder(sub["id"], "subscription")
    for mg in data.get("management_groups", []):
        for sub_id in mg.get("subscriptions", []):
            _check_placeholder(sub_id, "subscription")
    for principal in data["principals"]:
        _check_placeholder(principal["id"], "principal")
        if principal.get("status", "resolved") not in ("resolved", "not_found", "unresolved"):
            raise ValueError(f"demo tenant: principal {principal['id']!r} has a bad status")
    for ra in data["role_assignments"]:
        _check_placeholder(ra["name"], "role assignment")
        _check_placeholder(ra["principal_id"], "principal")
        guid = ra["role_definition_id"].rstrip("/").rsplit("/", 1)[-1].lower()
        role = builtins.get(guid)
        if role is None:
            raise ValueError(f"demo tenant: {ra['role']!r} is not a built-in role ID")
        if role["roleName"] != ra["role"]:
            raise ValueError(
                f"demo tenant: role ID of {ra['role']!r} is the ID of {role['roleName']!r}"
            )
    return data


class _DemoTenant:
    """The demo tenant in memory. A delete changes only this object."""

    def __init__(self, data: dict[str, Any]):
        self.subscriptions = [dict(s) for s in data["subscriptions"]]
        self.principals = {p["id"]: dict(p) for p in data["principals"]}
        # management group name (lower case) -> the subscription IDs below it.
        self.mg_subscriptions = {
            str(mg["name"]).lower(): [str(s).lower() for s in mg.get("subscriptions", [])]
            for mg in data.get("management_groups", [])
        }
        self.assignments = []
        for ra in data["role_assignments"]:
            principal = self.principals[ra["principal_id"]]
            self.assignments.append(
                SimpleNamespace(
                    name=ra["name"],
                    id=f"{ra['scope']}/providers/Microsoft.Authorization/roleAssignments/{ra['name']}",
                    scope=ra["scope"],
                    principal_id=ra["principal_id"],
                    principal_type=principal["type"],
                    role_definition_id=ra["role_definition_id"],
                )
            )

    def subscription_of(self, scope: str) -> str:
        parts = scope.strip("/").split("/")
        return parts[1].lower() if len(parts) > 1 and parts[0].lower() == "subscriptions" else ""

    def visible_in(self, scope: str) -> list[str]:
        """
        Give the subscriptions whose list gives an assignment at this scope.

        Azure gives an assignment at a management group or at root in the
        list of each subscription below it (CR-17 S4). The demo does the same.
        """
        sub = self.subscription_of(scope)
        if sub:
            return [sub]
        norm = _norm_scope(scope)
        if norm in ("", "/"):
            return [s["id"].lower() for s in self.subscriptions]
        name = norm.rsplit("/", 1)[-1]
        if "/providers/microsoft.management/managementgroups/" in norm + "/":
            return list(self.mg_subscriptions.get(name, []))
        return []


@lru_cache(maxsize=1)
def tenant() -> _DemoTenant:
    """Return the one demo tenant of this process."""
    return _DemoTenant(_tenant_file())


# ---------------------------------------------------------------------------
# The interface that the analysis uses
# ---------------------------------------------------------------------------


def enumerate_subscriptions(credential: Any = None) -> list[dict[str, str]]:
    """Return the demo subscriptions. This replaces rbac_collector.enumerate_subscriptions."""
    return [dict(s) for s in tenant().subscriptions]


# The texts of main.resolve_principal. The demo gives the same results.
_NOT_FOUND_NAME = "Identity not found"


def resolve_principal(credential: Any, principal_id: str, principal_type: Any) -> dict[str, str]:
    """
    Give the demo result of a Graph check. This replaces main.resolve_principal.

    The "status" of the principal in tenant.json gives the result (CR-17 D1):
    "not_found" or "unresolved". A principal without a status is resolved.
    The demo makes no Graph call.
    """
    principal = tenant().principals.get(principal_id)
    status = principal.get("status", "resolved") if principal else "unresolved"
    if status == "not_found":
        return {"resolution": "not_found", "name": _NOT_FOUND_NAME}
    if status != "resolved":
        return {"resolution": "unresolved", "name": principal_id}
    return {"resolution": "resolved", "name": principal["name"]}


def principal_name(credential: Any, principal_id: str, principal_type: str) -> str:
    """Return the demo display name. This replaces main.resolve_principal_name."""
    return resolve_principal(credential, principal_id, principal_type)["name"]


def group_member_count(credential: Any, group_id: str) -> int | None:
    """
    Return the demo member count, or None when tenant.json has no count.
    This replaces main.get_group_member_count.
    """
    principal = tenant().principals.get(group_id)
    count = principal.get("member_count") if principal else None
    return count if isinstance(count, int) and not isinstance(count, bool) else None


def _norm_scope(scope: str) -> str:
    return (scope or "").strip().rstrip("/").lower()


def _related(assignment_scope: str, query_scope: str) -> bool:
    """
    Return True when the assignment applies at the query scope or below it.

    Azure list_for_scope gives the assignments at the scope, above it and
    below it. This function does the same for the demo data.
    """
    a = _norm_scope(assignment_scope)
    q = _norm_scope(query_scope)
    return a == q or a.startswith(q + "/") or q.startswith(a + "/")


def _principal_filter(items: list, filter: str | None) -> list:
    if filter and "principalId eq" in filter:
        wanted = filter.split("'")[1].lower()
        return [a for a in items if a.principal_id.lower() == wanted]
    return items


def _role_definition(guid: str, subscription_id: str):
    role = _builtin_roles().get(guid.lower())
    if role is None:
        raise LookupError(f"demo tenant: no built-in role with ID {guid}")
    return SimpleNamespace(
        id=f"/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{role['name']}",
        name=role["name"],
        role_name=role["roleName"],
        role_type=role.get("roleType", "BuiltInRole"),
        description=role.get("description"),
        # The classifier reads the export shape (camelCase keys) and the SDK
        # shape. Thus the export blocks go in without a change.
        permissions=role.get("permissions") or [],
    )


class _DemoRoleDefinitions:
    def __init__(self, subscription_id: str):
        self._sub = subscription_id

    def list(self, scope: str, filter: str | None = None, **kwargs: Any) -> Iterator[Any]:
        sub = tenant().subscription_of(scope) or self._sub
        for guid in _builtin_roles():
            yield _role_definition(guid, sub)

    def get_by_id(self, role_id: str, **kwargs: Any):
        sub = tenant().subscription_of(role_id) or self._sub
        return _role_definition(role_id.rstrip("/").rsplit("/", 1)[-1], sub)

    def get(self, scope: str, role_definition_id: str, **kwargs: Any):
        sub = tenant().subscription_of(scope) or self._sub
        return _role_definition(role_definition_id.rstrip("/").rsplit("/", 1)[-1], sub)


class _DemoRoleAssignments:
    def __init__(self, subscription_id: str):
        self._sub = subscription_id.lower()

    def _in_subscription(self) -> list:
        t = tenant()
        out = []
        for a in t.assignments:
            if self._sub not in t.visible_in(a.scope):
                continue
            if t.subscription_of(a.scope):
                out.append(a)
                continue
            # Azure gives the role definition ID of an inherited assignment
            # in the form of the listed subscription. The demo does the same.
            guid = a.role_definition_id.rstrip("/").rsplit("/", 1)[-1]
            out.append(
                SimpleNamespace(
                    **{
                        **vars(a),
                        "role_definition_id": (
                            f"/subscriptions/{self._sub}/providers/Microsoft.Authorization/roleDefinitions/{guid}"
                        ),
                    }
                )
            )
        return out

    def list_for_scope(self, scope: str, filter: str | None = None, **kwargs: Any) -> Iterator[Any]:
        # An assignment above the subscription (a management group or root)
        # applies at each scope of the subscription.
        t = tenant()
        items = [a for a in self._in_subscription() if not t.subscription_of(a.scope) or _related(a.scope, scope)]
        return iter(_principal_filter(items, filter))

    def list_for_subscription(self, filter: str | None = None, **kwargs: Any) -> Iterator[Any]:
        return iter(_principal_filter(self._in_subscription(), filter))

    def get(self, scope: str, role_assignment_name: str, **kwargs: Any):
        for a in self._in_subscription():
            if a.name == role_assignment_name and _norm_scope(a.scope) == _norm_scope(scope):
                return a
        raise LookupError(f"demo tenant: no role assignment {role_assignment_name} at {scope}")

    def delete(self, scope: str, role_assignment_name: str, **kwargs: Any):
        """Remove the assignment from the demo data in memory. Return it, or None."""
        t = tenant()
        for a in list(t.assignments):
            if a.name == role_assignment_name and _norm_scope(a.scope) == _norm_scope(scope):
                t.assignments.remove(a)
                return a
        return None


class DemoAuthorizationClient:
    """
    A fake AuthorizationManagementClient for the demo tenant.

    It has the same constructor and the same attributes that the analysis
    and the remediation engine use: role_definitions and role_assignments.
    """

    def __init__(self, credential: Any = None, subscription_id: str = "", *args: Any, **kwargs: Any):
        self.role_definitions = _DemoRoleDefinitions(subscription_id)
        self.role_assignments = _DemoRoleAssignments(subscription_id)
