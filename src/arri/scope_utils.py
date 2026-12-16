"""
This module reads an Azure RBAC scope string.

All the code that interprets a scope is in this module. Thus the other modules
do not write this logic again. Both functions were previously in three modules:
main.py, ai_enrichment.py and pdf_report.py.

The scope levels and their breadth order come from Microsoft Learn: root,
management group, subscription, resource group, resource
(https://learn.microsoft.com/azure/role-based-access-control/role-assignments-steps#step-3-identify-the-needed-scope).
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

# A management-group scope: the provider path and one group name, with no
# part after the name (CR-17 S1).
_MANAGEMENT_GROUP = re.compile(r"/providers/microsoft\.management/managementgroups/([^/]+)/?")

# The display name of the root scope "/" (CR-17 S2).
ROOT_DISPLAY_NAME = "Root (/)"
# The display name of the root management group. Its ID is the tenant ID
# (CR-17 S2, Microsoft Learn L4).
TENANT_ROOT_GROUP_NAME = "Tenant root group"
# The text in place of the tenant ID in the CLI, the PDF and the GUI (CR-17
# J12). The report file keeps the full values.
TENANT_MASK = "<tenant-id>"


def holds_tenant_id(text: str, tenant_ids: Iterable[str]) -> bool:
    """Tell if a text holds one of the tenant IDs. Case is not important."""
    low = str(text or "").lower()
    return any(t and str(t).strip().lower() in low for t in tenant_ids)


def mask_tenant(text: str, tenant_ids: Iterable[str]) -> str:
    """Put TENANT_MASK in place of each tenant ID in a text. Case is not important."""
    out = str(text or "")
    for tenant in tenant_ids:
        value = str(tenant or "").strip()
        if value:
            out = re.sub(re.escape(value), TENANT_MASK, out, flags=re.IGNORECASE)
    return out


def mask_value(value: Any, tenant_ids: Iterable[str]) -> Any:
    """Put TENANT_MASK in place of each tenant ID in each string of a value (dict, list, tuple)."""
    ids = [t for t in tenant_ids if t]
    if not ids:
        return value
    if isinstance(value, str):
        return mask_tenant(value, ids)
    if isinstance(value, dict):
        return {key: mask_value(item, ids) for key, item in value.items()}
    if isinstance(value, list):
        return [mask_value(item, ids) for item in value]
    if isinstance(value, tuple):
        return tuple(mask_value(item, ids) for item in value)
    return value


_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)


def guid_group_names(scopes: Iterable[str]) -> set[str]:
    """
    Give the names of the management-group scopes that are GUIDs (CR-17 J23).

    When the scan does not know the tenant ID, such a group can be the
    tenant root group (Microsoft Learn L4). Thus ARRI masks its name.
    """
    found: set[str] = set()
    for scope in scopes:
        name = management_group_name(str(scope or ""))
        if name and _GUID.fullmatch(name):
            found.add(name)
    return found


def tenant_ids_in(items: Iterable[Any]) -> set[str]:
    """
    Find the tenant ID in report items (assignments or orphans) (CR-17 J12, J23).

    An item at the tenant root group has the scope display name "Tenant root
    group", and the name of that management group is the tenant ID. When no
    item has that name, the scan did not know the tenant ID (or no item is
    at the root group). Then each management-group name that is a GUID
    counts (J23).
    """
    root: set[str] = set()
    scopes: list[str] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        scope = str(item.get("scope") or "")
        scopes.append(scope)
        if item.get("scope_display_name") == TENANT_ROOT_GROUP_NAME:
            name = management_group_name(scope)
            if name:
                root.add(name)
    return root or guid_group_names(scopes)


def classify_scope(scope: str) -> str:
    """
    Classifies an Azure RBAC scope into a simplified category.

    The case of the scope is not important.

    Returns:
        root
        management_group
        subscription
        resource_group
        resource
    """
    scope = (scope or "").strip().lower()

    if scope == "/":
        return "root"

    if _MANAGEMENT_GROUP.fullmatch(scope):
        return "management_group"

    if "/resourcegroups/" not in scope:
        return "subscription"

    if "/providers/" not in scope:
        return "resource_group"

    return "resource"


def management_group_name(scope: str) -> Optional[str]:
    """Give the group name of a management-group scope, or None."""
    match = _MANAGEMENT_GROUP.fullmatch((scope or "").strip().lower())
    if not match:
        return None
    # Keep the case of the name as the scope gives it.
    start = match.start(1)
    return (scope or "").strip()[start : start + len(match.group(1))]


def extract_scope_display_name(scope: str, scope_type: str, tenant_id: Optional[str] = None) -> str:
    """
    Make a short name for a scope. A person can read this name.

    - The root scope "/" becomes "Root (/)".
    - A management-group scope becomes the name of the group. When that name
      is the tenant ID of the sign-in (tenant_id), it becomes "Tenant root
      group". Thus the name never shows the tenant ID.
    - A subscription scope has no sub-name. Thus it becomes "subscription".
    - A resource group scope becomes the name of the group.
    - A resource scope becomes "<resource group>/<resource>".

    If the function cannot read the scope, it returns the scope type. It does
    not raise an error.
    """
    if scope_type == "root":
        return ROOT_DISPLAY_NAME

    if scope_type == "management_group":
        name = management_group_name(scope)
        if not name:
            return scope_type
        if tenant_id and name.lower() == str(tenant_id).strip().lower():
            return TENANT_ROOT_GROUP_NAME
        return name

    if scope_type == "subscription":
        return "subscription"

    parts = scope.split("/")

    try:
        rg_index = [p.lower() for p in parts].index("resourcegroups")
        rg_name = parts[rg_index + 1] if rg_index + 1 < len(parts) else "unknown"
    except (ValueError, IndexError):
        return scope_type

    if scope_type == "resource" and parts:
        return f"{rg_name}/{parts[-1]}"

    return rg_name


def report_mask_ids(report: Any) -> set[str]:
    """
    Give each tenant ID that a report file knows (CR-17 J12, J23, J33).

    - metadata.tenant_id: the tenant of the sign-in of the scan, or null.
    - The name of the tenant root group (scope display name "Tenant root
      group").
    - When neither is known: each management-group name that is a GUID
      (J23).

    The CLI, the PDF, the GUI and each model payload show "<tenant-id>" in
    place of each one. The report file keeps the full values.
    """
    if not isinstance(report, dict):
        return set()
    items: list[Any] = list(report.get("orphaned_assignments") or [])
    for principal in report.get("principals") or []:
        if isinstance(principal, dict):
            items.extend(principal.get("assignments") or [])
    known: set[str] = set()
    metadata = report.get("metadata")
    tenant = metadata.get("tenant_id") if isinstance(metadata, dict) else None
    if isinstance(tenant, str) and tenant.strip():
        known.add(tenant.strip())
    root = {
        name
        for item in items
        if isinstance(item, dict) and item.get("scope_display_name") == TENANT_ROOT_GROUP_NAME
        for name in [management_group_name(str(item.get("scope") or ""))]
        if name
    }
    known |= root
    if known:
        return known
    return guid_group_names(str(item.get("scope") or "") for item in items if isinstance(item, dict))
