from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class RoleAssignmentRecord:
    """
    Normalized RBAC assignment record used by the analyzer.
    """
    subscription_id: str
    scope: str
    # root / management_group / subscription / resource_group / resource
    scope_type: str

    principal_id: str
    principal_type: Optional[str]  # User / Group / ServicePrincipal / Unknown

    role_definition_id: str
    role_name: str  # resolved from role_definition_id

    # The "id" of the Azure role assignment object (CR-17 O1). The orphan
    # list and the removal command use it. An empty text means that the
    # source gave no ID.
    assignment_id: str = ""

    # The sorted IDs of the scanned subscriptions whose list gave this
    # assignment (CR-17 S4, lead ruling J2). An assignment at a management
    # group or at root comes back from the list of each subscription below
    # it. ARRI keeps it once and notes each subscription here.
    found_in_subscriptions: tuple[str, ...] = ()
