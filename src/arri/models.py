from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


# The role name of an assignment when no role definition has its GUID.
UNKNOWN_ROLE = "UNKNOWN_ROLE"


@dataclass(frozen=True)
class ConditionCheck:
    """
    What the conditions of one assignment or one role change (CR-20 N7,
    N8, N12, N27). role_conditions.RoleConditions makes it.
    """

    # The tier of a privilege_escalation role that a condition limits. None
    # means that no condition limits the role.
    limited_tier: Optional[str] = None
    # The value of the key "condition" in the outputs: None without a
    # condition. It never holds the raw text of a condition.
    info: Optional[dict[str, Any]] = field(default=None, compare=False)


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

    # The condition of the Azure role assignment object (CR-20 N4). The text
    # can hold a name or an ID. Thus no output shows it, and repr=False keeps
    # it out of each log line.
    condition: Optional[str] = field(default=None, repr=False)
    condition_version: Optional[str] = field(default=None, repr=False)

    # The result of the check of the conditions, in the subscription of this
    # record. None means that nothing checked them.
    check: Optional[ConditionCheck] = None
