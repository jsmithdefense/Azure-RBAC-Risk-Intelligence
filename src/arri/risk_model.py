"""
The access model of ARRI: the classifications, the access tiers and the rank
of the principals (v0.3.0, CR-17).

ARRI ranks principals by their access. It does not compute a score. The rank
keys are, in this order (CR-17 A3):
1. the tier: change_access, then full_control, then limited_change_access,
   then other, then read_only;
2. the breadth: the widest scope of the assignments of that tier;
3. the spread: the number of distinct scopes at that tier and breadth.
The display name and the principal ID give a fixed order inside one rank.
They do not change the rank number.

This module has no input and no output. It does not call Azure or Graph.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Iterable, Optional

from .config_loader import RiskConfig
from .models import UNKNOWN_ROLE, ConditionCheck, RoleAssignmentRecord
from .scope_utils import (
    extract_scope_display_name,
    holds_tenant_id,
    mask_tenant,
    report_mask_ids,
)


# This is the full list of capability classifications, and the meaning of each
# one. This list is the only source of the names and the meanings. The analysis
# API and the MCP server both read it. The MCP server also sends it to the
# client. Thus a model cannot invent a classification.
#
# The sequence of this list is not an order of access. The access order comes
# from the tiers below (access_tier).
CAPABILITY_BUCKETS: dict[str, str] = {
    "privilege_escalation": (
        "Can modify access control. A principal with this role can grant itself "
        "or others additional permissions, which makes it the highest-impact "
        "class of assignment. A condition can limit this; see the access tier."
    ),
    "resource_control_broad": (
        "Can create, modify, or delete resources of all types: the role keeps "
        "'*', '*/write' or '*/delete' after its notActions, but cannot assign "
        "roles. Microsoft lists these actions as privileged administrator "
        "access. Broad blast radius if the identity is compromised."
    ),
    "credential_access": (
        "Can get or reset a credential or a secret: a key, a SAS, a token, a "
        "connection string, an admin credential or a secret value. A "
        "credential or a secret is a key to other resources. With it, a "
        "caller can get access that the role itself does not show. This "
        "class includes attaching a managed identity or adding a federated "
        "credential to it, because the holder can then act as that identity "
        "(attaching also needs control of a compute resource). Microsoft "
        "Learn documents each operation that this classification counts."
    ),
    "resource_control_narrow": (
        "Can create, modify, or delete some resource types, but not all types. "
        "Real write power, but scoped to the providers or resource types in "
        "the role."
    ),
    "data_write": (
        "Can change or delete stored data through the data plane, not just "
        "resource metadata. Relevant to data tampering, destruction and "
        "exfiltration."
    ),
    "data_read": (
        "Can read stored data through the data plane, but cannot change it. "
        "Relevant to data exfiltration."
    ),
    "read_only": (
        "Can read the settings of resources. Cannot change resources or access "
        "control. The settings can include sensitive details."
    ),
    "custom_or_unknown": (
        "Could not be classified from its permission set. Treat as unknown and "
        "review the action list manually."
    ),
}

DEFAULT_BUCKET = "custom_or_unknown"

# ---------------------------------------------------------------------------
# The access tiers (CR-17 A1, CR-20 N6, CR-22 R1)
# ---------------------------------------------------------------------------

TIER_CHANGE_ACCESS = "change_access"
TIER_FULL_CONTROL = "full_control"
TIER_LIMITED = "limited_change_access"
TIER_OTHER = "other"
TIER_READ_ONLY = "read_only"

# The tiers, the most access first. Microsoft defines change_access and
# full_control as privileged administrator roles (L1). change_access is
# first: a holder can get more access than the role shows, and no condition
# that ARRI can check limits that. limited_change_access is ARRI's choice: a
# condition permits only a list of roles, and no role in the list is in the
# first two tiers. read_only is also ARRI's choice (CR-22 R1).
TIER_ORDER: tuple[str, ...] = (
    TIER_CHANGE_ACCESS,
    TIER_FULL_CONTROL,
    TIER_LIMITED,
    TIER_OTHER,
    TIER_READ_ONLY,
)

# The bucket of each tier that Microsoft defines. limited_change_access has no
# bucket: it comes from a condition, not from the actions of the role.
# read_only has no bucket too: the bucket read_only gets it only with the basis
# microsoft_rule (see checked_tier). Each other bucket is tier "other".
TIER_BUCKETS: dict[str, str] = {
    TIER_CHANGE_ACCESS: "privilege_escalation",
    TIER_FULL_CONTROL: "resource_control_broad",
}
_TIER_OF_BUCKET = {bucket: tier for tier, bucket in TIER_BUCKETS.items()}

# The text of a tier for a person.
TIER_LABELS: dict[str, str] = {
    TIER_CHANGE_ACCESS: "change access",
    TIER_FULL_CONTROL: "full control",
    TIER_LIMITED: "change access, limited by a condition",
    TIER_OTHER: "other",
    TIER_READ_ONLY: "read only",
}

# The scope levels, the widest first (CR-17 A2, Microsoft Learn L3).
BREADTH_ORDER: tuple[str, ...] = ("root", "management_group", "subscription", "resource_group", "resource")

# The text of a scope level for a person (CR-17 A8).
SCOPE_LABELS: dict[str, str] = {
    "root": "root",
    "management_group": "management group",
    "subscription": "subscription",
    "resource_group": "resource group",
    "resource": "resource",
}

# The source of the tiers change access and full control (CR-17 R1).
TIER_SOURCE = (
    "https://learn.microsoft.com/azure/role-based-access-control/"
    "role-definitions#privileged-administrator-role-definition"
)

# The Microsoft pages that support the tiers (CR-17 X3). Do not add a page
# here unless you read what it says.
ORDERING_SOURCES: tuple[dict[str, str], ...] = (
    {
        "claim": (
            "Microsoft defines a privileged administrator role: a role with '*', "
            "'*/write' or '*/delete', or with a write or delete action on role "
            "assignments, role definitions or deny assignments. For the tier "
            "change access, ARRI uses only the write actions and elevateAccess. "
            "ARRI puts the tiers change access and full control above the other "
            "roles. A condition can limit the roles that a holder can assign. "
            "Then ARRI uses the limited tier, which is ARRI's choice."
        ),
        "url": TIER_SOURCE,
    },
    {
        "claim": (
            "Microsoft Defender for Cloud gives the severity High to its "
            "recommendations 'Privileged roles should not have permanent access "
            "at the subscription and resource group level' and 'Service "
            "Principals should not be assigned with administrative roles at the "
            "subscription and resource group level'."
        ),
        "url": (
            "https://learn.microsoft.com/azure/defender-for-cloud/"
            "recommendations-reference-identity-access"
        ),
    },
    {
        "claim": (
            "Microsoft Security Exposure Management gives the criticality High "
            "to an identity with a privileged Azure RBAC role at subscription "
            "scope, containing a critical resource (the rule 'Identity with "
            "Privileged Role')."
        ),
        "url": (
            "https://learn.microsoft.com/security-exposure-management/"
            "predefined-classification-rules-and-levels"
        ),
    },
)

# The ranking-basis line (CR-17 A9). The report, the CLI, the PDF and the
# GUI show it.
RANKING_BASIS_TEXT = (
    "Ranking: principals that can change access come first, then principals "
    "with full control, then principals that can change access only within a "
    "condition, then the rest, then principals that can only read. Inside "
    "each tier, a wider scope ranks higher, then more scopes of that width. "
    "Microsoft defines the first two tiers (privileged administrator roles) "
    "and the scope hierarchy; the limited tier, the read only tier and "
    "putting the tier before the scope are ARRI's choice. ARRI ranks standing "
    "access that is assigned directly: it does not expand group members, and "
    "it does not read PIM eligible assignments or deny assignments. It ranks "
    "by a condition only when the condition is a list of the roles that the "
    "holder can assign. Each other condition gets a label and does not change "
    "the rank."
)

# The notice when the read of the conditions in the role definitions failed
# (CR-20 N5). Each output of the scan shows it one time.
CONDITIONS_NOT_READ_TEXT = (
    "ARRI could not read the conditions inside role definitions, so a role "
    "that a condition limits can rank too high."
)

# The CLI, the GUI and the PDF show this number of principals first. The GUI
# can show more, up to DETAIL_LIMIT. The report file has the full detail of
# that many principals, and a short form of each principal (CR-22 S1, S2).
SHOWN_FIRST = 10
DETAIL_LIMIT = 50

# The sentence about equal ranks (CR-17 A4).
EQUAL_RANK_TEXT = "Equal rank means the same access by ARRI's keys."

# The text of a role that ARRI cannot classify (CR-17 A5).
NOT_CLASSIFIED_TEXT = "Not classified: review the actions"

# The rank keys, in order (CR-17 R1).
RANKING_KEYS: tuple[str, ...] = ("tier", "breadth", "spread")


def shown_line(shown: int, total: int, in_report: bool = True) -> str:
    """
    Tell how many of the principals a list shows (CR-22 S3). No principal
    gives an empty text.

    in_report is False for a report file that does not list all of them.
    """
    if total < 1:
        return ""
    if total == 1:
        return "Showing the only principal."
    if shown >= total:
        return f"Showing all {total} principals."
    line = f"Showing {shown} of {total} principals."
    return f"{line} The report file lists all of them." if in_report else line


def found_line(total: int) -> str:
    """Tell how many principals the scan found, when no list shows (CR-22 S3)."""
    if total < 1:
        return ""
    if total == 1:
        return "1 principal found. The report file lists it."
    return f"{total} principals found. The report file lists all of them."


def ranking_metadata() -> dict[str, Any]:
    """Make the "ranking" block of the report metadata (CR-17 R1)."""
    return {
        "basis_text": RANKING_BASIS_TEXT,
        "keys": list(RANKING_KEYS),
        "tier_source": TIER_SOURCE,
        # The sources of the ordering (CR-17 X3, J28). Only the report file
        # holds them.
        "sources": [{"claim": item["claim"], "url": item["url"]} for item in ORDERING_SOURCES],
    }


def access_tier(bucket: str) -> str:
    """
    Give the access tier of one classification bucket (CR-17 A1).

    The bucket alone does not prove that a role only reads. Thus the bucket
    read_only gives "other" here. See checked_tier.
    """
    return _TIER_OF_BUCKET.get(bucket, TIER_OTHER)


def checked_tier(bucket: str, check: Optional[ConditionCheck], basis: Optional[str] = None) -> str:
    """
    Give the access tier of a bucket after the check of the conditions.

    This is the only place where a condition changes a tier. It changes only
    the tier change_access (CR-20 N10).

    basis tells where the bucket comes from. A read_only bucket gets the tier
    read_only only when a Microsoft rule gives the bucket: each action ends
    with /read (CR-22 R2). With another basis, or without one, the tier
    stays "other", because the higher rank is the safe one.
    """
    tier = access_tier(bucket)
    if tier == TIER_CHANGE_ACCESS and check is not None and check.limited_tier:
        return check.limited_tier
    if bucket == "read_only" and basis == "microsoft_rule":
        return TIER_READ_ONLY
    return tier


def _tier_index(tier: str) -> int:
    return TIER_ORDER.index(tier) if tier in TIER_ORDER else len(TIER_ORDER)


def _breadth_index(scope_type: str) -> int:
    return BREADTH_ORDER.index(scope_type) if scope_type in BREADTH_ORDER else len(BREADTH_ORDER)


def classify_role(role_name: str, cfg: RiskConfig) -> str:
    """
    Returns the capability bucket for a given role name.

    If the role isn't in the taxonomy map, fall back to custom_or_unknown.
    """
    return cfg.role_taxonomy.get(role_name, DEFAULT_BUCKET)


# ---------------------------------------------------------------------------
# Assignments
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassifiedAssignment:
    record: RoleAssignmentRecord
    bucket: str
    triggering_action: str
    # Where the bucket comes from. See explain_role_basis in
    # role_taxonomy_generator. The defaults are for a role without a
    # definition: the bucket then comes from the taxonomy file, and that is
    # tool judgment.
    basis: str = "tool_judgment"
    source: Optional[str] = None
    classification_source: str = "taxonomy_file"

    @property
    def access_tier(self) -> str:
        return checked_tier(self.bucket, self.record.check, self.basis)

    @property
    def condition(self) -> Optional[dict[str, Any]]:
        """The value of the key "condition" in the outputs (CR-20 N12)."""
        return self.record.check.info if self.record.check else None

    @property
    def direct_user(self) -> bool:
        """True when Azure reports the principal type User (CR-17 F2)."""
        return self.record.principal_type == "User"


# Older code imports this name.
ScoredAssignment = ClassifiedAssignment


def _scope_key(scope: str) -> str:
    return (scope or "").strip().rstrip("/").lower()


def higher_access(
    first: tuple[str, Optional[dict[str, Any]]], second: tuple[str, Optional[dict[str, Any]]]
) -> tuple[str, Optional[dict[str, Any]]]:
    """
    Give the (tier, condition) pair with the higher tier (CR-20 N13, N24).

    With equal tiers, a pair with a condition wins over a pair without one.
    Else the first pair wins.
    """
    return min(first, second, key=lambda pair: (_tier_index(pair[0]), pair[1] is None))


def _higher_check(first: Optional[ConditionCheck], second: Optional[ConditionCheck]) -> Optional[ConditionCheck]:
    """Give the check that leaves the higher tier (CR-20 N22). No limit is the highest."""

    def key(check: Optional[ConditionCheck]) -> tuple[int, bool]:
        tier = check.limited_tier if check else None
        return _tier_index(tier or TIER_CHANGE_ACCESS), check is None or check.info is None

    return min(first, second, key=key)


def dedupe_records(records: Iterable[RoleAssignmentRecord]) -> list[RoleAssignmentRecord]:
    """
    Keep each role assignment once (CR-17 S4).

    The list of each subscription also gives the assignments at a management
    group or at root above it, with the same role assignment ID. This
    function keeps one record of each ID, and sets
    found_in_subscriptions to the sorted IDs of all subscriptions that gave
    it (lead ruling J2). A record without an ID stays as it is.

    A record with a known role wins over a record with an unknown role,
    because only its subscription has the role definition (CR-20 N32). If
    not, the check of the conditions with the higher tier wins (N22).
    """
    out: list[RoleAssignmentRecord] = []
    index: dict[str, int] = {}
    found: dict[int, set[str]] = {}
    for record in records:
        key = (record.assignment_id or "").strip().lower()
        subs = set(record.found_in_subscriptions or ((record.subscription_id,) if record.subscription_id else ()))
        if key and key in index:
            at = index[key]
            found[at] |= subs
            known, new_known = out[at].role_name != UNKNOWN_ROLE, record.role_name != UNKNOWN_ROLE
            if known == new_known:
                out[at] = replace(out[at], check=_higher_check(out[at].check, record.check))
            elif new_known:
                out[at] = record
            continue
        if key:
            index[key] = len(out)
        found[len(out)] = subs
        out.append(record)
    return [replace(r, found_in_subscriptions=tuple(sorted(found[i]))) for i, r in enumerate(out)]


def classify_records(records: list[RoleAssignmentRecord], cfg: RiskConfig) -> list[ClassifiedAssignment]:
    """
    Give the classification bucket of each record. The order stays.

    apply_classifications in main.py then adds the trigger, the basis and the
    source of each role.
    """
    out: list[ClassifiedAssignment] = []
    for r in records:
        in_taxonomy = r.role_name in cfg.role_taxonomy
        out.append(
            ClassifiedAssignment(
                record=r,
                bucket=classify_role(r.role_name, cfg),
                triggering_action="",
                classification_source="taxonomy_file" if in_taxonomy else "unknown",
            )
        )
    return out


# Older code imports this name.
score_records = classify_records


def assignment_order_key(a: ClassifiedAssignment) -> tuple:
    """The order of the assignments of one principal (CR-17 A6)."""
    return (
        _tier_index(a.access_tier),
        _breadth_index(a.record.scope_type),
        a.record.role_name.lower(),
        _scope_key(a.record.scope),
        a.record.scope,
    )


# ---------------------------------------------------------------------------
# Principals and the rank
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PrincipalAccess:
    principal_id: str
    principal_type: str
    access_tier: str
    breadth: str
    spread: int
    # The assignments in the A6 order.
    assignments: list[ClassifiedAssignment]
    # The sorted buckets other than the two tier buckets (CR-17 A7).
    capabilities: list[str]
    # Standard competition ranking over tier, breadth and spread (A4).
    rank: int = 0

    @property
    def assignment_count(self) -> int:
        return len(self.assignments)

    @property
    def rank_key(self) -> tuple[int, int, int]:
        """A smaller key ranks higher."""
        return (_tier_index(self.access_tier), _breadth_index(self.breadth), -self.spread)


def _principal_access(principal_id: str, principal_type: str, items: list[ClassifiedAssignment]) -> PrincipalAccess:
    ordered = sorted(items, key=assignment_order_key)
    tier = ordered[0].access_tier
    breadth = ordered[0].record.scope_type
    scopes = {
        _scope_key(a.record.scope)
        for a in ordered
        if a.access_tier == tier and a.record.scope_type == breadth
    }
    capabilities = sorted({a.bucket for a in ordered if a.bucket not in _TIER_OF_BUCKET})
    return PrincipalAccess(
        principal_id=principal_id,
        principal_type=principal_type,
        access_tier=tier,
        breadth=breadth,
        spread=len(scopes),
        assignments=ordered,
        capabilities=capabilities,
    )


def rank_principals(classified: list[ClassifiedAssignment]) -> list[PrincipalAccess]:
    """
    Group the assignments by principal and give each principal its rank.

    The list is in rank order. Inside one rank, the order is the principal
    ID. Call order_by_name when the display names are known: the names give
    the final order inside one rank (CR-17 A3 key 4).
    """
    grouped: dict[str, list[ClassifiedAssignment]] = {}
    types: dict[str, str] = {}
    for a in classified:
        pid = a.record.principal_id
        grouped.setdefault(pid, []).append(a)
        types.setdefault(pid, a.record.principal_type or "Unknown")

    principals = [_principal_access(pid, types[pid], items) for pid, items in grouped.items()]
    principals.sort(key=lambda p: (p.rank_key, p.principal_id.lower()))

    ranked: list[PrincipalAccess] = []
    previous: Optional[tuple[int, int, int]] = None
    rank = 0
    for position, p in enumerate(principals, 1):
        if p.rank_key != previous:
            rank = position
            previous = p.rank_key
        ranked.append(replace(p, rank=rank))
    return ranked


def order_by_name(principals: list[PrincipalAccess], names: dict[str, str]) -> list[PrincipalAccess]:
    """
    Sort by rank, then by display name (no case), then by principal ID.

    names: principal ID -> display name. The rank numbers do not change.
    """
    return sorted(
        principals,
        key=lambda p: (p.rank, str(names.get(p.principal_id, p.principal_id)).lower(), p.principal_id.lower()),
    )


def access_summary(principal: PrincipalAccess, member_count: Optional[int] = None) -> str:
    """
    Make the access summary of one principal, from facts only (CR-17 A8).

    Example: "Owner at subscription scope on 2 scopes". A group with a known
    member count gets "; group, N direct members".
    """
    first = principal.assignments[0]
    label = SCOPE_LABELS.get(principal.breadth, principal.breadth)
    text = f"{first.record.role_name} at {label} scope"
    if principal.spread > 1:
        text += f" on {principal.spread} scopes"
    if principal.access_tier == TIER_LIMITED:
        # CR-20 N15.
        text += ", limited by a condition"
    if principal.principal_type == "Group" and isinstance(member_count, int) and not isinstance(member_count, bool):
        text += f"; group, {member_count} direct members"
    return text


# ---------------------------------------------------------------------------
# Subscriptions and the Microsoft-rule flags (CR-17 R2, F1, F2)
# ---------------------------------------------------------------------------

# The role definition ID of the built-in Owner role.
OWNER_ROLE_ID = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"

# The Defender for Cloud page that names the two Azure Policy rules below
# (CR-22 O3).
OWNER_POLICY_SOURCE = (
    "https://learn.microsoft.com/azure/defender-for-cloud/recommendations-reference-identity-access"
)
POLICY_TOO_MANY_OWNERS = "A maximum of 3 owners should be designated for your subscription"
POLICY_SINGLE_OWNER = "There should be more than one owner assigned to your subscription"

# "Assign roles to groups, not users" (Microsoft Learn L7).
DIRECT_USER_SOURCE = (
    "https://learn.microsoft.com/azure/role-based-access-control/best-practices#assign-roles-to-groups-not-users"
)

OWNER_COUNT_NOTE = (
    "Owner count: the distinct principals with the built-in Owner role at the "
    "subscription or above it (management group, root). A group counts as one "
    "principal. A deleted principal (Identity not found) does not count. The "
    "Azure Policy count can be different."
)
NO_OWNER_TEXT = "No Owner that still exists is visible to this sign-in."
DIRECT_USER_NOTE = (
    "Direct user assignments: role assignments to a user, not to a group. "
    "Microsoft says: assign roles to groups, not users."
)

_OWNER_SCOPES = ("subscription", "management_group", "root")


def _is_owner(a: ClassifiedAssignment) -> bool:
    rd = (a.record.role_definition_id or "").rstrip("/").rsplit("/", 1)[-1].lower()
    return rd == OWNER_ROLE_ID


def owner_flags(owner_count: int) -> list[dict[str, str]]:
    """Give the owner flags of one subscription (CR-17 F1, F3)."""
    if owner_count > 3:
        name, policy = "too_many_owners", POLICY_TOO_MANY_OWNERS
    elif owner_count == 1:
        name, policy = "single_owner", POLICY_SINGLE_OWNER
    else:
        return []
    return [{"flag": name, "policy": policy, "basis": "microsoft_rule", "source": OWNER_POLICY_SOURCE}]


def subscription_summaries(
    classified: list[ClassifiedAssignment],
    selected_subs: list[dict[str, str]],
    resolutions: Optional[dict[str, str]] = None,
) -> list[dict[str, Any]]:
    """
    Give the R2 items of the scanned subscriptions, in name order.

    An assignment at a management group or at root counts in each
    subscription of its found_in_subscriptions (lead ruling J8). A principal
    counts in the tier column of its best tier in that subscription. The
    numbers are columns, not a rank.

    resolutions: principal ID -> resolution. A not_found principal does not
    count as an owner, because it does not exist (CR-22 O1). An unresolved
    principal counts. The other columns count each principal.
    """
    resolutions = resolutions or {}
    out = []
    for sub in selected_subs:
        sid = str(sub["id"])
        mine = [
            a
            for a in classified
            if sid.lower() in {s.lower() for s in (a.record.found_in_subscriptions or (a.record.subscription_id,))}
        ]
        best: dict[str, int] = {}
        for a in mine:
            pid = a.record.principal_id
            best[pid] = min(best.get(pid, len(TIER_ORDER)), _tier_index(a.access_tier))
        owners = {
            a.record.principal_id
            for a in mine
            if _is_owner(a)
            and a.record.scope_type in _OWNER_SCOPES
            and resolutions.get(a.record.principal_id) != NOT_FOUND
        }
        count = len(owners)
        out.append(
            {
                "id": sid,
                "name": sub["name"],
                "assignment_count": len(mine),
                "principal_count": len(best),
                "change_access_principals": sum(1 for v in best.values() if v == 0),
                "full_control_principals": sum(1 for v in best.values() if v == 1),
                "owner_count": count,
                "owner_flags": owner_flags(count),
                "direct_user_assignments": sum(1 for a in mine if a.direct_user),
            }
        )
    out.sort(key=lambda s: (str(s["name"]).lower(), s["id"]))
    return out


def owner_flag_text(sub: dict[str, Any]) -> str:
    """Give the owner flags of one R2 item as text, for example "single owner"."""
    flags = sub.get("owner_flags") or []
    names = [str(f.get("flag", "")).replace("_", " ") for f in flags if isinstance(f, dict)]
    return ", ".join(n for n in names if n) or "none"


# ---------------------------------------------------------------------------
# Orphaned assignments (CR-17 O)
# ---------------------------------------------------------------------------

ORPHAN_HEADING = "Assignments of deleted principals (Identity not found)"
ORPHAN_NOTE = (
    "Microsoft does not remove these automatically. They can still grant access "
    "while tokens are valid. ARRI lists an assignment here only when Microsoft "
    "Graph answered 'not found' for its principal as a user, a group and a "
    "service principal."
)
# "Identity not found" also shows for a principal that Microsoft Entra ID
# still replicates (CR-18 K8). Source: Microsoft Learn, Troubleshoot Azure
# RBAC, "Symptom - Role assignments with identity not found", cause 1.
ORPHAN_REPLICATION_TEXT = (
    '"Identity not found" also shows for a new principal while Microsoft Entra ID replicates it. '
    "If the principal is new, wait some minutes and scan again."
)
NO_ORPHANS_TEXT = "No assignments of deleted principals found."
ORPHAN_SOURCE = (
    "https://learn.microsoft.com/azure/role-based-access-control/"
    "role-assignments#role-assignments-with-identity-not-found"
)


# The text of an orphan without an assignment ID (CR-17 J19). Its
# remove_command is empty.
NO_ASSIGNMENT_ID_TEXT = "Assignment ID not available. Remove the assignment in the Azure portal."


# The text of an orphan with an assignment ID that is not safe in a shell
# command (CR-22 T4). Its remove_command is empty.
UNSAFE_ASSIGNMENT_ID_TEXT = (
    "The assignment ID has a character that a shell can read as a command. "
    "Remove the assignment in the Azure portal."
)
# The safe characters other than letters and digits. A name in Azure can have
# a space or a parenthesis. The quotes of the command make them safe.
_SAFE_ID_CHARACTERS = frozenset(" /._()@:,+~=#-")


def remove_command(assignment_id: str) -> str:
    """
    The removal command of one orphan (CR-17 O2). ARRI never runs it.

    An empty assignment ID gives an empty command (J19). An ID with a
    character that can start a shell command does the same (CR-22 T4),
    because a user copies this text into a terminal.
    """
    text = str(assignment_id or "")
    if not text.strip() or not all(c.isalnum() or c in _SAFE_ID_CHARACTERS for c in text):
        return ""
    return f'az role assignment delete --ids "{text}"'


# The command text of an orphan with the tenant ID in its assignment ID
# (CR-17 J12). The CLI, the PDF and the GUI show this text. The report file
# keeps the full command.
TENANT_ID_IN_REPORT_TEXT = "The full assignment ID is in the report file. It holds your tenant ID."


def display_orphan(orphan: dict[str, Any], tenant_ids: Iterable[str]) -> dict[str, Any]:
    """
    Give a copy of one orphan for the CLI, the PDF or the GUI (CR-17 J12, J19, CR-22 T4).

    The copy has "<tenant-id>" in place of the tenant ID in each text. When
    the assignment ID holds the tenant ID, the command becomes
    TENANT_ID_IN_REPORT_TEXT. An ID that is not safe in a shell gives
    UNSAFE_ASSIGNMENT_ID_TEXT. An empty command becomes NO_ASSIGNMENT_ID_TEXT.
    Each other orphan keeps its full command.
    """
    tenants = [t for t in tenant_ids if t]
    out = dict(orphan)
    in_id = holds_tenant_id(str(orphan.get("assignment_id", "")), tenants)
    for key, value in orphan.items():
        if isinstance(value, str):
            out[key] = mask_tenant(value, tenants)
    assignment_id = str(orphan.get("assignment_id") or "")
    if assignment_id.strip() and not remove_command(assignment_id):
        out["remove_command"] = UNSAFE_ASSIGNMENT_ID_TEXT
    elif in_id or holds_tenant_id(str(orphan.get("remove_command", "")), tenants):
        out["remove_command"] = TENANT_ID_IN_REPORT_TEXT
    elif not str(orphan.get("remove_command") or "").strip():
        out["remove_command"] = NO_ASSIGNMENT_ID_TEXT
    return out


def report_tenant_ids(report: dict[str, Any]) -> set[str]:
    """Find each tenant ID in a report file (CR-17 J12, J23, J33). See scope_utils.report_mask_ids."""
    return report_mask_ids(report)


def unresolved_line(count: int) -> str:
    """The count line of the unresolved principals (O3, J4)."""
    if count == 1:
        return "1 principal could not be checked; ARRI does not list it as an orphan."
    return f"{count} principals could not be checked; ARRI does not list them as orphans."


def orphan_note(orphans: list[Any]) -> list[str]:
    """
    Give the note of the orphan list (CR-18 K16).

    With orphans: ORPHAN_NOTE, then ORPHAN_REPLICATION_TEXT. With no orphan:
    NO_ORPHANS_TEXT only.
    """
    return [ORPHAN_NOTE, ORPHAN_REPLICATION_TEXT] if orphans else [NO_ORPHANS_TEXT]


def orphan_lines(orphans: list[dict[str, Any]], unresolved_count: int) -> list[str]:
    """Give the note lines of the orphan section (O3, O4), without the rows."""
    lines = orphan_note(orphans)
    if unresolved_count:
        lines.append(unresolved_line(unresolved_count))
    return lines


def orphaned_assignments(
    principals: list[PrincipalAccess],
    resolutions: dict[str, str],
    tenant_id: Optional[str] = None,
) -> list[dict[str, Any]]:
    """
    Give each assignment of a not_found principal (CR-17 O1).

    principals: all principals of the scan, in the final order.
    resolutions: principal ID -> resolution.
    tenant_id: the tenant of the sign-in, or None. It gives the scope
    display name "Tenant root group" (CR-17 S2, J12).
    """
    out = []
    for p in principals:
        if resolutions.get(p.principal_id) != "not_found":
            continue
        for a in p.assignments:
            r = a.record
            out.append(
                {
                    "assignment_id": r.assignment_id,
                    "principal_id": r.principal_id,
                    "principal_type": r.principal_type,
                    "role": r.role_name,
                    "role_definition_id": r.role_definition_id,
                    "scope": r.scope,
                    "scope_type": r.scope_type,
                    "scope_display_name": extract_scope_display_name(r.scope, r.scope_type, tenant_id),
                    "subscription_id": r.subscription_id,
                    "remove_command": remove_command(r.assignment_id),
                }
            )
    return out


# ---------------------------------------------------------------------------
# Principal resolution (CR-17 P)
# ---------------------------------------------------------------------------

RESOLVED = "resolved"
NOT_FOUND = "not_found"
UNRESOLVED = "unresolved"

# The name of a not_found principal: the Azure portal text (CR-17 P6, L5).
NOT_FOUND_NAME = "Identity not found"
# The label of an unresolved principal (CR-17 P6).
COULD_NOT_CHECK = "Could not check"

RESOLUTION_LABELS = {RESOLVED: "Resolved", NOT_FOUND: NOT_FOUND_NAME, UNRESOLVED: COULD_NOT_CHECK}


def resolution_label(resolution: Any) -> str:
    return RESOLUTION_LABELS.get(resolution, COULD_NOT_CHECK)


def member_count_text(count: Any) -> str:
    """The direct member count of a group as text (CR-17 P5)."""
    if isinstance(count, int) and not isinstance(count, bool):
        return f"{count} direct members"
    return "unknown direct members"

