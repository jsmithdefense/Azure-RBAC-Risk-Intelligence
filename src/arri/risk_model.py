from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from .config_loader import RiskConfig
from .models import RoleAssignmentRecord


# This is the full list of capability classifications, and the meaning of each
# one. This list is the only source of the names and the meanings. The analysis
# API and the MCP server both read it. The MCP server also sends it to the
# client. Thus a model cannot invent a classification.
#
# This sequence is NOT the severity order. The weights in
# config/risk_weights.json give the severity order. Sort by weight when you need
# the most severe classification first. Two orders existed before, and they
# disagreed with each other.
#
# The keys here must be the same as the keys of role_weights in
# config/risk_weights.json. tests/test_scoring.py makes sure of this.
CAPABILITY_BUCKETS: dict[str, str] = {
    "privilege_escalation": (
        "Can modify access control. A principal with this role can grant itself "
        "or others additional permissions, which makes it the highest-impact "
        "class of assignment."
    ),
    "resource_control_broad": (
        "Can create, modify, or delete resources of all types: the role keeps "
        "'*', '*/write' or '*/delete' after its notActions, but cannot assign "
        "roles. Microsoft lists these actions as privileged administrator "
        "access. Broad blast radius if the identity is compromised."
    ),
    # Weight 35, the same as resource_control_broad. This is tool judgment.
    # Two Microsoft sources rank this access high:
    # - Microsoft Security Exposure Management, predefined classification
    #   "Identity with Privileged Role" (criticality High). Its description
    #   names "read access to storage accounts and keyvaults".
    #   https://learn.microsoft.com/security-exposure-management/predefined-classification-rules-and-levels
    # - Microsoft cloud security benchmark v2, IM-8 "Restrict the exposure of
    #   credentials and secrets".
    #   https://learn.microsoft.com/security/benchmark/azure/mcsb-v2-identity-management
    "credential_access": (
        "Can get or reset a credential or a secret: a key, a SAS, a token, a "
        "connection string, an admin credential or a secret value. A "
        "credential or a secret is a key to other resources. With it, a "
        "caller can get access that the role itself does not show. Microsoft "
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
        "exfiltration risk."
    ),
    "data_read": (
        "Can read stored data through the data plane, but cannot change it. "
        "Relevant to data exfiltration risk."
    ),
    "read_only": (
        "Limited to metadata inspection. Cannot change resources or access "
        "control."
    ),
    "custom_or_unknown": (
        "Could not be classified from its permission set. Treat as unknown and "
        "review the action list manually."
    ),
}

DEFAULT_BUCKET = "custom_or_unknown"

# ---------------------------------------------------------------------------
# The label for the scores
# ---------------------------------------------------------------------------

# The weights and the thresholds are numbers that this tool sets. Microsoft
# publishes no numbers for them. Each report, the CLI and the PDF say so.
WEIGHTS_BASIS = "tool_judgment"

# These Microsoft pages support the ORDER of the scores: a privileged role is
# above a role that is not privileged. They do not give a number. Do not add
# a page here unless you read what it says.
ORDERING_SOURCES: tuple[dict[str, str], ...] = (
    {
        "claim": (
            "Microsoft defines a privileged administrator role: a role with '*', "
            "'*/write' or '*/delete', or with a write or delete action on role "
            "assignments, role definitions or deny assignments. ARRI puts these "
            "roles above the roles that are not privileged."
        ),
        "url": (
            "https://learn.microsoft.com/azure/role-based-access-control/"
            "role-definitions#privileged-administrator-role-definition"
        ),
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

SCORING_NOTES: tuple[str, ...] = (
    "The role weights, the scope weights and the severity thresholds are "
    "numbers that ARRI sets. The Microsoft sources support the order of the "
    "scores. They do not give the numbers.",
    "The principal-type modifiers are ARRI's own judgment. The Microsoft "
    "sources do not give them.",
    "The cumulative score (a sum per principal) is ARRI's own judgment. The "
    "Microsoft sources do not add the scores of one principal.",
)


def scoring_metadata(custom_weights: bool) -> dict:
    """
    Make the "scoring" block of the report metadata.

    The block tells the reader that the weights are tool judgment, which
    Microsoft pages support the order, and whether the run used a custom
    weights file. It never holds the path of that file.
    """
    return {
        "weights_basis": WEIGHTS_BASIS,
        "custom_weights": bool(custom_weights),
        "ordering_sources": [dict(source) for source in ORDERING_SOURCES],
        "notes": list(SCORING_NOTES),
    }


def scoring_label(scoring: dict) -> str:
    """
    Make the one-line scoring label from a "scoring" block.

    The CLI prints this line, and the PDF shows it. The input is the block of
    scoring_metadata, or metadata.scoring of a report file.
    """
    label = (
        "Scoring: the weights and the severity thresholds are tool judgment. "
        "ARRI sets these numbers. Microsoft does not give them."
    )
    if scoring.get("custom_weights") is True:
        label += " This run used custom weights (ARRI_RISK_WEIGHTS)."
    return label


def classify_role(role_name: str, cfg: RiskConfig) -> str:
    """
    Returns the capability bucket for a given role name.

    If the role isn't in the taxonomy map, fall back to custom_or_unknown.
    """
    return cfg.role_taxonomy.get(role_name, DEFAULT_BUCKET)


def score_assignment(record: RoleAssignmentRecord, cfg: RiskConfig) -> int:
    """
    Computes a risk score for a normalized RBAC assignment record.

    Score components:
      - role capability weight (taxonomy bucket)
      - scope weight (subscription/resource_group/resource)
      - principal modifier (User/Group/ServicePrincipal/ManagedIdentity/Unknown)
    """
    bucket = classify_role(record.role_name, cfg)

    role_weight = cfg.role_weights.get(bucket, cfg.role_weights.get(DEFAULT_BUCKET, 0))
    scope_weight = cfg.scope_weights.get(record.scope_type, 0)

    principal_type = record.principal_type or "Unknown"
    principal_mod = cfg.principal_modifiers.get(
        principal_type,
        cfg.principal_modifiers.get("Unknown", 0),
    )

    return int(role_weight + scope_weight + principal_mod)


SEVERITY_ORDER = ("Low", "Medium", "High", "Critical")


def _severity(score: int, thresholds: Dict[str, int]) -> str:
    """
    Converts a numeric score into a severity label.

    Thresholds are minimum scores.
    """
    if score >= thresholds["critical"]:
        return "Critical"
    if score >= thresholds["high"]:
        return "High"
    if score >= thresholds["medium"]:
        return "Medium"
    return "Low"


def severity_from_score(score: int, cfg: RiskConfig) -> str:
    """
    Converts the score of ONE assignment into a severity label.

    Use severity_thresholds. Do not use this function for the cumulative
    score of a principal. Use cumulative_severity() for that.
    """
    return _severity(score, cfg.severity_thresholds)


def cumulative_severity(
    cumulative_score: int,
    highest_severity: str,
    cfg: RiskConfig,
) -> str:
    """
    Converts the cumulative score of a principal into a severity label.

    The cumulative score is a sum of many assignments. Thus it has its own,
    higher thresholds (cumulative_severity_thresholds). Before, the
    thresholds for one assignment applied to the sum, and several small
    assignments added up to Critical.

    The result is never lower than the severity of the worst single
    assignment. A principal with one Critical assignment is Critical.
    """
    by_sum = _severity(cumulative_score, cfg.cumulative_severity_thresholds)
    return max(by_sum, highest_severity, key=SEVERITY_ORDER.index)


@dataclass(frozen=True)
class ScoredAssignment:
    record: RoleAssignmentRecord
    score: int
    severity: str
    bucket: str
    triggering_action: str
    # Where the bucket comes from. See explain_role_basis in
    # role_taxonomy_generator. The defaults are for a role without a
    # definition: the bucket then comes from the taxonomy file, and that is
    # tool judgment.
    basis: str = "tool_judgment"
    source: Optional[str] = None
    classification_source: str = "taxonomy_file"


@dataclass(frozen=True)
class PrincipalRiskSummary:
    principal_id: str
    principal_type: str
    cumulative_score: int
    cumulative_severity: str
    highest_assignment: ScoredAssignment
    risky_assignments: list[ScoredAssignment]


def score_records(records: list[RoleAssignmentRecord], cfg: RiskConfig) -> list[ScoredAssignment]:
    """
    Score a list of RoleAssignmentRecord objects and return highest risk first.
    """
    out: list[ScoredAssignment] = []

    for r in records:
        bucket = classify_role(r.role_name, cfg)
        s = score_assignment(r, cfg)
        in_taxonomy = r.role_name in cfg.role_taxonomy

        out.append(
            ScoredAssignment(
                record=r,
                score=s,
                severity=severity_from_score(s, cfg),
                bucket=bucket,
                triggering_action="",
                classification_source="taxonomy_file" if in_taxonomy else "unknown",
            )
        )

    out.sort(key=lambda x: x.score, reverse=True)
    return out


def summarize_principal_risk(
    scored_assignments: list[ScoredAssignment],
    cfg: RiskConfig,
) -> list[PrincipalRiskSummary]:
    """
    Group scored assignments by principal. Rank the principals by severity, then by score.
    """
    grouped: Dict[tuple[str, str], list[ScoredAssignment]] = {}

    for sa in scored_assignments:
        principal_id = sa.record.principal_id
        principal_type = sa.record.principal_type or "Unknown"
        key = (principal_id, principal_type)

        grouped.setdefault(key, []).append(sa)

    summaries: list[PrincipalRiskSummary] = []

    for (principal_id, principal_type), assignments in grouped.items():
        assignments.sort(key=lambda x: x.score, reverse=True)
        highest = assignments[0]
        cumulative_score = sum(a.score for a in assignments)
        principal_severity = cumulative_severity(cumulative_score, highest.severity, cfg)

        summaries.append(
            PrincipalRiskSummary(
                principal_id=principal_id,
                principal_type=principal_type,
                cumulative_score=cumulative_score,
                cumulative_severity=principal_severity,
                highest_assignment=highest,
                risky_assignments=assignments,
            )
        )

    # Sort by severity first (Critical at the top), then by score. Thus a
    # Critical principal with a low score stays above a Medium principal with
    # a high score. Python sorts are stable: equal keys keep their order.
    summaries.sort(
        key=lambda x: (SEVERITY_ORDER.index(x.cumulative_severity), x.cumulative_score),
        reverse=True,
    )
    return summaries