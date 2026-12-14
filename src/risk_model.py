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
    Group scored assignments by principal and rank principals by cumulative risk score.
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

    summaries.sort(key=lambda x: x.cumulative_score, reverse=True)
    return summaries