"""
This module gives the RBAC analysis without questions to the user.

Some callers cannot answer an `input()` question. The MCP server, the tests and
future automation are examples. This module lets them do the same analysis that
the CLI does.

These are the design rules:

1. This module does not change `arri/main.py`. Thus the CLI operates as before.
   This module uses the same parts in a different sequence:
   `analyze_subscription`, `score_records`, `summarize_principal_risk` and
   others. It never calls `select_subscriptions_interactive`,
   `run_ai_enrichment` or the remediation engine.
2. This module writes nothing to stdout. Some functions in the analysis call
   `print()`. The MCP stdio transport sends the JSON-RPC data on stdout. Thus
   other text on stdout makes that data bad. For this reason, each call to a
   function that prints is inside `_silenced()`. That function sends stdout to
   stderr.
3. Each result is a dict or a list of dicts, and JSON can hold it. Thus the
   caller can send the result directly to a structured-output channel.
4. This module only reads Azure. It does not do remediation. The only file
   that it writes is the local report file, and only when the caller asks
   for it (`run_analysis(save_report=True)`). It uses the same writer as the
   CLI.
"""

from __future__ import annotations

import contextlib
import os
import sys
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from azure.mgmt.authorization import AuthorizationManagementClient

from . import demo as _demo
from . import engine
from . import signin
from .config_loader import load_risk_config
from .main import (
    analyze_subscription,
    apply_classifications,
    calculate_subscription_risk_scores,
    get_group_member_count,
    resolve_principal_name,
)
from .rbac_collector import enumerate_subscriptions
from .report_writer import write_report
from .scope_utils import extract_scope_display_name
from .risk_model import (
    CAPABILITY_BUCKETS,
    DEFAULT_BUCKET,
    PrincipalRiskSummary,
    ScoredAssignment,
    score_records,
    summarize_principal_risk,
)
from .role_taxonomy_generator import permission_lists, resolve_role_classification


# The error when no subscription is visible. The CLI and the MCP server show
# this text. The GUI compares with it and shows its own text (CR-14 K6a).
NO_SUBSCRIPTIONS_TEXT = (
    "No enabled Azure subscriptions are visible to this sign-in. "
    "Confirm that the account has Reader at subscription scope. To use a "
    "different account, do `arri logout` and then `arri login`."
)

# The switch of quiet_output(). It is set for one thread only.
_quiet = threading.local()


def _is_quiet() -> bool:
    """Tell if the current thread is in a quiet_output() block."""
    return bool(getattr(_quiet, "on", False))


@contextlib.contextmanager
def quiet_output() -> Iterator[None]:
    """
    Remove the printed lines of the analysis for the current thread.

    The GUI uses this block around a scan (CR-14 K7). The lines of the
    analysis (for example "Analyzing subscription" with the subscription ID)
    then go neither to stdout nor to stderr. The output of other threads
    does not change. The CLI and the MCP server do not use this block.
    """
    before = _is_quiet()
    _quiet.on = True
    try:
        yield
    finally:
        _quiet.on = before


class _QuietWriter:
    """
    A stream for sys.stdout that removes the text of a quiet thread.

    The text of each other thread goes to the target stream.
    """

    def __init__(self, target: Any) -> None:
        self._target = target

    def write(self, text: str) -> int:
        if _is_quiet():
            return len(text)
        return self._target.write(text)

    def flush(self) -> None:
        if not _is_quiet():
            self._target.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)


@contextlib.contextmanager
def _silenced() -> Iterator[None]:
    """
    Send stdout to stderr while the block operates.

    The analysis functions print progress lines. The MCP stdio transport sends
    the JSON-RPC data on stdout. Thus these lines would make that data bad. If
    the lines go to stderr, the server log still shows them, and stdout stays
    correct.

    In a quiet_output() block, the lines of the current thread go nowhere.
    """
    target: Any = _QuietWriter(sys.stderr) if _is_quiet() else sys.stderr
    with contextlib.redirect_stdout(target):
        yield


def demo_mode() -> bool:
    """
    Return True when ARRI_DEMO=1 is in the environment.

    In demo mode, each function in this module reads the demo tenant of the
    package. It builds no Azure credential and makes no Azure call. The
    function reads the environment at each call, so a test can set it.
    """
    return os.environ.get(_demo.DEMO_ENV, "").strip() == "1"


def _credential() -> Any:
    """
    Give the credential of the saved sign-in.

    A caller of this module has no user at a keyboard, so it must never open
    a browser. Thus the call is not interactive: with no valid sign-in, it
    raises signin.SignInError, and the text tells the user to do `arri login`.
    In demo mode, return the demo credential. It cannot get a token.
    """
    if demo_mode():
        return _demo.DemoCredential()
    return signin.get_credential(interactive=False)


def _client_factory() -> Any:
    """Return the class that makes the authorization client."""
    if demo_mode():
        return _demo.DemoAuthorizationClient
    return AuthorizationManagementClient


def _resolve_target_subscriptions(
    credential: Any,
    subscription_ids: Optional[list[str]],
) -> list[dict[str, str]]:
    """
    Select the subscriptions to analyze. Do not ask the user.

    This function replaces `select_subscriptions_interactive`. If you give no
    ids, the function analyzes each enabled subscription that you can see.
    """
    list_subscriptions = _demo.enumerate_subscriptions if demo_mode() else enumerate_subscriptions
    with _silenced():
        available = list_subscriptions(credential)

    if not available:
        raise RuntimeError(NO_SUBSCRIPTIONS_TEXT)

    if not subscription_ids:
        return available

    wanted = {s.strip().lower() for s in subscription_ids if s and s.strip()}
    selected = [sub for sub in available if sub["id"].lower() in wanted]

    if not selected:
        visible = ", ".join(sub["id"] for sub in available)
        raise ValueError(
            f"None of the requested subscription ids are accessible. "
            f"Requested: {sorted(wanted)}. Visible: {visible}"
        )

    return selected


def _assignment_to_dict(sa: ScoredAssignment) -> dict[str, Any]:
    """Change a ScoredAssignment to a dict that JSON can hold."""
    record = sa.record
    return {
        "role_name": record.role_name,
        "classification": sa.bucket,
        "score": sa.score,
        "severity": sa.severity,
        "triggering_action": sa.triggering_action or None,
        "basis": sa.basis,
        "source": sa.source,
        "classification_source": sa.classification_source,
        "scope": record.scope,
        "scope_type": record.scope_type,
        "scope_display_name": extract_scope_display_name(record.scope, record.scope_type),
        "subscription_id": record.subscription_id,
    }


def _principal_to_dict(
    principal: PrincipalRiskSummary,
    display_name: str,
    member_count: Optional[int] = None,
) -> dict[str, Any]:
    """Change a PrincipalRiskSummary to a dict that JSON can hold."""
    return {
        "display_name": display_name,
        "principal_id": principal.principal_id,
        "principal_type": principal.principal_type,
        "cumulative_score": principal.cumulative_score,
        "severity": principal.cumulative_severity,
        "assignment_count": len(principal.risky_assignments),
        "riskiest_role": principal.highest_assignment.record.role_name,
        "group_member_count": member_count,
        "assignments": [_assignment_to_dict(sa) for sa in principal.risky_assignments],
    }


def _enrich_principals(
    credential: Any,
    principals: list[PrincipalRiskSummary],
    resolve_names: bool,
) -> list[dict[str, Any]]:
    """
    Find the display name and the number of group members. Then make dicts.

    Each name needs one request to Microsoft Graph. Thus this step is optional.
    If a request fails, `resolve_principal_name` returns the id. Thus an absent
    Graph permission does not stop the analysis.
    """
    out: list[dict[str, Any]] = []
    name_lookup = _demo.principal_name if demo_mode() else resolve_principal_name
    member_lookup = _demo.group_member_count if demo_mode() else get_group_member_count

    for principal in principals:
        display_name = principal.principal_id
        member_count: Optional[int] = None

        if resolve_names:
            with _silenced():
                display_name = name_lookup(
                    credential,
                    principal.principal_id,
                    principal.principal_type,
                )
                if principal.principal_type == "Group":
                    member_count = member_lookup(
                        credential,
                        principal.principal_id,
                    )

        out.append(_principal_to_dict(principal, display_name, member_count))

    return out


def run_analysis(
    subscription_ids: Optional[list[str]] = None,
    *,
    top_n: int = 10,
    resolve_names: bool = True,
    progress: Optional[Callable[[float, float, str], None]] = None,
    save_report: bool = False,
) -> dict[str, Any]:
    """
    Run the full read-only RBAC analysis and return structured results.

    This is the single engine behind all three MCP tools. It mirrors the
    collect -> score -> summarize sequence in `main.main()`, minus every
    interactive step and minus AI enrichment.

    Args:
        subscription_ids: Subscription ids to analyze. None means all visible.
        top_n: How many principals to return, ranked by severity first, then by
            cumulative score.
        resolve_names: Resolve principal ids to display names via Graph.
        progress: Optional callback(current, total, message) for long runs.
        save_report: Write a report file with the top_n principals. The
            writer is the same as in the CLI. The result then also has
            report_id and report_path (an absolute path). If the write fails
            with OSError, both are None, and report_error tells why.

    Returns:
        A JSON-serializable dict with tenant summary, subscription ranking,
        role classifications, and ranked principals.
    """
    # Read the weights first. Thus a bad ARRI_RISK_WEIGHTS file stops the
    # analysis before the first Azure call.
    cfg = load_risk_config()

    credential = _credential()
    selected_subs = _resolve_target_subscriptions(credential, subscription_ids)

    # One step per subscription, plus scoring and name resolution.
    total_steps = len(selected_subs) + 2
    step = 0

    def report(message: str) -> None:
        nonlocal step
        step += 1
        if progress:
            progress(float(step), float(total_steps), message)

    all_records: list = []
    all_taxonomies: dict[str, str] = {}
    all_actions: dict[str, str] = {}
    all_classifications: dict[str, dict[str, Any]] = {}

    for sub in selected_subs:
        report(f"Analyzing {sub['name']}")
        with _silenced():
            records, taxonomy, actions, classifications = analyze_subscription(
                sub["id"],
                sub["name"],
                credential,
                cfg,
                client_factory=_client_factory(),
            )
        all_records.extend(records)
        all_taxonomies.update(taxonomy)
        all_actions.update(actions)
        all_classifications.update(classifications)

    report("Scoring assignments")

    # Score against the runtime taxonomy, not the static config taxonomy. Each
    # role went through resolve_role_classification. This is what main.py
    # does.
    runtime_cfg = replace(cfg, role_taxonomy=all_taxonomies)
    scored = score_records(all_records, runtime_cfg)
    scored = apply_classifications(scored, all_actions, all_classifications)

    principal_summaries = summarize_principal_risk(scored, runtime_cfg)
    top_principals = principal_summaries[:top_n]

    report("Resolving principal names")
    principals = _enrich_principals(credential, top_principals, resolve_names)

    with _silenced():
        subscription_risks = calculate_subscription_risk_scores(scored, selected_subs)

    result = {
        "summary": {
            "subscriptions_analyzed": len(selected_subs),
            "total_assignments": len(all_records),
            "unique_roles_assigned": len(all_taxonomies),
            "principals_found": len(principal_summaries),
            "ai_enrichment": False,
        },
        "subscriptions": [
            {"id": sub["id"], "name": sub["name"]} for sub in selected_subs
        ],
        "subscription_risk_ranking": subscription_risks,
        "role_classifications": [
            {
                "role_name": role,
                "classification": bucket,
                "triggering_action": all_actions.get(role) or None,
                "basis": all_classifications.get(role, {}).get("basis"),
                "source": all_classifications.get(role, {}).get("source"),
            }
            for role, bucket in sorted(all_taxonomies.items())
        ],
        "principals": principals,
    }

    if not demo_mode():
        # Tell the client which account the analysis used. The demo tenant
        # has no account.
        result["summary"]["signed_in_as"] = {
            "username": credential.username,
            "tenant_id": credential.tenant_id,
        }

    if save_report:
        # Give the writer the names and the member counts that the step above
        # found. Thus the report and the result agree.
        names = {(p["principal_id"], p["principal_type"]): p["display_name"] for p in principals}
        member_counts = {
            p["principal_id"]: p["group_member_count"]
            for p in principals
            if p["group_member_count"] is not None
        }
        try:
            report_path = Path(
                write_report(
                    selected_subs=selected_subs,
                    all_records=all_records,
                    all_taxonomies=all_taxonomies,
                    all_actions=all_actions,
                    subscription_risks=subscription_risks,
                    top_principals=top_principals,
                    principal_names=names,
                    group_member_counts=member_counts,
                    custom_weights=cfg.custom_weights,
                )
            )
        except OSError as exc:
            # The analysis is still correct. Thus give it, and tell why no
            # report file exists.
            result["report_id"] = None
            result["report_path"] = None
            result["report_error"] = (
                f"The report could not be written to the folder {engine.reports_dir()}: {exc}. "
                f"Set {engine.REPORTS_DIR_ENV} to a folder that the server can write."
            )
        else:
            result["report_id"] = report_path.stem
            result["report_path"] = str(report_path.resolve())

    return result


def get_high_risk_principals(
    limit: int = 10,
    subscription_ids: Optional[list[str]] = None,
    *,
    resolve_names: bool = True,
    progress: Optional[Callable[[float, float, str], None]] = None,
) -> list[dict[str, Any]]:
    """
    Return the top `limit` riskiest principals. The rank is by severity first
    (Critical, High, Medium, Low), then by cumulative score.

    Thin projection over run_analysis() so both tools always agree on scoring.
    """
    if limit < 1:
        raise ValueError("limit must be 1 or greater")

    result = run_analysis(
        subscription_ids,
        top_n=limit,
        resolve_names=resolve_names,
        progress=progress,
    )
    return result["principals"]


def explain_role(
    role_name: str,
    subscription_id: Optional[str] = None,
) -> dict[str, Any]:
    """
    Explain what an Azure role can do, without running a full analysis.

    Looks the role definition up in Azure, classifies it with the same
    capability inference the analyzer uses, and returns its permissions plus a
    plain-English summary. No AI call.

    Args:
        role_name: Role display name, e.g. "Contributor". Case-insensitive.
        subscription_id: Subscription to resolve the definition against.
            Defaults to the first visible subscription.
    """
    if not role_name or not role_name.strip():
        raise ValueError("role_name is required")

    role_name = role_name.strip()
    # Read the weights first, as run_analysis does.
    cfg = load_risk_config()
    credential = _credential()
    selected = _resolve_target_subscriptions(
        credential,
        [subscription_id] if subscription_id else None,
    )
    target_sub = selected[0]

    authz = _client_factory()(credential, target_sub["id"])
    scope = f"/subscriptions/{target_sub['id']}"

    match = None
    available: list[str] = []
    for rd in authz.role_definitions.list(scope):
        current = (getattr(rd, "role_name", None) or "").strip()
        if not current:
            continue
        available.append(current)
        if current.lower() == role_name.lower():
            match = rd
            break

    if match is None:
        suggestions = [r for r in available if role_name.lower() in r.lower()][:5]
        raise ValueError(
            f"Role '{role_name}' was not found in subscription "
            f"{target_sub['name']} ({target_sub['id']})."
            + (f" Did you mean: {', '.join(suggestions)}?" if suggestions else "")
        )

    # A permission block is a dict on the demo tenant and an SDK object on a
    # real tenant. permission_lists reads the two shapes.
    permissions = permission_lists(match)

    # Classify exactly as the analyzer does. This is the same function that
    # main.build_runtime_taxonomy calls. The definition is given, so the
    # bucket comes from the permissions.
    resolved = resolve_role_classification(match, match.role_name, cfg.role_taxonomy)
    classification = resolved["bucket"]
    role_weight = cfg.role_weights.get(classification)

    return {
        "role_name": match.role_name,
        "classification": classification,
        "classification_source": resolved["classification_source"],
        "basis": resolved["basis"],
        "source": resolved["source"],
        "summary": CAPABILITY_BUCKETS.get(classification, CAPABILITY_BUCKETS[DEFAULT_BUCKET]),
        "triggering_action": resolved["trigger"] or None,
        "role_weight": role_weight,
        "is_builtin": getattr(match, "role_type", None) == "BuiltInRole",
        "description": getattr(match, "description", None),
        "permissions": {
            "actions": permissions["actions"],
            "not_actions": permissions["not_actions"],
            "data_actions": permissions["data_actions"],
            "not_data_actions": permissions["not_data_actions"],
        },
        "evaluated_in_subscription": {
            "id": target_sub["id"],
            "name": target_sub["name"],
        },
    }
