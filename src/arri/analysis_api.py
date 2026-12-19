"""
This module gives the RBAC analysis without questions to the user.

Some callers cannot answer an `input()` question. The MCP server, the tests and
future automation are examples. This module lets them do the same analysis that
the CLI does.

These are the design rules:

1. This module does not change `arri/main.py`. Thus the CLI operates as before.
   This module uses the same scan as the CLI: `main.run_scan`. It never
   calls `select_subscriptions_interactive` or `run_ai_enrichment`.
2. This module writes nothing to stdout. Some functions in the analysis call
   `print()`. The MCP stdio transport sends the JSON-RPC data on stdout. Thus
   other text on stdout makes that data bad. For this reason, each call to a
   function that prints is inside `_silenced()`. That function sends stdout to
   stderr.
3. Each result is a dict or a list of dicts, and JSON can hold it. Thus the
   caller can send the result directly to a structured-output channel.
4. This module only reads Azure. It never changes Azure. The only file
   that it writes is the local report file, and only when the caller asks
   for it (`run_analysis(save_report=True)`). It uses the same writer as the
   CLI.
"""

from __future__ import annotations

import contextlib
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from azure.core.exceptions import AzureError, ClientAuthenticationError
from azure.mgmt.authorization import AuthorizationManagementClient

from . import demo as _demo
from . import engine
from . import signin
from .config_loader import load_risk_config, print_weights_notice
from .main import (
    ScanResult,
    SubscriptionListError,
    SubscriptionReadError,
    get_group_member_count,
    is_sign_in_failure,
    resolve_principal,
    run_scan,
)
from .rbac_collector import (
    SubscriptionList,
    enumerate_subscriptions,
    read_role_definitions,
    skipped_count,
    skipped_line,
)
from .report_writer import report_assignment, write_report
from .role_conditions import RoleConditions
from .risk_model import (
    CAPABILITY_BUCKETS,
    CONDITIONS_NOT_READ_TEXT,
    DEFAULT_BUCKET,
    ClassifiedAssignment,
    PrincipalAccess,
    checked_tier,
    orphan_note,
)
from .role_taxonomy_generator import permission_lists, resolve_role_classification


# The error when no subscription is visible. The CLI and the MCP server show
# this text. The GUI compares with it and shows its own text (CR-14 K6a).
# When all visible subscriptions are in another state than Enabled, the line
# of skipped_line comes after it (CR-22 F3).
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
    try:
        with _silenced():
            available = list_subscriptions(credential)
    except ClientAuthenticationError:
        raise
    except AzureError as exc:
        raise SubscriptionListError(exc) from exc

    skipped = skipped_count(available)
    if not available:
        raise RuntimeError(f"{NO_SUBSCRIPTIONS_TEXT} {skipped_line(skipped)}".strip())

    if not subscription_ids:
        return available

    wanted = {s.strip().lower() for s in subscription_ids if s and s.strip()}
    selected = SubscriptionList((sub for sub in available if sub["id"].lower() in wanted), skipped)

    if not selected:
        visible = ", ".join(sub["id"] for sub in available)
        raise ValueError(
            f"None of the requested subscription ids are accessible. "
            f"Requested: {sorted(wanted)}. Visible: {visible}"
        )

    return selected


def _assignment_to_dict(sa: ClassifiedAssignment, tenant_id: Optional[str] = None) -> dict[str, Any]:
    """Change a ClassifiedAssignment to a dict that JSON can hold."""
    record = sa.record
    item = report_assignment(sa, tenant_id)
    # The result uses role_name. The report uses role (CR-17 R4).
    return {
        "role_name": record.role_name,
        "classification": sa.bucket,
        "access_tier": sa.access_tier,
        "condition": sa.condition,
        "triggering_action": sa.triggering_action or None,
        "basis": sa.basis,
        "source": sa.source,
        "classification_source": sa.classification_source,
        "scope": record.scope,
        "scope_type": record.scope_type,
        "scope_display_name": item["scope_display_name"],
        "subscription_id": record.subscription_id,
        "found_in_subscriptions": item["found_in_subscriptions"],
        "assignment_id": record.assignment_id,
        "direct_user": sa.direct_user,
    }


def _principal_to_dict(scan: ScanResult, principal: PrincipalAccess) -> dict[str, Any]:
    """Change one principal of the scan to a dict that JSON can hold."""
    pid = principal.principal_id
    return {
        "rank": principal.rank,
        "display_name": scan.name(pid),
        "principal_id": pid,
        "principal_type": principal.principal_type,
        "resolution": scan.resolution(pid),
        "group_member_count": scan.member_count(pid) if principal.principal_type == "Group" else None,
        "access_tier": principal.access_tier,
        "breadth": principal.breadth,
        "spread": principal.spread,
        "assignment_count": principal.assignment_count,
        "access_summary": scan.access_summary(principal),
        "capabilities": list(principal.capabilities),
        "assignments": [_assignment_to_dict(a, scan.tenant_id) for a in principal.assignments],
    }


def _resolver() -> tuple[Any, Any]:
    """Give the resolver and the member lookup of this mode."""
    if demo_mode():
        return _demo.resolve_principal, _demo.group_member_count
    return resolve_principal, get_group_member_count


def run_analysis(
    subscription_ids: Optional[list[str]] = None,
    *,
    top_n: int = 10,
    resolve_names: bool = True,
    progress: Optional[Callable[[float, float, str], None]] = None,
    save_report: bool = False,
    shown: Optional[int] = None,
) -> dict[str, Any]:
    """
    Run the full read-only RBAC analysis and return structured results.

    This is the single engine behind the MCP tools and the GUI. It does the
    same scan as the CLI (main.run_scan), minus every interactive step and
    minus AI enrichment.

    Args:
        subscription_ids: Subscription ids to analyze. None means all visible.
        top_n: How many principals to return, in rank order (CR-17 A3).
        resolve_names: Check each principal in Microsoft Graph. Without
            it, each principal is "unresolved" and ARRI lists no orphan.
        progress: Optional callback(current, total, message) for long runs.
        save_report: Write a report file with the top_n principals. The
            writer is the same as in the CLI. The result then also has
            report_id and report_path (an absolute path). If the write fails
            with OSError, both are None, and report_error tells why.
        shown: How many of the top_n principals the PDF of the report shows
            first. None means all of them. It changes only the report file
            (CR-22 S4).

    Returns:
        A JSON-serializable dict with the tenant summary, the subscriptions,
        the role classifications, the ranked principals and the orphaned
        assignments.
    """
    # v0.3.0 has no weights (CR-17 X2). Tell once on stderr, and continue.
    print_weights_notice()
    cfg = load_risk_config()

    credential = _credential()
    selected_subs = _resolve_target_subscriptions(credential, subscription_ids)
    tenant_id = None if demo_mode() else getattr(credential, "tenant_id", None)
    resolver, member_lookup = _resolver()

    scan = run_scan(
        selected_subs,
        credential,
        cfg,
        client_factory=_client_factory(),
        resolver=resolver,
        member_lookup=member_lookup,
        resolve=resolve_names,
        tenant_id=tenant_id if isinstance(tenant_id, str) else None,
        progress=progress,
        wrap=_silenced,
        subscriptions_skipped=skipped_count(selected_subs),
    )
    top_principals = scan.principals[:top_n]

    result = {
        "summary": {
            "subscriptions_analyzed": len(selected_subs),
            # The visible subscriptions that are not Enabled (CR-22 F3).
            "subscriptions_skipped": scan.subscriptions_skipped,
            "total_assignments": len(scan.records),
            "unique_roles_assigned": len(scan.taxonomies),
            "principals_found": len(scan.principals),
            "ai_enrichment": False,
            # The notice of CR-20 N5, or None.
            "condition_note": scan.condition_note,
        },
        "subscriptions": [dict(s) for s in scan.subscriptions],
        "role_classifications": [
            {
                "role_name": role,
                "classification": bucket,
                # From the role definition alone (CR-20 N13).
                "access_tier": scan.role_tier(role)[0],
                "condition": scan.role_tier(role)[1],
                "triggering_action": scan.actions.get(role) or None,
                "basis": scan.classifications.get(role, {}).get("basis"),
                "source": scan.classifications.get(role, {}).get("source"),
            }
            for role, bucket in sorted(scan.taxonomies.items())
        ],
        "principals": [_principal_to_dict(scan, p) for p in top_principals],
        "orphaned_assignments": [dict(o) for o in scan.orphans],
        # The client shows this note with the orphan list (CR-18 K16).
        "orphan_note": orphan_note(scan.orphans),
        "unresolved_principal_count": scan.unresolved_count,
    }

    if not demo_mode():
        # Tell the client which account the analysis used. The demo tenant
        # has no account.
        result["summary"]["signed_in_as"] = {
            "username": getattr(credential, "username", None),
            "tenant_id": tenant_id,
        }

    if save_report:
        try:
            report_path = Path(write_report(scan, top_principals, shown))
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


def most_access_principals(
    limit: int = 10,
    subscription_ids: Optional[list[str]] = None,
    *,
    resolve_names: bool = True,
    progress: Optional[Callable[[float, float, str], None]] = None,
) -> list[dict[str, Any]]:
    """
    Return the `limit` principals with the most access, in rank order: the
    tier, then the breadth, then the spread (CR-17 A3).

    Thin projection over run_analysis(). Thus the tools always agree.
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
    cfg = load_risk_config()
    credential = _credential()
    selected = _resolve_target_subscriptions(
        credential,
        [subscription_id] if subscription_id else None,
    )
    target_sub = selected[0]

    factory = _client_factory()
    authz = factory(credential, target_sub["id"])
    wanted = role_name.lower()
    try:
        definitions, conditions_read = read_role_definitions(
            factory,
            credential,
            target_sub["id"],
            authz,
            lambda found: {wanted} - {(getattr(d, "role_name", None) or "").strip().lower() for d in found},
        )
    except AzureError as exc:
        if is_sign_in_failure(exc):
            raise
        raise SubscriptionReadError(target_sub, exc, in_scan=False) from exc

    match = None
    available: list[str] = []
    for rd in definitions:
        current = (getattr(rd, "role_name", None) or "").strip()
        if not current:
            continue
        available.append(current)
        if current.lower() == wanted:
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
    check = RoleConditions(definitions).check(match.id)

    return {
        "role_name": match.role_name,
        "classification": classification,
        # From the role definition alone (CR-20 N13).
        "access_tier": checked_tier(classification, check, resolved["basis"]),
        "condition": check.info,
        "condition_note": None if conditions_read else CONDITIONS_NOT_READ_TEXT,
        "classification_source": resolved["classification_source"],
        "basis": resolved["basis"],
        "source": resolved["source"],
        "summary": CAPABILITY_BUCKETS.get(classification, CAPABILITY_BUCKETS[DEFAULT_BUCKET]),
        "triggering_action": resolved["trigger"] or None,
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
