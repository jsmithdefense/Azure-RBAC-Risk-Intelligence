from __future__ import annotations

import argparse
import contextlib
import sys
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, replace
from typing import Any, Callable, NoReturn, Optional

from azure.core.exceptions import AzureError, ClientAuthenticationError
from azure.mgmt.authorization import AuthorizationManagementClient

from . import signin
from .ai_enrichment import model_setup_note, run_ai_enrichment
from .config_loader import load_risk_config, print_weights_notice
from .models import UNKNOWN_ROLE
from .pdf_report import generate_pdf_report
from .rbac_collector import (
    collect_role_assignments,
    definition_guid,
    enumerate_subscriptions,
    read_role_definitions,
    select_subscriptions_interactive,
    skipped_count,
    skipped_line,
)
from .risk_model import (
    CONDITIONS_NOT_READ_TEXT,
    DEFAULT_BUCKET,
    DETAIL_LIMIT,
    DIRECT_USER_NOTE,
    DIRECT_USER_SOURCE,
    EQUAL_RANK_TEXT,
    NO_OWNER_TEXT,
    NOT_CLASSIFIED_TEXT,
    NOT_FOUND,
    NOT_FOUND_NAME,
    ORPHAN_HEADING,
    ORPHAN_SOURCE,
    OWNER_COUNT_NOTE,
    OWNER_POLICY_SOURCE,
    POLICY_SINGLE_OWNER,
    POLICY_TOO_MANY_OWNERS,
    RANKING_BASIS_TEXT,
    RESOLVED,
    SHOWN_FIRST,
    TIER_LABELS,
    TIER_ORDER,
    UNRESOLVED,
    access_summary,
    access_tier,
    checked_tier,
    classify_records,
    dedupe_records,
    higher_access,
    member_count_text,
    order_by_name,
    display_orphan,
    found_line,
    orphan_lines,
    orphaned_assignments,
    owner_flag_text,
    rank_principals,
    resolution_label,
    shown_line,
    subscription_summaries,
)
from .scope_utils import extract_scope_display_name, guid_group_names, mask_tenant
from .report_writer import write_report
from .role_conditions import RoleConditions
from .role_taxonomy_generator import resolve_role_classification


def build_runtime_taxonomy(records, definitions, analyst_taxonomy):
    """
    Build runtime classification data only for assigned roles.

    Each role goes through resolve_role_classification. That is the same
    code path as analysis_api.explain_role.
    - A role with a definition gets the bucket that its permissions give.
      The analyst taxonomy does not change it.
    - A role without a definition gets the bucket of the analyst taxonomy
      file, or custom_or_unknown.

    Returns:
        runtime_taxonomy: role_name -> bucket
        runtime_actions: role_name -> triggering action pattern
        runtime_classifications: role_name -> the full
            resolve_role_classification dict (bucket, trigger, basis,
            source, classification_source)
    """
    role_defs = {rd.role_name: rd for rd in definitions if getattr(rd, "role_name", None)}

    assigned_roles = {r.role_name for r in records}
    taxonomy = {}
    actions_map = {}
    classifications = {}

    for role in assigned_roles:
        out = resolve_role_classification(role_defs.get(role), role, analyst_taxonomy)
        taxonomy[role] = out["bucket"]
        actions_map[role] = out["trigger"]
        classifications[role] = out

    return taxonomy, actions_map, classifications


def apply_classifications(scored: list, actions: dict, classifications: dict) -> list:
    """
    Copy the trigger, basis and source of each role onto its assignments.

    classify_records only knows the bucket. This step adds the rest of the
    resolve_role_classification result.
    """
    out = []
    for sa in scored:
        info = classifications.get(sa.record.role_name)
        if info is None:
            out.append(replace(sa, triggering_action=actions.get(sa.record.role_name, "")))
            continue
        out.append(
            replace(
                sa,
                triggering_action=info["trigger"],
                basis=info["basis"],
                source=info["source"],
                classification_source=info["classification_source"],
            )
        )
    return out


# Microsoft Graph v1.0: the endpoint of each principal type (CR-17 P2). A
# managed identity is a service principal in Microsoft Entra ID.
GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_GRAPH_KINDS = ("users", "groups", "servicePrincipals")
_KIND_OF_TYPE = {
    "User": "users",
    "Group": "groups",
    "ServicePrincipal": "servicePrincipals",
    "ManagedIdentity": "servicePrincipals",
}
_SELECT = {
    "users": "displayName,userPrincipalName",
    "groups": "displayName",
    "servicePrincipals": "displayName,appId",
}
# The time limit of one Graph request, in seconds.
GRAPH_TIMEOUT = 15
# HTTP 429: the longest wait before the one retry, and the wait when
# Retry-After is absent or not a number of seconds (CR-17 J21).
GRAPH_RETRY_MAX_WAIT = 10.0
GRAPH_RETRY_DEFAULT_WAIT = 2.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Refuse each redirect of Microsoft Graph (CR-17 J20).

    The standard handler sends the request again to the new address, with
    the Authorization header. This handler makes no second request. urllib
    then raises HTTPError with the status code of the redirect. Thus the
    bearer token never goes to a second host.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _retry_wait(headers: Any) -> float:
    """Give the wait before the retry of a 429 reply, from Retry-After (J21)."""
    try:
        value = float(str(headers.get("Retry-After")).strip())
    except Exception:  # noqa: BLE001  (an absent or bad header gives the default)
        return GRAPH_RETRY_DEFAULT_WAIT
    if not math.isfinite(value) or value < 0:
        return GRAPH_RETRY_DEFAULT_WAIT
    return min(value, GRAPH_RETRY_MAX_WAIT)


def _graph_send(req: urllib.request.Request) -> tuple[int, bytes]:
    """
    Send one Graph request. Give (status, body).

    - The opener follows no redirect (J20). A 3xx reply gives its status.
    - HTTP 429: wait for Retry-After (at most 10 s), then send the request
      one more time (J21). A second 429 gives 429.
    - An HTTP error gives its status and an empty body.
    Each other failure (time-out, network error) raises an exception.
    """
    for attempt in range(2):
        opener = urllib.request.build_opener(_NoRedirectHandler)
        try:
            with opener.open(req, timeout=GRAPH_TIMEOUT) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                return int(status), resp.read()
        except urllib.error.HTTPError as exc:
            with contextlib.suppress(Exception):
                exc.close()
            if exc.code == 429 and attempt == 0:
                time.sleep(_retry_wait(exc.headers))
                continue
            return int(exc.code), b""
    return 429, b""


def graph_endpoint_order(principal_type: Any) -> list[str]:
    """
    Give the Graph endpoints to try for one principal (CR-17 P2, J3, J17).

    The endpoint of the type that Azure reported comes first. Then the other
    endpoints come in the fixed order users, groups, servicePrincipals. Only
    User, Group, ServicePrincipal and ManagedIdentity have endpoints. Each
    other type (ForeignGroup, Device, Unknown, empty, None or a new value)
    gives an empty list: ARRI sends no request, and the principal is
    "unresolved". A false orphan with a delete command is worse than a
    missed orphan (J17).
    """
    first = _KIND_OF_TYPE.get(principal_type) if isinstance(principal_type, str) else None
    if not first:
        return []
    return [first] + [k for k in _GRAPH_KINDS if k != first]


def _graph_token(credential: Any) -> str:
    """Give a delegated Graph token. Each failure raises an exception."""
    token = credential.get_token(GRAPH_SCOPE).token
    if not isinstance(token, str) or not token:
        raise ValueError("no Graph token")
    return token


def _graph_object(token: str, kind: str, principal_id: str) -> tuple[str, Any]:
    """
    Send one Graph request for one directory object.

    Give ("ok", object) for HTTP 200 with a JSON object, ("404", None) for
    HTTP 404, and ("other", None) for each other outcome.
    """
    url = (
        f"{GRAPH_BASE}/{kind}/{urllib.parse.quote(principal_id, safe='')}"
        f"?$select={_SELECT[kind]}"
    )
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        status, body = _graph_send(req)
        if status == 404:
            return ("404", None)
        if status != 200:
            return ("other", None)
        data = json.loads(body.decode("utf-8"))
    except Exception:  # noqa: BLE001  (each other outcome is "unresolved", P2)
        return ("other", None)
    if not isinstance(data, dict):
        return ("other", None)
    return ("ok", data)


def resolve_principal(
    credential: Any,
    principal_id: str,
    principal_type: Any,
) -> dict[str, str]:
    """
    Check one principal in Microsoft Graph (CR-17 P1 to P3, P6, J3).

    Give {"resolution": ..., "name": ...}:
    - "resolved": one endpoint answered HTTP 200 with a JSON object. The name
      is displayName, then userPrincipalName, then appId, then the ID.
    - "not_found": the three endpoints answered HTTP 404. The name is
      "Identity not found", the text of the Azure portal.
    - "unresolved": each other outcome (an HTTP error that is not 404, a
      time-out, a network error, a reply that is not a JSON object, no Graph
      token, an exception). The name is the ID.

    The function tries the endpoint of the reported type first, then the
    other two in the fixed order. It stops at the first HTTP 200. It needs
    one to three requests (and one retry for each HTTP 429, J21). A type
    without an endpoint gets no request and is "unresolved" (J17). It
    never raises an Exception.
    """
    kinds = graph_endpoint_order(principal_type)
    if not kinds:
        # A type without an endpoint is "unresolved", with no request (J17).
        return {"resolution": UNRESOLVED, "name": principal_id}
    try:
        token = _graph_token(credential)
    except Exception:  # noqa: BLE001  (no token is "unresolved", P2)
        return {"resolution": UNRESOLVED, "name": principal_id}

    outcomes = []
    for kind in kinds:
        outcome, data = _graph_object(token, kind, principal_id)
        if outcome == "ok":
            name = data.get("displayName") or data.get("userPrincipalName") or data.get("appId") or principal_id
            return {"resolution": RESOLVED, "name": str(name)}
        outcomes.append(outcome)

    if outcomes and all(o == "404" for o in outcomes):
        return {"resolution": NOT_FOUND, "name": NOT_FOUND_NAME}
    return {"resolution": UNRESOLVED, "name": principal_id}


def resolve_principal_name(
    credential: Any,
    principal_id: str,
    principal_type: str,
) -> str:
    """Give the display name of resolve_principal. Older code uses this name."""
    return resolve_principal(credential, principal_id, principal_type)["name"]


def get_group_member_count(
    credential: Any,
    group_id: str,
) -> Optional[int]:
    """
    Get the number of direct members of a group via Microsoft Graph
    (/groups/{id}/members/$count).

    Returns:
        The number of direct members, or None when the count is not known
        (CR-17 P5). A failure is never 0.
    """
    url = f"{GRAPH_BASE}/groups/{urllib.parse.quote(group_id, safe='')}/members/$count"

    try:
        token = _graph_token(credential)
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "text/plain",
                "ConsistencyLevel": "eventual",
            },
        )
        status, body = _graph_send(req)
        if status != 200:
            return None
        text = body.decode("utf-8").strip()
        if not text.isdigit():
            return None
        return int(text)
    except Exception:  # noqa: BLE001  (an unknown count is None, P5)
        return None


def print_subscription_table(subscriptions: list[dict[str, Any]]) -> None:
    """
    Print the subscription table (CR-17 R2). The numbers are columns, not a
    rank. The order is by name.
    """
    print("SUBSCRIPTIONS")
    print("=" * 110)
    print(
        f"{'Subscription':<34} {'Assignments':>11} {'Principals':>10} {'Change access':>13} "
        f"{'Full control':>12} {'Owners':>6} {'Direct user':>11}  Owner flags"
    )
    print("-" * 110)
    for sub in subscriptions:
        print(
            f"{sub['name']:<34} {sub['assignment_count']:>11} {sub['principal_count']:>10} "
            f"{sub['change_access_principals']:>13} {sub['full_control_principals']:>12} "
            f"{sub['owner_count']:>6} {sub['direct_user_assignments']:>11}  {owner_flag_text(sub)}"
        )
    print()
    print(OWNER_COUNT_NOTE)
    print(f"Owner flags: Azure Policy '{POLICY_TOO_MANY_OWNERS}' and '{POLICY_SINGLE_OWNER}'. Source: {OWNER_POLICY_SOURCE}")
    if any(sub["owner_count"] == 0 for sub in subscriptions):
        print(f"Owners 0: {NO_OWNER_TEXT}")
    print(f"{DIRECT_USER_NOTE} Source: {DIRECT_USER_SOURCE}")
    print()


def print_assigned_role_classifications(
    runtime_taxonomy: dict[str, str],
    runtime_actions: dict[str, str],
    role_access: Optional[dict[str, tuple]] = None,
) -> None:
    """
    Print each assigned role and the reason for its classification.

    The order is the order of the tiers, then the role name (CR-17 A1).
    role_access gives the tier of each role from its definition (CR-20 N13).
    """
    role_access = role_access or {}

    print("Assigned roles:")
    print()
    print(f"{'Role':<45} {'Classification':<28} {'Reason'}")
    print("-" * 90)

    rows = sorted(
        runtime_taxonomy.items(),
        key=lambda item: (
            TIER_ORDER.index(role_access.get(item[0], (access_tier(item[1]),))[0]),
            item[0].lower(),
        ),
    )

    for role, bucket in rows:
        trigger = runtime_actions.get(role, "") or "N/A"
        print(f"{role:<45} {bucket:<28} {trigger}")

    print()


def analyze_subscription(
    subscription_id: str,
    subscription_name: str,
    credential: Any,
    cfg,
    client_factory=None,
) -> tuple[list, dict, dict, dict, dict, bool]:
    """
    Analyze one subscription.

    client_factory makes the authorization client. None means
    AuthorizationManagementClient. Demo mode gives the fake demo client.

    Returns:
        (records, taxonomy, actions, classifications, role_access,
        conditions_read). See build_runtime_taxonomy for the dicts 2 to 4.
        role_access: role_name -> (tier, condition) from the role definition
        alone (CR-20 N13). conditions_read is False when the read of the
        conditions in the role definitions failed (CR-20 N5).
    """
    print(f"\nAnalyzing subscription: {subscription_name} ({subscription_id})")
    
    factory = client_factory or AuthorizationManagementClient
    authz = factory(credential, subscription_id)
    # Read the assignments first: the read of the role definitions must know
    # the roles that they use (CR-20 N30).
    records = collect_role_assignments(authz, subscription_id, {})
    used = {definition_guid(r.role_definition_id) for r in records if r.role_definition_id}
    definitions, conditions_read = read_role_definitions(
        factory, credential, subscription_id, authz, lambda found: used - {definition_guid(d.id) for d in found}
    )
    names = {definition_guid(d.id): d.role_name for d in definitions if d.id and d.role_name}
    records = [replace(r, role_name=names.get(definition_guid(r.role_definition_id), UNKNOWN_ROLE)) for r in records]

    runtime_taxonomy, runtime_actions, runtime_classifications = build_runtime_taxonomy(
        records,
        definitions,
        cfg.role_taxonomy,
    )

    # Check the conditions here, because a list of roles is valid only with
    # the role definitions of this subscription (CR-20 N8).
    conditions = RoleConditions(definitions)
    role_access: dict = {}
    for role, rd_id in {(r.role_name, r.role_definition_id) for r in records}:
        check = conditions.check(rd_id)
        basis = runtime_classifications[role]["basis"]
        access = (checked_tier(runtime_taxonomy[role], check, basis), check.info)
        role_access[role] = higher_access(role_access.get(role, access), access)
    records = [
        replace(r, check=conditions.check(r.role_definition_id, r.condition, r.condition_version)) for r in records
    ]

    print(f"  Found {len(records)} role assignments across {len(runtime_taxonomy)} roles")
    
    return records, runtime_taxonomy, runtime_actions, runtime_classifications, role_access, conditions_read


class AzureReadError(RuntimeError):
    """
    A read of Azure failed. The text is for the user (CR-22 F1, F5).

    The text gives only the HTTP status and the error code of Azure. It never
    has the Azure message, because that message can hold object IDs. The
    original exception is the __cause__.
    """


class SubscriptionListError(AzureReadError):
    """ARRI could not list the subscriptions (CR-22 F5, F6)."""

    def __init__(self, cause: AzureError) -> None:
        if isinstance(cause, ClientAuthenticationError):
            advice = "Sign in again."
        else:
            advice = "Check the network connection, or try again later."
        super().__init__(f"ARRI could not list the subscriptions: {_azure_reason(cause)}. {advice}")


class SubscriptionReadError(AzureReadError):
    """
    ARRI could not read one subscription (CR-22 F1, F4, F6).

    in_scan is False for the read of one role, outside a scan (F5).
    """

    def __init__(self, sub: dict[str, str], cause: AzureError, in_scan: bool = True) -> None:
        refused = isinstance(cause, ClientAuthenticationError)
        if not in_scan:
            advice = "Sign in again, or select a different subscription." if refused else "Try again later."
        elif refused:
            advice = "The scan stopped and wrote no report. Sign in again, or select other subscriptions."
        else:
            advice = (
                "The scan stopped and wrote no report. Select only subscriptions on which the account has "
                "Reader, or try again later."
            )
        super().__init__(
            f"ARRI could not read the subscription \"{sub['name']}\" ({sub['id']}): {_azure_reason(cause)}. {advice}"
        )


def is_sign_in_failure(exc: AzureError) -> bool:
    """
    Return True if the sign-in itself failed, before an answer of Azure
    (CR-22 F4). With an HTTP status, Azure refused one read: for example a
    subscription of a different tenant gives 401.
    """
    return isinstance(exc, ClientAuthenticationError) and not isinstance(getattr(exc, "status_code", None), int)


def _azure_reason(exc: AzureError) -> str:
    """Give "HTTP <status> <error code>", or the class name without a status (CR-22 F1)."""
    status = getattr(exc, "status_code", None)
    if not isinstance(status, int):
        return type(exc).__name__
    code = getattr(getattr(exc, "error", None), "code", None)
    # An error code is one word, for example AuthorizationFailed. Another
    # value can be a message, so it does not show.
    if isinstance(code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,99}", code):
        return f"HTTP {status} {code}"
    return f"HTTP {status}"


@dataclass
class ScanResult:
    """
    The result of one scan (run_scan). The CLI, the analysis API, the
    report writer and the MCP server all use it.
    """

    selected_subs: list
    # Each assignment once (CR-17 S4).
    records: list
    taxonomies: dict
    actions: dict
    classifications: dict
    classified: list
    # Each principal of the scan, in the final order (rank, name, ID).
    principals: list
    # principal ID -> {"resolution", "name", "member_count"}.
    facts: dict
    subscriptions: list
    orphans: list
    unresolved_count: int
    tenant_id: Optional[str] = None
    # role_name -> (tier, condition) from the role definition (CR-20 N13).
    role_access: dict = field(default_factory=dict)
    # CONDITIONS_NOT_READ_TEXT, or None when all reads were good (CR-20 N5).
    condition_note: Optional[str] = None
    # The number of visible subscriptions that are not Enabled (CR-22 F3).
    subscriptions_skipped: int = 0

    def role_tier(self, role: str) -> tuple:
        """
        Give the (tier, condition) of a role from its definition (CR-20 N13).

        Without role_access, the tier comes from the bucket and its basis
        (N33, CR-22 R3).
        """
        basis = self.classifications.get(role, {}).get("basis")
        return self.role_access.get(role) or (
            checked_tier(self.taxonomies.get(role, DEFAULT_BUCKET), None, basis),
            None,
        )

    def name(self, principal_id: str) -> str:
        return str(self.facts.get(principal_id, {}).get("name") or principal_id)

    def resolution(self, principal_id: str) -> str:
        return str(self.facts.get(principal_id, {}).get("resolution") or UNRESOLVED)

    def member_count(self, principal_id: str) -> Optional[int]:
        return self.facts.get(principal_id, {}).get("member_count")

    def access_summary(self, principal: Any) -> str:
        return access_summary(principal, self.member_count(principal.principal_id))

    def mask_ids(self) -> set[str]:
        """
        Give the values that the CLI shows as "<tenant-id>" (CR-17 J12, J23).

        This is the tenant ID of the sign-in. When the scan does not know
        it, each management-group name that is a GUID counts, because that
        group can be the tenant root group.
        """
        if self.tenant_id:
            return {self.tenant_id}
        return guid_group_names(r.scope for r in self.records)

    def mask(self, text: Any) -> str:
        """Put "<tenant-id>" in place of each value of mask_ids() in a text."""
        return mask_tenant(str(text), self.mask_ids())


class _SelectionItem:
    """One principal of the AI selection list of the CLI (CR-17 C1)."""

    def __init__(self, principal: Any, scan: "ScanResult") -> None:
        self.principal_id = principal.principal_id
        self.principal_type = principal.principal_type
        self.rank = principal.rank
        self.access_summary = scan.access_summary(principal)


def _checking_text(n: int, total: int) -> str:
    return f"Checking principals ({n} of {total})"


def run_scan(
    selected_subs: list,
    credential: Any,
    cfg: Any,
    *,
    client_factory: Any = None,
    resolver: Any = None,
    member_lookup: Any = None,
    resolve: bool = True,
    tenant_id: Optional[str] = None,
    progress: Optional[Callable[[float, float, str], None]] = None,
    wrap: Optional[Callable[[], Any]] = None,
    subscriptions_skipped: int = 0,
) -> ScanResult:
    """
    Do the scan: collect, keep each assignment once, classify, rank, and
    check each principal in Microsoft Graph.

    The CLI and analysis_api.run_analysis both call this function. Thus the
    two give the same ranking.

    - resolver(credential, id, type) gives {"resolution", "name"}. The
      default is resolve_principal (Microsoft Graph).
    - member_lookup(credential, group_id) gives an int or None. The default
      is get_group_member_count.
    - resolve=False makes no Graph call. Then each principal is unresolved.
    - progress(current, total, message) gets one call per subscription and
      one call per principal ("Checking principals (n of N)", CR-17 P4).
    - wrap() gives a context manager for each step that prints. The
      analysis API uses it to send the printed lines to stderr.
    - subscriptions_skipped goes to the result. It changes no step.

    When Azure refuses a read of one subscription, the scan stops with
    SubscriptionReadError (CR-22 F1): a result without that subscription
    would hide its principals. A failure of the sign-in itself goes to the
    caller (F4).
    """
    resolver = resolver or resolve_principal
    member_lookup = member_lookup or get_group_member_count
    wrap = wrap or contextlib.nullcontext
    total = float(len(selected_subs) + 1)
    step = 0.0

    def report(message: str) -> None:
        nonlocal step
        step += 1
        if progress:
            progress(step, total, message)

    collected: list = []
    taxonomies: dict = {}
    actions: dict = {}
    classifications: dict = {}
    role_access: dict = {}
    condition_note: Optional[str] = None
    for sub in selected_subs:
        report(f"Analyzing {sub['name']}")
        try:
            with wrap():
                records, taxonomy, acts, classes, access, conditions_read = analyze_subscription(
                    sub["id"], sub["name"], credential, cfg, client_factory=client_factory
                )
        except AzureError as exc:
            if is_sign_in_failure(exc):
                raise
            raise SubscriptionReadError(sub, exc) from exc
        collected.extend(records)
        taxonomies.update(taxonomy)
        actions.update(acts)
        classifications.update(classes)
        for role, pair in access.items():
            role_access[role] = higher_access(role_access.get(role, pair), pair)
        if not conditions_read:
            condition_note = CONDITIONS_NOT_READ_TEXT

    # An assignment at a management group or at root comes back from the
    # list of each subscription. Keep it once (CR-17 S4).
    records = dedupe_records(collected)
    # A role name that no record uses now is not an assigned role: one
    # subscription can know a role that an other one does not (CR-20 N36).
    assigned = {r.role_name for r in records}
    taxonomies, actions, classifications, role_access = (
        {role: value for role, value in data.items() if role in assigned}
        for data in (taxonomies, actions, classifications, role_access)
    )

    # Classify against the runtime taxonomy, not the static config taxonomy.
    # Each role went through resolve_role_classification.
    runtime_cfg = replace(cfg, role_taxonomy=taxonomies)
    classified = apply_classifications(classify_records(records, runtime_cfg), actions, classifications)
    ranked = rank_principals(classified)

    # Check every principal, not only the top N, because an orphan can be
    # anywhere in the list (CR-17 P4).
    total = float(len(selected_subs) + len(ranked))
    facts: dict = {}
    for n, p in enumerate(ranked, 1):
        report(_checking_text(n, len(ranked)))
        if not resolve:
            facts[p.principal_id] = {"resolution": UNRESOLVED, "name": p.principal_id, "member_count": None}
            continue
        with wrap():
            out = resolver(credential, p.principal_id, p.principal_type)
            resolution = out.get("resolution") if isinstance(out, dict) else None
            if resolution not in (RESOLVED, NOT_FOUND, UNRESOLVED):
                resolution = UNRESOLVED
            name = out.get("name") if isinstance(out, dict) else None
            if resolution == NOT_FOUND:
                name = NOT_FOUND_NAME
            elif resolution == UNRESOLVED or not name:
                name = p.principal_id
            count = None
            if p.principal_type == "Group" and resolution == RESOLVED:
                count = member_lookup(credential, p.principal_id)
                if isinstance(count, bool) or not isinstance(count, int):
                    count = None
        facts[p.principal_id] = {"resolution": resolution, "name": str(name), "member_count": count}

    names = {pid: f["name"] for pid, f in facts.items()}
    principals = order_by_name(ranked, names)
    resolutions = {pid: f["resolution"] for pid, f in facts.items()}

    return ScanResult(
        selected_subs=list(selected_subs),
        records=records,
        taxonomies=taxonomies,
        actions=actions,
        classifications=classifications,
        classified=classified,
        principals=principals,
        facts=facts,
        subscriptions=subscription_summaries(classified, selected_subs, resolutions),
        orphans=orphaned_assignments(principals, resolutions, tenant_id),
        unresolved_count=sum(1 for r in resolutions.values() if r == UNRESOLVED),
        tenant_id=tenant_id,
        role_access=role_access,
        condition_note=condition_note,
        subscriptions_skipped=subscriptions_skipped,
    )


def print_orphan_section(orphans: list, unresolved_count: int, tenant_ids: Any = None) -> None:
    """
    Print the orphan section (CR-17 O2 to O4). ARRI never runs a command.

    tenant_ids: a tenant ID, a set of values to mask, or None. The lines
    show "<tenant-id>" in place of each one (CR-17 J12, J23).
    """
    if isinstance(tenant_ids, str):
        tenants = [tenant_ids]
    else:
        tenants = [t for t in (tenant_ids or []) if t]
    orphans = [display_orphan(o, tenants) for o in orphans]
    print(ORPHAN_HEADING)
    print("=" * 90)
    for line in orphan_lines(orphans, unresolved_count):
        print(line)
    if orphans:
        print(f"Source: {ORPHAN_SOURCE}")
        print("Run the command of each assignment yourself to remove it. ARRI does not remove it.")
        print()
        for o in orphans:
            print(
                f"- {o['role']} | Scope = {o['scope']} ({o['scope_type']}) | "
                f"Principal = {o['principal_id']} ({o['principal_type'] or 'Unknown'})"
            )
            print(f"  {o['remove_command']}")
    print()


def print_principals(scan: ScanResult, principals: list) -> None:
    """Print the principal list (CR-17 C1): rank, name, resolution, access, capabilities."""
    print("Principals with the most access:")
    print()
    for p in principals:
        name = scan.name(p.principal_id)
        caps = ", ".join(p.capabilities) if p.capabilities else "none"
        print(
            scan.mask(
                f"Rank {p.rank} | {name} | {resolution_label(scan.resolution(p.principal_id))} | "
                f"{scan.access_summary(p)}"
            )
        )
        member = ""
        if p.principal_type == "Group":
            member = f" | Members = {member_count_text(scan.member_count(p.principal_id))}"
        print(
            f"  Type = {p.principal_type} | ID = {p.principal_id} | "
            f"Assignments = {p.assignment_count}{member} | Other capabilities = {caps}"
        )
        for a in p.assignments:
            r = a.record
            scope_display = extract_scope_display_name(r.scope, r.scope_type, scan.tenant_id)
            classification = a.bucket
            if a.bucket == DEFAULT_BUCKET:
                classification = f"{a.bucket} ({NOT_CLASSIFIED_TEXT})"
            # The CLI shows "<tenant-id>" in place of the tenant ID (J12, J23).
            print(
                scan.mask(
                    f"  - {r.role_name} | "
                    f"Tier = {TIER_LABELS.get(a.access_tier, a.access_tier)} | "
                    f"Action = {a.triggering_action or 'N/A'} | "
                    f"Classification = {classification} | "
                    f"Scope = {scope_display} ({r.scope_type}) | "
                    f"Sub = ...{r.subscription_id[-8:]}"
                )
            )
            if a.condition:
                print(scan.mask(f"    {a.condition['text']}"))
        print()
    print(EQUAL_RANK_TEXT)
    print()


def _fail(message: str) -> NoReturn:
    """Print one error message on stderr. Stop with exit code 1."""
    print(f"\nError: {message}", file=sys.stderr)
    sys.exit(1)


def _fail_sign_in(exc: ClientAuthenticationError) -> NoReturn:
    """Stop because Azure refused the sign-in: at the subscription list or in the scan (CR-22 F2)."""
    _fail(f"Azure did not accept the sign-in: {exc}")


def _login_command(tenant: str | None) -> None:
    """Do `arri login`: one browser sign-in. Print who signed in."""
    try:
        status = signin.login(tenant)
    except signin.SignInError as exc:
        _fail(str(exc))
    print(
        f"Signed in as {status['username']} (tenant {status['tenant_id']}). "
        "The sign-in stays until you run `arri logout`, or until Microsoft or "
        "the tenant ends it."
    )


def _logout_command() -> None:
    """Do `arri logout`: remove the saved sign-in."""
    try:
        removed = signin.logout()
    except signin.SignInError as exc:
        _fail(str(exc))
    print("Signed out." if removed else "Not signed in.")


def _sign_in_for_scan() -> Any:
    """
    Give the credential for a scan. Print who is signed in.

    A valid saved sign-in opens no browser. Otherwise one browser sign-in
    occurs. The run never opens the browser for a sign-in two times. A
    failure stops the run with one message and exit code 1.
    """
    try:
        if not signin.status()["signed_in"]:
            print("ARRI opens a browser for the Azure sign-in.")
        credential = signin.get_credential(interactive=True)
    except signin.SignInError as exc:
        _fail(str(exc))
    except ClientAuthenticationError as exc:
        _fail(f"Azure did not give a token for the sign-in: {exc}")

    print(f"Signed in as {credential.username} (tenant {credential.tenant_id}).")
    if not credential.saved:
        # Keep this note on one line. The cause can have more than one line.
        cause = " ".join(str(credential.storage_reason).split())
        print(
            "Note: encrypted token storage is not available on this machine. "
            f"The sign-in is not saved. It is for this run only. The cause: {cause}"
        )
    return credential


# A flag that v0.3.0 removed. ARRI does not change Azure (CR-18 K5).
REMOVED_FLAG = "--allow-remove-assignments"
REMOVED_FLAG_TEXT = f"{REMOVED_FLAG} was removed in v0.3.0. ARRI does not change Azure."


def _stop_on_removed_flag(argv: list[str]) -> None:
    """
    Stop with exit code 2 when the command line has the removed flag (CR-18 K5).

    This check comes before the parser, the sign-in and each call to Azure,
    Graph or a model. Thus the flag never starts a part of a scan.
    """
    if any(arg == REMOVED_FLAG or arg.startswith(REMOVED_FLAG + "=") for arg in argv):
        print(REMOVED_FLAG_TEXT, file=sys.stderr)
        sys.exit(2)


def _run() -> None:
    _stop_on_removed_flag(sys.argv[1:])
    parser = argparse.ArgumentParser(
        description=(
            "ARRI: Azure RBAC Risk Intelligence. Without a command, ARRI scans "
            "the subscriptions that you select. It signs in with a browser when "
            "no valid sign-in is saved."
        )
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress AI enrichment output; only print progress lines",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help=(
            "Run on the demo tenant in the package. No Azure sign-in and no "
            "Azure call. All IDs are placeholders."
        ),
    )
    commands = parser.add_subparsers(dest="command", title="commands", metavar="{login,logout,gui}")
    login_parser = commands.add_parser(
        "login",
        help="Sign in to Azure with a browser and save the sign-in.",
        description=(
            "Sign in to Azure with a browser. The token goes into the encrypted "
            "token cache of the operating system. The sign-in stays until you "
            "run `arri logout`, or until Microsoft or the tenant ends it."
        ),
    )
    login_parser.add_argument(
        "--tenant",
        metavar="TENANT",
        help=(
            "The id or the domain name of the tenant to sign in to. Without it, "
            "Microsoft selects the tenant. A personal Microsoft account usually "
            "needs --tenant."
        ),
    )
    commands.add_parser(
        "logout",
        help="Remove the saved sign-in.",
        description="Remove all tokens from the token cache of ARRI and delete the saved sign-in.",
    )
    gui_parser = commands.add_parser(
        "gui",
        help="Open the desktop GUI (needs the gui extra).",
        description=(
            "Open the ARRI desktop window: sign-in, subscriptions, scan, results, "
            "principal detail and PDF export. Install it with "
            'pipx install ".[gui]" or pip install ".[gui]".'
        ),
    )
    # The gui command has its own --demo flag. A different dest keeps it
    # apart from the --demo flag of the scan. Thus `arri gui --demo` works,
    # and `arri --demo gui` stays a usage error.
    gui_parser.add_argument(
        "--demo",
        dest="gui_demo",
        action="store_true",
        help=(
            "Open the GUI on the demo tenant in the package. No Azure sign-in "
            "and no Azure call. All IDs are placeholders."
        ),
    )
    args = parser.parse_args()

    if args.demo and args.command:
        # Demo mode uses no Azure sign-in. Thus a sign-in command with --demo
        # is a usage error (exit code 2). It changes no saved sign-in. For
        # the GUI, use `arri gui --demo`.
        parser.error(f"--demo cannot be used with the command {args.command}")

    if args.command == "gui":
        # Import the GUI only for this command. The import does not need
        # pywebview; launch() tells the user when it is not installed.
        from .gui.app import launch

        code = launch(demo=args.gui_demo)
        if code:
            sys.exit(code)
        return

    if args.command == "login":
        _login_command(args.tenant)
        return
    if args.command == "logout":
        _logout_command()
        return

    # v0.3.0 has no weights (CR-17 X2). Tell the user once when the old
    # variable is set, and continue. ARRI does not read that file.
    print_weights_notice()
    try:
        cfg = load_risk_config()
    except (OSError, ValueError) as exc:
        _fail(str(exc))

    if args.demo:
        # Demo mode: the demo module replaces each Azure part. Thus the run
        # builds no Azure credential and makes no Azure call.
        from . import demo

        print("DEMO MODE: ARRI reads the demo tenant in the package. It makes no Azure call.")
        credential = demo.DemoCredential()
        available_subs = demo.enumerate_subscriptions(credential)
        client_factory = demo.DemoAuthorizationClient
        resolver = demo.resolve_principal
        member_lookup = demo.group_member_count
        tenant_id = None
    else:
        credential = _sign_in_for_scan()
        try:
            available_subs = enumerate_subscriptions(credential)
        except AzureError as exc:
            if is_sign_in_failure(exc):
                _fail_sign_in(exc)
            raise SubscriptionListError(exc) from exc
        client_factory = AuthorizationManagementClient
        resolver = resolve_principal
        member_lookup = get_group_member_count
        tenant_id = getattr(credential, "tenant_id", None)

    # Tell the user early which AI model settings are missing. The note is
    # one line on stderr. It never stops the scan, also with --quiet.
    note = model_setup_note()
    if note:
        # Write the stdout text first. Thus the note is in its place when
        # stdout and stderr go to the same file.
        sys.stdout.flush()
        print(note, file=sys.stderr)

    if not available_subs:
        print("No active subscriptions found.")
        skipped = skipped_line(skipped_count(available_subs))
        if skipped:
            print(skipped)
        if not args.demo:
            # A sign-in with no --tenant can go to a tenant that has no
            # subscriptions. The message must tell the user what to do.
            print(
                "The subscriptions can be in a different tenant (directory) than the "
                "tenant of this sign-in. This is usual for a personal Microsoft account.\n"
                "Run `arri login --tenant TENANT`. TENANT is the tenant id or the "
                "domain name that the Azure portal shows."
            )
        sys.exit(1)
    
    try:
        selected_subs = select_subscriptions_interactive(available_subs)
    except EOFError:
        # End of input (a closed stdin) does not select all subscriptions.
        # An empty line does. Stop with exit code 1.
        print()
        _fail(
            "No input at the subscription question. ARRI stops. "
            "Give the numbers of the subscriptions, or 0 for all."
        )
    
    if not selected_subs:
        print("No subscriptions selected.")
        sys.exit(1)
    
    print(f"\nAnalyzing {len(selected_subs)} subscription(s)...\n")

    # The progress of the Graph checks (CR-17 P4). A terminal shows one line
    # that changes. Other output gets the last line only.
    tty = sys.stdout.isatty()

    def on_progress(current: float, total: float, message: str) -> None:
        if tty and message.startswith("Checking principals"):
            print(f"\r{message}", end="", flush=True)

    try:
        scan = run_scan(
            selected_subs,
            credential,
            cfg,
            client_factory=client_factory,
            resolver=resolver,
            member_lookup=member_lookup,
            tenant_id=tenant_id,
            progress=on_progress,
            subscriptions_skipped=skipped_count(available_subs),
        )
    except ClientAuthenticationError as exc:
        _fail_sign_in(exc)
    if scan.principals:
        if tty:
            print()
        else:
            count = len(scan.principals)
            print(_checking_text(count, count))

    # Print the tenant summary
    print()
    print("TENANT-LEVEL ACCESS SUMMARY")
    print("="*90)
    print(f"Subscriptions analyzed: {len(selected_subs)}")
    print(f"Role assignments: {len(scan.records)}")
    print(f"Unique roles: {len(scan.taxonomies)}")
    print()

    print_subscription_table(scan.subscriptions)

    top_principals = scan.principals[:SHOWN_FIRST]
    total_principals = len(scan.principals)

    if args.quiet:
        count_line = found_line(total_principals)
    else:
        print_assigned_role_classifications(scan.taxonomies, scan.actions, scan.role_access)
        print_principals(scan, top_principals)
        count_line = shown_line(len(top_principals), total_principals)
    if count_line:
        print(count_line)
        print()

    print_orphan_section(scan.orphans, scan.unresolved_count, scan.mask_ids())

    # The report file has the detail of more principals than the terminal
    # shows (CR-22 S3).
    report_path = write_report(scan, scan.principals[:DETAIL_LIMIT], shown=SHOWN_FIRST)
    # This line tells the user how ARRI ranks (CR-17 A9). Print it before
    # the AI step, also with --quiet.
    print(RANKING_BASIS_TEXT)
    if scan.condition_note:
        print(scan.condition_note)
    print(f"Report saved to {report_path}")
    names = {(p.principal_id, p.principal_type): scan.name(p.principal_id) for p in top_principals}
    run_ai_enrichment(
        report_path=report_path,
        top_principals=[_SelectionItem(p, scan) for p in top_principals],
        principal_names=names,
        selected_subs=selected_subs,
        quiet=args.quiet,
    )

    try:
        export_pdf = input("Export report as PDF? [y/N]: ").strip().lower()
    except EOFError:
        # End of input (a closed stdin) counts as N.
        print()
        export_pdf = "n"
    if export_pdf == "y":
        try:
            # The PDF reads only the report file. Thus the PDF also shows the
            # AI summaries that the AI step wrote into the file.
            pdf_path = generate_pdf_report(report_path)
            print(f"PDF report saved to {pdf_path}")
        except Exception as exc:
            print(f"Failed to generate PDF report: {exc}")


def main() -> None:
    """
    Start the CLI. The `arri` command calls this function.

    A RuntimeError stops the run with a short message and exit code 1.
    Ctrl-C at each point of the run stops it with one line and exit code
    130, the usual code for Ctrl-C. This includes a second Ctrl-C while
    ARRI handles the first one.
    """
    try:
        _run()
    except KeyboardInterrupt as e:
        # Only SignInCancelled has a text for the user.
        message = str(e) if isinstance(e, signin.SignInCancelled) else "The run was cancelled."
        print(f"\n{message}", file=sys.stderr)
        sys.exit(130)
    except RuntimeError as e:
        print(f"\nError: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()