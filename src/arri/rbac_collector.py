import os
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from azure.mgmt.authorization import AuthorizationManagementClient

from .models import UNKNOWN_ROLE, RoleAssignmentRecord
from .role_taxonomy_generator import _value
from .scope_utils import classify_scope

class SubscriptionList(List[Dict[str, str]]):
    """
    A list of subscriptions. skipped is the number of visible subscriptions
    that are not in the list, because their state is not Enabled (CR-22 F3).
    """

    def __init__(self, items: Iterable[Dict[str, str]] = (), skipped: int = 0) -> None:
        super().__init__(items)
        self.skipped = skipped


def skipped_count(subscriptions: Any) -> int:
    """Give the skipped number of a subscription list. A plain list gives 0."""
    return int(getattr(subscriptions, "skipped", 0) or 0)


def skipped_line(count: int) -> str:
    """Give the text about the skipped subscriptions, or "" with 0 (CR-22 F3)."""
    if count < 1:
        return ""
    if count == 1:
        return "1 subscription is not listed, because its state is not Enabled. ARRI does not scan it."
    return f"{count} subscriptions are not listed, because their state is not Enabled. ARRI does not scan them."


def enumerate_subscriptions(credential: Any) -> SubscriptionList:
    """
    Enumerate all subscriptions accessible to the credential.
    
    Returns:
        List of dicts with 'id', 'name', 'state' keys. Only the Enabled
        subscriptions are in it. Its attribute skipped counts the others.
    """
    from azure.mgmt.subscription import SubscriptionClient
    
    sub_client = SubscriptionClient(credential)
    subscriptions = SubscriptionList()
    
    for sub in sub_client.subscriptions.list():
        if sub.state == "Enabled":  # Only include active subscriptions
            subscriptions.append({
                'id': sub.subscription_id,
                'name': sub.display_name,
                'state': sub.state
            })
        else:
            subscriptions.skipped += 1
    
    return subscriptions


def select_subscriptions_interactive(
    available_subs: List[Dict[str, str]]
) -> List[Dict[str, str]]:
    """
    Present subscriptions to user and let them choose which to analyze.
    
    Returns:
        Selected subscriptions (or all if user chooses that option)
    """
    print("\nAvailable subscriptions:")
    print(f"{'No':<5} {'Name':<50} {'ID':<40} {'State'}")
    print("-" * 100)
    
    for idx, sub in enumerate(available_subs, 1):
        print(f"[{idx}]{'':<3} {sub['name']:<50} {sub['id']:<40} {sub['state']}")
    
    print(f"\n[0]    Analyze all subscriptions")
    print()
    skipped = skipped_line(skipped_count(available_subs))
    if skipped:
        print(skipped)
        print()
    
    choice = input("Select subscriptions to analyze (comma-separated numbers, or 0 for all): ").strip()
    
    # 0 or an empty line selects all subscriptions.
    if choice == "0" or not choice:
        return available_subs
    
    try:
        indices = [int(x.strip()) for x in choice.split(",")]
        selected = [available_subs[i - 1] for i in indices if 1 <= i <= len(available_subs)]
        return selected if selected else available_subs
    except (ValueError, IndexError):
        print("Invalid selection, analyzing all subscriptions.")
        return available_subs

def get_subscription_id() -> str:
    sub_id = os.environ.get("AZURE_SUBSCRIPTION_ID")
    if not sub_id:
        raise RuntimeError(
            "AZURE_SUBSCRIPTION_ID is not set. Set it to the id of the Azure "
            "subscription. The Azure portal shows the id on the Subscriptions page."
        )
    return sub_id


# Only this API version gives the condition of a permission block of a role
# definition. The model of the default version (2022-04-01) in
# azure-mgmt-authorization has no such field (CR-20 N3).
CONDITIONS_API_VERSION = "2022-05-01-preview"


# The four action lists of a permission block, as (export key, SDK key).
_ACTION_LISTS = (
    ("actions", "actions"),
    ("notActions", "not_actions"),
    ("dataActions", "data_actions"),
    ("notDataActions", "not_data_actions"),
)


def _is_complete(definition: Any) -> bool:
    """
    Tell if a role definition has the data that ARRI needs (CR-20 N30).

    A permission block with None for all four lists has no data. An empty
    list is valid data (N38).
    """
    if not all(getattr(definition, name, None) for name in ("id", "role_name", "permissions")):
        return False
    return all(any(_value(block, *keys) is not None for keys in _ACTION_LISTS) for block in definition.permissions)


def read_role_definitions(
    client_factory: Any,
    credential: Any,
    subscription_id: str,
    authz: Any,
    absent: Callable[[List[Any]], Set[str]],
) -> Tuple[List[Any], bool]:
    """
    Read the role definitions of one subscription (CR-20 N3, N30, N36, N37).

    Give (definitions, conditions_read). The definitions come from the
    preview API version. If that read fails, they come from authz, the
    client with the default API version, and conditions_read is False. A
    failure of the default read goes to the caller.

    absent(definitions) gives the roles that the caller needs and that the
    definitions do not have. An incomplete preview reply is a failed read: a
    definition without its data, or a necessary role that only the default
    reply has. ARRI then adds each complete preview definition that the
    default reply does not have: a role must not become unknown, and rank too
    low, because of the fallback. A role that is absent from both replies is
    not a failure.
    """
    scope = f"/subscriptions/{subscription_id}"
    definitions: List[Any] = []
    complete: List[Any] = []
    try:
        preview = client_factory(credential, subscription_id, api_version=CONDITIONS_API_VERSION)
        definitions = list(preview.role_definitions.list(scope))
        complete = [d for d in definitions if _is_complete(d)]
    except Exception:  # noqa: BLE001
        # Each exception counts, on purpose. Microsoft can change or remove a
        # preview version at any time, and the form of that failure is not
        # known (HTTP error, bad reply, an SDK without the version). The
        # conditions only add data, so their read must never stop a scan. A
        # real problem, for example with the sign-in, occurs again in the
        # default read below, and that one has no handler. No text of the
        # exception goes to an output: the caller shows a fixed notice (N5).
        pass
    # Azure always has the built-in roles. Thus an empty reply is a failed
    # read. If ARRI used it, each role would be unknown and rank too low.
    missing: Set[str] = set()
    if definitions and len(complete) == len(definitions):
        missing = absent(definitions)
        if not missing:
            return definitions, True
    default = list(authz.role_definitions.list(scope))
    if missing and missing <= absent(default):
        return definitions, True
    known = {definition_guid(d.id) for d in default}
    return default + [d for d in complete if definition_guid(d.id) not in known], False


def build_role_definition_lookup(
    authz: AuthorizationManagementClient, subscription_id: str
) -> Dict[str, str]:
    """
    Returns a dict mapping full role_definition_id -> role_name.

    Azure role assignments DO NOT store role names. This lookup converts Azure API output into a normalized RBAC record.
    """
    definitions = authz.role_definitions.list(f"/subscriptions/{subscription_id}")
    return {rd.id: rd.role_name for rd in definitions if rd.id and rd.role_name}


def definition_guid(role_definition_id: str) -> str:
    """Give the GUID at the end of a role definition ID, in lower case."""
    return (role_definition_id or "").rstrip("/").rsplit("/", 1)[-1].lower()


def _by_guid(role_lookup: Dict[str, str]) -> Dict[str, str]:
    """
    Give the role names by role definition GUID.

    An assignment at a management group or at root can have a role
    definition ID without the subscription part. The GUID is the same.
    """
    return {definition_guid(rd_id): name for rd_id, name in role_lookup.items()}


def collect_role_assignments(
    authz: AuthorizationManagementClient,
    subscription_id: str,
    role_lookup: Dict[str, str],
    *,
    scope: Optional[str] = None,
) -> List[RoleAssignmentRecord]:
    """
    Collect role assignments visible under a scope and normalize them.

    - scope defaults to subscription scope
    - role_name is resolved via role_lookup
    - scope_type is derived from the resolved scope string
    - assignment_id is the id of the Azure role assignment object

    The list of a subscription also gives the assignments at a management
    group and at root above it (Microsoft Learn: a list at a scope gives the
    assignments that are effective there). dedupe_records in risk_model
    keeps each of them once.
    """
    target_scope = scope or f"/subscriptions/{subscription_id}"
    records: List[RoleAssignmentRecord] = []

    for ra in authz.role_assignments.list_for_scope(target_scope):
        resolved_scope = ra.scope or target_scope
        rd_id = ra.role_definition_id or ""
        role_name = role_lookup.get(rd_id) or _by_guid(role_lookup).get(definition_guid(rd_id), UNKNOWN_ROLE)

        records.append(
            RoleAssignmentRecord(
                subscription_id=subscription_id,
                scope=resolved_scope,
                scope_type=classify_scope(resolved_scope),
                principal_id=ra.principal_id or "UNKNOWN_PRINCIPAL",
                principal_type=ra.principal_type,
                role_definition_id=rd_id,
                role_name=role_name,
                # The orphan list needs the ID of the Azure object (CR-17 O1).
                assignment_id=getattr(ra, "id", None) or "",
                found_in_subscriptions=(subscription_id,),
                # An object without these attributes has no condition (CR-20 N4).
                condition=getattr(ra, "condition", None),
                condition_version=getattr(ra, "condition_version", None),
            )
        )

    return records

