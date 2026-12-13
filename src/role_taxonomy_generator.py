from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping

from azure.mgmt.authorization import AuthorizationManagementClient

from .risk_model import DEFAULT_BUCKET

# A name override applies only when the inference gives a wrong bucket. Keep
# one line of reason with each entry. The inference must not depend on this
# list for Owner, Contributor, Reader or User Access Administrator.
ROLE_NAME_OVERRIDES: Dict[str, str] = {
    # dataConnectorsCheckRequirements/action only checks the prerequisites of
    # a data connector, but its name does not start with a read-style word.
    "Microsoft Sentinel Reader": "security_visibility",
}

# A role that can do one of these operations can give access to itself or to
# other principals. Thus the role is privilege_escalation.
# - roleAssignments/write assigns a role.
# - roleDefinitions/write changes what a role permits.
# - elevateAccess/action gives a Global Administrator the User Access
#   Administrator role at root scope.
ESCALATION_OPERATIONS = (
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/elevateaccess/action",
)


# One write operation in each core service family. These families hold
# most of the compute, network and data of a subscription. A role is
# resource_control_broad when it can do the write in at least
# BROAD_MIN_FAMILIES of them. Contributor ("*") can do all of them. Tag
# Contributor can do none, because tags, deployments, alert rules and
# support tickets are not in the list.
BROAD_PROBE_OPERATIONS = (
    "microsoft.compute/virtualmachines/write",
    "microsoft.network/virtualnetworks/write",
    "microsoft.storage/storageaccounts/write",
    "microsoft.web/sites/write",
    "microsoft.sql/servers/write",
    "microsoft.keyvault/vaults/write",
    "microsoft.containerservice/managedclusters/write",
)
BROAD_MIN_FAMILIES = 3


@dataclass(frozen=True)
class PermissionBlock:
    """
    One entry of the "permissions" list of a role definition.

    All values are in lower case, because Azure compares operations without
    case.
    """

    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    data_actions: tuple[str, ...] = ()
    not_data_actions: tuple[str, ...] = ()


def _normalize_actions(values: Iterable[str] | None) -> List[str]:
    if not values:
        return []
    return [v.strip().lower() for v in values if v and v.strip()]


@lru_cache(maxsize=None)
def _pattern_regex(pattern: str) -> re.Pattern[str]:
    """
    Convert an Azure action pattern to a regular expression.

    In Azure, "*" matches any run of characters, and the run can include "/".
    Thus "*" matches every operation, and "*/read" matches every read
    operation. All other characters must match exactly.
    """
    parts = [re.escape(part) for part in pattern.split("*")]
    return re.compile(".*".join(parts))


def _matches(pattern: str, operation: str) -> bool:
    """Return True if the action pattern includes the operation."""
    return _pattern_regex(pattern).fullmatch(operation) is not None


def _block_grants(block: PermissionBlock, operation: str) -> str | None:
    """
    Return the action pattern that lets this block do the operation.

    The block can do the operation when one of its actions matches it and none
    of its notActions match it. notActions remove operations from the actions
    of the same block. Return None if the block cannot do the operation.
    """
    if any(_matches(n, operation) for n in block.not_actions):
        return None

    for action in block.actions:
        if _matches(action, operation):
            return action

    return None


def _role_grants(blocks: List[PermissionBlock], operation: str) -> str | None:
    """
    Return the action pattern that lets the role do the operation, or None.

    A role can do an operation when one of its permission blocks can do it.
    """
    for block in blocks:
        granted_by = _block_grants(block, operation)
        if granted_by:
            return granted_by
    return None


def _value(source: Any, export_key: str, sdk_key: str) -> Any:
    """
    Read one permission field from a dict or from an Azure SDK object.

    The Azure export uses camelCase keys (notActions). The Azure SDK uses
    snake_case attributes (not_actions). This function accepts both.
    """
    if isinstance(source, Mapping):
        return source.get(export_key, source.get(sdk_key))
    return getattr(source, sdk_key, None)


def permission_blocks(permissions: Iterable[Any] | None) -> List[PermissionBlock]:
    """
    Convert a "permissions" list to PermissionBlock values.

    A missing key or a missing list gives an empty tuple.
    """
    blocks: List[PermissionBlock] = []

    for perm in permissions or []:
        blocks.append(
            PermissionBlock(
                actions=tuple(_normalize_actions(_value(perm, "actions", "actions"))),
                not_actions=tuple(_normalize_actions(_value(perm, "notActions", "not_actions"))),
                data_actions=tuple(_normalize_actions(_value(perm, "dataActions", "data_actions"))),
                not_data_actions=tuple(
                    _normalize_actions(_value(perm, "notDataActions", "not_data_actions"))
                ),
            )
        )

    return blocks


# An "/action" operation is not always a write. These names start the
# operations that only read, query or check. They do not change a resource.
# Examples: workspaces/search/action runs a log query, and
# checkNameAvailability/action tests a name.
READ_STYLE_ACTION_PREFIXES = (
    "read",
    "get",
    "list",
    "search",
    "query",
    "check",
    "validate",
    "export",
)

# These "/action" operations return or reset a key, a secret, a password, a
# SAS or a token. With that credential, a caller can read and change the data
# of the resource, and no data action is necessary. Thus they count as
# data_write. The names come from the 1000 built-in roles in
# data/azure_builtin_roles.json. Add a name here when a new one appears.
CREDENTIAL_ACTION_NAMES = frozenset({
    "listkeys",
    "listaccesskeys",
    "listadminkeys",
    "listapikeys",
    "listauthkeys",
    "readonlykeys",
    "sharedkeys",
    "showfullkey",
    "regeneratekey",
    "regeneratekeys",
    "regenerateauthkeys",
    "listcredential",
    "listcredentials",
    "listusercredential",
    "listclusteradmincredential",
    "listclusterusercredential",
    "listclusterusercredentials",
    "listclustermonitoringusercredential",
    "listingressgatewaycredentials",
    "listadminkubeconfig",
    "listuserkubeconfig",
    "listsecrets",
    "listwithsecrets",
    "listconnectionstrings",
    "listaccountsas",
    "listservicesas",
    "generatesastoken",
    "begingetaccess",
    "generateaccesstoken",
    "getaccesstoken",
    "listaccesstoken",
})


def _action_name(action: str) -> str | None:
    """
    Return the name of an "/action" operation, or None for other operations.

    Example: microsoft.storage/storageaccounts/listkeys/action -> listkeys
    """
    parts = action.split("/")
    if len(parts) < 2 or parts[-1] != "action":
        return None
    return parts[-2]


def _is_credential_action(action: str) -> bool:
    """Return True if the action returns or resets a credential."""
    return _action_name(action) in CREDENTIAL_ACTION_NAMES


def _is_read_style(action: str) -> bool:
    """
    Return True if the action only reads.

    - An operation that ends in "/read" reads.
    - An "/action" operation reads if its name starts with a word in
      READ_STYLE_ACTION_PREFIXES, or if it downloads a file. A credential
      action is never read-style, because the credential gives write access.
    - All other operations count as writes. That includes "/write",
      "/delete" and each pattern that ends in a wildcard ("*"), because the
      wildcard can include writes.
    """
    if action.endswith("/read"):
        return True

    name = _action_name(action)
    if name is None or name in CREDENTIAL_ACTION_NAMES:
        return False

    return name.startswith(READ_STYLE_ACTION_PREFIXES) or "download" in name


def _is_write_style_action(action: str) -> bool:
    return not _is_read_style(action)


def _is_data_write(data_action: str) -> bool:
    """
    Return True if a data action can change or delete stored data.

    A data action uses the same test as a control-plane action. Example:
    secrets/getSecret/action reads a secret, but messages/send/action
    changes a queue.
    """
    return not _is_read_style(data_action)


# These providers hold security and monitoring telemetry. A role that reads
# them can see the detection coverage and the alerts.
TELEMETRY_PROVIDERS = frozenset({
    "microsoft.security",
    "microsoft.securityinsights",
    "microsoft.operationalinsights",
    "microsoft.insights",
    "microsoft.monitor",
})

# Most built-in roles copy these entries, also the reader roles. A write on
# them does not change a resource:
# - Microsoft.Support/* opens support tickets.
# - Microsoft.Insights/alertRules/* manages classic alert rules.
# - Microsoft.Resources/deployments/* starts a template deployment. The
#   deployment can only make the changes that the role can already make.
# Thus a write on these entries is not resource control.
HOUSEKEEPING_PREFIXES = (
    "microsoft.support/",
    "microsoft.insights/alertrules/",
    "microsoft.resources/deployments/",
)


def _names_telemetry_provider(action: str) -> bool:
    """
    Return True if a segment of the action is a telemetry provider.

    The test reads each segment, because some actions name a second
    provider. Example:
    microsoft.web/sites/providers/microsoft.insights/diagnosticsettings/read
    """
    return any(segment in TELEMETRY_PROVIDERS for segment in action.split("/"))


def _is_housekeeping(action: str) -> bool:
    return action.startswith(HOUSEKEEPING_PREFIXES)


def _not_removed(actions: Iterable[str], not_actions: Iterable[str]) -> List[str]:
    """
    Return the actions that the notActions do not remove fully.

    A notAction removes an action fully when the notAction pattern includes all
    of the action text. Example: "microsoft.authorization/*/write" removes
    "microsoft.authorization/roleassignments/write". A notAction that removes
    only a part of a wildcard action does not remove that action here.
    """
    not_actions = list(not_actions)
    return [a for a in actions if not any(_matches(n, a) for n in not_actions)]


def classify_permissions(blocks: List[PermissionBlock]) -> tuple[str, str]:
    """
    Infer the capability bucket from the permission blocks of a role.

    Returns:
        (bucket, triggering_action). triggering_action is the action pattern
        that decided the bucket, or "" if no action decided it.
    """
    actions: List[str] = []
    data_actions: List[str] = []

    for block in blocks:
        actions.extend(_not_removed(block.actions, block.not_actions))
        data_actions.extend(_not_removed(block.data_actions, block.not_data_actions))

    if not actions and not data_actions:
        return DEFAULT_BUCKET, ""

    # 1) Privilege escalation. Test the named operations. A read of IAM data
    #    does not match, because each operation is a write or an elevation.
    for operation in ESCALATION_OPERATIONS:
        granted_by = _role_grants(blocks, operation)
        if granted_by:
            return "privilege_escalation", granted_by

    # The rules below are in the order of the weights in
    # config/risk_weights.json, the highest first. Thus a role that matches
    # two rules gets the riskier bucket.

    # 2) Broad resource control. Test one write in each core service family.
    broad_grants = [_role_grants(blocks, op) for op in BROAD_PROBE_OPERATIONS]
    broad_grants = [g for g in broad_grants if g]
    if len(broad_grants) >= BROAD_MIN_FAMILIES:
        return "resource_control_broad", broad_grants[0]

    # 3) Data plane write. The role can change or delete stored data, or it
    #    can get a credential that gives that access.
    for a in data_actions:
        if _is_data_write(a):
            return "data_write", a

    for a in actions:
        if _is_credential_action(a):
            return "data_write", a

    # 4) Data plane read. A read of telemetry data, for example a log query
    #    export, is not stored business data. Rule 5 handles it.
    for a in data_actions:
        if not _names_telemetry_provider(a):
            return "data_read", a

    # Writes that change a resource. Housekeeping entries do not count.
    write_actions = [
        a for a in actions if _is_write_style_action(a) and not _is_housekeeping(a)
    ]

    # 5) Read-style roles. The role makes no write, apart from the
    #    housekeeping entries. It is security_visibility if it names a
    #    telemetry provider, and read_only if not.
    if not write_actions:
        for a in actions + data_actions:
            if _names_telemetry_provider(a):
                return "security_visibility", a
        return "read_only", (actions + data_actions)[0]

    # 6) Narrow resource control. The role writes, but not in enough core
    #    service families to be broad.
    return "resource_control_narrow", write_actions[0]


def explain_role_definition(role: Any) -> tuple[str, str]:
    """
    Classify one role definition and give the action that decided it.

    The role can be a dict in the shape of the Azure export, or an Azure SDK
    RoleDefinition object. This function does not read the role name.

    Returns:
        (bucket, triggering_action)
    """
    if isinstance(role, Mapping):
        permissions = role.get("permissions")
    else:
        permissions = getattr(role, "permissions", None)

    return classify_permissions(permission_blocks(permissions))


def classify_role_definition(role: dict) -> str:
    """
    Return the capability bucket of one role definition.

    The input has the shape of the Azure export:
    {"roleName", "permissions": [{"actions", "notActions", "dataActions",
    "notDataActions"}]}. Keys can be missing, and the case of the actions can
    change. The result is a key of CAPABILITY_BUCKETS. This function does not
    read roleName.
    """
    bucket, _ = explain_role_definition(role)
    return bucket


def _role_name(role: Any) -> str:
    """Return the role name from an export dict or an Azure SDK object."""
    if isinstance(role, Mapping):
        name = role.get("roleName")
    else:
        name = getattr(role, "role_name", None)
    return (name or "").strip()


def build_role_taxonomy_from_definitions(roles: Iterable[Any]) -> Dict[str, str]:
    """
    Classify each role definition and return role_name -> bucket.

    Each role can be an export dict or an Azure SDK RoleDefinition. A role
    without a name is skipped. ROLE_NAME_OVERRIDES applies after the
    inference.
    """
    taxonomy: Dict[str, str] = {}

    for role in roles:
        role_name = _role_name(role)
        if not role_name:
            continue

        if role_name in ROLE_NAME_OVERRIDES:
            taxonomy[role_name] = ROLE_NAME_OVERRIDES[role_name]
            continue

        bucket, _ = explain_role_definition(role)
        taxonomy[role_name] = bucket

    return dict(sorted(taxonomy.items(), key=lambda item: item[0].lower()))


def build_role_taxonomy_template(
    authz: AuthorizationManagementClient,
    subscription_id: str,
) -> Dict[str, str]:
    """
    Enumerate all role definitions visible at subscription level and classify them
    by inspecting actions, notActions, dataActions and notDataActions.

    Roles can be forced into custom buckets via ROLE_NAME_OVERRIDES.

    Unknown or ambiguous roles fall back to custom_or_unknown.
    """
    scope = f"/subscriptions/{subscription_id}"
    return build_role_taxonomy_from_definitions(authz.role_definitions.list(scope))


def load_role_definitions_file(path: Path) -> List[Dict[str, Any]]:
    """
    Read role definitions from a JSON file in the Azure export shape.

    The file must hold a list of roles, as "az role definition list" gives.
    This function does not call Azure.
    """
    with path.open("r", encoding="utf-8") as f:
        roles = json.load(f)

    if not isinstance(roles, list):
        raise ValueError(f"{path} must hold a JSON list of role definitions")

    return roles


def write_role_taxonomy_template(
    taxonomy: Dict[str, str],
    output_path: Path,
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as f:
        json.dump(taxonomy, f, indent=2, sort_keys=True)
        f.write("\n")
