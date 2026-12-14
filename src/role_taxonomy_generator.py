from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping

from azure.mgmt.authorization import AuthorizationManagementClient

from .risk_model import DEFAULT_BUCKET

# Basis values. Each one tells where the bucket of a role comes from.
# - microsoft_rule: a Microsoft rule decides the bucket. That is the
#   privileged administrator rule, or the meaning of the verb (/read reads,
#   /write and /delete change, "*" matches all operations, dataActions are
#   data plane).
# - microsoft_documented: a Learn page documents that the trigger returns or
#   resets a credential.
# - tool_judgment: the bucket depends on a list of this tool. That is the
#   read-style action list or the housekeeping list. custom_or_unknown is
#   also tool_judgment.
BASIS_MICROSOFT_RULE = "microsoft_rule"
BASIS_MICROSOFT_DOCUMENTED = "microsoft_documented"
BASIS_TOOL_JUDGMENT = "tool_judgment"

# Learn pages for the Microsoft rules.
PRIVILEGED_ADMIN_SOURCE = (
    "https://learn.microsoft.com/azure/role-based-access-control/"
    "role-definitions#privileged-administrator-role-definition"
)
ROLE_DEFINITIONS_SOURCE = (
    "https://learn.microsoft.com/azure/role-based-access-control/role-definitions"
)
# Learn page for elevateAccess/action. It is not in the privileged
# administrator table. This page says that the action gives the User Access
# Administrator role at root scope ("/").
ELEVATE_ACCESS_OPERATION = "microsoft.authorization/elevateaccess/action"
ELEVATE_ACCESS_SOURCE = (
    "https://learn.microsoft.com/azure/role-based-access-control/elevate-access-global-admin"
)

# A role that can do one of these operations is privilege_escalation. The
# operations come from the Learn section "Privileged administrator role
# definition" (PRIVILEGED_ADMIN_SOURCE). The /delete forms on that page are
# not here. A delete removes access. It does not give access.
# - roleAssignments/write assigns a role.
# - roleDefinitions/write changes what a role permits.
# - denyAssignments/write creates a deny assignment.
# - elevateAccess/action gives a Global Administrator the User Access
#   Administrator role at root scope. It is not on the Learn page. The
#   stage 1 contract (rule 8) adds it.
ESCALATION_OPERATIONS = (
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/denyassignments/write",
    "microsoft.authorization/elevateaccess/action",
)

# A role with one of these actions is resource_control_broad, if it is not
# privilege_escalation. The Learn page (PRIVILEGED_ADMIN_SOURCE) lists them as
# privileged. There is no count of service families. Thus
# "Microsoft.Compute/*" alone is not broad.
BROAD_ACTIONS = frozenset({"*", "*/write", "*/delete"})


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
# Microsoft does not give this list. It is tool judgment. A bucket that
# depends on it has basis tool_judgment.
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
# SAS, a token or a connection string. With that credential, a caller can
# read and change the data of the resource, and no data action is necessary.
# Thus they count as data_write.
#
# The key is the action name (the segment before "/action"). The value is a
# Learn page that documents what one operation with that name returns. The
# page row is given in the comment. Each URL was fetched on 2026-12-13.
# A name without a Learn page is not in this dict. Add a name only with a
# Learn page.
_PERMISSIONS = "https://learn.microsoft.com/azure/role-based-access-control/permissions/"

CREDENTIAL_ACTION_SOURCES: Dict[str, str] = {
    # Microsoft.Compute/disks/beginGetAccess/action: "Get the SAS URI of the
    # Disk for blob access".
    "begingetaccess": _PERMISSIONS + "compute#microsoftcompute",
    # Microsoft.VideoIndexer/accounts/generateAccessToken/action: "Generate an
    # Azure Video Indexer access token."
    "generateaccesstoken": _PERMISSIONS + "ai-machine-learning#microsoftvideoindexer",
    # Microsoft.DataBoxEdge/.../generatesastoken/action: "Gets the SAS Token
    # for a specific image".
    "generatesastoken": _PERMISSIONS + "migration#microsoftdataboxedge",
    # Microsoft.ContainerService/aiManagers/namespaces/listAccessKeys:
    # "Returns the namespace-scoped LLM gateway endpoint and the current API
    # keys." The RBAC permissions page does not list this operation.
    "listaccesskeys": (
        "https://learn.microsoft.com/dotnet/api/azure.resourcemanager."
        "containerserviceaimanager.aimanagernamespaceresource.getaccesskeys"
        "?view=azure-dotnet-preview"
    ),
    # Microsoft.Storage/storageAccounts/listAccountSas/action: "Returns the
    # Account SAS token for the specified storage account."
    "listaccountsas": _PERMISSIONS + "storage#microsoftstorage",
    # Microsoft.Search/searchServices/listAdminKeys/action: "Reads the admin
    # keys."
    "listadminkeys": _PERMISSIONS + "ai-machine-learning#microsoftsearch",
    # Microsoft.HybridContainerService/.../listAdminKubeconfig/action: "Lists
    # the admin credentials of a provisioned cluster instance".
    "listadminkubeconfig": _PERMISSIONS + "hybrid-multicloud#microsofthybridcontainerservice",
    # Microsoft.Datadog/monitors/listApiKeys: "List the api keys for a given
    # monitor resource." The response holds the key value. The RBAC
    # permissions pages do not list Microsoft.Datadog.
    "listapikeys": "https://learn.microsoft.com/rest/api/datadog/monitors/list-api-keys",
    # Microsoft.DataMigration/sqlMigrationServices/listAuthKeys/action:
    # "Retrieve the List of Authentication Keys".
    "listauthkeys": _PERMISSIONS + "migration#microsoftdatamigration",
    # Microsoft.ContainerService/managedClusters/listClusterAdminCredential/
    # action: "List the clusterAdmin credential of a managed cluster".
    "listclusteradmincredential": _PERMISSIONS + "containers#microsoftcontainerservice",
    # .../listClusterMonitoringUserCredential/action: "List the
    # clusterMonitoringUser credential of a managed cluster".
    "listclustermonitoringusercredential": _PERMISSIONS + "containers#microsoftcontainerservice",
    # .../listClusterUserCredential/action: "List the clusterUser credential
    # of a managed cluster".
    "listclusterusercredential": _PERMISSIONS + "containers#microsoftcontainerservice",
    # Microsoft.Kubernetes/connectedClusters/listClusterUserCredentials/
    # action: "List clusterUser credential(preview)".
    "listclusterusercredentials": _PERMISSIONS + "hybrid-multicloud#microsoftkubernetes",
    # Microsoft.DocumentDB/databaseAccounts/listConnectionStrings/action: "Get
    # the connection strings for a database account".
    "listconnectionstrings": _PERMISSIONS + "databases#microsoftdocumentdb",
    # Microsoft.ContainerService/managedClusters/managedNamespaces/
    # listCredential/action: "List cluster credentials of a managed
    # namespace".
    "listcredential": _PERMISSIONS + "containers#microsoftcontainerservice",
    # Microsoft.ContainerRegistry/registries/listCredentials/action: "Lists the
    # login credentials for the specified container registry."
    "listcredentials": _PERMISSIONS + "containers#microsoftcontainerregistry",
    # Microsoft.HybridConnectivity/endpoints/listIngressGatewayCredentials/
    # action: "Gets the ingress gateway endpoint credentials".
    "listingressgatewaycredentials": _PERMISSIONS + "hybrid-multicloud#microsofthybridconnectivity",
    # Microsoft.Storage/storageAccounts/listkeys/action: "Returns the access
    # keys for the specified storage account."
    "listkeys": _PERMISSIONS + "storage#microsoftstorage",
    # microsoft.web/sites/functions/listsecrets/action: "List Function
    # secrets."
    "listsecrets": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # Microsoft.Storage/storageAccounts/listServiceSas/action: "Returns the
    # Service SAS token for the specified storage account."
    "listservicesas": _PERMISSIONS + "storage#microsoftstorage",
    # Microsoft.KubernetesConfiguration/namespaces/listUserCredential/action:
    # "Get User Credentials for the parent cluster of the namespace resource."
    "listusercredential": _PERMISSIONS + "hybrid-multicloud#microsoftkubernetesconfiguration",
    # Microsoft.HybridContainerService/.../listUserKubeconfig/action: "Lists
    # the AAD user credentials of a provisioned cluster instance".
    "listuserkubeconfig": _PERMISSIONS + "hybrid-multicloud#microsofthybridcontainerservice",
    # Microsoft.BotService/botServices/connections/listwithsecrets/action:
    # "List Connection with Secrets".
    "listwithsecrets": _PERMISSIONS + "ai-machine-learning#microsoftbotservice",
    # Microsoft.DocumentDB/databaseAccounts/readonlykeys/action: "Reads the
    # database account readonly keys."
    "readonlykeys": _PERMISSIONS + "databases#microsoftdocumentdb",
    # Microsoft.DataMigration/sqlMigrationServices/regenerateAuthKeys/action:
    # "Regenerate the Authentication Keys".
    "regenerateauthkeys": _PERMISSIONS + "migration#microsoftdatamigration",
    # Microsoft.Storage/storageAccounts/regeneratekey/action: "Regenerates the
    # access keys for the specified storage account."
    "regeneratekey": _PERMISSIONS + "storage#microsoftstorage",
    # Microsoft.BotService/botServices/channels/regeneratekeys/action: "Action
    # to Regenerate Channel Keys".
    "regeneratekeys": _PERMISSIONS + "ai-machine-learning#microsoftbotservice",
    # Microsoft.OperationalInsights/workspaces/sharedkeys/action: "Retrieves
    # the shared keys for the workspace."
    "sharedkeys": _PERMISSIONS + "monitor#microsoftoperationalinsights",
}

CREDENTIAL_ACTION_NAMES = frozenset(CREDENTIAL_ACTION_SOURCES)

# These data actions read a secret value. Learn documents that. They do not
# change the bucket. A role with only these reads stays data_read (sponsor
# decision: cite, do not re-weight). They only give the basis
# microsoft_documented and the source. They are not in
# CREDENTIAL_ACTION_SOURCES, because that list makes a role data_write.
# readMetadata/action is not here. Learn: "...but not its value."
SECRET_READ_SOURCES: Dict[str, str] = {
    # Microsoft.KeyVault/vaults/secrets/getSecret/action: "Gets the value of
    # a secret." Contract rule 14.
    "microsoft.keyvault/vaults/secrets/getsecret/action": (
        _PERMISSIONS + "security#microsoftkeyvault"
    ),
}


def _action_name(action: str) -> str | None:
    """
    Return the name of an "/action" operation, or None for other operations.

    Example: microsoft.storage/storageaccounts/listkeys/action -> listkeys
    """
    parts = action.split("/")
    if len(parts) < 2 or parts[-1] != "action":
        return None
    return parts[-2]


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


# Most built-in roles copy these entries, also the reader roles. A write on
# them does not change a resource:
# - Microsoft.Support/* opens support tickets.
# - Microsoft.Insights/alertRules/* manages classic alert rules.
# - Microsoft.Resources/deployments/* starts a template deployment. The
#   deployment can only make the changes that the role can already make.
# Thus a write on these entries is not resource control.
# Microsoft does not give this list. It is tool judgment (sponsor decision).
# A bucket that depends on it has basis tool_judgment.
HOUSEKEEPING_PREFIXES = (
    "microsoft.support/",
    "microsoft.insights/alertrules/",
    "microsoft.resources/deployments/",
)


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


def _is_verb_write(action: str) -> bool:
    """
    Return True if Microsoft's meaning of the pattern makes it a write.

    - "/write" and "/delete" change a resource.
    - A pattern with "*" matches all operations that fit the pattern. That
      includes writes. Learn: "The wildcard character grants access to all
      actions that match the string."
    An "/action" operation is not here. Microsoft calls it a custom action
    (POST). It can read or write.
    """
    return action.endswith(("/write", "/delete")) or action.endswith("*")


def _write_evidence(candidates: List[str]) -> tuple[str, str] | None:
    """
    Pick the best evidence that a list of actions writes.

    A write by verb or wildcard is a Microsoft rule. An "/action" that is not
    read-style is a write only because of the read-style list. Thus it is
    tool judgment. The first verb write wins. If there is none, the first
    "/action" write wins.

    Returns:
        (action, basis), or None if no action writes.
    """
    writes = [a for a in candidates if not _is_read_style(a)]
    for a in writes:
        if _is_verb_write(a):
            return a, BASIS_MICROSOFT_RULE
    if writes:
        return writes[0], BASIS_TOOL_JUDGMENT
    return None


def _result(bucket: str, trigger: str, basis: str, source: str | None) -> Dict[str, Any]:
    return {"bucket": bucket, "trigger": trigger, "basis": basis, "source": source}


def _rule(bucket: str, trigger: str, source: str = ROLE_DEFINITIONS_SOURCE) -> Dict[str, Any]:
    return _result(bucket, trigger, BASIS_MICROSOFT_RULE, source)


def _judgment(bucket: str, trigger: str) -> Dict[str, Any]:
    return _result(bucket, trigger, BASIS_TOOL_JUDGMENT, None)


def explain_permissions(blocks: List[PermissionBlock]) -> Dict[str, Any]:
    """
    Infer the capability bucket from the permission blocks of a role.

    Returns a dict with these keys:
    - bucket: a key of CAPABILITY_BUCKETS.
    - trigger: the action pattern that decided the bucket, or "".
    - basis: microsoft_rule, microsoft_documented or tool_judgment.
    - source: a Learn URL, or None for tool_judgment.
    """
    actions: List[str] = []
    data_actions: List[str] = []

    for block in blocks:
        actions.extend(_not_removed(block.actions, block.not_actions))
        data_actions.extend(_not_removed(block.data_actions, block.not_data_actions))

    if not actions and not data_actions:
        return _judgment(DEFAULT_BUCKET, "")

    # 1) Privilege escalation. The role effectively grants one of the
    #    privileged write operations. _role_grants expands the wildcards and
    #    applies the notActions.
    for operation in ESCALATION_OPERATIONS:
        granted_by = _role_grants(blocks, operation)
        if granted_by:
            # elevateAccess/action has its own Learn page. The contract adds
            # it to the privileged list.
            if operation == ELEVATE_ACCESS_OPERATION:
                source = ELEVATE_ACCESS_SOURCE
            else:
                source = PRIVILEGED_ADMIN_SOURCE
            return _rule("privilege_escalation", granted_by, source)

    # 2) Broad resource control. The role keeps "*", "*/write" or "*/delete"
    #    after the notActions.
    for a in actions:
        if a in BROAD_ACTIONS:
            return _rule("resource_control_broad", a, PRIVILEGED_ADMIN_SOURCE)

    # The rules below are in the order of the weights in
    # config/risk_weights.json, the highest first. Thus a role that matches
    # two rules gets the riskier bucket.

    # 3) Data plane write. The role can change or delete stored data, or it
    #    can get a credential that gives that access. Use the strongest
    #    evidence: a verb write, then a documented credential action, then
    #    an "/action" write.
    data_write = _write_evidence(data_actions)
    if data_write and data_write[1] == BASIS_MICROSOFT_RULE:
        return _rule("data_write", data_write[0])

    for a in actions:
        name = _action_name(a)
        if name in CREDENTIAL_ACTION_SOURCES:
            return _result(
                "data_write", a, BASIS_MICROSOFT_DOCUMENTED, CREDENTIAL_ACTION_SOURCES[name]
            )

    if data_write:
        return _judgment("data_write", data_write[0])

    # 4) Data plane read. All data actions read. A documented secret read
    #    gives microsoft_documented. If not, and one of them reads only
    #    because of the read-style list, the bucket is tool judgment.
    if data_actions:
        for a in data_actions:
            if a in SECRET_READ_SOURCES:
                return _result(
                    "data_read", a, BASIS_MICROSOFT_DOCUMENTED, SECRET_READ_SOURCES[a]
                )
        if all(a.endswith("/read") for a in data_actions):
            return _rule("data_read", data_actions[0])
        return _judgment("data_read", data_actions[0])

    # Writes that change a resource. Housekeeping entries do not count.
    control_write = _write_evidence([a for a in actions if not _is_housekeeping(a)])

    # 5) Narrow resource control. The role writes, but it has no broad
    #    wildcard.
    if control_write:
        action, basis = control_write
        if basis == BASIS_MICROSOFT_RULE:
            return _rule("resource_control_narrow", action)
        return _judgment("resource_control_narrow", action)

    # 6) Read only. No write remains. If every action ends in "/read", the
    #    verb decides. If not, the read-style list or the housekeeping list
    #    decides.
    if all(a.endswith("/read") for a in actions):
        return _rule("read_only", actions[0])
    return _judgment("read_only", actions[0])


def classify_permissions(blocks: List[PermissionBlock]) -> tuple[str, str]:
    """
    Infer the capability bucket from the permission blocks of a role.

    Returns:
        (bucket, triggering_action). triggering_action is the action pattern
        that decided the bucket, or "" if no action decided it.
    """
    out = explain_permissions(blocks)
    return out["bucket"], out["trigger"]


def _permissions(role: Any) -> Any:
    if isinstance(role, Mapping):
        return role.get("permissions")
    return getattr(role, "permissions", None)


def explain_role_basis(role: Any) -> Dict[str, Any]:
    """
    Classify one role definition and tell where the bucket comes from.

    The role can be a dict in the shape of the Azure export, or an Azure SDK
    RoleDefinition object. This function does not read the role name.

    Returns:
        {"bucket", "trigger", "basis", "source"}. See explain_permissions.
    """
    return explain_permissions(permission_blocks(_permissions(role)))


def explain_role_definition(role: Any) -> tuple[str, str]:
    """
    Classify one role definition and give the action that decided it.

    The role can be a dict in the shape of the Azure export, or an Azure SDK
    RoleDefinition object. This function does not read the role name.

    Returns:
        (bucket, triggering_action)
    """
    out = explain_role_basis(role)
    return out["bucket"], out["trigger"]


def classify_role_definition(role: dict) -> str:
    """
    Return the capability bucket of one role definition.

    The input has the shape of the Azure export:
    {"roleName", "permissions": [{"actions", "notActions", "dataActions",
    "notDataActions"}]}. Keys can be missing, and the case of the actions can
    change. The result is a key of CAPABILITY_BUCKETS. This function does not
    read roleName.
    """
    return explain_role_basis(role)["bucket"]


def resolve_role_classification(
    role_definition: Any,
    role_name: str,
    analyst_taxonomy: Mapping[str, str],
) -> Dict[str, Any]:
    """
    Classify one assigned role. The CLI and the MCP server both use this.

    - A definition is given: infer the bucket from its permissions. The
      analyst taxonomy does not change the result.
    - No definition, but the role is in analyst_taxonomy: use that bucket.
      The file is an analyst decision, so the basis is tool_judgment.
    - Neither: custom_or_unknown, basis tool_judgment.

    Returns:
        The explain_role_basis dict plus "classification_source":
        "inferred_from_permissions", "taxonomy_file" or "unknown".
    """
    if role_definition is not None:
        out = explain_role_basis(role_definition)
        out["classification_source"] = "inferred_from_permissions"
        return out

    if role_name in analyst_taxonomy:
        out = _judgment(analyst_taxonomy[role_name], "")
        out["classification_source"] = "taxonomy_file"
        return out

    out = _judgment(DEFAULT_BUCKET, "")
    out["classification_source"] = "unknown"
    return out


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
    without a name is skipped. No name override applies. The bucket comes
    from the permissions only.
    """
    taxonomy: Dict[str, str] = {}

    for role in roles:
        role_name = _role_name(role)
        if not role_name:
            continue

        taxonomy[role_name] = classify_role_definition(role)

    return dict(sorted(taxonomy.items(), key=lambda item: item[0].lower()))


def build_role_taxonomy_template(
    authz: AuthorizationManagementClient,
    subscription_id: str,
) -> Dict[str, str]:
    """
    Enumerate all role definitions visible at subscription level and classify them
    by inspecting actions, notActions, dataActions and notDataActions.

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
