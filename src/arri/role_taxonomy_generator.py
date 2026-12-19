from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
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

    The operations are in lower case, because Azure compares operations
    without case.
    """

    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    data_actions: tuple[str, ...] = ()
    not_data_actions: tuple[str, ...] = ()
    # The condition of this block, as Azure gives it (CR-20 N4). No output
    # and no log line shows the text.
    condition: str | None = field(default=None, repr=False)
    condition_version: str | None = field(default=None, repr=False)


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


# Microsoft writes the action "assign a user-assigned identity" in two ways.
# The key is the spelling of the built-in role Managed Identity Operator, and
# the value is the operation on Learn. A notAction that removes the operation
# also removes the other spelling (CR-22 C6).
_SAME_OPERATION = {
    "microsoft.managedidentity/userassignedidentities/*/assign/action": (
        "microsoft.managedidentity/userassignedidentities/assign/action"
    ),
}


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
    spellings = (operation, _SAME_OPERATION.get(operation, operation))
    if any(_matches(n, spelling) for n in block.not_actions for spelling in spellings):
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


def _role_grants_data(blocks: List[PermissionBlock], operation: str) -> str | None:
    """
    Return the data action pattern that lets the role do the data operation.

    This is the data plane form of _role_grants. dataActions grant, and
    notDataActions of the same block remove. Return None if no block grants.
    """
    for block in blocks:
        if any(_matches(n, operation) for n in block.not_data_actions):
            continue
        for action in block.data_actions:
            if _matches(action, operation):
                return action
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
                condition=_value(perm, "condition", "condition"),
                condition_version=_value(perm, "conditionVersion", "condition_version"),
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

# These operations return or reset a credential: a key, a secret, a SAS, a
# token, a connection string or an admin credential. A credential or a
# secret is a key to other resources. A role that can get one is
# credential_access (contract rule 15). The list also has the operations that
# attach a managed identity or add a federated credential to it, because the
# holder can then act as that identity (CR-22 C4).
#
# The key is the full operation in lower case. The value is the Learn page
# that lists the operation. The comment above each entry is its Learn row.
# Each row was read on its Learn page on 2026-12-13, or on 2026-12-18 for the
# entries with the mark CR-22. Add an operation only when its exact name is
# on a Learn page.
#
# Some credential-style operations are not here. For each one, the tool did
# not find a Learn row with the exact name and a credential description.
# Examples: Microsoft.Datadog/monitors/listApiKeys/action (a REST page shows
# only the path) and
# Microsoft.ContainerService/aiManagers/namespaces/listAccessKeys/action (an
# SDK page shows only the path).
#
# Key Vault secrets/readMetadata/action is not here. Its Learn row: "List or
# view the properties of a secret, but not its value."
_PERMISSIONS = "https://learn.microsoft.com/azure/role-based-access-control/permissions/"

# Control 03.17.4 of this page: for a user-assigned managed identity, look for
# anyone who can attach it to compute or add a federated credential to it.
_MANAGED_IDENTITY_SOURCE = (
    "https://learn.microsoft.com/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities"
)

CREDENTIAL_OPERATIONS: Dict[str, str] = {
    # --- Storage ---
    # "Returns the access keys for the specified storage account."
    "microsoft.storage/storageaccounts/listkeys/action": _PERMISSIONS + "storage#microsoftstorage",
    # "Regenerates the access keys for the specified storage account."
    "microsoft.storage/storageaccounts/regeneratekey/action": _PERMISSIONS + "storage#microsoftstorage",
    # "Returns the Account SAS token for the specified storage account."
    "microsoft.storage/storageaccounts/listaccountsas/action": _PERMISSIONS + "storage#microsoftstorage",
    # "Returns the Service SAS token for the specified storage account."
    "microsoft.storage/storageaccounts/listservicesas/action": _PERMISSIONS + "storage#microsoftstorage",
    # "List local user keys"
    "microsoft.storage/storageaccounts/localusers/listkeys/action": _PERMISSIONS + "storage#microsoftstorage",
    # The built-in role page documents the next two operations. A
    # permissions row does not. The page lists them for "Classic Storage
    # Account Key Operator Service Role". The role description: "Classic
    # Storage Account Key Operators are allowed to list and regenerate keys
    # on Classic Storage Accounts".
    "microsoft.classicstorage/storageaccounts/listkeys/action": (
        "https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/storage"
        "#classic-storage-account-key-operator-service-role"
    ),
    "microsoft.classicstorage/storageaccounts/regeneratekey/action": (
        "https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/storage"
        "#classic-storage-account-key-operator-service-role"
    ),
    # --- Compute ---
    # "Get the SAS URI of the Disk for blob access"
    "microsoft.compute/disks/begingetaccess/action": _PERMISSIONS + "compute#microsoftcompute",
    # "Get the SAS URI of the Snapshot for blob access"
    "microsoft.compute/snapshots/begingetaccess/action": _PERMISSIONS + "compute#microsoftcompute",
    # "Get the SAS URI of VirtualMachineScaleSets Disk"
    "microsoft.compute/virtualmachinescalesets/disks/begingetaccess/action": _PERMISSIONS + "compute#microsoftcompute",
    # "Get the SAS URI of the Gallery Remote Container Image for blob access"
    "microsoft.compute/galleries/remotecontainerimages/begingetaccess/action": _PERMISSIONS + "compute#microsoftcompute",
    # "Get the SAS URI of the incremental DiskRestorePoint"
    "microsoft.compute/restorepointcollections/restorepoints/diskrestorepoints/begingetaccess/action": _PERMISSIONS + "compute#microsoftcompute",
    # "List Secrets of a Dapr Component"
    "microsoft.app/connectedenvironments/daprcomponents/listsecrets/action": _PERMISSIONS + "compute#microsoftapp",
    # "List Secrets of a Dapr Component"
    "microsoft.app/managedenvironments/daprcomponents/listsecrets/action": _PERMISSIONS + "compute#microsoftapp",
    # "List Workspace api keys"
    "microsoft.quantum/workspaces/listkeys/action": _PERMISSIONS + "compute#microsoftquantum",
    # "Regenerate Workspace api key"
    "microsoft.quantum/workspaces/regeneratekey/action": _PERMISSIONS + "compute#microsoftquantum",
    # --- Containers ---
    # "Lists the login credentials for the specified container registry."
    "microsoft.containerregistry/registries/listcredentials/action": _PERMISSIONS + "containers#microsoftcontainerregistry",
    # "List AI Manager Credential"
    "microsoft.containerservice/aimanagers/listcredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "List AI Manager Namespace Credential"
    "microsoft.containerservice/aimanagers/namespaces/listcredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "List fleet credentials"
    "microsoft.containerservice/fleets/listcredentials/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "Get a managed cluster access profile by role name using list credential"
    "microsoft.containerservice/managedclusters/accessprofiles/listcredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "List the clusterAdmin credential of a managed cluster"
    "microsoft.containerservice/managedclusters/listclusteradmincredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "List the clusterUser credential of a managed cluster"
    "microsoft.containerservice/managedclusters/listclusterusercredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "List the clusterMonitoringUser credential of a managed cluster"
    "microsoft.containerservice/managedclusters/listclustermonitoringusercredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # "List cluster credentials of a managed namespace"
    "microsoft.containerservice/managedclusters/managednamespaces/listcredential/action": _PERMISSIONS + "containers#microsoftcontainerservice",
    # --- Databases ---
    # "List keys of a database account"
    "microsoft.documentdb/databaseaccounts/listkeys/action": _PERMISSIONS + "databases#microsoftdocumentdb",
    # "Reads the database account readonly keys."
    "microsoft.documentdb/databaseaccounts/readonlykeys/action": _PERMISSIONS + "databases#microsoftdocumentdb",
    # "Get the connection strings for a database account"
    "microsoft.documentdb/databaseaccounts/listconnectionstrings/action": _PERMISSIONS + "databases#microsoftdocumentdb",
    # "Rotate keys of a database account"
    "microsoft.documentdb/databaseaccounts/regeneratekey/action": _PERMISSIONS + "databases#microsoftdocumentdb",
    # "List connection strings for a given Mongo Cluster"
    "microsoft.documentdb/mongoclusters/listconnectionstrings/action": _PERMISSIONS + "databases#microsoftdocumentdb",
    # "View the value of Redis Cache access keys in the management portal"
    "microsoft.cache/redis/listkeys/action": _PERMISSIONS + "databases#microsoftcache",
    # --- AI + machine learning ---
    # "List Connection with Secrets"
    "microsoft.botservice/botservices/connections/listwithsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftbotservice",
    # "Action to Regenerate Channel Keys"
    "microsoft.botservice/botservices/channels/regeneratekeys/action": _PERMISSIONS + "ai-machine-learning#microsoftbotservice",
    # "List keys"
    "microsoft.cognitiveservices/accounts/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftcognitiveservices",
    # "List secrets"
    "microsoft.cognitiveservices/accounts/connections/listsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftcognitiveservices",
    # "List secrets"
    "microsoft.cognitiveservices/accounts/projects/connections/listsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftcognitiveservices",
    # "Read connection credentials"
    "microsoft.cognitiveservices/accounts/aiservices/connections/listsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftcognitiveservices",
    # "List secrets for a Machine Learning Services Workspace"
    "microsoft.machinelearningservices/workspaces/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "List secrets for compute resources in Machine Learning Services Workspace"
    "microsoft.machinelearningservices/workspaces/computes/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Gets the Machine Learning Services connection with secret values"
    "microsoft.machinelearningservices/workspaces/connections/listsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Lists datastore secrets in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/datastores/listsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "List secrets in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/metadata/listsecrets/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Regenerate Keys action for Online Endpoint in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/onlineendpoints/regeneratekeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Lists keys for the Machine Learning Services endpoint"
    "microsoft.machinelearningservices/workspaces/endpoints/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Retrieve auth keys to score Online Endpoints in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/onlineendpoints/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Lists keys for batch inference endpoints in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/batchendpoints/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Lists the keys for the Machine Learning Service Workspaces Serverless Endpoint(s)"
    "microsoft.machinelearningservices/workspaces/serverlessendpoints/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Regenerates the keys for the Machine Learning Service Workspaces Serverless Endpoint(s)"
    "microsoft.machinelearningservices/workspaces/serverlessendpoints/regeneratekeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Lists keys for ACI services in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/services/aci/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Lists keys for AKS services in Machine Learning Services Workspace(s)"
    "microsoft.machinelearningservices/workspaces/services/aks/listkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftmachinelearningservices",
    # "Reads the admin keys."
    "microsoft.search/searchservices/listadminkeys/action": _PERMISSIONS + "ai-machine-learning#microsoftsearch",
    # "Generate an Azure Video Indexer access token."
    "microsoft.videoindexer/accounts/generateaccesstoken/action": _PERMISSIONS + "ai-machine-learning#microsoftvideoindexer",
    # --- Web and Mobile ---
    # "List Secrets Api Management Accounts APIs Connections."
    "microsoft.web/apimanagementaccounts/apis/connections/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "List a Container App Secrets"
    "microsoft.web/containerapps/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "Web Apps List Secrets From Snapshot."
    "microsoft.web/sites/config/snapshots/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "List Function secrets."
    "microsoft.web/sites/functions/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "Web Apps List Slot Secrets From Snapshot."
    "microsoft.web/sites/slots/config/snapshots/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "List Secrets Web Apps Slots Functions."
    "microsoft.web/sites/slots/functions/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "List the secrets for a Static Site"
    "microsoft.web/staticsites/listsecrets/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # "View the value of SignalR access keys in the management portal or through API"
    "microsoft.signalrservice/signalr/listkeys/action": _PERMISSIONS + "web-and-mobile#microsoftsignalrservice",
    # CR-22: "List Web App's security sensitive settings, such as publishing credentials, app settings and connection strings"
    "microsoft.web/sites/config/list/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # CR-22: "List Web App Slot's security sensitive settings, such as publishing credentials, app settings and connection strings"
    "microsoft.web/sites/slots/config/list/action": _PERMISSIONS + "web-and-mobile#microsoftweb",
    # --- Migration ---
    # "Lists the unencrypted credentials related to the order."
    "microsoft.databox/jobs/listcredentials/action": _PERMISSIONS + "migration#microsoftdatabox",
    # "Gets the SAS Token for a specific image"
    "microsoft.databoxedge/databoxedgedevices/publishers/offers/skus/versions/generatesastoken/action": _PERMISSIONS + "migration#microsoftdataboxedge",
    # "Retrieve the List of Authentication Keys"
    "microsoft.datamigration/sqlmigrationservices/listauthkeys/action": _PERMISSIONS + "migration#microsoftdatamigration",
    # "Regenerate the Authentication Keys"
    "microsoft.datamigration/sqlmigrationservices/regenerateauthkeys/action": _PERMISSIONS + "migration#microsoftdatamigration",
    # --- Hybrid + multicloud ---
    # "Gets the endpoint access credentials to the resource."
    "microsoft.hybridconnectivity/endpoints/listcredentials/action": _PERMISSIONS + "hybrid-multicloud#microsofthybridconnectivity",
    # "Gets the ingress gateway endpoint credentials"
    "microsoft.hybridconnectivity/endpoints/listingressgatewaycredentials/action": _PERMISSIONS + "hybrid-multicloud#microsofthybridconnectivity",
    # "Lists the AAD user credentials of a provisioned cluster instance used only in direct mode."
    "microsoft.hybridcontainerservice/provisionedclusterinstances/listuserkubeconfig/action": _PERMISSIONS + "hybrid-multicloud#microsofthybridcontainerservice",
    # "Lists the admin credentials of a provisioned cluster instance used only in direct mode."
    "microsoft.hybridcontainerservice/provisionedclusterinstances/listadminkubeconfig/action": _PERMISSIONS + "hybrid-multicloud#microsofthybridcontainerservice",
    # "Lists the AAD user credentials of a provisioned cluster used only in direct mode."
    "microsoft.hybridcontainerservice/provisionedclusters/listclusterusercredential/action": _PERMISSIONS + "hybrid-multicloud#microsofthybridcontainerservice",
    # "List clusterUser credential(preview)"
    "microsoft.kubernetes/connectedclusters/listclusterusercredentials/action": _PERMISSIONS + "hybrid-multicloud#microsoftkubernetes",
    # "List clusterUser credential"
    "microsoft.kubernetes/connectedclusters/listclusterusercredential/action": _PERMISSIONS + "hybrid-multicloud#microsoftkubernetes",
    # "Get User Credentials for the parent cluster of the namespace resource."
    "microsoft.kubernetesconfiguration/namespaces/listusercredential/action": _PERMISSIONS + "hybrid-multicloud#microsoftkubernetesconfiguration",
    # "Get an appliance cluster user credential"
    "microsoft.resourceconnector/appliances/listclusterusercredential/action": _PERMISSIONS + "hybrid-multicloud#microsoftresourceconnector",
    # "Get an appliance cluster customer user keys"
    "microsoft.resourceconnector/appliances/listkeys/action": _PERMISSIONS + "hybrid-multicloud#microsoftresourceconnector",
    # --- Integration ---
    # "Reads the keys for a communication service"
    "microsoft.communication/communicationservices/listkeys/action": _PERMISSIONS + "integration#microsoftcommunication",
    # "Regenerates the primary or secondary key for a communication service"
    "microsoft.communication/communicationservices/regeneratekey/action": _PERMISSIONS + "integration#microsoftcommunication",
    # CR-22: "Gets the secret of the named value specified by its identifier."
    "microsoft.apimanagement/service/namedvalues/listvalue/action": _PERMISSIONS + "integration#microsoftapimanagement",
    # CR-22: "Get the Connection String to the Namespace"
    "microsoft.eventhub/namespaces/authorizationrules/listkeys/action": _PERMISSIONS + "integration#microsofteventhub",
    # CR-22: "Get the Connection String to the Namespace"
    "microsoft.servicebus/namespaces/authorizationrules/listkeys/action": _PERMISSIONS + "integration#microsoftservicebus",
    # CR-22: "Get the Connection String to the Namespace"
    "microsoft.relay/namespaces/authorizationrules/listkeys/action": _PERMISSIONS + "integration#microsoftrelay",
    # --- Monitor ---
    # "Retrieves the shared keys for the workspace."
    "microsoft.operationalinsights/workspaces/sharedkeys/action": _PERMISSIONS + "monitor#microsoftoperationalinsights",
    # "Retrieves the list keys for the workspace."
    "microsoft.operationalinsights/workspaces/listkeys/action": _PERMISSIONS + "monitor#microsoftoperationalinsights",
    # --- Security (a dataAction; contract rules 14 and 15) ---
    # "Gets the value of a secret."
    "microsoft.keyvault/vaults/secrets/getsecret/action": _PERMISSIONS + "security#microsoftkeyvault",
    # --- Managed identity (CR-22 C1) ---
    # These operations return no credential. The holder can act as the
    # identity: see _MANAGED_IDENTITY_SOURCE. The rows below are from the page
    # permissions/identity#microsoftmanagedidentity.
    # "Add or update a Federated Identity Credential"
    "microsoft.managedidentity/userassignedidentities/federatedidentitycredentials/write": _MANAGED_IDENTITY_SOURCE,
    # "RBAC action for assigning an existing user assigned identity to a resource"
    "microsoft.managedidentity/userassignedidentities/assign/action": _MANAGED_IDENTITY_SOURCE,
    # The spelling of the same action in the built-in role Managed Identity
    # Operator.
    "microsoft.managedidentity/userassignedidentities/*/assign/action": _MANAGED_IDENTITY_SOURCE,
}

# These operations of CREDENTIAL_OPERATIONS are data actions. Learn lists
# them in the DataAction table of their page. Only dataActions grant a data
# action. A wildcard in actions, for example "Microsoft.KeyVault/*", does
# not grant it (Learn role-definitions page). All other entries are actions.
CREDENTIAL_DATA_OPERATIONS = frozenset({
    "microsoft.keyvault/vaults/secrets/getsecret/action",
})

# The action names of the cited operations, for example "listkeys". An
# "/action" with one of these names is never read-style, also for a provider
# that is not in CREDENTIAL_OPERATIONS. This is tool judgment. It does not
# make a role credential_access.
# "list" and "assign" are not here: the names are generic, and tell nothing
# about a credential of another provider (CR-22 C2).
_CREDENTIAL_STYLE_NAMES = frozenset(
    op.split("/")[-2] for op in CREDENTIAL_OPERATIONS if op.endswith("/action")
) - {"list", "assign"}


# A "/read" operation can also return a key, a secret or a token. A read
# action with one of these words does not prove that the role only reads
# settings (CR-22 R5). The list is tool judgment. A word can match a harmless
# operation, for example an SSH public key. Then the role only ranks higher.
_SECRET_READ_WORDS = (
    "key",
    "secret",
    "token",
    "credential",
    "password",
    "connectionstring",
    "publishxml",
    "_master",
)

# Operations that Learn documents as a read of a key, a secret or a token.
# The test of a wildcard action uses them, because a wildcard can hide the
# word, for example "microsoft.web/sites/*/read".
_SECRET_READ_OPERATIONS = (
    "microsoft.documentdb/databaseaccounts/readonlykeys/read",
    "microsoft.web/sites/functions/masterkey/read",
    "microsoft.web/sites/functions/token/read",
    "microsoft.web/sites/hostruntime/functions/keys/read",
    "microsoft.web/sites/hostruntime/host/_master/read",
    "microsoft.web/sites/publishxml/read",
    "microsoft.web/sites/config/web/connectionstrings/read",
    "microsoft.operationalinsights/workspaces/sharedkeys/read",
    "microsoft.operationalinsights/workspaces/listkeys/read",
    "microsoft.network/connections/sharedkey/read",
    "microsoft.logic/workflows/accesskeys/read",
    "microsoft.machinelearningservices/workspaces/listnotebookkeys/read",
    "microsoft.devtestlab/labs/secrets/read",
    "microsoft.insights/components/apikeys/read",
)


def _can_read_secret(action: str) -> bool:
    """
    Return True if a "/read" action can return a key, a secret or a token.

    Exactly "*/read", the action of the built-in role Reader, gives False
    (CR-22 R5). The README tells this limit.
    """
    if action == "*/read":
        return False
    if any(word in action for word in _SECRET_READ_WORDS):
        return True
    if any(part.endswith("sas") or "sasurl" in part for part in action.split("/")):
        return True
    return "*" in action and any(_matches(action, op) for op in _SECRET_READ_OPERATIONS)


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
    if name is None or name in _CREDENTIAL_STYLE_NAMES:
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

    # 3) Credential access. The role effectively grants an operation in
    #    CREDENTIAL_OPERATIONS. The test expands the wildcards and applies
    #    notActions and notDataActions. An action is tested against actions.
    #    A data action is tested against dataActions.
    #    A control-plane write on a Key Vault (vaults/write) is not here.
    #    That path depends on the permission model of the vault. The tool
    #    cannot see that model.
    for operation, source in CREDENTIAL_OPERATIONS.items():
        if operation in CREDENTIAL_DATA_OPERATIONS:
            granted_by = _role_grants_data(blocks, operation)
        else:
            granted_by = _role_grants(blocks, operation)
        if granted_by:
            return _result("credential_access", granted_by, BASIS_MICROSOFT_DOCUMENTED, source)

    # The rules below are in a fixed order. A role that matches two rules
    # gets the bucket of the first rule: data write before data read, and
    # data read before narrow resource control and read only.

    # 4) Data plane write. The role can change or delete stored data. A verb
    #    write is a Microsoft rule. An "/action" write is tool judgment.
    data_write = _write_evidence(data_actions)
    if data_write:
        action, basis = data_write
        if basis == BASIS_MICROSOFT_RULE:
            return _rule("data_write", action)
        return _judgment("data_write", action)

    # 5) Data plane read. All data actions read. If one of them reads only
    #    because of the read-style list, the bucket is tool judgment.
    if data_actions:
        if all(a.endswith("/read") for a in data_actions):
            return _rule("data_read", data_actions[0])
        return _judgment("data_read", data_actions[0])

    # Writes that change a resource. Housekeeping entries do not count.
    control_write = _write_evidence([a for a in actions if not _is_housekeeping(a)])

    # 6) Narrow resource control. The role writes, but it has no broad
    #    wildcard.
    if control_write:
        action, basis = control_write
        if basis == BASIS_MICROSOFT_RULE:
            return _rule("resource_control_narrow", action)
        return _judgment("resource_control_narrow", action)

    # 7) Read only. No write remains. If every action ends in "/read", the
    #    verb decides. If not, the read-style list or the housekeeping list
    #    decides. A read that can return a secret is tool judgment, so that
    #    the role does not get the read only tier (CR-22 R5).
    if all(a.endswith("/read") for a in actions):
        for a in actions:
            if _can_read_secret(a):
                return _judgment("read_only", a)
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


def permission_lists(role: Any) -> Dict[str, List[str]]:
    """
    Give the four permission lists of one role definition.

    The role can be a dict in the shape of the Azure export, or an Azure SDK
    RoleDefinition object. A permission block can also have each of the two
    shapes. Each list holds the entries of all blocks, in the order of the
    blocks. The function does not change the text of an entry. Thus the
    result is for display, and permission_blocks is for classification.

    Returns:
        {"actions", "not_actions", "data_actions", "not_data_actions"}
    """
    names = (
        ("actions", "actions"),
        ("notActions", "not_actions"),
        ("dataActions", "data_actions"),
        ("notDataActions", "not_data_actions"),
    )
    out: Dict[str, List[str]] = {sdk_key: [] for _, sdk_key in names}
    for perm in _permissions(role) or []:
        for export_key, sdk_key in names:
            out[sdk_key].extend(_value(perm, export_key, sdk_key) or [])
    return out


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
      analyst taxonomy does not change the result. A condition does not
      change it too (CR-20 N10): it changes only the tier.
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
