/*
 * fake_api.js: a fake window.pywebview.api for a manual check of the ARRI
 * page in a normal browser. It is a test file. ARRI does not ship it, and
 * the shipped page does not load it. See tests/gui/README.md.
 *
 * Each method has the name of a GuiApi method and gives a Promise, as the
 * pywebview bridge does. The data is the demo tenant (placeholder IDs only).
 *
 * Query flags (add them to the page URL):
 *   ?mode=signin   not demo mode; the user is not signed in; sign_in() works.
 *   ?fail=scan     the scan ends in the error state.
 *   ?fail=signin   the sign-in ends in the error state (with ?mode=signin).
 *   ?cancel=export export_pdf() gives the cancel error.
 *   ?model=none    no AI endpoint and no model at the start (CR-13).
 *   ?model=remote  a remote AI endpoint at the start (CR-13).
 *   ?key=env       the API key comes from the environment (CR-13).
 *   ?fail=explain  the explain job ends in the error state (CR-13).
 *   ?key=other     the saved key is for an other endpoint (CR-14, K3e).
 *   ?fail=models   list_models() gives an error (CR-14, K2e).
 *   ?fail=signout  sign_out() gives an error (CR-14, K4d).
 *   ?fast=1        short timers: the jobs end in some ms (the page tests of
 *                  CR-16 use it; tests/gui/cr16_page_harness.js).
 *   ?fail=explain_one     the second explain job of the window ends in the
 *                  error state; the other jobs end in done (CR-16, W9).
 *   ?fail=endpoint_changed the second explain() call gives the error of
 *                  lead ruling E15 at once (CR-16, W9).
 *   ?html=1        the insight text holds HTML markup (CR-16, W13).
 *   ?slow=<names>  the reply of each named method comes after 1500 ms, for
 *                  example ?slow=export_pdf,sign_out (CR-16 review, R1, R6).
 *   ?change=model  when the first explain job ends, the model name changes
 *                  (CR-16 review, R2).
 *   ?change=endpoint when the first explain job ends, the endpoint changes
 *                  to an other endpoint that is confirmed (R2).
 *   ?progress=fail progress() gives {ok: false} while an explain job runs
 *                  (R4). ?progress=reject: the Promise of progress() is
 *                  rejected. ?progress=none: progress() gives null.
 *   ?fail=settings_changed the second explain job ends in error with the
 *                  E15 text of the job in gui/api.py (R5).
 *   ?fail=server_endpoint_changed, ?fail=server_settings_changed the
 *                  second explain job ends in error with a model server
 *                  text that holds "endpoint changed" or "settings
 *                  changed" (R5).
 *   ?fail=server_call_endpoint_changed the second explain() call gives a
 *                  model server text with "endpoint changed" at once (R5).
 *   ?orphans=none  results() gives no orphaned assignment (CR-17, O4).
 *   ?unresolved=0  results() gives unresolved_principal_count 0 (CR-17, O4).
 *   ?limited=1     the second principal (demo-ci-pipeline) has the tier
 *                  limited_change_access, one assignment with a condition
 *                  that ARRI evaluates, and one with a condition that it does
 *                  not evaluate (CR-20, N12, N14). Its place and its rank
 *                  number do not change.
 *   ?conditions=unread results() gives the notice of N5 in
 *                  summary.condition_note (CR-20, N5).
 *   ?principals=N  the scan finds N principals (0 to 99). results() gives
 *                  at most the first 50 of them, as the real GuiApi. The
 *                  first 11 are the demo principals; the others are
 *                  "demo-extra-NN" readers with the last rank (CR-22, S5).
 *   ?skipped=N     list_subscriptions() gives skipped N (CR-22, F3).
 *   ?subs=none     list_subscriptions() gives no subscription (CR-22, F3).
 *   ?command=TEXT  remove_command of the orphaned assignment (CR-22, T4).
 *   ?report=unsaved results() gives report_saved false (CR-22, S10).
 *   ?report=absent results() has no key report_saved (CR-22, S10).
 *
 * Success shapes: {ok: true, ...fields}. Error shape: {ok: false, error: "..."}.
 * Lead ruling G3 (CR-12): these success shapes are the contract. The real
 * GuiApi must give the same keys (see tests/gui/README.md). Only the judge
 * changes this file. CR-13 (Z5d) adds the seven methods of Z3. CR-14 adds
 * list_models and sign_out, the tenant parameter of sign_in, the keys
 * providers, provider, key_endpoint and key_matches of model_settings, and
 * the keys sends_key and key_endpoint of explain_plan. CR-15 (I4) removes
 * the key actions of the AI result: the result is {summary, model}, and the
 * summary is the insight text ("Capability Summary:" and "If Compromised:").
 * The CR-16 review (R1) makes save_model_settings, save_api_key and
 * clear_api_key give the busy error while a job runs. CR-17 (G4) removes
 * the score and the severity: results() gives subscriptions (the R2 items),
 * ranking_basis (the A9 line), the principals with the rank and the access
 * facts, orphaned_assignments and unresolved_principal_count. CR-20 (N5,
 * N12) adds the key condition of each assignment and the key condition_note
 * of the summary. CR-22 (S5, F3) gives up to 50 principals and adds the key
 * skipped of list_subscriptions(). It also adds the tier read_only (R1), the
 * Defender for Cloud source of the owner flags (O3), the double quotes in
 * the delete command (T4) and the key report_saved of results() (S10).
 */
(function () {
  "use strict";

  var DATA = {
    "subscriptions": [
      {
        "id": "00000000-0000-0000-0000-000000000001",
        "name": "demo-sub-prod",
        "state": "Enabled"
      },
      {
        "id": "00000000-0000-0000-0000-000000000002",
        "name": "demo-sub-dev",
        "state": "Enabled"
      }
    ],
    "summary": {
      "subscriptions_analyzed": 2,
      "total_assignments": 17,
      "unique_roles_assigned": 11,
      "principals_found": 11,
      "ai_enrichment": false,
      "condition_note": null
    },
    "ranking": [
      {
        "id": "00000000-0000-0000-0000-000000000002",
        "name": "demo-sub-dev",
        "assignment_count": 8,
        "principal_count": 6,
        "change_access_principals": 2,
        "full_control_principals": 2,
        "owner_count": 0,
        "owner_flags": [],
        "direct_user_assignments": 5
      },
      {
        "id": "00000000-0000-0000-0000-000000000001",
        "name": "demo-sub-prod",
        "assignment_count": 10,
        "principal_count": 8,
        "change_access_principals": 1,
        "full_control_principals": 3,
        "owner_count": 1,
        "owner_flags": [
          {
            "flag": "single_owner",
            "policy": "There should be more than one owner assigned to your subscription",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/defender-for-cloud/recommendations-reference-identity-access"
          }
        ],
        "direct_user_assignments": 7
      }
    ],
    "ranking_basis": "Ranking: principals that can change access come first, then principals with full control, then principals that can change access only within a condition, then the rest, then principals that can only read. Inside each tier, a wider scope ranks higher, then more scopes of that width. Microsoft defines the first two tiers (privileged administrator roles) and the scope hierarchy; the limited tier, the read only tier and putting the tier before the scope are ARRI's choice. ARRI ranks standing access that is assigned directly: it does not expand group members, and it does not read PIM eligible assignments or deny assignments. It ranks by a condition only when the condition is a list of the roles that the holder can assign. Each other condition gets a label and does not change the rank.",
    "principals": [
      {
        "display_name": "demo-owner",
        "principal_id": "00000000-0000-0000-0000-000000000011",
        "principal_type": "User",
        "rank": 1,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "change_access",
        "breadth": "subscription",
        "spread": 2,
        "assignment_count": 3,
        "access_summary": "Owner at subscription scope on 2 scopes",
        "capabilities": [
          "credential_access"
        ],
        "assignments": [
          {
            "role_name": "Owner",
            "classification": "privilege_escalation",
            "access_tier": "change_access",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a1",
            "direct_user": true
          },
          {
            "role_name": "User Access Administrator",
            "classification": "privilege_escalation",
            "access_tier": "change_access",
            "condition": null,
            "triggering_action": "microsoft.authorization/*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a2",
            "direct_user": true
          },
          {
            "role_name": "Key Vault Administrator",
            "classification": "credential_access",
            "access_tier": "other",
            "condition": null,
            "triggering_action": "microsoft.keyvault/vaults/*",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/security#microsoftkeyvault",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a3",
            "direct_user": true
          }
        ]
      },
      {
        "display_name": "demo-ci-pipeline",
        "principal_id": "00000000-0000-0000-0000-000000000018",
        "principal_type": "ServicePrincipal",
        "rank": 2,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "change_access",
        "breadth": "resource_group",
        "spread": 1,
        "assignment_count": 2,
        "access_summary": "Role Based Access Control Administrator at resource group scope",
        "capabilities": [],
        "assignments": [
          {
            "role_name": "Role Based Access Control Administrator",
            "classification": "privilege_escalation",
            "access_tier": "change_access",
            "condition": null,
            "triggering_action": "microsoft.authorization/roleassignments/write",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a4",
            "direct_user": false
          },
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "access_tier": "full_control",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a5",
            "direct_user": false
          }
        ]
      },
      {
        "display_name": "demo-contributor",
        "principal_id": "00000000-0000-0000-0000-000000000012",
        "principal_type": "User",
        "rank": 3,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "full_control",
        "breadth": "subscription",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Contributor at subscription scope",
        "capabilities": [],
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "access_tier": "full_control",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a6",
            "direct_user": true
          }
        ]
      },
      {
        "display_name": "demo-group",
        "principal_id": "00000000-0000-0000-0000-000000000016",
        "principal_type": "Group",
        "rank": 3,
        "resolution": "resolved",
        "group_member_count": 4,
        "access_tier": "full_control",
        "breadth": "subscription",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Contributor at subscription scope; group, 4 direct members",
        "capabilities": [],
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "access_tier": "full_control",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a7",
            "direct_user": false
          }
        ]
      },
      {
        "display_name": "demo-stacker",
        "principal_id": "00000000-0000-0000-0000-000000000017",
        "principal_type": "User",
        "rank": 5,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "full_control",
        "breadth": "resource_group",
        "spread": 2,
        "assignment_count": 4,
        "access_summary": "Contributor at resource group scope on 2 scopes",
        "capabilities": [
          "credential_access",
          "data_write"
        ],
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "access_tier": "full_control",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a8",
            "direct_user": true
          },
          {
            "role_name": "Key Vault Secrets User",
            "classification": "credential_access",
            "access_tier": "other",
            "condition": null,
            "triggering_action": "microsoft.keyvault/vaults/secrets/getsecret/action",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/security#microsoftkeyvault",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000a9",
            "direct_user": true
          },
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "access_tier": "full_control",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000aa",
            "direct_user": true
          },
          {
            "role_name": "Storage Blob Data Contributor",
            "classification": "data_write",
            "access_tier": "other",
            "condition": null,
            "triggering_action": "microsoft.storage/storageaccounts/blobservices/containers/blobs/delete",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-data",
            "scope_type": "resource_group",
            "scope_display_name": "rg-data",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-data/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000ab",
            "direct_user": true
          }
        ]
      },
      {
        "display_name": "Identity not found",
        "principal_id": "00000000-0000-0000-0000-00000000001d",
        "principal_type": "User",
        "rank": 6,
        "resolution": "not_found",
        "group_member_count": null,
        "access_tier": "full_control",
        "breadth": "resource_group",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Contributor at resource group scope",
        "capabilities": [],
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "access_tier": "full_control",
            "condition": null,
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old",
            "scope_type": "resource_group",
            "scope_display_name": "rg-old",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000ac",
            "direct_user": true
          }
        ]
      },
      {
        "display_name": "demo-backup-identity",
        "principal_id": "00000000-0000-0000-0000-000000000019",
        "principal_type": "ManagedIdentity",
        "rank": 7,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "other",
        "breadth": "subscription",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Storage Blob Data Reader at subscription scope",
        "capabilities": [
          "data_read"
        ],
        "assignments": [
          {
            "role_name": "Storage Blob Data Reader",
            "classification": "data_read",
            "access_tier": "other",
            "condition": null,
            "triggering_action": "microsoft.storage/storageaccounts/blobservices/containers/blobs/read",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000ae",
            "direct_user": false
          }
        ]
      },
      {
        "display_name": "demo-network-team",
        "principal_id": "00000000-0000-0000-0000-00000000001a",
        "principal_type": "Group",
        "rank": 8,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "other",
        "breadth": "resource_group",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Network Contributor at resource group scope; group, unknown direct members",
        "capabilities": [
          "resource_control_narrow"
        ],
        "assignments": [
          {
            "role_name": "Network Contributor",
            "classification": "resource_control_narrow",
            "access_tier": "other",
            "condition": null,
            "triggering_action": "microsoft.network/*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-network",
            "scope_type": "resource_group",
            "scope_display_name": "rg-network",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-network/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000af",
            "direct_user": false
          }
        ]
      },
      {
        "display_name": "demo-user-alice",
        "principal_id": "00000000-0000-0000-0000-00000000001b",
        "principal_type": "User",
        "rank": 8,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "other",
        "breadth": "resource_group",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Virtual Machine Contributor at resource group scope",
        "capabilities": [
          "credential_access"
        ],
        "assignments": [
          {
            "role_name": "Virtual Machine Contributor",
            "classification": "credential_access",
            "access_tier": "other",
            "condition": null,
            "triggering_action": "microsoft.storage/storageaccounts/listkeys/action",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/storage#microsoftstorage",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000b0",
            "direct_user": true
          }
        ]
      },
      {
        "display_name": "demo-auditor",
        "principal_id": "00000000-0000-0000-0000-00000000001c",
        "principal_type": "User",
        "rank": 10,
        "resolution": "resolved",
        "group_member_count": null,
        "access_tier": "read_only",
        "breadth": "management_group",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Reader at management group scope",
        "capabilities": [
          "read_only"
        ],
        "assignments": [
          {
            "role_name": "Reader",
            "classification": "read_only",
            "access_tier": "read_only",
            "condition": null,
            "triggering_action": "*/read",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/providers/Microsoft.Management/managementGroups/demo-mg",
            "scope_type": "management_group",
            "scope_display_name": "demo-mg",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/providers/Microsoft.Management/managementGroups/demo-mg/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000ad",
            "direct_user": true
          }
        ]
      },
      {
        "display_name": "00000000-0000-0000-0000-00000000001e",
        "principal_id": "00000000-0000-0000-0000-00000000001e",
        "principal_type": "ServicePrincipal",
        "rank": 11,
        "resolution": "unresolved",
        "group_member_count": null,
        "access_tier": "read_only",
        "breadth": "resource",
        "spread": 1,
        "assignment_count": 1,
        "access_summary": "Reader at resource scope",
        "capabilities": [
          "read_only"
        ],
        "assignments": [
          {
            "role_name": "Reader",
            "classification": "read_only",
            "access_tier": "read_only",
            "condition": null,
            "triggering_action": "*/read",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.KeyVault/vaults/kv-demo-app",
            "scope_type": "resource",
            "scope_display_name": "rg-app/kv-demo-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001",
            "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.KeyVault/vaults/kv-demo-app/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000b1",
            "direct_user": false
          }
        ]
      }
    ],
    "orphaned_assignments": [
      {
        "assignment_id": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000ac",
        "principal_id": "00000000-0000-0000-0000-00000000001d",
        "principal_type": "User",
        "role": "Contributor",
        "role_definition_id": "/subscriptions/00000000-0000-0000-0000-000000000001/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c",
        "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old",
        "scope_type": "resource_group",
        "subscription_id": "00000000-0000-0000-0000-000000000001",
        "remove_command": "az role assignment delete --ids \"/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-0000000000ac\""
      }
    ],
    "unresolved_principal_count": 1
  };

  var params = new URLSearchParams(window.location.search);
  var demo = params.get("mode") !== "signin";
  var failScan = params.get("fail") === "scan";
  var failSignIn = params.get("fail") === "signin";
  var cancelExport = params.get("cancel") === "export";

  var failExplain = params.get("fail") === "explain";
  var modelMode = params.get("model");
  var envKey = params.get("key") === "env";
  var otherKey = params.get("key") === "other";
  var failModels = params.get("fail") === "models";
  var failSignOut = params.get("fail") === "signout";
  // CR-16: short timers, one failed explain job, the E15 error, HTML text.
  var fast = params.get("fast") === "1";
  var failExplainOne = params.get("fail") === "explain_one";
  var failEndpointChanged = params.get("fail") === "endpoint_changed";
  var htmlText = params.get("html") === "1";
  // The CR-16 review (R1 to R6): slow replies, a change of the settings in
  // a run, a failed progress() and the error texts of R5.
  var slowNames = (params.get("slow") || "").split(",").filter(function (n) {
    return n;
  });
  var SLOW_MS = 1500;
  var changeMode = params.get("change");
  var progressMode = params.get("progress");
  var failText = {
    settings_changed: "The AI model settings changed. Click Summarize with AI again.",
    server_endpoint_changed: "Fake model server: the endpoint changed upstream (HTTP 502).",
    server_settings_changed: "Fake model server: the settings changed on the server side."
  }[params.get("fail")] || null;
  // CR-17 (G2, O4): the scan has no orphan, or no unresolved principal.
  var noOrphans = params.get("orphans") === "none";
  var noUnresolved = params.get("unresolved") === "0";
  // CR-20 (N12, N14): the limited tier and the two condition texts.
  if (params.get("limited") === "1") {
    var ci = DATA.principals[1];
    ci.access_tier = "limited_change_access";
    ci.access_summary += ", limited by a condition";
    ci.assignments[0].access_tier = "limited_change_access";
    ci.assignments[0].condition = {
      status: "limited",
      on: ["assignment"],
      assignable_roles: ["Key Vault Secrets User", "Reader"],
      text: "Limited by a condition: can assign only Key Vault Secrets User, Reader."
    };
    ci.assignments[1].role_name = "Reader";
    ci.assignments[1].classification = "read_only";
    ci.assignments[1].access_tier = "read_only";
    ci.assignments[1].triggering_action = "*/read";
    ci.assignments[1].condition = {
      status: "not_evaluated",
      on: ["assignment"],
      assignable_roles: [],
      text: "Has a condition, not evaluated."
    };
  }
  // CR-20 (N5): the preview read of the role definitions failed.
  if (params.get("conditions") === "unread") {
    DATA.summary.condition_note =
      "ARRI could not read the conditions inside role definitions, so a role that a condition limits " +
      "can rank too high.";
  }
  // CR-22 (S5): the number of principals that the scan finds.
  var DETAIL_LIMIT = 50;
  if (params.get("principals") !== null) {
    var wanted = Number(params.get("principals"));
    var last = DATA.principals[DATA.principals.length - 1];
    for (var extra = DATA.principals.length + 1; extra <= wanted; extra += 1) {
      var more = JSON.parse(JSON.stringify(last));
      more.principal_id = "00000000-0000-0000-0000-0000000000" + (0x20 + extra).toString(16);
      more.display_name = "demo-extra-" + extra;
      more.resolution = "resolved";
      DATA.principals.push(more);
    }
    DATA.principals = DATA.principals.slice(0, Math.min(wanted, DETAIL_LIMIT));
    DATA.summary.principals_found = wanted;
  }
  // CR-22 (F3): the subscriptions with a state that is not Enabled.
  var skipped = Number(params.get("skipped") || 0);
  if (params.get("subs") === "none") {
    DATA.subscriptions = [];
  }
  // CR-22 (T4): the text that the real GuiApi gives for an unsafe ID.
  if (params.get("command") !== null) {
    DATA.orphaned_assignments[0].remove_command = params.get("command");
  }
  var failCallText = params.get("fail") === "server_call_endpoint_changed"
    ? "Fake model server: the endpoint changed its address (HTTP 409)."
    : null;
  var changed = false;
  var STEP_MS = fast ? 40 : 700;
  var REPLY_MS = fast ? 5 : 30;
  var SIGN_IN_MS = fast ? 60 : 2000;
  // The count of explain() calls in this window (CR-16, W9).
  var explainCalls = 0;

  var signedIn = false;
  var lastSubIds = null;
  var current = null;
  var job = { state: "idle", fraction: 0, message: "", error: null };

  // The AI model settings (CR-13, Z3a). The fake never keeps a key value:
  // it keeps only the fact that a key is saved.
  var settings = {
    base_url: modelMode === "none" ? "" : modelMode === "remote" ? "https://fake-model.example.test/v1" : "http://localhost:11434/v1",
    model: modelMode === "none" ? "" : "fake-model"
  };
  var keySaved = otherKey;
  // The origin that the saved key is bound to (CR-14, K3a). Never the key.
  var keyOrigin = otherKey ? "http://127.0.0.1:18081" : null;
  var confirmed = {};

  // The providers of the picker (CR-14, K1c). The real GuiApi builds the
  // Ollama entry from the packaged preset in config/llm.json.
  var PROVIDERS = [
    { id: "ollama", name: "Ollama (local)", base_url: "http://localhost:11434/v1", needs_api_key: false },
    { id: "custom", name: "Custom endpoint", base_url: null, needs_api_key: null }
  ];

  function originOf(url) {
    var m = /^(https?):\/\/(?:[^@\/]*@)?([^\/?#]+)/i.exec(url || "");
    if (!m) {
      return null;
    }
    var scheme = m[1].toLowerCase();
    var host = m[2].toLowerCase();
    if ((scheme === "http" && /:80$/.test(host)) || (scheme === "https" && /:443$/.test(host))) {
      host = host.replace(/:\d+$/, "");
    }
    return scheme + "://" + host;
  }

  function providerId() {
    if (!settings.base_url) {
      return null;
    }
    var url = settings.base_url.replace(/\/$/, "");
    for (var i = 0; i < PROVIDERS.length; i += 1) {
      if (PROVIDERS[i].base_url && PROVIDERS[i].base_url === url) {
        return PROVIDERS[i].id;
      }
    }
    return "custom";
  }

  function keyMatches() {
    return keySaved && keyOrigin !== null && keyOrigin === originOf(settings.base_url);
  }
  var explained = {};

  function endpointLabel() {
    if (!settings.base_url) {
      return null;
    }
    return /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/)/.test(settings.base_url) ? "local address" : "remote";
  }

  function keySource() {
    if (envKey) {
      return "environment";
    }
    return keySaved ? "store" : null;
  }

  function settingsValue() {
    return {
      ok: true,
      base_url: settings.base_url,
      model: settings.model,
      endpoint_label: endpointLabel(),
      has_key: keySource() !== null,
      key_source: keySource(),
      overridden_by: envKey ? ["LLM_API_KEY"] : [],
      providers: PROVIDERS,
      provider: providerId(),
      key_endpoint: keySaved ? keyOrigin : null,
      key_matches: keyMatches()
    };
  }

  function findPrincipal(principalId) {
    if (current === null || typeof principalId !== "string") {
      return null;
    }
    return current.principals.filter(function (p) {
      return p.principal_id === principalId;
    })[0] || null;
  }

  function hasControl(text) {
    return /[\u0000-\u001f\u007f]/.test(text);
  }

  // The insight of CR-15 (I3, I4): the text layout of the report. It has
  // the two insight parts only, and no action.
  function fakeAi(p) {
    var a = p.assignments[0];
    var extra = htmlText ? " <img src=x onerror=alert(1)><b>bold</b>" : "";
    return {
      summary:
        "Capability Summary:\n- " + p.display_name + " can change " + p.assignments[0].role_name + " resources (fake AI text)." + extra + "\n\n" +
        "If Compromised:\n- An attacker who controls " + p.display_name + " could use " + a.role_name + " at " + a.scope +
        " to change the resources there (fake AI text).",
      model: settings.model
    };
  }

  function later(value) {
    return new Promise(function (resolve) {
      setTimeout(function () {
        resolve(JSON.parse(JSON.stringify(value)));
      }, REPLY_MS);
    });
  }

  function error(message) {
    return later({ ok: false, error: message });
  }

  // Give the reply of a slow method (?slow=) after SLOW_MS.
  function slowly(name, reply) {
    if (slowNames.indexOf(name) < 0) {
      return reply;
    }
    return new Promise(function (resolve) {
      setTimeout(function () {
        resolve(reply);
      }, SLOW_MS);
    });
  }

  // Change the settings when the first explain job ends (?change=, R2).
  function changeSettings() {
    if (changed || (changeMode !== "model" && changeMode !== "endpoint")) {
      return;
    }
    changed = true;
    if (changeMode === "model") {
      settings = { base_url: settings.base_url, model: "fake-model-other" };
      return;
    }
    // An other local endpoint that an earlier confirm step confirmed.
    settings = { base_url: "http://127.0.0.1:18082/v1", model: settings.model };
    confirmed[settings.base_url] = true;
  }

  function busy() {
    return job.state === "signing_in" || job.state === "scanning" || job.state === "explaining";
  }

  function runSteps(steps, onDone) {
    var i = 0;
    function next() {
      if (i >= steps.length) {
        onDone();
        return;
      }
      job.fraction = steps[i][0];
      job.message = steps[i][1];
      i += 1;
      setTimeout(next, STEP_MS);
    }
    next();
  }

  var api = {
    status: function () {
      return later({
        ok: true,
        signed_in: demo ? false : signedIn,
        username: !demo && signedIn ? "fake-user@example.test" : null,
        signed_in_at: !demo && signedIn ? "2026-12-15T10:00:00+00:00" : null,
        demo: demo
      });
    },

    sign_in: function (tenant) {
      if (demo) {
        return error("Sign-in is not available in demo mode.");
      }
      // CR-14 (K5a): an optional tenant: a GUID or a domain name.
      var typed = typeof tenant === "string" ? tenant.trim() : "";
      if (tenant !== undefined && tenant !== null && typeof tenant !== "string") {
        return error("The tenant must be text.");
      }
      if (typed && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(typed) &&
          !(typed.length <= 253 && /^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$/i.test(typed))) {
        return error("Type a tenant ID (a GUID) or a domain name, or leave the field empty.");
      }
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      job = { state: "signing_in", fraction: 0, message: "Sign in in the browser. ARRI waits up to 300 s.", error: null };
      setTimeout(function () {
        if (failSignIn) {
          job = { state: "error", fraction: 0, message: "", error: "Fake sign-in failure." };
          return;
        }
        signedIn = true;
        job = { state: "done", fraction: 1, message: "Signed in.", error: null };
      }, SIGN_IN_MS);
      return later({ ok: true });
    },

    list_subscriptions: function () {
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      if (!demo && !signedIn) {
        return error("No sign-in. Click Sign in first.");
      }
      lastSubIds = DATA.subscriptions.map(function (s) {
        return s.id;
      });
      return later({ ok: true, subscriptions: DATA.subscriptions, skipped: skipped });
    },

    start_scan: function (subscriptionIds) {
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      if (!Array.isArray(subscriptionIds) || subscriptionIds.length === 0) {
        return error("Select at least one subscription.");
      }
      if (lastSubIds === null) {
        return error("List the subscriptions first.");
      }
      for (var i = 0; i < subscriptionIds.length; i += 1) {
        if (typeof subscriptionIds[i] !== "string" || lastSubIds.indexOf(subscriptionIds[i]) < 0) {
          return error("Unknown subscription id.");
        }
      }
      current = null;
      explained = {};
      job = { state: "scanning", fraction: 0, message: "Starting the scan", error: null };
      var steps = subscriptionIds.map(function (id, n) {
        var sub = DATA.subscriptions.filter(function (s) {
          return s.id === id;
        })[0];
        return [(n + 1) / (subscriptionIds.length + 2), "Analyzing " + sub.name];
      });
      steps.push([(subscriptionIds.length + 1) / (subscriptionIds.length + 2), "Classifying assignments"]);
      steps.push([1, "Checking principals (" + DATA.summary.principals_found + " of " + DATA.summary.principals_found + ")"]);
      runSteps(steps, function () {
        if (failScan) {
          job = { state: "error", fraction: job.fraction, message: "", error: "Fake scan failure." };
          return;
        }
        current = DATA;
        job = { state: "done", fraction: 1, message: "Scan complete.", error: null };
      });
      return later({ ok: true });
    },

    progress: function () {
      if (progressMode && job.state === "explaining") {
        if (progressMode === "reject") {
          return Promise.reject(new Error("Fake progress failure (no answer)."));
        }
        if (progressMode === "none") {
          return later(null);
        }
        return error("Fake progress failure.");
      }
      var out = { ok: true, state: job.state, fraction: job.fraction, message: job.message };
      if (job.state === "error") {
        out.error = job.error;
      }
      return later(out);
    },

    results: function () {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      var orphans = noOrphans ? [] : current.orphaned_assignments;
      var unresolved = noUnresolved ? 0 : current.unresolved_principal_count;
      var saved = params.get("report") === "absent" ? {} : { report_saved: params.get("report") !== "unsaved" };
      return later(Object.assign(saved, {
        ok: true,
        summary: current.summary,
        subscriptions: current.ranking,
        ranking_basis: current.ranking_basis,
        principals: current.principals.map(function (p) {
          return {
            principal_id: p.principal_id,
            display_name: p.display_name,
            principal_type: p.principal_type,
            rank: p.rank,
            resolution: p.resolution,
            group_member_count: p.group_member_count,
            access_tier: p.access_tier,
            breadth: p.breadth,
            spread: p.spread,
            assignment_count: p.assignment_count,
            access_summary: p.access_summary,
            capabilities: p.capabilities,
            explained: !!explained[p.principal_id]
          };
        }),
        orphaned_assignments: orphans,
        unresolved_principal_count: unresolved
      }));
    },

    principal: function (principalId) {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      var found = findPrincipal(principalId);
      if (!found) {
        return error("Unknown principal id.");
      }
      return later({
        ok: true,
        principal: found,
        assignments: found.assignments,
        ai: explained[found.principal_id] || null
      });
    },

    export_pdf: function () {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      if (cancelExport) {
        return slowly("export_pdf", later({ ok: false, error: "cancelled" }));
      }
      return slowly("export_pdf", later({ ok: true, path: "/tmp/arri-fake-export.pdf" }));
    },

    // ---------------------------------------------------------------
    // CR-13: the AI summary and the AI model settings (Z3a to Z3g)
    // ---------------------------------------------------------------

    model_settings: function () {
      return later(settingsValue());
    },

    save_model_settings: function (baseUrl, model) {
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      if (typeof baseUrl !== "string" || typeof model !== "string") {
        return error("The endpoint URL and the model name must be text.");
      }
      var url = baseUrl.trim();
      if (!/^https?:\/\/[^\/\s@]+/i.test(url) || /\s/.test(baseUrl) || hasControl(baseUrl)) {
        return error("The endpoint URL is not usable. This message does not show the URL.");
      }
      var name = model.trim();
      if (!name || name.length > 200 || hasControl(name)) {
        return error("The model name must not be empty, must have at most 200 characters and no control character.");
      }
      settings = { base_url: url, model: name };
      return later(settingsValue());
    },

    save_api_key: function (key) {
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      if (typeof key !== "string" || !key.trim() || /\s/.test(key) || hasControl(key) || key.length > 4096) {
        return error("The API key is not usable. It must be text with no space or control character, at most 4096 characters.");
      }
      // CR-14 (K3a): the key is bound to the origin of the endpoint.
      if (!settings.base_url) {
        return error("Set the endpoint first.");
      }
      // The fake does not keep the value.
      keySaved = true;
      keyOrigin = originOf(settings.base_url);
      return later({ ok: true, has_key: true });
    },

    clear_api_key: function () {
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      keySaved = false;
      keyOrigin = null;
      return later({ ok: true, has_key: keySource() !== null });
    },

    explain_plan: function (principalId) {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      var found = findPrincipal(principalId);
      if (!found) {
        return error("Unknown principal id.");
      }
      if (!settings.base_url || !settings.model) {
        return error("No AI model is set. Open the AI model settings and set the endpoint URL and the model.");
      }
      var label = endpointLabel();
      var local = label === "local address";
      // CR-14 (K3f): sends_key, and key_endpoint when a key is sent.
      var sendsKey = envKey || keyMatches();
      var plan = {
        ok: true,
        endpoint: settings.model + " via " + settings.base_url + " (" + label + ")",
        is_local: local,
        data_leaves_machine: !local,
        input_tokens: 1200 + 150 * found.assignment_count,
        // CR-15 (I2): the output estimate of the insight, at most 500.
        output_tokens: 400,
        estimated_cost_usd: local ? null : 0.0042,
        needs_confirm: !confirmed[settings.base_url],
        sends_key: sendsKey
      };
      if (sendsKey) {
        plan.key_endpoint = originOf(settings.base_url);
      }
      return slowly("explain_plan", later(plan));
    },

    explain: function (principalId, confirm) {
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      var found = findPrincipal(principalId);
      if (!found) {
        return error("Unknown principal id.");
      }
      if (!settings.base_url || !settings.model) {
        return error("No AI model is set. Open the AI model settings and set the endpoint URL and the model.");
      }
      if (!confirmed[settings.base_url] && confirm !== true) {
        return error("Confirm the endpoint first. ARRI sent nothing.");
      }
      explainCalls += 1;
      if (failEndpointChanged && explainCalls === 2) {
        // The error of lead ruling E15. Nothing starts.
        return error(
          "The AI model endpoint changed after the confirm step. Click Summarize with AI again to see where the data goes. ARRI sent nothing."
        );
      }
      if (failCallText && explainCalls === 2) {
        // A model server text, not an error of gui/api.py. Nothing starts.
        return error(failCallText);
      }
      if (confirm === true) {
        confirmed[settings.base_url] = true;
      }
      var failThis = failExplain || ((failExplainOne || failText) && explainCalls === 2);
      job = { state: "explaining", fraction: 0, message: "Waiting for the model (" + settings.model + ") to summarize " + found.display_name + ".", error: null };
      // A job of some steps (CR-16, W9).
      runSteps([[0.3, "Sending the data"], [0.6, "Waiting for the model"], [0.9, "Saving the result"]], function () {
        if (failThis) {
          job = {
            state: "error",
            fraction: job.fraction,
            message: "",
            error: failText || "Fake model failure for " + found.display_name + "."
          };
          return;
        }
        explained[found.principal_id] = fakeAi(found);
        job = { state: "done", fraction: 1, message: "AI summary complete.", error: null };
        changeSettings();
      });
      return later({ ok: true });
    },

    open_source: function (url) {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      var known = false;
      current.principals.forEach(function (p) {
        p.assignments.forEach(function (a) {
          if (a.source === url || a.classification_source === url) {
            known = true;
          }
        });
      });
      if (typeof url !== "string" || !known || url.indexOf("https://learn.microsoft.com/") !== 0) {
        return error("ARRI opens only a Microsoft Learn source from the results.");
      }
      // The fake opens nothing. The real GuiApi opens the system browser.
      window.console.log("fake open_source: " + url);
      return later({ ok: true });
    },

    // ---------------------------------------------------------------
    // CR-14: the live model list (K2) and Sign out (K4)
    // ---------------------------------------------------------------

    list_models: function (providerId) {
      if (providerId !== "ollama" && providerId !== "saved") {
        return error("Unknown provider. ARRI sent nothing.");
      }
      if (providerId === "saved" && !settings.base_url) {
        return error("No endpoint is set. ARRI sent nothing.");
      }
      if (failModels) {
        return error("Fake model list failure: the endpoint did not answer.");
      }
      return later({ ok: true, models: ["fake-model", "fake-model-large", "fake-model-small"], provider: providerId });
    },

    sign_out: function () {
      if (demo) {
        return error("Sign-out is not available in demo mode.");
      }
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      // CR-14 (K4c, K4d): the results and the subscription list go, also
      // when the sign-out fails. The confirmed endpoints stay.
      current = null;
      lastSubIds = null;
      explained = {};
      job = { state: "idle", fraction: 0, message: "", error: null };
      if (failSignOut) {
        return slowly("sign_out", error("Fake sign-out failure."));
      }
      signedIn = false;
      return slowly("sign_out", later({ ok: true, signed_in: false }));
    }
  };

  window.pywebview = { api: api };

  // pywebview fires this event when the bridge is ready. Fire it after the
  // page scripts have added their listeners.
  function ready() {
    setTimeout(function () {
      window.dispatchEvent(new CustomEvent("pywebviewready"));
    }, 0);
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", ready);
  } else {
    ready();
  }
})();
