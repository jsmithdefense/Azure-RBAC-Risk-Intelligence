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
 *
 * Success shapes: {ok: true, ...fields}. Error shape: {ok: false, error: "..."}.
 * Lead ruling G3 (CR-12): these success shapes are the contract. The real
 * GuiApi must give the same keys (see tests/gui/README.md). Only the judge
 * changes this file.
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
      "total_assignments": 20,
      "unique_roles_assigned": 12,
      "principals_found": 12,
      "ai_enrichment": false
    },
    "subscription_risk_ranking": [
      {
        "id": "00000000-0000-0000-0000-000000000001",
        "name": "demo-sub-prod",
        "total_score": 545,
        "assignment_count": 11,
        "principal_count": 9
      },
      {
        "id": "00000000-0000-0000-0000-000000000002",
        "name": "demo-sub-dev",
        "total_score": 485,
        "assignment_count": 9,
        "principal_count": 7
      }
    ],
    "scoring_basis": "Scoring: the weights and the severity thresholds are tool judgment. ARRI sets these numbers. Microsoft does not give them.",
    "principals": [
      {
        "display_name": "demo-owner",
        "principal_id": "00000000-0000-0000-0000-000000000011",
        "principal_type": "User",
        "cumulative_score": 200,
        "severity": "Critical",
        "assignment_count": 3,
        "riskiest_role": "Owner",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Owner",
            "classification": "privilege_escalation",
            "score": 75,
            "severity": "Critical",
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          },
          {
            "role_name": "User Access Administrator",
            "classification": "privilege_escalation",
            "score": 75,
            "severity": "Critical",
            "triggering_action": "microsoft.authorization/*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          },
          {
            "role_name": "Key Vault Administrator",
            "classification": "credential_access",
            "score": 50,
            "severity": "Medium",
            "triggering_action": "microsoft.keyvault/vaults/*",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/security#microsoftkeyvault",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          }
        ]
      },
      {
        "display_name": "demo-stacker",
        "principal_id": "00000000-0000-0000-0000-000000000017",
        "principal_type": "User",
        "cumulative_score": 195,
        "severity": "Critical",
        "assignment_count": 4,
        "riskiest_role": "Contributor",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "score": 50,
            "severity": "Medium",
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          },
          {
            "role_name": "Key Vault Secrets User",
            "classification": "credential_access",
            "score": 50,
            "severity": "Medium",
            "triggering_action": "microsoft.keyvault/vaults/secrets/getsecret/action",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/security#microsoftkeyvault",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          },
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "score": 50,
            "severity": "Medium",
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          },
          {
            "role_name": "Storage Blob Data Contributor",
            "classification": "data_write",
            "score": 45,
            "severity": "Medium",
            "triggering_action": "microsoft.storage/storageaccounts/blobservices/containers/blobs/delete",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-data",
            "scope_type": "resource_group",
            "scope_display_name": "rg-data",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          }
        ]
      },
      {
        "display_name": "demo-ci-pipeline",
        "principal_id": "00000000-0000-0000-0000-000000000018",
        "principal_type": "ServicePrincipal",
        "cumulative_score": 135,
        "severity": "Critical",
        "assignment_count": 2,
        "riskiest_role": "Role Based Access Control Administrator",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Role Based Access Control Administrator",
            "classification": "privilege_escalation",
            "score": 75,
            "severity": "Critical",
            "triggering_action": "microsoft.authorization/roleassignments/write",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          },
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "score": 60,
            "severity": "High",
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          }
        ]
      },
      {
        "display_name": "demo-group",
        "principal_id": "00000000-0000-0000-0000-000000000016",
        "principal_type": "Group",
        "cumulative_score": 65,
        "severity": "High",
        "assignment_count": 1,
        "riskiest_role": "Contributor",
        "group_member_count": 4,
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "score": 65,
            "severity": "High",
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          }
        ]
      },
      {
        "display_name": "demo-contributor",
        "principal_id": "00000000-0000-0000-0000-000000000012",
        "principal_type": "User",
        "cumulative_score": 60,
        "severity": "High",
        "assignment_count": 1,
        "riskiest_role": "Contributor",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Contributor",
            "classification": "resource_control_broad",
            "score": 60,
            "severity": "High",
            "triggering_action": "*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          }
        ]
      },
      {
        "display_name": "demo-backup-identity",
        "principal_id": "00000000-0000-0000-0000-000000000019",
        "principal_type": "ManagedIdentity",
        "cumulative_score": 60,
        "severity": "High",
        "assignment_count": 1,
        "riskiest_role": "Storage Blob Data Reader",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Storage Blob Data Reader",
            "classification": "data_read",
            "score": 60,
            "severity": "High",
            "triggering_action": "microsoft.storage/storageaccounts/blobservices/containers/blobs/read",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001",
            "scope_type": "subscription",
            "scope_display_name": "subscription",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          }
        ]
      },
      {
        "display_name": "demo-secrets-app",
        "principal_id": "00000000-0000-0000-0000-000000000013",
        "principal_type": "ServicePrincipal",
        "cumulative_score": 50,
        "severity": "Medium",
        "assignment_count": 1,
        "riskiest_role": "Key Vault Secrets User",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Key Vault Secrets User",
            "classification": "credential_access",
            "score": 50,
            "severity": "Medium",
            "triggering_action": "microsoft.keyvault/vaults/secrets/getsecret/action",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/security#microsoftkeyvault",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-app/providers/Microsoft.KeyVault/vaults/kv-demo-app",
            "scope_type": "resource",
            "scope_display_name": "rg-app/kv-demo-app",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          }
        ]
      },
      {
        "display_name": "demo-user-alice",
        "principal_id": "00000000-0000-0000-0000-00000000001b",
        "principal_type": "User",
        "cumulative_score": 50,
        "severity": "Medium",
        "assignment_count": 1,
        "riskiest_role": "Virtual Machine Contributor",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Virtual Machine Contributor",
            "classification": "credential_access",
            "score": 50,
            "severity": "Medium",
            "triggering_action": "microsoft.storage/storageaccounts/listkeys/action",
            "basis": "microsoft_documented",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/permissions/storage#microsoftstorage",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-app",
            "scope_type": "resource_group",
            "scope_display_name": "rg-app",
            "subscription_id": "00000000-0000-0000-0000-000000000002"
          }
        ]
      },
      {
        "display_name": "demo-identity",
        "principal_id": "00000000-0000-0000-0000-000000000014",
        "principal_type": "ManagedIdentity",
        "cumulative_score": 45,
        "severity": "Medium",
        "assignment_count": 1,
        "riskiest_role": "Storage Blob Data Contributor",
        "group_member_count": null,
        "assignments": [
          {
            "role_name": "Storage Blob Data Contributor",
            "classification": "data_write",
            "score": 45,
            "severity": "Medium",
            "triggering_action": "microsoft.storage/storageaccounts/blobservices/containers/blobs/delete",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/stdemodata",
            "scope_type": "resource",
            "scope_display_name": "rg-data/stdemodata",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          }
        ]
      },
      {
        "display_name": "demo-network-team",
        "principal_id": "00000000-0000-0000-0000-00000000001a",
        "principal_type": "Group",
        "cumulative_score": 40,
        "severity": "Medium",
        "assignment_count": 1,
        "riskiest_role": "Network Contributor",
        "group_member_count": 3,
        "assignments": [
          {
            "role_name": "Network Contributor",
            "classification": "resource_control_narrow",
            "score": 40,
            "severity": "Medium",
            "triggering_action": "microsoft.network/*",
            "basis": "microsoft_rule",
            "source": "https://learn.microsoft.com/azure/role-based-access-control/role-definitions",
            "classification_source": "inferred_from_permissions",
            "scope": "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-network",
            "scope_type": "resource_group",
            "scope_display_name": "rg-network",
            "subscription_id": "00000000-0000-0000-0000-000000000001"
          }
        ]
      }
    ]
  };

  var params = new URLSearchParams(window.location.search);
  var demo = params.get("mode") !== "signin";
  var failScan = params.get("fail") === "scan";
  var failSignIn = params.get("fail") === "signin";
  var cancelExport = params.get("cancel") === "export";

  var signedIn = false;
  var lastSubIds = null;
  var current = null;
  var job = { state: "idle", fraction: 0, message: "", error: null };

  function later(value) {
    return new Promise(function (resolve) {
      setTimeout(function () {
        resolve(JSON.parse(JSON.stringify(value)));
      }, 30);
    });
  }

  function error(message) {
    return later({ ok: false, error: message });
  }

  function busy() {
    return job.state === "signing_in" || job.state === "scanning";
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
      setTimeout(next, 700);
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

    sign_in: function () {
      if (demo) {
        return error("Sign-in is not available in demo mode.");
      }
      if (busy()) {
        return error("A job is running. Wait for it to end.");
      }
      job = { state: "signing_in", fraction: 0, message: "Sign in in the browser. ARRI waits up to 300 s.", error: null };
      setTimeout(function () {
        if (failSignIn) {
          job = { state: "error", fraction: 0, message: "", error: "Fake sign-in failure. Use the CLI: arri login." };
          return;
        }
        signedIn = true;
        job = { state: "done", fraction: 1, message: "Signed in.", error: null };
      }, 2000);
      return later({ ok: true });
    },

    list_subscriptions: function () {
      if (!demo && !signedIn) {
        return error("No sign-in. Click Sign in first.");
      }
      lastSubIds = DATA.subscriptions.map(function (s) {
        return s.id;
      });
      return later({ ok: true, subscriptions: DATA.subscriptions });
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
      job = { state: "scanning", fraction: 0, message: "Starting the scan", error: null };
      var steps = subscriptionIds.map(function (id, n) {
        var sub = DATA.subscriptions.filter(function (s) {
          return s.id === id;
        })[0];
        return [(n + 1) / (subscriptionIds.length + 2), "Analyzing " + sub.name];
      });
      steps.push([(subscriptionIds.length + 1) / (subscriptionIds.length + 2), "Scoring assignments"]);
      steps.push([1, "Resolving principal names"]);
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
      return later({
        ok: true,
        summary: current.summary,
        subscription_risk_ranking: current.subscription_risk_ranking,
        scoring_basis: current.scoring_basis,
        principals: current.principals.map(function (p) {
          return {
            principal_id: p.principal_id,
            display_name: p.display_name,
            principal_type: p.principal_type,
            severity: p.severity,
            cumulative_score: p.cumulative_score,
            assignment_count: p.assignment_count,
            riskiest_role: p.riskiest_role,
            group_member_count: p.group_member_count
          };
        })
      });
    },

    principal: function (principalId) {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      var found = current.principals.filter(function (p) {
        return p.principal_id === principalId;
      })[0];
      if (!found) {
        return error("Unknown principal id.");
      }
      return later({ ok: true, principal: found, assignments: found.assignments });
    },

    export_pdf: function () {
      if (current === null) {
        return error("No results. Run a scan first.");
      }
      if (cancelExport) {
        return later({ ok: false, error: "cancelled" });
      }
      return later({ ok: true, path: "/tmp/arri-fake-export.pdf" });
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
