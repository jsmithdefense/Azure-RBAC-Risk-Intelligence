# ARRI: Azure RBAC Risk Intelligence

Status: early release (v0.2.0). Not stable. See [What is validated](#what-is-validated).

ARRI reads the role assignments of your Azure subscriptions. It puts each assigned role in a risk class by its permissions, and it ranks the principals (users, groups, service principals and managed identities) by severity, then by score. The result is one ranked list of who holds risky access across the subscriptions that you select. Where Microsoft documents the rule for a class, the report gives the Microsoft Learn page.

The scan needs no AI model. An optional AI step writes a summary and remediation actions for the principals that you select.

**Not in this version:**

- ARRI reads Azure role assignments only. It does not read Microsoft Entra directory roles, PIM eligible assignments, deny assignments or conditions (ABAC).
- A CLI scan shows and saves only the first 10 principals in the ranking.
- The CLI always asks questions. It has no flag to run without them.

## Install

ARRI needs Python 3.11 or later. The live sign-in was tested on macOS only. CI runs the tests on Linux.

```bash
git clone https://github.com/jsmithdefense/ARRI
cd ARRI
pipx install .
```

Without pipx, use `pip install .` in a virtual environment. The install gives two commands: `arri` (the CLI) and `arri-mcp`, a server for AI assistants that use the [Model Context Protocol](https://modelcontextprotocol.io) (MCP).

## Quick start

```bash
arri --demo
```

The demo reads a demo tenant that is in the package. It needs no Azure account and no sign-in, and it makes no Azure call.

A run has these steps:

1. Select the subscriptions from a numbered list (`0` is all).
2. ARRI scans them, prints the results and saves a JSON report.
3. If you set an AI model, ARRI asks about the AI step.
4. ARRI asks `Export report as PDF? [y/N]`.
5. ARRI asks `Run remediation engine? [y/N]`.

For a real tenant:

```bash
arri login      # one browser sign-in
arri            # scan the subscriptions that you select
arri logout     # remove the saved sign-in
```

- Sign in with an account that has the `Reader` role on the subscriptions. For the names of principals, ARRI also uses the directory read permissions that a member user has by default. A guest account sees IDs in place of names. Use an account that can delete role assignments only if you plan to remove assignments.
- ARRI keeps the tokens in the encrypted store of the operating system. Later scans open no browser, unless Microsoft asks for a new sign-in.
- `~/.arri/signin.json` holds who signed in and when. It holds no token.
- If your account is in more than one tenant, or a scan finds no subscriptions, use `arri login --tenant TENANT`. `TENANT` is the tenant ID or the domain name.
- Reports go to `reports/` in the working directory, or to the folder that `ARRI_REPORTS_DIR` names.

## Desktop GUI

The desktop GUI is an optional window for the same scan. To install it, use the `gui` extra in the ARRI folder:

```bash
pipx install ".[gui]"
```

Without pipx, use `pip install ".[gui]"` in a virtual environment.

```bash
arri gui          # open the window for a real tenant
arri gui --demo   # open the window on the demo tenant (no sign-in, no Azure call)
```

The window walks you through six steps. A step bar at the top shows the six steps, the current step and the steps that are done. **Back** and **Next** move between the steps. While a job runs, the navigation is disabled.

1. **Sign in:** click **Sign in**. The window shows the user name and the sign-in time. It does not show the tenant ID. The optional field **Tenant (ID or domain)** limits the sign-in to one tenant. Leave it empty to let Microsoft pick the tenant. If ARRI finds no subscriptions, type the tenant ID or the domain of the subscription and click **Sign in** again. ARRI does not keep the typed tenant. Demo mode shows the banner "Demo tenant, no Azure call", starts at step 2 and marks this step as not needed.
2. **Subscriptions:** select the subscriptions (all are selected first). **Next** needs at least one subscription.
3. **AI model (optional):** set the AI model for the Insight step (see [Explain](#explain) below), or click **Skip AI**.
4. **Scan:** click **Scan**. A progress bar shows the current step. When the scan is done, the window goes to the Insight step.
5. **Insight:** read the tenant summary, the subscription ranking and the top 10 principals. The order is severity first, then score. Click a principal to see its assignments: severity, score, role, class, the action that decided the class, scope, subscription and the Microsoft Learn source. The first 3 principals are ticked. Change the ticks, then click **Explain the ticked principals (N)** to get the AI insight for each ticked principal. With no AI model, the step says "AI is off": go back to the AI model step or go on to the report.
6. **Report:** the step lists the principals with insight and the principals that failed, with the error. Click **Export PDF** and select a file in the save dialog.

A move between the steps keeps the results and the insight. When results exist, a click on **Scan** asks first: a new scan makes a new report. Export the PDF first if you want to keep the insight. While a job, a run or the PDF export runs, the AI model settings are locked.

**Sign out** shows in each step after a sign-in. It returns to step 1. **Sign out** in the window also signs out the arri CLI and the MCP server on this computer, because they use the same saved sign-in (it does the same as `arri logout`). It clears the results in the window. The GUI does not run remediation, and it has no weights editor.

Limits:

- The GUI was tested on macOS only. Windows needs the Microsoft Edge WebView2 Runtime. Linux needs a pywebview backend (Qt or GTK). On Linux, the extra installs the Qt backend.
- If you close the browser before the sign-in is complete, the window waits for the azure-identity time-out (300 s) and then shows an error.
- The GUI keeps the sign-in only in the encrypted token store of the operating system (for example, the keyring on Linux). With no usable token store, the GUI cannot sign in. It shows the error. Use the CLI (`arri`) in a terminal: it can keep a sign-in in memory for one run.
- pywebview 6.2.1 does not have the hardening of the JS bridge that is planned upstream. Thus ARRI sets the protections itself: no file URLs, no downloads, no debug port, a strict Content Security Policy, and only the page of the package in the window.
- The GUI shows the top 10 principals, as the CLI does.
- The tests check the API key store only with fakes. A live check of the store is planned on macOS only.

### Explain

**Explain** sends the data of one principal to your AI model. This is the same data as the AI step of the CLI. In the GUI, Explain gives insight only: what the principal can do across the environment, and how an attacker who controls the principal could use each role at its scope (under the headings "Capability summary" and "If compromised"). The GUI gives no recommendations and no remediation actions. Recommendations tied to a measured reduction of risk may come in a later release. The CLI AI step keeps its recommended actions and remediation actions. The AI text has the label "AI output from <model>. Check it before you act." Explain does not tell why a principal matters to your business. Business context is not in this version.

- **Explain the ticked principals:** the Insight step explains the ticked principals one at a time. First a confirm step shows the endpoint, whether it has a local address or is remote, whether the data leaves this machine, where the API key goes (or that no key is sent), the number of principals, the summed estimated tokens and the summed estimated cost (or "no cost estimate"). A local model can take a minute or more for each principal. Click **Send** to start, or **Cancel** to send nothing. The confirm step shows for each run. The progress line shows "Explaining k of N: <name>". **Stop** ends the run after the current principal. A principal that fails does not stop the run; the Report step shows its error.
- **Explain one principal:** click **Explain** in the principal detail. The first Explain to an endpoint in a window shows the confirm step. Later Explain calls of one principal to the same endpoint run at once until you close the window.
- **AI model settings:** click **AI model settings** in the header. Choose a provider: **Ollama (local)** uses the URL of the packaged Ollama preset, or **Custom endpoint** takes the URL of any OpenAI-compatible endpoint that you type. Other providers are not tested in this release; a later release may or may not add them. Type the model name, or click **Load models** to get the model names from the endpoint (this request sends no RBAC data). Add an API key if the endpoint needs one. Click **Save**. **Clear key** deletes the saved key. Each field shows its value in use or "Not set". The key line says "A key is saved for <endpoint>", that the saved key is for a different endpoint, "Key from the environment" or "No key". It never shows the key.
- **The key:** the GUI keeps the key in the secret store of the operating system: the Keychain on macOS, DPAPI on Windows, libsecret on Linux. The saved key is used only for the endpoint it was saved for: ARRI saves the key with the origin (scheme, host and port) of the endpoint, and sends it only to that origin. After you change the endpoint, save the key again. A non-empty `LLM_API_KEY` in the environment comes first and goes to any endpoint. The CLI and the MCP server read the key only from `LLM_API_KEY`, never from the secret store.
- **The settings file:** the GUI writes the endpoint URL and the model name to `llm.json` in the ARRI state folder (`~/.arri/llm.json`, or `$ARRI_STATE_DIR/llm.json`). The file never holds a key. The order: if `ARRI_LLM_CONFIG` is set, that file replaces all files. Else ARRI reads the packaged settings, and the keys of `~/.arri/llm.json` replace them. `LLM_BASE_URL` and `LLM_MODEL` in the environment replace both. The screen names each variable that replaces a saved value.
- **The CLI and the MCP server also read this file.** For the MCP server and the model run tool, an endpoint in this file counts as set by the operator.
- **The PDF:** each principal that you explained in this report shows in Section 5 (also a principal that you explained from its detail), with the model name and the line "This section is AI output. Check it before you act." A PDF with failed principals is allowed.
- **Demo:** Explain works on the demo tenant too, but it still needs a model endpoint. For example, start a local Ollama server, then choose **Ollama (local)** and a model name in the AI model settings.

## What ARRI needs access to

| What | Why | Access |
|---|---|---|
| Sign-in | A browser sign-in with the public "Microsoft Azure CLI" application. ARRI registers no application. | Delegated: ARRI has the access of the signed-in user, no more. Your Conditional Access policies for Azure management and Microsoft Graph apply. |
| Azure Resource Manager | Lists subscriptions, and reads role assignments and role definitions | The built-in `Reader` role includes these read operations. A remove action needs `Microsoft.Authorization/roleAssignments/delete`. |
| Microsoft Graph | The names of principals and the member counts of groups | Read only. Microsoft documents that a member user with the default permissions has enough. |
| AI endpoint | The optional AI step, only when you set an endpoint | The CLI sends data only after your `y`. The GUI sends data only after **Send** in the confirm step (once for each endpoint in a window). The MCP tool sends data only when the client sets `dry_run` to false. |
| Your machine | The tokens, `~/.arri/signin.json`, and the reports | The reports hold names, IDs and scope paths. Protect them. |

ARRI's own code contacts only the Microsoft sign-in host, `management.azure.com`, `graph.microsoft.com`, and the AI endpoint that you set. The demo contacts no Microsoft host.

## What a scan prints

Part of the output of `arri --demo`:

```
TENANT-LEVEL RISK SUMMARY
==========================================================================================
Subscriptions analyzed: 2
Role assignments: 20
Unique roles: 12
...
Top risky principals:

Name = demo-owner | Type = User | ID = 00000000-0000-0000-0000-000000000011 | Severity = Critical | Score = 200 | Assignments = 3 | Riskiest Role = Owner
  - Critical | 75 | Owner | Action = * | Classification = privilege_escalation | Scope = subscription (subscription) | Sub = ...00000001
  - Critical | 75 | User Access Administrator | Action = microsoft.authorization/* | Classification = privilege_escalation | Scope = subscription (subscription) | Sub = ...00000002
  - Medium | 50 | Key Vault Administrator | Action = microsoft.keyvault/vaults/* | Classification = credential_access | Scope = rg-app (resource_group) | Sub = ...00000001
...
```

`Action` is the permission that put the role in its class. With an AI model, the report and the PDF also get a summary and recommended actions for each principal that you select. [Scores](#scores) tells how ARRI calculates the numbers.

## AI model (optional)

ARRI ships with no AI endpoint and no model. To use the AI step, set an endpoint that accepts the OpenAI-compatible chat completions protocol:

| Setting | Meaning |
|---|---|
| `LLM_BASE_URL` | The endpoint URL. |
| `LLM_MODEL` | The model name. |
| `LLM_API_KEY` | The key, from the environment only. A local server usually needs none. The GUI can also use a key from the secret store (see [Explain](#explain)). |
| `ARRI_LLM_CONFIG` | A JSON file with `base_url`, `model`, `max_tokens` and other request settings. |
| `~/.arri/llm.json` | The endpoint and the model that the GUI saved. Read when `ARRI_LLM_CONFIG` is not set. |

A local example with Ollama:

```bash
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=<model name>
arri --demo
```

If a local model gives an answer that is cut off or empty, set a higher `max_tokens` (the default is 4000) in the `ARRI_LLM_CONFIG` file.

**Before ARRI sends data:**

1. If the endpoint is remote and `LLM_API_KEY` is not set, ARRI asks `Continue without a key? [y/N]`.
2. Select the principals from a numbered list: numbers with commas (`1,3`), `0` for all, or `S` to skip.
3. ARRI shows the endpoint, whether it is local or remote, and the estimated size. It asks `Proceed with AI enrichment? [y/N]`. Only `y` sends data.

**What ARRI sends:** for each principal that you select, its ID, name, type, severity and score. For each of its assignments, ARRI sends the role, the class, the permission that put the role in its class, the scope and the subscription.

**Local or remote:** an endpoint is local when its host is one of these:

- this machine: `localhost`, `0.0.0.0`, `host.docker.internal` or a loopback address
- a private address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
- a link-local address

Each other address and each other host name is remote. ARRI judges only the address: a gateway on a local address that sends the request on to a cloud provider still shows as local.

ARRI sends a request for a local endpoint directly, never through a proxy. Thus a proxy setting cannot send the data for a local endpoint to a different server. A request for a remote endpoint uses your proxy settings. ARRI follows no redirect of the AI endpoint: if the endpoint answers with a redirect, that request fails with an error, and ARRI sends nothing to the new address. Set the final URL of the endpoint.

## Remediation

To start remediation, answer `y` to `Run remediation engine? [y/N]` at the end of a scan. ARRI then lists the actions that the AI step wrote into the report. Select them by number (`0` is all, `S` skips).

| Action type | What ARRI does |
|---|---|
| `remove_role_assignment` | Deletes the role assignment, then checks that it is gone. |
| `convert_to_pim_eligible` | Prints the PIM steps for the Azure portal. It changes nothing. |
| `manual_review_required` | Prints the description. It changes nothing. |

- Each action asks `Execute this remediation? [y/N]`, unless it is blocked.
- A remove action runs only when you start the scan with `arri --allow-remove-assignments`. Its principal, role and scope must also agree with an assignment in the report.
- ARRI shows each other remove action with a `blocked:` line and does not run it.
- After a delete, ARRI reads the assignments again to make sure that the assignment is gone. If this second read fails, ARRI shows the result as `UNVERIFIED`. Then examine the assignment in the Azure portal.
- Each action that runs or is blocked goes into `remediation_audit_<time>.json` in the reports folder.

> **Disclaimer.** An AI model writes the remediation actions. Nobody has verified them. A change to a role assignment can break production access. Before you approve an action, make sure that the principal, the role and the scope are correct, and that your organization approves the change. The author accepts no liability for changes that you make to your Azure environment.

## MCP server

`arri-mcp` is an MCP server over stdio. No tool changes Azure.

| Name | Kind | What it does |
|---|---|---|
| `azure_rbac_analyze` | tool | Full analysis. Saves a report file and returns its `report_id`. |
| `azure_rbac_get_high_risk` | tool | The first principals in the ranking (severity, then score). |
| `azure_rbac_explain_role` | tool | The class and the permissions of one role. |
| `azure_rbac_enrich` | tool | The AI step for a saved report. By default (`dry_run` true), it only shows the plan and sends nothing. |
| `azure_rbac_export_pdf` | tool | A PDF of a saved report. |
| `remediation_plan` | prompt | Gives the AI instructions and the report data to the client's own model. |
| `azure-rbac://taxonomy` | resource | The classes, with the meaning and the weight of each one. |

- The server never opens a browser. It uses the sign-in that `arri login` saved.
- The tools give names, IDs and scope paths to the MCP client. A client that uses a hosted model sends them to that provider.
- `ARRI_DEMO=1` makes the tools read the demo tenant.
- `AZURE_SUBSCRIPTION_ID` sets the subscription for a tool call that names none. The demo ignores it.
- `ARRI_MCP_MAX_PRINCIPALS` sets the maximum number of principals in one `azure_rbac_enrich` call.

An entry for a client that reads `mcpServers` (for example Claude Desktop):

```json
{
  "mcpServers": {
    "arri": {
      "command": "arri-mcp",
      "env": { "ARRI_REPORTS_DIR": "~/arri-reports" }
    }
  }
}
```

## Scores

ARRI reads the permissions of each role definition. The first class that matches is the class of the role:

| Class | The role can | Weight |
|---|---|---|
| `privilege_escalation` | write role assignments, role definitions or deny assignments, or elevate access | 50 |
| `resource_control_broad` | keep `*`, `*/write` or `*/delete` after its `notActions` | 35 |
| `credential_access` | get or reset a key, a secret, a token or a connection string | 35 |
| `data_write` | change, delete, send, receive or sign data through the data plane | 30 |
| `data_read` | read stored data through the data plane | 25 |
| `resource_control_narrow` | write to some resource types, but not to all | 20 |
| `read_only` | read only. Writes to support tickets, classic alert rules and deployments also count as read, in ARRI's judgment, and so does an `/action` operation with a read-style name (for example `list` or `get`). | 5 |
| `custom_or_unknown` | (ARRI found no class for the role) | 12 |

The score of one assignment is the sum of three numbers:

- the role weight
- the scope weight: subscription 25, resource group 15, resource 5
- a modifier for the type of the principal: service principal and managed identity 10, group 5, user 0

An assignment is Critical from 75, High from 60 and Medium from 40. The score of a principal is the sum of its assignments: Critical from 150, High from 120, Medium from 80. The severity of a principal is never lower than the severity of its worst assignment.

ARRI ranks the principals by severity first, then by score. Thus a principal with one Critical assignment ranks above a principal with a higher score that is only Medium.

**The weights and thresholds are ARRI's own judgment.** Microsoft publishes no such numbers. Each report and each scan says so. In the report, each assignment has a `basis` and, where Microsoft documents the rule, a `source`. To use your own weights, set `ARRI_RISK_WEIGHTS` to a JSON file with the same keys as `src/arri/config/risk_weights.json`.

**Other limits:**

- `credential_access` counts only the operations in ARRI's own list. A credential operation that is not in the list gets a lower class.
- ARRI scores a management group scope as a subscription scope.
- A group is one principal. ARRI counts its members, but it does not score them.
- ARRI does not find privilege escalation paths, and it does not compare the tenant before and after a remediation.

## Potential additions

ARRI does not do these things. They are ideas for whoever builds on ARRI, with no plan or date:

- **Microsoft Entra ID:** directory roles (for example Global Administrator), next to the Azure roles.
- **More of Azure RBAC:** PIM eligible assignments, deny assignments, conditions on assignments (ABAC), a separate weight for a management group scope, and the members of a group as principals.
- **Credential operations from Microsoft data:** take the list from Microsoft's provider operations data, in place of ARRI's own list of names.
- **A check for new built-in roles:** compare the packaged role data with Microsoft's current list.
- **Use of access:** the last sign-in of a principal, to find access that nobody uses.
- **Attack paths:** how one permission leads to another. BloodHound, with its AzureHound collector, already does this.
- **A scan with no questions:** for scripts and CI.

## What is validated

- [x] The test suite passes on macOS. CI runs it on Linux with Python 3.11 and 3.15 for each push and pull request, with a secret scan.
- [x] CI installs ARRI with pipx on a clean runner and runs `arri --help` and `arri-mcp --help`. A separate CI job runs `arri --demo` with the outbound network blocked.
- [x] A live sign-in and two scans on macOS against a test tenant (2026-12-14).
- [x] A local model run with Ollama on the demo tenant (2026-12-14). This shows that the local path works. It is not a model benchmark.
- [x] `arri-mcp` as its own process: an MCP client listed the tools and called one on the demo tenant.
- [ ] The scores against a lab with known access
- [ ] Sign-in on Windows and on a Linux desktop
- [ ] A hosted AI endpoint on this version
- [ ] The API key store of the GUI on a real system (the tests use fakes; a live check is planned on macOS only)
- [ ] The accuracy of the AI text (one summary from the local run had a wrong claim)
- [ ] The remediation engine on a live tenant
- [ ] A comparison of models (ARRI recommends none)
- [ ] Large tenants

## License

Apache License 2.0. See [LICENSE](LICENSE).
