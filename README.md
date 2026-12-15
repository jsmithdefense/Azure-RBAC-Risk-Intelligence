# ARRI: Azure RBAC Risk Intelligence

Status: early release (v0.1.0). Not stable. See [Validated / Not validated](#validated--not-validated).

ARRI reads the role assignments of your Azure subscriptions. It puts each assigned role in a class by what its permissions allow, and it ranks the principals by a score. An AI model of your choice can add a summary and remediation actions for the principals that you select. The AI step is optional.

## Install

ARRI needs Python 3.11 or later.

```bash
git clone https://github.com/jsmithdefense/ARRI
cd ARRI
pipx install .
```

Or use `pip install .` in a virtual environment. The install gives two commands: `arri` (the CLI) and `arri-mcp` (the MCP server).

## Quick start

### Demo: no Azure account

```bash
arri --demo
```

The demo reads a demo tenant that is in the package. It needs no Azure account and no sign-in, and it makes no Azure call. All IDs are placeholders. It asks which subscriptions to scan (`0` is all), then about a PDF and about the remediation engine.

### A real tenant

```bash
arri login      # one browser sign-in
arri            # scan the subscriptions that you select
arri logout     # remove the saved sign-in
```

- `arri login` opens a browser one time and saves the sign-in. Later scans use the saved sign-in and open no browser. ARRI sets no age limit on it. It stays until you run `arri logout`, or until Microsoft or the tenant ends it.
- A scan with no saved sign-in opens the browser itself and saves the sign-in.
- The tokens go into the encrypted store of the operating system: the macOS Keychain, libsecret on Linux, or a file that DPAPI protects on Windows. ARRI never stores a token unencrypted. If the encrypted store is not usable (for example on Linux in an SSH session), `arri login` stops with an error, and a scan does one browser sign-in that it keeps in memory for that run.
- The file `signin.json` in `~/.arri` (or in the folder that `ARRI_STATE_DIR` names) holds who signed in and when. It holds no token.
- `arri login --tenant TENANT` signs in to one tenant. `TENANT` is the tenant ID or the domain name that the Azure portal shows. Use it for a personal Microsoft account, or when your account is in more than one tenant. Without it, Microsoft selects the tenant, and the sign-in can go to a tenant that has no subscriptions.
- ARRI does not use `az login` and does not use `DefaultAzureCredential`.

Reports go to `reports/` in the working directory, or to the folder that `ARRI_REPORTS_DIR` names. `--quiet` prints the summary only, not the role table and the principal list.

## What a scan prints

This is the output of `arri --demo` with no AI model configured, cut where `...` shows.

```
DEMO MODE: ARRI reads the demo tenant in the package. It makes no Azure call.
Note: no AI model is configured. The scan, the scores and the report do not need a model. ARRI skips the AI summaries and the remediation actions. To use a model, set LLM_BASE_URL and LLM_MODEL. A hosted endpoint also needs LLM_API_KEY.

Available subscriptions:
No    Name                                               ID                                       State
----------------------------------------------------------------------------------------------------
[1]    demo-sub-prod                                      00000000-0000-0000-0000-000000000001     Enabled
[2]    demo-sub-dev                                       00000000-0000-0000-0000-000000000002     Enabled

[0]    Analyze all subscriptions
...
TENANT-LEVEL RISK SUMMARY
==========================================================================================
Subscriptions analyzed: 2
Assigned roles: 20
Unique Assignments: 12

SUBSCRIPTION RISK RANKING
==========================================================================================
Rank   Subscription                                  Risk Score   Assignments   Principals
------------------------------------------------------------------------------------------
1      demo-sub-prod                                 545          11            9
2      demo-sub-dev                                  485          9             7

Assigned roles:

Role                                          Classification               Reason
------------------------------------------------------------------------------------------
Owner                                         privilege_escalation         *
Role Based Access Control Administrator       privilege_escalation         microsoft.authorization/roleassignments/write
User Access Administrator                     privilege_escalation         microsoft.authorization/*
Contributor                                   resource_control_broad       *
Key Vault Administrator                       credential_access            microsoft.keyvault/vaults/*
...
Reader                                        read_only                    */read

Top risky principals:

Name = demo-owner | Type = User | ID = 00000000-0000-0000-0000-000000000011 | Severity = Critical | Score = 200 | Assignments = 3 | Riskiest Role = Owner
  - Critical | 75 | Owner | Action = * | Classification = privilege_escalation | Scope = subscription (subscription) | Sub = ...00000001
  - Critical | 75 | User Access Administrator | Action = microsoft.authorization/* | Classification = privilege_escalation | Scope = subscription (subscription) | Sub = ...00000002
  - Medium | 50 | Key Vault Administrator | Action = microsoft.keyvault/vaults/* | Classification = credential_access | Scope = rg-app (resource_group) | Sub = ...00000001
...
Scoring: the weights and the severity thresholds are tool judgment. ARRI sets these numbers. Microsoft does not give them.
Report saved to demo-reports/rbac_risk_20261214_164207.json
No AI model is configured, so the AI step is skipped. To use a local Ollama server, set LLM_BASE_URL=http://localhost:11434/v1 and LLM_MODEL=<model>.
Export report as PDF? [y/N]: Run remediation engine? [y/N]:
```

No output of the AI step is shown here, because no model ran for this README. With a model, the AI step adds for each principal that you select: a summary of 3 to 5 sentences on what the principal can do, and a list of recommended actions with a priority, an effort, a reason, steps and a check. It writes them into the report file, and the PDF shows them.

## Scores and weights

**The class of a role.** ARRI reads the permissions of the role definition: `actions`, `notActions`, `dataActions` and `notDataActions`. Wildcards are expanded, and `notActions` remove operations. The first class that matches is the class of the role:

| Class | The role can | Weight |
|---|---|---|
| `privilege_escalation` | write role assignments, role definitions or deny assignments, or elevate access | 50 |
| `resource_control_broad` | keep `*`, `*/write` or `*/delete` after its `notActions` | 35 |
| `credential_access` | get or reset a key, a secret, a token or a connection string | 35 |
| `data_write` | change or delete stored data through the data plane | 30 |
| `data_read` | read stored data through the data plane | 25 |
| `resource_control_narrow` | write to some resource types, but not to all | 20 |
| `read_only` | only read | 5 |
| `custom_or_unknown` | (ARRI could not classify the role) | 12 |

**The score.** The score of one assignment is the role weight, plus the scope weight (subscription 25, resource group 15, resource 5), plus a modifier for the type of the principal (service principal and managed identity 10, group 5, user 0). An assignment is Critical from 75, High from 60 and Medium from 40. The score of a principal is the sum of its assignments. That sum is Critical from 150, High from 120 and Medium from 80, and it is never lower than the worst assignment of the principal.

**These numbers are ARRI's own judgment.** Microsoft publishes no such numbers. Each report says so in `metadata.scoring` (`weights_basis` is `tool_judgment`), the CLI prints it, and each classification in a report has a `basis` and a `source`. The scores are not validated against a lab with known access. Examine each finding.

`ARRI_RISK_WEIGHTS` names a JSON file that replaces the packaged weights file (`src/arri/config/risk_weights.json`). The file must have the same sections and the same keys. A report from such a run has `custom_weights: true`.

**Limits that are true today:**

- ARRI reads Azure role assignments only. It does not read Microsoft Entra directory roles, PIM eligible assignments or deny assignments.
- A condition on a role assignment (ABAC) is not read. An assignment with a condition gets the same score as one without.
- `credential_access` counts only the operations in ARRI's own list. Each one has a row on a Microsoft Learn page. A credential operation that is not in the list is not counted. A control-plane write on a Key Vault (`vaults/write`) is not counted.
- A scope that is not in a resource group is scored as a subscription scope. This includes a management group scope.
- A group is one principal. ARRI counts its members, but it does not score them.
- A CLI scan prints and saves the 10 principals with the highest scores.

## AI model (optional)

ARRI ships with no AI endpoint and no model. The scan, the scores and the report do not need one. To use the AI step, set an endpoint that accepts the OpenAI-compatible chat completions protocol.

| Setting | Meaning |
|---|---|
| `LLM_BASE_URL` | The endpoint URL. It must start with `http://` or `https://`. |
| `LLM_MODEL` | The model name. |
| `LLM_API_KEY` | The key. ARRI reads it only from the environment, never from a file. A local server usually needs none. |
| `ARRI_LLM_CONFIG` | The path of a JSON file with `base_url`, `model`, `max_tokens`, `temperature`, `timeout_seconds` and `pricing`. `LLM_BASE_URL` and `LLM_MODEL` in the environment come first. |

ARRI reads no `.env` file. Set the variables in the environment of the command.

**The note.** Each scan prints one `Note:` line on stderr when a setting is missing or the configuration is not usable. It names the settings that are missing. It never stops the scan.

**Local and remote.** An endpoint is local when its host is `localhost`, `host.docker.internal`, a loopback address or a private IP address. Each other host name is remote, also a name in your own network.

**Before data is sent.** The AI step comes after the report is saved, in this order:

1. If the endpoint is remote and `LLM_API_KEY` is not set, ARRI shows the endpoint and asks `Continue without a key? [y/N]`.
2. You select the principals (`S` skips the step).
3. ARRI shows the endpoint, whether it is local or remote, and the estimated size. It asks `Proceed with AI enrichment? [y/N]`. Only `y` sends data.

**What is sent.** For each principal that you select: its ID, name and type, its severity and score, and for each assignment the role name, the class, the action that decided the class, the scope path, and the subscription ID and name. The data goes only to the endpoint that you set. With a local endpoint it stays on your machine or in your network.

**A local example** with Ollama:

```bash
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=<model name>
arri --demo
```

**`max_tokens`.** The default is 4000. A local model that prints its reasoning can need more. If the answer is cut off or empty, set a higher `max_tokens` in the file that `ARRI_LLM_CONFIG` names:

```json
{
  "base_url": "http://localhost:11434/v1",
  "model": "<model name>",
  "max_tokens": 16000
}
```

**`python -m arri.model_run --out FILE [--principals N]`** is a developer tool. It runs the AI step on the demo tenant with the model that you set, and it writes the time, the counts, the token usage and the estimated cost to a JSON file. It makes no Azure call. ARRI recommends no model and compares none.

## Remediation

The remediation engine needs the actions that the AI step wrote into the report. Answer `y` to `Run remediation engine? [y/N]`, then select the actions.

| Action type | What ARRI does |
|---|---|
| `remove_role_assignment` | Deletes the role assignment with the Azure SDK, then makes sure that it is gone. |
| `convert_to_pim_eligible` | Prints the PIM steps for the Azure portal. It changes nothing. |
| `manual_review_required` | Prints the description. It changes nothing. |

- Each action asks `Execute this remediation? [y/N]`.
- A `remove_role_assignment` action is blocked unless you start the scan with `arri --allow-remove-assignments`. With the flag, each action still asks for `y`.
- A remove action is also blocked when its principal, role and scope do not agree with an assignment in the report.
- Each action that runs or is blocked goes into `reports/remediation_audit_<time>.json` in the working directory.

> **Disclaimer.** An AI model writes the remediation actions. Nobody has verified them. A change to a role assignment can break production access. Before you approve an action, make sure that the principal, the role and the scope are correct, and that the change is approved in your organisation. The author accepts no liability for changes that you make to your Azure environment.

## MCP server

`arri-mcp` is an [MCP](https://modelcontextprotocol.io) server over stdio. No tool changes Azure.

| Name | Kind | What it does |
|---|---|---|
| `azure_rbac_analyze` | tool | Full analysis. Saves a report file and returns its `report_id`. |
| `azure_rbac_get_high_risk` | tool | The principals with the highest scores. |
| `azure_rbac_explain_role` | tool | The class and the permissions of one role. |
| `azure_rbac_enrich` | tool | The AI step for a saved report. |
| `azure_rbac_export_pdf` | tool | A PDF of a saved report. |
| `remediation_plan` | prompt | Gives the AI instructions and the report data to the client's own model. It makes no model call. |
| `azure-rbac://taxonomy` | resource | The list of classes, with the meaning and the weight of each one. |

- **Sign-in.** The server never opens a browser. It uses the sign-in that `arri login` saved. With no valid sign-in, a tool returns an error that tells you to run `arri login`.
- **`ARRI_DEMO=1`** makes the tools read the demo tenant in the package.
- **`ARRI_REPORTS_DIR`** names the folder for the report files. The default is `reports/` in the working directory of the server.
- **`azure_rbac_enrich`** makes no model call by default (`dry_run` is true). The dry run returns the endpoint, whether the data leaves the machine, the principals and the estimated cost. It needs the endpoint settings of the operator: `LLM_BASE_URL`, or a `base_url` in the file that `ARRI_LLM_CONFIG` names.
- **`ARRI_MCP_MAX_PRINCIPALS`** limits the number of principals in one `azure_rbac_enrich` call.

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

If the client does not find `arri-mcp`, give the full path of the command.

## Permissions

| ARRI does | Azure operation |
|---|---|
| Lists your subscriptions | `Microsoft.Resources/subscriptions/read` |
| Reads role assignments and role definitions at subscription scope | `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read` |
| Removes a role assignment (remediation, with `--allow-remove-assignments` only) | `Microsoft.Authorization/roleAssignments/delete` |

The built-in `Reader` role has `*/read`, which includes the three read operations. ARRI gets the names of the principals and the member count of a group from Microsoft Graph. When a Graph request fails, the report shows the ID of the principal in place of the name.

## Validated / Not validated

**Validated**

- The test suite (1976 tests pass, 1 is skipped) passes on macOS. CI runs it on Linux with Python 3.11 and Python 3.15 for each pull request, with a secret scan.
- CI installs ARRI with pipx on a clean runner and starts `arri` and `arri-mcp`.
- CI runs `arri --demo` with the outbound network blocked.
- One live run by the author on macOS against a dedicated test tenant with one subscription (2026-12-14): one browser sign-in, two scans that used the saved sign-in with no browser, sign-out, and the names of the principals.
- One local model run with Ollama and `qwen3.5:9b` on the demo tenant (2026-12-14): with the default `max_tokens` of 4000, 0 of 3 principals gave valid JSON; with `max_tokens` 16000, 1 principal gave valid JSON in 227 seconds. This shows that the local path works. It is not a model benchmark.
- The MCP tools are listed and called through a client in the test suite. One more check started `arri-mcp` as its own process, listed the tools and called one on the demo tenant.

**Not validated**

- The scores against a lab with known access. The weights and thresholds are ARRI's own judgment.
- Sign-in and the saved sign-in on Windows and on a Linux desktop. Only macOS had a live run.
- A hosted AI endpoint on this version. The last run with a hosted endpoint was in September 2026 on older code.
- The accuracy of the AI text. One summary from the local run had a wrong claim. Examine each summary and each action.
- No comparison of models. ARRI recommends none.
- The remediation engine on a live tenant on this version.
- Large tenants.

## Troubleshooting

If the OS store cannot decrypt the saved sign-in, `arri login` and `arri logout` stop with an error. A scan still works with a sign-in for that run. To correct it, delete the ARRI items from the OS store by hand. In the macOS Keychain they have the service `Microsoft.Developer.IdentityService` and the accounts `arri.cae` and `arri.nocae` (the names that azure-identity 1.27.1 gives them).

If a scan prints `No active subscriptions found.`, the subscriptions can be in a different tenant. Run `arri login --tenant TENANT`.

## Not in v0.1

These things are not built. There is no date for them.

- Validation of the scores against a test lab.
- Reading of ABAC conditions, PIM eligible assignments, deny assignments and Microsoft Entra directory roles.
- Detection of privilege escalation paths.
- A scan with no questions. The CLI always asks which subscriptions to scan.
- Remediation through the MCP server. Changes to Azure stay in the CLI.
- A report that compares the tenant before and after a remediation.

## Project layout

```
src/arri/
  main.py                     the CLI (arri)
  mcp_server.py               the MCP server (arri-mcp)
  signin.py                   the browser sign-in and the saved sign-in
  rbac_collector.py           reads subscriptions, role assignments and role definitions
  role_taxonomy_generator.py  the class of a role
  risk_model.py               the scores
  analysis_api.py             the analysis with no questions, for the MCP server
  ai_enrichment.py, engine.py, llm_client.py   the AI step
  remediation_engine.py       the remediation engine
  report_writer.py, pdf_report.py              the JSON report and the PDF
  model_run.py                developer tool for one model run on the demo tenant
  config/                     risk_weights.json, llm.json, role_taxonomy.json
  demo/                       the demo tenant
tests/                        the test suite
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
