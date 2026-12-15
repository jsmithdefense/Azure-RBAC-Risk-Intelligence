# ARRI: Azure RBAC Risk Intelligence

Status: early release (v0.1.0). Not stable. See [Validated / Not validated](#validated--not-validated).

ARRI reads the role assignments of your Azure subscriptions. It puts each assigned role in a class by its permissions, and it ranks the principals by a score. The AI step is optional. In that step, an AI model that you set writes a summary and remediation actions for the principals that you select.

## Install

ARRI needs Python 3.11 or later.

```bash
git clone https://github.com/jsmithdefense/ARRI
cd ARRI
pipx install .
```

As an alternative, use `pip install .` in a virtual environment. The install gives two commands: `arri` (the CLI) and `arri-mcp` (the MCP server).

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

- `arri login` opens a browser one time and saves the sign-in. Later scans use the saved sign-in and open no browser.
- There is one exception. If Microsoft asks for a new sign-in, a CLI scan opens the browser one more time. For example, Microsoft asks for a new sign-in when the scan needs a claim or a scope that the saved sign-in does not have.
- ARRI sets no age limit on the saved sign-in. The sign-in stays until you run `arri logout`, or until Microsoft or the tenant ends it.
- A scan with no saved sign-in opens the browser itself and saves the sign-in.
- The tokens go into the encrypted store of the operating system. This store is the macOS Keychain, libsecret on Linux, or a file that DPAPI protects on Windows. ARRI never stores a token unencrypted.
- If the encrypted store is not usable, `arri login` stops with an error. In that case, a scan does one browser sign-in and keeps it in memory for that run.
- The file `signin.json` in `~/.arri` (or in the folder that `ARRI_STATE_DIR` names) holds who signed in and when. It holds no token.
- `arri login --tenant TENANT` signs in to one tenant. `TENANT` is the tenant ID or the domain name that the Azure portal shows. Use it for a personal Microsoft account, or when your account is in more than one tenant. Without it, Microsoft selects the tenant. That tenant possibly has no subscriptions.
- ARRI does not use `az login` and does not use `DefaultAzureCredential`.

Reports go to `reports/` in the working directory, or to the folder that `ARRI_REPORTS_DIR` names.

`--quiet` hides the role table and the list of principals. In the AI step, it hides the summary heading (`AI ENRICHMENT SUMMARY`), the text of each summary and the line with the number of actions. The headings of the selection and of the endpoint block, and the progress lines, stay.

## What a scan prints

This is the output of `arri --demo` with no AI model configured, cut where `...` shows. The block ends before the two last questions (`Export report as PDF? [y/N]` and `Run remediation engine? [y/N]`).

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
Role assignments: 20
Unique roles: 12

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
Report saved to reports/rbac_risk_20261214_192329.json
No AI model is configured, so the AI step is skipped. To use a local Ollama server, set LLM_BASE_URL=http://localhost:11434/v1 and LLM_MODEL=<model>.
```

This block shows no output of the AI step, because no model ran for this README. With a model, the AI step adds two items for each principal that you select:

- a summary of 3 to 5 sentences about what the principal has the permissions to do
- a list of recommended actions, each with a priority, an effort, a reason, steps and a check

The AI step writes them into the report file, and the PDF shows them.

## Scores and weights

**The class of a role.** ARRI reads the permissions of the role definition: `actions`, `notActions`, `dataActions` and `notDataActions`. ARRI expands wildcards, and `notActions` remove operations. The first class that matches is the class of the role:

| Class | The role can | Weight |
|---|---|---|
| `privilege_escalation` | write role assignments, role definitions or deny assignments, or elevate access | 50 |
| `resource_control_broad` | keep `*`, `*/write` or `*/delete` after its `notActions` | 35 |
| `credential_access` | get or reset a key, a secret, a token or a connection string | 35 |
| `data_write` | use a data action that is not read-style: change or delete stored data, and also send, receive or sign | 30 |
| `data_read` | read stored data through the data plane | 25 |
| `resource_control_narrow` | write to some resource types, but not to all | 20 |
| `read_only` | read. Also: write to the housekeeping areas (support requests, classic alert rules, deployments), and use an `/action` operation with a read-style name | 5 |
| `custom_or_unknown` | (ARRI found no class for the role) | 12 |

A name is read-style when it starts with `read`, `get`, `list`, `search`, `query`, `check`, `validate` or `export`, or when it has `download` in it. This list is ARRI's own judgment.

**The score.** The score of one assignment is the sum of three numbers:

- the role weight
- the scope weight: subscription 25, resource group 15, resource 5
- a modifier for the type of the principal: service principal and managed identity 10, group 5, user 0

An assignment is Critical from 75, High from 60 and Medium from 40. The score of a principal is the sum of its assignments. That sum is Critical from 150, High from 120 and Medium from 80. The severity of a principal is never lower than the severity of its worst assignment.

**These numbers are ARRI's own judgment.** Microsoft publishes no such numbers. Each report says so in `metadata.scoring` (`weights_basis` is `tool_judgment`), and the CLI prints it. The scores are not validated against a lab with known access. Examine each finding.

In a report file, each assignment of a principal (`principals[].assignments[]`) has a `basis` and a `source`:

- `basis` is `microsoft_rule`, `microsoft_documented` or `tool_judgment`.
- `source` is a Microsoft Learn URL, or null when the class is tool judgment.

The entries of `role_classifications` do not have these two fields.

`ARRI_RISK_WEIGHTS` names a JSON file that replaces the packaged weights file (`src/arri/config/risk_weights.json`). The file must have the same sections and the same keys. A report from such a run has `custom_weights: true`.

**Limits of this version:**

- ARRI reads Azure role assignments only. It does not read Microsoft Entra directory roles, PIM eligible assignments or deny assignments.
- ARRI does not read a condition on a role assignment (ABAC). An assignment with a condition gets the same score as an assignment with no condition.
- `credential_access` counts only the operations in ARRI's own list. Each entry of the list names its Microsoft Learn source in the code. A credential operation that is not in the list is not `credential_access`:
  - If its name is read-style (for example a `listApiKeys` action), a role with only such operations is `read_only` with weight 5.
  - If its name is equal to a name in the list (for example `listKeys` of a different provider), the operation counts as a write (`resource_control_narrow`).
- A control-plane write on a Key Vault (`vaults/write`) is not `credential_access`.
- ARRI scores a scope that is not in a resource group as a subscription scope. This includes a management group scope.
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

**Local and remote.** ARRI calls an endpoint local when the host in its URL is one of these:

- this machine: `localhost`, `0.0.0.0`, `host.docker.internal`, or a loopback address (`127.0.0.0/8`, `::1`)
- a private address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or an IPv6 unique local address (`fc00::/7`)
- a link-local address: `169.254.0.0/16`, `fe80::/10`

Each other IP address and each other host name is remote. ARRI judges an IPv4-mapped IPv6 address by its IPv4 address. ARRI makes no DNS lookup for this.

ARRI judges only the address. It does not know who operates the server. This has two effects:

- A gateway on a local address that you set as `LLM_BASE_URL` shows as local, also when it sends the request on to a cloud provider.
- A server of your own shows as remote when you reach it by a host name or by an address outside these ranges. An example is a `100.64.0.0/10` address of a VPN.

For a remote endpoint with no `LLM_API_KEY`, ARRI prints the note and asks the question about the key. ARRI does not block a remote endpoint.

**Before ARRI sends data.** The AI step comes after ARRI saves the report. It has this order:

1. If the endpoint is remote and `LLM_API_KEY` is not set, ARRI shows the endpoint and asks `Continue without a key? [y/N]`.
2. You select the principals (`S` skips the step).
3. ARRI shows the endpoint, whether it is local or remote, and the estimated size. It asks `Proceed with AI enrichment? [y/N]`. Only `y` sends data.

**What ARRI sends.** For each principal that you select, the request holds:

- the ID, the name and the type of the principal
- its severity and its score
- for each assignment: the role name, the class, the action that decided the class, the scope path, the scope type, the display name of the scope, and the subscription ID and name

The request also holds ARRI's instructions for the model, the model name and the request settings.

**Where it goes.** ARRI makes the request with the Python standard library (`urllib`).

- **Proxy.** For a local endpoint, ARRI uses no proxy. It connects directly to the host of the endpoint. A local server that you reach only through a proxy does not work with ARRI. For a remote endpoint, `urllib` obeys the proxy variables of the environment (`http_proxy`, `https_proxy`, `no_proxy`). On macOS and Windows, it uses the proxy settings of the system when no proxy variable is set. To exempt a remote host from the proxy, name the host in `no_proxy` when you use a proxy variable. With the proxy settings of the system, name the host in the bypass settings of the system. In this case, `urllib` does not read `no_proxy`.
- **Redirect.** ARRI does not follow a redirect of the AI endpoint. A redirect answer is an error, and ARRI sends nothing to the new address. Set the final URL of the endpoint.

**A local example** with Ollama:

```bash
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=<model name>
arri --demo
```

**`max_tokens`.** The default is 4000. A local model that prints its reasoning possibly needs more. If the answer is cut off or empty, set a higher `max_tokens` in the file that `ARRI_LLM_CONFIG` names:

```json
{
  "base_url": "http://localhost:11434/v1",
  "model": "<model name>",
  "max_tokens": 16000
}
```

**`python -m arri.model_run --out FILE [--principals N]`** is a developer tool. It runs the AI step on the demo tenant with the model that you set. It writes the time, the counts, the token usage and the estimated cost to a JSON file. It makes no Azure call. ARRI recommends no model and compares none.

## Remediation

The remediation engine needs the actions that the AI step wrote into the report. Answer `y` to `Run remediation engine? [y/N]`, then select the actions.

| Action type | What ARRI does |
|---|---|
| `remove_role_assignment` | Deletes the role assignment with the Azure SDK, then makes sure that it is gone. |
| `convert_to_pim_eligible` | Prints the PIM steps for the Azure portal. It changes nothing. |
| `manual_review_required` | Prints the description. It changes nothing. |

- Each action that is not blocked asks `Execute this remediation? [y/N]`.
- A `remove_role_assignment` action is blocked unless you start the scan with `arri --allow-remove-assignments`. With the flag, each action still asks for `y`.
- A remove action is also blocked when its principal, role and scope do not agree with an assignment in the report.
- ARRI does not ask about a blocked action. It shows the action with a `blocked:` line.
- After a delete, ARRI reads the assignments at that scope again. If this second read fails, ARRI still gives the result as a success. The screen prints the same `SUCCESS` line. The audit record has `validation_result` null and an error text that starts with `Validation query failed`.
- Each action that runs or is blocked goes into `reports/remediation_audit_<time>.json` in the working directory.

> **Disclaimer.** An AI model writes the remediation actions. Nobody has verified them. A change to a role assignment can break production access. Before you approve an action, make sure that the principal, the role and the scope are correct. Make sure also that the change is approved in your organization. The author accepts no liability for changes that you make to your Azure environment.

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
- **`ARRI_DEMO=1`** makes the tools read the demo tenant in the package. Then they need no sign-in.
- **`AZURE_SUBSCRIPTION_ID`** limits `azure_rbac_analyze`, `azure_rbac_get_high_risk` and `azure_rbac_explain_role` to that one subscription when a call gives no `subscription_id`. Demo mode ignores it.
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

## What ARRI needs access to

**The sign-in.** ARRI registers no application of its own. The browser sign-in uses the public application that the azure-identity library uses when no client ID is given. Microsoft lists that application as "Microsoft Azure CLI". The azure-identity documentation calls it a development application and does not recommend it for production.

- The sign-in log of your tenant shows a sign-in to Microsoft Azure CLI.
- The Conditional Access policies of your tenant for Azure management (Windows Azure Service Management API) and for Microsoft Graph apply to this sign-in.
- All access is delegated. ARRI acts as the signed-in user and has no more access than that user.

**Azure Resource Manager.** The token scope is `https://management.azure.com/.default`.

| ARRI does | Azure operation |
|---|---|
| Lists your subscriptions | `Microsoft.Resources/subscriptions/read` |
| Reads role assignments and role definitions at subscription scope | `Microsoft.Authorization/roleAssignments/read`, `Microsoft.Authorization/roleDefinitions/read` |
| Removes a role assignment (remediation, with `--allow-remove-assignments` only) | `Microsoft.Authorization/roleAssignments/delete` |

The built-in `Reader` role has `*/read`, which includes the three read operations.

**Microsoft Graph, read only, for names.** The token scope is `https://graph.microsoft.com/.default`. ARRI asks for no named Graph permission. It gets the delegated permissions that the sign-in application already has. The author did not verify the list of those permissions. ARRI makes four requests, all GET, and writes nothing to Graph:

- `/users/{id}`: the display name and the user principal name
- `/groups/{id}`: the display name
- `/servicePrincipals/{id}`: the display name and the app ID, also for a managed identity
- `/groups/{id}/members/$count`: the number of members

Microsoft documents that a member user with the default permissions has permission to read these properties. Thus no Microsoft Entra admin role is necessary. A guest user with restricted access does not have permission to read other users or groups.

If a Graph request fails with an HTTP error, a network error or a time-out, the scan continues. The same is true for an answer that is not JSON (for a name) or not a number (for a member count). The report then shows the ID in place of the name, and the member count of the group is 0. In the report, this 0 looks the same as a group with no members.

A failed token request for Microsoft Graph is different: the scan stops with an error before ARRI saves the report.

**The AI endpoint.** ARRI contacts an AI endpoint only when you set one.

- The CLI sends data only after your `y`.
- The MCP tool `azure_rbac_enrich` sends data only when the client calls it with `dry_run` false.
- `python -m arri.model_run` is a developer tool. It sends the demo data to the endpoint with no question.

See [AI model](#ai-model-optional).

**On your machine.**

- The encrypted store of the operating system, for the tokens.
- The folder `.IdentityService` (in the home folder on macOS and Linux, in `%LOCALAPPDATA%` on Windows). The azure-identity library makes it, with files whose names start with `arri`. On macOS and Linux, these files hold no token. The library only sets their modification time, to know when the store changed. On Windows, the file holds the tokens, encrypted with DPAPI. A lock file is there for the time of a write.
- The state folder (`~/.arri`, or the folder that `ARRI_STATE_DIR` names), for `signin.json`.
- The reports folder (`reports/`, or the folder that `ARRI_REPORTS_DIR` names). The report files hold the names and IDs of principals, role names and scope paths. Protect them. The audit file of a remediation run goes to `reports/` in the working directory, also when `ARRI_REPORTS_DIR` is set.
- During a browser sign-in, the azure-identity library opens a port on `localhost` for the answer of the browser. It uses the first free port from 8400 to 8999.

**Network.** ARRI contacts these hosts:

- the Microsoft sign-in host (`login.microsoftonline.com` is the default of azure-identity)
- `management.azure.com`
- `graph.microsoft.com`
- the AI endpoint that you set

ARRI's own code contacts no other host. The author did not fully examine the libraries that ARRI uses. The Microsoft Graph requests use `urllib` and obey the same proxy settings as a request to a remote AI endpoint.

`arri --demo` and the tools of `arri-mcp` with `ARRI_DEMO=1` contact none of the Microsoft hosts. With no AI endpoint, they contact no host. `arri-mcp` starts the MCP library with its banner off. Thus the update check of that library, a request to a package index, does not run.

The MCP tools give names, IDs and scope paths to the MCP client. ARRI does not control what the client and its model do with them. A client that uses a hosted model sends them to that provider.

## Validated / Not validated

**Validated**

- The test suite (2146 tests pass, 1 is skipped) passes on macOS. CI runs it on Linux with Python 3.11 and Python 3.15 for each push and each pull request, with a secret scan.
- CI installs ARRI with pipx on a clean runner and runs `arri --help` and `arri-mcp --help`.
- CI runs `arri --demo` with the outbound network blocked.
- One live run by the author on macOS against a dedicated test tenant with one subscription (2026-12-14). The run included one browser sign-in, two scans that used the saved sign-in with no browser, and a sign-out. The scans showed the names of the principals.
- One local model run with Ollama and `qwen3.5:9b` on the demo tenant (2026-12-14). With the default `max_tokens` of 4000, 0 of 3 principals gave valid JSON. With `max_tokens` 16000, 1 principal gave valid JSON in 227 seconds. This shows that the local path works. It is not a model benchmark.
- A client in the test suite lists and calls the MCP tools. One more check started `arri-mcp` as its own process, listed the tools and called one on the demo tenant.

**Not validated**

- The scores against a lab with known access. The weights and thresholds are ARRI's own judgment.
- Sign-in and the saved sign-in on Windows and on a Linux desktop. Only macOS had a live run.
- A hosted AI endpoint on this version. The last run with a hosted endpoint was in September 2026 on older code.
- The accuracy of the AI text. One summary from the local run had a wrong claim. Examine each summary and each action.
- No comparison of models. ARRI recommends none.
- The remediation engine on a live tenant on this version.
- Large tenants.

## Troubleshooting

If the OS store cannot decrypt the saved sign-in, `arri login` and `arri logout` stop with an error. A scan still works with a sign-in for that run. To correct this, delete the ARRI items from the OS store by hand. In the macOS Keychain, they have the service `Microsoft.Developer.IdentityService` and the accounts `arri.cae` and `arri.nocae`.

These are the names that azure-identity 1.27.1 gives them. `pyproject.toml` limits azure-identity to the tested major version (`azure-identity>=1.27.1,<2`). A different version in that range possibly gives different names.

If a scan prints `No active subscriptions found.`, the subscriptions are possibly in a different tenant. Run `arri login --tenant TENANT`.

## Not in v0.1

These things are not built. There is no date for them.

- Validation of the scores against a test lab.
- Reading of ABAC conditions, PIM eligible assignments, deny assignments and Microsoft Entra directory roles.
- Detection of privilege escalation paths.
- A CLI scan with no questions. The CLI always asks which subscriptions to scan.
- Remediation through the MCP server. Changes to Azure stay in the CLI.
- A report that compares the tenant before and after a remediation.

## Main files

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
