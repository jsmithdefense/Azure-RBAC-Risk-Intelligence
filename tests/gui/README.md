# Fake API for a manual check of the GUI page

`fake_api.js` is a fake `window.pywebview.api` for the page in
`src/arri/gui/web/`. With it, the page runs in a normal browser, with no
pywebview, no Python and no Azure call. ARRI does not ship this file, and the
shipped `index.html` does not load it.

## Use

1. Copy the web folder and the fake to a new temporary folder:

   ```sh
   CHECK_DIR="$(mktemp -d)"
   cp src/arri/gui/web/* "$CHECK_DIR"/
   cp tests/gui/fake_api.js "$CHECK_DIR"/
   ```

2. In the copy of `index.html` (not in the shipped file), add this line
   immediately before the `<script>` tag of `app.js`:

   ```html
   <script src="fake_api.js"></script>
   ```

   The fake must load before `app.js`. It sets `window.pywebview` and then
   fires the `pywebviewready` event, as pywebview does.

3. Serve the folder on the loopback address and open the page:

   ```sh
   cd "$CHECK_DIR" && python3 -m http.server 8765 --bind 127.0.0.1
   ```

   Open `http://127.0.0.1:8765/index.html`. Use a served page, not a
   `file://` page: the CSP of the page allows scripts from `'self'` only.

## Query flags

Add them to the page URL, for example `index.html?mode=signin&fail=scan`.

| Flag | Effect |
| --- | --- |
| (none) | Demo mode: demo banner, no sign-in. |
| `mode=signin` | Not demo mode. The user is not signed in; Sign in works after 2 s. |
| `fail=scan` | The scan ends in the error state. |
| `fail=signin` | The sign-in ends in the error state (with `mode=signin`). |
| `cancel=export` | Export PDF gives `{ok: false, error: "cancelled"}`. |
| `model=none` | No AI endpoint and no model at the start. The AI summary gives the error that points to the AI model settings. |
| `model=remote` | A remote AI endpoint at the start (the confirm step shows "remote" and a cost). |
| `key=env` | The API key comes from the environment: `key_source` is `"environment"` and `overridden_by` names `LLM_API_KEY`. |
| `fail=explain` | The explain job ends in the error state. |
| `key=other` | A key is saved for an other endpoint (`key_matches` is false; CR-14, K3e). |
| `fail=models` | `list_models()` gives an error (CR-14, K2e). |
| `fail=signout` | `sign_out()` gives an error (with `mode=signin`; CR-14, K4d). |
| `fast=1` | Short timers: each job ends in some ms (CR-16 page tests). |
| `fail=explain_one` | The second explain job of the window ends in the error state (CR-16, W9). |
| `fail=endpoint_changed` | The second `explain()` call gives the error of lead ruling E15 at once (CR-16, W9). |
| `html=1` | The insight text holds HTML markup; the page must show it as text (CR-16, W13). |
| `slow=<names>` | The reply of each named method comes after 1.5 s, for example `slow=export_pdf,sign_out` or `slow=explain_plan` (CR-16 review, R1, R6). |
| `change=model` | When the first explain job ends, the model name changes to `fake-model-other` (CR-16 review, R2). |
| `change=endpoint` | When the first explain job ends, the endpoint changes to an other local endpoint that is confirmed (R2). |
| `progress=fail` | `progress()` gives `{ok: false, error: "Fake progress failure."}` while an explain job runs (R4). |
| `progress=reject` | The Promise of `progress()` is rejected while an explain job runs (R4). |
| `progress=none` | `progress()` gives `null` while an explain job runs (R4). |
| `fail=settings_changed` | The second explain job ends in error with the E15 text of the job in `gui/api.py` (R5). |
| `fail=server_endpoint_changed` | The second explain job ends in error with a model server text that holds "endpoint changed" (R5). |
| `fail=server_settings_changed` | The second explain job ends in error with a model server text that holds "settings changed" (R5). |
| `fail=server_call_endpoint_changed` | The second `explain()` call gives a model server text with "endpoint changed" at once (R5). |
| `orphans=none` | `results()` gives no orphaned assignment (CR-17, O4). |
| `unresolved=0` | `results()` gives `unresolved_principal_count` 0 (CR-17, O4). |
| `limited=1` | The second principal has the tier `limited_change_access`, and its assignments have the two condition texts (CR-20, N12, N14). |
| `conditions=unread` | `results()` gives the notice of N5 in `summary.condition_note` (CR-20, N5). |
| `principals=N` | The scan finds N principals (0 to 99). `results()` gives at most the first 50 of them (CR-22, S5). |
| `skipped=N` | `list_subscriptions()` gives `skipped` N (CR-22, F3). |
| `subs=none` | `list_subscriptions()` gives no subscription (CR-22, F3). |
| `command=<text>` | The `remove_command` of the orphaned assignment is this text (CR-22, T4). |
| `report=unsaved` | `results()` gives `report_saved` false (CR-22, S10). |
| `report=absent` | `results()` has no key `report_saved` (CR-22, S10). |

Without `model=none` or `model=remote`, the fake starts with a local
endpoint (`http://localhost:11434/v1`, model `fake-model`) and no key.

## Data and shapes

The data is the demo tenant of the package: placeholder IDs only.

Lead ruling G3 (CR-12): the success shapes of this fake are the contract.
The real `GuiApi` must give the same keys. Only the judge changes this file.
`tests/test_v020_gui.py` (the `test_g3_*` tests) checks the keys and types.
CR-13 (Z5d) adds seven methods with the same rule. `tests/test_v020_explain.py`
(the `test_z5d_*` and `test_z3*_shape*` tests) checks their keys and types.
CR-14 adds `list_models` and `sign_out`, the tenant parameter of `sign_in`,
four keys of `model_settings()` and two keys of `explain_plan()`.
`tests/test_v020_cr14.py` checks them. CR-15 (I4) removes `actions` from
`AiResult`. `tests/test_v020_cr15.py` checks it.

`tests/gui/cr16_page_harness.js` runs the page in Node.js with a fake DOM
and this fake (the page tests of CR-15 I5, CR-16 W1 to W13 and the review
fixes R1 to R7 in `tests/test_v020_cr16_fixes.py`).

The CR-16 review (R1) adds a rule: `save_model_settings`, `save_api_key`
and `clear_api_key` give the busy error while a job runs, and change
nothing.

An error is always `{ok: false, error: str}`. A cancel in the save dialog is
exactly `{ok: false, error: "cancelled"}`. No success value and no error holds
the tenant ID (rulings Y2a and G2).

| Method | Success keys and types |
| --- | --- |
| `status()` | `ok: true`, `signed_in: bool`, `username: str or null`, `signed_in_at: str or null`, `demo: bool` |
| `sign_in(tenant)` | `ok: true` (only these keys). `tenant` is optional (CR-14, K5a): a GUID or a domain name; empty means none |
| `list_subscriptions()` | `ok: true`, `subscriptions: [Subscription]`, `skipped: int` (CR-22, F3) |
| `start_scan(ids)` | `ok: true` (only these keys) |
| `progress()` | `ok: true`, `state: str`, `fraction: number 0..1`, `message: str`; and `error: str` only when `state` is `"error"` |
| `results()` | `ok: true`, `summary: Summary`, `subscriptions: [SubscriptionSummary]`, `ranking_basis: str`, `principals: [ResultPrincipal]`, `orphaned_assignments: [Orphan]`, `unresolved_principal_count: int` (CR-17), `report_saved: bool` (CR-22, S10) |
| `principal(id)` | `ok: true`, `principal: DetailPrincipal`, `assignments: [Assignment]`, `ai: AiResult or null` (CR-13) |
| `export_pdf()` | `ok: true`, `path: str` |
| `model_settings()` | `ok: true`, `base_url: str`, `model: str`, `endpoint_label: "local address" or "remote" or null`, `has_key: bool`, `key_source: "environment" or "store" or null`, `overridden_by: [str]`, `providers: [Provider]` (CR-14), `provider: "ollama" or "custom" or null` (CR-14), `key_endpoint: str or null` (CR-14), `key_matches: bool` (CR-14) |
| `save_model_settings(base_url, model)` | the same keys and types as `model_settings()` |
| `save_api_key(key)` | `ok: true`, `has_key: true` (only these keys) |
| `clear_api_key()` | `ok: true`, `has_key: bool` (only these keys) |
| `explain_plan(id)` | `ok: true`, `endpoint: str`, `is_local: bool`, `data_leaves_machine: bool`, `input_tokens: int`, `output_tokens: int`, `estimated_cost_usd: number or null`, `needs_confirm: bool`, `sends_key: bool` (CR-14); and `key_endpoint: str` only when `sends_key` is true (CR-14) |
| `explain(id, confirm)` | `ok: true` (only these keys) |
| `open_source(url)` | `ok: true` (only these keys) |
| `list_models(provider_id)` | `ok: true`, `models: [str]`, `provider: str` (CR-14, K2d). `provider_id` is `"ollama"` or `"saved"` |
| `sign_out()` | `ok: true`, `signed_in: false` (only these keys; CR-14, K4c) |

The item types (each has exactly these keys):

- `Subscription`: `id: str`, `name: str`, `state: str`.
- `Provider` (CR-14, K1c): `id: str`, `name: str`, `base_url: str or null`,
  `needs_api_key: bool or null`. The list is `ollama` (from the packaged
  preset), then `custom`.
- `Summary`: `subscriptions_analyzed: int`, `total_assignments: int`,
  `unique_roles_assigned: int`, `principals_found: int`, `ai_enrichment: bool`,
  `condition_note: str or null` (CR-20, N5).
- `SubscriptionSummary` (CR-17, R2): `id: str`, `name: str`,
  `assignment_count: int`, `principal_count: int`,
  `change_access_principals: int`, `full_control_principals: int`,
  `owner_count: int`, `owner_flags: [OwnerFlag]`,
  `direct_user_assignments: int`. The list is in name order.
- `OwnerFlag` (CR-17, F1): `flag: str`, `policy: str`, `basis: str`,
  `source: str`.
- `ResultPrincipal`: `principal_id: str`, `display_name: str`,
  `principal_type: str`, `rank: int`, `resolution: str`,
  `group_member_count: int or null`, `access_tier: str`, `breadth: str`,
  `spread: int`, `assignment_count: int`, `access_summary: str`,
  `capabilities: [str]` (CR-17, R3), `explained: bool` (CR-13, Z4d). The
  order of the list is the order of `run_analysis` (rank order). The list
  has at most 50 items (CR-22, S5).
- `Orphan` (CR-17, O1): `assignment_id: str`, `principal_id: str`,
  `principal_type: str`, `role: str`, `role_definition_id: str`,
  `scope: str`, `scope_type: str`, `subscription_id: str`,
  `remove_command: str`. It holds no command when the assignment ID has a
  character that a shell can read as a command (CR-22, T4).
- `DetailPrincipal`: the keys of `ResultPrincipal` without `explained`, and
  `assignments: [Assignment]`.
- `AiResult` (CR-13, Z4d; CR-15, I4): `summary: str` (the insight, in the
  report text layout: "Capability Summary:" and "If Compromised:"),
  `model: str` (the model name). CR-15 removes the key `actions`.
- `Assignment`: `role_name: str`, `classification: str`, `access_tier: str`,
  `triggering_action: str or null`, `basis: str or null`,
  `source: str or null`, `classification_source: str or null`, `scope: str`,
  `scope_type: str`, `scope_display_name: str`, `subscription_id: str`,
  `assignment_id: str`, `direct_user: bool` (CR-17, R4),
  `condition: Condition or null` (CR-20, N12).
- `Condition` (CR-20, N12): `status: "limited" or "not_evaluated"`,
  `on: [str]`, `assignable_roles: [str]`, `text: str`.

`state` is one of `idle`, `signing_in`, `scanning`, `explaining` (CR-13),
`done`, `error`.

No value of the seven CR-13 methods and of the two CR-14 methods holds the
API key (Z2e, K10c). `key_endpoint` is an origin (`scheme://host[:port]`),
never the key. `endpoint` is
the `describe_endpoint()` line: `<model> via <url> (local address|remote)`.
`needs_confirm` is true for the first AI summary to an endpoint (base_url) in the
life of one `GuiApi` object.
