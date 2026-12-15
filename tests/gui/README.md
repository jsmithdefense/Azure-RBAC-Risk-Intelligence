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

## Data and shapes

The data is the demo tenant of the package: placeholder IDs only.

Lead ruling G3 (CR-12): the success shapes of this fake are the contract.
The real `GuiApi` must give the same keys. Only the judge changes this file.
`tests/test_v020_gui.py` (the `test_g3_*` tests) checks the keys and types.

An error is always `{ok: false, error: str}`. A cancel in the save dialog is
exactly `{ok: false, error: "cancelled"}`. No success value and no error holds
the tenant ID (rulings Y2a and G2).

| Method | Success keys and types |
| --- | --- |
| `status()` | `ok: true`, `signed_in: bool`, `username: str or null`, `signed_in_at: str or null`, `demo: bool` |
| `sign_in()` | `ok: true` (only these keys) |
| `list_subscriptions()` | `ok: true`, `subscriptions: [Subscription]` |
| `start_scan(ids)` | `ok: true` (only these keys) |
| `progress()` | `ok: true`, `state: str`, `fraction: number 0..1`, `message: str`; and `error: str` only when `state` is `"error"` |
| `results()` | `ok: true`, `summary: Summary`, `subscription_risk_ranking: [Ranking]`, `scoring_basis: str`, `principals: [ResultPrincipal]` |
| `principal(id)` | `ok: true`, `principal: DetailPrincipal`, `assignments: [Assignment]` |
| `export_pdf()` | `ok: true`, `path: str` |

The item types (each has exactly these keys):

- `Subscription`: `id: str`, `name: str`, `state: str`.
- `Summary`: `subscriptions_analyzed: int`, `total_assignments: int`,
  `unique_roles_assigned: int`, `principals_found: int`, `ai_enrichment: bool`.
- `Ranking`: `id: str`, `name: str`, `total_score: number`,
  `assignment_count: int`, `principal_count: int`.
- `ResultPrincipal`: `principal_id: str`, `display_name: str`,
  `principal_type: str`, `severity: str`, `cumulative_score: number`,
  `assignment_count: int`, `riskiest_role: str`,
  `group_member_count: int or null`. The order of the list is the order of
  `run_analysis`.
- `DetailPrincipal`: the keys of `ResultPrincipal` and
  `assignments: [Assignment]`.
- `Assignment`: `role_name: str`, `classification: str`, `score: number`,
  `severity: str`, `triggering_action: str or null`, `basis: str or null`,
  `source: str or null`, `classification_source: str or null`, `scope: str`,
  `scope_type: str`, `scope_display_name: str`, `subscription_id: str`.

`state` is one of `idle`, `signing_in`, `scanning`, `done`, `error`.
