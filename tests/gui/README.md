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

The data is the demo tenant of the package: placeholder IDs only. The fake
gives `{ok: true, ...}` on success and `{ok: false, error: "..."}` on error.
The contract fixes the error shape, the keys of `status()` and the keys of
`progress()`. It does not fix the other success shapes. If the real `GuiApi`
uses other keys, change the fake to agree with it.
