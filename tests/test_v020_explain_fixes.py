"""
Judge tests for the review fixes of v0.2.0 Explain (CR-13, lead rulings E15
to E18, "Review fixes" of the Explain contract).

- E15: the confirm binds to the endpoint that the confirm step showed.
  explain(id, True) confirms only when the current base_url is the
  base_url of the last explain_plan(id) of that GuiApi object. On the page,
  to open or to save the AI model settings hides an open confirm step and
  forgets the pending principal.
- E16: the page calls save_model_settings only when the endpoint field or
  the model field is different from the value that the settings screen
  loaded. A save of only a key does not call it.
- E17: engine.enrich_report replaces cfg.api_key in each text of the model
  result before save_enrichment writes it. Thus the key does not go into the
  report or the PDF through a model reply.
- E18: progress() cleans the job message of the tenant ID.

These tests use the seams of tests/test_v020_explain.py (the "ex" fixture,
FakeModel, FakePersistence on keystore._persistence, the guards of the real
key stores, judge_support.Isolation). They also use the autouse
ARRI_STATE_DIR fixture of tests/conftest.py. The tests call no model, use
no network, touch no real key store and open no window or browser. They
never read the real LLM_API_KEY: Isolation removes the LLM variables by
name, and the tests set only fake values.

The page tests of E15 and E16 run app.js in Node.js with a small fake DOM
and a fake window.pywebview.api. They use only the element ids of
index.html and the click listeners. When Node.js is not installed, these
tests skip. The static E15 test runs without Node.js.

How the judge reads the rulings (assumptions where a ruling is silent):
- E15: "plan with endpoint A, then the settings change to B" covers a
  change through save_model_settings (the user file) and a change of
  LLM_BASE_URL in the environment.
- E15: a plan for one principal does not confirm an Explain of an other
  principal ("per principal").
- E20 (lead ruling): E15 applies only to an endpoint that is not
  confirmed. For an endpoint that is confirmed in this GuiApi object,
  explain(id, True) runs with no plan for that id, as explain(id, False).
- E21 (lead ruling): the key replacement of E17 is in
  engine.enrich_principal_detail. Thus the tests also check its result,
  the returned summaries of enrich_report, and the CLI path
  (ai_enrichment.run_ai_enrichment with fake question functions).
- E16: a save that changes the endpoint or the model still calls
  save_model_settings with the two field values.
- E17: the replacement text is the builder's choice. The test checks that
  no copy of the key stays, and that the other model text stays.
"""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

import pytest

from types import SimpleNamespace

from arri import ai_enrichment, analysis_api, config_loader, engine, llm_client, pdf_report

_ROOT = Path(__file__).resolve().parent.parent
_WEB = _ROOT / "src" / "arri" / "gui" / "web"
_APP_JS = _WEB / "app.js"
_INDEX_HTML = _WEB / "index.html"

# Load the CR-13 judge module by its path, under an other name. Thus this
# file gets its fixture and its fakes, and pytest does not collect its tests
# two times (this file imports only the names below).
_BASE_PATH = Path(__file__).resolve().parent / "test_v020_explain.py"
_base_spec = importlib.util.spec_from_file_location("_arri_judge_v020_explain_base", _BASE_PATH)
base = importlib.util.module_from_spec(_base_spec)
sys.modules[_base_spec.name] = base
_base_spec.loader.exec_module(base)

# The fixture of the CR-13 judge. pytest finds a fixture by its name in this
# module.
ex = base.ex

js = base.js
FakeStatus = base.FakeStatus
_assert_error = base._assert_error
_assert_ok = base._assert_ok
_demo_api = base._demo_api
_dump = base._dump
_explain = base._explain
_progress = base._progress
_scan_demo = base._scan_demo
_sub_list = base._sub_list
_wait = base._wait
_wait_for = base._wait_for

TENANT = base.TENANT
SUB_A = base.SUB_A
SUB_B = base.SUB_B
P_A = base.P_A
DEMO_OWNER = base.DEMO_OWNER
DEMO_STACKER = base.DEMO_STACKER
FAKE_SUBS = base.FAKE_SUBS
LOCAL_URL = base.LOCAL_URL
OTHER_LOCAL_URL = base.OTHER_LOCAL_URL
MODEL = base.MODEL
ROOT_MG_SCOPE = base.ROOT_MG_SCOPE

# The fake key of E17. It is not the real LLM_API_KEY.
E17_KEY = "judge-fake-key-456"
# A text of the fake model reply. It shows that the other model text stays.
E17_MARKER = "judge-e17-marker"
# A text of the fake scan message of E18.
E18_MARKER = "judge-e18-marker"


def _same_url(a, b) -> bool:
    return str(a or "").rstrip("/") == str(b or "").rstrip("/")


# ===========================================================================
# E15. The confirm binds to the planned endpoint (GuiApi)
# ===========================================================================


def _set_endpoint(ex, api, how: str, url: str) -> None:
    """Set the endpoint through the user file (the GUI) or the environment."""
    if how == "user_file":
        _assert_ok(api.save_model_settings(url, MODEL), f"save_model_settings({url})")
    else:
        ex.mp.setenv("LLM_BASE_URL", url)
        ex.mp.setenv("LLM_MODEL", MODEL)


@pytest.mark.parametrize("how", ["user_file", "environment"])
def test_e15_endpoint_change_after_the_plan_refuses_the_confirm(ex, how) -> None:
    api = ex.api(demo=True)
    _set_endpoint(ex, api, how, LOCAL_URL)
    _scan_demo(api)

    plan_a = api.explain_plan(DEMO_OWNER)
    _assert_ok(plan_a, "explain_plan() with endpoint A")
    assert plan_a["needs_confirm"] is True, plan_a

    # The settings change after the confirm step showed endpoint A.
    _set_endpoint(ex, api, how, OTHER_LOCAL_URL)
    refused = api.explain(DEMO_OWNER, True)
    _assert_error(refused, "explain(id, True) after the endpoint changed")
    assert re.search(r"(?i)\bexplain\b", refused["error"]), (
        f"the error does not tell the user to click Explain again: {refused['error']!r}"
    )
    time.sleep(0.2)
    assert _progress(api)["state"] == "done", "a refused explain() started a job"
    assert not ex.model.calls, "explain(id, True) sent the data to an endpoint that the confirm step did not show"

    # The refused call did not confirm endpoint B.
    plan_b = api.explain_plan(DEMO_OWNER)
    _assert_ok(plan_b, "explain_plan() with endpoint B")
    assert plan_b["needs_confirm"] is True, "a refused explain() confirmed the new endpoint"

    # A plan with B, then the confirm, runs the job to B.
    end = _explain(api, DEMO_OWNER, True)
    assert end["state"] == "done", end
    assert len(ex.model.calls) == 1, f"model calls: {len(ex.model.calls)}"
    assert _same_url(ex.model.calls[0]["cfg"].base_url, OTHER_LOCAL_URL), ex.model.calls[0]["cfg"].base_url


def test_e15_no_plan_refuses_the_confirm_for_an_unconfirmed_endpoint(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    refused = api.explain(DEMO_OWNER, True)
    _assert_error(refused, "explain(id, True) with no explain_plan(id)")
    time.sleep(0.2)
    assert _progress(api)["state"] == "done", "explain() with no plan started a job"
    assert not ex.model.calls, "explain() with no plan called the model"
    assert api.explain_plan(DEMO_OWNER)["needs_confirm"] is True, "explain() with no plan confirmed the endpoint"


def test_e15_plan_of_an_other_principal_does_not_confirm(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    _assert_ok(api.explain_plan(DEMO_STACKER), "explain_plan(other principal)")
    refused = api.explain(DEMO_OWNER, True)
    _assert_error(refused, "explain(id, True) with a plan for an other principal only")
    time.sleep(0.2)
    assert _progress(api)["state"] == "done" and not ex.model.calls


def test_e15_only_the_last_plan_of_the_principal_counts(ex) -> None:
    ex.use_env_endpoint(LOCAL_URL)
    api = _demo_api(ex)
    _assert_ok(api.explain_plan(DEMO_OWNER), "explain_plan() with A")
    ex.mp.setenv("LLM_BASE_URL", OTHER_LOCAL_URL)
    _assert_ok(api.explain_plan(DEMO_OWNER), "explain_plan() with B")
    # Back to A. The last plan showed B, so the confirm is not for A.
    ex.mp.setenv("LLM_BASE_URL", LOCAL_URL)
    refused = api.explain(DEMO_OWNER, True)
    _assert_error(refused, "explain(id, True) after the last plan showed an other endpoint")
    time.sleep(0.2)
    assert _progress(api)["state"] == "done" and not ex.model.calls


def test_e20_confirmed_endpoint_runs_with_confirm_true_and_no_plan(ex) -> None:
    ex.use_env_endpoint()
    api = _demo_api(ex)
    # Confirm the endpoint: the plan, then Send.
    _assert_ok(api.explain_plan(DEMO_OWNER), "explain_plan()")
    assert _explain(api, DEMO_OWNER, True)["state"] == "done"
    assert api.explain_plan(DEMO_STACKER)["needs_confirm"] is False, "judge: the endpoint is not confirmed"
    # DEMO_CI has no plan. The endpoint is confirmed, so explain(id, True)
    # runs, the same as explain(id, False) (E20).
    started = api.explain(base.DEMO_CI, True)
    assert started == {"ok": True}, f"explain(id, True) to a confirmed endpoint with no plan: {started!r}"
    end = _wait(api)
    assert end["state"] == "done", end
    assert len(ex.model.calls) == 2, f"model calls: {len(ex.model.calls)}"


# E15 on the page: a static check (no Node.js) ---------------------------------


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"(^|[\s;{}()])//[^\n]*", r"\1", text)


def _body_at(text: str, start: int) -> str:
    """Give the text from the brace at start to the brace that closes it."""
    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return text[start:]


def _js_functions(text: str) -> dict[str, str]:
    """Give each named function of the script and its body."""
    found: dict[str, str] = {}
    patterns = (
        r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{",
        r"\b(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*function\b[^(]*\([^)]*\)\s*\{",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            found.setdefault(match.group(1), _body_at(text, match.end() - 1))
    return found


_HIDES_CONFIRM = (
    r"""\bshow\s*\(\s*["']confirm["']\s*,\s*false\s*\)""",
    r"""\$\s*\(\s*["']confirm["']\s*\)\s*\.\s*hidden\s*=\s*true\b""",
    r"""getElementById\s*\(\s*["']confirm["']\s*\)\s*\.\s*hidden\s*=\s*true\b""",
)


def _click_handler_body(text: str, functions: dict[str, str], element_id: str) -> tuple[str, str]:
    """Give the name and the body of the click listener of one element."""
    match = re.search(
        rf"""["']{re.escape(element_id)}["']\s*\)\s*\.\s*addEventListener\s*\(\s*["']click["']\s*,\s*""",
        text,
    )
    assert match, f"app.js has no click listener for #{element_id}"
    rest = text[match.end():]
    named = re.match(r"([A-Za-z_$][\w$]*)\s*[,)]", rest)
    if named and named.group(1) in functions:
        return named.group(1), functions[named.group(1)]
    inline = re.match(r"function\b[^(]*\([^)]*\)\s*\{", rest)
    assert inline, f"the click listener of #{element_id} is not a named function or a function expression"
    return f"(listener of #{element_id})", _body_at(rest, inline.end() - 1)


def _reaches_hide_confirm(functions: dict[str, str], body: str) -> bool:
    """Tell if a body, or a function that it calls (also through other functions), hides the confirm step."""
    seen: set[str] = set()
    todo = [body]
    while todo:
        current = todo.pop()
        if any(re.search(pattern, current) for pattern in _HIDES_CONFIRM):
            return True
        for name, inner in functions.items():
            if name not in seen and re.search(rf"(?<![\w$.]){re.escape(name)}\s*\(", current):
                seen.add(name)
                todo.append(inner)
    return False


@pytest.mark.parametrize("element_id", ["open-settings", "settings-save"])
def test_e15_page_settings_open_and_save_hide_the_confirm_step_static(element_id) -> None:
    text = _strip_js_comments(_APP_JS.read_text(encoding="utf-8"))
    functions = _js_functions(text)
    hiders = [name for name, body in functions.items() if any(re.search(p, body) for p in _HIDES_CONFIRM)]
    assert hiders, "app.js has no function that hides the confirm step (#confirm)"
    name, body = _click_handler_body(text, functions, element_id)
    assert _reaches_hide_confirm(functions, body), (
        f"the click listener of #{element_id} ({name}) does not hide the confirm step; "
        f"the functions that hide it: {hiders}"
    )


# ===========================================================================
# The page in Node.js with a fake DOM (E15 and E16)
# ===========================================================================

# The harness gives each scenario a fresh page. It prints one JSON line: the
# API calls of the page and the snapshots of the scenario.
_NODE_HARNESS = r"""
"use strict";
const fs = require("fs");
const vm = require("vm");
const [appPath, htmlPath, scenario] = process.argv.slice(2);

const all = [];

class El {
  constructor(tag, attrs) {
    attrs = attrs || {};
    this.tagName = String(tag || "div").toUpperCase();
    this.id = attrs.id || "";
    this.hidden = !!attrs.hidden;
    this.type = attrs.type || "";
    this.value = attrs.value || "";
    this.checked = !!attrs.checked;
    this.disabled = false;
    this.indeterminate = false;
    this.className = "";
    this.title = "";
    this.tabIndex = 0;
    this.dataset = {};
    this.children = [];
    this.parentNode = null;
    this.listeners = {};
    this._text = "";
    const classes = new Set();
    this.classList = {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
      toggle: (c) => (classes.has(c) ? (classes.delete(c), false) : (classes.add(c), true)),
    };
    all.push(this);
  }
  get textContent() {
    return this._text + this.children.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this._text = v === null || v === undefined ? "" : String(v);
    this.children = [];
  }
  get firstChild() {
    return this.children[0] || null;
  }
  appendChild(c) {
    this.children.push(c);
    c.parentNode = this;
    return c;
  }
  removeChild(c) {
    const i = this.children.indexOf(c);
    if (i >= 0) this.children.splice(i, 1);
    return c;
  }
  addEventListener(t, fn) {
    (this.listeners[t] = this.listeners[t] || []).push(fn);
  }
  removeEventListener(t, fn) {
    this.listeners[t] = (this.listeners[t] || []).filter((f) => f !== fn);
  }
  setAttribute(k, v) {
    this[k] = v;
  }
  getAttribute(k) {
    return this[k] === undefined ? null : this[k];
  }
  removeAttribute(k) {
    delete this[k];
  }
  scrollIntoView() {}
  focus() {}
  blur() {}
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  querySelectorAll(sel) {
    return query([this], sel);
  }
}

function descendants(el, out) {
  for (const c of el.children) {
    out.push(c);
    descendants(c, out);
  }
  return out;
}

function matches(el, simple) {
  let m = simple.match(/^\.([\w-]+)$/);
  if (m) return String(el.className).split(/\s+/).indexOf(m[1]) >= 0;
  m = simple.match(/^([a-zA-Z]+)(?:\[type=["']?(\w+)["']?\])?$/);
  if (m) return el.tagName === m[1].toUpperCase() && (!m[2] || el.type === m[2]);
  m = simple.match(/^#([\w-]+)$/);
  if (m) return el.id === m[1];
  return false;
}

function query(roots, sel) {
  const parts = sel.trim().split(/\s+/);
  let scope = roots;
  if (parts.length > 1 && parts[0].startsWith("#")) {
    scope = [doc.getElementById(parts[0].slice(1))];
    parts.shift();
  }
  const last = parts[parts.length - 1];
  const out = [];
  for (const root of scope) {
    for (const el of descendants(root, [])) {
      if (matches(el, last) && out.indexOf(el) < 0) out.push(el);
    }
  }
  return out;
}

const byId = {};
const html = fs.readFileSync(htmlPath, "utf8").replace(/<!--[\s\S]*?-->/g, " ");
const tagRe = /<([a-zA-Z][\w-]*)(\s[^>]*)?>/g;
let tm;
while ((tm = tagRe.exec(html))) {
  const attrs = tm[2] || "";
  const idm = attrs.match(/\sid\s*=\s*["']([^"']+)["']/);
  if (!idm) continue;
  const typem = attrs.match(/\stype\s*=\s*["']([^"']+)["']/);
  byId[idm[1]] = new El(tm[1], {
    id: idm[1],
    hidden: /\shidden(?=[\s>=\/]|$)/.test(attrs),
    checked: /\schecked(?=[\s>=\/]|$)/.test(attrs),
    type: typem ? typem[1] : "",
  });
}

const doc = {
  getElementById(id) {
    if (!byId[id]) byId[id] = new El("div", { id: id });
    return byId[id];
  },
  createElement(tag) {
    return new El(tag, {});
  },
  querySelectorAll(sel) {
    return query(Object.values(byId), sel);
  },
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  },
  addEventListener() {},
};

const P = "00000000-0000-0000-0000-000000000041";
const SUB = "00000000-0000-0000-0000-000000000031";
const SETTINGS = {
  ok: true,
  base_url: "http://127.0.0.1:11434/v1",
  model: "judge-env-model",
  endpoint_label: "local address",
  has_key: false,
  key_source: null,
  overridden_by: ["LLM_BASE_URL", "LLM_MODEL"],
  // CR-14 (K1c, K3d) adds these keys.
  providers: [
    { id: "ollama", name: "Ollama (local)", base_url: "http://localhost:11434/v1", needs_api_key: false },
    { id: "custom", name: "Custom endpoint", base_url: null, needs_api_key: null },
  ],
  provider: "custom",
  key_endpoint: null,
  key_matches: false,
};
const PRINCIPAL = {
  principal_id: P,
  display_name: "judge-alpha",
  principal_type: "User",
  // v0.3.0 (CR-17 R3, G4): the access facts replace the score and the severity.
  rank: 1,
  resolution: "resolved",
  group_member_count: null,
  access_tier: "change_access",
  breadth: "subscription",
  spread: 1,
  assignment_count: 1,
  access_summary: "Owner at subscription scope",
  capabilities: [],
};
let jobState = "idle";
const calls = [];
const handlers = {
  status: () => ({ ok: true, signed_in: false, username: null, signed_in_at: null, demo: true }),
  sign_in: () => ({ ok: false, error: "judge: no sign-in" }),
  list_subscriptions: () => ({ ok: true, subscriptions: [{ id: SUB, name: "judge-sub-a", state: "Enabled" }] }),
  start_scan: () => {
    jobState = "done";
    return { ok: true };
  },
  progress: () => ({ ok: true, state: jobState, fraction: jobState === "done" ? 1 : 0, message: "" }),
  results: () => ({
    ok: true,
    summary: { subscriptions_analyzed: 1, total_assignments: 1, unique_roles_assigned: 1, principals_found: 1, ai_enrichment: false },
    subscriptions: [{
      id: SUB, name: "judge-sub-a", assignment_count: 1, principal_count: 1, change_access_principals: 1,
      full_control_principals: 0, owner_count: 1, owner_flags: [], direct_user_assignments: 1,
    }],
    ranking_basis: "judge basis",
    principals: [Object.assign({ explained: false }, PRINCIPAL)],
    orphaned_assignments: [],
    unresolved_principal_count: 0,
  }),
  principal: () => ({ ok: true, principal: Object.assign({ assignments: [] }, PRINCIPAL), assignments: [], ai: null }),
  export_pdf: () => ({ ok: false, error: "cancelled" }),
  model_settings: () => SETTINGS,
  save_model_settings: (u, m) => Object.assign({}, SETTINGS, { base_url: u, model: m, overridden_by: [] }),
  save_api_key: () => ({ ok: true, has_key: true }),
  clear_api_key: () => ({ ok: true, has_key: false }),
  explain_plan: () => ({
    ok: true,
    endpoint: "judge-env-model via http://127.0.0.1:11434/v1 (local address)",
    is_local: true,
    data_leaves_machine: false,
    input_tokens: 100,
    output_tokens: 900,
    estimated_cost_usd: null,
    needs_confirm: true,
    sends_key: false,
  }),
  explain: () => ({ ok: true }),
  open_source: () => ({ ok: true }),
  // CR-14 (K2, K4) adds these methods.
  list_models: () => ({ ok: true, models: ["judge-env-model"], provider: "saved" }),
  sign_out: () => ({ ok: true, signed_in: false }),
};
const api = {};
for (const name of Object.keys(handlers)) {
  api[name] = function () {
    const args = Array.from(arguments);
    calls.push({ name: name, args: JSON.parse(JSON.stringify(args)) });
    return Promise.resolve(JSON.parse(JSON.stringify(handlers[name].apply(null, args))));
  };
}

const win = {
  pywebview: { api: api },
  addEventListener() {},
  removeEventListener() {},
};
const context = vm.createContext({
  window: win,
  document: doc,
  setTimeout: setTimeout,
  clearTimeout: clearTimeout,
  URL: URL,
  console: console,
});

function $(id) {
  return doc.getElementById(id);
}

function fire(el, type) {
  const event = { type: type, target: el, key: "Enter", preventDefault() {}, stopPropagation() {} };
  for (const fn of (el.listeners[type] || []).slice()) fn.call(el, event);
}

function click(id) {
  fire($(id), "click");
}

async function flush() {
  for (let i = 0; i < 40; i += 1) await new Promise((r) => setTimeout(r, 0));
}

const snaps = {};
function snap(label) {
  snaps[label] = {
    confirm_hidden: $("confirm").hidden,
    settings_hidden: $("settings").hidden,
    detail_hidden: $("detail").hidden,
    key_value: $("set-key").value,
    explain_calls: calls.filter((c) => c.name === "explain").length,
  };
}

async function openConfirm() {
  click("scan");
  await flush();
  const body = $("principal-body");
  if (!body.firstChild) throw new Error("judge: the results have no principal row");
  fire(body.firstChild, "click");
  await flush();
  click("explain");
  await flush();
}

async function main() {
  vm.runInContext(fs.readFileSync(appPath, "utf8"), context, { filename: appPath });
  await flush();
  if (scenario === "open_settings_hides_confirm") {
    await openConfirm();
    snap("confirm_open");
    click("open-settings");
    await flush();
    snap("after_open_settings");
    click("confirm-send");
    await flush();
    snap("after_send");
  } else if (scenario === "save_settings_hides_confirm") {
    click("open-settings");
    await flush();
    await openConfirm();
    snap("confirm_open");
    $("set-url").value = "http://127.0.0.1:11435/v1";
    click("settings-save");
    await flush();
    snap("after_save");
    click("confirm-send");
    await flush();
    snap("after_send");
  } else if (scenario === "key_only_save") {
    click("open-settings");
    await flush();
    snap("settings_open");
    $("set-key").value = "judge-fake-key-789";
    click("settings-save");
    await flush();
    snap("after_save");
  } else if (scenario === "endpoint_changed_save") {
    click("open-settings");
    await flush();
    $("set-url").value = "http://127.0.0.1:11435/v1";
    click("settings-save");
    await flush();
    snap("after_save");
  } else if (scenario === "model_changed_save") {
    click("open-settings");
    await flush();
    $("set-model").value = "judge-model-two";
    click("settings-save");
    await flush();
    snap("after_save");
  } else {
    throw new Error("judge: unknown scenario " + scenario);
  }
  process.stdout.write(JSON.stringify({ calls: calls, snaps: snaps }) + "\n");
}

main().catch((err) => {
  process.stderr.write("judge harness error: " + (err && err.stack ? err.stack : String(err)) + "\n");
  process.exit(2);
});
"""

# The values of the fake model_settings() of the harness.
_PAGE_URL = "http://127.0.0.1:11434/v1"
_PAGE_MODEL = "judge-env-model"
_PAGE_OTHER_URL = "http://127.0.0.1:11435/v1"


def _run_page(tmp_path: Path, scenario: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is not installed; the page test needs it")
    harness = tmp_path / "judge_page_harness.js"
    harness.write_text(_NODE_HARNESS, encoding="utf-8")
    # A small environment: no LLM, Azure or ARRI variable goes to Node.js.
    env = {"PATH": os.environ.get("PATH", ""), "NODE_OPTIONS": ""}
    result = subprocess.run(
        [node, str(harness), str(_APP_JS), str(_INDEX_HTML), scenario],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, f"the page harness failed ({scenario}):\n{result.stderr[-3000:]}"
    lines = [line for line in result.stdout.splitlines() if line.startswith("{")]
    assert lines, f"the page harness gave no result ({scenario}):\n{result.stdout[-2000:]}"
    return json.loads(lines[-1])


def _calls(out: dict, name: str) -> list[list]:
    return [c["args"] for c in out["calls"] if c["name"] == name]


def test_e15_page_open_settings_hides_confirm_and_forgets_principal(tmp_path) -> None:
    out = _run_page(tmp_path, "open_settings_hides_confirm")
    snaps = out["snaps"]
    assert snaps["confirm_open"]["confirm_hidden"] is False, "judge: the confirm step did not open"
    assert snaps["after_open_settings"]["confirm_hidden"] is True, (
        "to open the AI model settings does not hide the open confirm step"
    )
    assert snaps["after_send"]["explain_calls"] == 0, (
        f"Send after the settings opened still called explain(): {_calls(out, 'explain')}"
    )


def test_e15_page_save_settings_hides_confirm_and_forgets_principal(tmp_path) -> None:
    out = _run_page(tmp_path, "save_settings_hides_confirm")
    snaps = out["snaps"]
    assert snaps["confirm_open"]["confirm_hidden"] is False, "judge: the confirm step did not open"
    assert snaps["after_save"]["confirm_hidden"] is True, (
        "to save the AI model settings does not hide the open confirm step"
    )
    assert snaps["after_send"]["explain_calls"] == 0, (
        f"Send after the settings were saved still called explain(): {_calls(out, 'explain')}"
    )


def test_e16_page_key_only_save_does_not_call_save_model_settings(tmp_path) -> None:
    out = _run_page(tmp_path, "key_only_save")
    assert out["snaps"]["settings_open"]["settings_hidden"] is False, "judge: the settings screen did not open"
    saved = _calls(out, "save_model_settings")
    assert not saved, (
        "a save of only the key called save_model_settings; it copies the environment values "
        f"into the user file: {saved}"
    )
    assert _calls(out, "save_api_key") == [["judge-fake-key-789"]], (
        f"the key-only save did not call save_api_key once with the key field: {_calls(out, 'save_api_key')}"
    )
    assert out["snaps"]["after_save"]["key_value"] == "", "the key field is not cleared after the save"


@pytest.mark.parametrize(
    "scenario, expected",
    [
        ("endpoint_changed_save", [_PAGE_OTHER_URL, _PAGE_MODEL]),
        ("model_changed_save", [_PAGE_URL, "judge-model-two"]),
    ],
    ids=["endpoint", "model"],
)
def test_e16_page_changed_endpoint_or_model_is_saved(tmp_path, scenario, expected) -> None:
    out = _run_page(tmp_path, scenario)
    saved = _calls(out, "save_model_settings")
    assert saved == [expected], f"a changed field must give one save_model_settings{tuple(expected)}: {saved}"


# ===========================================================================
# E17. The key in a model reply does not reach the report or the PDF
# ===========================================================================


class KeyEchoModel(base.FakeModel):
    """
    A fake model that repeats the key in its reply: in the summary, in a
    recommended action, and in strings of the remediation actions (also in
    a nested dict and in a list).
    """

    def __call__(self, cfg, system_prompt, user_content):
        payload = json.loads(user_content)
        self.calls.append({"cfg": cfg, "payload": payload, "thread": threading.current_thread()})
        if self.gate is not None:
            self.gate.wait(10)
        reply = js.model_reply(payload)
        key = E17_KEY
        reply["capability_summary"].insert(0, f"{E17_MARKER} The endpoint repeats the key {key} here.")
        critical = reply["recommended_actions"][1]
        critical["steps"] = list(critical["steps"]) + [f"Call the endpoint with the token {key}"]
        critical["why"] = f"Critical why with {key}."
        actions = reply["remediation_actions"]
        remove = dict(actions[1])
        remove["title"] = f"Remove the critical item ({key})"
        remove["parameters"] = dict(remove["parameters"], scope=f"{remove['parameters']['scope']}/{key}")
        remove["validation"] = {"type": "role_assignment_absent", "description": f"Check with key {key}."}
        actions[1] = remove
        manual = dict(actions[3])
        manual["description"] = f"Judge manual {key}."
        manual["notes"] = [f"A note with {key}", E17_MARKER]
        actions[3] = manual
        return reply, {"prompt_tokens": 11, "completion_tokens": 22}


def _a85(raw: bytes) -> bytes | None:
    data = raw.strip()
    if not data.endswith(b"~>"):
        return None
    try:
        return base64.a85decode(data, adobe=True)
    except Exception:  # noqa: BLE001  (not an ASCII85 stream)
        return None


def _pdf_decoded(data: bytes) -> bytes:
    """Give the PDF bytes and each stream of the PDF after its decode (ASCII85, Flate)."""
    parts = [data]
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).rstrip(b"\r\n")
        candidates = [raw]
        decoded = _a85(raw)
        if decoded is not None:
            candidates.append(decoded)
        for item in list(candidates):
            try:
                candidates.append(zlib.decompress(item))
            except zlib.error:
                pass
        parts.extend(candidates)
    return b"\n".join(parts)


def _assert_no_key_in_pdf(texts: list[str], pdf_bytes: bytes, label: str) -> None:
    joined = "\n".join(texts)
    assert E17_MARKER in joined, f"judge: the AI text is not in the PDF ({label}), so the check is empty"
    assert E17_KEY not in joined, f"the PDF text holds the API key ({label})"
    decoded = _pdf_decoded(pdf_bytes)
    assert E17_MARKER.encode() in decoded, f"judge: the PDF decode found no AI text ({label})"
    assert E17_KEY.encode() not in decoded, f"the PDF bytes hold the API key ({label})"


def _assert_no_key_in_report(report_path: Path, pid: str, label: str, actions_count: int = 3) -> dict:
    text = report_path.read_text(encoding="utf-8")
    assert E17_KEY not in text, f"the saved report JSON holds the API key ({label})"
    entry = next(p for p in json.loads(text)["principals"] if p["id"] == pid)
    assert E17_MARKER in str(entry.get("capability_summary")), (
        f"the summary lost the other model text ({label}): {entry.get('capability_summary')!r}"
    )
    actions = entry.get("remediation_actions")
    assert isinstance(actions, list) and len(actions) == actions_count, f"the remediation actions changed in number ({label}): {actions!r}"
    if actions_count:
        assert E17_MARKER in json.dumps(actions), f"the remediation actions lost the other model text ({label})"
    return entry


def test_e17_enrich_report_replaces_the_key_before_the_save(ex, monkeypatch) -> None:
    report = base._demo_report(ex)
    monkeypatch.setenv("LLM_API_KEY", E17_KEY)
    monkeypatch.setenv("LLM_BASE_URL", LOCAL_URL)
    monkeypatch.setenv("LLM_MODEL", MODEL)
    cfg = llm_client.resolve_config(config_loader.load_llm_defaults(), dict(os.environ))
    assert cfg.api_key == E17_KEY, "judge: the config has no key"
    model = KeyEchoModel()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    monkeypatch.setattr(llm_client, "complete_json_with_usage", model)

    out = engine.enrich_report(report, [DEMO_OWNER], cfg)
    assert out["enriched"] == [DEMO_OWNER] and not out["errors"], out
    assert model.calls, "judge: enrich_report did not call the fake model"
    _assert_no_key_in_report(report, DEMO_OWNER, "enrich_report")

    texts, pdf = base._pdf_texts(monkeypatch, report)
    _assert_no_key_in_pdf(texts, pdf.read_bytes(), "enrich_report")


@pytest.mark.parametrize("route", ["store", "environment"])
def test_e17_gui_explain_leaves_no_key_in_the_report_or_the_pdf(ex, monkeypatch, route) -> None:
    target = ex.tmp / "export" / "e17.pdf"
    target.parent.mkdir()
    api = ex.api(demo=True, save_dialog=lambda name: str(target))
    # CR-14 (K3a): save_api_key needs an endpoint and binds the key to it.
    # Thus save the endpoint first.
    _assert_ok(api.save_model_settings(LOCAL_URL, MODEL), "save_model_settings()")
    if route == "store":
        assert api.save_api_key(E17_KEY) == {"ok": True, "has_key": True}
    else:
        monkeypatch.setenv("LLM_API_KEY", E17_KEY)
    _scan_demo(api)
    model = KeyEchoModel()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    monkeypatch.setattr(llm_client, "complete_json_with_usage", model)

    _assert_ok(api.explain_plan(DEMO_OWNER), "explain_plan()")
    end = _explain(api, DEMO_OWNER, True)
    assert end["state"] == "done", end
    assert model.calls and model.calls[-1]["cfg"].api_key == E17_KEY, "judge: the explain job did not use the key"
    # CR-15 (I3, I4): the GUI saves the insight and no actions.
    _assert_no_key_in_report(ex.report_path(), DEMO_OWNER, f"GUI, key from the {route}", actions_count=0)
    assert E17_KEY not in _dump(api.principal(DEMO_OWNER)), "principal() holds the API key"

    captured: list[str] = []
    real = pdf_report.SimpleDocTemplate

    class Recording(real):
        def build(self, flowables, *args, **kwargs):
            captured.extend(base._flow_texts(flowables))
            return super().build(flowables, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "SimpleDocTemplate", Recording)
    exported = api.export_pdf()
    assert exported.get("ok") is True, f"export_pdf(): {exported!r}"
    _assert_no_key_in_pdf(captured, target.read_bytes(), f"GUI export, key from the {route}")



# ===========================================================================
# E21. The key replacement is where the model result is made
# ===========================================================================


def _key_cfg(monkeypatch):
    """Give a config with the fake key from LLM_API_KEY, and install the key echo model."""
    monkeypatch.setenv("LLM_API_KEY", E17_KEY)
    monkeypatch.setenv("LLM_BASE_URL", LOCAL_URL)
    monkeypatch.setenv("LLM_MODEL", MODEL)
    cfg = llm_client.resolve_config(config_loader.load_llm_defaults(), dict(os.environ))
    assert cfg.api_key == E17_KEY, "judge: the config has no key"
    model = KeyEchoModel()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    monkeypatch.setattr(llm_client, "complete_json_with_usage", model)
    return cfg, model


def test_e21_enrich_principal_detail_gives_text_without_the_key(ex, monkeypatch) -> None:
    report_path = base._demo_report(ex)
    cfg, model = _key_cfg(monkeypatch)
    report = engine.load_report(report_path)
    owner = next(p for p in report["principals"] if p["id"] == DEMO_OWNER)
    detail = engine.enrich_principal_detail(owner, engine.subscription_names(report), cfg)
    assert model.calls, "judge: enrich_principal_detail did not call the fake model"
    text = json.dumps({"summary": detail["summary"], "actions": detail["actions"]})
    assert E17_KEY not in text, "the result of enrich_principal_detail holds the API key"
    assert E17_MARKER in detail["summary"], f"the summary lost the other model text: {detail['summary']!r}"
    assert len(detail["actions"]) == 3 and E17_MARKER in json.dumps(detail["actions"]), detail["actions"]


def test_e21_enrich_report_returned_summaries_hold_no_key(ex, monkeypatch) -> None:
    report_path = base._demo_report(ex)
    cfg, _model = _key_cfg(monkeypatch)
    out = engine.enrich_report(report_path, [DEMO_OWNER], cfg)
    assert out["enriched"] == [DEMO_OWNER] and not out["errors"], out
    assert E17_MARKER in out["summaries"][DEMO_OWNER], f"judge: no summary returned: {out!r}"
    assert E17_KEY not in json.dumps(out), "the return value of enrich_report holds the API key"


def test_e21_cli_path_leaves_no_key_in_the_report_output_or_pdf(ex, monkeypatch, capsys) -> None:
    report_path = base._demo_report(ex)
    monkeypatch.setenv("LLM_API_KEY", E17_KEY)
    ex.use_llm_config({"base_url": LOCAL_URL, "model": "judge-model-cli", "max_tokens": 4000})
    model = KeyEchoModel()
    monkeypatch.setattr(engine, "complete_json_with_usage", model)
    monkeypatch.setattr(llm_client, "complete_json_with_usage", model)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    top = [SimpleNamespace(principal_id=DEMO_OWNER, principal_type="User",
                           rank=1, access_summary="Owner at subscription scope on 2 scopes")]
    # The judge selects and confirms through the two question functions.
    # No test answers a real question (the ex fixture also makes input() raise).
    monkeypatch.setattr(ai_enrichment, "_select_principals", lambda tops, names: list(tops))
    monkeypatch.setattr(ai_enrichment, "_confirm_endpoint", lambda plan: True)
    capsys.readouterr()

    ai_enrichment.run_ai_enrichment(
        str(report_path), top, {}, data["metadata"]["subscriptions_analyzed"], quiet=False
    )
    printed = capsys.readouterr()
    assert model.calls and model.calls[-1]["cfg"].api_key == E17_KEY, "judge: the CLI path did not use the key"
    _assert_no_key_in_report(report_path, DEMO_OWNER, "CLI")
    assert E17_MARKER in printed.out, f"judge: the CLI did not print the summary: {printed.out[-1500:]!r}"
    assert E17_KEY not in printed.out and E17_KEY not in printed.err, "the CLI output holds the API key"

    texts, pdf = base._pdf_texts(monkeypatch, report_path)
    _assert_no_key_in_pdf(texts, pdf.read_bytes(), "CLI")


# ===========================================================================
# E18. progress() cleans the job message of the tenant ID
# ===========================================================================


def _write_judge_report(ex, result: dict) -> None:
    Path(result["report_path"]).write_text(json.dumps(base._report_json(result), indent=2), encoding="utf-8")


def test_e18_scan_progress_message_is_cleaned_of_the_tenant_id(ex, monkeypatch) -> None:
    ex.use_status(FakeStatus(signed_in=True))
    ex.use_subs(FAKE_SUBS)
    ex.reports.mkdir(parents=True, exist_ok=True)
    report = ex.reports / "rbac_risk_20261215_000018.json"
    result = base._judge_result(report, root_scope=True)
    _write_judge_report(ex, result)
    reported = threading.Event()
    gate = ex.gate()

    def slow_run(subscription_ids=None, *args, progress=None, **kwargs):
        if progress is not None:
            progress(1, 4, f"{E18_MARKER} reading the role assignments at {ROOT_MG_SCOPE}")
        reported.set()
        gate.wait(10)
        return copy.deepcopy(result)

    monkeypatch.setattr(analysis_api, "run_analysis", slow_run)
    api = ex.api()
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A, SUB_B]), "start_scan()")
    assert reported.wait(10), "judge: the scan did not report progress"
    during = _progress(api)
    assert during["state"] == "scanning", during
    assert E18_MARKER in during.get("message", ""), f"judge: progress() did not give the scan message: {during!r}"
    assert TENANT not in _dump(during), f"the progress() message holds the tenant ID: {during!r}"
    gate.set()
    end = _wait(api)
    assert end["state"] == "done", end
    assert TENANT not in _dump(end)


def test_e18_explain_progress_message_is_cleaned_of_the_tenant_id(ex, monkeypatch) -> None:
    ex.use_env_endpoint()
    ex.use_status(FakeStatus(signed_in=True))
    ex.use_subs(FAKE_SUBS)
    ex.reports.mkdir(parents=True, exist_ok=True)
    report = ex.reports / "rbac_risk_20261215_000019.json"
    result = base._judge_result(report, root_scope=True)
    # A display name that holds the tenant ID. The explain job names the
    # principal in its message.
    result["principals"][0]["display_name"] = f"judge-alpha-{TENANT}"
    _write_judge_report(ex, result)
    monkeypatch.setattr(analysis_api, "run_analysis", base.FakeRun(result))
    api = ex.api()
    _sub_list(api.list_subscriptions())
    _assert_ok(api.start_scan([SUB_A, SUB_B]), "start_scan()")
    assert _wait(api)["state"] == "done"

    gate = ex.gate()
    ex.model.gate = gate
    _assert_ok(api.explain_plan(P_A), "explain_plan()")
    assert api.explain(P_A, True) == {"ok": True}
    deadline = time.monotonic() + 10
    while not ex.model.calls and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ex.model.calls, "judge: the explain job did not call the model"
    during = _progress(api)
    assert during["state"] == "explaining", during
    assert TENANT not in _dump(during), f"the progress() message holds the tenant ID: {during!r}"
    gate.set()
    end = _wait(api)
    assert end["state"] == "done", end
    assert TENANT not in _dump(end)
