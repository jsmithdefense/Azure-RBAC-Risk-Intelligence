/*
 * cr16_page_harness.js: the Node.js harness of the page tests of CR-15 (I5)
 * and CR-16 (W1 to W13) in tests/test_v020_cr15.py. It is a test file. ARRI
 * does not ship it.
 *
 * The harness runs app.js of the package in Node.js with a small fake DOM
 * (the DOM of tests/gui/cr14_page_harness.js). The API of the page is
 * tests/gui/fake_api.js: the harness runs it first, with the query flags of
 * the config (for example "?fast=1&mode=signin"), and records each call.
 * Then the harness runs the steps of the config, as a user does, and writes
 * one JSON line: the API calls, the snapshots, the missing and the disabled
 * controls, the time-outs of the waits, the HTML sink calls and each text
 * that the page wrote.
 *
 * The contract gives no element id for the new controls of CR-16. Thus the
 * harness finds them by their visible text:
 * - the step bar: the element with the shortest text that holds the six
 *   step names of W1 in order ("Sign in", "Subscriptions", "AI model",
 *   "Scan", "Insight", "Report");
 * - the mark of the current step: aria-current (not "false"), or a class
 *   name with "current" or "active";
 * - the mark of a done step: a class name or an attribute value with
 *   "done", "complete", "completed" or "finished", or the text "done",
 *   "complete" or a check mark;
 * - the mark "not needed": the text or a class name with "not needed",
 *   "not-needed" or "skipped";
 * - a button by a regular expression for its text (for example "^next\\b");
 * - the tick box of a principal: the check box in its row of #principal-body.
 * It uses the CR-12 to CR-14 element ids, because W2 keeps them.
 *
 * The CR-16 review (R1 to R7) adds the step "step_click" (a click on the
 * step bar item of one step) and the snapshot keys "button_states" (each
 * button with an id, also a hidden one), "error_text" and "leave_visible".
 *
 * CR-19 (L1 to L3) adds the snapshot key "cr19": the element tree of the two
 * AI buttons (#explain and #explain-ticked), also when they are hidden, and
 * the text of the progress title, the run line and the confirm count.
 *
 * CR-22 (S5, F3) adds the step "focus" (the keyboard focus goes to an element
 * with an id) and the snapshot key "cr22": the text and the visibility of
 * #principal-count and #subs-skipped, and the place of the keyboard focus.
 *
 * Usage: node cr16_page_harness.js <app.js> <index.html> <fake_api.js> <config.json>
 */
"use strict";
const fs = require("fs");
const vm = require("vm");

const [appPath, htmlPath, fakePath, configPath] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, "utf8"));

const out = { calls: [], snaps: {}, missing: [], disabled: [], timeouts: [], violations: [], created_tags: [], missing_ids: [] };
let harnessWriting = false;

// Each text that the page writes (also into a hidden element). A progress
// line can show for a short time only. Thus the tests read this list too.
const writes = new Set();
function recordWrite(text) {
  const t = String(text === null || text === undefined ? "" : text).replace(/\s+/g, " ").trim();
  if (t && writes.size < 5000) writes.add(t);
}

function norm(text) {
  return String(text === null || text === undefined ? "" : text).replace(/\s+/g, " ").trim();
}

// ---------------------------------------------------------------------------
// The fake DOM
// ---------------------------------------------------------------------------

class TextNode {
  constructor(text, dyn) {
    this.nodeType = 3;
    this.nodeName = "#text";
    this.data = String(text);
    this.parentNode = null;
    this.dyn = !!dyn;
    if (this.dyn) recordWrite(this.data);
  }
  get textContent() {
    return this.data;
  }
  set textContent(v) {
    this.data = v === null || v === undefined ? "" : String(v);
    this.dyn = true;
    recordWrite(this.data);
  }
  get nodeValue() {
    return this.data;
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
}

const BOOL_PROPS = { hidden: "hidden", disabled: "disabled", readonly: "readOnly", checked: "checked", selected: "selected", required: "required", multiple: "multiple" };
const TEXT_PROPS = { id: "id", class: "className", type: "type", name: "name", for: "htmlFor", placeholder: "placeholder", title: "title", "aria-label": "ariaLabel", role: "role", label: "label" };

class El {
  constructor(tag, attrs, fromHtml) {
    this.nodeType = 1;
    this.tagName = String(tag || "div").toUpperCase();
    this.nodeName = this.tagName;
    this.localName = this.tagName.toLowerCase();
    this.attrs = {};
    this.childNodes = [];
    this.parentNode = null;
    this.listeners = {};
    this.style = {};
    this.dataset = {};
    this.id = "";
    this.className = "";
    this.type = this.tagName === "INPUT" ? "text" : this.tagName === "BUTTON" ? "submit" : "";
    this.name = "";
    this.htmlFor = "";
    this.placeholder = "";
    this.title = "";
    this.ariaLabel = "";
    this.role = "";
    this.hidden = false;
    this.disabled = false;
    this.readOnly = false;
    this.required = false;
    this.multiple = false;
    this._checked = false;
    this._selected = false;
    this._value = undefined;
    this.valueSets = [];
    this._tabIndex = 0;
    this.tabIndexSet = false;
    this.indeterminate = false;
    this.fromHtml = !!fromHtml;
    for (const key of Object.keys(attrs || {})) this.setAttribute(key, attrs[key]);
    if (!fromHtml) out.created_tags.push(this.tagName);
  }

  get tabIndex() {
    return this._tabIndex;
  }
  set tabIndex(v) {
    this._tabIndex = Number(v);
    this.tabIndexSet = true;
  }

  // Classes ------------------------------------------------------------
  get classList() {
    const el = this;
    const list = () => String(el.className || "").split(/\s+/).filter(Boolean);
    return {
      add(...names) {
        const now = list();
        names.forEach((n) => {
          if (now.indexOf(n) < 0) now.push(n);
        });
        el.className = now.join(" ");
      },
      remove(...names) {
        el.className = list().filter((n) => names.indexOf(n) < 0).join(" ");
      },
      contains(n) {
        return list().indexOf(n) >= 0;
      },
      toggle(n, force) {
        const has = list().indexOf(n) >= 0;
        const want = force === undefined ? !has : !!force;
        if (want && !has) this.add(n);
        if (!want && has) this.remove(n);
        return want;
      },
      replace(a, b) {
        if (list().indexOf(a) < 0) return false;
        this.remove(a);
        this.add(b);
        return true;
      },
    };
  }

  // Text and HTML -------------------------------------------------------
  get textContent() {
    return this.childNodes.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.childNodes.forEach((c) => (c.parentNode = null));
    this.childNodes = [];
    const text = v === null || v === undefined ? "" : String(v);
    if (text) {
      const node = new TextNode(text, true);
      node.parentNode = this;
      this.childNodes.push(node);
    }
  }
  get innerText() {
    return this.textContent;
  }
  set innerText(v) {
    this.textContent = v;
  }
  get innerHTML() {
    return this.textContent;
  }
  set innerHTML(v) {
    out.violations.push({ sink: "innerHTML", tag: this.tagName, id: this.id, value: String(v).slice(0, 200) });
    this.textContent = "";
  }
  get outerHTML() {
    return "";
  }
  set outerHTML(v) {
    out.violations.push({ sink: "outerHTML", tag: this.tagName, id: this.id, value: String(v).slice(0, 200) });
  }
  insertAdjacentHTML(pos, v) {
    out.violations.push({ sink: "insertAdjacentHTML", tag: this.tagName, id: this.id, value: String(v).slice(0, 200) });
  }

  // Tree ----------------------------------------------------------------
  get children() {
    return this.childNodes.filter((c) => c.nodeType === 1);
  }
  get childElementCount() {
    return this.children.length;
  }
  get firstChild() {
    return this.childNodes[0] || null;
  }
  get lastChild() {
    return this.childNodes[this.childNodes.length - 1] || null;
  }
  get firstElementChild() {
    return this.children[0] || null;
  }
  get lastElementChild() {
    const c = this.children;
    return c[c.length - 1] || null;
  }
  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }
  get nextElementSibling() {
    if (!this.parentNode) return null;
    const c = this.parentNode.children;
    return c[c.indexOf(this) + 1] || null;
  }
  get previousElementSibling() {
    if (!this.parentNode) return null;
    const c = this.parentNode.children;
    return c[c.indexOf(this) - 1] || null;
  }
  get nextSibling() {
    if (!this.parentNode) return null;
    const c = this.parentNode.childNodes;
    return c[c.indexOf(this) + 1] || null;
  }
  appendChild(c) {
    if (c && c.tagName === "#FRAGMENT") {
      c.childNodes.slice().forEach((n) => this.appendChild(n));
      return c;
    }
    if (c.parentNode) c.parentNode.removeChild(c);
    this.childNodes.push(c);
    c.parentNode = this;
    if (c.tagName === "OPTION" && c._selected) c.selected = true;
    return c;
  }
  append(...nodes) {
    nodes.forEach((n) => this.appendChild(typeof n === "string" ? new TextNode(n, true) : n));
  }
  prepend(...nodes) {
    const first = this.firstChild;
    nodes.forEach((n) => this.insertBefore(typeof n === "string" ? new TextNode(n, true) : n, first));
  }
  insertBefore(n, ref) {
    if (!ref) return this.appendChild(n);
    if (n.tagName === "#FRAGMENT") {
      n.childNodes.slice().forEach((m) => this.insertBefore(m, ref));
      return n;
    }
    if (n.parentNode) n.parentNode.removeChild(n);
    const i = this.childNodes.indexOf(ref);
    this.childNodes.splice(i < 0 ? this.childNodes.length : i, 0, n);
    n.parentNode = this;
    return n;
  }
  removeChild(c) {
    const i = this.childNodes.indexOf(c);
    if (i >= 0) this.childNodes.splice(i, 1);
    c.parentNode = null;
    return c;
  }
  replaceChild(n, old) {
    this.insertBefore(n, old);
    return this.removeChild(old);
  }
  replaceChildren(...nodes) {
    this.childNodes.forEach((c) => (c.parentNode = null));
    this.childNodes = [];
    this.append(...nodes);
  }
  replaceWith(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    nodes.forEach((n) => parent.insertBefore(typeof n === "string" ? new TextNode(n, true) : n, this));
    parent.removeChild(this);
  }
  before(...nodes) {
    const parent = this.parentNode;
    if (parent) nodes.forEach((n) => parent.insertBefore(typeof n === "string" ? new TextNode(n, true) : n, this));
  }
  after(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    const next = this.nextSibling;
    nodes.forEach((n) => parent.insertBefore(typeof n === "string" ? new TextNode(n, true) : n, next));
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  contains(o) {
    while (o) {
      if (o === this) return true;
      o = o.parentNode;
    }
    return false;
  }
  closest(sel) {
    let e = this;
    while (e && e.nodeType === 1) {
      if (matchesSelector(e, sel)) return e;
      e = e.parentNode;
    }
    return null;
  }
  matches(sel) {
    return matchesSelector(this, sel);
  }
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }
  querySelectorAll(sel) {
    return descendants(this).filter((e) => matchesSelector(e, sel));
  }
  getElementsByTagName(tag) {
    const t = String(tag).toUpperCase();
    return descendants(this).filter((e) => t === "*" || e.tagName === t);
  }
  getElementsByClassName(name) {
    return descendants(this).filter((e) => e.classList.contains(name));
  }
  cloneNode(deep) {
    const copy = new El(this.tagName, {}, this.fromHtml);
    Object.keys(this.attrs).forEach((k) => copy.setAttribute(k, this.attrs[k]));
    copy.className = this.className;
    if (deep) {
      this.childNodes.forEach((c) => copy.appendChild(c.nodeType === 3 ? new TextNode(c.data, c.dyn) : c.cloneNode(true)));
    }
    return copy;
  }

  // Attributes ----------------------------------------------------------
  setAttribute(key, value) {
    const k = String(key).toLowerCase();
    const v = value === null || value === undefined ? "" : String(value);
    this.attrs[k] = v;
    if (k in BOOL_PROPS) {
      this[BOOL_PROPS[k]] = true;
    } else if (k in TEXT_PROPS) {
      this[TEXT_PROPS[k]] = v;
    } else if (k === "value") {
      if (this._value === undefined || this.tagName === "OPTION") this._value = v;
    } else if (k.startsWith("data-")) {
      this.dataset[k.slice(5).replace(/-([a-z])/g, (m, c) => c.toUpperCase())] = v;
    } else if (k === "list") {
      this.listId = v;
    }
  }
  getAttribute(key) {
    const k = String(key).toLowerCase();
    if (k in BOOL_PROPS) return this[BOOL_PROPS[k]] ? (this.attrs[k] !== undefined ? this.attrs[k] : "") : null;
    if (k in TEXT_PROPS) {
      const v = this[TEXT_PROPS[k]];
      return v === "" && this.attrs[k] === undefined ? null : String(v);
    }
    if (k === "value") return this._value === undefined ? null : this._value;
    return this.attrs[k] === undefined ? null : this.attrs[k];
  }
  hasAttribute(key) {
    return this.getAttribute(key) !== null;
  }
  removeAttribute(key) {
    const k = String(key).toLowerCase();
    delete this.attrs[k];
    if (k in BOOL_PROPS) this[BOOL_PROPS[k]] = false;
    else if (k in TEXT_PROPS) this[TEXT_PROPS[k]] = "";
  }
  toggleAttribute(key, force) {
    const has = this.hasAttribute(key);
    const want = force === undefined ? !has : !!force;
    if (want) this.setAttribute(key, "");
    else this.removeAttribute(key);
    return want;
  }

  // Form values ---------------------------------------------------------
  get checked() {
    return this._checked;
  }
  set checked(v) {
    this._checked = !!v;
    if (this._checked && this.type === "radio" && this.name) {
      for (const other of descendants(root)) {
        if (other !== this && other.tagName === "INPUT" && other.type === "radio" && other.name === this.name) {
          other._checked = false;
        }
      }
    }
  }
  get selected() {
    return this._selected;
  }
  set selected(v) {
    this._selected = !!v;
    if (this._selected) {
      const select = this.closest("select");
      if (select && !select.multiple) {
        select.options.forEach((o) => {
          if (o !== this) o._selected = false;
        });
      }
    }
  }
  get options() {
    return descendants(this).filter((e) => e.tagName === "OPTION");
  }
  get selectedOptions() {
    const opts = this.options;
    const chosen = opts.filter((o) => o._selected);
    return chosen.length ? chosen : opts.slice(0, 1);
  }
  get selectedIndex() {
    const opts = this.options;
    const i = opts.findIndex((o) => o._selected);
    return opts.length === 0 ? -1 : i < 0 ? 0 : i;
  }
  set selectedIndex(n) {
    this.options.forEach((o, i) => (o._selected = i === n));
  }
  get value() {
    if (this.tagName === "SELECT") {
      const opts = this.options;
      const chosen = opts.find((o) => o._selected) || opts[0];
      return chosen ? chosen.value : "";
    }
    if (this.tagName === "OPTION") {
      return this._value !== undefined ? this._value : norm(this.textContent);
    }
    return this._value === undefined ? "" : this._value;
  }
  set value(v) {
    const text = v === null || v === undefined ? "" : String(v);
    if (this.tagName === "SELECT") {
      let found = false;
      this.options.forEach((o) => {
        o._selected = !found && o.value === text;
        if (o._selected) found = true;
      });
      return;
    }
    if (!harnessWriting) this.valueSets.push(text);
    this._value = text;
  }
  get text() {
    return this.textContent;
  }
  set text(v) {
    this.textContent = v;
  }

  // Events --------------------------------------------------------------
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  }
  removeEventListener(type, fn) {
    this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn);
  }
  dispatchEvent(event) {
    dispatch(this, event);
    return true;
  }
  click() {
    fire(this, "click");
  }
  focus() {
    doc.activeElement = this;
  }
  blur() {}
  select() {}
  scrollIntoView() {}
  getBoundingClientRect() {
    return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0 };
  }
  get labels() {
    return labelsOf(this);
  }
}

function descendants(el, acc) {
  acc = acc || [];
  for (const c of el.childNodes) {
    if (c.nodeType === 1) {
      acc.push(c);
      descendants(c, acc);
    }
  }
  return acc;
}

// Selectors: a list of compound selectors with descendant (" ") and child
// (">") combinators. A compound selector has a tag, #id, .class, [attr],
// [attr=value], [attr^=value], [attr*=value], :checked, :disabled and
// :not(simple).
function parseCompound(text) {
  const parts = { tag: null, id: null, classes: [], attrs: [], pseudo: [] };
  const re = /^([a-zA-Z*][\w-]*)|#([\w-]+)|\.([\w-]+)|\[\s*([\w-]+)\s*(?:([\^*$|~]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]*)))?\s*\]|:not\(([^)]*)\)|:([\w-]+)/g;
  let m;
  let pos = 0;
  while ((m = re.exec(text))) {
    if (m.index !== pos) return null;
    pos = re.lastIndex;
    if (m[1]) parts.tag = m[1].toUpperCase();
    else if (m[2]) parts.id = m[2];
    else if (m[3]) parts.classes.push(m[3]);
    else if (m[4]) parts.attrs.push({ name: m[4].toLowerCase(), op: m[5] || null, value: m[6] !== undefined ? m[6] : m[7] !== undefined ? m[7] : m[8] });
    else if (m[9] !== undefined) parts.pseudo.push({ not: parseCompound(m[9].trim()) });
    else if (m[10]) parts.pseudo.push({ name: m[10] });
  }
  return pos === text.length ? parts : null;
}

function matchCompound(el, c) {
  if (!c || el.nodeType !== 1) return false;
  if (c.tag && c.tag !== "*" && el.tagName !== c.tag) return false;
  if (c.id && el.id !== c.id) return false;
  for (const cls of c.classes) if (!el.classList.contains(cls)) return false;
  for (const a of c.attrs) {
    const v = a.name === "value" ? (el._value === undefined ? null : el._value) : el.getAttribute(a.name);
    if (v === null) return false;
    if (a.op === "=" && v !== a.value) return false;
    if (a.op === "^=" && !v.startsWith(a.value)) return false;
    if (a.op === "*=" && v.indexOf(a.value) < 0) return false;
    if (a.op === "$=" && !v.endsWith(a.value)) return false;
  }
  for (const p of c.pseudo) {
    if (p.not && matchCompound(el, p.not)) return false;
    if (p.name === "checked" && !(el.checked || el.selected)) return false;
    if (p.name === "disabled" && !el.disabled) return false;
    if (p.name === "enabled" && el.disabled) return false;
  }
  return true;
}

function matchesComplex(el, text) {
  const tokens = text.trim().replace(/\s*>\s*/g, " > ").split(/\s+/);
  const steps = [];
  for (let i = tokens.length - 1; i >= 0; i -= 1) {
    if (tokens[i] === ">") continue;
    const child = tokens[i - 1] === ">";
    steps.push({ compound: parseCompound(tokens[i]), child: child });
  }
  if (!steps.length || !matchCompound(el, steps[0].compound)) return false;
  let current = el;
  for (let i = 1; i < steps.length; i += 1) {
    const viaChild = steps[i - 1].child;
    let parent = current.parentNode;
    if (viaChild) {
      if (!parent || !matchCompound(parent, steps[i].compound)) return false;
      current = parent;
    } else {
      while (parent && parent.nodeType === 1 && !matchCompound(parent, steps[i].compound)) parent = parent.parentNode;
      if (!parent || parent.nodeType !== 1) return false;
      current = parent;
    }
  }
  return true;
}

function matchesSelector(el, sel) {
  return String(sel)
    .split(",")
    .some((part) => part.trim() && matchesComplex(el, part));
}

// Events ---------------------------------------------------------------------

function makeEvent(type, init) {
  init = init || {};
  return {
    type: type,
    bubbles: init.bubbles !== undefined ? init.bubbles : true,
    key: init.key || "",
    detail: init.detail,
    target: null,
    currentTarget: null,
    defaultPrevented: false,
    _stop: false,
    preventDefault() {
      this.defaultPrevented = true;
    },
    stopPropagation() {
      this._stop = true;
    },
    stopImmediatePropagation() {
      this._stop = true;
    },
  };
}

function dispatch(el, event) {
  event.target = event.target || el;
  let node = el;
  while (node) {
    event.currentTarget = node;
    const list = (node.listeners && node.listeners[event.type]) || [];
    for (const fn of list.slice()) fn.call(node, event);
    const prop = node["on" + event.type];
    if (typeof prop === "function") prop.call(node, event);
    if (event._stop || event.bubbles === false) break;
    node = node.parentNode;
  }
}

function fire(el, type) {
  dispatch(el, makeEvent(type));
}

class FakeEvent {
  constructor(type, init) {
    return makeEvent(type, init);
  }
}

// The HTML parser ------------------------------------------------------------

const VOID = new Set(["INPUT", "BR", "HR", "IMG", "META", "LINK", "COL", "SOURCE", "WBR", "AREA", "BASE", "EMBED", "PARAM", "TRACK"]);

function decode(text) {
  return text
    .replace(/&nbsp;/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

function parseAttrs(text) {
  const attrs = {};
  const re = /([^\s=\/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
  let m;
  while ((m = re.exec(text))) {
    attrs[m[1].toLowerCase()] = decode(m[2] !== undefined ? m[2] : m[3] !== undefined ? m[3] : m[4] !== undefined ? m[4] : "");
  }
  return attrs;
}

const root = new El("html", {}, true);
const fragmentRoot = new El("div", {}, true);

function parseHtml(html) {
  const text = html.replace(/<!--[\s\S]*?-->/g, " ").replace(/<!DOCTYPE[^>]*>/i, " ");
  const re = /<(\/?)([a-zA-Z][\w-]*)([^>]*)>|([^<]+)/g;
  const stack = [root];
  let m;
  let inScript = false;
  while ((m = re.exec(text))) {
    const top = stack[stack.length - 1];
    if (m[4] !== undefined) {
      if (!inScript && m[4].trim()) top.appendChild(new TextNode(decode(m[4]), false));
      continue;
    }
    const closing = m[1] === "/";
    const tag = m[2].toUpperCase();
    if (closing) {
      if (tag === "SCRIPT" || tag === "STYLE") inScript = false;
      for (let i = stack.length - 1; i > 0; i -= 1) {
        if (stack[i].tagName === tag) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    if (tag === "HTML") {
      Object.entries(parseAttrs(m[3] || "")).forEach(([k, v]) => root.setAttribute(k, v));
      continue;
    }
    if ((tag === "OPTION" || tag === "LI") && top.tagName === tag) stack.pop();
    const el = new El(tag, parseAttrs((m[3] || "").replace(/\/\s*$/, "")), true);
    stack[stack.length - 1].appendChild(el);
    if (tag === "SCRIPT" || tag === "STYLE") inScript = true;
    if (!VOID.has(tag) && !/\/\s*$/.test(m[3] || "") && tag !== "SCRIPT" && tag !== "STYLE") stack.push(el);
  }
}

parseHtml(fs.readFileSync(htmlPath, "utf8"));
const body = descendants(root).find((e) => e.tagName === "BODY") || root;
const head = descendants(root).find((e) => e.tagName === "HEAD") || root;
const autoIds = {};

const doc = {
  nodeType: 9,
  documentElement: root,
  body: body,
  head: head,
  readyState: "complete",
  activeElement: null,
  listeners: {},
  getElementById(id) {
    const found = descendants(root).find((e) => e.id === id);
    if (found) return found;
    if (!autoIds[id]) {
      out.missing_ids.push(id);
      autoIds[id] = new El("div", { id: id }, true);
      fragmentRoot.appendChild(autoIds[id]);
    }
    return autoIds[id];
  },
  createElement(tag) {
    return new El(tag, {}, false);
  },
  // CR-19: a page script can also make an SVG element.
  createElementNS(ns, tag) {
    return new El(tag, {}, false);
  },
  createTextNode(text) {
    return new TextNode(text, true);
  },
  createDocumentFragment() {
    return new El("#fragment", {}, false);
  },
  querySelectorAll(sel) {
    return descendants(root).filter((e) => matchesSelector(e, sel));
  },
  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  },
  getElementsByTagName(tag) {
    return root.getElementsByTagName(tag);
  },
  getElementsByClassName(name) {
    return root.getElementsByClassName(name);
  },
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  },
  removeEventListener() {},
};
root.parentNode = null;

// The visible text ------------------------------------------------------------

function isHiddenEl(e) {
  return e.hidden || e.classList.contains("hidden") || e.style.display === "none" || e.tagName === "TEMPLATE";
}

function attached(e) {
  let n = e;
  while (n) {
    if (n === root) return true;
    n = n.parentNode;
  }
  return false;
}

function visible(e) {
  if (!e || !attached(e)) return false;
  let n = e;
  while (n && n !== root) {
    if (n.nodeType === 1 && isHiddenEl(n)) return false;
    n = n.parentNode;
  }
  return true;
}

function visibleText(scope, onlyDynamic) {
  const parts = [];
  (function walk(el) {
    for (const c of el.childNodes) {
      if (c.nodeType === 3) {
        if (!onlyDynamic || c.dyn) parts.push(c.data);
      } else if (!isHiddenEl(c) && c.tagName !== "OPTION" && c.tagName !== "SCRIPT" && c.tagName !== "DATALIST") {
        walk(c);
      }
    }
  })(scope);
  return norm(parts.join(" "));
}

// Finders for the controls of CR-14 --------------------------------------------

function settingsScope() {
  return descendants(root).find((e) => e.id === "settings") || root;
}

function labelsOf(input) {
  const found = [];
  if (input.id) {
    descendants(root).forEach((e) => {
      if (e.tagName === "LABEL" && e.htmlFor === input.id) found.push(e);
    });
  }
  const wrap = input.parentNode && input.closest && input.closest("label");
  if (wrap && found.indexOf(wrap) < 0) found.push(wrap);
  return found;
}

function labelText(input) {
  const labels = labelsOf(input).map((l) => norm(l.textContent)).filter(Boolean);
  if (labels.length) return labels.join(" ");
  if (input.ariaLabel) return norm(input.ariaLabel);
  const next = input.nextSibling;
  return next ? norm(next.textContent) : "";
}

const PROVIDER_LABELS = ["Ollama (local)", "Custom endpoint"];

function providerControl() {
  const scope = settingsScope();
  const all = descendants(scope);
  for (const el of all) {
    if (el.tagName !== "SELECT") continue;
    const opts = el.options;
    const texts = opts.map((o) => norm(o.textContent || o.label));
    if (!texts.some((t) => PROVIDER_LABELS.indexOf(t) >= 0)) continue;
    const chosen = opts.find((o) => o._selected) || opts[0] || null;
    return {
      kind: "select",
      entries: texts,
      selected: chosen ? norm(chosen.textContent || chosen.label) : null,
      choose(label) {
        const opt = opts.find((o) => norm(o.textContent || o.label) === label);
        if (!opt) return false;
        opts.forEach((o) => (o._selected = o === opt));
        fire(el, "input");
        fire(el, "change");
        return true;
      },
    };
  }
  const radios = all.filter((e) => e.tagName === "INPUT" && e.type === "radio");
  const hit = radios.find((r) => PROVIDER_LABELS.indexOf(labelText(r)) >= 0);
  if (hit) {
    const group = radios.filter((r) => (hit.name ? r.name === hit.name : r.parentNode === hit.parentNode));
    const checked = group.find((r) => r.checked);
    return {
      kind: "radio",
      entries: group.map((r) => labelText(r)),
      selected: checked ? labelText(checked) : null,
      choose(label) {
        const r = group.find((x) => labelText(x) === label);
        if (!r) return false;
        r.checked = true;
        fire(r, "click");
        fire(r, "input");
        fire(r, "change");
        return true;
      },
    };
  }
  const buttons = all.filter((e) => e.tagName === "BUTTON" && PROVIDER_LABELS.indexOf(norm(e.textContent)) >= 0);
  if (buttons.length) {
    const group = buttons[0].parentNode.children.filter((e) => e.tagName === "BUTTON");
    const pressed = group.find((b) => b.getAttribute("aria-pressed") === "true" || b.classList.contains("selected") || b.classList.contains("active"));
    return {
      kind: "buttons",
      entries: group.map((b) => norm(b.textContent)),
      selected: pressed ? norm(pressed.textContent) : null,
      choose(label) {
        const b = group.find((x) => norm(x.textContent) === label);
        if (!b) return false;
        fire(b, "click");
        return true;
      },
    };
  }
  return null;
}

function findButton(text, withinId) {
  const scope = withinId ? descendants(root).find((e) => e.id === withinId) || root : root;
  const want = norm(text).toLowerCase();
  const list = descendants(scope).filter(
    (e) => (e.tagName === "BUTTON" || (e.tagName === "INPUT" && (e.type === "button" || e.type === "submit"))) &&
      norm(e.tagName === "INPUT" ? e.value : e.textContent).toLowerCase() === want
  );
  return list.find((e) => visible(e)) || list[0] || null;
}

const TENANT_LABEL = "tenant (id or domain)";

function tenantField() {
  const inputs = descendants(root).filter((e) => e.tagName === "INPUT" && e.type !== "checkbox" && e.type !== "radio" && e.type !== "password");
  return (
    inputs.find((i) => labelText(i).toLowerCase().indexOf(TENANT_LABEL) >= 0) ||
    inputs.find((i) => norm(i.ariaLabel).toLowerCase().indexOf("tenant") >= 0) ||
    null
  );
}

function locked(el) {
  return !!(el.readOnly || el.disabled || el.hasAttribute("readonly"));
}

function fieldState(el) {
  if (!el) return null;
  return {
    tag: el.tagName,
    type: el.type,
    value: el.value,
    locked: locked(el),
    readonly: !!(el.readOnly || el.hasAttribute("readonly")),
    disabled: !!el.disabled,
    visible: visible(el),
    placeholder: el.placeholder || "",
    value_sets: el.valueSets.slice(),
  };
}

// The names of the loaded models: each text or value of an element in the
// page (an option, a list item, a button, a cell).
function textItems() {
  const items = [];
  for (const e of descendants(root)) {
    const own = e.childNodes.filter((c) => c.nodeType === 3).map((c) => c.data).join("");
    if (own) items.push(own);
    if (e._value !== undefined && e._value !== "") items.push(e._value);
    if (e.label && e.tagName === "OPTION") items.push(e.label);
  }
  return items;
}

// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Finders for the controls of CR-15 and CR-16
// ---------------------------------------------------------------------------

// The step names of W1, in order. The third step can say "(optional)".
const STEP_NAMES = ["Sign in", "Subscriptions", "AI model", "Scan", "Insight", "Report"];

function textOf(e) {
  return norm(e.textContent);
}

function hasAllInOrder(text) {
  let pos = 0;
  for (const name of STEP_NAMES) {
    const i = text.indexOf(name, pos);
    if (i < 0) return false;
    pos = i + name.length;
  }
  return true;
}

// The step bar: the element with the shortest text that has the six step
// names in order. The header and the step content are not a match, because
// they do not have the six names in order or they have a longer text.
function stepBar() {
  let best = null;
  for (const e of descendants(root)) {
    if (e.tagName === "SCRIPT" || e.tagName === "STYLE" || e.tagName === "HEAD") continue;
    const t = textOf(e);
    if (!hasAllInOrder(t)) continue;
    if (!best || t.length < textOf(best).length) best = e;
  }
  if (best && best.tagName === "HTML") return null;
  if (best && (best.tagName === "BODY" || best.tagName === "MAIN")) return null;
  return best;
}

function namesIn(text) {
  return STEP_NAMES.filter((n) => text.indexOf(n) >= 0);
}

// The item of one step: the outermost element in the bar that has the name
// of this step and no other step name.
function stepItem(bar, name) {
  const candidates = descendants(bar).filter((e) => {
    const names = namesIn(textOf(e));
    return names.length === 1 && names[0] === name;
  });
  return candidates.find((e) => {
    const p = e.parentNode;
    if (!p || p === bar) return true;
    const names = namesIn(textOf(p));
    return !(names.length === 1 && names[0] === name);
  }) || null;
}

function marksText(item) {
  const parts = [];
  for (const e of [item].concat(descendants(item))) {
    parts.push(String(e.className || ""));
    Object.keys(e.attrs).forEach((k) => {
      if (k === "class" || k === "id") return;
      parts.push(k + "=" + e.attrs[k]);
    });
    Object.keys(e.dataset).forEach((k) => parts.push("data-" + k + "=" + e.dataset[k]));
    if (e.ariaLabel) parts.push("aria-label=" + e.ariaLabel);
    if (e.title) parts.push("title=" + e.title);
  }
  return parts.join(" ");
}

function isCurrent(item) {
  for (const e of [item].concat(descendants(item))) {
    const ac = e.getAttribute("aria-current");
    if (ac !== null && ac !== "false") return true;
    const classes = String(e.className || "").split(/\s+/);
    if (classes.some((c) => /(^|[-_])(current|active)($|[-_])/i.test(c))) return true;
  }
  return false;
}

function isDone(item) {
  const marks = marksText(item);
  if (/(^|[\s\-_=])(done|complete|completed|finished)($|[\s\-_])/i.test(marks)) return true;
  return /(\bdone\b|\bcompleted?\b|✓|✔)/i.test(visibleText(item, false));
}

function isNotNeeded(item) {
  const text = visibleText(item, false) + " " + marksText(item);
  return /not[\s\-_]?needed|skipped/i.test(text);
}

function stepState() {
  const bar = stepBar();
  if (!bar) return { found: false, visible: false, items: [], current: [], buttons: [] };
  const items = STEP_NAMES.map((name) => {
    const item = stepItem(bar, name);
    if (!item) return { name: name, found: false };
    return {
      name: name,
      found: true,
      text: visibleText(item, false),
      current: isCurrent(item),
      done: isDone(item),
      not_needed: isNotNeeded(item),
    };
  });
  const controls = descendants(bar).filter((e) => e.tagName === "BUTTON" || e.tagName === "A" || (e.tagName === "INPUT" && e.type !== "hidden"));
  return {
    found: true,
    visible: visible(bar),
    items: items,
    current: items.filter((i) => i.current).map((i) => i.name),
    buttons: controls.map((e) => ({ text: textOf(e), disabled: !!e.disabled || e.getAttribute("aria-disabled") === "true" })),
  };
}

function buttonText(e) {
  return norm(e.tagName === "INPUT" ? e.value : e.textContent);
}

function allButtons() {
  return descendants(root).filter(
    (e) => e.tagName === "BUTTON" || (e.tagName === "INPUT" && (e.type === "button" || e.type === "submit"))
  );
}

// A button whose text matches a regular expression (no case). A visible
// button comes first.
function matchButton(pattern) {
  const re = new RegExp(pattern, "i");
  const list = allButtons().filter((e) => re.test(buttonText(e)));
  return list.find((e) => visible(e)) || list[0] || null;
}

function principalRows() {
  const bodyEl = byId("principal-body");
  if (!bodyEl) return [];
  return bodyEl.children.filter((e) => e.tagName === "TR" || e.getAttribute("role") === "row" || true);
}

function rowBox(row) {
  return descendants(row).find((e) => e.tagName === "INPUT" && e.type === "checkbox") || null;
}

function rowState(row) {
  const box = rowBox(row);
  return { text: visibleText(row, false), box: !!box, checked: box ? !!box.checked : null, box_disabled: box ? !!box.disabled : null };
}

const WATCH_IDS = ["start", "subs", "settings", "progress", "results", "detail", "confirm", "ai-section", "scan", "sub-list", "export", "sign-in", "sign-out", "explain", "open-settings", "check-all"];

// ---------------------------------------------------------------------------
// The fake API: tests/gui/fake_api.js with the query flags of the config
// ---------------------------------------------------------------------------

const timers = { intervals: 0 };
const win = {
  listeners: {},
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  },
  removeEventListener(type, fn) {
    this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn);
  },
  dispatchEvent(event) {
    for (const fn of (this.listeners[event.type] || []).slice()) fn.call(this, event);
    return true;
  },
  location: { search: config.query || "", href: "http://127.0.0.1/index.html" + (config.query || ""), hash: "" },
  navigator: { userAgent: "judge-node" },
  getComputedStyle: () => ({ display: "block" }),
  matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
  requestAnimationFrame: (cb) => setTimeout(cb, 0),
  setTimeout: setTimeout,
  clearTimeout: clearTimeout,
  setInterval: function (fn, ms) {
    timers.intervals += 1;
    return setInterval(fn, ms);
  },
  clearInterval: clearInterval,
  document: doc,
  console: { log() {}, info() {}, warn() {}, error() {}, debug() {} },
};
win.window = win;
win.self = win;

function Option(text, value, defaultSelected, selected) {
  const o = new El("option", {}, false);
  if (text !== undefined) o.textContent = text;
  if (value !== undefined) o._value = String(value);
  if (defaultSelected || selected) o._selected = true;
  return o;
}

const context = vm.createContext(
  Object.assign({}, win, {
    window: win,
    self: win,
    globalThis: win,
    document: doc,
    Event: FakeEvent,
    CustomEvent: FakeEvent,
    Option: Option,
    HTMLElement: El,
    Element: El,
    Node: El,
    Text: TextNode,
    URL: URL,
    URLSearchParams: URLSearchParams,
    console: win.console,
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    setInterval: win.setInterval,
    clearInterval: clearInterval,
    requestAnimationFrame: win.requestAnimationFrame,
  })
);
// The scripts read the window properties as globals of the context.
win.addEventListener = win.addEventListener.bind(win);

let lastCall = Date.now();
const RECORD_RESULT = new Set(["explain", "explain_plan", "start_scan", "sign_out", "export_pdf", "principal", "sign_in"]);

function clone(v) {
  return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
}

function wrapApi() {
  const pw = context.window.pywebview || win.pywebview;
  if (!pw || !pw.api) throw new Error("judge: fake_api.js did not set window.pywebview.api");
  const real = pw.api;
  const wrapped = {};
  Object.keys(real).forEach((name) => {
    wrapped[name] = function () {
      const args = Array.from(arguments);
      const entry = { name: name, argc: args.length, args: clone(args.map((a) => (a === undefined ? null : a))) };
      out.calls.push(entry);
      lastCall = Date.now();
      const p = real[name].apply(real, args);
      return Promise.resolve(p).then((value) => {
        if (RECORD_RESULT.has(name)) entry.result = clone(value);
        lastCall = Date.now();
        return value;
      });
    };
  });
  pw.api = wrapped;
}

// ---------------------------------------------------------------------------
// The steps
// ---------------------------------------------------------------------------

function byId(id) {
  return descendants(root).find((e) => e.id === id) || null;
}

async function flush() {
  for (let i = 0; i < 60; i += 1) await new Promise((r) => setTimeout(r, 0));
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function userType(el, value) {
  harnessWriting = true;
  el.value = value;
  harnessWriting = false;
  fire(el, "input");
  fire(el, "change");
}

function userCheck(el, value) {
  if (!!el.checked === !!value) return;
  el.checked = !!value;
  fire(el, "click");
  fire(el, "input");
  fire(el, "change");
}

function callCount(name) {
  return out.calls.filter((c) => c.name === name).length;
}

// CR-19: an element with its attributes and its children, as plain data.
function treeOf(node) {
  if (node.nodeType === 3) return { text: node.data };
  const attrs = Object.assign({}, node.attrs);
  if (node.className) attrs.class = String(node.className);
  if (node.title) attrs.title = String(node.title);
  if (node.ariaLabel) attrs["aria-label"] = String(node.ariaLabel);
  if (Object.keys(node.style).length) attrs.style = JSON.stringify(node.style);
  return { tag: node.localName, attrs: attrs, hidden: isHiddenEl(node), children: node.childNodes.map(treeOf) };
}

function idText(id) {
  const el = byId(id);
  return el ? norm(el.textContent) : null;
}

// CR-22: the place of the keyboard focus. "row" is the index of the row of
// #principal-body that has or holds the element, or -1.
function focusState() {
  const el = doc.activeElement;
  if (!el || !attached(el)) return { id: null, row: -1, visible: false, focusable: false };
  return {
    id: el.id || null,
    row: principalRows().findIndex((r) => r.contains(el)),
    visible: visible(el),
    focusable: ["BUTTON", "INPUT", "A", "SELECT", "TEXTAREA"].indexOf(el.tagName) >= 0 || el.tabIndexSet === true || el.attrs.tabindex !== undefined,
  };
}

function watchedText(id) {
  const el = byId(id);
  return el ? { text: norm(el.textContent), visible: visible(el) } : null;
}

function snap() {
  const confirm = byId("confirm");
  const ids = {};
  WATCH_IDS.forEach((id) => {
    const el = byId(id);
    ids[id] = el ? visible(el) : null;
  });
  const settings = byId("settings");
  const ai = byId("ai-section");
  return {
    steps: stepState(),
    visible: ids,
    page_text: visibleText(root, false),
    page_dynamic: visibleText(root, true),
    confirm_visible: confirm ? visible(confirm) : false,
    confirm_text: confirm ? visibleText(confirm, false) : "",
    ai_visible: ai ? visible(ai) : false,
    ai_text: ai ? visibleText(ai, false) : "",
    settings_visible: settings ? visible(settings) : false,
    provider: (() => {
      const pc = providerControl();
      return pc ? { kind: pc.kind, entries: pc.entries } : null;
    })(),
    rows: principalRows().map(rowState),
    detail_rows: byId("detail-body") ? byId("detail-body").children.length : 0,
    buttons: allButtons()
      .filter((e) => visible(e))
      .map((e) => ({ id: e.id, text: buttonText(e), disabled: !!e.disabled })),
    calls: out.calls.length,
    // The CR-16 review (R1, R6): the state of each button with an id, also
    // of a hidden button.
    button_states: (() => {
      const states = {};
      allButtons().forEach((e) => {
        if (e.id) states[e.id] = { text: buttonText(e), visible: visible(e), disabled: !!e.disabled };
      });
      return states;
    })(),
    error_text: byId("error") && visible(byId("error")) ? visibleText(byId("error"), false) : "",
    leave_visible: byId("leave") ? visible(byId("leave")) : false,
    cr22: { count: watchedText("principal-count"), skipped: watchedText("subs-skipped"), focus: focusState() },
    cr19: {
      buttons: {
        explain: byId("explain") ? treeOf(byId("explain")) : null,
        "explain-ticked": byId("explain-ticked") ? treeOf(byId("explain-ticked")) : null,
      },
      texts: { title: idText("progress-title"), run_line: idText("run-line"), confirm_count: idText("confirm-count") },
    },
  };
}

function check(cond) {
  if (cond.calls) {
    for (const name of Object.keys(cond.calls)) if (callCount(name) < cond.calls[name]) return false;
  }
  if (cond.text && !new RegExp(cond.text).test(visibleText(root, false))) return false;
  if (cond.no_text && new RegExp(cond.no_text).test(visibleText(root, false))) return false;
  if (cond.current) {
    const st = stepState();
    if (st.current.indexOf(cond.current) < 0) return false;
  }
  if (cond.visible && !(byId(cond.visible) && visible(byId(cond.visible)))) return false;
  if (cond.button && !matchButton(cond.button)) return false;
  if (cond.enabled) {
    const b = matchButton(cond.enabled);
    if (!b || b.disabled || !visible(b)) return false;
  }
  return true;
}

async function runStep(step) {
  // After a time-out the flow is broken. The next waits do not wait, so a
  // failed test ends soon.
  if (out.timeouts.length && (step.do === "wait_for" || step.do === "settle" || step.do === "wait")) {
    await flush();
    return;
  }
  switch (step.do) {
    case "flush":
      await flush();
      break;
    case "wait":
      await sleep(step.ms || 0);
      await flush();
      break;
    case "click": {
      const el = byId(step.id);
      if (!el) out.missing.push("#" + step.id);
      else fire(el, "click");
      await flush();
      break;
    }
    case "user_click": {
      // A click as a user makes it: a disabled or a hidden control gets no click.
      const el = step.id ? byId(step.id) : matchButton(step.match);
      const label = step.id || step.match;
      // A control that the flow needs is not there: the flow is broken.
      if (!el) {
        out.missing.push(label);
        out.timeouts.push("no control " + label);
      } else if (el.disabled) {
        out.disabled.push(label);
        out.timeouts.push("disabled control " + label);
      } else if (!visible(el)) {
        out.disabled.push(label + " (hidden)");
        out.timeouts.push("hidden control " + label);
      } else fire(el, "click");
      await flush();
      break;
    }
    case "step_click": {
      // A user click on the step bar item of one step (CR-16 review, R3,
      // R7). The control is the item, or the first button or link in it.
      const bar = stepBar();
      const item = bar ? stepItem(bar, step.name) : null;
      let el = null;
      if (item) {
        el = item.tagName === "BUTTON" || item.tagName === "A"
          ? item
          : descendants(item).find((e) => e.tagName === "BUTTON" || e.tagName === "A") || null;
      }
      const label = "step bar " + step.name;
      if (!el) {
        out.missing.push(label);
        out.timeouts.push("no control " + label);
      } else if (el.disabled) {
        out.disabled.push(label);
        out.timeouts.push("disabled control " + label);
      } else if (!visible(el)) {
        out.disabled.push(label + " (hidden)");
        out.timeouts.push("hidden control " + label);
      } else fire(el, "click");
      await flush();
      break;
    }
    case "focus": {
      const el = byId(step.id);
      if (!el) out.missing.push("#" + step.id);
      else el.focus();
      await flush();
      break;
    }
    case "check": {
      const el = byId(step.id);
      if (!el) out.missing.push("#" + step.id);
      else userCheck(el, step.value);
      await flush();
      break;
    }
    case "check_sub": {
      const list = byId("sub-list");
      const boxes = list ? descendants(list).filter((e) => e.tagName === "INPUT" && e.type === "checkbox") : [];
      const el = boxes[step.index];
      if (!el) out.missing.push("subscription box " + step.index);
      else userCheck(el, step.value);
      await flush();
      break;
    }
    case "tick": {
      const row = principalRows()[step.index];
      const box = row ? rowBox(row) : null;
      if (!box) out.missing.push("tick box " + step.index);
      else userCheck(box, step.value);
      await flush();
      break;
    }
    case "open_row": {
      const row = principalRows()[step.index || 0];
      if (!row) out.missing.push("principal row " + (step.index || 0));
      else fire(row, "click");
      await flush();
      break;
    }
    case "type": {
      const el = byId(step.id);
      if (!el) out.missing.push("#" + step.id);
      else userType(el, step.value);
      await flush();
      break;
    }
    case "wait_for": {
      const limit = Date.now() + (step.timeout || 8000);
      let ok = false;
      while (Date.now() < limit) {
        await flush();
        if (check(step)) {
          ok = true;
          break;
        }
        await sleep(15);
      }
      if (!ok) out.timeouts.push(step.label || JSON.stringify(step));
      break;
    }
    case "settle": {
      // Wait until the page makes no API call for step.ms.
      const limit = Date.now() + (step.timeout || 15000);
      const quiet = step.ms || 700;
      await flush();
      while (Date.now() < limit && Date.now() - lastCall < quiet) {
        await sleep(25);
        await flush();
      }
      if (Date.now() - lastCall < quiet) out.timeouts.push(step.label || "settle");
      break;
    }
    case "if_current":
    case "if_not_current": {
      // Run the inner steps only when the current step is (or is not) the
      // named step. The contract does not say where a run ends.
      const now = stepState().current.indexOf(step.step) >= 0;
      if (now === (step.do === "if_current")) {
        for (const inner of step.then || []) await runStep(inner);
      }
      break;
    }
    case "snap":
      out.snaps[step.label] = snap();
      break;
    default:
      throw new Error("judge: unknown step " + JSON.stringify(step));
  }
}

async function main() {
  vm.runInContext(fs.readFileSync(fakePath, "utf8"), context, { filename: fakePath });
  wrapApi();
  vm.runInContext(fs.readFileSync(appPath, "utf8"), context, { filename: appPath });
  (doc.listeners.DOMContentLoaded || []).forEach((fn) => fn(makeEvent("DOMContentLoaded")));
  await flush();
  await sleep(50);
  await flush();
  for (const step of config.steps || []) await runStep(step);
  out.writes = Array.from(writes);
  // End after the write: a pipe can need more than one write for a long line.
  process.stdout.write(JSON.stringify(out) + "\n", () => process.exit(0));
}

main().catch((err) => {
  process.stderr.write("judge harness error: " + (err && err.stack ? err.stack : String(err)) + "\n");
  process.exit(2);
});
