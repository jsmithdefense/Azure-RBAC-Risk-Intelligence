/*
 * cr14_page_harness.js: the Node.js harness of the CR-14 page tests
 * (tests/test_v020_cr14.py). It is a test file. ARRI does not ship it.
 *
 * The harness runs app.js of the package in Node.js with a small fake DOM.
 * It builds the DOM tree from index.html (all elements, the attributes and
 * the text). It gives the page a fake window.pywebview.api. The fake API
 * gives the values of a JSON config file. Then the harness runs the steps
 * of the config, as a user does (click, choose, type), and writes one JSON
 * line: the API calls, the snapshots, the missing controls and the HTML
 * sink calls.
 *
 * The harness finds a new control of CR-14 by its visible text, not by an
 * element id, because the contract gives no id:
 * - the provider list: a select, a radio group or a button group in the
 *   AI model settings (#settings) with the entry "Ollama (local)" or
 *   "Custom endpoint";
 * - a button by its text ("Load models", "Sign out");
 * - the tenant field: the input with the label "Tenant (ID or domain)".
 * It uses the CR-13 element ids that the CR-13 tests already use
 * (open-settings, settings, set-url, set-model, set-key, settings-save,
 * sign-in, start, results, scan, principal-body, explain, confirm).
 *
 * Usage: node cr14_page_harness.js <app.js> <index.html> <config.json>
 */
"use strict";
const fs = require("fs");
const vm = require("vm");

const [appPath, htmlPath, configPath] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, "utf8"));

const out = { calls: [], snaps: {}, missing: [], disabled: [], violations: [], created_tags: [], missing_ids: [] };
let harnessWriting = false;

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
  }
  get textContent() {
    return this.data;
  }
  set textContent(v) {
    this.data = v === null || v === undefined ? "" : String(v);
    this.dyn = true;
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
    this.tabIndex = 0;
    this.indeterminate = false;
    this.fromHtml = !!fromHtml;
    for (const key of Object.keys(attrs || {})) this.setAttribute(key, attrs[key]);
    if (!fromHtml) out.created_tags.push(this.tagName);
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
// The fake API
// ---------------------------------------------------------------------------

const P = "00000000-0000-0000-0000-000000000041";
const SUB = "00000000-0000-0000-0000-000000000031";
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

const state = {
  status: Object.assign({ ok: true, signed_in: false, username: null, signed_in_at: null, demo: true }, config.status || {}),
  settings: config.settings,
  plan: config.plan,
  models: config.models || { ok: true, models: [], provider: "ollama" },
  subscriptions: config.subscriptions || [{ id: SUB, name: "judge-sub-a", state: "Enabled" }],
  job: "idle",
  hasResults: false,
};

function clone(v) {
  return v === undefined ? undefined : JSON.parse(JSON.stringify(v));
}

const handlers = {
  status: () => state.status,
  sign_in: () => {
    state.job = "done";
    state.status = Object.assign({}, state.status, { signed_in: true, username: "judge-user@example.test", signed_in_at: "2026-12-15T10:00:00+00:00" });
    return { ok: true };
  },
  list_subscriptions: () =>
    state.status.signed_in || state.status.demo
      ? { ok: true, subscriptions: state.subscriptions }
      : { ok: false, error: "judge: no sign-in. In this window, click Sign in." },
  start_scan: () => {
    state.job = "done";
    state.hasResults = true;
    return { ok: true };
  },
  progress: () => ({ ok: true, state: state.job, fraction: state.job === "done" ? 1 : 0, message: "" }),
  results: () =>
    state.hasResults
      ? {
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
        }
      : { ok: false, error: "No results. Run a scan first." },
  principal: () =>
    state.hasResults
      ? { ok: true, principal: Object.assign({ assignments: [] }, PRINCIPAL), assignments: [], ai: null }
      : { ok: false, error: "No results. Run a scan first." },
  export_pdf: () => ({ ok: false, error: "cancelled" }),
  model_settings: () => state.settings,
  save_model_settings: (u, m) => {
    state.settings = Object.assign({}, state.settings, { base_url: u, model: m, overridden_by: [] });
    return state.settings;
  },
  save_api_key: () => ({ ok: true, has_key: true }),
  clear_api_key: () => ({ ok: true, has_key: false }),
  explain_plan: () => state.plan,
  explain: () => ({ ok: true }),
  open_source: () => ({ ok: true }),
  list_models: () => state.models,
  sign_out: () => {
    state.status = Object.assign({}, state.status, { signed_in: false, username: null, signed_in_at: null });
    state.hasResults = false;
    state.job = "idle";
    return { ok: true, signed_in: false };
  },
};

// A method in config.hold does not answer until a "release" step. While
// sign_out is held, progress() gives the state "signing_out" (K11).
const holds = {};
const api = {};
for (const name of Object.keys(handlers)) {
  api[name] = function () {
    const args = Array.from(arguments);
    out.calls.push({ name: name, argc: args.length, args: clone(args.map((a) => (a === undefined ? null : a))) });
    if ((config.hold || []).indexOf(name) >= 0 && !holds[name]) {
      if (name === "sign_out") state.job = "signing_out";
      return new Promise((resolve) => {
        holds[name] = () => {
          if (name === "sign_out") state.job = "idle";
          resolve(clone(handlers[name].apply(null, args)));
        };
      });
    }
    return Promise.resolve(clone(handlers[name].apply(null, args)));
  };
}

const timers = { intervals: 0 };
const win = {
  pywebview: { api: api },
  listeners: {},
  addEventListener(type, fn) {
    (this.listeners[type] = this.listeners[type] || []).push(fn);
  },
  removeEventListener() {},
  dispatchEvent() {
    return true;
  },
  location: { search: "", href: "http://127.0.0.1/index.html", hash: "" },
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
  console: console,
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
    console: console,
    setTimeout: setTimeout,
    clearTimeout: clearTimeout,
    setInterval: win.setInterval,
    clearInterval: clearInterval,
    requestAnimationFrame: win.requestAnimationFrame,
  })
);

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

function snap() {
  const settings = settingsScope();
  const pc = providerControl();
  const signOut = findButton("Sign out");
  const tenant = tenantField();
  const confirm = byId("confirm");
  return {
    provider: pc ? { kind: pc.kind, entries: pc.entries, selected: pc.selected } : null,
    url: fieldState(byId("set-url")),
    model: fieldState(byId("set-model")),
    key: fieldState(byId("set-key")),
    settings_visible: visible(settings),
    settings_text: visibleText(settings, false),
    settings_dynamic: visibleText(settings, true),
    page_text: visibleText(root, false),
    page_dynamic: visibleText(root, true),
    confirm_visible: confirm ? visible(confirm) : false,
    confirm_text: confirm ? visibleText(confirm, false) : "",
    sign_out: signOut ? { visible: visible(signOut), disabled: !!signOut.disabled } : null,
    tenant: tenant ? fieldState(tenant) : null,
    results_visible: byId("results") ? visible(byId("results")) : null,
    start_visible: byId("start") ? visible(byId("start")) : null,
    subs_visible: byId("subs") ? visible(byId("subs")) : null,
    detail_visible: byId("detail") ? visible(byId("detail")) : null,
    sign_in_text: byId("sign-in") ? norm(byId("sign-in").textContent) : null,
    text_items: textItems(),
    intervals: timers.intervals,
    buttons: descendants(root)
      .filter((e) => e.tagName === "BUTTON" && visible(e))
      .map((e) => ({ id: e.id, text: norm(e.textContent), disabled: !!e.disabled })),
  };
}

async function runStep(step) {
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
      const el = byId(step.id) || findButton(step.id);
      if (!el) out.missing.push(step.id);
      else if (el.disabled) out.disabled.push(step.id);
      else if (!visible(el)) out.disabled.push(step.id + " (hidden)");
      else fire(el, "click");
      await flush();
      break;
    }
    case "release": {
      const done = holds[step.name];
      if (done) done();
      await flush();
      break;
    }
    case "click_text": {
      const b = findButton(step.text, step.within);
      if (!b) out.missing.push(step.text);
      else if (b.disabled) out.disabled.push(step.text);
      else fire(b, "click");
      await flush();
      break;
    }
    case "choose_provider": {
      const pc = providerControl();
      if (!pc) out.missing.push("provider list");
      else if (!pc.choose(step.label)) out.missing.push("provider entry " + step.label);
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
    case "type_tenant": {
      const t = tenantField();
      if (!t) out.missing.push("tenant field");
      else userType(t, step.value);
      await flush();
      break;
    }
    case "open_first_principal": {
      const bodyEl = byId("principal-body");
      const row = bodyEl && bodyEl.children[0];
      if (!row) out.missing.push("principal row");
      else fire(row, "click");
      await flush();
      break;
    }
    case "set_state":
      state[step.key] = step.value;
      break;
    case "snap":
      out.snaps[step.label] = snap();
      break;
    default:
      throw new Error("judge: unknown step " + JSON.stringify(step));
  }
}

async function main() {
  vm.runInContext(fs.readFileSync(appPath, "utf8"), context, { filename: appPath });
  (win.listeners.pywebviewready || []).forEach((fn) => fn(makeEvent("pywebviewready")));
  (doc.listeners.DOMContentLoaded || []).forEach((fn) => fn(makeEvent("DOMContentLoaded")));
  await flush();
  for (const step of config.steps || []) await runStep(step);
  process.stdout.write(JSON.stringify(out) + "\n");
}

main().catch((err) => {
  process.stderr.write("judge harness error: " + (err && err.stack ? err.stack : String(err)) + "\n");
  process.exit(2);
});
