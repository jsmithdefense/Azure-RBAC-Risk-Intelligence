/*
 * app.js: the script of the ARRI page.
 *
 * Rules for this file:
 * - The page calls only the methods of window.pywebview.api (GuiApi in
 *   arri/gui/api.py). It polls progress() while a job runs. It does not use
 *   the state object of pywebview for data.
 * - All data from the API (names, roles, scopes, errors) goes into the page
 *   with textContent. Never as HTML.
 * - The page makes no link and no navigation. A Microsoft Learn source
 *   shows as a "Microsoft Learn" button. The button calls open_source(),
 *   and Python opens the page in the system browser.
 * - The API key goes only to save_api_key(). The page does not keep it in a
 *   variable and clears the field after the call. No value from the API
 *   holds the key.
 * - The confirm step of Explain is a part of the page (no browser dialog).
 * - The provider list and the Ollama URL come from model_settings(). The
 *   page has no copy of a preset URL (CR-14 K1b).
 * - The page calls list_models() only when the user clicks Load models
 *   (CR-14 K2f). The model field stays free text.
 * - The page never fills the tenant field (CR-14 K5d).
 */
(function () {
  "use strict";

  var POLL_MS = 300;
  var SEVERITIES = ["critical", "high", "medium", "low"];

  var api = null;
  var started = false;
  var polling = false;
  // True while sign_out() runs (CR-14 K11). The job buttons stay disabled.
  var signingOut = false;
  var demo = false;
  var signedIn = false;
  var jobKind = null;
  var subNames = {};
  var selectedRow = null;
  // The principal that the detail panel shows.
  var detailId = null;
  // The principal of the confirm step that waits for Send or Cancel.
  var pendingExplainId = null;
  // The endpoint URL, the model name and the provider that the settings
  // screen loaded. The page saves the URL and the model only when a field is
  // different (lead ruling E16).
  var loadedSettings = null;
  // The provider list of the last model_settings() value (CR-14 K1c).
  var providers = [];

  function $(id) {
    return document.getElementById(id);
  }

  function show(id, visible) {
    $(id).hidden = !visible;
  }

  function clear(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function textEl(tag, text, className) {
    var el = document.createElement(tag);
    el.textContent = text === null || text === undefined ? "" : String(text);
    if (className) {
      el.className = className;
    }
    return el;
  }

  function cell(row, text, className) {
    var td = textEl("td", text, className);
    row.appendChild(td);
    return td;
  }

  // Make the severity label: the text and a color class. Only the four
  // known values get a color class.
  function severityLabel(severity) {
    var text = severity === null || severity === undefined ? "" : String(severity);
    var key = text.toLowerCase();
    var cls = SEVERITIES.indexOf(key) >= 0 ? "sev sev-" + key : "sev sev-unknown";
    return textEl("span", text || "Unknown", cls);
  }

  function formatNumber(value) {
    if (typeof value !== "number" || !isFinite(value)) {
      return "";
    }
    return Math.round(value * 100) / 100 + "";
  }

  function formatTime(value) {
    if (!value) {
      return "";
    }
    var date = new Date(value);
    return isNaN(date.getTime()) ? String(value) : date.toLocaleString();
  }

  function showError(message) {
    $("error-text").textContent = message ? String(message) : "Unknown error.";
    show("error", true);
  }

  function hideError() {
    show("error", false);
    $("error-text").textContent = "";
  }

  // Call one API method. A rejected call becomes an error value.
  function call(promise) {
    return Promise.resolve(promise).then(
      function (value) {
        if (value && typeof value === "object") {
          return value;
        }
        return { ok: false, error: "The API gave no usable value." };
      },
      function (err) {
        return { ok: false, error: "The API call failed: " + (err && err.message ? err.message : String(err)) };
      }
    );
  }

  function setBusy(busy) {
    busy = busy || signingOut;
    $("sign-in").disabled = busy || demo;
    $("tenant").disabled = busy || demo;
    $("sign-out").disabled = busy;
    $("scan").disabled = busy;
    $("refresh-subs").disabled = busy;
    $("export").disabled = busy;
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].disabled = busy;
    }
    $("check-all").disabled = busy;
    $("explain").disabled = busy;
    $("confirm-send").disabled = busy;
  }

  // -------------------------------------------------------------------
  // Screen 1: the sign-in status
  // -------------------------------------------------------------------

  function refreshStatus() {
    return call(api.status()).then(function (st) {
      if (!st.ok) {
        showError(st.error);
        $("who").textContent = "Sign-in status unknown";
        show("sign-out-box", false);
        show("start", true);
        return st;
      }
      demo = st.demo === true;
      signedIn = st.signed_in === true;
      show("demo-banner", demo);
      if (demo) {
        $("who").textContent = "Demo mode";
        show("start", false);
      } else if (signedIn) {
        var when = formatTime(st.signed_in_at);
        $("who").textContent = "Signed in as " + (st.username || "unknown user") + (when ? " since " + when : "");
        $("start-text").textContent = "Signed in as " + (st.username || "unknown user") + ".";
        $("sign-in").textContent = "Sign in again";
        show("start", true);
      } else {
        $("who").textContent = "Not signed in";
        $("start-text").textContent = "ARRI reads the role assignments with your Azure sign-in. Click Sign in to start.";
        $("sign-in").textContent = "Sign in";
        show("start", true);
      }
      // Sign out shows only for a real sign-in (CR-14 K4e).
      show("sign-out-box", signedIn && !demo);
      $("sign-in").disabled = demo;
      $("tenant").disabled = demo;
      return st;
    });
  }

  function onSignIn() {
    hideError();
    // The tenant field is optional (CR-14 K5d). An empty field gives no tenant.
    var tenant = $("tenant").value.trim();
    call(tenant ? api.sign_in(tenant) : api.sign_in()).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      startPolling("signin");
    });
  }

  // Sign out (CR-14 K4). The API clears the results. The page then shows the
  // start screen of a user who is not signed in.
  function onSignOut() {
    if (signingOut) {
      return;
    }
    hideError();
    // Disable the job buttons and Sign out until the call returns (K11).
    signingOut = true;
    setBusy(true);
    call(api.sign_out()).then(function (res) {
      signingOut = false;
      setBusy(polling);
      updateSubCount();
      if (res.ok) {
        clearScanScreens();
        refreshStatus();
        return;
      }
      showError(res.error);
      // A failed logout also clears the results. A busy job does not.
      call(api.results()).then(function (r) {
        if (!r.ok) {
          clearScanScreens();
        }
        refreshStatus();
      });
    });
  }

  // Remove the subscriptions, the results and the detail from the page.
  function clearScanScreens() {
    closeDetail();
    clear($("sub-list"));
    clear($("ranking-body"));
    clear($("principal-body"));
    subNames = {};
    show("sub-empty", false);
    show("subs", false);
    show("export-status", false);
    show("results", false);
  }

  // -------------------------------------------------------------------
  // Screen 2: the subscriptions
  // -------------------------------------------------------------------

  function updateSubCount() {
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    var checked = 0;
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) {
        checked += 1;
      }
    }
    $("sub-count").textContent = checked + " of " + boxes.length + " selected";
    $("check-all").checked = boxes.length > 0 && checked === boxes.length;
    $("check-all").indeterminate = checked > 0 && checked < boxes.length;
    $("scan").disabled = polling || signingOut || checked === 0;
  }

  function loadSubscriptions() {
    return call(api.list_subscriptions()).then(function (res) {
      var list = $("sub-list");
      clear(list);
      if (!res.ok) {
        show("subs", false);
        showError(res.error);
        return;
      }
      var subs = Array.isArray(res.subscriptions) ? res.subscriptions : [];
      subNames = {};
      subs.forEach(function (sub) {
        subNames[sub.id] = sub.name;
        var li = document.createElement("li");
        var label = document.createElement("label");
        var box = document.createElement("input");
        box.type = "checkbox";
        box.checked = true;
        box.value = sub.id;
        box.addEventListener("change", updateSubCount);
        label.appendChild(box);
        label.appendChild(textEl("span", sub.name, "sub-name"));
        label.appendChild(textEl("span", sub.id, "sub-id"));
        if (sub.state && sub.state !== "Enabled") {
          label.appendChild(textEl("span", sub.state, "sub-state"));
        }
        li.appendChild(label);
        list.appendChild(li);
      });
      show("sub-empty", subs.length === 0);
      show("subs", true);
      updateSubCount();
    });
  }

  function onCheckAll() {
    var all = $("check-all").checked;
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].checked = all;
    }
    updateSubCount();
  }

  function onScan() {
    hideError();
    var ids = [];
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) {
        ids.push(boxes[i].value);
      }
    }
    if (ids.length === 0) {
      showError("Select at least one subscription.");
      return;
    }
    call(api.start_scan(ids)).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      show("results", false);
      startPolling("scan");
    });
  }

  // -------------------------------------------------------------------
  // Screen 3: the progress
  // -------------------------------------------------------------------

  function startPolling(kind) {
    jobKind = kind;
    polling = true;
    setBusy(true);
    $("progress-title").textContent = kind === "signin" ? "Sign-in" : kind === "explain" ? "Explain" : "Scan";
    $("progress-bar").value = 0;
    $("progress-message").textContent = "";
    show("progress", true);
    poll();
  }

  function poll() {
    call(api.progress()).then(function (p) {
      if (!p.ok) {
        stopPolling();
        showError(p.error);
        return;
      }
      var fraction = typeof p.fraction === "number" && isFinite(p.fraction) ? p.fraction : 0;
      $("progress-bar").value = Math.min(Math.max(fraction, 0), 1);
      $("progress-message").textContent = p.message || "";
      if (p.state === "signing_in" || p.state === "scanning" || p.state === "explaining") {
        setTimeout(poll, POLL_MS);
        return;
      }
      var kind = jobKind;
      stopPolling();
      if (p.state === "error") {
        showError(p.error || "The job did not complete.");
        if (kind === "signin") {
          refreshStatus();
        }
        return;
      }
      if (p.state === "done") {
        if (kind === "signin") {
          // ARRI does not keep the typed tenant for the next sign-in (K5e).
          $("tenant").value = "";
          refreshStatus().then(function (st) {
            if (st.ok && (st.signed_in || st.demo)) {
              loadSubscriptions();
            }
          });
        } else if (kind === "explain") {
          afterExplain();
        } else {
          loadResults();
        }
      }
    });
  }

  function stopPolling() {
    polling = false;
    jobKind = null;
    show("progress", false);
    setBusy(false);
    updateSubCount();
  }

  // -------------------------------------------------------------------
  // Screen 4: the results
  // -------------------------------------------------------------------

  function loadResults() {
    return call(api.results()).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      var s = res.summary || {};
      $("sum-subs").textContent = formatNumber(s.subscriptions_analyzed);
      $("sum-assignments").textContent = formatNumber(s.total_assignments);
      $("sum-roles").textContent = formatNumber(s.unique_roles_assigned);
      $("sum-principals").textContent = formatNumber(s.principals_found);
      $("scoring-basis").textContent = res.scoring_basis || "";

      var ranking = $("ranking-body");
      clear(ranking);
      (res.subscription_risk_ranking || []).forEach(function (sub, i) {
        subNames[sub.id] = sub.name;
        var row = document.createElement("tr");
        cell(row, i + 1, "num");
        var nameCell = cell(row, sub.name);
        nameCell.title = sub.id;
        cell(row, formatNumber(sub.total_score), "num");
        cell(row, formatNumber(sub.assignment_count), "num");
        cell(row, formatNumber(sub.principal_count), "num");
        ranking.appendChild(row);
      });

      var body = $("principal-body");
      clear(body);
      selectedRow = null;
      (res.principals || []).forEach(function (p) {
        var row = document.createElement("tr");
        row.className = "clickable";
        row.tabIndex = 0;
        var nameCell = document.createElement("td");
        nameCell.appendChild(textEl("span", p.display_name, "principal-name"));
        if (p.principal_type === "Group" && typeof p.group_member_count === "number" && p.group_member_count > 0) {
          nameCell.appendChild(textEl("span", " (" + p.group_member_count + " members)", "muted"));
        }
        if (p.explained === true) {
          nameCell.appendChild(textEl("span", "AI", "ai-badge"));
        }
        row.dataset.principalId = p.principal_id;
        row.appendChild(nameCell);
        cell(row, p.principal_type);
        var sevCell = document.createElement("td");
        sevCell.appendChild(severityLabel(p.severity));
        row.appendChild(sevCell);
        cell(row, formatNumber(p.cumulative_score), "num");
        cell(row, formatNumber(p.assignment_count), "num");
        cell(row, p.riskiest_role);
        var open = function () {
          openPrincipal(p.principal_id, row);
        };
        row.addEventListener("click", open);
        row.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            open();
          }
        });
        body.appendChild(row);
      });

      show("export-status", false);
      show("detail", false);
      show("results", true);
    });
  }

  // -------------------------------------------------------------------
  // Screen 5: the detail of one principal
  // -------------------------------------------------------------------

  function openPrincipal(principalId, row, scroll) {
    hideError();
    call(api.principal(principalId)).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      if (selectedRow) {
        selectedRow.classList.remove("selected");
      }
      selectedRow = row || null;
      if (selectedRow) {
        selectedRow.classList.add("selected");
      }

      var p = res.principal || {};
      $("detail-name").textContent = p.display_name || "";
      var meta = [p.principal_type, (p.severity || "") + ", score " + formatNumber(p.cumulative_score)];
      if (p.principal_type === "Group" && typeof p.group_member_count === "number") {
        meta.push(p.group_member_count + " members");
      }
      meta.push("ID " + (p.principal_id || ""));
      $("detail-meta").textContent = meta.join(" | ");

      var body = $("detail-body");
      clear(body);
      (res.assignments || []).forEach(function (a) {
        var tr = document.createElement("tr");
        var sevCell = document.createElement("td");
        sevCell.appendChild(severityLabel(a.severity));
        tr.appendChild(sevCell);
        cell(tr, formatNumber(a.score), "num");
        cell(tr, a.role_name);
        cell(tr, a.classification, "mono");
        cell(tr, a.triggering_action || "N/A", "mono");
        var scopeCell = document.createElement("td");
        scopeCell.appendChild(textEl("span", a.scope_display_name));
        if (a.scope_type && a.scope_type !== a.scope_display_name) {
          scopeCell.appendChild(textEl("span", a.scope_type, "muted block small"));
        }
        scopeCell.title = a.scope || "";
        tr.appendChild(scopeCell);
        var subCell = document.createElement("td");
        subCell.appendChild(textEl("span", subNames[a.subscription_id] || a.subscription_id));
        subCell.title = a.subscription_id || "";
        tr.appendChild(subCell);
        tr.appendChild(sourceCell(a));
        body.appendChild(tr);
      });
      detailId = p.principal_id || principalId;
      renderAi(res.ai);
      hideConfirm();
      show("detail", true);
      if (scroll !== false) {
        $("detail").scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  }

  // Tell if a source is a Microsoft Learn page. open_source() in Python
  // does the real check; this check only selects the control to show.
  function isLearnUrl(value) {
    if (typeof value !== "string") {
      return false;
    }
    try {
      var parsed = new URL(value);
      return parsed.protocol === "https:" && parsed.hostname === "learn.microsoft.com";
    } catch (err) {
      return false;
    }
  }

  // The Microsoft Learn source of one assignment. It is a short button, not
  // a link: a link would leave the page. Python opens the page in the system
  // browser. The full URL shows on hover.
  function sourceCell(a) {
    var td = document.createElement("td");
    var url = isLearnUrl(a.source) ? a.source : isLearnUrl(a.classification_source) ? a.classification_source : null;
    if (!url) {
      td.appendChild(textEl("span", a.source ? String(a.source) : "No Microsoft source", "muted small"));
      return td;
    }
    var button = textEl("button", "Microsoft Learn", "link-button source-link");
    button.type = "button";
    button.title = url;
    button.addEventListener("click", function (event) {
      event.stopPropagation();
      hideError();
      call(api.open_source(url)).then(function (res) {
        if (!res.ok) {
          showError(res.error);
        }
      });
    });
    td.appendChild(button);
    return td;
  }

  // -------------------------------------------------------------------
  // Explain: the AI result of one principal
  // -------------------------------------------------------------------

  // The headings of the insight text (engine._render_insight_text) and the
  // headings that the page shows for them (CR-15 I5).
  var AI_HEADINGS = {
    "Capability Summary:": "cap",
    "If Compromised:": "comp"
  };
  // An other heading of the report text: words and a colon, with no "- ".
  var OTHER_HEADING = /^[A-Z][A-Za-z ]*:$/;

  // Divide the insight text into its two parts. A line before the first
  // heading goes to the capability part. The page shows no other part: the
  // GUI gives the insight only.
  function splitInsight(text) {
    var parts = { cap: [], comp: [], other: [] };
    var section = "cap";
    String(text || "").split(/\r?\n/).forEach(function (line) {
      var stripped = line.trim();
      if (Object.prototype.hasOwnProperty.call(AI_HEADINGS, stripped)) {
        section = AI_HEADINGS[stripped];
        return;
      }
      if (OTHER_HEADING.test(stripped)) {
        section = "other";
        return;
      }
      if (!stripped) {
        return;
      }
      parts[section].push(stripped.replace(/^- /, ""));
    });
    return parts;
  }

  function insightPart(box, title, lines) {
    box.appendChild(textEl("h4", title, "ai-heading"));
    var list = document.createElement("ul");
    list.className = "ai-lines";
    lines.forEach(function (line) {
      list.appendChild(textEl("li", line));
    });
    box.appendChild(list);
  }

  function renderAi(ai) {
    var box = $("ai-summary");
    clear(box);
    if (!ai || typeof ai !== "object") {
      $("ai-label").textContent = "";
      show("ai-section", false);
      $("explain").textContent = "Explain";
      return;
    }
    $("ai-label").textContent = "AI output from " + (ai.model || "an unknown model") + ". Check it before you act.";
    var parts = splitInsight(ai.summary);
    insightPart(box, "Capability summary", parts.cap.length ? parts.cap : ["The model gave no capability summary."]);
    insightPart(box, "If compromised", parts.comp.length ? parts.comp : ["The model gave no if-compromised analysis."]);
    $("explain").textContent = "Explain again";
    show("ai-section", true);
  }

  function onExplain() {
    hideError();
    var principalId = detailId;
    if (!principalId) {
      return;
    }
    call(api.explain_plan(principalId)).then(function (plan) {
      if (!plan.ok) {
        showError(plan.error);
        return;
      }
      if (plan.needs_confirm === true) {
        openConfirm(principalId, plan);
        return;
      }
      startExplain(principalId, false);
    });
  }

  function openConfirm(principalId, plan) {
    pendingExplainId = principalId;
    $("confirm-endpoint").textContent = plan.endpoint || "";
    $("confirm-leaves").textContent = plan.data_leaves_machine
      ? "The data of this principal leaves this machine. ARRI knows only the address; the endpoint can send the data on."
      : "The endpoint is on this machine. ARRI knows only the address; the server can send the data on.";
    // Tell where the API key goes (CR-14 K3f).
    $("confirm-key").textContent =
      plan.sends_key === true
        ? "ARRI sends the API key to " + (plan.key_endpoint || "this endpoint") + "."
        : "ARRI sends no API key to this endpoint.";
    var cost =
      typeof plan.estimated_cost_usd === "number" && isFinite(plan.estimated_cost_usd)
        ? "about $" + plan.estimated_cost_usd.toFixed(4)
        : "no price known";
    $("confirm-size").textContent =
      "Estimated tokens: " + formatNumber(plan.input_tokens) + " in, " + formatNumber(plan.output_tokens) +
      " out. Estimated cost: " + cost + ".";
    show("confirm", true);
    $("confirm").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function hideConfirm() {
    pendingExplainId = null;
    show("confirm", false);
  }

  function onConfirmSend() {
    var principalId = pendingExplainId;
    hideConfirm();
    if (principalId) {
      startExplain(principalId, true);
    }
  }

  function startExplain(principalId, confirmed) {
    call(api.explain(principalId, confirmed === true)).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      startPolling("explain");
    });
  }

  function afterExplain() {
    var principalId = detailId;
    if (!principalId) {
      return;
    }
    if (selectedRow && !selectedRow.querySelector(".ai-badge")) {
      selectedRow.firstChild.appendChild(textEl("span", "AI", "ai-badge"));
    }
    openPrincipal(principalId, selectedRow, false);
  }

  // -------------------------------------------------------------------
  // The AI model settings
  // -------------------------------------------------------------------

  var KEY_TEXT = {
    store: "A key is saved",
    environment: "Key from the environment",
    none: "No key"
  };
  var NOT_SET = "Not set";

  var OVERRIDE_TEXT = {
    LLM_BASE_URL: "LLM_BASE_URL in the environment replaces the saved endpoint URL.",
    LLM_MODEL: "LLM_MODEL in the environment replaces the saved model name.",
    LLM_API_KEY: "LLM_API_KEY in the environment replaces the saved key.",
    ARRI_LLM_CONFIG: "ARRI_LLM_CONFIG names a settings file. That file replaces the saved endpoint URL and model name."
  };

  // The state line of the key (CR-14 K3e, K8b). It never holds the key.
  function keyStateText(st) {
    if (st.key_source === "environment") {
      return KEY_TEXT.environment + ": LLM_API_KEY. ARRI sends it to the endpoint that is set.";
    }
    if (st.key_source !== "store") {
      return KEY_TEXT.none + ".";
    }
    var origin = typeof st.key_endpoint === "string" && st.key_endpoint ? st.key_endpoint : null;
    if (st.key_matches === true && origin) {
      return KEY_TEXT.store + " for " + origin + ".";
    }
    if (!origin) {
      return "A saved key is for no endpoint (an older ARRI version saved it). ARRI does not send it. Save the key again for this endpoint.";
    }
    if (!st.base_url) {
      return KEY_TEXT.store + " for " + origin + ". Set that endpoint to use it.";
    }
    return "The saved key is for " + origin + ". ARRI does not send it to this endpoint. Save the key again for this endpoint.";
  }

  function providerById(id) {
    for (var i = 0; i < providers.length; i += 1) {
      if (providers[i].id === id) {
        return providers[i];
      }
    }
    return null;
  }

  // Fill the provider list from model_settings() (CR-14 K1a, K1c).
  function renderProviders(st) {
    providers = (Array.isArray(st.providers) ? st.providers : []).filter(function (p) {
      return p && typeof p.id === "string" && typeof p.name === "string";
    });
    if (!providerById("custom")) {
      providers.push({ id: "custom", name: "Custom endpoint", base_url: null, needs_api_key: null });
    }
    var select = $("set-provider");
    clear(select);
    providers.forEach(function (p) {
      var opt = textEl("option", p.name);
      opt.value = p.id;
      select.appendChild(opt);
    });
    var chosen = typeof st.provider === "string" && providerById(st.provider) ? st.provider : "custom";
    select.value = chosen;
    applyProvider(chosen);
  }

  // Show the endpoint field for the chosen provider (CR-14 K1d). A preset
  // shows its URL, and the field is read-only. The custom endpoint is
  // editable, and shows the saved endpoint only when that is a custom one.
  function applyProvider(id) {
    var field = $("set-url");
    var preset = providerById(id);
    if (preset && preset.id !== "custom" && typeof preset.base_url === "string" && preset.base_url) {
      field.value = preset.base_url;
      field.readOnly = true;
      return;
    }
    field.readOnly = false;
    field.value = loadedSettings && loadedSettings.provider === "custom" ? loadedSettings.url : "";
  }

  function onProviderChange() {
    applyProvider($("set-provider").value);
    clearModelList();
  }

  function clearModelList() {
    clear($("set-model-list"));
    show("set-model-list", false);
    $("models-status").textContent = "";
  }

  // Load the model names of the chosen endpoint (CR-14 K2f). Only on a click.
  function onLoadModels() {
    hideError();
    var id = $("set-provider").value;
    var target;
    if (id !== "custom" && providerById(id)) {
      target = id;
    } else {
      var typed = $("set-url").value.trim();
      if (!loadedSettings || loadedSettings.provider !== "custom" || typed !== loadedSettings.url.trim()) {
        showError("Save the custom endpoint first. Load models asks the saved endpoint.");
        return;
      }
      target = "saved";
    }
    clearModelList();
    $("models-status").textContent = "Loading the model names.";
    call(api.list_models(target)).then(function (res) {
      if (!res.ok) {
        $("models-status").textContent = "";
        showError(res.error);
        return;
      }
      var names = Array.isArray(res.models) ? res.models : [];
      var list = $("set-model-list");
      var first = textEl("option", "Choose a loaded model");
      first.value = "";
      list.appendChild(first);
      names.forEach(function (name) {
        var opt = textEl("option", name);
        opt.value = String(name);
        list.appendChild(opt);
      });
      show("set-model-list", true);
      $("models-status").textContent = names.length + " model(s). Choose one, or type a name.";
    });
  }

  function onModelChosen() {
    var name = $("set-model-list").value;
    if (name) {
      $("set-model").value = name;
    }
  }

  function renderSettings(st) {
    loadedSettings = { url: st.base_url || "", model: st.model || "", provider: st.provider || null };
    renderProviders(st);
    $("set-model").value = loadedSettings.model;
    $("set-key").value = "";
    // The state lines show the values in use (CR-14 K8a).
    $("set-url-state").textContent = loadedSettings.url ? "In use: " + loadedSettings.url : NOT_SET;
    $("set-model-state").textContent = loadedSettings.model ? "In use: " + loadedSettings.model : NOT_SET;
    $("set-endpoint-label").textContent = st.endpoint_label
      ? "The endpoint has a " + (st.endpoint_label === "remote" ? "remote address." : "local address.")
      : "No endpoint is set.";
    $("set-key-status").textContent = keyStateText(st);
    var list = $("set-overrides");
    clear(list);
    (Array.isArray(st.overridden_by) ? st.overridden_by : []).forEach(function (name) {
      list.appendChild(textEl("li", OVERRIDE_TEXT[name] || String(name) + " in the environment replaces a saved value."));
    });
    show("set-overrides", !!list.firstChild);
  }

  function openSettings() {
    hideError();
    // The settings can change the endpoint. Thus a confirm step that is
    // open now can show an old endpoint. Close it (lead ruling E15).
    hideConfirm();
    $("settings-status").textContent = "";
    clearModelList();
    call(api.model_settings()).then(function (st) {
      if (!st.ok) {
        showError(st.error);
        return;
      }
      renderSettings(st);
      show("settings", true);
      $("settings").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  function closeSettings() {
    $("set-key").value = "";
    show("settings", false);
  }

  function settingsChanged(url, model) {
    if (!loadedSettings) {
      return !!(url.trim() || model.trim());
    }
    return url.trim() !== loadedSettings.url.trim() || model.trim() !== loadedSettings.model.trim();
  }

  function onSaveSettings() {
    hideError();
    // The save can change the endpoint. Close an open confirm step (E15).
    hideConfirm();
    var url = $("set-url").value;
    var model = $("set-model").value;
    var status = $("settings-status");
    status.textContent = "";
    var steps = Promise.resolve({ ok: true });
    // Save the endpoint and the model only when a field changed. Else a
    // save of only the key copies the values of LLM_BASE_URL and LLM_MODEL
    // from the environment into the user file (lead ruling E16).
    if (settingsChanged(url, model)) {
      steps = call(api.save_model_settings(url, model));
    }
    steps
      .then(function (res) {
        if (!res.ok) {
          return res;
        }
        if (!$("set-key").value) {
          return res;
        }
        // Read the field in the call. Then clear the field at once.
        var saving = call(api.save_api_key($("set-key").value));
        $("set-key").value = "";
        return saving;
      })
      .then(function (res) {
        $("set-key").value = "";
        if (!res.ok) {
          showError(res.error);
          return;
        }
        status.textContent = "Saved.";
        return call(api.model_settings()).then(function (st) {
          if (st.ok) {
            renderSettings(st);
          }
        });
      });
  }

  function onClearKey() {
    hideError();
    $("set-key").value = "";
    call(api.clear_api_key()).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      $("settings-status").textContent = "The saved key is deleted.";
      call(api.model_settings()).then(function (st) {
        if (st.ok) {
          renderSettings(st);
        }
      });
    });
  }

  function closeDetail() {
    hideConfirm();
    detailId = null;
    show("detail", false);
    if (selectedRow) {
      selectedRow.classList.remove("selected");
      selectedRow = null;
    }
  }

  // -------------------------------------------------------------------
  // Screen 6: the PDF export
  // -------------------------------------------------------------------

  function onExport() {
    hideError();
    var status = $("export-status");
    $("export").disabled = true;
    status.textContent = "Choose where to save the PDF.";
    show("export-status", true);
    call(api.export_pdf()).then(function (res) {
      $("export").disabled = polling;
      if (res.ok) {
        status.textContent = "PDF saved to " + res.path;
        return;
      }
      if (res.error === "cancelled") {
        status.textContent = "Export cancelled.";
        return;
      }
      show("export-status", false);
      showError(res.error);
    });
  }

  // -------------------------------------------------------------------
  // Start
  // -------------------------------------------------------------------

  function start() {
    if (started || !bridgeReady()) {
      return;
    }
    started = true;
    api = window.pywebview.api;

    $("error-close").addEventListener("click", hideError);
    $("sign-in").addEventListener("click", onSignIn);
    $("check-all").addEventListener("change", onCheckAll);
    $("scan").addEventListener("click", onScan);
    $("refresh-subs").addEventListener("click", function () {
      hideError();
      loadSubscriptions();
    });
    $("export").addEventListener("click", onExport);
    $("detail-close").addEventListener("click", closeDetail);
    $("explain").addEventListener("click", onExplain);
    $("confirm-send").addEventListener("click", onConfirmSend);
    $("confirm-cancel").addEventListener("click", hideConfirm);
    $("open-settings").addEventListener("click", openSettings);
    $("settings-close").addEventListener("click", closeSettings);
    $("settings-save").addEventListener("click", onSaveSettings);
    $("settings-clear-key").addEventListener("click", onClearKey);
    $("set-provider").addEventListener("change", onProviderChange);
    $("load-models").addEventListener("click", onLoadModels);
    $("set-model-list").addEventListener("change", onModelChosen);
    $("sign-out").addEventListener("click", onSignOut);

    refreshStatus().then(function (st) {
      if (!st.ok) {
        return;
      }
      if (st.demo || st.signed_in) {
        loadSubscriptions();
      }
      // A job can already run, for example after a reload of the page.
      call(api.progress()).then(function (p) {
        if (p.ok && (p.state === "signing_in" || p.state === "scanning")) {
          startPolling(p.state === "signing_in" ? "signin" : "scan");
        } else if (p.ok && p.state === "explaining") {
          // The detail panel is not open after a reload. Show the results.
          startPolling("scan");
        }
      });
    });
  }

  // pywebview first makes an empty api object and adds the methods later.
  // Thus the page starts only when the methods are there.
  function bridgeReady() {
    return !!(window.pywebview && window.pywebview.api && typeof window.pywebview.api.status === "function");
  }

  window.addEventListener("pywebviewready", start);
  // The bridge can be ready before this script runs.
  start();
})();
