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
 * - The confirm step of the AI summary is a part of the page (no browser dialog).
 * - The provider list and the Ollama URL come from model_settings(). The
 *   page has no copy of a preset URL (CR-14 K1b).
 * - The page calls list_models() only when the user clicks Load models
 *   (CR-14 K2f). The model field stays free text.
 * - The page never fills the tenant field (CR-14 K5d).
 * - The page shows one step at a time (CR-16 W1, W2): 1 Sign in,
 *   2 Subscriptions, 3 AI model (optional), 4 Scan, 5 Insight, 6 Report.
 *   The run of the ticked principals is a loop of explain() calls in the
 *   page, one principal at a time (CR-16 W9). It uses no other API method.
 */
(function () {
  "use strict";

  var POLL_MS = 300;
  // The texts of the access ranking (CR-17). Python gives the same texts.
  var TIER_LABELS = {
    change_access: "change access",
    full_control: "full control",
    limited_change_access: "change access, limited by a condition",
    other: "other",
    read_only: "read only",
  };
  var RESOLUTION_LABELS = { resolved: "Resolved", not_found: "Identity not found", unresolved: "Could not check" };
  var NOT_CLASSIFIED_TEXT = "Not classified: review the actions";
  var ORPHAN_NOTE =
    "Microsoft does not remove these automatically. They can still grant access while tokens are valid. " +
    "ARRI lists an assignment here only when Microsoft Graph answered 'not found' for its principal as a " +
    "user, a group and a service principal.";
  // "Identity not found" also shows for a new principal that Microsoft
  // Entra ID still replicates (CR-18 K8). Python gives the same text.
  var ORPHAN_REPLICATION_TEXT =
    '"Identity not found" also shows for a new principal while Microsoft Entra ID replicates it. ' +
    "If the principal is new, wait some minutes and scan again.";
  var NO_ORPHANS_TEXT = "No assignments of deleted principals found.";
  // The name of the Microsoft Learn page "Assign roles to groups, not
  // users". open_source() in Python knows its URL.
  var GROUPS_SOURCE = "groups_not_users";
  // The name of the Microsoft page of the owner flags (CR-17 J26, CR-22 O3).
  var OWNER_SOURCE = "owner_count";
  var STEP_COUNT = 6;
  // The number of principals that are ticked after a scan (CR-16 W7).
  var FIRST_TICKS = 3;
  // The number of rows after a scan, and of the new rows for each click on
  // Show more (CR-22 S5).
  var ROWS_STEP = 10;

  var api = null;
  var started = false;
  var polling = false;
  // True while sign_out() runs (CR-14 K11). The job buttons stay disabled.
  var signingOut = false;
  // True from the click on a job button until the API answers. Thus the
  // navigation is disabled also before the job starts (CR-16 W12).
  var starting = false;
  // True while the page gets the plans of the ticked principals (CR-16 W8).
  var planning = false;
  // True while export_pdf() runs: the save dialog is open (CR-16 R6).
  var exporting = false;
  var demo = false;
  var signedIn = false;
  var jobKind = null;
  // The function that gets the last progress() value of the job.
  var jobEnd = null;
  var subNames = {};
  var selectedRow = null;
  // The principal that the detail panel shows.
  var detailId = null;
  // The principal of the confirm step that waits for Send or Cancel.
  var pendingExplainId = null;
  // The ticked principals of the confirm step of a run (CR-16 W8).
  var pendingBatch = null;
  // true while the question before a new scan waits for Continue or Cancel
  // (CR-16 W11, R7). Else null.
  var pendingLeave = null;
  // The endpoint URL, the model name and the provider that the settings
  // screen loaded. The page saves the URL and the model only when a field is
  // different (lead ruling E16).
  var loadedSettings = null;
  // The provider list of the last model_settings() value (CR-14 K1c).
  var providers = [];

  // The steps (CR-16). step is the current step. maxStep is the highest
  // step since the last scan or sign-out.
  var step = 0;
  var maxStep = 0;
  var hasResults = false;
  var exported = false;
  // True when the header button opened the AI model settings outside step 3.
  var settingsOpen = false;
  // null: not known yet. false: no usable AI model endpoint (CR-16 W5).
  var aiUsable = null;
  // The principals of the last results() value, the number of them that show
  // as rows, and the number that the scan found (CR-22 S5).
  var principalList = [];
  var rowsShown = 0;
  var principalsFound = 0;
  // False when ARRI could not write the report file (CR-22 S10).
  var reportSaved = true;
  // The principals of the results in ARRI order: [{id, name}].
  var rowOrder = [];
  var principalNames = {};
  // principal id -> true for each ticked principal (CR-16 W7).
  var ticked = {};
  // principal id -> {name, error} for each principal that failed (CR-16 W9).
  var failures = {};
  // The run of the ticked principals: {ids, k, stop, settings}, or null.
  var run = null;

  // The texts of gui/api.py for an endpoint or settings change after the
  // confirm step (lead ruling E15). Only these texts and SETTINGS_CHANGED
  // stop a run. The page does not look for words in other error texts
  // (CR-16 R5).
  var E15_ENDPOINT_TEXT =
    "The AI model endpoint changed after the confirm step. Click Summarize with AI again to see where the data goes. ARRI sent nothing.";
  var E15_SETTINGS_TEXT = "The AI model settings changed. Click Summarize with AI again.";
  // The run reads the settings before each principal. A change stops the
  // run with this text (CR-16 R2).
  var SETTINGS_CHANGED = "The AI settings changed. Summarize the ticked principals again to see a new confirm.";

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

  // Make the tier label: the text and a color class (CR-17 A1).
  function tierLabel(tier) {
    var key = TIER_LABELS.hasOwnProperty(tier) ? tier : "other";
    return textEl("span", TIER_LABELS[key], "tier tier-" + key);
  }

  // The text of a Graph check result (CR-17 P6).
  function resolutionLabel(resolution) {
    return RESOLUTION_LABELS.hasOwnProperty(resolution) ? RESOLUTION_LABELS[resolution] : RESOLUTION_LABELS.unresolved;
  }

  // The count line of the unresolved principals (CR-17 O3).
  function unresolvedLine(count) {
    if (count === 1) {
      return "1 principal could not be checked; ARRI does not list it as an orphan.";
    }
    return count + " principals could not be checked; ARRI does not list them as orphans.";
  }

  // The owner flags of one subscription as text (CR-17 F1).
  function ownerFlagText(sub) {
    var flags = Array.isArray(sub.owner_flags) ? sub.owner_flags : [];
    var names = flags
      .map(function (f) {
        return f && typeof f.flag === "string" ? f.flag.replace(/_/g, " ") : "";
      })
      .filter(function (n) {
        return n;
      });
    return names.length ? names.join(", ") : "none";
  }

  function ownerFlagTitle(sub) {
    var flags = Array.isArray(sub.owner_flags) ? sub.owner_flags : [];
    return flags
      .map(function (f) {
        return f && f.policy ? "Azure Policy: " + f.policy : "";
      })
      .filter(function (n) {
        return n;
      })
      .join("\n");
  }

  // Show the assignments of deleted principals (CR-17 O2 to O4). The
  // command is text. The page has no button that runs it.
  function renderOrphans(orphans, unresolved) {
    var list = $("orphans-list");
    clear(list);
    $("orphans-note").textContent = orphans.length ? ORPHAN_NOTE + " " + ORPHAN_REPLICATION_TEXT : NO_ORPHANS_TEXT;
    orphans.forEach(function (o) {
      var item = document.createElement("li");
      item.appendChild(textEl("span", String(o.role || "") + " at " + String(o.scope || "") + " (" + String(o.scope_type || "") + ")", "block"));
      item.appendChild(
        textEl("span", "Principal " + String(o.principal_id || "") + " (" + String(o.principal_type || "Unknown") + ")", "muted block small")
      );
      item.appendChild(textEl("code", String(o.remove_command || ""), "mono block small"));
      list.appendChild(item);
    });
    var count = typeof unresolved === "number" && isFinite(unresolved) ? unresolved : 0;
    $("orphans-unresolved").textContent = count > 0 ? unresolvedLine(count) : "";
    show("orphans-unresolved", count > 0);
  }

  // Open a Microsoft Learn page in the system browser: a source URL of the
  // results, or the name of a fixed rule source.
  function openLearn(url) {
    hideError();
    call(api.open_source(url)).then(function (res) {
      if (!res.ok) {
        showError(res.error);
      }
    });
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

  // Add or remove one class. The page does not use classList.toggle with a
  // second argument.
  function setClass(el, name, on) {
    if (on) {
      el.classList.add(name);
    } else {
      el.classList.remove(name);
    }
  }

  function isBusy() {
    return polling || signingOut || starting || planning || exporting || run !== null;
  }

  // Set the disabled state of each control from the state of the page.
  function refreshControls() {
    var busy = isBusy();
    $("sign-in").disabled = busy || demo;
    $("tenant").disabled = busy || demo;
    $("sign-out").disabled = busy;
    $("refresh-subs").disabled = busy;
    $("export").disabled = busy;
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].disabled = busy;
    }
    $("check-all").disabled = busy;
    var ticks = document.querySelectorAll("#principal-body input[type=checkbox]");
    for (var j = 0; j < ticks.length; j += 1) {
      ticks[j].disabled = busy;
    }
    $("show-more").disabled = busy;
    $("explain").disabled = busy;
    $("confirm-send").disabled = busy;
    $("skip-ai").disabled = busy;
    $("ai-setup").disabled = busy;
    $("go-report").disabled = busy;
    $("leave-continue").disabled = busy;
    // A job, a run or the export uses the settings. Lock them (CR-16 R1).
    $("open-settings").disabled = busy;
    $("load-models").disabled = busy;
    $("settings-save").disabled = busy;
    $("settings-clear-key").disabled = busy;
    updateSubCount();
    updateExplainTicked();
    renderSteps();
  }

  // -------------------------------------------------------------------
  // The steps (CR-16 W1, W2, W11)
  // -------------------------------------------------------------------

  function stepDone(n) {
    if (n === 1) {
      return !demo && signedIn;
    }
    if (n === 4) {
      return hasResults;
    }
    if (n === 6) {
      return exported;
    }
    return maxStep > n;
  }

  // Tell if the user can go to step n now (with the step bar or Back).
  function stepOpen(n) {
    if (n === 1) {
      return !demo;
    }
    if (!demo && !signedIn) {
      return false;
    }
    if (n >= 5 && !hasResults) {
      return false;
    }
    return n <= maxStep;
  }

  function checkedSubCount() {
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    var checked = 0;
    for (var i = 0; i < boxes.length; i += 1) {
      if (boxes[i].checked) {
        checked += 1;
      }
    }
    return checked;
  }

  function nextOpen() {
    if (step === 1) {
      return !demo && signedIn;
    }
    if (step === 2) {
      return checkedSubCount() > 0;
    }
    if (step === 3) {
      return true;
    }
    if (step === 4 || step === 5) {
      return hasResults;
    }
    return false;
  }

  // Show the step bar, Back and Next for the current step.
  function renderSteps() {
    var busy = isBusy();
    // The question before a new scan is open (CR-16 R7).
    var asking = pendingLeave !== null;
    for (var n = 1; n <= STEP_COUNT; n += 1) {
      var item = $("step-item-" + n);
      var button = $("step-go-" + n);
      var current = n === step;
      var notNeeded = n === 1 && demo;
      var done = !notNeeded && stepDone(n);
      setClass(item, "step-current", current);
      setClass(item, "step-done", done);
      setClass(item, "step-not-needed", notNeeded);
      if (current) {
        button.setAttribute("aria-current", "step");
      } else {
        button.removeAttribute("aria-current");
      }
      $("step-mark-" + n).textContent = notNeeded ? "(not needed)" : done ? "✓" : "";
      button.disabled = busy || asking || current || !stepOpen(n);
    }
    var back = $("step-back");
    back.hidden = step <= 1 || (step === 2 && demo);
    back.disabled = busy || asking;
    var next = $("step-next");
    next.hidden = step >= STEP_COUNT || step < 1;
    next.disabled = busy || asking || !nextOpen();
  }

  // Show the sections of the current step only.
  function showStep() {
    show("start", step === 1);
    show("subs", step === 2);
    show("settings", step === 3 || settingsOpen);
    // In step 3 the settings are the step. Thus they have no Close button.
    show("settings-close", step !== 3);
    show("step-ai", step === 3);
    show("step-scan", step === 4);
    show("results", step === 5 && hasResults);
    show("report", step === 6);
  }

  // Go to step n. A move between the steps keeps the results and asks
  // nothing (CR-16 R7). Only Scan asks first.
  function navigate(n) {
    if (isBusy() || pendingLeave !== null || n < 1 || n > STEP_COUNT || n === step) {
      return;
    }
    goTo(n);
  }

  // Ask before a new scan when results exist (CR-16 W11, R7). The step
  // bar, Back and Next are disabled while the question is open.
  function askBeforeScan() {
    hideConfirm();
    pendingLeave = true;
    show("leave", true);
    refreshControls();
    $("leave").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function hideLeave() {
    var open = pendingLeave !== null;
    pendingLeave = null;
    show("leave", false);
    if (open) {
      refreshControls();
    }
  }

  // Continue starts the scan. The scan clears the old results.
  function onLeaveContinue() {
    var open = pendingLeave !== null;
    hideLeave();
    if (open && !isBusy()) {
      startScan();
    }
  }

  function goTo(n) {
    hideLeave();
    hideConfirm();
    hideError();
    settingsOpen = false;
    step = n;
    maxStep = Math.max(maxStep, n);
    showStep();
    refreshControls();
    if (n === 3) {
      loadSettings();
    } else if (n === 4) {
      renderScanText();
    } else if (n === 5) {
      refreshAiState();
    } else if (n === 6) {
      renderReport();
    }
  }

  function onBack() {
    if (step === 2 && demo) {
      return;
    }
    navigate(step - 1);
  }

  function onNext() {
    if (!nextOpen() || isBusy() || pendingLeave !== null) {
      return;
    }
    goTo(step + 1);
  }

  function onStepClick(n) {
    return function () {
      if (stepOpen(n)) {
        navigate(n);
      }
    };
  }

  // -------------------------------------------------------------------
  // Step 1: the sign-in status
  // -------------------------------------------------------------------

  function refreshStatus() {
    return call(api.status()).then(function (st) {
      if (!st.ok) {
        showError(st.error);
        $("who").textContent = "Sign-in status unknown";
        show("sign-out-box", false);
        refreshControls();
        return st;
      }
      demo = st.demo === true;
      signedIn = st.signed_in === true;
      show("demo-banner", demo);
      if (demo) {
        $("who").textContent = "Demo mode";
      } else if (signedIn) {
        var when = formatTime(st.signed_in_at);
        $("who").textContent = "Signed in as " + (st.username || "unknown user") + (when ? " since " + when : "");
        $("start-text").textContent = "Signed in as " + (st.username || "unknown user") + ". Click Next, or sign in again with an other tenant.";
        $("sign-in").textContent = "Sign in again";
      } else {
        $("who").textContent = "Not signed in";
        $("start-text").textContent = "ARRI reads the role assignments with your Azure sign-in. Click Sign in to start.";
        $("sign-in").textContent = "Sign in";
      }
      // Sign out shows only for a real sign-in (CR-14 K4e).
      show("sign-out-box", signedIn && !demo);
      refreshControls();
      return st;
    });
  }

  function onSignIn() {
    if (isBusy()) {
      return;
    }
    hideError();
    // The tenant field is optional (CR-14 K5d). An empty field gives no tenant.
    var tenant = $("tenant").value.trim();
    starting = true;
    refreshControls();
    call(tenant ? api.sign_in(tenant) : api.sign_in()).then(function (res) {
      starting = false;
      if (!res.ok) {
        refreshControls();
        showError(res.error);
        return;
      }
      startPolling("signin", onSignInEnd);
    });
  }

  function onSignInEnd(p) {
    if (p.state === "error") {
      showError(p.error || "The sign-in did not complete.");
      refreshStatus();
      return;
    }
    // ARRI does not keep the typed tenant for the next sign-in (K5e).
    $("tenant").value = "";
    refreshStatus().then(function (st) {
      if (st.ok && (st.signed_in || st.demo)) {
        loadSubscriptions();
      }
    });
  }

  // Sign out (CR-14 K4, CR-16 W12). The API clears the results. The page
  // then shows step 1 for a user who is not signed in.
  function onSignOut() {
    if (signingOut || isBusy()) {
      return;
    }
    hideError();
    // Sign out cancels an open confirm step (CR-16 R3).
    hideConfirm();
    hideLeave();
    // Disable the job buttons and Sign out until the call returns (K11).
    signingOut = true;
    refreshControls();
    call(api.sign_out()).then(function (res) {
      signingOut = false;
      if (res.ok) {
        signedIn = false;
        clearScanScreens();
        goTo(1);
        refreshStatus();
        return;
      }
      showError(res.error);
      // A failed logout also clears the results. A busy job does not.
      call(api.results()).then(function (r) {
        if (!r.ok) {
          clearScanScreens();
        }
        refreshStatus().then(function () {
          if (!hasResults) {
            goTo(1);
            showError(res.error);
          }
        });
      });
    });
  }

  // Remove the subscriptions, the results and the detail from the page.
  function clearScanScreens() {
    clearResults();
    clear($("sub-list"));
    subNames = {};
    show("sub-empty", false);
    renderSkipped(0);
    maxStep = Math.min(maxStep, 1);
  }

  // -------------------------------------------------------------------
  // Step 2: the subscriptions
  // -------------------------------------------------------------------

  function updateSubCount() {
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    var checked = checkedSubCount();
    $("sub-count").textContent = checked + " of " + boxes.length + " selected";
    $("check-all").checked = boxes.length > 0 && checked === boxes.length;
    $("check-all").indeterminate = checked > 0 && checked < boxes.length;
    $("scan").disabled = isBusy() || checked === 0;
  }

  function onSubChange() {
    updateSubCount();
    renderSteps();
  }

  // Tell how many visible subscriptions are not in the list (CR-22 F3).
  // Python gives the same texts.
  function renderSkipped(count) {
    var skipped = typeof count === "number" && isFinite(count) ? count : 0;
    $("subs-skipped").textContent =
      skipped === 1
        ? "1 subscription is not listed, because its state is not Enabled. ARRI does not scan it."
        : skipped > 1
          ? skipped + " subscriptions are not listed, because their state is not Enabled. ARRI does not scan them."
          : "";
    show("subs-skipped", skipped > 0);
  }

  function loadSubscriptions() {
    return call(api.list_subscriptions()).then(function (res) {
      var list = $("sub-list");
      clear(list);
      renderSkipped(res.ok ? res.skipped : 0);
      if (!res.ok) {
        showError(res.error);
        refreshControls();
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
        box.addEventListener("change", onSubChange);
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
      refreshControls();
    });
  }

  function onCheckAll() {
    var all = $("check-all").checked;
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].checked = all;
    }
    onSubChange();
  }

  // -------------------------------------------------------------------
  // Step 4: the scan
  // -------------------------------------------------------------------

  function renderScanText() {
    var count = checkedSubCount();
    $("scan-text").textContent = hasResults
      ? "A scan is done. Click Next to see the results, or click Scan to make a new report of the " + count + " selected subscriptions."
      : "Click Scan to read the role assignments of the " + count + " selected subscriptions.";
  }

  // A click on Scan. With results on the page, ask first (CR-16 R7).
  function onScan() {
    if (isBusy() || pendingLeave !== null) {
      return;
    }
    hideError();
    if (hasResults) {
      askBeforeScan();
      return;
    }
    startScan();
  }

  function startScan() {
    if (isBusy()) {
      return;
    }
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
    starting = true;
    refreshControls();
    call(api.start_scan(ids)).then(function (res) {
      starting = false;
      if (!res.ok) {
        refreshControls();
        showError(res.error);
        return;
      }
      // A new scan makes a new report. Remove the old results and insight
      // from the page (CR-16 W11).
      clearResults();
      showStep();
      startPolling("scan", onScanEnd);
    });
  }

  function onScanEnd(p) {
    if (p.state === "error") {
      showError(p.error || "The scan did not complete.");
      return;
    }
    loadResults(true).then(function (res) {
      if (res && res.ok) {
        goTo(5);
      }
    });
  }

  // -------------------------------------------------------------------
  // The progress of a job
  // -------------------------------------------------------------------

  // Poll progress() until the job ends. Then give the last value to onEnd.
  function startPolling(kind, onEnd) {
    jobKind = kind;
    jobEnd = onEnd || null;
    polling = true;
    refreshControls();
    $("progress-title").textContent = kind === "signin" ? "Sign-in" : kind === "explain" ? "AI summary" : "Scan";
    $("progress-bar").value = 0;
    $("progress-message").textContent = "";
    show("progress", true);
    poll();
  }

  function poll() {
    call(api.progress()).then(function (p) {
      if (!p.ok) {
        var failed = jobEnd;
        stopPolling();
        showError(p.error);
        if (failed) {
          // progressFailed: progress() failed, not the job (CR-16 R4).
          failed({ ok: true, state: "error", error: p.error, progressFailed: true });
        }
        return;
      }
      var fraction = typeof p.fraction === "number" && isFinite(p.fraction) ? p.fraction : 0;
      $("progress-bar").value = Math.min(Math.max(fraction, 0), 1);
      $("progress-message").textContent = p.message || "";
      if (p.state === "signing_in" || p.state === "scanning" || p.state === "explaining") {
        setTimeout(poll, POLL_MS);
        return;
      }
      var onEnd = jobEnd;
      stopPolling();
      if (onEnd) {
        onEnd(p);
      } else if (p.state === "error") {
        showError(p.error || "The job did not complete.");
      }
    });
  }

  function stopPolling() {
    polling = false;
    jobKind = null;
    jobEnd = null;
    show("progress", false);
    refreshControls();
  }

  // -------------------------------------------------------------------
  // Step 5: the results and the tick boxes
  // -------------------------------------------------------------------

  // Remove the results, the ticks, the insight and the report lists from
  // the page.
  function clearResults() {
    closeDetail();
    hideConfirm();
    hideLeave();
    clear($("ranking-body"));
    clear($("principal-body"));
    clear($("orphans-list"));
    clear($("report-done"));
    clear($("report-failed"));
    show("report-failed-box", false);
    show("export-status", false);
    $("export-status").textContent = "";
    principalList = [];
    rowsShown = 0;
    principalsFound = 0;
    renderPrincipalCount();
    rowOrder = [];
    principalNames = {};
    ticked = {};
    failures = {};
    hasResults = false;
    exported = false;
    aiUsable = null;
    maxStep = Math.min(maxStep, 4);
    show("results", false);
  }

  // Show the number of rows that show, and the button for the next rows.
  function renderPrincipalCount() {
    var rest = principalList.length - rowsShown;
    var text = "";
    if (principalsFound === 1) {
      text = "Showing the only principal.";
    } else if (principalsFound > 0 && rowsShown >= principalsFound) {
      text = "Showing all " + principalsFound + " principals.";
    } else if (principalsFound > 0) {
      text = "Showing " + rowsShown + " of " + principalsFound + " principals.";
      if (rest <= 0 && reportSaved) {
        // The page has no more rows, but the scan found more principals.
        text += " The report file lists all of them.";
      }
    }
    if (text && !reportSaved) {
      text += " ARRI could not write the report file.";
    }
    $("principal-count").textContent = text;
    $("show-more").textContent = "Show " + Math.min(ROWS_STEP, Math.max(rest, 0)) + " more";
    show("show-more", rest > 0);
  }

  // Add the next rows below the rows that show. The open detail and the
  // ticks stay (CR-22 S5).
  function onShowMore() {
    if (isBusy() || rowsShown >= principalList.length) {
      return;
    }
    var body = $("principal-body");
    var firstNew = null;
    principalList.slice(rowsShown, rowsShown + ROWS_STEP).forEach(function (p) {
      var row = principalRow(p);
      firstNew = firstNew || row;
      body.appendChild(row);
    });
    rowsShown = Math.min(rowsShown + ROWS_STEP, principalList.length);
    renderPrincipalCount();
    // A hidden button cannot keep the keyboard focus.
    if (rowsShown >= principalList.length) {
      firstNew.focus();
    } else {
      $("show-more").focus();
    }
  }

  // Read the results and show them. fresh is true after a new scan: then
  // the first principals are ticked and the first rows show. Else the ticks
  // and the rows stay.
  function loadResults(fresh) {
    return call(api.results()).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return res;
      }
      var s = res.summary || {};
      $("sum-subs").textContent = formatNumber(s.subscriptions_analyzed);
      $("sum-assignments").textContent = formatNumber(s.total_assignments);
      $("sum-roles").textContent = formatNumber(s.unique_roles_assigned);
      $("sum-principals").textContent = formatNumber(s.principals_found);
      $("ranking-basis").textContent = res.ranking_basis || "";
      // The notice of a failed read of the conditions (CR-20 N5).
      $("condition-note").textContent = s.condition_note || "";
      show("condition-note", Boolean(s.condition_note));

      // The subscriptions, in name order. The numbers are columns, not a
      // rank (CR-17 R2).
      var ranking = $("ranking-body");
      clear(ranking);
      var subs = Array.isArray(res.subscriptions) ? res.subscriptions : [];
      subs.forEach(function (sub) {
        subNames[sub.id] = sub.name;
        var row = document.createElement("tr");
        var nameCell = cell(row, sub.name);
        nameCell.title = sub.id;
        cell(row, formatNumber(sub.assignment_count), "num");
        cell(row, formatNumber(sub.principal_count), "num");
        cell(row, formatNumber(sub.change_access_principals), "num");
        cell(row, formatNumber(sub.full_control_principals), "num");
        cell(row, formatNumber(sub.owner_count), "num");
        cell(row, formatNumber(sub.direct_user_assignments), "num");
        var flagCell = cell(row, ownerFlagText(sub));
        flagCell.title = ownerFlagTitle(sub);
        ranking.appendChild(row);
      });
      show(
        "owner-zero",
        subs.some(function (sub) {
          return sub.owner_count === 0;
        })
      );
      renderOrphans(Array.isArray(res.orphaned_assignments) ? res.orphaned_assignments : [], res.unresolved_principal_count);

      var principals = Array.isArray(res.principals) ? res.principals : [];
      principalList = principals;
      reportSaved = res.report_saved !== false;
      principalsFound =
        typeof s.principals_found === "number" && isFinite(s.principals_found) ? s.principals_found : principals.length;
      rowsShown = Math.min(fresh ? ROWS_STEP : Math.max(rowsShown, ROWS_STEP), principals.length);
      if (fresh) {
        ticked = {};
        principals.slice(0, FIRST_TICKS).forEach(function (p) {
          ticked[p.principal_id] = true;
        });
      }
      rowOrder = [];
      principalNames = {};
      var body = $("principal-body");
      clear(body);
      selectedRow = null;
      principals.forEach(function (p, n) {
        rowOrder.push({ id: p.principal_id, name: p.display_name });
        principalNames[p.principal_id] = p.display_name;
        if (n < rowsShown) {
          body.appendChild(principalRow(p));
        }
      });
      renderPrincipalCount();
      hasResults = true;
      closeDetail();
      showStep();
      refreshControls();
      return res;
    });
  }

  function principalRow(p) {
    var row = document.createElement("tr");
    row.className = "clickable";
    row.tabIndex = 0;
    row.dataset.principalId = p.principal_id;

    // The tick box (CR-16 W7). A click on the box does not open the detail.
    var tickCell = document.createElement("td");
    tickCell.className = "tick-col";
    var box = document.createElement("input");
    box.type = "checkbox";
    box.checked = ticked[p.principal_id] === true;
    box.setAttribute("aria-label", "Tick " + String(p.display_name || ""));
    box.addEventListener("click", function (event) {
      event.stopPropagation();
    });
    box.addEventListener("keydown", function (event) {
      event.stopPropagation();
    });
    box.addEventListener("change", function () {
      if (box.checked) {
        ticked[p.principal_id] = true;
      } else {
        delete ticked[p.principal_id];
      }
      updateExplainTicked();
    });
    tickCell.appendChild(box);
    row.appendChild(tickCell);

    // The rank comes first (CR-17 G1). Equal ranks show the same number.
    cell(row, formatNumber(p.rank), "num");
    var nameCell = document.createElement("td");
    nameCell.appendChild(textEl("span", p.display_name, "principal-name"));
    if (p.explained === true) {
      nameCell.appendChild(textEl("span", "AI", "ai-badge"));
    }
    row.appendChild(nameCell);
    cell(row, p.principal_type);
    cell(row, resolutionLabel(p.resolution), p.resolution === "resolved" ? "" : "attention");
    var accessCell = document.createElement("td");
    accessCell.appendChild(tierLabel(p.access_tier));
    accessCell.appendChild(textEl("span", p.access_summary, "block small"));
    row.appendChild(accessCell);
    var caps = Array.isArray(p.capabilities) ? p.capabilities : [];
    cell(row, caps.length ? caps.join(", ") : "none", "mono small");
    cell(row, formatNumber(p.assignment_count), "num");
    row.addEventListener("click", function (event) {
      if (event && event.target === box) {
        return;
      }
      openPrincipal(p.principal_id, row);
    });
    row.addEventListener("keydown", function (event) {
      if (event.target === box) {
        return;
      }
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openPrincipal(p.principal_id, row);
      }
    });
    return row;
  }

  function tickedIds() {
    return rowOrder
      .filter(function (r) {
        return ticked[r.id] === true;
      })
      .map(function (r) {
        return r.id;
      });
  }

  function updateExplainTicked() {
    var count = tickedIds().length;
    var button = $("explain-ticked");
    // Change only the label. The button also holds the icon (CR-19).
    $("explain-ticked-label").textContent = "Summarize with AI (" + count + ")";
    button.hidden = aiUsable === false;
    button.disabled = isBusy() || count === 0 || aiUsable === false;
  }

  // Tell if an AI model endpoint and a model are set. With no usable
  // endpoint, step 5 says "AI is off" (CR-16 W5).
  function refreshAiState() {
    return call(api.model_settings()).then(function (st) {
      aiUsable = !!(st.ok && st.base_url && st.model);
      show("ai-off", aiUsable === false);
      updateExplainTicked();
    });
  }

  // -------------------------------------------------------------------
  // The detail of one principal
  // -------------------------------------------------------------------

  function openPrincipal(principalId, row, scroll) {
    hideError();
    // The detail of a principal cancels an open confirm step (CR-16 R3).
    hideConfirm();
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
      var meta = ["Rank " + formatNumber(p.rank), p.principal_type, resolutionLabel(p.resolution), p.access_summary || ""];
      if (p.principal_type === "Group") {
        meta.push(
          typeof p.group_member_count === "number" ? p.group_member_count + " direct members" : "unknown direct members"
        );
      }
      meta.push("ID " + (p.principal_id || ""));
      $("detail-meta").textContent = meta.join(" | ");

      var body = $("detail-body");
      clear(body);
      (res.assignments || []).forEach(function (a) {
        var tr = document.createElement("tr");
        cell(tr, a.role_name);
        var classCell = cell(tr, a.classification, "mono");
        if (a.classification === "custom_or_unknown") {
          classCell.appendChild(textEl("span", NOT_CLASSIFIED_TEXT, "muted block small"));
        }
        var tierCell = document.createElement("td");
        tierCell.appendChild(tierLabel(a.access_tier));
        if (a.condition) {
          // The text of the condition check (CR-20 N14).
          tierCell.appendChild(textEl("span", a.condition.text, "block small"));
        }
        tr.appendChild(tierCell);
        cell(tr, a.triggering_action || "N/A", "mono");
        cell(tr, a.scope_type);
        var scopeCell = document.createElement("td");
        scopeCell.appendChild(textEl("span", a.scope_display_name));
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
  // The AI result of one principal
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
      $("explain-label").textContent = "Summarize with AI";
      return;
    }
    $("ai-label").textContent = "AI output from " + (ai.model || "an unknown model") + ". Check it before you act.";
    var parts = splitInsight(ai.summary);
    insightPart(box, "Capability summary", parts.cap.length ? parts.cap : ["The model gave no capability summary."]);
    insightPart(box, "If compromised", parts.comp.length ? parts.comp : ["The model gave no if-compromised analysis."]);
    $("explain-label").textContent = "Summarize again with AI";
    show("ai-section", true);
  }

  // -------------------------------------------------------------------
  // Summarize one principal (the detail) and the confirm step
  // -------------------------------------------------------------------

  function onExplain() {
    if (isBusy()) {
      return;
    }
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

  // Fill the confirm step. sum has the keys of one plan, with the summed
  // tokens and cost of all the principals.
  function fillConfirm(sum, count, batch) {
    $("confirm-title").textContent = batch
      ? "Send " + count + (count === 1 ? " principal" : " principals") + " to the AI model?"
      : "Send this principal to the AI model?";
    $("confirm-endpoint").textContent = sum.endpoint || "";
    $("confirm-where").textContent = sum.is_local
      ? "The endpoint has a local address."
      : "The endpoint is remote.";
    $("confirm-leaves").textContent = sum.data_leaves_machine
      ? "The data of " + (count === 1 ? "this principal" : "these principals") + " leaves this machine. ARRI knows only the address; the endpoint can send the data on."
      : "The endpoint is on this machine. ARRI knows only the address; the server can send the data on.";
    // Tell where the API key goes (CR-14 K3f).
    $("confirm-key").textContent =
      sum.sends_key === true
        ? "ARRI sends the API key to " + (sum.key_endpoint || "this endpoint") + "."
        : "ARRI sends no API key to this endpoint.";
    $("confirm-count").textContent = "Principals to summarize: " + count + ".";
    var cost =
      typeof sum.estimated_cost_usd === "number" && isFinite(sum.estimated_cost_usd)
        ? "about $" + sum.estimated_cost_usd.toFixed(4)
        : "no cost estimate";
    $("confirm-size").textContent =
      "Estimated tokens: " + formatNumber(sum.input_tokens) + " in, " + formatNumber(sum.output_tokens) +
      " out. Estimated cost: " + cost + ".";
    $("confirm-note").textContent = batch
      ? "ARRI shows this step before each run. The run summarizes one principal at a time."
      : "ARRI asks once for each endpoint in this window. Later AI summaries with the same endpoint run at once.";
    show("confirm", true);
    $("confirm").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function openConfirm(principalId, plan) {
    pendingBatch = null;
    pendingExplainId = principalId;
    fillConfirm(plan, 1, false);
  }

  function hideConfirm() {
    pendingExplainId = null;
    pendingBatch = null;
    show("confirm", false);
  }

  function onConfirmSend() {
    var principalId = pendingExplainId;
    var batch = pendingBatch;
    hideConfirm();
    if (isBusy()) {
      return;
    }
    if (batch) {
      startRun(batch.ids, batch.settings);
    } else if (principalId) {
      startExplain(principalId, true);
    }
  }

  function startExplain(principalId, confirmed) {
    starting = true;
    refreshControls();
    call(api.explain(principalId, confirmed === true)).then(function (res) {
      starting = false;
      if (!res.ok) {
        refreshControls();
        showError(res.error);
        return;
      }
      startPolling("explain", function (p) {
        if (p.state === "error") {
          showError(p.error || "The AI summary did not complete.");
          return;
        }
        delete failures[principalId];
        afterExplain(principalId);
      });
    });
  }

  function afterExplain(principalId) {
    if (selectedRow && selectedRow.dataset.principalId === principalId && !selectedRow.querySelector(".ai-badge")) {
      selectedRow.children[1].appendChild(textEl("span", "AI", "ai-badge"));
    }
    if (detailId === principalId) {
      openPrincipal(principalId, selectedRow, false);
    }
  }

  // -------------------------------------------------------------------
  // Summarize the ticked principals (CR-16 W8, W9)
  // -------------------------------------------------------------------

  // The exact E15 texts of gui/api.py and the R2 text stop the run. Other
  // errors, also a text of a model server, stop only one principal
  // (CR-16 R5).
  function stopsTheRun(message) {
    return message === E15_ENDPOINT_TEXT || message === E15_SETTINGS_TEXT || message === SETTINGS_CHANGED;
  }

  // Get the plan of each ticked principal, one after the other. Then show
  // the confirm step with the sums. The step shows also for an endpoint
  // that is already confirmed (W8).
  function onExplainTicked() {
    if (isBusy()) {
      return;
    }
    hideError();
    hideConfirm();
    var ids = tickedIds();
    if (ids.length === 0) {
      return;
    }
    planning = true;
    refreshControls();
    var plans = [];
    // The endpoint and the model that the confirm step shows. The run
    // compares the settings with them before each principal (CR-16 R2).
    var shown = null;
    var chain = call(api.model_settings()).then(function (st) {
      if (!st.ok) {
        showError(st.error);
        return false;
      }
      shown = { base_url: st.base_url || "", model: st.model || "" };
      return true;
    });
    ids.forEach(function (id) {
      chain = chain.then(function (ok) {
        if (!ok) {
          return false;
        }
        return call(api.explain_plan(id)).then(function (plan) {
          if (!plan.ok) {
            showError((principalNames[id] || id) + ": " + plan.error);
            return false;
          }
          plans.push(plan);
          return true;
        });
      });
    });
    chain.then(function (ok) {
      planning = false;
      refreshControls();
      if (!ok || plans.length !== ids.length) {
        return;
      }
      var first = plans[0];
      var sum = {
        endpoint: first.endpoint,
        is_local: first.is_local === true,
        data_leaves_machine: first.data_leaves_machine === true,
        sends_key: first.sends_key === true,
        key_endpoint: first.key_endpoint,
        input_tokens: 0,
        output_tokens: 0,
        estimated_cost_usd: 0
      };
      for (var i = 0; i < plans.length; i += 1) {
        var plan = plans[i];
        if (plan.endpoint !== first.endpoint || plan.sends_key !== first.sends_key) {
          showError(SETTINGS_CHANGED);
          return;
        }
        sum.input_tokens += typeof plan.input_tokens === "number" ? plan.input_tokens : 0;
        sum.output_tokens += typeof plan.output_tokens === "number" ? plan.output_tokens : 0;
        if (typeof plan.estimated_cost_usd === "number" && isFinite(plan.estimated_cost_usd) && sum.estimated_cost_usd !== null) {
          sum.estimated_cost_usd += plan.estimated_cost_usd;
        } else {
          sum.estimated_cost_usd = null;
        }
      }
      pendingExplainId = null;
      pendingBatch = { ids: ids, settings: shown };
      fillConfirm(sum, ids.length, true);
    });
  }

  function startRun(ids, settings) {
    run = { ids: ids, k: 0, stop: false, settings: settings };
    $("run-stop").textContent = "Stop after this principal";
    $("run-stop").disabled = false;
    $("run-line").textContent = "";
    show("run-box", true);
    refreshControls();
    runNext();
  }

  // Summarize the next principal of the run. Wait for the end of its job
  // before the next one starts.
  function runNext() {
    if (!run) {
      return;
    }
    if (run.stop || run.k >= run.ids.length) {
      endRun(true);
      return;
    }
    var id = run.ids[run.k];
    run.k += 1;
    var name = principalNames[id] || id;
    $("run-line").textContent = "Summarizing " + run.k + " of " + run.ids.length + ": " + name;
    // Read the settings before each principal. A different endpoint or
    // model stops the run before ARRI sends data (CR-16 R2).
    call(api.model_settings()).then(function (st) {
      if (!run) {
        return;
      }
      if (!st.ok) {
        endRun(false);
        showError(st.error);
        return;
      }
      var shown = run.settings || { base_url: "", model: "" };
      if ((st.base_url || "") !== shown.base_url || (st.model || "") !== shown.model) {
        endRun(false);
        showError(SETTINGS_CHANGED);
        return;
      }
      explainInRun(id, name);
    });
  }

  // Summarize one principal of the run.
  function explainInRun(id, name) {
    // The confirm step of this run confirmed the endpoint. Thus each call
    // gives confirm true.
    call(api.explain(id, true)).then(function (res) {
      if (!res.ok) {
        if (stopsTheRun(res.error)) {
          endRun(false);
          showError(res.error);
          return;
        }
        failures[id] = { name: name, error: String(res.error || "The AI summary did not start.") };
        runNext();
        return;
      }
      startPolling("explain", function (p) {
        if (p.progressFailed === true) {
          // progress() failed. The state of the job is not known. Stop the
          // run and do not mark the principals that did not run (CR-16 R4).
          endRun(false);
          showError(p.error || "ARRI cannot read the progress of the AI summary.");
          return;
        }
        if (p.state === "done") {
          delete failures[id];
          if (detailId === id) {
            openPrincipal(id, selectedRow, false);
          }
          runNext();
          return;
        }
        failures[id] = { name: name, error: String(p.error || "The AI summary did not complete.") };
        if (stopsTheRun(p.error)) {
          endRun(false);
          showError(p.error);
          return;
        }
        runNext();
      });
    });
  }

  function onRunStop() {
    if (!run) {
      return;
    }
    run.stop = true;
    $("run-stop").disabled = true;
    $("run-stop").textContent = "Stops after this principal";
  }

  // End the run. Show the new AI marks. Then go to step 6 when the run
  // ended as planned or with Stop.
  function endRun(toReport) {
    run = null;
    show("run-box", false);
    $("run-line").textContent = "";
    refreshControls();
    return loadResults(false).then(function (res) {
      if (toReport && res && res.ok) {
        goTo(6);
      }
    });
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


  // Read the settings and show them in the settings screen. Step 3 and the
  // header button use this function.
  function loadSettings() {
    $("settings-status").textContent = "";
    clearModelList();
    return call(api.model_settings()).then(function (st) {
      if (!st.ok) {
        showError(st.error);
        return st;
      }
      renderSettings(st);
      return st;
    });
  }

  // The header button opens the settings in each step (CR-16 W2). Step 3
  // shows them as the step.
  function openSettings() {
    hideError();
    // The settings can change the endpoint. Thus a confirm step that is
    // open now can show an old endpoint. Close it (lead ruling E15).
    hideConfirm();
    loadSettings().then(function (st) {
      if (!st.ok) {
        return;
      }
      settingsOpen = step !== 3;
      showStep();
      $("settings").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  function closeSettings() {
    $("set-key").value = "";
    settingsOpen = false;
    showStep();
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
            // The save can turn the AI on or off for step 5 (CR-16 W5).
            aiUsable = !!(st.base_url && st.model);
            show("ai-off", aiUsable === false);
            updateExplainTicked();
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
    // A close of the detail cancels an open confirm step (CR-16 R3).
    hideConfirm();
    detailId = null;
    show("detail", false);
    if (selectedRow) {
      selectedRow.classList.remove("selected");
      selectedRow = null;
    }
  }

  // -------------------------------------------------------------------
  // Step 6: the report and the PDF export (CR-16 W10)
  // -------------------------------------------------------------------

  // List the principals with insight in this report (also the principals
  // of a click on Summarize with AI in the detail), and the principals that failed.
  function renderReport() {
    return call(api.results()).then(function (res) {
      var done = $("report-done");
      var failed = $("report-failed");
      clear(done);
      clear(failed);
      if (!res.ok) {
        showError(res.error);
        return;
      }
      var explained = {};
      (Array.isArray(res.principals) ? res.principals : []).forEach(function (p) {
        if (p.explained === true) {
          explained[p.principal_id] = true;
          done.appendChild(textEl("li", p.display_name));
        }
      });
      if (!done.firstChild) {
        done.appendChild(textEl("li", "No principal has insight yet. The PDF has the scan results only.", "muted"));
      }
      rowOrder.forEach(function (r) {
        var f = failures[r.id];
        if (f && !explained[r.id]) {
          var li = document.createElement("li");
          li.appendChild(textEl("span", f.name, "report-name"));
          li.appendChild(textEl("span", f.error, "muted block small"));
          failed.appendChild(li);
        }
      });
      show("report-failed-box", !!failed.firstChild);
    });
  }

  function onExport() {
    if (isBusy()) {
      return;
    }
    hideError();
    var status = $("export-status");
    // The save dialog is open while export_pdf() runs. The page is busy
    // until it ends (CR-16 R6).
    exporting = true;
    refreshControls();
    status.textContent = "Choose where to save the PDF.";
    show("export-status", true);
    call(api.export_pdf()).then(function (res) {
      exporting = false;
      refreshControls();
      if (res.ok) {
        status.textContent = "PDF saved to " + res.path;
        exported = true;
        renderSteps();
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
    $("show-more").addEventListener("click", onShowMore);
    $("export").addEventListener("click", onExport);
    $("groups-source").addEventListener("click", function () {
      openLearn(GROUPS_SOURCE);
    });
    $("owner-source").addEventListener("click", function () {
      openLearn(OWNER_SOURCE);
    });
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
    // CR-16: the steps, the run of the ticked principals and the question
    // before a step back.
    $("step-back").addEventListener("click", onBack);
    $("step-next").addEventListener("click", onNext);
    for (var n = 1; n <= STEP_COUNT; n += 1) {
      $("step-go-" + n).addEventListener("click", onStepClick(n));
    }
    $("skip-ai").addEventListener("click", function () {
      goTo(4);
    });
    $("ai-setup").addEventListener("click", function () {
      navigate(3);
    });
    $("go-report").addEventListener("click", function () {
      goTo(6);
    });
    $("explain-ticked").addEventListener("click", onExplainTicked);
    $("run-stop").addEventListener("click", onRunStop);
    $("leave-continue").addEventListener("click", onLeaveContinue);
    $("leave-cancel").addEventListener("click", hideLeave);

    refreshStatus().then(function (st) {
      // Demo mode starts at step 2; step 1 is not needed (CR-16 W1).
      goTo(st.ok && st.demo === true ? 2 : 1);
      if (!st.ok) {
        showError(st.error);
        return;
      }
      if (st.demo || st.signed_in) {
        loadSubscriptions();
      }
      // A job can already run, for example after a reload of the page.
      call(api.progress()).then(function (p) {
        if (p.ok && p.state === "signing_in") {
          startPolling("signin", onSignInEnd);
        } else if (p.ok && (p.state === "scanning" || p.state === "explaining")) {
          // The detail panel is not open after a reload. Show the results.
          maxStep = Math.max(maxStep, 4);
          goTo(4);
          startPolling("scan", onScanEnd);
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
