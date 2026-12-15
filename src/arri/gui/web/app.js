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
 *   shows as text.
 */
(function () {
  "use strict";

  var POLL_MS = 300;
  var SEVERITIES = ["critical", "high", "medium", "low"];

  var api = null;
  var started = false;
  var polling = false;
  var demo = false;
  var signedIn = false;
  var jobKind = null;
  var subNames = {};
  var selectedRow = null;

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
    $("sign-in").disabled = busy || demo;
    $("scan").disabled = busy;
    $("refresh-subs").disabled = busy;
    $("export").disabled = busy;
    var boxes = document.querySelectorAll("#sub-list input[type=checkbox]");
    for (var i = 0; i < boxes.length; i += 1) {
      boxes[i].disabled = busy;
    }
    $("check-all").disabled = busy;
  }

  // -------------------------------------------------------------------
  // Screen 1: the sign-in status
  // -------------------------------------------------------------------

  function refreshStatus() {
    return call(api.status()).then(function (st) {
      if (!st.ok) {
        showError(st.error);
        $("who").textContent = "Sign-in status unknown";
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
      $("sign-in").disabled = demo;
      return st;
    });
  }

  function onSignIn() {
    hideError();
    call(api.sign_in()).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      startPolling("signin");
    });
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
    $("scan").disabled = polling || checked === 0;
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
    $("progress-title").textContent = kind === "signin" ? "Sign-in" : "Scan";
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
      if (p.state === "signing_in" || p.state === "scanning") {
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
          refreshStatus().then(function (st) {
            if (st.ok && (st.signed_in || st.demo)) {
              loadSubscriptions();
            }
          });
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

  function openPrincipal(principalId, row) {
    hideError();
    call(api.principal(principalId)).then(function (res) {
      if (!res.ok) {
        showError(res.error);
        return;
      }
      if (selectedRow) {
        selectedRow.classList.remove("selected");
      }
      selectedRow = row;
      row.classList.add("selected");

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
        // The source is text, not a link: a link would leave the page.
        cell(tr, a.source || "No Microsoft source for this class", a.source ? "mono source" : "muted");
        body.appendChild(tr);
      });
      show("detail", true);
      $("detail").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  function closeDetail() {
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
