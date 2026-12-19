"""
The API that the GUI page calls through the pywebview bridge.

pywebview gives each public method of the js_api object to the page.
GuiApi is the js_api object. It has only the 17 methods of the contract
(the eight of CR-12, the seven of CR-13 and the two of CR-14) and no state.
_GuiCore holds the state and does the work (see GuiApi for the reason).

These are the design rules:

1. This module does not import pywebview. Thus the tests can use the API
   without a window.
2. Each public method gives JSON-safe data and never raises to the page. An
   error is {"ok": False, "error": "<message>"}.
3. The sign-in, the scan and the AI summary are jobs. A job runs on one
   worker thread. One lock makes sure that only one job runs at a time. The
   page polls progress() to see the state of the job.
4. The API calls ARRI through module attributes (signin.status,
   signin.login, signin.logout, analysis_api.run_analysis,
   pdf_report.generate_pdf_report, engine.enrichment_plan,
   engine.enrich_report, llm_client.list_models, keystore, webbrowser.open).
   This is the code that the CLI and the MCP server also use. Thus the GUI
   has no scan logic and no model logic of its own, and a test can replace
   each part.
5. No method takes a file path or code from the page. export_pdf() gets
   the target path from the native save dialog on the Python side. Two
   methods take a URL (CR-13 Z3h): save_model_settings() takes the model
   endpoint and only saves it; open_source() takes a Microsoft Learn URL
   that must be in the results, and opens it in the system browser. ARRI
   never loads either URL in the window. The two methods of CR-14
   (list_models and sign_out) take no URL and no path.
6. No value holds the tenant ID. The data goes through fixed lists of keys,
   and each string of results(), principal(), progress() and the error
   texts is cleaned of the known tenant ID.
7. No value, error text or log holds the API key. The page sends the key
   only to save_api_key(), and no method gives it back. The explain job
   removes the key from each error text.
8. The stored key is bound to the origin of the endpoint that was set when
   the user saved it (CR-14 K3). The AI summary and list_models() send the stored
   key only to that origin. A key in LLM_API_KEY is not bound.
"""

from __future__ import annotations

import copy
import math
import os
import re
import threading
import unicodedata
import webbrowser
from pathlib import Path
from typing import Any, Callable, Optional

from .. import (
    analysis_api,
    config_loader,
    engine,
    keystore,
    llm_client,
    pdf_report,
    rbac_collector,
    report_writer,
    risk_model,
    scope_utils,
    signin,
)
from .. import demo as _demo
from ..main import AzureReadError

# The keys that the page gets. They are the same as the success shapes of
# tests/gui/fake_api.js (lead ruling G3).
_SUB_KEYS = ("id", "name", "state")
_SUMMARY_KEYS = (
    "subscriptions_analyzed",
    "total_assignments",
    "unique_roles_assigned",
    "principals_found",
    "ai_enrichment",
    "condition_note",
)
# The R2 items of the subscriptions (CR-17 G4). The order is by name.
_SUBSCRIPTION_KEYS = (
    "id",
    "name",
    "assignment_count",
    "principal_count",
    "change_access_principals",
    "full_control_principals",
    "owner_count",
    "owner_flags",
    "direct_user_assignments",
)
_PRINCIPAL_KEYS = (
    "principal_id",
    "display_name",
    "principal_type",
    "rank",
    "resolution",
    "group_member_count",
    "access_tier",
    "breadth",
    "spread",
    "assignment_count",
    "access_summary",
    "capabilities",
)
_ASSIGNMENT_KEYS = (
    "role_name",
    "classification",
    "access_tier",
    "condition",
    "triggering_action",
    "basis",
    "source",
    "classification_source",
    "scope",
    "scope_type",
    "scope_display_name",
    "subscription_id",
    "assignment_id",
    "direct_user",
)
# The orphaned assignments (CR-17 O1, O2). The page shows the command as
# text. ARRI never runs it.
_ORPHAN_KEYS = (
    "assignment_id",
    "principal_id",
    "principal_type",
    "role",
    "role_definition_id",
    "scope",
    "scope_type",
    "subscription_id",
    "remove_command",
)

# The fixed Microsoft rule sources that the page can open by name (CR-17
# F2, J5). The page names the source. The URL stays in Python.
_RULE_SOURCES = {
    "groups_not_users": risk_model.DIRECT_USER_SOURCE,
    "owner_count": risk_model.OWNER_POLICY_SOURCE,
}

# signing_out is the state while sign_out() runs (CR-14 K11). It is busy:
# no job can start while it holds.
_BUSY_STATES = ("signing_in", "scanning", "explaining", "signing_out")
_BUSY_TEXT = "A job is running. Wait for it to end."
_NO_RESULTS_TEXT = "No results. Run a scan first."
_UNKNOWN_PRINCIPAL_TEXT = "Unknown principal id."

# CR-13: the AI model settings and the AI summary.
_SETTINGS_TEXT = "Open the AI model settings and set the endpoint URL and the model."
_NO_ENDPOINT_TEXT = "No AI endpoint is set. " + _SETTINGS_TEXT
_NO_MODEL_TEXT = "No AI model name is set. " + _SETTINGS_TEXT
# The environment variables that replace a saved value, in this order.
_OVERRIDE_NAMES = ("LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "ARRI_LLM_CONFIG")
_MAX_MODEL_LENGTH = 200
_MAX_KEY_LENGTH = 4096
# open_source() opens only a Microsoft Learn page.
_LEARN_PREFIX = "https://learn.microsoft.com/"
# The keys of one AI result in principal() (Z4d). CR-15 (I4) removes the
# key "actions": the GUI gives the insight only.
_AI_KEYS = ("summary", "model")
# The GUI uses the insight mode of the engine (CR-15, I4). The CLI and the
# MCP server use the full mode.
_EXPLAIN_MODE = "insight"

# CR-14: the provider list, the model list, the tenant field and Sign out.
# The GUI shows only these packaged presets in its provider list (K1c).
_GUI_PRESETS = (("ollama", "Ollama (local)"),)
_CUSTOM_PROVIDER = {"id": "custom", "name": "Custom endpoint", "base_url": None, "needs_api_key": None}
_NO_ENDPOINT_FOR_KEY_TEXT = "Set the endpoint first. ARRI saves the key for that endpoint only."
_TENANT_TEXT = (
    "The tenant is not usable. Type a tenant ID (a GUID) or a domain name, for "
    "example contoso.onmicrosoft.com, or leave the field empty. ARRI did not start the sign-in."
)
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
# The GUI text for the shared no-subscription error (K6a).
_GUI_NO_SUBS_TEXT = (
    "No enabled Azure subscriptions are visible to this sign-in. If the "
    "subscription is in a different tenant, type its tenant ID or domain in "
    "the Tenant field and click Sign in again. The account needs Reader at "
    "subscription scope."
)

# azure-identity waits 300 s for the browser sign-in. The page shows this
# text while the sign-in runs.
_SIGN_IN_TEXT = (
    "Sign in in the browser window that ARRI opened. If you close the browser "
    "without a sign-in, ARRI waits up to 300 s (the azure-identity time-out) "
    "and then shows an error."
)
_STORE_TEXT = (
    "The GUI cannot sign in without the encrypted token store. Use the CLI in "
    "a terminal: `arri` can keep a sign-in in memory for one run."
)


def _error(message: Any) -> dict[str, Any]:
    """Make the error value for the page. The text is never empty."""
    text = str(message).strip() or "Unknown error."
    return {"ok": False, "error": text}


def _text(exc: BaseException) -> str:
    """Give the text of an exception, or its type name when it has no text."""
    return str(exc).strip() or type(exc).__name__


def _pick(source: Any, keys: tuple[str, ...]) -> dict[str, Any]:
    """Copy only the given keys of a dict. A missing key gives None."""
    data = source if isinstance(source, dict) else {}
    return {key: copy.deepcopy(data.get(key)) for key in keys}


def _has_control(text: str) -> bool:
    """Tell if text has a control character."""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def _scrub(text: str, secrets: list[str]) -> str:
    """Remove each secret text (for example the API key) from a text for the page."""
    for secret in secrets:
        if secret:
            text = text.replace(secret, "(key)")
    return text


def _scrub_value(value: Any, secrets: list[str]) -> Any:
    """Remove each secret text from each string in a value."""
    if isinstance(value, str):
        return _scrub(value, secrets)
    if isinstance(value, dict):
        return {key: _scrub_value(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub_value(item, secrets) for item in value]
    return value


def _env_value(name: str) -> str:
    """Give the value of an environment variable without white space, or ""."""
    return str(os.environ.get(name) or "").strip()


def _usable_tenant(value: str) -> bool:
    """
    Tell if a typed tenant is a GUID or a domain name (K5a).

    A domain name has 1 to 253 characters and at least one dot. Each label
    has letters, digits and hyphens, and does not start or end with a hyphen.
    """
    if _GUID.fullmatch(value):
        return True
    if not 1 <= len(value) <= 253 or "." not in value:
        return False
    return all(_DOMAIN_LABEL.fullmatch(label) for label in value.split("."))


def _without_text(text: str, value: Optional[str]) -> str:
    """Remove a value (for example a typed tenant) from a text. Case is not important."""
    if value:
        text = re.sub(re.escape(value), "(tenant)", text, flags=re.IGNORECASE)
    return text


def _gui_providers() -> list[dict[str, Any]]:
    """
    Make the provider list of the settings screen (K1c): the GUI presets
    from the packaged config/llm.json, then the custom endpoint.
    """
    presets = config_loader.packaged_llm_presets()
    found = []
    for preset_id, name in _GUI_PRESETS:
        preset = presets.get(preset_id) or {}
        url = preset.get("base_url")
        if not isinstance(url, str) or not url.strip():
            continue
        needs_key = preset.get("needs_api_key")
        found.append(
            {
                "id": preset_id,
                "name": name,
                "base_url": url.strip(),
                "needs_api_key": needs_key if isinstance(needs_key, bool) else None,
            }
        )
    found.append(dict(_CUSTOM_PROVIDER))
    return found


def _provider_of(base_url: str, providers: list[dict[str, Any]]) -> Optional[str]:
    """
    Give the provider id of an endpoint (K1c): the id of the preset with the
    same base_url (as text, without a trailing slash), else "custom", or None
    with no endpoint.
    """
    if not base_url:
        return None
    url = base_url.rstrip("/")
    for item in providers:
        preset_url = item.get("base_url")
        if isinstance(preset_url, str) and preset_url.rstrip("/") == url:
            return str(item["id"])
    return "custom"


class _GuiCore:
    """
    The state and the work of the API. Only a GuiApi object uses it.

    demo: use the demo tenant. The constructor sets ARRI_DEMO=1 in the
        process environment. analysis_api.demo_mode() reads that switch.
    save_dialog: a function that takes the suggested file name and gives the
        chosen path, or None when the user cancels. app.py gives a function
        that opens the native save dialog. Tests give a fake.
    """

    def __init__(
        self,
        demo: bool = False,
        save_dialog: Optional[Callable[[str], Optional[str]]] = None,
    ) -> None:
        if demo:
            os.environ[_demo.DEMO_ENV] = "1"
        # ARRI_DEMO=1 in the environment also starts demo mode, as for the
        # MCP server. Thus the banner and the data always agree.
        self._demo = bool(demo) or analysis_api.demo_mode()
        self._save_dialog = save_dialog
        self._lock = threading.Lock()
        self._job: dict[str, Any] = {"state": "idle", "fraction": 0.0, "message": "", "error": None}
        self._sub_ids: Optional[list[str]] = None
        self._result: Optional[dict[str, Any]] = None
        self._tenant_ids: set[str] = set()
        # The endpoints (base_url) that the user confirmed in this window
        # session. A new GuiApi object starts with none (Z3f).
        self._confirmed: set[str] = set()
        # The endpoint (base_url) of the last explain_plan() for each
        # principal id. A confirm is good only for the endpoint that the
        # confirm step showed (lead ruling E15).
        self._planned: dict[str, str] = {}

    # -----------------------------------------------------------------
    # The eight methods of CR-12 (GuiApi calls them)
    # -----------------------------------------------------------------

    def status(self) -> dict[str, Any]:
        """Tell who is signed in: user name and sign-in time. Never the tenant ID."""
        try:
            if self._demo:
                # The demo tenant has no sign-in. Do not read the real one.
                return {"ok": True, "signed_in": False, "username": None, "signed_in_at": None, "demo": True}
            state = signin.status()
            self._remember_tenant(state)
            username = state.get("username")
            signed_in_at = state.get("signed_in_at")
            return {
                "ok": True,
                "signed_in": bool(state.get("signed_in")),
                "username": str(username) if username is not None else None,
                "signed_in_at": str(signed_in_at) if signed_in_at is not None else None,
                "demo": False,
            }
        except Exception as exc:  # noqa: BLE001  (the page must get an error value)
            return _error(self._clean(f"ARRI cannot read the sign-in: {_text(exc)}"))

    def sign_in(self, tenant: Any = None) -> dict[str, Any]:
        """
        Start the browser sign-in on the worker thread. Return at once.

        tenant is optional: a tenant ID (GUID) or a domain name. Empty text
        counts as no tenant. ARRI does not keep the tenant after the job.
        """
        typed: Optional[str] = None
        try:
            if self._demo:
                return _error("Sign-in is not available in demo mode.")
            if tenant is not None:
                if not isinstance(tenant, str):
                    return _error(_TENANT_TEXT)
                typed = tenant.strip() or None
                if typed is not None and not _usable_tenant(typed):
                    # The text does not repeat the typed value (K5c).
                    return _error(_TENANT_TEXT)
            return self._start_job("signing_in", _SIGN_IN_TEXT, self._sign_in_job, (typed,))
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_without_text(_text(exc), typed)))

    def list_subscriptions(self) -> dict[str, Any]:
        """
        Give the id, name and state of each Enabled subscription, and the
        number of the visible subscriptions with another state (skipped).
        """
        try:
            with self._lock:
                if self._job["state"] in _BUSY_STATES:
                    return _error(_BUSY_TEXT)
            # In demo mode, these two calls read the demo tenant. The GUI
            # writes no scan line to stdout or stderr (K7a).
            with analysis_api.quiet_output():
                credential = analysis_api._credential()
                self._remember_tenant(credential)
                found = analysis_api._resolve_target_subscriptions(credential, None)
            subs = []
            for item in found or []:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                subs.append(
                    {
                        "id": str(item["id"]),
                        "name": str(item.get("name") or item["id"]),
                        "state": str(item.get("state") or ""),
                    }
                )
            with self._lock:
                self._sub_ids = [s["id"] for s in subs]
            return {"ok": True, "subscriptions": subs, "skipped": rbac_collector.skipped_count(found)}
        except signin.SignInError as exc:
            return _error(self._clean(f"{_text(exc)} In this window, click Sign in."))
        except Exception as exc:  # noqa: BLE001
            if isinstance(exc, RuntimeError) and str(exc).startswith(analysis_api.NO_SUBSCRIPTIONS_TEXT):
                # The shared text names CLI commands. Name GUI actions (K6a).
                # Keep the line about the skipped subscriptions (CR-22 F3).
                return _error(_GUI_NO_SUBS_TEXT + str(exc)[len(analysis_api.NO_SUBSCRIPTIONS_TEXT):])
            if isinstance(exc, AzureReadError):
                return _error(self._clean(_text(exc)))
            return _error(self._clean(f"ARRI cannot list the subscriptions: {_text(exc)}"))

    def start_scan(self, ids: Any) -> dict[str, Any]:
        """
        Start the scan of the given subscriptions on the worker thread.

        ids is the list of subscription ids. Each id must be in the last
        list_subscriptions() result.
        """
        try:
            with self._lock:
                if self._job["state"] in _BUSY_STATES:
                    return _error(_BUSY_TEXT)
                known = self._sub_ids
            if known is None:
                return _error("List the subscriptions first.")
            if not isinstance(ids, list) or not ids:
                return _error("Select at least one subscription.")
            wanted: list[str] = []
            for item in ids:
                if not isinstance(item, str) or item not in known:
                    return _error("Unknown subscription id. List the subscriptions again.")
                if item not in wanted:
                    wanted.append(item)
            return self._start_job("scanning", "Starting the scan", self._scan_job, (wanted,))
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_text(exc)))

    def progress(self) -> dict[str, Any]:
        """Give the state of the job: state, fraction, message, and error."""
        try:
            with self._lock:
                job = dict(self._job)
            # A scan message can name a scope with the tenant ID, and an
            # AI summary message names the principal. Thus clean the texts (G5).
            out = {
                "ok": True,
                "state": job["state"],
                "fraction": job["fraction"],
                "message": self._clean(str(job["message"] or "")),
            }
            if job["state"] == "error":
                out["error"] = self._clean(str(job["error"] or "The job did not complete."))
            return out
        except Exception as exc:  # noqa: BLE001
            return _error(_text(exc))

    def results(self) -> dict[str, Any]:
        """Give the result of the last scan, in the order of run_analysis."""
        try:
            with self._lock:
                result = self._result
            if result is None:
                return _error(_NO_RESULTS_TEXT)
            with self._lock:
                explained = set(result["ai"])
            principals = []
            for item in result["principals"]:
                entry = _pick(item, _PRINCIPAL_KEYS)
                entry["explained"] = item["principal_id"] in explained
                principals.append(entry)
            return self._clean_value(
                {
                    "ok": True,
                    "summary": copy.deepcopy(result["summary"]),
                    "subscriptions": copy.deepcopy(result["subscriptions"]),
                    "ranking_basis": result["ranking_basis"],
                    "principals": principals,
                    "orphaned_assignments": copy.deepcopy(result["orphaned_assignments"]),
                    "unresolved_principal_count": result["unresolved_principal_count"],
                    # False when ARRI could not write the report file (CR-22 S10).
                    "report_saved": bool(result["report_path"]),
                }
            )
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_text(exc)))

    def principal(self, principal_id: Any) -> dict[str, Any]:
        """
        Give one principal of the last scan, its assignments, and its AI
        result (null before an AI summary).
        """
        try:
            with self._lock:
                result = self._result
            if result is None:
                return _error(_NO_RESULTS_TEXT)
            item = self._find_principal(result, principal_id)
            if item is None:
                return _error(_UNKNOWN_PRINCIPAL_TEXT)
            detail = copy.deepcopy(item)
            with self._lock:
                ai = copy.deepcopy(result["ai"].get(principal_id))
            return self._clean_value(
                {
                    "ok": True,
                    "principal": detail,
                    "assignments": copy.deepcopy(detail["assignments"]),
                    "ai": ai,
                }
            )
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_text(exc)))

    def export_pdf(self) -> dict[str, Any]:
        """
        Write the PDF of the saved report to a path from the native save
        dialog. Give that path. A cancel gives the error "cancelled".
        """
        try:
            with self._lock:
                result = self._result
            if result is None:
                return _error(_NO_RESULTS_TEXT)
            report_path = result["report_path"]
            if not report_path:
                return _error(result["report_error"] or "The scan saved no report. Run the scan again.")
            if self._save_dialog is None:
                return _error("No save dialog is available.")

            suggested = Path(report_path).with_suffix(".pdf").name
            chosen = self._save_dialog(suggested)
            # pywebview can give a str or a sequence of str.
            if isinstance(chosen, (list, tuple)):
                chosen = chosen[0] if chosen else None
            if chosen is None or (isinstance(chosen, str) and not chosen.strip()):
                return {"ok": False, "error": "cancelled"}
            if not isinstance(chosen, (str, os.PathLike)):
                return _error("The save dialog gave no usable path.")

            target = Path(chosen).expanduser()
            if target.suffix.lower() != ".pdf":
                target = target.with_name(target.name + ".pdf")
                # The native panel asked about an overwrite only for the
                # chosen name, not for the name with ".pdf". Thus do not
                # overwrite a file that has the new name (G7).
                if target.exists():
                    return _error(
                        f"The file {target.name} exists. ARRI does not overwrite it. "
                        "Export again and choose a different name."
                    )
            try:
                made = Path(pdf_report.generate_pdf_report(report_path))
            except report_writer.OldReportError as exc:
                # A report of an older ARRI version (CR-17 R6).
                return _error(str(exc))
            if made.resolve() != target.resolve():
                # resolve(): a link stays a link, and its target gets the PDF.
                engine.replace_private_file(target.resolve(), made.read_bytes())
            return {"ok": True, "path": str(target)}
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot export the PDF: {_text(exc)}"))

    # -----------------------------------------------------------------
    # The seven methods of CR-13: the AI model settings and the AI summary
    # -----------------------------------------------------------------

    def model_settings(self) -> dict[str, Any]:
        """
        Give the effective AI model settings: the endpoint URL, the model,
        the type of the endpoint address, whether a key is set and where it
        comes from, and the environment variables that replace a saved value.
        Never the key.
        """
        try:
            return self._settings_value()
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot read the AI model settings: {_text(exc)}"))

    def _busy_error(self) -> dict[str, Any] | None:
        """Give the busy error while a job runs. Else give None (CR-16 R1)."""
        with self._lock:
            if self._job["state"] in _BUSY_STATES:
                return _error(_BUSY_TEXT)
        return None

    def save_model_settings(self, base_url: Any, model: Any) -> dict[str, Any]:
        """
        Save the endpoint URL and the model name in the user model settings
        file. Give the model_settings() value.
        """
        try:
            # A job uses the settings. Change nothing while it runs (CR-16 R1).
            busy = self._busy_error()
            if busy:
                return busy
            if not isinstance(base_url, str) or not isinstance(model, str):
                return _error("The endpoint URL and the model name must be text.")
            try:
                url = llm_client.usable_base_url({"base_url": base_url}, {})
            except llm_client.LLMError as exc:
                # The text of usable_base_url shows no part of the URL.
                return _error(f"The endpoint URL is not usable. {_text(exc)}")
            if not url:
                return _error("Type the endpoint URL, for example http://localhost:11434/v1.")
            name = model.strip()
            if not name:
                return _error("Type the model name.")
            if len(name) > _MAX_MODEL_LENGTH:
                return _error(f"The model name has more than {_MAX_MODEL_LENGTH} characters.")
            if _has_control(name):
                return _error("The model name has a control character. Remove it.")
            try:
                config_loader.write_user_llm_settings({"base_url": url, "model": name})
            except (OSError, ValueError) as exc:
                return _error(self._clean(f"ARRI cannot save the AI model settings: {_text(exc)}"))
            return self._settings_value()
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot save the AI model settings: {_text(exc)}"))

    def save_api_key(self, key: Any) -> dict[str, Any]:
        """Save the API key in the secret store of the operating system. Never give it back."""
        try:
            # A job uses the settings. Change nothing while it runs (CR-16 R1).
            busy = self._busy_error()
            if busy:
                return busy
            if not isinstance(key, str) or not key.strip():
                return _error("Type the API key.")
            if any(ch.isspace() for ch in key) or _has_control(key):
                return _error("The API key has a space or a control character. ARRI saved nothing.")
            if len(key) > _MAX_KEY_LENGTH:
                return _error(f"The API key has more than {_MAX_KEY_LENGTH} characters. ARRI saved nothing.")
            # Bind the key to the origin of the effective endpoint (K3a).
            try:
                base_url = llm_client.usable_base_url(config_loader.load_llm_defaults(), dict(os.environ))
            except llm_client.LLMError as exc:
                return _error(f"{_NO_ENDPOINT_FOR_KEY_TEXT} The endpoint URL is not usable. {_text(exc)}")
            origin = llm_client.endpoint_origin(base_url) if base_url else ""
            if not origin:
                return _error(_NO_ENDPOINT_FOR_KEY_TEXT)
            try:
                keystore.save_api_key(key, origin)
            except keystore.KeyStoreError as exc:
                return _error(self._clean(_scrub(_text(exc), [key])))
            return {"ok": True, "has_key": True}
        except Exception as exc:  # noqa: BLE001
            text = _scrub(_text(exc), [key] if isinstance(key, str) else [])
            return _error(self._clean(f"ARRI cannot save the API key: {text}"))

    def clear_api_key(self) -> dict[str, Any]:
        """Delete the saved API key. A missing key is not an error."""
        try:
            # A job uses the settings. Change nothing while it runs (CR-16 R1).
            busy = self._busy_error()
            if busy:
                return busy
            try:
                keystore.delete_api_key()
            except keystore.KeyStoreError as exc:
                return _error(self._clean(_text(exc)))
            return {"ok": True, "has_key": self._key_source() is not None}
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot delete the API key: {_text(exc)}"))

    def explain_plan(self, principal_id: Any) -> dict[str, Any]:
        """
        Tell what the AI summary sends for one principal, and where. Do not call
        the model. needs_confirm is true for the first one to an endpoint in
        this window session.
        """
        try:
            prepared = self._prepare_explain(principal_id)
            if "error" in prepared:
                return prepared
            plan = prepared["plan"]
            cost = plan.get("estimated_cost_usd")
            # Tell where the key goes (K3f). The key itself stays here.
            try:
                sends_key = self._key_for(prepared["base_url"]) is not None
            except keystore.KeyStoreError as exc:
                return _error(self._clean(_text(exc)))
            with self._lock:
                self._planned[principal_id] = prepared["base_url"]
            value: dict[str, Any] = {
                "ok": True,
                "endpoint": str(plan["endpoint"]),
                "is_local": bool(plan["is_local"]),
                "data_leaves_machine": bool(plan["data_leaves_machine"]),
                "input_tokens": int(sum(p["input_tokens"] for p in plan["principals"])),
                "output_tokens": int(sum(p["output_tokens"] for p in plan["principals"])),
                "estimated_cost_usd": None if cost is None else float(cost),
                "needs_confirm": prepared["needs_confirm"],
                "sends_key": sends_key,
            }
            if sends_key:
                value["key_endpoint"] = llm_client.endpoint_origin(prepared["base_url"])
            return self._clean_value(value)
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot make the plan for the AI summary: {_text(exc)}"))

    def explain(self, principal_id: Any, confirm: Any) -> dict[str, Any]:
        """
        Start the AI summary of one principal on the worker thread. Return at once.

        For an endpoint that is not confirmed in this window session, confirm
        must be exactly true, and the endpoint must be the endpoint of the
        last explain_plan() for this principal. Else nothing starts. For a
        confirmed endpoint, the call runs with no plan (lead ruling E20).
        """
        try:
            with self._lock:
                if self._job["state"] in _BUSY_STATES:
                    return _error(_BUSY_TEXT)
            prepared = self._prepare_explain(principal_id)
            if "error" in prepared:
                return prepared
            base_url = prepared["base_url"]
            if prepared["needs_confirm"]:
                if confirm is not True:
                    return _error(
                        "Confirm the endpoint first: read where the data goes, then click Send. ARRI sent nothing."
                    )
                with self._lock:
                    planned = self._planned.get(principal_id)
                if planned != base_url:
                    # The confirm step showed an other endpoint, or no
                    # endpoint (lead ruling E15).
                    return _error(
                        "The AI model endpoint changed after the confirm step. Click Summarize with AI "
                        "again to see where the data goes. ARRI sent nothing."
                    )
            args = (principal_id, prepared["report_path"], prepared["file_defaults"], prepared["env"], base_url)
            started = self._start_job("explaining", "Starting the AI summary", self._explain_job, args)
            if started.get("ok") is True and confirm is True:
                with self._lock:
                    self._confirmed.add(base_url)
            return started
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_text(exc)))

    def open_source(self, url: Any) -> dict[str, Any]:
        """
        Open one Microsoft Learn source of the results in the system browser.
        The URL must be exactly a source of the current results, or the name
        of a fixed Microsoft rule source (_RULE_SOURCES). The page holds no
        outside URL, so it gives the name.
        """
        try:
            with self._lock:
                result = self._result
            if result is None:
                return _error(_NO_RESULTS_TEXT)
            if isinstance(url, str) and url in _RULE_SOURCES:
                url = _RULE_SOURCES[url]
            elif not isinstance(url, str) or url not in self._learn_sources(result):
                return _error("ARRI opens only a Microsoft Learn source from the results.")
            if not webbrowser.open(url):
                return _error("ARRI cannot open the system browser.")
            return {"ok": True}
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot open the source: {_text(exc)}"))

    # -----------------------------------------------------------------
    # The two methods of CR-14: the model list and Sign out
    # -----------------------------------------------------------------

    def list_models(self, provider_id: Any) -> dict[str, Any]:
        """
        Get the model names of one endpoint (GET /models). provider_id is
        "ollama" (the packaged preset) or "saved" (the effective endpoint).
        The request has no RBAC data. It can run while a job runs. The
        request to the Ollama preset has no key (K12).
        """
        secrets: list[str] = []
        try:
            # The Ollama preset needs no key. Thus send no key to it, also
            # not LLM_API_KEY (K12).
            send_key = provider_id != "ollama"
            if provider_id == "ollama":
                found = [p for p in _gui_providers() if p["id"] == "ollama"]
                if not found:
                    return _error("The packaged Ollama preset has no endpoint URL. ARRI sent nothing.")
                base_url = str(found[0]["base_url"])
            elif provider_id == "saved":
                try:
                    base_url = llm_client.usable_base_url(config_loader.load_llm_defaults(), dict(os.environ))
                except llm_client.LLMError as exc:
                    return _error(f"The endpoint URL is not usable. {_text(exc)} ARRI sent nothing.")
                except (OSError, ValueError) as exc:
                    return _error(self._clean(f"ARRI cannot read the AI model settings: {_text(exc)}"))
                if not base_url:
                    return _error(f"{_NO_ENDPOINT_TEXT} ARRI sent nothing.")
            else:
                return _error("Unknown provider. Choose Ollama (local) or save a custom endpoint. ARRI sent nothing.")
            key = self._key_for(base_url) if send_key else None
            if key:
                secrets.append(key)
            models = llm_client.list_models(base_url, key)
            return {"ok": True, "models": [str(m) for m in models], "provider": provider_id}
        except (llm_client.LLMError, keystore.KeyStoreError) as exc:
            return _error(self._clean(_scrub(_text(exc), secrets)))
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_scrub(f"ARRI cannot get the model list: {_text(exc)}", secrets)))

    def sign_out(self) -> dict[str, Any]:
        """
        Sign out: the same function as `arri logout`. Clear the results, the
        subscription list and the AI summary plans of this window.
        """
        try:
            if self._demo:
                return _error("Sign-out is not available in demo mode.")
            # Set the busy state under the same lock as the check. Thus no
            # job can start while the logout runs, and a second sign_out()
            # is refused at once (K11).
            with self._lock:
                if self._job["state"] in _BUSY_STATES:
                    return _error(_BUSY_TEXT)
                self._job = {"state": "signing_out", "fraction": 0.0, "message": "Signing out.", "error": None}
            failure: Optional[BaseException] = None
            try:
                signin.logout()
            except BaseException as exc:  # noqa: BLE001  (clear the results also after a failure)
                failure = exc
            with self._lock:
                if self._job["state"] == "signing_out":
                    self._result = None
                    self._sub_ids = None
                    self._planned = {}
                    self._job = {"state": "idle", "fraction": 0.0, "message": "", "error": None}
            if failure is not None:
                return _error(self._clean(f"ARRI cannot sign out completely: {_text(failure)}"))
            return {"ok": True, "signed_in": False}
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot sign out: {_text(exc)}"))

    # -----------------------------------------------------------------
    # The AI model settings and the AI summary checks
    # -----------------------------------------------------------------

    def _key_source(self) -> Optional[str]:
        """
        Tell where the effective API key comes from: "environment", "store"
        or None. A non-empty LLM_API_KEY comes first (Z2d). A store failure
        counts as no stored key.
        """
        if _env_value("LLM_API_KEY"):
            return "environment"
        try:
            stored = keystore.load_api_key()
        except keystore.KeyStoreError:
            return None
        return "store" if stored else None

    def _key_for(self, base_url: str) -> Optional[str]:
        """
        Give the key that ARRI may send to this endpoint, or None (K3b, K3g).

        A non-empty LLM_API_KEY goes to each endpoint. The stored key goes
        only to the origin that it is bound to. A stored key with no origin
        (the CR-13 format) goes nowhere. A store failure raises KeyStoreError.
        """
        key = _env_value("LLM_API_KEY")
        if key:
            return key
        entry = keystore.load_api_key_entry()
        if not entry:
            return None
        stored, origin = entry
        target = llm_client.endpoint_origin(base_url) if base_url else ""
        if not origin or not target or origin != target:
            return None
        stored = (stored or "").strip()
        return stored or None

    def _settings_value(self) -> dict[str, Any]:
        """Make the model_settings() value. The values are the effective ones."""
        file_defaults = config_loader.load_llm_defaults()
        env = dict(os.environ)
        try:
            base_url = llm_client.usable_base_url(file_defaults, env)
        except llm_client.LLMError:
            # Show only a safe form of a URL that is not usable.
            base_url = llm_client.endpoint_for_message(llm_client.configured_base_url(file_defaults, env))
        label = None
        if base_url:
            local = llm_client.LLMConfig(base_url=base_url, model="").is_local
            label = "local address" if local else "remote"
        model = env.get("LLM_MODEL") or file_defaults.get("model") or ""
        model = model.strip() if isinstance(model, str) else ""
        source = self._key_source()
        try:
            entry = keystore.load_api_key_entry()
        except keystore.KeyStoreError:
            entry = None
        key_endpoint = entry[1] if entry else None
        target = llm_client.endpoint_origin(base_url) if base_url else ""
        providers = _gui_providers()
        return self._clean_value(
            {
                "ok": True,
                "base_url": base_url,
                "model": model,
                "endpoint_label": label,
                "has_key": source is not None,
                "key_source": source,
                "overridden_by": [name for name in _OVERRIDE_NAMES if _env_value(name)],
                "providers": providers,
                "provider": _provider_of(base_url, providers),
                "key_endpoint": key_endpoint,
                "key_matches": bool(entry and key_endpoint and target and key_endpoint == target),
            }
        )

    @staticmethod
    def _find_principal(result: dict[str, Any], principal_id: Any) -> Optional[dict[str, Any]]:
        """Give the principal of the results with this id, or None."""
        if not isinstance(principal_id, str) or not principal_id:
            return None
        for item in result["principals"]:
            if item["principal_id"] == principal_id:
                return item
        return None

    @staticmethod
    def _learn_sources(result: dict[str, Any]) -> set[str]:
        """Give each Microsoft Learn URL in the sources of the results."""
        found: set[str] = set()
        for item in result["principals"]:
            for assignment in item["assignments"]:
                for key in ("source", "classification_source"):
                    value = assignment.get(key)
                    if isinstance(value, str) and value.startswith(_LEARN_PREFIX):
                        found.add(value)
        return found

    def _prepare_explain(self, principal_id: Any) -> dict[str, Any]:
        """
        Do the checks of explain_plan() and explain(), and make the plan.

        The result is an error value, or a dict with the plan, needs_confirm
        and the inputs of the job. The configuration here has no API key:
        the plan does not need it, and the job reads it on the worker thread.
        """
        with self._lock:
            result = self._result
        if result is None:
            return _error(_NO_RESULTS_TEXT)
        if self._find_principal(result, principal_id) is None:
            return _error(_UNKNOWN_PRINCIPAL_TEXT)
        report_path = result["report_path"]
        if not report_path:
            return _error(self._clean(result["report_error"] or "The scan saved no report. Run the scan again."))

        try:
            file_defaults = config_loader.load_llm_defaults()
        except (OSError, ValueError) as exc:
            return _error(self._clean(f"ARRI cannot read the AI model settings: {_text(exc)}"))
        env = dict(os.environ)
        # The job adds the key. Do not keep it here.
        env.pop("LLM_API_KEY", None)
        try:
            if not llm_client.usable_base_url(file_defaults, env):
                return _error(_NO_ENDPOINT_TEXT)
            model = env.get("LLM_MODEL") or file_defaults.get("model") or ""
            if isinstance(model, str) and not model.strip():
                return _error(_NO_MODEL_TEXT)
            cfg = llm_client.resolve_config(file_defaults, env)
        except llm_client.LLMError as exc:
            return _error(self._clean(f"{_text(exc)} {_SETTINGS_TEXT}"))

        report = engine.load_report(report_path)
        plan = engine.enrichment_plan(report, [principal_id], cfg, mode=_EXPLAIN_MODE)
        with self._lock:
            needs_confirm = cfg.base_url not in self._confirmed
        return {
            "plan": plan,
            "needs_confirm": needs_confirm,
            "base_url": cfg.base_url,
            "report_path": report_path,
            "file_defaults": file_defaults,
            "env": env,
        }

    # -----------------------------------------------------------------
    # The jobs
    # -----------------------------------------------------------------

    def _start_job(self, state: str, message: str, target: Callable[..., None], args: tuple) -> dict[str, Any]:
        """Start one job on a new worker thread. Refuse when a job runs."""
        with self._lock:
            if self._job["state"] in _BUSY_STATES:
                return _error(_BUSY_TEXT)
            self._job = {"state": state, "fraction": 0.0, "message": message, "error": None}
            if state == "scanning":
                self._result = None
            worker = threading.Thread(
                target=self._run_job,
                args=(target, args),
                name=f"arri-gui-{state}",
                # A daemon thread does not keep the process alive after the
                # window closes (for example, a sign-in that waits).
                daemon=True,
            )
            worker.start()
        return {"ok": True}

    def _run_job(self, target: Callable[..., None], args: tuple) -> None:
        """Run a job. Each failure sets the error state. The API stays usable."""
        try:
            target(*args)
        except BaseException as exc:  # noqa: BLE001  (the job must always end)
            message = self._job_error_text(exc)
            with self._lock:
                self._job = {
                    "state": "error",
                    "fraction": self._job["fraction"],
                    "message": "",
                    "error": self._clean(message),
                }

    def _job_error_text(self, exc: BaseException) -> str:
        """Make the error text of a failed job."""
        with self._lock:
            state = self._job["state"]
        if isinstance(exc, signin.EncryptedStorageError):
            text = _text(exc)
            reason = str(getattr(exc, "reason", "") or "").strip()
            # The text of signin.EncryptedStorageError usually names the
            # cause already. Add the cause only when the text does not hold
            # it (G8).
            cause = f" The cause: {reason}" if reason and reason not in text else ""
            return f"{text}{cause} {_STORE_TEXT}"
        if state == "signing_in":
            if isinstance(exc, signin.SignInError):
                return _text(exc)
            return f"The sign-in did not complete: {_text(exc)}"
        if state == "explaining":
            if isinstance(exc, (keystore.KeyStoreError, llm_client.LLMError)):
                return _text(exc)
            return f"The AI summary did not complete: {_text(exc)}"
        if isinstance(exc, signin.SignInError):
            return f"{_text(exc)} In this window, click Sign in."
        if isinstance(exc, AzureReadError):
            # The text is for the user (CR-22 F1, F5).
            return _text(exc)
        return f"The scan did not complete: {_text(exc)}"

    def _sign_in_job(self, tenant: Optional[str]) -> None:
        """
        Do one browser sign-in. This runs on the worker thread.

        tenant is the typed tenant, or None. ARRI removes it from the error
        text (K5c), and does not keep it after the job (K5e).
        """
        try:
            state = signin.login(tenant) if tenant else signin.login()
        except BaseException as exc:  # noqa: BLE001  (the job must always end)
            message = _without_text(self._job_error_text(exc), tenant)
            with self._lock:
                self._job = {"state": "error", "fraction": 0.0, "message": "", "error": self._clean(message)}
            return
        self._remember_tenant(state)
        username = state.get("username") if isinstance(state, dict) else None
        # The user name is the user's own name. It can hold the typed
        # domain, and it can reach the page (K15).
        message = f"Signed in as {username}." if username else "Signed in."
        with self._lock:
            self._job = {"state": "done", "fraction": 1.0, "message": message, "error": None}

    def _scan_job(self, ids: list[str]) -> None:
        """Run the scan. This runs on the worker thread."""

        def on_progress(current: float, total: float, message: str) -> None:
            try:
                fraction = float(current) / (float(total) + 1.0)
            except (TypeError, ValueError, ZeroDivisionError):
                fraction = 0.0
            if not math.isfinite(fraction):
                fraction = 0.0
            # The last step of run_analysis still has work to do. Thus the
            # bar is full only when the scan is done.
            fraction = min(max(fraction, 0.0), 1.0)
            with self._lock:
                if self._job["state"] == "scanning":
                    self._job = {
                        "state": "scanning",
                        "fraction": max(fraction, self._job["fraction"]),
                        "message": str(message),
                        "error": None,
                    }

        if not self._demo:
            # Get the tenant ID from the sign-in state. The scan result can
            # hold it in each text (for example the scope of the root
            # management group), and results() and principal() remove it.
            try:
                self._remember_tenant(signin.status())
            except Exception:  # noqa: BLE001  (the scan can run without it)
                pass
        # The CLI prints the scan lines. The GUI shows only its progress bar
        # (K7a).
        with analysis_api.quiet_output():
            # The page can show more than the first principals (CR-22 S5).
            result = analysis_api.run_analysis(
                ids,
                top_n=risk_model.DETAIL_LIMIT,
                shown=risk_model.SHOWN_FIRST,
                save_report=True,
                progress=on_progress,
            )
        view = self._make_view(result)
        with self._lock:
            self._result = view
            self._job = {"state": "done", "fraction": 1.0, "message": "Scan complete.", "error": None}

    def _explain_job(
        self,
        principal_id: str,
        report_path: str,
        file_defaults: dict[str, Any],
        env: dict[str, str],
        base_url: str,
    ) -> None:
        """
        Make the AI summary of one principal. This runs on the worker thread.

        The key order is the GUI order (Z2d): a non-empty LLM_API_KEY, then
        the stored key when it is bound to this endpoint (K3b), then no key. The job removes the key from each error
        text, because an endpoint can repeat the key in its answer.
        """
        secrets: list[str] = []
        try:
            env = dict(env)
            # The stored key goes only to its own endpoint (K3b).
            key = self._key_for(base_url)
            if key:
                env["LLM_API_KEY"] = key
                secrets.append(key)
            cfg = llm_client.resolve_config(file_defaults, env)
            if cfg.base_url != base_url:
                # The settings changed after the check. Send nothing.
                raise llm_client.LLMError("The AI model settings changed. Click Summarize with AI again.")

            with self._lock:
                result = self._result
                name = ""
                item = self._find_principal(result, principal_id) if result else None
                if item is not None:
                    name = str(item.get("display_name") or "")
                self._job = {
                    "state": "explaining",
                    "fraction": 0.1,
                    "message": f"Waiting for the model ({cfg.model}) to summarize {name or 'the principal'}.",
                    "error": None,
                }

            out = engine.enrich_report(report_path, [principal_id], cfg, mode=_EXPLAIN_MODE)
            errors = out.get("errors") or {}
            if errors:
                raise llm_client.LLMError(str(errors.get(principal_id) or next(iter(errors.values()))))

            saved = None
            for entry in engine.load_report(report_path).get("principals", []):
                if entry.get("id") == principal_id:
                    saved = entry
                    break
            if saved is None:
                raise llm_client.LLMError("The report file has no result for this principal.")
            # The AI result has the insight and the model name only (I4).
            ai = {
                "summary": str(saved.get("capability_summary") or ""),
                "model": str(saved.get("ai_model") or cfg.model),
            }
            with self._lock:
                if self._result is result and result is not None:
                    result["ai"][principal_id] = _scrub_value(ai, secrets)
                self._job = {"state": "done", "fraction": 1.0, "message": "AI summary complete.", "error": None}
        except BaseException as exc:  # noqa: BLE001  (the job must always end)
            message = _scrub(self._job_error_text(exc), secrets)
            with self._lock:
                self._job = {
                    "state": "error",
                    "fraction": self._job["fraction"],
                    "message": "",
                    "error": self._clean(message),
                }

    def _make_view(self, result: dict[str, Any]) -> dict[str, Any]:
        """
        Keep only the data that the page shows.

        The fixed lists of keys remove the tenant ID (lead ruling G2). The
        order of the principals is the order of run_analysis.
        """
        summary = result.get("summary") or {}
        signed_in_as = summary.get("signed_in_as")
        if isinstance(signed_in_as, dict):
            self._remember_tenant(signed_in_as)
        if not self._tenant_ids:
            # The scan does not know the tenant ID. Then each management
            # group with a GUID name can be the tenant root group, and the
            # page masks its name (CR-17 J23).
            items = list(result.get("orphaned_assignments") or [])
            for item in result.get("principals") or []:
                if isinstance(item, dict):
                    items.extend(item.get("assignments") or [])
            self._tenant_ids.update(scope_utils.tenant_ids_in(items))
        principals = []
        for item in result.get("principals") or []:
            detail = _pick(item, _PRINCIPAL_KEYS)
            detail["assignments"] = [_pick(a, _ASSIGNMENT_KEYS) for a in (item.get("assignments") or [])]
            principals.append(detail)
        return {
            "summary": _pick(summary, _SUMMARY_KEYS),
            "subscriptions": [_pick(r, _SUBSCRIPTION_KEYS) for r in result.get("subscriptions") or []],
            "ranking_basis": risk_model.RANKING_BASIS_TEXT,
            "principals": principals,
            # An orphan with the tenant ID in its assignment ID gets the J12
            # sentence in place of its command (CR-17 J12).
            "orphaned_assignments": [
                _pick(risk_model.display_orphan(o, self._tenant_ids), _ORPHAN_KEYS)
                for o in result.get("orphaned_assignments") or []
            ],
            "unresolved_principal_count": int(result.get("unresolved_principal_count") or 0),
            "report_path": result.get("report_path"),
            "report_error": result.get("report_error"),
            # principal id -> the AI result of this session.
            "ai": {},
        }

    # -----------------------------------------------------------------
    # The tenant ID
    # -----------------------------------------------------------------

    def _remember_tenant(self, source: Any) -> None:
        """Keep the tenant ID of a status, a credential or a result, to clean texts."""
        try:
            if isinstance(source, dict):
                value = source.get("tenant_id")
            else:
                value = getattr(source, "tenant_id", None)
        except Exception:  # noqa: BLE001
            value = None
        if isinstance(value, str) and value.strip():
            self._tenant_ids.add(value.strip())

    def _clean(self, text: str) -> str:
        """
        Put "<tenant-id>" in place of each known tenant ID in a text for the
        page (CR-17 J12). Case is not important.
        """
        return scope_utils.mask_tenant(text, list(self._tenant_ids))

    def _clean_value(self, value: Any) -> Any:
        """
        Remove each known tenant ID from each string in a value (G5).

        The fixed lists of keys do not stop a tenant ID in a value. An
        example is the scope of the root management group: the name of that
        group is the tenant ID. Thus each string goes through _clean().
        """
        if isinstance(value, str):
            return self._clean(value)
        if isinstance(value, dict):
            return {key: self._clean_value(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._clean_value(item) for item in value]
        return value


# ---------------------------------------------------------------------
# The js_api object
# ---------------------------------------------------------------------

_PUBLIC = frozenset(
    (
        # CR-12 (Y2).
        "status",
        "sign_in",
        "list_subscriptions",
        "start_scan",
        "progress",
        "results",
        "principal",
        "export_pdf",
        # CR-13 (Z3).
        "model_settings",
        "save_model_settings",
        "save_api_key",
        "clear_api_key",
        "explain_plan",
        "explain",
        "open_source",
        # CR-14 (K10a).
        "list_models",
        "sign_out",
    )
)


class GuiApi:
    """
    The js_api object of the ARRI window (contract Y2, Z3, K10 and review
    fix G6).

    pywebview 6.2.1 gives the page only the public methods (names without
    "_"). But its call path, get_nested_attribute(window._js_api, name) in
    webview/util.py, does getattr for each part of any dotted name that the
    page sends. It does not check for "_". Thus the page could call, for
    example, "_lock.acquire" or "_result.__setitem__" on an object that has
    state, and go around the checks of the 17 methods.

    Thus this object has no state:
    - __slots__ = (): no instance attribute and no __dict__.
    - The 17 methods are closures over a _GuiCore object. __new__ makes
      them and puts them on a new subclass for this object only. No
      attribute holds the _GuiCore object.
    - __getattribute__ gives only the 17 methods. Each other name
      (for example __class__, __init__ or __setattr__) gives AttributeError.
      Thus get_nested_attribute finds None.
    - __dir__ gives only the 17 names.

    The limit of G6 (lead ruling): G6 covers only names on this object. A
    path through the function object of a method (for example
    "status.__func__.__closure__" or "status.__func__.__globals__.clear")
    still reaches Python state. A plain Python function cannot hide these.
    Such a call needs script in the page first. The CSP, textContent only
    and no outside URL make that hard. This is a known residual risk.

    demo: use the demo tenant. ARRI_DEMO=1 in the environment also starts
        demo mode.
    save_dialog: a function that takes the suggested file name and gives the
        chosen path, or None when the user cancels.
    """

    __slots__ = ()

    def __new__(
        cls,
        demo: bool = False,
        save_dialog: Optional[Callable[[str], Optional[str]]] = None,
    ) -> "GuiApi":
        core = _GuiCore(demo=demo, save_dialog=save_dialog)

        # Each function holds the core only in its closure.
        def status(self) -> dict[str, Any]:
            return core.status()

        def sign_in(self, tenant: Any = None) -> dict[str, Any]:
            return core.sign_in(tenant)

        def list_subscriptions(self) -> dict[str, Any]:
            return core.list_subscriptions()

        def start_scan(self, ids: Any) -> dict[str, Any]:
            return core.start_scan(ids)

        def progress(self) -> dict[str, Any]:
            return core.progress()

        def results(self) -> dict[str, Any]:
            return core.results()

        def principal(self, principal_id: Any) -> dict[str, Any]:
            return core.principal(principal_id)

        def export_pdf(self) -> dict[str, Any]:
            return core.export_pdf()

        def model_settings(self) -> dict[str, Any]:
            return core.model_settings()

        def save_model_settings(self, base_url: Any, model: Any) -> dict[str, Any]:
            return core.save_model_settings(base_url, model)

        def save_api_key(self, key: Any) -> dict[str, Any]:
            return core.save_api_key(key)

        def clear_api_key(self) -> dict[str, Any]:
            return core.clear_api_key()

        def explain_plan(self, principal_id: Any) -> dict[str, Any]:
            return core.explain_plan(principal_id)

        def explain(self, principal_id: Any, confirm: Any) -> dict[str, Any]:
            return core.explain(principal_id, confirm)

        def open_source(self, url: Any) -> dict[str, Any]:
            return core.open_source(url)

        def list_models(self, provider_id: Any) -> dict[str, Any]:
            return core.list_models(provider_id)

        def sign_out(self) -> dict[str, Any]:
            return core.sign_out()

        methods = {
            "status": status,
            "sign_in": sign_in,
            "list_subscriptions": list_subscriptions,
            "start_scan": start_scan,
            "progress": progress,
            "results": results,
            "principal": principal,
            "export_pdf": export_pdf,
            "model_settings": model_settings,
            "save_model_settings": save_model_settings,
            "save_api_key": save_api_key,
            "clear_api_key": clear_api_key,
            "explain_plan": explain_plan,
            "explain": explain,
            "open_source": open_source,
            "list_models": list_models,
            "sign_out": sign_out,
        }
        for name, func in methods.items():
            func.__doc__ = getattr(cls, name).__doc__
            func.__qualname__ = f"{cls.__qualname__}.{name}"
        window_class = type(
            cls.__name__,
            (cls,),
            {"__slots__": (), "__module__": cls.__module__, "__qualname__": cls.__qualname__, **methods},
        )
        return object.__new__(window_class)

    def __getattribute__(self, name: str) -> Any:
        """Give only the 17 methods. Each other name is not found."""
        if name in _PUBLIC:
            return object.__getattribute__(self, name)
        raise AttributeError(name)

    def __dir__(self) -> list[str]:
        return sorted(_PUBLIC)

    # The methods below give the names, the parameters and the help texts
    # of the contract. __new__ replaces each of them with a closure for each
    # object. They do not run.

    def status(self) -> dict[str, Any]:
        """Tell who is signed in: user name and sign-in time. Never the tenant ID."""
        raise NotImplementedError

    def sign_in(self, tenant: Any = None) -> dict[str, Any]:
        """
        Start the browser sign-in on the worker thread. Return at once.

        tenant is optional: a tenant ID (GUID) or a domain name. Empty text
        counts as no tenant. ARRI does not keep the tenant after the job.
        """
        raise NotImplementedError

    def list_subscriptions(self) -> dict[str, Any]:
        """
        Give the id, name and state of each Enabled subscription, and the
        number of the visible subscriptions with another state (skipped).
        """
        raise NotImplementedError

    def start_scan(self, ids: Any) -> dict[str, Any]:
        """
        Start the scan of the given subscriptions on the worker thread.

        ids is the list of subscription ids. Each id must be in the last
        list_subscriptions() result.
        """
        raise NotImplementedError

    def progress(self) -> dict[str, Any]:
        """Give the state of the job: state, fraction, message, and error."""
        raise NotImplementedError

    def results(self) -> dict[str, Any]:
        """Give the result of the last scan, in the order of run_analysis."""
        raise NotImplementedError

    def principal(self, principal_id: Any) -> dict[str, Any]:
        """
        Give one principal of the last scan, its assignments, and its AI
        result (null before an AI summary).
        """
        raise NotImplementedError

    def export_pdf(self) -> dict[str, Any]:
        """
        Write the PDF of the saved report to a path from the native save
        dialog. Give that path. A cancel gives the error "cancelled".
        """
        raise NotImplementedError

    def model_settings(self) -> dict[str, Any]:
        """
        Give the effective AI model settings: the endpoint URL, the model,
        the type of the endpoint address, whether a key is set and where it
        comes from, and the environment variables that replace a saved value.
        Never the key.
        """
        raise NotImplementedError

    def save_model_settings(self, base_url: Any, model: Any) -> dict[str, Any]:
        """
        Save the endpoint URL and the model name in the user model settings
        file. Give the model_settings() value.
        """
        raise NotImplementedError

    def save_api_key(self, key: Any) -> dict[str, Any]:
        """Save the API key in the secret store of the operating system. Never give it back."""
        raise NotImplementedError

    def clear_api_key(self) -> dict[str, Any]:
        """Delete the saved API key. A missing key is not an error."""
        raise NotImplementedError

    def explain_plan(self, principal_id: Any) -> dict[str, Any]:
        """
        Tell what the AI summary sends for one principal, and where. Do not call
        the model. needs_confirm is true for the first one to an endpoint in
        this window session.
        """
        raise NotImplementedError

    def explain(self, principal_id: Any, confirm: Any) -> dict[str, Any]:
        """
        Start the AI summary of one principal on the worker thread. Return at once.

        For an endpoint that is not confirmed in this window session, confirm
        must be exactly true, and the endpoint must be the endpoint of the
        last explain_plan() for this principal. Else nothing starts.
        """
        raise NotImplementedError

    def open_source(self, url: Any) -> dict[str, Any]:
        """
        Open one Microsoft Learn source of the results in the system browser.
        The URL must be exactly a source of the current results.
        """
        raise NotImplementedError

    def list_models(self, provider_id: Any) -> dict[str, Any]:
        """
        Get the model names of one endpoint (GET /models). provider_id is
        "ollama" (the packaged preset) or "saved" (the effective endpoint).
        The request has no RBAC data. It can run while a job runs.
        """
        raise NotImplementedError

    def sign_out(self) -> dict[str, Any]:
        """
        Sign out: the same function as `arri logout`. Clear the results, the
        subscription list and the AI summary plans of this window.
        """
        raise NotImplementedError
