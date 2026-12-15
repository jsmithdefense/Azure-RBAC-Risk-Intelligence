"""
The API that the GUI page calls through the pywebview bridge.

pywebview gives each public method of the js_api object to the page.
GuiApi is the js_api object. It has only the eight methods of the contract
and no state. _GuiCore holds the state and does the work (see GuiApi for
the reason).

These are the design rules:

1. This module does not import pywebview. Thus the tests can use the API
   without a window.
2. Each public method gives JSON-safe data and never raises to the page. An
   error is {"ok": False, "error": "<message>"}.
3. The sign-in and the scan are jobs. A job runs on one worker thread. One
   lock makes sure that only one job runs at a time. The page polls
   progress() to see the state of the job.
4. The API calls ARRI through module attributes (signin.status,
   signin.login, analysis_api.run_analysis, pdf_report.generate_pdf_report).
   This is the code that the MCP server also uses. Thus the GUI has no scan
   logic of its own, and a test can replace each part.
5. No method takes a file path, a URL or code from the page. export_pdf()
   gets the target path from the native save dialog on the Python side.
6. No value holds the tenant ID. The data goes through fixed lists of keys,
   and each string of results(), principal() and the error texts is cleaned
   of the known tenant ID.
"""

from __future__ import annotations

import copy
import math
import os
import re
import shutil
import threading
from pathlib import Path
from typing import Any, Callable, Optional

from .. import analysis_api, config_loader, pdf_report, risk_model, signin
from .. import demo as _demo

# The keys that the page gets. They are the same as the success shapes of
# tests/gui/fake_api.js (lead ruling G3).
_SUB_KEYS = ("id", "name", "state")
_SUMMARY_KEYS = (
    "subscriptions_analyzed",
    "total_assignments",
    "unique_roles_assigned",
    "principals_found",
    "ai_enrichment",
)
_RANKING_KEYS = ("id", "name", "total_score", "assignment_count", "principal_count")
_PRINCIPAL_KEYS = (
    "principal_id",
    "display_name",
    "principal_type",
    "severity",
    "cumulative_score",
    "assignment_count",
    "riskiest_role",
    "group_member_count",
)
_ASSIGNMENT_KEYS = (
    "role_name",
    "classification",
    "score",
    "severity",
    "triggering_action",
    "basis",
    "source",
    "classification_source",
    "scope",
    "scope_type",
    "scope_display_name",
    "subscription_id",
)

_BUSY_STATES = ("signing_in", "scanning")
_BUSY_TEXT = "A job is running. Wait for it to end."
_NO_RESULTS_TEXT = "No results. Run a scan first."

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

    # -----------------------------------------------------------------
    # The eight methods of the contract (GuiApi calls them)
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

    def sign_in(self) -> dict[str, Any]:
        """Start the browser sign-in on the worker thread. Return at once."""
        try:
            if self._demo:
                return _error("Sign-in is not available in demo mode.")
            return self._start_job("signing_in", _SIGN_IN_TEXT, self._sign_in_job, ())
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_text(exc)))

    def list_subscriptions(self) -> dict[str, Any]:
        """Give the id, name and state of each visible subscription."""
        try:
            with self._lock:
                if self._job["state"] in _BUSY_STATES:
                    return _error(_BUSY_TEXT)
            # In demo mode, these two calls read the demo tenant.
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
            return {"ok": True, "subscriptions": subs}
        except signin.SignInError as exc:
            return _error(self._clean(f"{_text(exc)} In this window, click Sign in."))
        except Exception as exc:  # noqa: BLE001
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
            out = {
                "ok": True,
                "state": job["state"],
                "fraction": job["fraction"],
                "message": job["message"],
            }
            if job["state"] == "error":
                out["error"] = job["error"] or "The job did not complete."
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
            return self._clean_value(
                {
                    "ok": True,
                    "summary": copy.deepcopy(result["summary"]),
                    "subscription_risk_ranking": copy.deepcopy(result["ranking"]),
                    "scoring_basis": result["scoring_basis"],
                    "principals": [_pick(p, _PRINCIPAL_KEYS) for p in result["principals"]],
                }
            )
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(_text(exc)))

    def principal(self, principal_id: Any) -> dict[str, Any]:
        """Give one principal of the last scan and its assignments."""
        try:
            with self._lock:
                result = self._result
            if result is None:
                return _error(_NO_RESULTS_TEXT)
            if not isinstance(principal_id, str) or not principal_id:
                return _error("Unknown principal id.")
            for item in result["principals"]:
                if item["principal_id"] == principal_id:
                    detail = copy.deepcopy(item)
                    return self._clean_value(
                        {"ok": True, "principal": detail, "assignments": copy.deepcopy(detail["assignments"])}
                    )
            return _error("Unknown principal id.")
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
            made = Path(pdf_report.generate_pdf_report(report_path))
            if made.resolve() != target.resolve():
                shutil.copyfile(made, target)
            return {"ok": True, "path": str(target)}
        except Exception as exc:  # noqa: BLE001
            return _error(self._clean(f"ARRI cannot export the PDF: {_text(exc)}"))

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
                return f"{_text(exc)} You can also sign in with `arri login` in a terminal."
            return f"The sign-in did not complete: {_text(exc)}"
        if isinstance(exc, signin.SignInError):
            return f"{_text(exc)} In this window, click Sign in."
        return f"The scan did not complete: {_text(exc)}"

    def _sign_in_job(self) -> None:
        """Do one browser sign-in. This runs on the worker thread."""
        state = signin.login()
        self._remember_tenant(state)
        username = state.get("username") if isinstance(state, dict) else None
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
        result = analysis_api.run_analysis(ids, save_report=True, progress=on_progress)
        view = self._make_view(result)
        with self._lock:
            self._result = view
            self._job = {"state": "done", "fraction": 1.0, "message": "Scan complete.", "error": None}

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
        principals = []
        for item in result.get("principals") or []:
            detail = _pick(item, _PRINCIPAL_KEYS)
            detail["assignments"] = [_pick(a, _ASSIGNMENT_KEYS) for a in (item.get("assignments") or [])]
            principals.append(detail)
        return {
            "summary": _pick(summary, _SUMMARY_KEYS),
            "ranking": [_pick(r, _RANKING_KEYS) for r in result.get("subscription_risk_ranking") or []],
            "scoring_basis": self._scoring_basis(),
            "principals": principals,
            "report_path": result.get("report_path"),
            "report_error": result.get("report_error"),
        }

    @staticmethod
    def _scoring_basis() -> str:
        """Give the line that says the weights are ARRI's judgment."""
        try:
            custom = config_loader.load_risk_config().custom_weights
        except Exception:  # noqa: BLE001  (the line is still true)
            custom = False
        return risk_model.scoring_label(risk_model.scoring_metadata(custom))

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
        """Remove each known tenant ID from a text for the page. Case is not important."""
        for tenant in list(self._tenant_ids):
            text = re.sub(re.escape(tenant), "(tenant)", text, flags=re.IGNORECASE)
        return text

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
        "status",
        "sign_in",
        "list_subscriptions",
        "start_scan",
        "progress",
        "results",
        "principal",
        "export_pdf",
    )
)


class GuiApi:
    """
    The js_api object of the ARRI window (contract Y2 and review fix G6).

    pywebview 6.2.1 gives the page only the public methods (names without
    "_"). But its call path, get_nested_attribute(window._js_api, name) in
    webview/util.py, does getattr for each part of any dotted name that the
    page sends. It does not check for "_". Thus the page could call, for
    example, "_lock.acquire" or "_result.__setitem__" on an object that has
    state, and go around the checks of the eight methods.

    Thus this object has no state:
    - __slots__ = (): no instance attribute and no __dict__.
    - The eight methods are closures over a _GuiCore object. __new__ makes
      them and puts them on a new subclass for this object only. No
      attribute holds the _GuiCore object.
    - __getattribute__ gives only the eight methods. Each other name
      (for example __class__, __init__ or __setattr__) gives AttributeError.
      Thus get_nested_attribute finds None.
    - __dir__ gives only the eight names.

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

        def sign_in(self) -> dict[str, Any]:
            return core.sign_in()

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

        methods = {
            "status": status,
            "sign_in": sign_in,
            "list_subscriptions": list_subscriptions,
            "start_scan": start_scan,
            "progress": progress,
            "results": results,
            "principal": principal,
            "export_pdf": export_pdf,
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
        """Give only the eight methods. Each other name is not found."""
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

    def sign_in(self) -> dict[str, Any]:
        """Start the browser sign-in on the worker thread. Return at once."""
        raise NotImplementedError

    def list_subscriptions(self) -> dict[str, Any]:
        """Give the id, name and state of each visible subscription."""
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
        """Give one principal of the last scan and its assignments."""
        raise NotImplementedError

    def export_pdf(self) -> dict[str, Any]:
        """
        Write the PDF of the saved report to a path from the native save
        dialog. Give that path. A cancel gives the error "cancelled".
        """
        raise NotImplementedError
