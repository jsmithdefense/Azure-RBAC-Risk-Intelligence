"""
The shared engine for the AI step and for the report files.

The CLI and the MCP server both use this module. Thus the two give the same
payload, the same prompt and the same result for one report.

Read these rules before you change this module:

1. **No print() and no input().** The MCP server sends its JSON-RPC data on
   stdout, and it has no user at a keyboard. The CLI prints its own lines
   (see ai_enrichment.py). Thus this module only returns data or raises an
   error.

2. **The model sends JSON. Python makes all the text.** The previous version told
   the model to make an exact text layout. It specified the indentation, the
   empty lines and the punctuation of each title. Then it used a regular
   expression to find a JSON block in that text. This is not reliable with a
   large model, and it fails with a small local model. Now the model sends data,
   and `_render_summary_text` makes the text. Thus the result is the same after
   each analysis, and the data is easy to read.

3. **The text keeps the previous layout exactly.** `pdf_report` divides the text
   at the headings "Capability Summary:", "If Compromised:" (the insight mode
   of the GUI, CR-15) and "Recommended Actions:". The report file keeps the
   text in the field `capability_summary`. Do not change the layout. If you
   change it, you must change those two users also.

4. **A report id opens one file only.** `report_path_for` accepts only the
   exact report id form. It never opens a path that a caller gives.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import re
import stat
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .llm_client import (
    LLMConfig,
    LLMError,
    complete_json_with_usage,
    estimate_cost_usd,
    estimate_tokens,
)
from .scope_utils import extract_scope_display_name, mask_value, report_mask_ids, tenant_ids_in

# ---------------------------------------------------------------------------
# Report files
# ---------------------------------------------------------------------------

# This variable gives the folder for the report files. When it is not set,
# the folder is reports/ in the working directory.
REPORTS_DIR_ENV = "ARRI_REPORTS_DIR"

# A report id is the stem of a report file name. report_writer makes it. The
# pattern uses [0-9], not \d, because \d also accepts digits that are not
# ASCII. Use fullmatch, because "$" also accepts a newline at the end.
_REPORT_ID_RE = re.compile(r"rbac_risk_[0-9]{8}_[0-9]{6}(_[0-9]+)?")


def reports_dir() -> Path:
    """
    Give the folder for the report files. Read the environment at each call.

    A "~" at the start of ARRI_REPORTS_DIR is the home folder. An MCP client
    often starts the server without a shell, and then no shell expands it.
    """
    value = os.environ.get(REPORTS_DIR_ENV, "").strip()
    if value:
        return Path(value).expanduser()
    return Path.cwd() / "reports"


def report_path_for(report_id: str) -> Path:
    """
    Give the path of the report file for one report id.

    The id must have the exact form rbac_risk_YYYYMMDD_HHMMSS, with an optional
    _N at the end. Any other value raises ValueError. Thus a caller cannot use
    the id to open a different file. If the file does not exist, the function
    raises FileNotFoundError.
    """
    if not isinstance(report_id, str) or not _REPORT_ID_RE.fullmatch(report_id):
        raise ValueError(
            f"report_id {report_id!r} is not valid. A report id has the form "
            "rbac_risk_YYYYMMDD_HHMMSS or rbac_risk_YYYYMMDD_HHMMSS_N."
        )
    path = reports_dir() / f"{report_id}.json"
    if not path.is_file():
        raise FileNotFoundError(f"No report {report_id} is in {reports_dir()}.")
    return path


def load_report(report_path: str | Path) -> dict[str, Any]:
    """Read one report file. Return the JSON data."""
    return json.loads(Path(report_path).read_text(encoding="utf-8"))


def subscription_names(report: dict[str, Any]) -> dict[str, str]:
    """Give subscription id -> subscription name from the report metadata."""
    return {
        sub["id"]: sub["name"]
        for sub in report.get("metadata", {}).get("subscriptions_analyzed", [])
    }


# Each save reads the file, changes it and writes it. This lock makes the
# three steps one step for the threads of this process. Without it, two saves
# at the same time can lose the result of one of them.
_SAVE_LOCK = threading.Lock()


def save_enrichment(
    report_path: str | Path,
    results: dict[str, tuple[str, list]],
    model: Optional[str] = None,
) -> None:
    """
    Write the summaries and the remediation actions into the report file.

    results: principal id -> (capability_summary, remediation_actions). The
    function reads the file again, changes only the fields of these
    principals, and writes the file.

    model: the name of the model that made the results. When the caller
    gives it, each of these principals gets it as ai_model. The PDF shows
    it. When the caller gives no model, the function removes an ai_model
    from an earlier run of these principals, because that name is not
    correct for the new text.

    The function writes a temporary file in the same folder, then moves it
    over the report with os.replace. Thus a failure during the write leaves
    the old report complete.
    """
    # A relative path is relative to the working directory. report_writer
    # gives that path.
    report_file = Path(report_path)
    with _SAVE_LOCK:
        data = load_report(report_file)
        for principal in data.get("principals", []):
            pid = principal.get("id", "")
            if pid in results:
                summary_text, actions = results[pid]
                principal["capability_summary"] = summary_text
                principal["remediation_actions"] = actions
                if model:
                    principal["ai_model"] = model
                else:
                    principal.pop("ai_model", None)
        _replace_file(report_file, json.dumps(data, indent=2))


def _replace_file(target: Path, text: str) -> None:
    """Write text to target through a temporary file and os.replace."""
    handle, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=target.parent
    )
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as tmp:
            tmp.write(text)
        # mkstemp makes the file with mode 0600. Keep the mode of the report.
        os.chmod(tmp_name, stat.S_IMODE(os.stat(target).st_mode))
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# The prompt and the model answer
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """You are a cloud security analyst specializing in Azure RBAC risk interpretation.

You receive JSON describing one Azure principal and its role assignments. Return ONLY a JSON object with exactly these three keys:

{
  "capability_summary": [
    "3 to 5 plain English sentences describing what this principal can actually do across the environment. Focus on operational impact and realistic abuse potential. Do not just restate role names."
  ],
  "recommended_actions": [
    {
      "priority": "CRITICAL | HIGH | MEDIUM | LOW",
      "effort": "Low | Medium | High",
      "title": "Short imperative title",
      "why": "One sentence tying this to a specific risk in the input.",
      "steps": ["Specific Azure-native step", "Another step"],
      "validation": "One concrete verifiable check."
    }
  ],
  "remediation_actions": [
    {
      "priority": "CRITICAL",
      "effort": "Low",
      "title": "Matches a recommended_actions title",
      "action_type": "remove_role_assignment | convert_to_pim_eligible | manual_review_required",
      "parameters": {
        "principal_id": "exact principal_id from the input",
        "principal_type": "exact principal_type from the input",
        "role_name": "exact role_name from the input",
        "scope": "exact full scope path from the input",
        "subscription_id": "exact subscription_id from the input",
        "subscription_name": "exact subscription_name from the input"
      },
      "validation": {
        "type": "role_assignment_absent",
        "description": "How to verify success."
      }
    }
  ]
}

Rules:
- Give 3 to 5 recommended_actions.
- Steps must be Azure-native and specific: exact portal paths such as Subscription > Access control (IAM), az CLI commands, or Microsoft Entra PIM workflows. Reference the actual role names, scopes, subscription names, and principal name from the input.
- Prefer least-privilege fixes: PIM eligible assignments, narrower scope, dedicated admin groups, just-in-time access.
- PIM eligible assignments are not possible for service principals or managed identities. They cannot do the activation steps. If principal_type is "ServicePrincipal" or "ManagedIdentity", never use "convert_to_pim_eligible" and never recommend PIM eligibility. Recommend removal, a narrower role, or a narrower scope instead.
- PIM eligible assignments need a Microsoft Entra ID P2 or Microsoft Entra ID Governance license. Say so when you recommend one.
- Produce one remediation_actions entry per recommended action whose type can be mapped.
- Use action_type "remove_role_assignment" to remove a permanent assignment, "convert_to_pim_eligible" to make an assignment PIM eligible, and "manual_review_required" for anything else.
- For "manual_review_required", omit "parameters" and "validation" and include a top-level "description" with plain instructions instead.
- validation.type must be "role_assignment_absent" for remove_role_assignment, otherwise "manual".
- Copy principal_id, scope, and subscription_id EXACTLY from the input. Never invent or abbreviate an identifier.
- Return only the JSON object. No prose, no markdown fence, no commentary."""

# The plan uses this number as the estimated output size of one principal. A
# full JSON plan is larger than the previous text.
OUTPUT_TOKENS_PER_PRINCIPAL = 900

# The prompt of the insight mode (CR-15). The GUI uses it. The CLI and the
# MCP server use SYSTEM_PROMPT. The model gives only what the principal can
# do and what an attacker can do with it. It gives no action.
INSIGHT_PROMPT = """You are a cloud security analyst specializing in Azure RBAC risk interpretation.

You receive JSON describing one Azure principal and its role assignments. Return ONLY a JSON object with exactly these two keys:

{
  "capability_summary": [
    "3 to 5 plain English sentences describing what this principal can actually do across the environment. Do not just restate role names."
  ],
  "if_compromised": [
    "2 to 4 items. Each item names one role_name and one scope from the input, and says what an attacker who controls this principal could do with that assignment."
  ]
}

Rules:
- Use only the input. Do not add facts that are not in the input.
- Give no recommendations, no remediation, no steps and no commands. Describe what is possible, not what to change.
- Do not add recommended_actions, remediation_actions or action_type keys.
- Make no claim about business impact. You have no business data.
- Copy role names, scope paths, subscription names and the principal name EXACTLY from the input. Never invent or abbreviate an identifier.
- Return only the JSON object. No prose, no markdown fence, no commentary."""

# The plan uses this number as the estimated output size of one principal in
# the insight mode. The insight reply is smaller than the full reply.
OUTPUT_TOKENS_PER_INSIGHT = 400

# The modes of the AI step. "full" is the mode of the CLI and the MCP server.
# "insight" is the mode of the GUI (CR-15).
_MODES = ("full", "insight")
# The mode of the model call that runs now. enrich_report sets it for each
# call, and enrich_principal_detail reads it. A context variable has one
# value for each thread. Thus a GUI job on its worker thread does not change
# the mode of an other thread. The default is the full mode of the CLI.
_MODE: contextvars.ContextVar[str] = contextvars.ContextVar("arri_enrich_mode", default="full")

# Each tenant ID that the scan knows, for the model payload (CR-17 J33).
# None means the IDs that the assignments of one principal show. The
# parameters of enrich_principal do not change. Thus the IDs go through
# this variable, as the mode does.
_TENANT_IDS: contextvars.ContextVar[Optional[frozenset]] = contextvars.ContextVar("arri_tenant_ids", default=None)


@contextlib.contextmanager
def tenant_mask(tenant_ids: Optional[Iterable[str]]) -> Iterator[None]:
    """Set the tenant IDs of the model payload for the calls in the block (CR-17 J33)."""
    value = None if tenant_ids is None else frozenset(t for t in tenant_ids if t)
    token = _TENANT_IDS.set(value)
    try:
        yield
    finally:
        _TENANT_IDS.reset(token)
_NO_IF_COMPROMISED = "No if-compromised analysis was returned."


def _check_mode(mode: Any) -> None:
    """Raise ValueError when mode is not a known mode."""
    if mode not in _MODES:
        raise ValueError(f"mode {mode!r} is not valid. Use 'full' or 'insight'.")


# This is the sort order. The prompt tells the model to set a priority, but the
# tool does not obey the model's sequence. Python sorts the actions. Thus a small
# model has one less opportunity to make an error.
_PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_VALID_EFFORT = {"low": "Low", "medium": "Medium", "high": "High"}


def _normalize_action(action: Any) -> dict[str, Any] | None:
    """
    Change one recommended action to the correct shape. Remove the action if it
    is not usable.

    A model can send an unknown priority. It can send a text string where a list
    is necessary. It can omit a field. The tool must continue in these
    conditions. Thus the function corrects what it can, and removes the rest.
    """
    if not isinstance(action, dict):
        return None

    title = str(action.get("title") or "").strip()
    if not title:
        return None

    priority = str(action.get("priority") or "MEDIUM").strip().upper()
    if priority not in _PRIORITY_ORDER:
        priority = "MEDIUM"

    effort = _VALID_EFFORT.get(str(action.get("effort") or "").strip().lower(), "Medium")

    steps = action.get("steps") or []
    if isinstance(steps, str):
        steps = [steps]
    steps = [str(s).strip() for s in steps if str(s).strip()]

    return {
        "priority": priority,
        "effort": effort,
        "title": title,
        "why": str(action.get("why") or "").strip(),
        "steps": steps,
        "validation": str(action.get("validation") or "").strip(),
    }


# Learn: "you can't create eligible role assignments for applications, service
# principals, or managed identities". Azure gives a managed identity the
# principal type ServicePrincipal. The type ManagedIdentity is also here,
# because older ARRI data names it.
# Source: https://learn.microsoft.com/azure/role-based-access-control/pim-integration
PIM_SOURCE = "https://learn.microsoft.com/azure/role-based-access-control/pim-integration"
_NO_PIM_PRINCIPAL_TYPES = frozenset({"ServicePrincipal", "ManagedIdentity"})
PIM_LICENSE_REQUIREMENT = "Microsoft Entra ID P2 or Microsoft Entra ID Governance license"
_NO_PIM_DESCRIPTION = (
    "PIM eligible assignments cannot be created for service principals or managed "
    "identities, because they cannot do the activation steps. Remove the "
    "assignment, or give a narrower role or a narrower scope. Source: " + PIM_SOURCE
)


def sanitize_remediation_actions(actions: list, principal_type: str) -> list[dict]:
    """
    Correct the PIM advice of the model before the tool keeps it.

    - A non-dict item is removed.
    - For a service principal or a managed identity, each
      convert_to_pim_eligible action becomes manual_review_required. The
      description tells that eligible assignments are not possible.
    - For other principal types, a convert_to_pim_eligible action stays. It
      gets "requires" with the license that PIM needs.
    - All other actions stay as they are.
    """
    out: list[dict] = []
    for action in actions or []:
        if not isinstance(action, dict):
            continue

        if action.get("action_type") != "convert_to_pim_eligible":
            out.append(action)
            continue

        if principal_type in _NO_PIM_PRINCIPAL_TYPES:
            # A manual_review_required action has no parameters and no
            # validation. See SYSTEM_PROMPT.
            changed = {
                k: v for k, v in action.items() if k not in ("parameters", "validation")
            }
            changed["action_type"] = "manual_review_required"
            changed["description"] = _NO_PIM_DESCRIPTION
            out.append(changed)
            continue

        kept = dict(action)
        kept["requires"] = PIM_LICENSE_REQUIREMENT
        out.append(kept)

    return out


def _text_items(value: Any) -> list[str]:
    """
    Give the non-empty text items of a model value. A string is one item.
    None or a value that is not a list gives no item.
    """
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [str(item).strip() for item in value if item is not None and str(item).strip()]


def _capability_lines(data: dict[str, Any]) -> list[str]:
    """
    Make the "Capability Summary:" part of the report text. Each bullet has
    an empty line after it. The full mode and the insight mode use this part.
    """
    lines: list[str] = ["Capability Summary:"]
    # This is the code of the full mode before CR-15. Do not change it: the
    # CLI text must stay the same (I7).
    bullets = data.get("capability_summary") or []
    if isinstance(bullets, str):
        bullets = [bullets]
    rendered_bullets = [str(b).strip() for b in bullets if str(b).strip()]
    if not rendered_bullets:
        rendered_bullets = ["No capability summary was returned."]
    for bullet in rendered_bullets:
        lines.append(f"- {bullet}")
        lines.append("")
    return lines


def _render_insight_text(data: dict[str, Any]) -> str:
    """
    Make the report text of the insight mode (CR-15, I3).

    The text is the "Capability Summary:" part of the full mode, then
    "If Compromised:" with one "- " line for each item. The layout of the
    two parts is the same. The function ignores the action keys of the
    reply. `pdf_report._split_ai_sections` knows the two headings.
    """
    lines = _capability_lines(data)
    items = _text_items(data.get("if_compromised"))
    if not items:
        items = [_NO_IF_COMPROMISED]
    lines.append("If Compromised:")
    for item in items:
        lines.append(f"- {item}")
        lines.append("")
    return "\n".join(lines).rstrip()


def _render_summary_text(data: dict[str, Any]) -> str:
    """
    Make the report text from the JSON that the model sends.

    The layout is the same layout that the prompt previously specified. This is
    intentional. `pdf_report._split_ai_sections` divides the text at these
    headings, and the report file keeps the result. Python makes the text here.
    Thus the result is the same after each analysis, and it does not depend on
    the model.
    """
    lines = _capability_lines(data)

    actions = [
        normalized
        for normalized in (_normalize_action(a) for a in (data.get("recommended_actions") or []))
        if normalized
    ]
    actions.sort(key=lambda a: _PRIORITY_ORDER[a["priority"]])

    if actions:
        lines.append("Recommended Actions:")
        lines.append("")
        for idx, action in enumerate(actions, 1):
            lines.append(f"{idx}. [{action['priority']} | Effort: {action['effort']}] {action['title']}")
            lines.append("")
            if action["why"]:
                lines.append("   Why")
                lines.append("")
                lines.append(f"   {action['why']}")
                lines.append("")
            if action["steps"]:
                lines.append("   Steps")
                lines.append("")
                for step_no, step in enumerate(action["steps"], 1):
                    lines.append(f"     {step_no}. {step}")
                lines.append("")
            if action["validation"]:
                lines.append("   Validation")
                lines.append("")
                lines.append(f"   {action['validation']}")
                lines.append("")

    return "\n".join(lines).rstrip()


# ---------------------------------------------------------------------------
# Payload, plan and model calls
# ---------------------------------------------------------------------------


def build_principal_payload(
    report_principal: dict[str, Any],
    sub_id_to_name: dict[str, str],
    tenant_ids: Optional[Iterable[str]] = None,
) -> dict[str, Any]:
    """
    Make the JSON data that describes one principal. Send it to the model.

    The input is one entry of the "principals" list of a report. Do not change
    the keys or their order. The order changes the JSON text that goes to the
    model, and the token estimate.

    tenant_ids: each tenant ID that the scan knows (report_mask_ids of the
    report, CR-17 J33). Each field of the payload, the names included, gets
    "<tenant-id>" in place of them. None means the IDs that the assignments
    of this principal show.
    """
    assignment_payloads = []
    for a in report_principal.get("assignments", []):
        scope_display = a.get("scope_display_name") or extract_scope_display_name(a["scope"], a["scope_type"])
        assignment_payloads.append(
            {
                "assignment_id": a.get("assignment_id", ""),
                "role_name": a["role"],
                "classification_bucket": a["classification"],
                "access_tier": a.get("access_tier"),
                "triggering_action": a.get("triggering_action") or "N/A",
                "basis": a.get("basis"),
                "source": a.get("source"),
                "scope_display_name": scope_display,
                "scope": a["scope"],
                "scope_type": a["scope_type"],
                "subscription_id": a["subscription_id"],
                "subscription_name": sub_id_to_name.get(a["subscription_id"], a["subscription_id"]),
                "direct_user": a.get("direct_user"),
            }
        )

    # The facts of the ranking (CR-17 E1). ARRI gives no score to the model.
    payload = {
        "principal_id": report_principal["id"],
        "principal_name": report_principal["name"],
        "principal_type": report_principal["type"],
        "rank": report_principal.get("rank"),
        "resolution": report_principal.get("resolution"),
        "access_tier": report_principal.get("access_tier"),
        "breadth": report_principal.get("breadth"),
        "spread": report_principal.get("spread"),
        "access_summary": report_principal.get("access_summary"),
        "capabilities": report_principal.get("capabilities"),
        "assignments": assignment_payloads,
    }
    # The model never gets the tenant ID (CR-17 J18). Each text gets
    # "<tenant-id>" in place of it. The keys do not change.
    if tenant_ids is None:
        tenant_ids = tenant_ids_in(report_principal.get("assignments") or [])
    return mask_value(payload, tenant_ids)


def select_principals(
    report: dict[str, Any],
    principal_ids: Optional[list[str]],
) -> list[dict[str, Any]]:
    """
    Give the report principals for a list of ids, in the order of the list.

    None means each principal in the report, in report order. A repeated id
    counts one time. An id that is not in the report raises ValueError, and
    the error names the id.
    """
    principals = report.get("principals", [])
    if principal_ids is None:
        return list(principals)

    by_id: dict[str, dict[str, Any]] = {}
    for p in principals:
        by_id.setdefault(p.get("id", ""), p)

    unknown = [pid for pid in principal_ids if pid not in by_id]
    if unknown:
        raise ValueError(f"These principal ids are not in the report: {', '.join(map(str, unknown))}")

    selected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pid in principal_ids:
        if pid in seen:
            continue
        seen.add(pid)
        selected.append(by_id[pid])
    return selected


def enrichment_plan(
    report: dict[str, Any],
    principal_ids: Optional[list[str]],
    cfg: LLMConfig,
    mode: str = "full",
) -> dict[str, Any]:
    """
    Tell what the AI step will send, and where. Do not call the model.

    The result shows the endpoint, whether the endpoint is in your network
    (is_local), whether the data goes out of this machine
    (data_leaves_machine), the estimated size of each request and the
    estimated cost. Show it to the user before any data goes to the model.

    mode "full" uses SYSTEM_PROMPT and OUTPUT_TOKENS_PER_PRINCIPAL. mode
    "insight" uses INSIGHT_PROMPT and OUTPUT_TOKENS_PER_INSIGHT (CR-15, I2).
    An other mode raises ValueError.
    """
    _check_mode(mode)
    prompt = INSIGHT_PROMPT if mode == "insight" else SYSTEM_PROMPT
    output_per_principal = OUTPUT_TOKENS_PER_INSIGHT if mode == "insight" else OUTPUT_TOKENS_PER_PRINCIPAL
    sub_id_to_name = subscription_names(report)
    tenant_ids = report_mask_ids(report)
    planned = []
    total_input = 0
    total_output = 0

    for p in select_principals(report, principal_ids):
        payload_text = json.dumps(build_principal_payload(p, sub_id_to_name, tenant_ids), ensure_ascii=True)
        input_tokens = estimate_tokens(prompt) + estimate_tokens(payload_text)
        output_tokens = output_per_principal
        total_input += input_tokens
        total_output += output_tokens
        planned.append(
            {
                "id": p["id"],
                "name": p["name"],
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
            }
        )

    cost = estimate_cost_usd(cfg, total_input, total_output)
    return {
        "endpoint": cfg.describe_endpoint(),
        "model": cfg.model,
        "is_local": cfg.is_local,
        # A model server in your network is local, but the data still goes
        # out of this machine. Only a loopback endpoint is on this machine.
        # ARRI does not know where that server sends the data next.
        "data_leaves_machine": not cfg.is_loopback,
        "principals": planned,
        "estimated_cost_usd": None if cost is None else float(cost),
    }


def _remove_key(value: Any, key: str) -> Any:
    """
    Replace the API key with "(key)" in each string of a value. Go into
    each dict, list and tuple. The other values do not change.
    """
    if isinstance(value, str):
        return value.replace(key, "(key)")
    if isinstance(value, dict):
        return {name: _remove_key(item, key) for name, item in value.items()}
    if isinstance(value, list):
        return [_remove_key(item, key) for item in value]
    if isinstance(value, tuple):
        return tuple(_remove_key(item, key) for item in value)
    return value


def enrich_principal_detail(
    report_principal: dict[str, Any],
    sub_id_to_name: dict[str, str],
    cfg: LLMConfig,
) -> dict[str, Any]:
    """
    Do one model call for one principal. Return the result with its numbers.

    This is the only function in the package that calls the model. The
    function does not change the report file. A model error raises LLMError.

    The mode comes from _MODE (see enrich_report). The parameters of this
    function do not change, because the CLI and the tests use them. Mode
    "full" sends SYSTEM_PROMPT and keeps the remediation actions. Mode
    "insight" sends INSIGHT_PROMPT (CR-15, I3). Then the summary is the
    insight text, the actions are an empty list, and the function ignores
    the action keys of the reply.

    The result has these keys:
    - summary: the summary text.
    - actions: the remediation actions after the sanitizer.
    - raw_action_count: the number of items in the remediation_actions list
      of the model, bad items included.
    - kept_action_count: the number of actions after the sanitizer.
    - changed_action_count: the number of kept actions that the sanitizer
      changed.
    - usage: the usage object of the reply, or None.
    - seconds: the time of the model call.
    """
    insight = _MODE.get() == "insight"
    # The tenant IDs of the scan come from _TENANT_IDS (CR-17 J33).
    payload = build_principal_payload(report_principal, sub_id_to_name, _TENANT_IDS.get())
    payload_text = json.dumps(payload, ensure_ascii=True, indent=2)

    started = time.perf_counter()
    data, usage = complete_json_with_usage(cfg, INSIGHT_PROMPT if insight else SYSTEM_PROMPT, payload_text)
    seconds = time.perf_counter() - started

    if insight:
        # The insight mode keeps no action. It ignores recommended_actions
        # and remediation_actions in the reply (I3).
        summary_text = _render_insight_text(data)
        raw_actions: list = []
    else:
        summary_text = _render_summary_text(data)
        raw_actions = data.get("remediation_actions")
        raw_actions = raw_actions if isinstance(raw_actions, list) else []
    actions = sanitize_remediation_actions(raw_actions, report_principal.get("type", ""))

    # The sanitizer keeps each dict item, in the same order. Thus the kept
    # action at position n comes from the dict item at position n.
    raw_dicts = [a for a in raw_actions if isinstance(a, dict)]
    changed = sum(1 for before, after in zip(raw_dicts, actions) if before != after)

    # An endpoint can repeat the API key in its reply. Remove the key from
    # the summary and from each string of the actions here, where the model
    # result is made. Thus no caller (GUI, CLI or MCP) can save it in the
    # report or show it (lead rulings E17 and E21).
    key = cfg.api_key if isinstance(cfg.api_key, str) else ""
    if key.strip():
        summary_text = _remove_key(summary_text, key)
        actions = _remove_key(actions, key)

    return {
        "summary": summary_text,
        "actions": actions,
        "raw_action_count": len(raw_actions),
        "kept_action_count": len(actions),
        "changed_action_count": changed,
        "usage": usage,
        "seconds": seconds,
    }


def enrich_principal(
    report_principal: dict[str, Any],
    sub_id_to_name: dict[str, str],
    cfg: LLMConfig,
) -> tuple[str, list]:
    """
    Do one model call for one principal. Return (summary text, actions).

    The CLI and enrich_report both use this function. The model call is in
    enrich_principal_detail. A model error raises LLMError.
    """
    detail = enrich_principal_detail(report_principal, sub_id_to_name, cfg)
    return detail["summary"], detail["actions"]


def enrich_report(
    report_path: str | Path,
    principal_ids: Optional[list[str]],
    cfg: LLMConfig,
    mode: str = "full",
) -> dict[str, Any]:
    """
    Do the AI step for the principals of one report file. Write the result.

    None means each principal in the report. Any error of one principal goes
    into "errors", and the other principals continue. The function never
    raises because of one principal. It writes each result into the file
    before the next model call starts. A principal without a result does not
    change the file. Each result also stores cfg.model as ai_model.

    mode "full" is the mode of the CLI and the MCP server. mode "insight" is
    the mode of the GUI (CR-15, I3): the text is the insight text, and
    remediation_actions is an empty list. An other mode raises ValueError
    before the first model call.
    """
    _check_mode(mode)
    report = load_report(report_path)
    sub_id_to_name = subscription_names(report)
    selected = select_principals(report, principal_ids)
    tenant_ids = report_mask_ids(report)

    results: dict[str, tuple[str, list]] = {}
    errors: dict[str, str] = {}
    for p in selected:
        pid = p["id"]
        # Any error of one principal goes into "errors". The next principal
        # continues. An LLMError message is for the user, so keep it as it
        # is. For other errors, add the error type.
        try:
            # Set the mode only for this call. Thus the mode does not stay
            # for a later call on this thread.
            token = _MODE.set(mode)
            try:
                with tenant_mask(tenant_ids):
                    result = enrich_principal(p, sub_id_to_name, cfg)
            finally:
                _MODE.reset(token)
        except LLMError as exc:
            errors[pid] = str(exc) or type(exc).__name__
            continue
        except Exception as exc:
            errors[pid] = f"{type(exc).__name__}: {exc}"
            continue

        # Save each result before the next model call. Thus a later failure
        # cannot lose this result.
        try:
            save_enrichment(report_path, {pid: result}, model=cfg.model)
        except Exception as exc:
            errors[pid] = f"The result could not be saved to {report_path}: {type(exc).__name__}: {exc}"
            continue
        results[pid] = result

    return {
        "enriched": list(results),
        "errors": errors,
        "summaries": {pid: summary for pid, (summary, _) in results.items()},
    }
