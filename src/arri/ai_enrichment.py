"""
AI enrichment for the CLI. This module asks the user and prints the result.

The module does not depend on one supplier. The endpoint, the model and the
credential come from config/llm.json and from the environment. Refer to
arri/llm_client.py. A remote service and a local model server use the same code.
There is no special condition for one or the other. Thus a company can use its
own endpoint. ARRI cannot know where that endpoint sends the data next.

The work is in arri/engine.py: the payload, the plan, the model call, the text
of the summary and the PIM corrections. The MCP server uses the same engine.
This module adds only the questions to the user and the printed lines. Do not
change the printed lines. The stage 3a pin tests hold them.

SYSTEM_PROMPT and the text functions stay importable from this module, because
older code and tests import them from here.
"""

from __future__ import annotations

import os
from typing import Any

from . import engine
from .config_loader import load_llm_defaults
from .engine import (  # noqa: F401  (older code imports these names from here)
    PIM_LICENSE_REQUIREMENT,
    PIM_SOURCE,
    SYSTEM_PROMPT,
    _normalize_action,
    _render_summary_text,
    sanitize_remediation_actions,
)
from .llm_client import (
    LLMError,
    configured_base_url,
    endpoint_for_message,
    missing_settings,
    resolve_config,
    usable_base_url,
)
from .risk_model import report_tenant_ids
from .scope_utils import mask_tenant


def _select_principals(
    top_principals: list[Any],
    principal_names: dict[tuple[str, str], str],
) -> list[Any]:
    print()
    print("AI ENRICHMENT SELECTION")
    print("=" * 90)
    for idx, p in enumerate(top_principals, 1):
        name = principal_names.get((p.principal_id, p.principal_type), p.principal_id)
        # The rank and the access summary come from the ranking (CR-17 C1).
        print(f"{idx}. {name} | Rank = {p.rank} | {p.access_summary}")

    print()
    print("Select principals to enrich:")
    print("  - Enter comma-separated numbers (e.g., 1,3,5)")
    print("  - Enter 0 for all")
    print("  - Enter S to skip")
    try:
        raw = input("> ").strip()
    except EOFError:
        # End of input (a closed stdin) counts as S.
        print()
        raw = "S"

    if not raw or raw.upper() == "S":
        return []
    if raw == "0":
        return list(top_principals)

    selected: list[Any] = []
    seen: set[int] = set()
    for token in [t.strip() for t in raw.split(",") if t.strip()]:
        try:
            idx = int(token)
        except ValueError:
            continue
        if idx < 1 or idx > len(top_principals):
            continue
        zero_idx = idx - 1
        if zero_idx in seen:
            continue
        seen.add(zero_idx)
        selected.append(top_principals[zero_idx])

    return selected


def _confirm_endpoint(plan: dict[str, Any]) -> bool:
    """
    Show the endpoint and the estimated size. Then ask the user to agree.

    The endpoint line is necessary. The user must see where the RBAC data goes,
    and must know if the data goes out of the machine. Show this before you send
    any data.

    Return True only if the user types y.
    """
    print()
    print("AI ENRICHMENT ENDPOINT")
    print("=" * 90)
    print(f"  {plan['endpoint']}")
    if not plan["is_local"]:
        print("  Note: principal names, role names, and scope paths will be sent to this endpoint.")
    print()
    print("Estimated size per selected principal:")
    for p in plan["principals"]:
        print(f"  - {p['name']}: ~{p['input_tokens']} input tok + ~{p['output_tokens']} output tok")

    total_cost = plan["estimated_cost_usd"]
    print()
    if total_cost is None:
        reason = "local endpoint" if plan["is_local"] else f"no price configured for {plan['model']}"
        print(f"Estimated cost: none ({reason})")
    else:
        print(
            f"Total estimated cost ({plan['model']}, "
            f"{len(plan['principals'])} principal(s)): ${total_cost:.6f}"
        )

    try:
        confirm = input("Proceed with AI enrichment? [y/N]: ").strip().lower()
    except EOFError:
        # End of input (a closed stdin) counts as N.
        print()
        confirm = "n"
    return confirm == "y"

# The CLI prints this line when no endpoint is configured. It is one line. It
# names the setting for a local Ollama server, because that needs no key.
NO_MODEL_LINE = (
    "No AI model is configured, so the AI step is skipped. "
    "To use a local Ollama server, set LLM_BASE_URL=http://localhost:11434/v1 "
    "and LLM_MODEL=<model>."
)


def _error_line(exc: BaseException) -> str:
    """Give the text of an error on one line. An error with no text gives its type name."""
    return " ".join(str(exc).split()) or type(exc).__name__


def model_setup_note() -> str | None:
    """
    Give the note about the AI model for the start of a scan, or None.

    The note is one line that starts with "Note:". It is None when nothing
    is missing and the configuration is usable. These are the notes:
    - No endpoint: the note says that no AI model is configured.
    - An endpoint is set and it is not usable (usable_base_url raises
      LLMError): "AI enrichment unavailable" and the text of that error,
      with or without a model.
    - An endpoint and a model are set, but the configuration is not usable
      (resolve_config raises LLMError): the same note with that error.
    - A setting is missing: the note names only the settings that are
      missing.
    The AI step prints the same error text as an "unavailable" note.
    - Each other error: "AI enrichment unavailable" and the error text.

    The function never raises an Exception, because the note must never
    stop a scan. It does not catch Ctrl-C. The note never shows the value
    of LLM_API_KEY. It shows the endpoint in the form of
    endpoint_for_message: no user-info part, no query part and no fragment.
    """
    try:
        return _model_setup_note()
    except Exception as exc:  # noqa: BLE001  (the note must never stop a scan)
        return f"Note: AI enrichment unavailable: {_error_line(exc)}"


def _model_setup_note() -> str | None:
    """Make the note of model_setup_note. This function can raise."""
    env = dict(os.environ)
    file_defaults = load_llm_defaults()
    # The AI step does the same examinations in the same order. Thus the
    # note and the AI step give the same error. model_setup_note makes the
    # "unavailable" note from an LLMError of these two calls.
    endpoint_is_set = bool(usable_base_url(file_defaults, env))
    missing = missing_settings(file_defaults, env)
    if endpoint_is_set and "LLM_MODEL" not in missing:
        resolve_config(file_defaults, env)
    if not missing:
        return None
    if "LLM_BASE_URL" in missing:
        names = "LLM_BASE_URL and LLM_MODEL" if "LLM_MODEL" in missing else "LLM_BASE_URL"
        return (
            "Note: no AI model is configured. The scan, the ranking and the report do "
            "not need a model. ARRI skips the AI summaries and the remediation "
            f"actions. To use a model, set {names}. A hosted endpoint also needs "
            "LLM_API_KEY."
        )

    parts: list[str] = []
    if "LLM_MODEL" in missing:
        parts.append("LLM_MODEL is not set, so ARRI skips the AI summaries and the remediation actions.")
    if "LLM_API_KEY" in missing:
        endpoint = endpoint_for_message(configured_base_url(file_defaults, env))
        shown = f" {endpoint}" if endpoint else ""
        parts.append(f"LLM_API_KEY is not set, and the AI endpoint{shown} is remote.")
        if "LLM_MODEL" not in missing:
            parts.append("Set LLM_API_KEY.")
    return "Note: " + " ".join(parts)


def run_ai_enrichment(
    report_path: str,
    top_principals: list[Any],
    principal_names: dict[tuple[str, str], str],
    selected_subs: list[dict[str, str]],
    quiet: bool = False,
) -> None:
    """
    Do the AI step of the CLI.

    This is the order:
    1. Read the model configuration. If it cannot be read, print the error
       and return.
    2. If no endpoint is configured, print NO_MODEL_LINE and return.
    3. Make the configuration (resolve_config). If it is not usable, for
       example with no model, print the error and return.
    4. If the endpoint is remote and LLM_API_KEY is not set, show the
       endpoint and ask the user. Continue only if the user types y. The
       line shows the endpoint in the form of endpoint_for_message.
    5. Ask the user to select principals. Then show the endpoint and ask
       for consent.

    Thus the user selects principals only when the configuration is usable.
    Each error of steps 1 to 3 stops only the AI step. The questions of the
    CLI that come after the AI step still come. Ctrl-C is not caught here.
    """
    env = dict(os.environ)
    try:
        file_defaults = load_llm_defaults()
        cfg = resolve_config(file_defaults, env) if usable_base_url(file_defaults, env) else None
        # missing_settings also makes the note at the start of a scan. Thus
        # the note and the question about the key agree.
        ask_about_key = cfg is not None and "LLM_API_KEY" in missing_settings(file_defaults, env)
    except Exception as exc:  # noqa: BLE001  (an error here must stop only the AI step)
        print(f"AI enrichment unavailable: {_error_line(exc)}")
        return

    if cfg is None:
        print(NO_MODEL_LINE)
        return

    if ask_about_key:
        print(f"The AI endpoint {endpoint_for_message(cfg.base_url)} is remote, and LLM_API_KEY is not set.")
        try:
            answer = input("Continue without a key? [y/N]: ").strip().lower()
        except EOFError:
            # End of input (a closed stdin) counts as N.
            print()
            answer = "n"
        if answer != "y":
            print("AI enrichment skipped.")
            return

    # Each text of the AI step shows "<tenant-id>" in place of each tenant
    # ID that the scan knows (CR-17 J33). The report file holds them.
    try:
        tenant_ids = report_tenant_ids(engine.load_report(report_path))
    except Exception:  # noqa: BLE001  (the report error comes again below)
        tenant_ids = set()
    shown_names = {key: mask_tenant(name, tenant_ids) for key, name in principal_names.items()}

    selected = _select_principals(top_principals, shown_names)
    if not selected:
        print("AI enrichment skipped.")
        return

    # The engine reads the principals from the report file. report_writer
    # wrote the file from the same principals, so the data is the same.
    try:
        report = engine.load_report(report_path)
        ids = [p.principal_id for p in selected]
        plan = engine.enrichment_plan(report, ids, cfg)
    except (OSError, ValueError) as exc:
        print(f"AI enrichment unavailable: {exc}")
        return
    tenant_ids = tenant_ids | report_tenant_ids(report)
    shown_plan = {
        **plan,
        "principals": [{**p, "name": mask_tenant(p["name"], tenant_ids)} for p in plan["principals"]],
    }

    if not _confirm_endpoint(shown_plan):
        print("AI enrichment cancelled.")
        return

    if not quiet:
        print()
        print("AI ENRICHMENT SUMMARY")
        print("=" * 90)

    sub_id_to_name = {sub["id"]: sub["name"] for sub in selected_subs}
    by_id = {p["id"]: p for p in engine.select_principals(report, ids)}
    enrichment: dict[str, tuple[str, list]] = {}
    total = len(plan["principals"])

    for idx, planned in enumerate(plan["principals"], 1):
        principal_name = mask_tenant(planned["name"], tenant_ids)
        print(f"[{idx}/{total}] Enriching {principal_name} ...")

        try:
            # The model payload gets the same mask (CR-17 J18, J33).
            with engine.tenant_mask(tenant_ids):
                summary_text, actions = engine.enrich_principal(by_id[planned["id"]], sub_id_to_name, cfg)
        except LLMError as exc:
            print(mask_tenant(f"  Error enriching {principal_name}: {exc}", tenant_ids))
            continue

        enrichment[planned["id"]] = (summary_text, actions)

        if not quiet:
            print(mask_tenant(summary_text, tenant_ids))
            if actions:
                print(f"  -> Generated {len(actions)} structured remediation action(s).")
            print()

    if not enrichment:
        print("No AI capability summaries were generated.")
        return

    try:
        engine.save_enrichment(report_path, enrichment, model=cfg.model)
        print(f"Updated report with capability summaries: {report_path}")
    except Exception as exc:
        print(f"Failed to append summaries to report JSON: {exc}")
