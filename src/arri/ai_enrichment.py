"""
AI enrichment for the CLI. This module asks the user and prints the result.

The module does not depend on one supplier. The endpoint, the model and the
credential come from config/llm.json and from the environment. Refer to
arri/llm_client.py. A remote service and a local model server use the same code.
There is no special condition for one or the other. Thus a company can use its
own endpoint, and the RBAC data stays in its network.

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
    missing_settings,
    resolve_config,
    without_user_info,
)


def _select_principals(
    top_principals: list[Any],
    principal_names: dict[tuple[str, str], str],
) -> list[Any]:
    print()
    print("AI ENRICHMENT SELECTION")
    print("=" * 90)
    for idx, p in enumerate(top_principals, 1):
        name = principal_names.get((p.principal_id, p.principal_type), p.principal_id)
        print(f"{idx}. {name} | Severity = {p.cumulative_severity} | Score = {p.cumulative_score}")

    print()
    print("Select principals to enrich:")
    print("  - Enter comma-separated numbers (e.g., 1,3,5)")
    print("  - Enter 0 for all")
    print("  - Enter S to skip")
    raw = input("> ").strip()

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

    confirm = input("Proceed with AI enrichment? [y/N]: ").strip().lower()
    return confirm == "y"

# The CLI prints this line when no endpoint is configured. It is one line. It
# names the setting for a local Ollama server, because that needs no key.
NO_MODEL_LINE = (
    "No AI model is configured, so the AI step is skipped. "
    "To use a local Ollama server, set LLM_BASE_URL=http://localhost:11434/v1 "
    "and LLM_MODEL=<model>."
)


def model_setup_note() -> str | None:
    """
    Give the note about the AI model for the start of a scan, or None.

    The note is one line that starts with "Note:". It names only the
    settings that are missing. It is None when nothing is missing. The note
    never shows the value of LLM_API_KEY. It shows the endpoint without the
    user-info part. It shows no part of an endpoint that has an @ after
    that removal, because such an endpoint can hold a password.
    """
    env = dict(os.environ)
    try:
        file_defaults = load_llm_defaults()
    except (OSError, ValueError) as exc:
        return f"Note: AI enrichment unavailable: {' '.join(str(exc).split())}"

    missing = missing_settings(file_defaults, env)
    if not missing:
        return None
    if "LLM_BASE_URL" in missing:
        names = "LLM_BASE_URL and LLM_MODEL" if "LLM_MODEL" in missing else "LLM_BASE_URL"
        return (
            "Note: no AI model is configured. The scan, the scores and the report do "
            "not need a model. ARRI skips the AI summaries and the remediation "
            f"actions. To use a model, set {names}. A hosted endpoint also needs "
            "LLM_API_KEY."
        )

    parts: list[str] = []
    if "LLM_MODEL" in missing:
        parts.append("LLM_MODEL is not set, so ARRI skips the AI summaries and the remediation actions.")
    if "LLM_API_KEY" in missing:
        endpoint = without_user_info(configured_base_url(file_defaults, env))
        shown = "" if "@" in endpoint else f" {endpoint}"
        parts.append(f"LLM_API_KEY is not set, and the AI endpoint{shown} is remote.")
        if "LLM_MODEL" not in missing:
            parts.append("The AI step asks before it continues without a key.")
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
       endpoint and ask the user. Continue only if the user types y.
    5. Ask the user to select principals. Then show the endpoint and ask
       for consent.

    Thus the user selects principals only when the configuration is usable.
    """
    env = dict(os.environ)
    try:
        file_defaults = load_llm_defaults()
    except (OSError, ValueError) as exc:
        print(f"AI enrichment unavailable: {exc}")
        return

    if not configured_base_url(file_defaults, env):
        print(NO_MODEL_LINE)
        return

    try:
        cfg = resolve_config(file_defaults, env)
    except LLMError as exc:
        print(f"AI enrichment unavailable: {exc}")
        return

    # missing_settings also makes the note at the start of a scan. Thus the
    # note and this question agree.
    if "LLM_API_KEY" in missing_settings(file_defaults, env):
        print(f"The AI endpoint {cfg.base_url} is remote, and LLM_API_KEY is not set.")
        if input("Continue without a key? [y/N]: ").strip().lower() != "y":
            print("AI enrichment skipped.")
            return

    selected = _select_principals(top_principals, principal_names)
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

    if not _confirm_endpoint(plan):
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
        principal_name = planned["name"]
        print(f"[{idx}/{total}] Enriching {principal_name} ...")

        try:
            summary_text, actions = engine.enrich_principal(by_id[planned["id"]], sub_id_to_name, cfg)
        except LLMError as exc:
            print(f"  Error enriching {principal_name}: {exc}")
            continue

        enrichment[planned["id"]] = (summary_text, actions)

        if not quiet:
            print(summary_text)
            if actions:
                print(f"  -> Generated {len(actions)} structured remediation action(s).")
            print()

    if not enrichment:
        print("No AI capability summaries were generated.")
        return

    try:
        engine.save_enrichment(report_path, enrichment)
        print(f"Updated report with capability summaries: {report_path}")
    except Exception as exc:
        print(f"Failed to append summaries to report JSON: {exc}")
