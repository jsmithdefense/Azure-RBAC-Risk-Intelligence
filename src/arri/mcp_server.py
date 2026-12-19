"""
This is the MCP server. It gives the Azure RBAC access analysis as five tools, one
resource and one prompt. No tool changes Azure.

The server uses the fastmcp library. It does not use the official `mcp` SDK
directly. There are three reasons:
1. fastmcp installs the `mcp` SDK. Thus fastmcp is a layer above the official
   SDK. It is not a different product, and the protocol is the same.
2. `Context.report_progress(progress, total, message)` is available. The
   analysis tool needs it, because the analysis can take 120 seconds. A tool
   that returns a dict also gets structuredContent automatically.
3. `Context.elicit` is available, for a later tool that must ask the user to
   agree.

No tool changes Azure. That is intentional. ARRI has no code that writes to
Azure (CR-18), and the server never builds an AuthorizationManagementClient. Three
tools write local files only:
- azure_rbac_analyze saves a report file. It uses the same writer as the CLI.
- azure_rbac_enrich sends report data to the configured AI model, and writes
  the result into the report file. It makes no model call when dry_run is
  true (the default).
- azure_rbac_export_pdf makes a PDF from a report file.
The files go to ARRI_REPORTS_DIR, or to reports/ in the working directory.
A report_id names one report file. The engine accepts only the exact report
id form. Thus a client cannot use it to open a different file.

The server never opens a browser. The tools that read Azure use the sign-in
that `arri login` saved (see signin.py). With no valid sign-in, they return a
tool error that tells the user to do `arri login`.

The prompt access_insight gives the AI insight instructions and the data of
a report to the client's own model. It makes no model call (CR-18 K6).

The server sends the list of classifications in three places: the server
instructions, the description of each tool, and the resource
azure-rbac://taxonomy. This is intentional. A client that sees only one
classification at a time will invent a classification that does not exist. If
the server sends the full list, the client cannot do this.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
from pathlib import Path
from typing import Annotated, Any, Callable, Optional

from fastmcp import Context, FastMCP
from fastmcp.exceptions import PromptError, ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__, engine
from .analysis_api import explain_role as _explain_role
from .analysis_api import demo_mode as _demo_mode
from .analysis_api import run_analysis as _run_analysis
from .config_loader import LLM_CONFIG_ENV, load_llm_defaults
from .llm_client import LLMConfig, LLMError, operator_base_url, resolve_config
from .main import AzureReadError
from .pdf_report import generate_pdf_report
from .report_writer import OldReportError, check_report_format
from .risk_model import (
    CAPABILITY_BUCKETS,
    RANKING_BASIS_TEXT,
    TIER_BUCKETS,
    TIER_LABELS,
    TIER_ORDER,
    TIER_SOURCE,
    access_tier,
    display_orphan,
)
from .scope_utils import mask_value, report_mask_ids

# The server puts this text in the instructions and in each tool description.
# Thus the full list goes to the client with each initialize and tools/list.
_BUCKET_LIST = ", ".join(CAPABILITY_BUCKETS)
_VOCABULARY_NOTE = (
    f"Role classifications are a closed set of exactly {len(CAPABILITY_BUCKETS)} "
    f"values: {_BUCKET_LIST}. Never report a classification outside this list; "
    "read the azure-rbac://taxonomy resource or call azure_rbac_explain_role if "
    "you need a role's classification."
)

# Each tool declares these hints. No tool is destructive, because no tool
# changes Azure or deletes a file. A tool that reads Azure or calls the AI
# model uses an outside system, so its world is open.
_READ_ONLY_TOOL = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    openWorldHint=True,
)

# azure_rbac_analyze reads Azure and writes a local report file.
_ANALYZE_TOOL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    openWorldHint=True,
)

# azure_rbac_enrich sends data to the model and changes the report file. Two
# calls give two different model answers, so it is not idempotent.
_ENRICH_TOOL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=True,
)

# azure_rbac_export_pdf reads a local file and writes a local file only.
_EXPORT_TOOL = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    openWorldHint=False,
)

# This variable limits the number of principals in one azure_rbac_enrich
# call. Not set means no limit.
MAX_PRINCIPALS_ENV = "ARRI_MCP_MAX_PRINCIPALS"

# The version is given here. If it is not given, the handshake shows the
# version of the MCP library as the version of the server.
mcp = FastMCP(
    name="arri",
    version=__version__,
    instructions=(
        "Azure RBAC access analysis. Enumerates role assignments, classifies "
        "roles by what their permissions actually allow, and ranks principals "
        "by their access. The rank keys are the tier (change access, then "
        "full control, then change access that a condition limits, then "
        "other, then read only), the breadth (the widest scope of that tier) and the spread "
        "(the number of scopes at that tier and breadth). "
        "Equal keys give an equal rank. It also lists the assignments of "
        "deleted principals (Identity not found). "
        "Use azure_rbac_most_access for 'who has the most access', azure_rbac_analyze "
        "for a full tenant picture (it saves a local report and returns its "
        "report_id), and azure_rbac_explain_role to understand a single role. "
        "With a report_id, azure_rbac_enrich adds AI summaries (call it with "
        "dry_run=true first and show the plan to the user), "
        "azure_rbac_export_pdf makes a PDF, and the access_insight prompt "
        "gives the data to your own model. These tools never modify Azure; "
        "they only read it and write local report files.\n\n"
        + _VOCABULARY_NOTE
    ),
)


@mcp.resource(
    "azure-rbac://taxonomy",
    name="capability_taxonomy",
    description=(
        "The complete set of role capability classifications this server can "
        "return, each with its meaning and its access tier. Also the list of "
        "the tiers, and the Microsoft source of change_access and full_control. "
        "The classification read_only gets the tier read_only only when each "
        "action of the role ends with /read and no action names a key, a secret "
        "or a token or has a wildcard (except */read and "
        "Microsoft.Authorization/*/read); else its tier is other. "
        "Use this to interpret any 'classification' or 'access_tier' field."
    ),
    mime_type="application/json",
)
def capability_taxonomy() -> dict[str, Any]:
    """Send the full list of classifications and the tier of each one."""
    return {
        "classifications": [
            {"name": bucket, "description": description, "access_tier": access_tier(bucket)}
            for bucket, description in CAPABILITY_BUCKETS.items()
        ],
        # The tiers, the most access first (CR-17 A1). Each bucket that is
        # not named here is tier "other". The limited tier has no bucket,
        # because it comes from a condition (CR-20 N14). The tier read_only
        # has no bucket, because it also needs the basis (CR-22 R3).
        "tiers": [
            {"name": tier, "label": TIER_LABELS[tier], "bucket": TIER_BUCKETS.get(tier)}
            for tier in TIER_ORDER
        ],
        "tier_source": TIER_SOURCE,
        "ranking_basis": RANKING_BASIS_TEXT,
    }


def _default_subscription_ids(subscription_id: Optional[str]) -> Optional[list[str]]:
    """
    Change one optional subscription id to the list that the API needs.

    If the argument is empty, the function uses AZURE_SUBSCRIPTION_ID. Thus you
    can limit the server to one subscription with the configuration. None means
    all the subscriptions that you can see. Demo mode ignores
    AZURE_SUBSCRIPTION_ID, because a real ID is not in the demo tenant.
    """
    if subscription_id and subscription_id.strip():
        return [subscription_id.strip()]

    if _demo_mode():
        return None

    env_sub = os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip()
    return [env_sub] if env_sub else None


def _progress_reporter(ctx: Context):
    """
    Make a function that reports progress. The function is safe in a thread.

    `run_analysis()` operates in a worker thread, because `asyncio.to_thread`
    starts it. But `ctx.report_progress` is a coroutine, and it belongs to the
    event loop. `run_coroutine_threadsafe` connects the two. Thus the progress
    goes from the worker to the client, and no thread touches the loop
    incorrectly.

    You must call this function from a loop that operates, that is, from a tool
    coroutine.
    """
    loop = asyncio.get_running_loop()

    def report(current: float, total: float, message: str) -> None:
        asyncio.run_coroutine_threadsafe(
            ctx.report_progress(progress=current, total=total, message=message),
            loop,
        )

    return report


def _with_clear_errors(function: Callable[..., dict[str, Any]], *args: Any, **kwargs: Any) -> dict[str, Any]:
    """
    Call the function. Change an AzureReadError to a ToolError (CR-22 F2, F5).

    For another exception, the MCP library writes the traceback to the log.
    That traceback has the Azure message, which can hold object IDs.
    """
    try:
        return function(*args, **kwargs)
    except AzureReadError as exc:
        raise ToolError(str(exc)) from exc


def _mask_tenant_ids(result: dict[str, Any]) -> dict[str, Any]:
    """
    Give a copy of a run_analysis result with "<tenant-id>" in place of each
    tenant ID (CR-21 Q3).

    The MCP client can send the result to a model provider. run_analysis
    keeps the full values, because the GUI and the report file need them.
    """
    tenant_ids = report_mask_ids(
        {
            "metadata": {"tenant_id": (result["summary"].get("signed_in_as") or {}).get("tenant_id")},
            "principals": result["principals"],
            "orphaned_assignments": result["orphaned_assignments"],
        }
    )
    # display_orphan reads the full assignment ID. Thus it runs before the
    # mask of the other data.
    orphans = [display_orphan(o, tenant_ids) for o in result["orphaned_assignments"]]
    return mask_value({**result, "orphaned_assignments": orphans}, tenant_ids)


@mcp.tool(
    name="azure_rbac_analyze",
    annotations=_ANALYZE_TOOL,
    description=(
        "Run a full RBAC access analysis across Azure subscriptions. It only "
        "reads Azure. Returns the tenant summary, the subscriptions (owner "
        "counts and Microsoft-rule flags), the role classifications, the "
        "ranked principals and the assignments of deleted principals. It also saves a local "
        "report file with the returned principals and returns its report_id "
        "and report_path. Use the report_id with azure_rbac_enrich, "
        "azure_rbac_export_pdf and the access_insight prompt. Takes 30-120 "
        "seconds. "
        + _VOCABULARY_NOTE
    ),
)
async def azure_rbac_analyze(
    ctx: Context,
    subscription_id: Annotated[
        Optional[str],
        Field(description="Subscription to analyze. Omit to analyze all visible subscriptions."),
    ] = None,
    top_n: Annotated[
        int,
        Field(ge=1, le=100, description="How many principals to return, in rank order: the tier, then the breadth, then the spread."),
    ] = 10,
    resolve_names: Annotated[
        bool,
        Field(description="Check each principal in Microsoft Graph: the display name, and if the principal still exists. Without it, ARRI lists no deleted principals."),
    ] = True,
) -> dict[str, Any]:
    """Full RBAC analysis. Read Azure, and save a local report file."""
    await ctx.info("Starting Azure RBAC analysis")

    result = await asyncio.to_thread(
        _with_clear_errors,
        _run_analysis,
        _default_subscription_ids(subscription_id),
        top_n=top_n,
        resolve_names=resolve_names,
        progress=_progress_reporter(ctx),
        save_report=True,
    )

    summary = result["summary"]
    await ctx.info(
        f"Analyzed {summary['subscriptions_analyzed']} subscription(s), "
        f"{summary['total_assignments']} assignments. Report: {result['report_id']}"
    )
    return _mask_tenant_ids(result)


@mcp.tool(
    name="azure_rbac_most_access",
    annotations=_READ_ONLY_TOOL,
    description=(
        "Return the principals with the most access across all accessible "
        "subscriptions, in rank order. The rank keys are the tier (change "
        "access, then full control, then change access that a condition "
        "limits, then other, then read only), then the breadth (the widest "
        "scope of that tier: root, management group, subscription, resource "
        "group, resource), then the spread (the number of scopes at that tier "
        "and breadth). Microsoft defines the tiers change access and full "
        "control, and the scope hierarchy. The limited tier, the read only "
        "tier and tier before scope are ARRI's choice. ARRI ranks by a "
        "condition only when the condition is a list of the roles that the "
        "holder can assign. ARRI ranks standing access that is assigned "
        "directly: it does not expand groups (it does not count group "
        "members), and it does not read PIM eligible assignments or deny "
        "assignments. Use this to "
        "answer 'who has too much access'. Each "
        "returned assignment carries a classification. Read-only. "
        + _VOCABULARY_NOTE
    ),
)
async def azure_rbac_most_access(
    ctx: Context,
    limit: Annotated[
        int,
        Field(ge=1, le=100, description="How many principals to return."),
    ] = 10,
    subscription_id: Annotated[
        Optional[str],
        Field(description="Restrict to one subscription. Omit for all visible subscriptions."),
    ] = None,
) -> dict[str, Any]:
    """The principals with the most access. Read-only."""
    await ctx.info(f"Finding the {limit} principals with the most access")

    # This is the analysis of azure_rbac_analyze, with no report file. Thus
    # the two tools always agree on the ranks.
    result = await asyncio.to_thread(
        _with_clear_errors,
        _run_analysis,
        _default_subscription_ids(subscription_id),
        top_n=limit,
        resolve_names=True,
        progress=_progress_reporter(ctx),
    )
    result = _mask_tenant_ids(result)

    out: dict[str, Any] = {
        "principals": result["principals"],
        # The list can be shorter than the scan (CR-22 S11).
        "principals_found": result["summary"]["principals_found"],
        "subscriptions_skipped": result["summary"]["subscriptions_skipped"],
        # The notice of CR-20 N5, or None.
        "condition_note": result["summary"]["condition_note"],
    }
    # Outside demo mode, tell the client which account the analysis used.
    if "signed_in_as" in result["summary"]:
        out["signed_in_as"] = result["summary"]["signed_in_as"]
    return out


@mcp.tool(
    name="azure_rbac_explain_role",
    annotations=_READ_ONLY_TOOL,
    description=(
        "Explain what a specific Azure role can actually do: its capability "
        "classification, full permission set, and a plain-English summary. "
        "Fast -- does not run a full analysis. Read-only. "
        + _VOCABULARY_NOTE
    ),
)
async def azure_rbac_explain_role(
    ctx: Context,
    role_name: Annotated[
        str,
        Field(description="Role display name, for example 'Contributor' or 'User Access Administrator'."),
    ],
    subscription_id: Annotated[
        Optional[str],
        Field(description="Subscription to resolve the role definition against. Defaults to the first visible subscription."),
    ] = None,
) -> dict[str, Any]:
    """Explain a single role. Read-only."""
    await ctx.info(f"Looking up role: {role_name}")

    subs = _default_subscription_ids(subscription_id)
    return await asyncio.to_thread(
        _with_clear_errors,
        _explain_role,
        role_name,
        subs[0] if subs else None,
    )


def _report_path(report_id: str) -> Path:
    """Give the report file for a report_id. Change each error to a ToolError."""
    try:
        return engine.report_path_for(report_id)
    except (ValueError, FileNotFoundError) as exc:
        raise ToolError(str(exc)) from exc


def _model_config() -> LLMConfig:
    """
    Find the AI model configuration of the operator.

    The MCP server has no user at a keyboard, so it sends data only to an
    endpoint that the operator set. llm_client.operator_base_url holds the
    rule: LLM_BASE_URL, or a base_url in the file that ARRI_LLM_CONFIG
    names. The base_url in the packaged config/llm.json does not count. The
    model name, the prices and the other values come from the environment or
    the file, as in the CLI.

    If no endpoint is set, raise a ToolError that starts with "No AI model is
    configured".
    """
    env = dict(os.environ)
    try:
        file_defaults = load_llm_defaults()
    except (OSError, ValueError) as exc:
        raise ToolError(f"The AI model configuration cannot be read: {exc}") from exc

    if not operator_base_url(file_defaults, env):
        raise ToolError(
            "No AI model is configured for the MCP server. Set LLM_BASE_URL "
            "(and LLM_MODEL) in the environment of the MCP server, or set "
            f"{LLM_CONFIG_ENV} to a JSON file with base_url and model. The "
            "packaged config/llm.json does not count here. For a local Ollama "
            "server, use LLM_BASE_URL=http://localhost:11434/v1."
        )

    try:
        return resolve_config(file_defaults, env)
    except LLMError as exc:
        raise ToolError(str(exc)) from exc


def _max_principals() -> Optional[int]:
    """
    Read ARRI_MCP_MAX_PRINCIPALS. Return None when it is not set.

    An empty value is the same as not set. A value that is not a positive
    integer raises a ToolError that names the variable.
    """
    raw = os.environ.get(MAX_PRINCIPALS_ENV)
    if raw is None or not raw.strip():
        return None
    value = raw.strip()
    if not re.fullmatch(r"[0-9]+", value) or int(value) < 1:
        raise ToolError(f"{MAX_PRINCIPALS_ENV} must be a positive integer. Its value is {raw!r}.")
    return int(value)


def _enrich(report_id: str, principal_ids: Optional[list[str]], dry_run: bool) -> dict[str, Any]:
    """
    Do the checks, then give the plan or run the AI step.

    Each check comes before the first model call. Thus a bad argument or a
    bad setting never sends data to the model.
    """
    path = _report_path(report_id)
    cfg = _model_config()
    limit = _max_principals()

    report = engine.load_report(path)
    try:
        # A report of an older ARRI version gets no model call (CR-17 R6, J25).
        check_report_format(report)
    except OldReportError as exc:
        raise ToolError(str(exc)) from exc
    try:
        selected = engine.select_principals(report, principal_ids)
    except ValueError as exc:
        raise ToolError(str(exc)) from exc

    if limit is not None and len(selected) > limit:
        raise ToolError(
            f"{len(selected)} principals are selected, but {MAX_PRINCIPALS_ENV} "
            f"allows {limit}. Give fewer principal_ids."
        )

    if dry_run:
        plan = engine.enrichment_plan(report, principal_ids, cfg)
        return {**plan, "dry_run": True, "report_id": report_id}

    result = engine.enrich_report(path, principal_ids, cfg)
    return {**result, "report_id": report_id}


@mcp.tool(
    name="azure_rbac_enrich",
    annotations=_ENRICH_TOOL,
    description=(
        "Add AI capability summaries and if-compromised analysis to the principals "
        "of a saved report (report_id from azure_rbac_analyze). This sends "
        "principal names, role names and scope paths to the configured AI "
        "model endpoint. Always call it first with dry_run=true (the default): "
        "that makes no model call and returns the endpoint, whether the data "
        "leaves the machine, the selected principals and the estimated cost. "
        "Show that result to the user, and call it with dry_run=false only "
        "after the user agrees. dry_run=false writes the results into the "
        "report file and returns them. It never changes Azure. The operator "
        "sets the endpoint with LLM_BASE_URL or ARRI_LLM_CONFIG; the packaged "
        "default endpoint is not used here. The server "
        f"setting {MAX_PRINCIPALS_ENV} can limit the number of principals in "
        "one call."
    ),
)
async def azure_rbac_enrich(
    report_id: Annotated[
        str,
        Field(description="Report id from azure_rbac_analyze, for example rbac_risk_20260101_120000."),
    ],
    principal_ids: Annotated[
        Optional[list[str]],
        Field(description="Principal ids from the report. Omit to select the principals that the report shows first (metadata.principals_shown). For a report from azure_rbac_analyze, these are all of them."),
    ] = None,
    dry_run: Annotated[
        bool,
        Field(description="True (default): return the plan and make no model call. False: call the model and update the report."),
    ] = True,
) -> dict[str, Any]:
    """Plan or run the AI step for a saved report. Never changes Azure."""
    return await asyncio.to_thread(_enrich, report_id, principal_ids, dry_run)


def _export_pdf(report_id: str) -> dict[str, Any]:
    """Make the PDF of one report. Return the report id and the PDF path."""
    path = _report_path(report_id)
    try:
        pdf_path = generate_pdf_report(str(path))
    except OldReportError as exc:
        # A report of an older ARRI version (CR-17 R6). ARRI converts nothing.
        raise ToolError(str(exc)) from exc
    return {"report_id": report_id, "pdf_path": str(Path(pdf_path).resolve())}


@mcp.tool(
    name="azure_rbac_export_pdf",
    annotations=_EXPORT_TOOL,
    description=(
        "Make a PDF of a saved report (report_id from azure_rbac_analyze). "
        "The PDF goes next to the report file. It reads only the report file "
        "and makes no Azure or model call. Returns report_id and pdf_path."
    ),
)
async def azure_rbac_export_pdf(
    report_id: Annotated[
        str,
        Field(description="Report id from azure_rbac_analyze, for example rbac_risk_20260101_120000."),
    ],
) -> dict[str, Any]:
    """Make a PDF from a saved report. Writes a local file only."""
    return await asyncio.to_thread(_export_pdf, report_id)


# The first line of the prompt access_insight (CR-18 K6).
_ACCESS_INSIGHT_LINE = (
    "Describe what each Azure principal below can do. Use these instructions. "
    "Do the task one time for each principal, and give one JSON object for "
    "each principal. Do not change Azure."
)


@mcp.prompt(
    name="access_insight",
    description=(
        "Give the ARRI insight instructions and the data of a saved report to "
        "your own model, so that it describes what each principal can do. It "
        "makes no model call and writes no file. Omit principal_id to include "
        "the principals that the report shows first (metadata.principals_shown). "
        "For a report from azure_rbac_analyze, these are all of them."
    ),
)
def access_insight(
    report_id: Annotated[
        str,
        Field(description="Report id from azure_rbac_analyze."),
    ],
    principal_id: Annotated[
        Optional[str],
        Field(description="One principal id from the report. Omit to include the principals that the report shows first (metadata.principals_shown). For a report from azure_rbac_analyze, these are all of them."),
    ] = None,
) -> str:
    """
    Make the prompt text: the K6 line, INSIGHT_PROMPT, then the payload of
    each chosen principal (CR-18 K6). The payload is the same JSON that the
    AI step sends to the model.
    """
    try:
        report = engine.load_report(engine.report_path_for(report_id))
        # A report of an older ARRI version gives no prompt (CR-17 R6, J25).
        # OldReportError is a ValueError.
        check_report_format(report)
        selected = engine.select_principals(report, None if principal_id is None else [principal_id])
    except (ValueError, FileNotFoundError) as exc:
        raise PromptError(str(exc)) from exc

    sub_id_to_name = engine.subscription_names(report)
    lines = [_ACCESS_INSIGHT_LINE, "", "Instructions:", "", engine.INSIGHT_PROMPT]
    total = len(selected)
    # Each tenant ID that the scan knows becomes "<tenant-id>" (CR-17 J33).
    tenant_ids = report_mask_ids(report)
    for idx, principal in enumerate(selected, 1):
        payload = engine.build_principal_payload(principal, sub_id_to_name, tenant_ids)
        lines += ["", f"Principal {idx} of {total}:", json.dumps(payload, ensure_ascii=True, indent=2)]
    return "\n".join(lines)


def main() -> None:
    """
    Run the server over stdio, the standard transport for a local MCP server.

    The `arri-mcp` command calls this function. `--help` shows the usage and
    stops. The server does not start then.
    """
    parser = argparse.ArgumentParser(
        prog="arri-mcp",
        description=(
            "ARRI MCP server. It speaks MCP over stdio. No tool changes Azure. "
            "Reports go to ARRI_REPORTS_DIR (default: ./reports). "
            "Set ARRI_DEMO=1 to use the demo tenant. Then the tools make no "
            "Azure call. For a real tenant, sign in first with `arri login`. "
            "The server never opens a browser."
        ),
    )
    parser.parse_args()
    # show_banner=False stops the banner of the MCP library on stderr. The
    # banner code also asks a package index on the internet for the newest
    # version of the library. With no banner, that request is not made. The
    # value is given here, in the call. Thus a setting of the library in the
    # environment does not change it.
    mcp.run(transport="stdio", show_banner=False)


if __name__ == "__main__":
    main()
