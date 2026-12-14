"""
A developer tool: run the AI step on the demo tenant and record the numbers.

Usage:
    python -m arri.model_run --out FILE [--principals N]

The tool answers one question: how does one model do the AI step? It sends
the top N principals of the demo tenant to the configured model, one request
for each. Then it writes one JSON file with the time, the action counts, the
token usage and the estimated cost of each request.

These are the rules:
- The tool always uses the demo tenant of the package. It builds no Azure
  credential and makes no Azure call, also when ARRI_DEMO is not set. Thus no
  real tenant data goes to a model.
- The endpoint rule is the rule of the MCP server
  (llm_client.operator_base_url): LLM_BASE_URL, or a base_url in the file
  that ARRI_LLM_CONFIG names. The packaged config/llm.json does not count.
  With no endpoint, the tool prints "No AI model is configured", makes no
  request and stops with exit code 2.
- The tool never prints or writes the API key or a request header. It also
  never prints or writes the user-info part of the endpoint URL
  (`user:password@`), and it does not send that part.
- One model error does not stop the run. The exit code is 0 when one
  principal or more gave a result. Otherwise it is 1.

This module is not a console script. A user does not need it.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from . import __version__, engine
from . import demo as _demo
from .config_loader import LLM_CONFIG_ENV, load_llm_defaults
from .llm_client import (
    LLMConfig,
    LLMError,
    estimate_cost_usd,
    operator_base_url,
    resolve_config,
)

DEFAULT_PRINCIPALS = 3

EXIT_OK = 0
EXIT_NO_RESULT = 1
EXIT_NOT_CONFIGURED = 2


@contextlib.contextmanager
def _environment(values: dict[str, str]) -> Iterator[None]:
    """Set environment variables for the block. Then put the old values back."""
    saved = {name: os.environ.get(name) for name in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for name, old in saved.items():
            if old is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = old


def _demo_report(count: int) -> dict[str, Any]:
    """
    Make the report of the demo tenant with the top `count` principals.

    The function uses analysis_api.run_analysis, the same code path as the
    MCP server. It sets ARRI_DEMO=1 for the call. Thus the analysis reads the
    demo tenant and builds no Azure credential. The report file goes into a
    temporary folder, and the function removes it.
    """
    from . import analysis_api

    with tempfile.TemporaryDirectory(prefix="arri-model-run-") as tmp:
        with _environment({_demo.DEMO_ENV: "1", engine.REPORTS_DIR_ENV: tmp}):
            # The analysis prints progress lines on stderr. They are not
            # useful here.
            with contextlib.redirect_stderr(io.StringIO()):
                result = analysis_api.run_analysis(top_n=count, save_report=True)
        if not result.get("report_path"):
            raise RuntimeError(result.get("report_error") or "The demo report was not written.")
        return engine.load_report(result["report_path"])


def _token_count(usage: Optional[dict[str, Any]], key: str, estimate: int) -> int:
    """Give the token count of the usage object, or the estimate without one."""
    value = (usage or {}).get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return estimate


# The user-info part of a URL: the text before "@" in the host part. The
# scheme is optional here, because a wrong URL can lack it.
_USER_INFO_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://)?([^/?#@]*(?:@[^/?#@]*)*)@")


def _secret_texts(endpoint: str, api_key: Optional[str]) -> list[str]:
    """
    List the texts that must never go to the screen or into the output
    file: the API key, and the user name and the password of the endpoint
    URL (`user:password@`).

    The URL can hold the two values with percent codes. Thus the list has
    each value in the two forms. The longest text is first, so that a short
    value does not cut a long one.
    """
    found: set[str] = set()
    if api_key:
        found.add(api_key)
    match = _USER_INFO_RE.match(endpoint.strip())
    if match:
        user_info = match.group(1)
        found.add(user_info)
        for part in user_info.split(":", 1):
            found.add(part)
            found.add(urllib.parse.unquote(part))
    return sorted((text for text in found if text), key=len, reverse=True)


def _scrub(text: str, secrets: list[str]) -> str:
    """
    Remove each secret text from a text.

    An endpoint can repeat a part of the request in its error text, and an
    error text can show the URL. A secret must never go to the screen or
    into the output file.
    """
    for secret in secrets:
        text = text.replace(secret, "[removed]")
    return text


def run(cfg: LLMConfig, count: int, secrets: Optional[list[str]] = None) -> dict[str, Any]:
    """
    Do the model run. Return the data for the output file.

    Each principal gets one request through engine.enrich_principal_detail.
    An error of one principal goes into its "error" value, and the next
    principal continues. secrets are the texts that an error text must not
    show. Without the argument, that is the API key.
    """
    if secrets is None:
        secrets = _secret_texts("", cfg.api_key)
    report = _demo_report(count)
    sub_id_to_name = engine.subscription_names(report)
    principals = report.get("principals", [])[:count]
    plan = engine.enrichment_plan(report, [p["id"] for p in principals], cfg)
    planned = {p["id"]: p for p in plan["principals"]}

    run_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    rows: list[dict[str, Any]] = []
    sample_summary: Optional[str] = None
    run_started = time.perf_counter()

    for principal in principals:
        started = time.perf_counter()
        try:
            detail = engine.enrich_principal_detail(principal, sub_id_to_name, cfg)
        except Exception as exc:  # noqa: BLE001  (one error must not stop the run)
            # An LLMError message is for the user. For other errors, add the
            # error type.
            message = str(exc) if isinstance(exc, LLMError) else f"{type(exc).__name__}: {exc}"
            rows.append(
                {
                    "name": principal["name"],
                    "ok": False,
                    "error": _scrub(message or type(exc).__name__, secrets),
                    "seconds": round(time.perf_counter() - started, 3),
                    "raw_action_count": 0,
                    "kept_action_count": 0,
                    "changed_action_count": 0,
                    "usage": None,
                    # The cost of a request that failed is not known.
                    "estimated_cost_usd": None,
                }
            )
            continue

        usage = detail["usage"]
        estimate = planned[principal["id"]]
        cost = estimate_cost_usd(
            cfg,
            _token_count(usage, "prompt_tokens", estimate["input_tokens"]),
            _token_count(usage, "completion_tokens", estimate["output_tokens"]),
        )
        rows.append(
            {
                "name": principal["name"],
                "ok": True,
                "error": None,
                "seconds": round(detail["seconds"], 3),
                "raw_action_count": detail["raw_action_count"],
                "kept_action_count": detail["kept_action_count"],
                "changed_action_count": detail["changed_action_count"],
                "usage": usage,
                "estimated_cost_usd": cost,
            }
        )
        if sample_summary is None:
            sample_summary = detail["summary"]

    total_seconds = round(time.perf_counter() - run_started, 3)
    ok_count = sum(1 for row in rows if row["ok"])
    has_price = estimate_cost_usd(cfg, 0, 0) is not None
    total_cost = (
        sum(row["estimated_cost_usd"] or 0.0 for row in rows if row["ok"]) if has_price else None
    )

    return {
        "model": cfg.model,
        "endpoint_host": cfg.host,
        "is_local": cfg.is_local,
        "is_loopback": cfg.is_loopback,
        "run_at": run_at,
        "arri_version": __version__,
        "principals": rows,
        "totals": {
            "principals": len(rows),
            "ok": ok_count,
            "errors": len(rows) - ok_count,
            # The time of the full run. It is not less than the sum of the
            # times of the principals.
            "seconds": total_seconds,
            # The sum for the principals that gave a result. None means that
            # the configuration has no price for the model.
            "estimated_cost_usd": total_cost,
        },
        "sample_summary": sample_summary,
    }


def _cost_text(cost: Optional[float]) -> str:
    return "none" if cost is None else f"${cost:.6f}"


def _print_table(data: dict[str, Any]) -> None:
    """Print the short result table. It has no key and no header value."""
    place = "loopback" if data["is_loopback"] else ("local network" if data["is_local"] else "remote")
    print(f"Model: {data['model']} at {data['endpoint_host']} ({place})")
    print()
    print(f"{'Principal':<28} {'Result':<7} {'Seconds':>8} {'Raw':>4} {'Kept':>5} {'Changed':>8} {'Est. cost':>12}")
    print("-" * 78)
    for row in data["principals"]:
        print(
            f"{row['name']:<28} "
            f"{'ok' if row['ok'] else 'error':<7} "
            f"{row['seconds']:>8.3f} "
            f"{row['raw_action_count']:>4} "
            f"{row['kept_action_count']:>5} "
            f"{row['changed_action_count']:>8} "
            f"{_cost_text(row['estimated_cost_usd']):>12}"
        )
        if not row["ok"]:
            print(f"  Error: {row['error']}")
    totals = data["totals"]
    print("-" * 78)
    print(
        f"{totals['ok']} of {totals['principals']} principal(s) gave a result in "
        f"{totals['seconds']:.3f} seconds. Estimated cost: {_cost_text(totals['estimated_cost_usd'])}."
    )


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError("the value must be an integer that is 1 or more")
    return value


def _model_config() -> tuple[LLMConfig, list[str]]:
    """
    Find the model configuration with the rule of the MCP server.

    Return the configuration and the secret texts (see _secret_texts). When
    no endpoint is set, or the configuration is not usable, the function
    prints one message and stops with exit code 2.
    """
    env = dict(os.environ)
    try:
        file_defaults = load_llm_defaults()
    except (OSError, ValueError) as exc:
        print(f"The AI model configuration cannot be read: {exc}", file=sys.stderr)
        raise SystemExit(EXIT_NOT_CONFIGURED) from exc

    endpoint = operator_base_url(file_defaults, env)
    if not endpoint:
        print(
            "No AI model is configured for the model run. Set LLM_BASE_URL (and "
            f"LLM_MODEL), or set {LLM_CONFIG_ENV} to a JSON file with base_url and "
            "model. The packaged config/llm.json does not count here. For a local "
            "Ollama server, use LLM_BASE_URL=http://localhost:11434/v1.",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_NOT_CONFIGURED)

    secrets = _secret_texts(endpoint, (env.get("LLM_API_KEY") or "").strip() or None)
    try:
        cfg = resolve_config(file_defaults, env)
    except LLMError as exc:
        # For example, max_tokens is not a number.
        print(_scrub(str(exc), secrets), file=sys.stderr)
        raise SystemExit(EXIT_NOT_CONFIGURED) from exc
    except Exception as exc:  # noqa: BLE001  (each bad configuration is one message)
        print(
            _scrub(f"The AI model configuration is not usable: {type(exc).__name__}: {exc}", secrets),
            file=sys.stderr,
        )
        raise SystemExit(EXIT_NOT_CONFIGURED) from exc
    return cfg, secrets


def main(argv: Optional[list[str]] = None) -> int:
    """Run the tool. Return the exit code."""
    parser = argparse.ArgumentParser(
        prog="python -m arri.model_run",
        description=(
            "Developer tool. Run the AI step on the demo tenant with the configured "
            "model, and write the time, the counts, the usage and the estimated "
            "cost to a JSON file. It makes no Azure call."
        ),
    )
    parser.add_argument("--out", required=True, type=Path, metavar="FILE", help="The JSON file to write.")
    parser.add_argument(
        "--principals",
        type=_positive_int,
        default=DEFAULT_PRINCIPALS,
        metavar="N",
        help=f"How many demo principals to send, from the top (default {DEFAULT_PRINCIPALS}).",
    )
    args = parser.parse_args(argv)

    cfg, secrets = _model_config()

    # Make the folder before the run. Thus a bad --out stops the tool before
    # the first request.
    out_path = args.out.expanduser()
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        data = run(cfg, args.principals, secrets)
    except (OSError, ValueError, RuntimeError) as exc:
        print(_scrub(f"Error: {exc}", secrets), file=sys.stderr)
        return EXIT_NOT_CONFIGURED

    try:
        out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"Error: the output file {out_path} cannot be written: {exc}", file=sys.stderr)
        return EXIT_NO_RESULT

    _print_table(data)
    print(f"Output written to {out_path}")
    return EXIT_OK if data["totals"]["ok"] else EXIT_NO_RESULT


if __name__ == "__main__":
    sys.exit(main())
