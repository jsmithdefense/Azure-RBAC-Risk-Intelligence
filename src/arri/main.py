from __future__ import annotations

import argparse
import sys
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace
from typing import Any, NoReturn

from azure.core.exceptions import ClientAuthenticationError
from azure.mgmt.authorization import AuthorizationManagementClient

from . import signin
from .ai_enrichment import model_setup_note, run_ai_enrichment
from .config_loader import load_risk_config
from .pdf_report import generate_pdf_report
from .rbac_collector import (
    build_role_definition_lookup,
    collect_role_assignments,
    enumerate_subscriptions,
    select_subscriptions_interactive,
)
from .risk_model import score_records, scoring_label, scoring_metadata, summarize_principal_risk
from .scope_utils import extract_scope_display_name
from .report_writer import write_report
from .role_taxonomy_generator import resolve_role_classification


def build_runtime_taxonomy(records, authz, subscription_id, analyst_taxonomy):
    """
    Build runtime classification data only for assigned roles.

    Each role goes through resolve_role_classification. That is the same
    code path as analysis_api.explain_role.
    - A role with a definition gets the bucket that its permissions give.
      The analyst taxonomy does not change it.
    - A role without a definition gets the bucket of the analyst taxonomy
      file, or custom_or_unknown.

    Returns:
        runtime_taxonomy: role_name -> bucket
        runtime_actions: role_name -> triggering action pattern
        runtime_classifications: role_name -> the full
            resolve_role_classification dict (bucket, trigger, basis,
            source, classification_source)
    """
    scope = f"/subscriptions/{subscription_id}"

    role_defs = {
        rd.role_name: rd
        for rd in authz.role_definitions.list(scope)
        if getattr(rd, "role_name", None)
    }

    assigned_roles = {r.role_name for r in records}
    taxonomy = {}
    actions_map = {}
    classifications = {}

    for role in assigned_roles:
        out = resolve_role_classification(role_defs.get(role), role, analyst_taxonomy)
        taxonomy[role] = out["bucket"]
        actions_map[role] = out["trigger"]
        classifications[role] = out

    return taxonomy, actions_map, classifications


def apply_classifications(scored: list, actions: dict, classifications: dict) -> list:
    """
    Copy the trigger, basis and source of each role onto its assignments.

    score_records only knows the bucket. This step adds the rest of the
    resolve_role_classification result.
    """
    out = []
    for sa in scored:
        info = classifications.get(sa.record.role_name)
        if info is None:
            out.append(replace(sa, triggering_action=actions.get(sa.record.role_name, "")))
            continue
        out.append(
            replace(
                sa,
                triggering_action=info["trigger"],
                basis=info["basis"],
                source=info["source"],
                classification_source=info["classification_source"],
            )
        )
    return out


def resolve_principal_name(
    credential: Any,
    principal_id: str,
    principal_type: str,
) -> str:
    """
    Resolve a principal ID to a human-readable display name via Microsoft Graph.

    Falls back to the raw principal_id if lookup fails or the principal type
    is unsupported.
    """
    endpoint_map = {
        "User": f"https://graph.microsoft.com/v1.0/users/{urllib.parse.quote(principal_id)}?$select=displayName,userPrincipalName",
        "Group": f"https://graph.microsoft.com/v1.0/groups/{urllib.parse.quote(principal_id)}?$select=displayName",
        "ServicePrincipal": f"https://graph.microsoft.com/v1.0/servicePrincipals/{urllib.parse.quote(principal_id)}?$select=displayName,appId",
        "ManagedIdentity": f"https://graph.microsoft.com/v1.0/servicePrincipals/{urllib.parse.quote(principal_id)}?$select=displayName,appId",
    }

    url = endpoint_map.get(principal_type)
    if not url:
        return principal_id

    try:
        token = credential.get_token("https://graph.microsoft.com/.default").token

        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
        )

        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        return (
            data.get("displayName")
            or data.get("userPrincipalName")
            or data.get("appId")
            or principal_id
        )

    except (
        urllib.error.URLError,
        urllib.error.HTTPError,
        TimeoutError,
        KeyError,
        json.JSONDecodeError,
    ):
        return principal_id


def get_group_member_count(
    credential: Any,
    group_id: str,
) -> int:
    """
    Get the member count for a group via Microsoft Graph.
    
    Returns:
        Number of members, or 0 if lookup fails
    """
    url = f"https://graph.microsoft.com/v1.0/groups/{urllib.parse.quote(group_id)}/members/$count"
    
    try:
        token = credential.get_token("https://graph.microsoft.com/.default").token
        
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "text/plain",
                "ConsistencyLevel": "eventual",
            },
        )
        
        with urllib.request.urlopen(req, timeout=15) as resp:
            count = int(resp.read().decode("utf-8"))
            return count
    
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        ValueError,
    ):
        return 0


def calculate_subscription_risk_scores(
    scored_assignments: list,
    selected_subs: list,
) -> list[dict]:
    """
    Calculate total risk score per subscription.
    
    Returns:
        List of dicts with subscription info and risk scores, sorted by risk (highest first)
    """
    # Group assignments by subscription
    sub_scores = {}
    
    for sa in scored_assignments:
        sub_id = sa.record.subscription_id
        if sub_id not in sub_scores:
            sub_scores[sub_id] = {
                'total_score': 0,
                'assignment_count': 0,
                'unique_principals': set(),
            }
        
        sub_scores[sub_id]['total_score'] += sa.score
        sub_scores[sub_id]['assignment_count'] += 1
        sub_scores[sub_id]['unique_principals'].add(sa.record.principal_id)
    
    # Build subscription risk summaries
    subscription_risks = []
    
    for sub in selected_subs:
        sub_id = sub['id']
        scores = sub_scores.get(sub_id, {'total_score': 0, 'assignment_count': 0, 'unique_principals': set()})
        
        subscription_risks.append({
            'id': sub_id,
            'name': sub['name'],
            'total_score': scores['total_score'],
            'assignment_count': scores['assignment_count'],
            'principal_count': len(scores['unique_principals']),
        })
    
    # Sort by total score (highest first)
    subscription_risks.sort(key=lambda x: x['total_score'], reverse=True)
    
    return subscription_risks


def print_subscription_risk_ranking(subscription_risks: list) -> None:
    """
    Print subscription risk ranking table.
    """
    print("SUBSCRIPTION RISK RANKING")
    print("="*90)
    print(f"{'Rank':<6} {'Subscription':<45} {'Risk Score':<12} {'Assignments':<13} {'Principals'}")
    print("-" * 90)
    
    for idx, sub in enumerate(subscription_risks, 1):
        print(
            f"{idx:<6} "
            f"{sub['name']:<45} "
            f"{sub['total_score']:<12} "
            f"{sub['assignment_count']:<13} "
            f"{sub['principal_count']}"
        )
    
    print()


def print_assigned_role_classifications(
    runtime_taxonomy: dict[str, str],
    runtime_actions: dict[str, str],
    role_weights: dict[str, int],
) -> None:
    """
    Print each assigned role and the reason for its classification.

    The most severe classification is first. The severity comes from the weights
    in config/risk_weights.json. Do not add a second order in this module. One
    order existed here before, and it disagreed with the weights.
    """
    print("Assigned roles:")
    print()
    print(f"{'Role':<45} {'Classification':<28} {'Reason'}")
    print("-" * 90)

    rows = sorted(
        runtime_taxonomy.items(),
        key=lambda item: (-role_weights.get(item[1], 0), item[0].lower()),
    )

    for role, bucket in rows:
        trigger = runtime_actions.get(role, "") or "N/A"
        print(f"{role:<45} {bucket:<28} {trigger}")

    print()


def analyze_subscription(
    subscription_id: str,
    subscription_name: str,
    credential: Any,
    cfg,
    client_factory=None,
) -> tuple[list, dict, dict, dict]:
    """
    Analyze one subscription.

    client_factory makes the authorization client. None means
    AuthorizationManagementClient. Demo mode gives the fake demo client.

    Returns:
        (records, taxonomy, actions, classifications). See
        build_runtime_taxonomy for the last three.
    """
    print(f"\nAnalyzing subscription: {subscription_name} ({subscription_id})")
    
    factory = client_factory or AuthorizationManagementClient
    authz = factory(credential, subscription_id)
    role_lookup = build_role_definition_lookup(authz, subscription_id)
    records = collect_role_assignments(authz, subscription_id, role_lookup)
    
    runtime_taxonomy, runtime_actions, runtime_classifications = build_runtime_taxonomy(
        records,
        authz,
        subscription_id,
        cfg.role_taxonomy,
    )
    
    print(f"  Found {len(records)} role assignments across {len(runtime_taxonomy)} roles")
    
    return records, runtime_taxonomy, runtime_actions, runtime_classifications


def _fail(message: str) -> NoReturn:
    """Print one error message on stderr. Stop with exit code 1."""
    print(f"\nError: {message}", file=sys.stderr)
    sys.exit(1)


def _login_command(tenant: str | None) -> None:
    """Do `arri login`: one browser sign-in. Print who signed in."""
    try:
        status = signin.login(tenant)
    except signin.SignInError as exc:
        _fail(str(exc))
    print(
        f"Signed in as {status['username']} (tenant {status['tenant_id']}). "
        "The sign-in stays until you run `arri logout`, or until Microsoft or "
        "the tenant ends it."
    )


def _logout_command() -> None:
    """Do `arri logout`: remove the saved sign-in."""
    try:
        removed = signin.logout()
    except signin.SignInError as exc:
        _fail(str(exc))
    print("Signed out." if removed else "Not signed in.")


def _sign_in_for_scan() -> Any:
    """
    Give the credential for a scan. Print who is signed in.

    A valid saved sign-in opens no browser. Otherwise one browser sign-in
    occurs. The run never opens the browser for a sign-in two times. A
    failure stops the run with one message and exit code 1.
    """
    try:
        if not signin.status()["signed_in"]:
            print("ARRI opens a browser for the Azure sign-in.")
        credential = signin.get_credential(interactive=True)
    except signin.SignInError as exc:
        _fail(str(exc))
    except ClientAuthenticationError as exc:
        _fail(f"Azure did not give a token for the sign-in: {exc}")

    print(f"Signed in as {credential.username} (tenant {credential.tenant_id}).")
    if not credential.saved:
        # Keep this note on one line. The cause can have more than one line.
        cause = " ".join(str(credential.storage_reason).split())
        print(
            "Note: encrypted token storage is not available on this machine. "
            f"The sign-in is not saved. It is for this run only. The cause: {cause}"
        )
    return credential


def _run() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "ARRI: Azure RBAC Risk Intelligence. Without a command, ARRI scans "
            "the subscriptions that you select. It signs in with a browser when "
            "no valid sign-in is saved."
        )
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress AI enrichment output; only print progress lines",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help=(
            "Run on the demo tenant in the package. No Azure sign-in and no "
            "Azure call. All IDs are placeholders."
        ),
    )
    parser.add_argument(
        "--allow-remove-assignments",
        action="store_true",
        help=(
            "Let the remediation engine remove role assignments. Without this "
            "flag, each remove action is shown and blocked. With it, each "
            "action still asks for y."
        ),
    )
    commands = parser.add_subparsers(dest="command", title="commands", metavar="{login,logout,gui}")
    login_parser = commands.add_parser(
        "login",
        help="Sign in to Azure with a browser and save the sign-in.",
        description=(
            "Sign in to Azure with a browser. The token goes into the encrypted "
            "token cache of the operating system. The sign-in stays until you "
            "run `arri logout`, or until Microsoft or the tenant ends it."
        ),
    )
    login_parser.add_argument(
        "--tenant",
        metavar="TENANT",
        help=(
            "The id or the domain name of the tenant to sign in to. Without it, "
            "Microsoft selects the tenant. A personal Microsoft account usually "
            "needs --tenant."
        ),
    )
    commands.add_parser(
        "logout",
        help="Remove the saved sign-in.",
        description="Remove all tokens from the token cache of ARRI and delete the saved sign-in.",
    )
    gui_parser = commands.add_parser(
        "gui",
        help="Open the desktop GUI (needs the gui extra).",
        description=(
            "Open the ARRI desktop window: sign-in, subscriptions, scan, results, "
            "principal detail and PDF export. Install it with "
            'pipx install ".[gui]" or pip install ".[gui]".'
        ),
    )
    # The gui command has its own --demo flag. A different dest keeps it
    # apart from the --demo flag of the scan. Thus `arri gui --demo` works,
    # and `arri --demo gui` stays a usage error.
    gui_parser.add_argument(
        "--demo",
        dest="gui_demo",
        action="store_true",
        help=(
            "Open the GUI on the demo tenant in the package. No Azure sign-in "
            "and no Azure call. All IDs are placeholders."
        ),
    )
    args = parser.parse_args()

    if args.demo and args.command:
        # Demo mode uses no Azure sign-in. Thus a sign-in command with --demo
        # is a usage error (exit code 2). It changes no saved sign-in. For
        # the GUI, use `arri gui --demo`.
        parser.error(f"--demo cannot be used with the command {args.command}")

    if args.command == "gui":
        # Import the GUI only for this command. The import does not need
        # pywebview; launch() tells the user when it is not installed.
        from .gui.app import launch

        code = launch(demo=args.gui_demo)
        if code:
            sys.exit(code)
        return

    if args.command == "login":
        _login_command(args.tenant)
        return
    if args.command == "logout":
        _logout_command()
        return

    # Read the weights first. Thus a bad ARRI_RISK_WEIGHTS file stops the run
    # before the sign-in and before the scan.
    try:
        cfg = load_risk_config()
    except (OSError, ValueError) as exc:
        _fail(str(exc))

    if args.demo:
        # Demo mode: the demo module replaces each Azure part. Thus the run
        # builds no Azure credential and makes no Azure call.
        from . import demo

        print("DEMO MODE: ARRI reads the demo tenant in the package. It makes no Azure call.")
        credential = demo.DemoCredential()
        available_subs = demo.enumerate_subscriptions(credential)
        client_factory = demo.DemoAuthorizationClient
        name_lookup = demo.principal_name
        member_lookup = demo.group_member_count
    else:
        credential = _sign_in_for_scan()
        try:
            available_subs = enumerate_subscriptions(credential)
        except ClientAuthenticationError as exc:
            _fail(f"Azure did not accept the sign-in: {exc}")
        client_factory = AuthorizationManagementClient
        name_lookup = resolve_principal_name
        member_lookup = get_group_member_count

    # Tell the user early which AI model settings are missing. The note is
    # one line on stderr. It never stops the scan, also with --quiet.
    note = model_setup_note()
    if note:
        # Write the stdout text first. Thus the note is in its place when
        # stdout and stderr go to the same file.
        sys.stdout.flush()
        print(note, file=sys.stderr)

    if not available_subs:
        print("No active subscriptions found.")
        if not args.demo:
            # A sign-in with no --tenant can go to a tenant that has no
            # subscriptions. The message must tell the user what to do.
            print(
                "The subscriptions can be in a different tenant (directory) than the "
                "tenant of this sign-in. This is usual for a personal Microsoft account.\n"
                "Run `arri login --tenant TENANT`. TENANT is the tenant id or the "
                "domain name that the Azure portal shows."
            )
        sys.exit(1)
    
    try:
        selected_subs = select_subscriptions_interactive(available_subs)
    except EOFError:
        # End of input (a closed stdin) does not select all subscriptions.
        # An empty line does. Stop with exit code 1.
        print()
        _fail(
            "No input at the subscription question. ARRI stops. "
            "Give the numbers of the subscriptions, or 0 for all."
        )
    
    if not selected_subs:
        print("No subscriptions selected.")
        sys.exit(1)
    
    print(f"\nAnalyzing {len(selected_subs)} subscription(s)...\n")

    # Collect data from all selected subscriptions
    all_records = []
    all_taxonomies = {}
    all_actions = {}
    all_classifications = {}

    for sub in selected_subs:
        records, taxonomy, actions, classifications = analyze_subscription(
            sub['id'],
            sub['name'],
            credential,
            cfg,
            client_factory=client_factory,
        )
        
        all_records.extend(records)
        all_taxonomies.update(taxonomy)
        all_actions.update(actions)
        all_classifications.update(classifications)

    # Aggregate and score across all subscriptions
    runtime_cfg = replace(cfg, role_taxonomy=all_taxonomies)
    scored = score_records(all_records, runtime_cfg)
    
    scored = apply_classifications(scored, all_actions, all_classifications)
    
    principal_summaries = summarize_principal_risk(scored, runtime_cfg)
    
    # Print tenant-level summary
    print()
    print("TENANT-LEVEL RISK SUMMARY")
    print("="*90)
    print(f"Subscriptions analyzed: {len(selected_subs)}")
    print(f"Role assignments: {len(all_records)}")
    print(f"Unique roles: {len(all_taxonomies)}")
    print()
    
    # Calculate and display subscription risk scores
    subscription_risks = calculate_subscription_risk_scores(scored, selected_subs)
    print_subscription_risk_ranking(subscription_risks)
    
    name_cache: dict[tuple[str, str], str] = {}
    member_count_cache: dict[str, int] = {}
    top_principals = principal_summaries[:10]

    for p in top_principals:
        cache_key = (p.principal_id, p.principal_type)
        if cache_key not in name_cache:
            name_cache[cache_key] = name_lookup(
                credential,
                p.principal_id,
                p.principal_type,
            )
        if p.principal_type == "Group" and p.principal_id not in member_count_cache:
            member_count_cache[p.principal_id] = member_lookup(
                credential,
                p.principal_id,
            )

    if not args.quiet:
        print_assigned_role_classifications(all_taxonomies, all_actions, cfg.role_weights)

        print("Top risky principals:")
        print()

        for p in top_principals:
            cache_key = (p.principal_id, p.principal_type)
            principal_name = name_cache[cache_key]

            member_info = ""
            if p.principal_type == "Group":
                count = member_count_cache.get(p.principal_id, 0)
                if count > 0:
                    member_info = f" ({count} members)"

            print(
                f"Name = {principal_name}{member_info} | "
                f"Type = {p.principal_type} | "
                f"ID = {p.principal_id} | "
                f"Severity = {p.cumulative_severity} | "
                f"Score = {p.cumulative_score} | "
                f"Assignments = {len(p.risky_assignments)} | "
                f"Riskiest Role = {p.highest_assignment.record.role_name}"
            )

            for sa in p.risky_assignments:
                r = sa.record
                scope_display = extract_scope_display_name(r.scope, r.scope_type)
                print(
                    f"  - {sa.severity} | "
                    f"{sa.score} | "
                    f"{r.role_name} | "
                    f"Action = {sa.triggering_action or 'N/A'} | "
                    f"Classification = {sa.bucket} | "
                    f"Scope = {scope_display} ({r.scope_type}) | "
                    f"Sub = ...{r.subscription_id[-8:]}"
                )

            print()

    report_path = write_report(
        selected_subs=selected_subs,
        all_records=all_records,
        all_taxonomies=all_taxonomies,
        all_actions=all_actions,
        subscription_risks=subscription_risks,
        top_principals=top_principals,
        principal_names=name_cache,
        group_member_counts=member_count_cache,
        custom_weights=cfg.custom_weights,
    )
    # This line tells the user that the scores are tool judgment. Print it
    # before the AI step, also with --quiet.
    print(scoring_label(scoring_metadata(cfg.custom_weights)))
    print(f"Report saved to {report_path}")
    run_ai_enrichment(
        report_path=report_path,
        top_principals=top_principals,
        principal_names=name_cache,
        selected_subs=selected_subs,
        quiet=args.quiet,
    )

    try:
        export_pdf = input("Export report as PDF? [y/N]: ").strip().lower()
    except EOFError:
        # End of input (a closed stdin) counts as N.
        print()
        export_pdf = "n"
    if export_pdf == "y":
        try:
            # The PDF reads only the report file. Thus the PDF also shows the
            # AI summaries that the AI step wrote into the file.
            pdf_path = generate_pdf_report(report_path)
            print(f"PDF report saved to {pdf_path}")
        except Exception as exc:
            print(f"Failed to generate PDF report: {exc}")

    try:
        run_remediation = input("Run remediation engine? [y/N]: ").strip().lower()
    except EOFError:
        # End of input (a closed stdin) counts as N.
        print()
        run_remediation = "n"
    if run_remediation == "y":
        from .remediation_engine import run_remediation_engine
        run_remediation_engine(
            report_path,
            credential,
            allow_remove=args.allow_remove_assignments,
            client_factory=client_factory,
        )


def main() -> None:
    """
    Start the CLI. The `arri` command calls this function.

    A RuntimeError stops the run with a short message and exit code 1.
    Ctrl-C at each point of the run stops it with one line and exit code
    130, the usual code for Ctrl-C. This includes a second Ctrl-C while
    ARRI handles the first one.
    """
    try:
        _run()
    except KeyboardInterrupt as e:
        # Only SignInCancelled has a text for the user.
        message = str(e) if isinstance(e, signin.SignInCancelled) else "The run was cancelled."
        print(f"\n{message}", file=sys.stderr)
        sys.exit(130)
    except RuntimeError as e:
        print(f"\nError: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()