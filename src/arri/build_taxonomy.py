"""
Purpose:
Generate the analyst-editable RBAC role taxonomy by inspecting Azure role definition
permissions.

Process:
1. Get the role definitions. By default, enumerate them from the Azure RBAC API.
   With --from-file, read them from a JSON export. No Azure call occurs then.
2. Inspect each role's actions, notActions, dataActions and notDataActions.
3. Infer a capability bucket.
4. Write the resulting role -> bucket mapping to the taxonomy file used at runtime.

Usage:
    python -m arri.build_taxonomy
    python -m arri.build_taxonomy --from-file src/arri/data/azure_builtin_roles.json

Output:
src/arri/config/role_taxonomy.json

Notes:
- This file is both generated and editable.
- The runtime analyzer loads this same taxonomy file.
- Analysts can review and adjust classifications after generation.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Dict, NoReturn

from .role_taxonomy_generator import (
    build_role_taxonomy_from_definitions,
    build_role_taxonomy_template,
    load_role_definitions_file,
    write_role_taxonomy_template,
)


def _stop(message: str, code: int) -> NoReturn:
    """Print one message on stderr. Stop with the exit code."""
    print(message, file=sys.stderr)
    sys.exit(code)


def _build_live() -> Dict[str, str]:
    """
    Enumerate the role definitions of the subscription and classify them.

    The Azure imports are here, so the --from-file path does not need them.
    The sign-in is the sign-in of the CLI: a valid saved sign-in, or one
    browser sign-in.

    A sign-in failure stops the tool with one message and exit code 1. A
    token that Azure refuses does the same. Ctrl-C goes to main().
    """
    from azure.core.exceptions import ClientAuthenticationError
    from azure.mgmt.authorization import AuthorizationManagementClient

    from . import signin
    from .rbac_collector import get_subscription_id

    try:
        subscription_id = get_subscription_id()
    except RuntimeError as exc:
        # AZURE_SUBSCRIPTION_ID is not set.
        _stop(f"Error: {exc}", 1)

    try:
        credential = signin.get_credential(interactive=True)
        authz = AuthorizationManagementClient(credential, subscription_id)
        # The role list asks for tokens. Thus a sign-in error or a token
        # error can also come from this call.
        return build_role_taxonomy_template(authz, subscription_id)
    except signin.SignInError as exc:
        _stop(f"Error: {exc}", 1)
    except ClientAuthenticationError as exc:
        # Keep the message on one line. The text of Azure can have more.
        _stop(f"Error: Azure refused the token: {' '.join(str(exc).split())}", 1)


def main() -> None:
    """
    Run the tool. Ctrl-C at each point stops it with one line and exit code
    130.
    """
    try:
        _run()
    except KeyboardInterrupt as exc:
        # A Ctrl-C during the sign-in has its own text (SignInCancelled). A
        # plain KeyboardInterrupt has no text.
        _stop(str(exc) or "The run was cancelled.", 130)


def _run() -> None:
    """
    Generate the runtime taxonomy file by inspecting permissions of all roles,
    from the subscription (default) or from a JSON export (--from-file).
    """
    parser = argparse.ArgumentParser(description="Build config/role_taxonomy.json")
    parser.add_argument(
        "--from-file",
        type=Path,
        metavar="PATH",
        help=(
            "Read role definitions from a JSON export (a list of roles, as "
            "'az role definition list' gives) and do not call Azure."
        ),
    )
    args = parser.parse_args()

    if args.from_file:
        roles = load_role_definitions_file(args.from_file)
        taxonomy = build_role_taxonomy_from_definitions(roles)
    else:
        taxonomy = _build_live()

    output_path = (
        Path(__file__).resolve().parent
        / "config"
        / "role_taxonomy.json"
    )

    write_role_taxonomy_template(taxonomy, output_path)

    print(f"Generated taxonomy entries: {len(taxonomy)}")
    print(f"Output written to: {output_path}")


if __name__ == "__main__":
    main()
