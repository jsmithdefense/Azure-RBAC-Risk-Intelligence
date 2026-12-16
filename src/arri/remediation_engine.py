from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from azure.mgmt.authorization import AuthorizationManagementClient

from .engine import reports_dir
from .scope_utils import TENANT_MASK

REMOVE_ACTION = "remove_role_assignment"

# The reason for a remove action when the user did not give the flag.
FLAG_REQUIRED = "needs --allow-remove-assignments"


# ---------------------------------------------------------------------------
# Audit helpers
# ---------------------------------------------------------------------------

def _resolve_report_path(report_path: str) -> Path:
    # A relative path is relative to the working directory. report_writer
    # writes the report there.
    return Path(report_path)


def _audit_path() -> Path:
    # The audit file goes in the reports folder, next to the report:
    # ARRI_REPORTS_DIR, else reports/ in the working directory. Make the
    # folder if it does not exist.
    folder = reports_dir()
    folder.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return folder / f"remediation_audit_{ts}.json"


def _read_audit(path: Path) -> list[dict[str, Any]]:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return []
    return []


def _write_audit(path: Path, records: list[dict[str, Any]]) -> None:
    path.write_text(json.dumps(records, indent=2), encoding="utf-8")


def _append_audit_record(path: Path, record: dict[str, Any]) -> None:
    records = _read_audit(path)
    records.append(record)
    _write_audit(path, records)


def _update_audit_record(path: Path, record_id: str, updates: dict[str, Any]) -> None:
    records = _read_audit(path)
    for rec in records:
        if rec.get("_id") == record_id:
            rec.update(updates)
            break
    _write_audit(path, records)


# ---------------------------------------------------------------------------
# Report check
# ---------------------------------------------------------------------------

# The reason for an action with "<tenant-id>" in its scope or its ID
# (CR-17 J34).
MASKED_ACTION_TEXT = (
    "ARRI does not send the tenant ID to the model. Remove this assignment in the Azure portal, "
    "or with the command in the report file."
)


def _norm_scope(scope: Any) -> str:
    """Make a scope comparable: no case, no trailing slash."""
    return str(scope or "").strip().rstrip("/").lower()


def check_action_against_report(action: dict, principal: dict) -> str | None:
    """
    Make sure that a remove action agrees with the report.

    The AI step writes the actions. Thus an action can name a different
    principal or an assignment that the report does not show. This function
    stops such an action before any Azure call.

    principal is one entry of the report's "principals" list. Return None
    when the action may run. Else return a short reason.

    A remove_role_assignment action may run only when all of these hold:
    - parameters.principal_id is the ID of the principal.
    - parameters.principal_type is the type of the principal.
    - no parameter holds "<tenant-id>" (CR-17 J34).
    - one assignment of the principal has the role parameters.role_name and
      the scope parameters.scope. The scope compare ignores case and a
      trailing "/".
    Other action types do not delete. Thus they always get None.
    """
    if action.get("action_type") != REMOVE_ACTION:
        return None

    params = action.get("parameters")
    if not isinstance(params, dict):
        return "the action has no parameters"

    # The model gets "<tenant-id>" in place of the tenant ID (CR-17 J18).
    # Thus an action with "<tenant-id>" in its scope or its ID does not
    # name a real assignment. Refuse it before any Azure call (J34).
    if any(isinstance(value, str) and TENANT_MASK in value for value in params.values()):
        return MASKED_ACTION_TEXT

    principal_id = params.get("principal_id")
    if not principal_id or principal_id != principal.get("id"):
        return f"principal_id {principal_id!r} is not the ID of this report principal"

    principal_type = params.get("principal_type")
    if not principal_type:
        return "principal_type is missing"
    if principal_type != principal.get("type"):
        return f"principal_type {principal_type!r} is not the type of this report principal"

    role_name = params.get("role_name")
    scope = _norm_scope(params.get("scope"))
    if not role_name or not scope:
        return "role_name or scope is missing"
    for assignment in principal.get("assignments") or []:
        if assignment.get("role") == role_name and _norm_scope(assignment.get("scope")) == scope:
            return None
    return f"the report has no {role_name!r} assignment at this scope for this principal"


def _norm_id(value: Any) -> str:
    """Make an ID comparable: no case, no trailing slash."""
    return str(value or "").strip().rstrip("/").lower()


_ASSIGNMENT_MARKER = "/providers/microsoft.authorization/roleassignments/"


def _assignment_scope(assignment: Any) -> str:
    """
    Return the scope of a role assignment.

    Use the scope attribute. If it is empty, get the scope from the ID: the
    ID is "<scope>/providers/Microsoft.Authorization/roleAssignments/<name>".
    """
    scope = getattr(assignment, "scope", None)
    if scope:
        return str(scope)
    assignment_id = str(getattr(assignment, "id", None) or "")
    idx = assignment_id.lower().rfind(_ASSIGNMENT_MARKER)
    if idx >= 0:
        return assignment_id[:idx] or "/"
    return ""


# ---------------------------------------------------------------------------
# Action execution
# ---------------------------------------------------------------------------

def _execute_remove_role_assignment(
    params: dict[str, Any],
    credential: Any,
    client_factory: Any = None,
) -> dict[str, Any]:
    subscription_id = params["subscription_id"]
    scope = params["scope"]
    principal_id = params["principal_id"]
    role_name = params["role_name"]

    try:
        # Read the module attribute at call time. Thus a test can replace it.
        factory = client_factory or AuthorizationManagementClient
        client = factory(credential, subscription_id)

        assignments = list(
            client.role_assignments.list_for_scope(
                scope,
                filter=f"principalId eq '{principal_id}'",
            )
        )
    except Exception as exc:
        return {"status": "failed", "error": f"Failed to list role assignments: {exc}", "validation_result": None}

    # The principalId filter gives the assignments at, above and below the
    # scope. Thus keep only the assignments of this principal at this exact
    # scope. Then keep only the assignments with this role name.
    want_scope = _norm_scope(scope)
    want_principal = _norm_id(principal_id)
    at_scope = [
        a for a in assignments
        if _norm_scope(_assignment_scope(a)) == want_scope
        and _norm_id(getattr(a, "principal_id", None)) == want_principal
    ]

    matches = []
    role_names: dict[str, str | None] = {}
    try:
        for assignment in at_scope:
            rd_id = getattr(assignment, "role_definition_id", None)
            key = _norm_id(rd_id)
            if key not in role_names:
                role_names[key] = client.role_definitions.get_by_id(rd_id).role_name
            if role_names[key] == role_name:
                matches.append(assignment)
    except Exception as exc:
        return {"status": "failed", "error": f"Failed to look up role definitions: {exc}", "validation_result": None}

    if not matches:
        return {
            "status": "failed",
            "error": f"Role assignment '{role_name}' not found for principal '{principal_id}' at scope '{scope}'",
            "validation_result": None,
        }
    if len(matches) > 1:
        # Do not choose one of them. The user must examine them.
        return {
            "status": "failed",
            "error": (
                f"more than one '{role_name}' assignment for principal '{principal_id}'"
                f" at scope '{scope}'; nothing deleted"
            ),
            "validation_result": None,
        }

    target = matches[0]
    target_scope = _assignment_scope(target)

    try:
        # Delete at the scope of the target, so that the ID is the target ID.
        client.role_assignments.delete(target_scope, target.name)
    except Exception as exc:
        return {"status": "failed", "error": f"Delete failed: {exc}", "validation_result": None}

    # Validation: make sure that the target is gone. Examine only the target
    # (by ID, or by role definition ID at the same scope). The same role at a
    # parent or child scope is a different assignment.
    try:
        remaining = list(
            client.role_assignments.list_for_scope(
                target_scope,
                filter=f"principalId eq '{principal_id}'",
            )
        )
        target_id = _norm_id(getattr(target, "id", None))
        target_rd = _norm_id(getattr(target, "role_definition_id", None))
        target_scope_norm = _norm_scope(target_scope)
        still_exists = False
        for r in remaining:
            if target_id and _norm_id(getattr(r, "id", None)) == target_id:
                still_exists = True
            elif (
                _norm_scope(_assignment_scope(r)) == target_scope_norm
                and _norm_id(getattr(r, "principal_id", None)) == want_principal
                and _norm_id(getattr(r, "role_definition_id", None)) == target_rd
            ):
                still_exists = True
        if still_exists:
            return {
                "status": "failed",
                "error": "Assignment still present after deletion",
                "validation_result": False,
            }
        return {"status": "success", "error": None, "validation_result": True}
    except Exception as exc:
        # The delete ran, but the second read failed. ARRI does not know if
        # the assignment is gone. Thus the status is "unverified", not
        # "success".
        return {"status": "unverified", "error": f"Validation query failed: {exc}", "validation_result": None}


def _execute_action(
    action: dict[str, Any],
    credential: Any,
    client_factory: Any = None,
) -> dict[str, Any]:
    action_type = action.get("action_type", "")

    if action_type == "remove_role_assignment":
        return _execute_remove_role_assignment(
            action.get("parameters", {}), credential, client_factory
        )

    if action_type == "convert_to_pim_eligible":
        print(
            "  PIM conversion requires manual execution via Azure Portal"
            " — instructions have been logged."
        )
        print(
            "  PIM needs a Microsoft Entra ID P2 or Microsoft Entra ID Governance"
            " license. Eligible assignments are not possible for service"
            " principals or managed identities."
        )
        print("  Steps:")
        print("    1. Open Azure Portal > Microsoft Entra ID > Privileged Identity Management")
        print("    2. Select 'Azure resources' and navigate to the target subscription/scope")
        print("    3. Under 'Assignments', locate the permanent assignment and convert to Eligible")
        return {"status": "manual", "error": None, "validation_result": None}

    if action_type == "manual_review_required":
        description = action.get("description", "No description provided.")
        print(f"  Manual review required: {description}")
        return {"status": "manual", "error": None, "validation_result": None}

    return {
        "status": "failed",
        "error": f"Unknown action_type: '{action_type}'",
        "validation_result": None,
    }


# ---------------------------------------------------------------------------
# Selection UI
# ---------------------------------------------------------------------------

def _collect_all_actions(
    principals: list[dict[str, Any]],
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Return a flat list of (principal, action) for all structured actions."""
    items: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for principal in principals:
        for action in principal.get("remediation_actions", []):
            items.append((principal, action))
    return items


def _display_actions(
    items: list[tuple[dict[str, Any], dict[str, Any]]],
    allow_remove: bool = False,
) -> None:
    print()
    print("REMEDIATION ENGINE")
    print("=" * 90)
    if not allow_remove and any(a.get("action_type") == REMOVE_ACTION for _, a in items):
        print(
            "  Remove actions are blocked. Start arri with "
            "--allow-remove-assignments to allow them."
        )

    current_principal: str | None = None
    for idx, (principal, action) in enumerate(items, 1):
        name = principal.get("name", principal.get("id", "unknown"))
        p_type = principal.get("type", "")
        header = f"{name} ({p_type})"
        if header != current_principal:
            if current_principal is not None:
                print()
            print(f"  Principal: {header}")
            current_principal = header
        priority = action.get("priority", "?")
        effort = action.get("effort", "?")
        title = action.get("title", action.get("action_type", ""))
        action_type = action.get("action_type", "")
        print(f"    {idx}. [{priority} | Effort: {effort}] {title}  ({action_type})")


def _parse_selection(
    raw: str,
    total: int,
) -> list[int] | None:
    """Return 0-based indices or None to skip."""
    raw = raw.strip()
    if not raw or raw.upper() == "S":
        return None
    if raw == "0":
        return list(range(total))
    indices: list[int] = []
    seen: set[int] = set()
    for token in [t.strip() for t in raw.split(",") if t.strip()]:
        try:
            n = int(token)
            if n < 1 or n > total:
                continue
            zi = n - 1
            if zi not in seen:
                seen.add(zi)
                indices.append(zi)
        except ValueError:
            continue
    return indices


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def run_remediation_engine(
    report_path: str,
    credential: Any,
    allow_remove: bool = False,
    *,
    client_factory: Any = None,
) -> None:
    """
    Show the remediation actions of the report and run the selected ones.

    A remove_role_assignment action deletes a role assignment. It runs only
    when all of these hold:
    - allow_remove is True. The CLI flag --allow-remove-assignments sets it.
    - check_action_against_report gives no reason.
    - the user answers y to "Execute this remediation? [y/N]".
    Else the action is shown, then skipped with a "blocked:" line, and the
    audit file records it as skipped.

    client_factory makes the authorization client. None means
    AuthorizationManagementClient. Demo mode gives the fake demo client.
    Thus a demo run cannot make an Azure call.
    """
    # Read report
    try:
        report_file = _resolve_report_path(report_path)
        data = json.loads(report_file.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Remediation engine: failed to read report: {exc}")
        return

    principals_with_actions = [
        p for p in data.get("principals", [])
        if p.get("remediation_actions")
    ]

    if not principals_with_actions:
        print("No structured remediation actions found in report.")
        return

    all_items = _collect_all_actions(principals_with_actions)
    _display_actions(all_items, allow_remove)

    print()
    print("Select actions to execute (comma-separated numbers, 0=all, S=skip):")
    try:
        raw = input("> ").strip()
    except EOFError:
        # End of input (a closed stdin) counts as S.
        print()
        raw = "S"
    indices = _parse_selection(raw, len(all_items))

    if indices is None:
        print("Remediation engine skipped.")
        return

    selected = [all_items[i] for i in indices]
    if not selected:
        print("No valid actions selected.")
        return

    audit_path = _audit_path()
    audit_written = False
    counts = {"success": 0, "unverified": 0, "failed": 0, "manual": 0, "skipped": 0}

    print()
    for principal, action in selected:
        title = action.get("title", action.get("action_type", ""))
        action_type = action.get("action_type", "")
        priority = action.get("priority", "")
        principal_name = principal.get("name", principal.get("id", "unknown"))

        print(f"About to: [{priority}] {title}  ({action_type})")
        print(f"  Principal: {principal_name}")
        if action_type == REMOVE_ACTION:
            params = action.get("parameters", {})
            if not isinstance(params, dict):
                params = {}
            print(f"  Principal ID: {params.get('principal_id', '?')}")
            print(f"  Role:  {params.get('role_name', '?')}")
            print(f"  Scope: {params.get('scope', '?')}")

            # Check the action against the report first, then the flag. Do
            # not ask the question for a blocked action.
            reason = check_action_against_report(action, principal)
            if reason is None and not allow_remove:
                reason = FLAG_REQUIRED
            if reason is not None:
                print(f"  blocked: {reason}")
                _append_audit_record(
                    audit_path,
                    {
                        "_id": f"{action_type}_{principal.get('id', '')}_{datetime.now().isoformat()}",
                        "timestamp": datetime.now().isoformat(),
                        "principal_name": principal_name,
                        "action_type": action_type,
                        "title": title,
                        "parameters": action.get("parameters", {}),
                        "status": "skipped",
                        "error": f"blocked: {reason}",
                        "validation_result": None,
                    },
                )
                audit_written = True
                counts["skipped"] += 1
                print()
                continue

        try:
            confirm = input("Execute this remediation? [y/N]: ").strip().lower()
        except EOFError:
            # End of input (a closed stdin) counts as N.
            print()
            confirm = "n"
        if confirm != "y":
            print("  Skipped.")
            counts["skipped"] += 1
            print()
            continue

        record_id = f"{action_type}_{principal.get('id', '')}_{datetime.now().isoformat()}"
        audit_record: dict[str, Any] = {
            "_id": record_id,
            "timestamp": datetime.now().isoformat(),
            "principal_name": principal_name,
            "action_type": action_type,
            "title": title,
            "parameters": action.get("parameters", {}),
            "status": "pending",
            "error": None,
            "validation_result": None,
        }
        _append_audit_record(audit_path, audit_record)
        audit_written = True

        result = _execute_action(action, credential, client_factory)

        audit_updates = {
            "status": result["status"],
            "error": result.get("error"),
            "validation_result": result.get("validation_result"),
        }
        _update_audit_record(audit_path, record_id, audit_updates)

        status = result["status"]
        counts[status] += 1

        if status == "success":
            print("  Result: SUCCESS — assignment removed and validated.")
        elif status == "unverified":
            print(
                "  Result: UNVERIFIED — the delete ran, but ARRI could not read the"
                " assignments again. Check the assignment in the Azure portal."
            )
        elif status == "failed":
            print(f"  Result: FAILED — {result.get('error', 'unknown error')}")
        elif status == "manual":
            print("  Result: MANUAL — logged to audit file.")

        print()

    # Summary
    print("REMEDIATION SUMMARY")
    print("=" * 90)
    print(f"  Succeeded:      {counts['success']}")
    print(f"  Unverified:     {counts['unverified']}")
    print(f"  Failed:         {counts['failed']}")
    print(f"  Manual/skipped: {counts['manual'] + counts['skipped']}")
    if audit_written:
        print(f"  Audit log:      {audit_path}")
    print()
