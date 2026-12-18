"""
The conditions of role assignments and of role definitions (v0.3.0, CR-20).

A condition can limit which roles a principal can assign. This module answers
two questions:
1. role_allow_list: which roles does the text of one condition permit? (N1, N2)
2. RoleConditions.check: do the conditions limit an assignment?
   (N7, N8, N27, N28)

The worst error is a real administrator ranked too low. Thus the parser
accepts only the one shape of N2, and each doubt gives None: the assignment
then keeps its tier.

The text of a condition can hold a name or an ID. Thus it goes into no
result, no log line and no exception text (N12).

This module has no input and no output. It does not call Azure or Graph.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Iterator, Optional

from .models import ConditionCheck
from .rbac_collector import definition_guid
from .risk_model import (
    DEFAULT_BUCKET,
    TIER_BUCKETS,
    TIER_CHANGE_ACCESS,
    TIER_FULL_CONTROL,
    TIER_LIMITED,
)
from .role_taxonomy_generator import (
    ESCALATION_OPERATIONS,
    PermissionBlock,
    _block_grants,
    _permissions,
    _role_name,
    explain_permissions,
    permission_blocks,
)

# ---------------------------------------------------------------------------
# The parser (N1, N2)
# ---------------------------------------------------------------------------

# The limits of ARRI. A longer or deeper text gives None.
MAX_CONDITION_LENGTH = 64 * 1024
MAX_CONDITION_DEPTH = 40

_WRITE = "microsoft.authorization/roleassignments/write"
_DELETE = "microsoft.authorization/roleassignments/delete"
# The source of the attributes in the clause of each operation.
_SOURCES = {_WRITE: "request", _DELETE: "resource"}

_GUID_LIST = "foranyofanyvalues:guidequals"
_TEXT_LIST = "foranyofanyvalues:stringequalsignorecase"
_TEXT = "stringequalsignorecase"

# Each attribute, and the operators that it accepts.
_ATTRIBUTES = {
    "roledefinitionid": (_GUID_LIST,),
    "principalid": (_GUID_LIST,),
    "principaltype": (_TEXT_LIST, _TEXT),
}

# The tokens. Each class holds ASCII characters only (re.ASCII keeps the match
# without case in ASCII too). A character that fits no token stops the
# parser. A text value holds no bracket, no quote and no backslash. Thus it
# cannot hide a test or the end of the text.
_TOKEN = re.compile(
    r"""
    (?P<space>[ \t\r\n]+)
    | (?P<sign>[(){},!])
    | '(?P<text>[A-Za-z0-9 ./_-]+)'
    | @(?P<source>[A-Za-z]+)\[(?i:Microsoft\.Authorization/roleAssignments):(?P<attribute>[A-Za-z]+)\]
    | (?P<word>[A-Za-z0-9:-]+)
    """,
    re.VERBOSE | re.ASCII,
)
# A GUID has all its hyphens or none.
_GUID = re.compile(r"([0-9a-f]{8})(-?)([0-9a-f]{4})\2([0-9a-f]{4})\2([0-9a-f]{4})\2([0-9a-f]{12})")


class _Refused(Exception):
    """The condition does not have the shape of N2. It holds no text (N12)."""


def _tokens(text: str) -> Iterator[tuple[str, Any]]:
    """Give (kind, value) for each token, in lower case. The last kind is "end"."""
    position = 0
    while position < len(text):
        match = _TOKEN.match(text, position)
        if match is None:
            raise _Refused()
        position = match.end()
        kind = match.lastgroup
        if kind == "attribute":
            yield kind, (match["source"].lower(), match["attribute"].lower())
        elif kind != "space":
            yield kind, match[kind].lower()
    yield "end", None


class _Parser:
    """
    Make a tree from the text of a condition. Each node is a tuple:

    - ("and", nodes) and ("or", nodes)
    - ("not", node)
    - ("group", node): round brackets around a node
    - ("action", operation)
    - ("test", source, attribute, values)

    AND and OR at one level, with no brackets between them, stop the parser.
    Microsoft Learn says to use brackets there, because the order is not
    clear without them (N26):
    https://learn.microsoft.com/azure/role-based-access-control/conditions-format
    """

    def __init__(self, text: str) -> None:
        self._stream = _tokens(text)
        self._kind, self._value = next(self._stream)

    def _take(self, kind: str, value: Any = None) -> Any:
        """Take the next token. It must have this kind, and this value if one is given."""
        if self._kind != kind or (value is not None and self._value != value):
            raise _Refused()
        taken = self._value
        self._kind, self._value = next(self._stream, ("end", None))
        return taken

    def _at(self, kind: str, *values: str) -> bool:
        return self._kind == kind and self._value in values

    def parse(self) -> tuple:
        node = self._expression(0)
        self._take("end")
        return node

    def _expression(self, depth: int) -> tuple:
        nodes = [self._part(depth)]
        joiner = None
        while self._at("word", "and", "or"):
            word = self._take("word")
            if joiner not in (None, word):
                raise _Refused()
            joiner = word
            nodes.append(self._part(depth))
        return nodes[0] if joiner is None else (joiner, nodes)

    def _part(self, depth: int) -> tuple:
        if depth > MAX_CONDITION_DEPTH:
            raise _Refused()
        if self._at("sign", "("):
            self._take("sign")
            node = self._expression(depth + 1)
            self._take("sign", ")")
            return "group", node
        if self._at("sign", "!"):
            self._take("sign")
            return "not", self._part(depth + 1)
        if self._kind == "attribute":
            return self._test()
        self._take("word", "actionmatches")
        self._take("sign", "{")
        operation = self._take("text")
        self._take("sign", "}")
        return "action", operation

    def _test(self) -> tuple:
        source, attribute = self._take("attribute")
        operator = self._take("word")
        if operator not in _ATTRIBUTES.get(attribute, ()):
            raise _Refused()
        if operator == _TEXT:
            return "test", source, attribute, [self._take("text")]
        read = self._guid if operator == _GUID_LIST else lambda: self._take("text")
        self._take("sign", "{")
        values = [read()]
        while self._at("sign", ","):
            self._take("sign")
            values.append(read())
        self._take("sign", "}")
        return "test", source, attribute, values

    def _guid(self) -> str:
        match = _GUID.fullmatch(self._take("word"))
        if match is None:
            raise _Refused()
        return "-".join(match.group(1, 3, 4, 5, 6))


def _open(node: tuple) -> tuple:
    """Remove the brackets around a node."""
    while node[0] == "group":
        node = node[1]
    return node


def _joined_by_and(node: tuple) -> Iterator[tuple]:
    """Give each node that AND joins, without its brackets."""
    stack = [node]
    while stack:
        node = _open(stack.pop())
        if node[0] == "and":
            stack.extend(node[1])
        else:
            yield node


def _clause_roles(clause: tuple) -> list[str]:
    """
    Check one clause: (!(ActionMatches{'OP'})) OR (TESTS).

    Give the role IDs of a write clause. A delete clause gives no role.
    """
    if clause[0] != "or" or len(clause[1]) != 2:
        raise _Refused()
    action, tests = clause[1]
    denied = _open(action)
    # N2 names these three pairs of brackets. Without one of them, the text
    # has an other shape.
    if action[0] != "group" or tests[0] != "group" or denied[0] != "not" or denied[1][0] != "group":
        raise _Refused()
    matched = _open(denied[1])
    if matched[0] != "action" or matched[1] not in _SOURCES:
        raise _Refused()
    roles: list[str] = []
    for test in _joined_by_and(tests):
        if test[0] != "test" or test[1] != _SOURCES[matched[1]]:
            raise _Refused()
        if matched[1] == _WRITE and test[2] == "roledefinitionid":
            roles.extend(test[3])
    return roles


def role_allow_list(condition: Any, version: Any = None) -> Optional[tuple[str, ...]]:
    """
    Give the IDs of the roles that a condition lets the holder assign (N1).

    The result is the sorted role definition GUIDs in lower case, or None
    when ARRI cannot fully check the condition. The function never raises.

    With more than one role list in the write clauses, the result is the
    union. Azure permits less than that (AND), so the union never shows too
    little.
    """
    if not isinstance(condition, str) or len(condition) > MAX_CONDITION_LENGTH:
        return None
    if version is not None and not (isinstance(version, str) and version == "2.0"):
        return None
    try:
        roles = {role for clause in _joined_by_and(_Parser(condition).parse()) for role in _clause_roles(clause)}
    except _Refused:
        return None
    return tuple(sorted(roles)) or None


# ---------------------------------------------------------------------------
# The check of an assignment (N7, N8, N12, N27 to N31)
# ---------------------------------------------------------------------------

NOT_EVALUATED_TEXT = "Has a condition, not evaluated."

# A chain of roles that can assign roles has at most this number of steps.
# A longer chain fails.
MAX_CHAIN = 50

# A list fails when it holds a role of one of these buckets (N8). A
# privilege_escalation role has its own check.
_FAILING_BUCKETS = (TIER_BUCKETS[TIER_FULL_CONTROL], DEFAULT_BUCKET)


# An action that touches access control is an operation, other than a read,
# in one of these namespaces (N27, N31). The text is in lower case.
_ACCESS_NAMESPACES = (
    # Role assignments, role definitions, PIM requests and policies, Azure
    # Policy assignments and locks.
    # https://learn.microsoft.com/azure/role-based-access-control/permissions/management-and-governance#microsoftauthorization
    "microsoft.authorization/",
    # A subscription that moves to a management group inherits the access of
    # that group.
    # https://learn.microsoft.com/azure/governance/management-groups/manage#move-management-groups-and-subscriptions
    "microsoft.management/",
    # Azure Lighthouse: a registration assignment gives access to principals
    # of another tenant.
    # https://learn.microsoft.com/azure/lighthouse/concepts/architecture#delegation-resources-created-in-the-customer-tenant
    "microsoft.managedservices/",
)

# The operations in these namespaces that give no access to a principal (N28).
_NO_NEW_ACCESS = frozenset(
    {
        # Removes access. The holder cannot add access with it.
        # https://learn.microsoft.com/azure/role-based-access-control/permissions/management-and-governance#microsoftauthorization
        _DELETE,
        # A lock stops changes and deletes of a resource. It gives no access.
        # https://learn.microsoft.com/azure/azure-resource-manager/management/lock-resources
        "microsoft.authorization/locks/write",
        "microsoft.authorization/locks/delete",
    }
)

# The operations that a limited role can have (N27). The condition limits
# roleAssignments/write.
# https://learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-overview
_PERMITTED = _NO_NEW_ACCESS | {_WRITE}


def _touches_access_control(action: str) -> bool:
    """
    Tell if an action pattern can match an access-control operation that is not a read (N27).

    Only the text before the first "*" counts (N29). Thus the answer can be
    True for a pattern that matches no such operation: doubt keeps the tier.
    The caller does not apply the notActions.
    """
    action = action.lower()
    if action.endswith("/read"):
        return False
    start, star, _ = action.partition("*")
    return any(start.startswith(name) or (star and name.startswith(start)) for name in _ACCESS_NAMESPACES)


def _access_actions(blocks: Iterable[PermissionBlock]) -> set[str]:
    """Give each action of each block that touches access control."""
    return {action for block in blocks for action in block.actions if _touches_access_control(action)}


def _exists(condition: Any) -> bool:
    return condition is not None and condition != ""


class RoleConditions:
    """
    Check the conditions against the role definitions of one subscription.

    definitions: the role definitions that the collector read. The class
    finds a role only by its GUID, never by its name (N7).
    """

    def __init__(self, definitions: Iterable[Any]) -> None:
        self._roles = {definition_guid(d.id): d for d in definitions if getattr(d, "id", None)}
        # GUID -> True when a list can hold this role (N8).
        self._assignable: dict[str, bool] = {}

    def check(self, role_definition_id: str, condition: Any = None, version: Any = None) -> ConditionCheck:
        """
        Check one assignment, or a role alone when no condition is given (N13).

        condition and version: the condition of the assignment.
        """
        blocks = self._blocks(definition_guid(role_definition_id))
        on = []
        if _exists(condition):
            on.append("assignment")
        if any(_exists(b.condition) for b in blocks):
            on.append("role_definition")
        if not on:
            return ConditionCheck()

        # The chain of the assignment condition starts new: a role that the
        # holder assigns does not get the condition of this assignment (N8).
        from_assignment = self._passing_list(condition, version, 0)
        roles = self._limited_to(blocks, from_assignment, 0)
        if roles is None:
            return ConditionCheck(
                info={"status": "not_evaluated", "on": on, "assignable_roles": [], "text": NOT_EVALUATED_TEXT}
            )
        names = sorted({_role_name(self._roles[g]) or g for g in roles})
        return ConditionCheck(
            limited_tier=TIER_LIMITED,
            info={
                "status": "limited",
                "on": on,
                "assignable_roles": names,
                "text": f"Limited by a condition: can assign only {', '.join(names)}.",
            },
        )

    def _blocks(self, guid: str) -> list[PermissionBlock]:
        """Give the permission blocks of a role. A role without a definition has none."""
        role = self._roles.get(guid)
        return permission_blocks(_permissions(role)) if role is not None else []

    def _limited_to(
        self, blocks: list[PermissionBlock], from_assignment: tuple[str, ...], step: int
    ) -> Optional[set[str]]:
        """
        Give the roles that the holder can assign, or None without a limit (N7, N27).

        Each action that touches access control must be in _PERMITTED. Each block that grants an escalation operation must grant only
        roleAssignments/write, and must have a list that passes: its own list
        or the list of the assignment. With two lists, the result is the
        union (N23).
        """
        if not _access_actions(blocks) <= _PERMITTED:
            return None
        roles: set[str] = set()
        for block in blocks:
            granted = [op for op in ESCALATION_OPERATIONS if _block_grants(block, op)]
            if not granted:
                continue
            listed = {*self._passing_list(block.condition, block.condition_version, step), *from_assignment}
            if granted != [_WRITE] or not listed:
                return None
            roles |= listed
        # No role: no block grants an escalation operation. Then no
        # condition limits the role.
        return roles or None

    def _passing_list(self, condition: Any, version: Any, step: int) -> tuple[str, ...]:
        """Give the list of a condition when each role in it passes (N8). Else give an empty tuple."""
        listed = role_allow_list(condition, version) or ()
        return listed if all(self._can_be_listed(guid, step + 1) for guid in listed) else ()

    def _can_be_listed(self, guid: str, step: int) -> bool:
        """Tell if a list can hold this role (N8, N28)."""
        if guid in self._assignable:
            return self._assignable[guid]
        # The value during the check is False. Thus a loop fails. Each role
        # on a loop and each role that leads to it then fails too.
        self._assignable[guid] = False
        if step > MAX_CHAIN:
            return False
        # A role without a definition has no block. Its bucket is
        # custom_or_unknown, thus it fails.
        blocks = self._blocks(guid)
        bucket = explain_permissions(blocks)["bucket"]
        if bucket == TIER_BUCKETS[TIER_CHANGE_ACCESS]:
            # Only the conditions of the definition count.
            passes = self._limited_to(blocks, (), step) is not None
        else:
            passes = bucket not in _FAILING_BUCKETS and _access_actions(blocks) <= _NO_NEW_ACCESS
        self._assignable[guid] = passes
        return passes
