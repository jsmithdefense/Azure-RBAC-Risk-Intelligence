"""
Judge tests for sections M and N of the stage 4 contract (change requests
CR-4 and CR-5).

Section N changes two labels in the tenant summary of a CLI scan:
- N1: the block `TENANT-LEVEL ACCESS SUMMARY` (CR-17 J13) prints `Role assignments: <n>`
  and then `Unique roles: <n>`, after the line `Subscriptions analyzed: <n>`.
  The old texts `Assigned roles: <n>` and `Unique Assignments:` are not in
  the output. The heading `Assigned roles:` of the role table stays.
- N2: the numbers do not change, and nothing else changes.

Section M has three corrections to the MCP server:
- M1: `arri-mcp` prints no banner of the MCP library when it starts, and the
  update check of the library does not run. No setting of the library is
  necessary for this.
- M2: `azure_rbac_explain_role` gives the permissions of the role on the demo
  tenant.
- M3: the server version in the handshake is `arri.__version__`.

How the tests operate:
- M1 and one M3 test start the real `arri-mcp` console script one time as a
  child process, in demo mode. The child has the stage 2 guard on PYTHONPATH.
  The guard blocks each DNS lookup and each connection, and it records each
  attempt in a log file. Thus the update check cannot get to the internet,
  also when the code under test starts it. The child has a temporary HOME,
  ARRI_STATE_DIR, ARRI_REPORTS_DIR and working directory. Its environment has
  no LLM, ARRI, proxy, XDG and MCP library variable.
- The M2 tests and one M3 test call the server in this process, with the
  isolation of the stage 3a MCP tests.
- The M2 tests read the expected permissions from the role definition file
  of the package (the file that the demo tenant uses). No test has a copy of
  a permission list.
- No test has a literal version number.
- The section N tests run `arri --demo` one time in a guarded child process,
  with all subscriptions selected and with no AI model. They count the role
  assignments and the different roles in the demo tenant file of the
  package. They also read the two numbers from the report of the same run.

Readings of the contract (they are also in the judge report):
- "no link to a web site of the library or of a hosting service": the test
  accepts no link at all on stderr after the start and the tool list. ARRI
  has no link of its own to print there.
- "no banner": the test also accepts no box drawing character and no block
  character on stderr. The banner is a box with a logo made of these.
- "the update check does not run": the library has no saved result in the
  temporary HOME, so a check that runs must ask the network. The test
  requires that the guard log has no network attempt.
- "the permissions of the role as the demo data gives them": each of the four
  lists is equal to the list in the role definition file, in the same order.
- "the shape of the Azure SDK": a role definition and a permission object of
  the Azure SDK model classes, with the values of one packaged role.
- N1, "after the line `Subscriptions analyzed: <n>`": the two lines come
  immediately after that line, and they end the block. This is the block of
  today with the two new labels (N2: nothing else changes).
- N2, "the numbers do not change": the two numbers are equal to the counts
  in the demo tenant file and to `total_assignments` and `unique_roles` in
  the metadata of the report of the run.
"""

from __future__ import annotations

import importlib.util
import json
import queue
import re
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "_arri_judge_support_4_fixes", _HERE / "fixtures" / "stage3b" / "judge_support_3b.py"
)
sb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sb)
js = sb.js

# Use the MCP helpers of the stage 3a MCP tests (call_ok and _mcp).
_mspec = importlib.util.spec_from_file_location("_arri_judge_mcp_helpers_4_fixes", _HERE / "test_stage3a_mcp.py")
mt = importlib.util.module_from_spec(_mspec)
_mspec.loader.exec_module(mt)

_EXPLAIN = "azure_rbac_explain_role"
_STAGE2_TOOLS = {"azure_rbac_analyze", "azure_rbac_most_access", _EXPLAIN}  # v0.3.0: the renamed tool (CR-17 M1)
_TIMEOUT = 60

# The child gets no variable with one of these prefixes. FASTMCP_ variables
# are settings of the MCP library. XDG_ variables can move the folder where
# the library keeps a saved result of the update check.
_REMOVED_PREFIXES = ("FASTMCP_", "XDG_")

# The name of each permission list: in the role definition file, and in the
# result of the tool.
_PERMISSION_NAMES = (
    ("actions", "actions"),
    ("notActions", "not_actions"),
    ("dataActions", "data_actions"),
    ("notDataActions", "not_data_actions"),
)

# The keys of the tool result (section M). CR-17 X1 (J11) removes the role
# weight, so the result has no "role_weight".
_RESULT_KEYS = {
    "role_name", "classification", "classification_source", "basis", "source", "summary",
    "triggering_action", "is_builtin", "description", "permissions",
    "evaluated_in_subscription",
    "access_tier", "condition",  # CR-20 N13
    "condition_note",  # CR-20 N25
}
_PERMISSION_KEYS = {"actions", "not_actions", "data_actions", "not_data_actions"}


# ---------------------------------------------------------------------------
# The child process: one start of `arri-mcp` for the module
# ---------------------------------------------------------------------------


class _Started:
    """The data of one start of `arri-mcp` in a child process."""

    def __init__(self) -> None:
        self.initialize: dict | None = None
        self.tools: dict | None = None
        self.stdout_not_json: list[str] = []
        self.stderr = ""
        self.returncode: int | None = None
        self.guard_was_active = False
        self.events: list[dict] = []
        self.library_variables: list[str] = []

    def detail(self) -> str:
        return f"rc {self.returncode}\nstderr:\n{self.stderr[-3000:]}"


def _child_env(tmp: Path) -> dict[str, str]:
    """Give the environment of the child. It has no real folder and no model setting."""
    env = {
        key: value
        for key, value in js.clean_env().items()
        if not key.upper().startswith(_REMOVED_PREFIXES)
    }
    for name in ("home", "state", "reports", "cwd"):
        (tmp / name).mkdir()
    env["HOME"] = str(tmp / "home")
    env["ARRI_STATE_DIR"] = str(tmp / "state")
    env["ARRI_REPORTS_DIR"] = str(tmp / "reports")
    env["ARRI_DEMO"] = "1"
    env["PYTHONPATH"] = str(js.GUARD_DIR)
    env["ARRI_TEST_GUARD"] = "1"
    env["ARRI_TEST_GUARD_LOG"] = str(tmp / "guard.log")
    return env


def _start_arri_mcp(tmp: Path) -> _Started:
    """
    Start `arri-mcp`, do the handshake, ask for the tool list, then stop it.

    The function makes no tool call. Thus stderr holds only the text of the
    start.
    """
    script = js.BIN / "arri-mcp"
    assert script.exists(), f"console script arri-mcp is missing in {js.BIN.name} (pip install -e .)"
    env = _child_env(tmp)
    run = _Started()
    run.library_variables = sorted(k for k in env if k.upper().startswith("FASTMCP"))

    proc = subprocess.Popen(
        [str(script)],
        cwd=str(tmp / "cwd"),
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    lines: queue.Queue = queue.Queue()
    stderr_text: list[str] = []

    def read_stdout() -> None:
        for line in proc.stdout:
            lines.put(line)
        lines.put(None)

    def read_stderr() -> None:
        stderr_text.append(proc.stderr.read())

    readers = [
        threading.Thread(target=read_stdout, daemon=True),
        threading.Thread(target=read_stderr, daemon=True),
    ]
    for reader in readers:
        reader.start()

    def send(message: dict) -> None:
        try:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
        except OSError:
            # The child stopped. The test that reads the answer fails.
            pass

    def answer(request_id: int) -> dict | None:
        """Give the response with this id. Give None if the child gives no response."""
        while True:
            try:
                line = lines.get(timeout=_TIMEOUT)
            except queue.Empty:
                return None
            if line is None:
                return None
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except ValueError:
                run.stdout_not_json.append(line)
                continue
            if isinstance(message, dict) and message.get("id") == request_id:
                return message

    try:
        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "arri-judge", "version": "0"},
            },
        })
        run.initialize = answer(1)
        if run.initialize is not None:
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            run.tools = answer(2)
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            run.returncode = proc.wait(30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(10)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(10)
    for reader in readers:
        reader.join(10)
    run.stderr = "".join(stderr_text)

    log = tmp / "guard.log"
    run.guard_was_active = log.exists()
    if run.guard_was_active:
        run.events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    return run


@pytest.fixture(scope="module")
def started(tmp_path_factory) -> _Started:
    return _start_arri_mcp(tmp_path_factory.mktemp("arri_mcp_start"))


def _server_info(run: _Started) -> dict:
    assert run.initialize is not None, f"arri-mcp gave no response to initialize. {run.detail()}"
    assert "error" not in run.initialize, f"initialize failed: {run.initialize.get('error')}"
    return run.initialize.get("result", {}).get("serverInfo", {})


# ---------------------------------------------------------------------------
# M1: no banner and no update check at the start of `arri-mcp`
# ---------------------------------------------------------------------------


def test_m1_arri_mcp_still_starts_and_serves_the_tools(started) -> None:
    run = started
    assert _server_info(run).get("name") == "arri", f"server name: {_server_info(run)}"
    assert run.tools is not None, f"arri-mcp gave no response to tools/list. {run.detail()}"
    assert "error" not in run.tools, f"tools/list failed: {run.tools.get('error')}"
    names = {tool.get("name") for tool in run.tools.get("result", {}).get("tools", [])}
    assert _STAGE2_TOOLS <= names, f"tools over stdio: {sorted(names)}"
    assert not run.stdout_not_json, f"stdout has a line that is not JSON: {run.stdout_not_json[:3]}"
    assert run.returncode == 0, f"arri-mcp did not stop with code 0 when stdin closed. {run.detail()}"


def test_m1_arri_mcp_prints_no_banner_of_the_mcp_library(started) -> None:
    run = started
    # The requirement is for a start with no setting of the library.
    assert not run.library_variables, f"the child has a library variable: {run.library_variables}"
    # The server must operate. A child that stops at once also prints no banner.
    assert _server_info(run).get("name") == "arri", f"server name: {_server_info(run)}"

    assert "FastMCP" not in run.stderr, f"stderr names the MCP library:\n{run.stderr[-3000:]}"
    links = re.findall(r"(?i)(?:https?://|www\.)\S+", run.stderr)
    assert not links, f"stderr has a link at the start: {links}"
    # A box drawing character or a block character shows the banner box or
    # the logo.
    drawn = sorted({ch for ch in run.stderr if "─" <= ch <= "▟"})
    assert not drawn, f"stderr has banner characters {drawn}:\n{run.stderr[-3000:]}"


def test_m1_arri_mcp_makes_no_update_check(started) -> None:
    run = started
    assert not run.library_variables, f"the child has a library variable: {run.library_variables}"
    assert _server_info(run).get("name") == "arri", f"server name: {_server_info(run)}"
    # With no guard, the test cannot see a network attempt.
    assert run.guard_was_active, "the guard did not operate in the child process"
    # The temporary HOME has no saved result of an update check. Thus an
    # update check that runs must ask the network, and the guard records it.
    attempts = js.bad_network_events(run.events)
    assert not attempts, f"arri-mcp tried to use the network at the start: {attempts}"


# ---------------------------------------------------------------------------
# M3: the handshake gives the version of ARRI
# ---------------------------------------------------------------------------


def test_m3_handshake_over_stdio_gives_the_arri_version(started) -> None:
    import arri

    assert isinstance(arri.__version__, str) and arri.__version__, repr(arri.__version__)
    info = _server_info(started)
    assert info.get("name") == "arri", f"server info: {info}"
    assert info.get("version") == arri.__version__, (
        f"server version in the handshake: {info.get('version')!r}, arri version: {arri.__version__!r}"
    )


@pytest.fixture
def iso(monkeypatch, tmp_path):
    ctx = js.Isolation(monkeypatch, tmp_path, demo=True).start()
    try:
        yield ctx
    finally:
        ctx.stop()
    ctx.check()


def test_m3_in_process_client_gets_the_arri_version(iso) -> None:
    import arri

    async def go(client):
        # The client keeps the server info in one of these two places.
        info = getattr(client, "server_info", None)
        if info is None:
            result = getattr(client, "initialize_result", None)
            info = getattr(result, "serverInfo", None) or getattr(result, "server_info", None)
        return info

    info = mt._mcp(go)
    assert info is not None, "the client has no server info"
    assert info.name == "arri", f"server info: {info}"
    assert info.version == arri.__version__, (
        f"server version: {info.version!r}, arri version: {arri.__version__!r}"
    )


# ---------------------------------------------------------------------------
# M2: azure_rbac_explain_role gives the permissions on the demo tenant
# ---------------------------------------------------------------------------


def _packaged_roles() -> list[dict]:
    """Read the role definition file of the package. The demo tenant uses this file."""
    from arri import demo

    return json.loads(Path(demo.BUILTIN_ROLES_FILE).read_text(encoding="utf-8"))


def _packaged_role(role_name: str) -> dict:
    matches = [role for role in _packaged_roles() if role.get("roleName") == role_name]
    assert len(matches) == 1, f"packaged roles with the name {role_name!r}: {len(matches)}"
    return matches[0]


def _packaged_permissions(role_name: str) -> dict[str, list[str]]:
    """Give the four permission lists of a packaged role, with the names of the tool result."""
    out: dict[str, list[str]] = {result_name: [] for _, result_name in _PERMISSION_NAMES}
    for block in _packaged_role(role_name).get("permissions") or []:
        for file_name, result_name in _PERMISSION_NAMES:
            out[result_name].extend(block.get(file_name) or [])
    return out


@pytest.mark.parametrize("role_name", ["Contributor", "Owner"])
def test_m2_explain_role_gives_the_permissions_of_the_demo_data(iso, role_name) -> None:
    expected = _packaged_permissions(role_name)
    # Section M says this about the demo data. If it is not true, the test
    # proves nothing.
    assert "*" in expected["actions"], f"packaged {role_name}: {expected['actions']}"
    if role_name == "Contributor":
        assert expected["not_actions"], "the packaged Contributor role has no notActions"

    data = mt.call_ok(_EXPLAIN, {"role_name": role_name})
    assert data["role_name"] == role_name, data["role_name"]
    got = data["permissions"]
    assert "*" in got["actions"], f"{role_name} actions: {got['actions']}"
    for _, name in _PERMISSION_NAMES:
        assert got[name] == expected[name], f"{role_name} {name}: {got[name]}"


def test_m2_explain_role_gives_the_data_actions_of_the_demo_data(iso) -> None:
    # Find a packaged role with one permission block that has data actions
    # and removed data actions. Contributor and Owner have none.
    names = sorted(
        role["roleName"]
        for role in _packaged_roles()
        if role.get("roleName")
        and len(role.get("permissions") or []) == 1
        and role["permissions"][0].get("dataActions")
        and role["permissions"][0].get("notDataActions")
    )
    assert names, "no packaged role has dataActions and notDataActions"
    role_name = names[0]
    expected = _packaged_permissions(role_name)

    data = mt.call_ok(_EXPLAIN, {"role_name": role_name})
    assert data["role_name"] == role_name, data["role_name"]
    for _, name in _PERMISSION_NAMES:
        assert data["permissions"][name] == expected[name], f"{role_name} {name}: {data['permissions'][name]}"


def test_m2_names_and_shape_of_the_result_do_not_change(iso) -> None:
    data = mt.call_ok(_EXPLAIN, {"role_name": "Contributor"})
    assert set(data) == _RESULT_KEYS, sorted(data)
    assert set(data["permissions"]) == _PERMISSION_KEYS, sorted(data["permissions"])
    for name, value in data["permissions"].items():
        assert isinstance(value, list), f"{name}: {type(value).__name__}"
        assert all(isinstance(item, str) for item in value), f"{name}: {value}"
    assert set(data["evaluated_in_subscription"]) == {"id", "name"}, data["evaluated_in_subscription"]


def _sdk_role_definition(role_name: str) -> Any:
    """Make a role definition in the shape of the Azure SDK from a packaged role."""
    role = _packaged_role(role_name)
    try:
        from azure.mgmt.authorization.models import Permission, RoleDefinition
    except ImportError:
        # The attributes are the same as those of the SDK model classes.
        Permission = RoleDefinition = SimpleNamespace
    blocks = [
        Permission(
            actions=list(block.get("actions") or []),
            not_actions=list(block.get("notActions") or []),
            data_actions=list(block.get("dataActions") or []),
            not_data_actions=list(block.get("notDataActions") or []),
        )
        for block in role.get("permissions") or []
    ]
    definition = RoleDefinition(
        role_name=role["roleName"],
        role_type=role.get("roleType", "BuiltInRole"),
        description=role.get("description"),
        permissions=blocks,
    )
    # Azure sets the ID. It is not a parameter of the SDK model class.
    definition.id = f"/providers/Microsoft.Authorization/roleDefinitions/{role['name']}"
    return definition


def test_m2_sdk_shape_role_definition_gives_the_same_result(iso) -> None:
    from arri import demo

    role_name = "Contributor"
    expected = _packaged_permissions(role_name)
    from_demo_shape = mt.call_ok(_EXPLAIN, {"role_name": role_name})

    definition = _sdk_role_definition(role_name)

    class _RoleDefinitions:
        def list(self, scope: str, filter: str | None = None, **kwargs: Any):
            yield definition

    class _SdkShapeClient:
        def __init__(self, credential: Any = None, subscription_id: str = "", *args: Any, **kwargs: Any):
            self.role_definitions = _RoleDefinitions()

    # In demo mode the code makes its client from this class. The replacement
    # gives the role definition in the SDK shape and makes no Azure call.
    iso.mp.setattr(demo, "DemoAuthorizationClient", _SdkShapeClient)
    from_sdk_shape = mt.call_ok(_EXPLAIN, {"role_name": role_name})

    assert from_sdk_shape["permissions"] == expected, from_sdk_shape["permissions"]
    for key in sorted(_RESULT_KEYS - {"permissions"}):
        assert from_sdk_shape[key] == from_demo_shape[key], (
            f"{key}: SDK shape {from_sdk_shape[key]!r}, demo shape {from_demo_shape[key]!r}"
        )


# ---------------------------------------------------------------------------
# N1 and N2: the two labels in the tenant summary of a CLI scan
# ---------------------------------------------------------------------------

# CR-17 J13: the heading is "TENANT-LEVEL ACCESS SUMMARY".
_SUMMARY_HEADING = "TENANT-LEVEL ACCESS SUMMARY"


@pytest.fixture(scope="module")
def demo_scan():
    """Run one demo scan with all subscriptions selected and with no AI model."""
    run = sb.run_demo(js.NO_MODEL_INPUT, llm_config=js.NO_MODEL_CONFIG)
    assert run.returncode == 0, run.detail()
    return run


def _demo_counts() -> tuple[int, int, int]:
    """Count the subscriptions, the role assignments and the different roles of the demo tenant."""
    from arri import demo

    data = json.loads(Path(demo.TENANT_FILE).read_text(encoding="utf-8"))
    assignments = data["role_assignments"]
    roles = {a["role_definition_id"].rstrip("/").rsplit("/", 1)[-1].lower() for a in assignments}
    # The two numbers must be different. If they are equal, a test cannot
    # see which label has which number.
    assert 0 < len(roles) < len(assignments), (len(roles), len(assignments))
    return len(data["subscriptions"]), len(assignments), len(roles)


def _summary_block(run) -> list[str]:
    """Give the lines of the tenant summary block, from the heading to the first empty line."""
    lines = run.stdout.splitlines()
    assert lines.count(_SUMMARY_HEADING) == 1, f"headings: {lines.count(_SUMMARY_HEADING)}\n" + run.detail()
    start = lines.index(_SUMMARY_HEADING)
    block: list[str] = []
    for line in lines[start:]:
        if not line.strip():
            break
        block.append(line)
    return block


def test_n1_tenant_summary_has_the_two_new_lines_in_order(demo_scan) -> None:
    subscriptions, assignments, roles = _demo_counts()
    block = _summary_block(demo_scan)
    assert len(block) >= 2 and set(block[1]) == {"="}, block
    assert block[2:] == [
        f"Subscriptions analyzed: {subscriptions}",
        f"Role assignments: {assignments}",
        f"Unique roles: {roles}",
    ], block


def test_n1_old_labels_are_not_in_the_output(demo_scan) -> None:
    run = demo_scan
    text = run.stdout + "\n" + run.stderr
    old = re.findall(r"Assigned roles:[ \t]*\d+", text)
    assert not old, f"the output has the old label with a number: {old}"
    assert "unique assignments" not in text.lower(), "the output has the text `Unique Assignments`"
    # The heading of the role table has no number, and it does not change.
    headings = [line for line in run.stdout.splitlines() if line.strip() == "Assigned roles:"]
    assert headings, "the heading `Assigned roles:` of the role table is not in the output"


def test_n2_the_two_numbers_do_not_change(demo_scan) -> None:
    _, assignments, roles = _demo_counts()
    block = _summary_block(demo_scan)
    # Read the numbers by position. Thus this test does not depend on the labels.
    numbers = []
    for line in block[2:]:
        match = re.fullmatch(r"[^:]+: (\d+)", line)
        assert match, f"line of the summary block: {line!r}"
        numbers.append(int(match.group(1)))
    assert numbers[1:] == [assignments, roles], f"numbers after the subscriptions line: {numbers[1:]}"
    metadata = demo_scan.report()["metadata"]
    assert [metadata["total_assignments"], metadata["unique_roles"]] == numbers[1:], (
        f"report: {metadata['total_assignments']}, {metadata['unique_roles']}; screen: {numbers[1:]}"
    )
