"""
Shared helpers for the CR-22 judge tests (v0.3.0). This file is not a test.
It uses the fakes of tests/fixtures/cr17 and tests/fixtures/cr20.

- many(n): a tenant with n principals, in the rank order P(1), P(2), ...
- FailTenant: a tenant whose read of one subscription raises an error.
- azure_error(): the errors of the Azure SDK, with a marker and an object ID
  in the message. No output of ARRI can show them (F1).
- SubList: a subscription list with the attribute skipped (F3).
- cli_lines(), shown_names(): the reads of the CLI output.

IDs: only the demo form 00000000-0000-0000-0000-0000000000NN, and the IDs of
built-in roles.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional

_HERE = Path(__file__).resolve().parent
TESTS = _HERE.parent.parent
ROOT = TESTS.parent
SRC = ROOT / "src" / "arri"


def load(name: str, path: Path) -> Any:
    """Load a file as a module, one time."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


cs = load("_arri_judge_cr20_support", _HERE.parent / "cr20" / "judge_support.py")
js = cs.js
pid = js.pid
S1, S2, S3 = pid("01"), pid("02"), pid("03")

# ---------------------------------------------------------------------------
# The exact texts of the contract
# ---------------------------------------------------------------------------

READ_ONLY_TEXT = (
    "Can read the settings of resources. Cannot change resources or access control. "
    "The settings can include sensitive details."
)
UNSAFE_TEXT = (
    "The assignment ID has a character that a shell can read as a command. "
    "Remove the assignment in the Azure portal."
)
SIGN_IN_PREFIX = "Azure did not accept the sign-in: "


def count_line(shown: int, total: int) -> str:
    """S3: the line of the CLI and of the PDF."""
    if total == 1:
        return "Showing the only principal."
    if shown >= total:
        return f"Showing all {total} principals."
    return f"Showing {shown} of {total} principals. The report file lists all of them."


def quiet_line(total: int) -> str:
    """S3: the line of --quiet."""
    if total == 1:
        return "1 principal found. The report file lists it."
    return f"{total} principals found. The report file lists all of them."


def skipped_line(count: int) -> str:
    """F3."""
    if count == 1:
        return "1 subscription is not listed, because its state is not Enabled. ARRI does not scan it."
    return f"{count} subscriptions are not listed, because their state is not Enabled. ARRI does not scan them."


def read_error(name: str, sub: str, kind: str) -> str:
    """F1, and F4 for an error of the sign-in that has an HTTP status."""
    end = (
        "Sign in again, or select other subscriptions."
        if kind in AUTH_KINDS
        else "Select only subscriptions on which the account has Reader, or try again later."
    )
    return f'ARRI could not read the subscription "{name}" ({sub}): {REASONS[kind]}. The scan stopped and wrote no report. {end}'


def list_error(kind: str) -> str:
    """F5, and F6 for an error of the sign-in that has an HTTP status: the subscription list."""
    end = "Sign in again." if kind in AUTH_KINDS else "Check the network connection, or try again later."
    return f"ARRI could not list the subscriptions: {REASONS[kind]}. {end}"


def role_error(name: str, sub: str, kind: str) -> str:
    """F5 and F6: explain_role."""
    end = "Sign in again, or select a different subscription." if kind in AUTH_KINDS else "Try again later."
    return f'ARRI could not read the subscription "{name}" ({sub}): {REASONS[kind]}. {end}'


# ---------------------------------------------------------------------------
# A tenant with n principals
# ---------------------------------------------------------------------------


def P(i: int) -> str:
    """The ID of principal i of many(). It is not equal to an assignment name."""
    assert 1 <= i <= 60, i
    return pid(f"{3 + i:02x}")


def name_of(i: int) -> str:
    return f"judge-user-{i:02d}."


def many(n: int, subs: Optional[list] = None) -> tuple[Any, Any]:
    """
    Give a tenant with n principals, and its Graph. Each principal has one
    data role on one resource group, so all have the same rank. The name
    gives the order.
    """
    tenant = js.FakeTenant(subs or [(S1, "judge-sub-one")])
    graph = js.FakeGraph()
    for i in range(1, n + 1):
        tenant.add(P(i), "User", "Storage Blob Data Contributor", js.sub_scope(S1, f"rg-judge-{i:02d}"))
        graph.user(P(i), name_of(i))
    return tenant, graph


def shown_names(text: str) -> list[int]:
    """The numbers of the principals of many() that a text names."""
    return [i for i in range(1, 61) if name_of(i) in text]


def scan(monkeypatch, tmp_path: Path, tenant: Any, graph: Any, **kwargs: Any) -> tuple[dict, Optional[dict], Optional[Path]]:
    """Run run_analysis on the fakes with each keyword. Give the result, the report and its path."""
    from arri import analysis_api

    cs.seams(monkeypatch, tmp_path, tenant, graph)
    result = analysis_api.run_analysis(None, **kwargs)
    if not kwargs.get("save_report"):
        return result, None, None
    assert result.get("report_path"), f"judge: no report was saved: {result.get('report_error')!r}"
    path = Path(result["report_path"])
    return result, json.loads(path.read_text(encoding="utf-8")), path


# ---------------------------------------------------------------------------
# F1, F2. The errors of the Azure SDK
# ---------------------------------------------------------------------------

# These texts are in the message of each error. No output shows them.
MARK = "judge-azure-message"
OBJECT_ID = pid("ab")
MESSAGE = f"{MARK}: the client with object id '{OBJECT_ID}' has no access"


class _Reply:
    """The HTTP reply that an HttpResponseError reads."""

    def __init__(self, status: int, code: Optional[str]):
        self.status_code = status
        self.reason = "judge-reason"
        self.headers: dict[str, str] = {}
        self._body = json.dumps({"error": {"code": code, "message": MESSAGE}}) if code else "judge: not JSON"

    def text(self, encoding: Any = None) -> str:
        return self._body

    def body(self) -> bytes:
        return self._body.encode("utf-8")


def azure_error(kind: str) -> Exception:
    """Make one error of the Azure SDK."""
    from azure.core import exceptions as ex

    if kind == "forbidden":
        return ex.HttpResponseError(message=MESSAGE, response=_Reply(403, "AuthorizationFailed"))
    if kind == "not_found":
        return ex.ResourceNotFoundError(message=MESSAGE, response=_Reply(404, "SubscriptionNotFound"))
    if kind == "throttled":
        return ex.HttpResponseError(message=MESSAGE, response=_Reply(429, "TooManyRequests"))
    if kind == "no_code":
        return ex.HttpResponseError(message=MESSAGE, response=_Reply(503, None))
    if kind == "network":
        return ex.ServiceRequestError(MESSAGE)
    if kind == "timeout":
        return ex.ServiceResponseTimeoutError(MESSAGE)
    if kind == "auth_code":
        return ex.ClientAuthenticationError(message=MESSAGE, response=_Reply(401, "InvalidAuthenticationTokenTenant"))
    if kind == "auth_no_code":
        return ex.ClientAuthenticationError(message=MESSAGE, response=_Reply(401, None))
    if kind == "sign_in":
        return ex.ClientAuthenticationError(message="judge: the sign-in expired")
    raise AssertionError(f"judge: unknown error {kind}")


# The REASON of the F1 text.
REASONS = {
    "forbidden": "HTTP 403 AuthorizationFailed",
    "not_found": "HTTP 404 SubscriptionNotFound",
    "throttled": "HTTP 429 TooManyRequests",
    "no_code": "HTTP 503",
    "network": "ServiceRequestError",
    "timeout": "ServiceResponseTimeoutError",
    "auth_code": "HTTP 401 InvalidAuthenticationTokenTenant",
    "auth_no_code": "HTTP 401",
}
# F4, F6: a ClientAuthenticationError that has an HTTP status.
AUTH_KINDS = ("auth_code", "auth_no_code")


class FailTenant(cs.CondTenant):
    """
    A tenant whose read of one subscription raises an error.

    broken: the subscription ID.
    error: the exception.
    where: "assignments" (the list call), "later_page" (the iteration of the
    list, after the first item), "definitions" (the default read of the role
    definitions) or "preview" (only the preview read of them).
    """

    def __init__(self, subscriptions: list, broken: str, error: Exception, where: str = "assignments"):
        super().__init__(subscriptions)
        self.broken, self.error, self.where = broken, error, where

    def client_class(self) -> type:
        tenant, base = self, super().client_class()

        def pages(items: list):
            yield from items[:1]
            raise tenant.error

        class Broken:
            def __init__(self, real: Any, sub: str, version: Optional[str], what: str):
                self._real, self._sub, self._version, self._what = real, sub, version, what

            def _call(self, method: str, *args: Any, **kwargs: Any):
                if self._sub == tenant.broken:
                    if self._what == "assignments" and tenant.where == "assignments":
                        raise tenant.error
                    if self._what == "assignments" and tenant.where == "later_page":
                        return pages(list(getattr(self._real, method)(*args, **kwargs)))
                    if self._what == "definitions":
                        if tenant.where == "definitions" or (tenant.where == "preview" and self._version):
                            raise tenant.error
                return getattr(self._real, method)(*args, **kwargs)

            def list(self, *args: Any, **kwargs: Any):
                return self._call("list", *args, **kwargs)

            def list_for_scope(self, *args: Any, **kwargs: Any):
                return self._call("list_for_scope", *args, **kwargs)

        class FailClient:
            def __init__(self, credential: Any = None, subscription_id: str = "", api_version: Optional[str] = None, **kwargs: Any):
                real = base(credential, subscription_id, api_version=api_version, **kwargs)
                self.role_definitions = Broken(real.role_definitions, subscription_id, api_version, "definitions")
                self.role_assignments = Broken(real.role_assignments, subscription_id, api_version, "assignments")

        return FailClient


SUB_NAMES = {S1: "judge-sub-one", S2: "judge-sub-two", S3: "judge-sub-three"}


def failing(broken: str, kind: str, where: str = "assignments") -> FailTenant:
    """Three subscriptions, each with an Owner and a Reader. The read of one fails."""
    tenant = FailTenant(list(SUB_NAMES.items()), broken, azure_error(kind), where)
    for sub in SUB_NAMES:
        tenant.add(P(1), "User", "Owner", js.sub_scope(sub))
        tenant.add(P(2), "User", "Reader", js.sub_scope(sub))
    return tenant


# ---------------------------------------------------------------------------
# F3. The subscriptions with an other state
# ---------------------------------------------------------------------------


class SubList(list):
    """A list as enumerate_subscriptions gives it: with the attribute skipped."""

    skipped = 0


def sub_list(items: list, skipped: int) -> SubList:
    out = SubList(dict(s) for s in items)
    out.skipped = skipped
    return out


def with_skipped(tenant: Any, skipped: int) -> Any:
    """Make the subscription list of a fake tenant hold the attribute skipped."""
    tenant.subscription_list = lambda: sub_list(tenant.subscriptions, skipped)
    return tenant


def fake_subscription_client(states: list, error: Optional[Exception] = None) -> type:
    """
    A fake of azure.mgmt.subscription.SubscriptionClient with one subscription
    for each state. With an error, the list raises it after the last item.
    """

    class Client:
        def __init__(self, credential: Any = None, *args: Any, **kwargs: Any):
            items = [
                SimpleNamespace(subscription_id=pid(f"{i + 1:02x}"), display_name=f"judge-sub-{i + 1}", state=state)
                for i, state in enumerate(states)
            ]

            def pages():
                yield from items
                if error is not None:
                    raise error

            self.subscriptions = SimpleNamespace(list=pages)

    return Client


def broken_list(monkeypatch, kind: str) -> Any:
    """
    F5: a tenant whose subscription list fails. The function
    enumerate_subscriptions of ARRI reads it, and only the Azure client is a
    fake. Thus ARRI can handle the error in that function or after it.
    """
    import azure.mgmt.subscription as package

    from arri import rbac_collector

    real = rbac_collector.enumerate_subscriptions
    monkeypatch.setattr(package, "SubscriptionClient", fake_subscription_client(["Enabled"], azure_error(kind)))
    tenant = cs.CondTenant([(S1, "judge-sub-one")])
    tenant.add(P(1), "User", "Owner", js.sub_scope(S1))
    tenant.subscription_list = lambda: real(js.FakeCredential())
    return tenant


# ---------------------------------------------------------------------------
# The GUI bridge on the fakes
# ---------------------------------------------------------------------------


def gui_api(ctx: Any, tenant: Any, graph: Any) -> Any:
    """A signed-in GuiApi on the fake tenant. It has the subscription list."""
    from arri import analysis_api, rbac_collector, signin

    # use_subs() has a resolver that makes a plain list. Keep the one of ARRI,
    # so that the attribute skipped (F3) can go through it.
    resolver = analysis_api._resolve_target_subscriptions
    ctx.use_subs({"subs": tenant.subscriptions})
    ctx.mp.setattr(analysis_api, "_resolve_target_subscriptions", resolver)
    cred = js.FakeCredential()
    status = {"signed_in": True, "username": cred.username, "tenant_id": js.TENANT, "signed_in_at": None}
    ctx.mp.setattr(signin, "status", lambda *a, **k: dict(status))
    ctx.mp.setattr(analysis_api, "_credential", lambda *a, **k: cred)
    ctx.mp.setattr(analysis_api, "_client_factory", lambda *a, **k: tenant.client_class())
    ctx.mp.setattr(analysis_api, "enumerate_subscriptions", lambda *a, **k: tenant.subscription_list())
    ctx.mp.setattr(rbac_collector, "enumerate_subscriptions", lambda *a, **k: tenant.subscription_list())
    js.install_graph(ctx.mp, graph, block_sockets=False)
    return ctx.api()


def no_raw_text(text: str, label: str) -> None:
    """F1: no output shows the message of Azure or an object ID in it."""
    for part in (MARK, OBJECT_ID, "judge-reason", "Traceback"):
        assert part not in text, f"F1: {label} shows {part!r}: {text[-1500:]}"


def readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def flat(text: str) -> str:
    return " ".join(str(text).split())
