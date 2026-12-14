"""
This is the judge guard for the stage 2 tests. It is not a test.

The stage 2 tests start the demo in a subprocess. They put this folder first
on PYTHONPATH and set ARRI_TEST_GUARD=1. Python then imports this file at
start-up, and the guard operates in the subprocess.

The guard does these steps:
- It blocks each outbound socket connection (AF_INET and AF_INET6) and each
  DNS lookup. The call raises ConnectionRefusedError.
- It makes each credential class in azure.identity raise an error when code
  makes an instance of it.
- It records each file open and each subprocess start, if the caller asks.

The guard writes one JSON line for each event to the file that
ARRI_TEST_GUARD_LOG names. The test reads that file. Thus the test sees an
attempt even when the code under test catches the error.

In-process tests load this file with importlib and call install() and
uninstall(). They do not use the audit hook, because Python cannot remove an
audit hook.
"""

from __future__ import annotations

import json
import os
import socket
import sys

_STATE: dict = {"fd": None, "saved": [], "busy": False}


def _log(kind: str, detail) -> None:
    fd = _STATE["fd"]
    if fd is None:
        return
    line = json.dumps({"kind": kind, "detail": detail}, default=str) + "\n"
    # os.write does not raise an "open" audit event. Thus no loop occurs.
    os.write(fd, line.encode("utf-8"))


def _blocked_connect(original):
    def connect(self, address, *args, **kwargs):
        if self.family in (socket.AF_INET, socket.AF_INET6):
            _log("connect", repr(address))
            raise ConnectionRefusedError("judge guard: network is blocked")
        return original(self, address, *args, **kwargs)

    return connect


def _blocked_create_connection(address, *args, **kwargs):
    _log("connect", repr(address))
    raise ConnectionRefusedError("judge guard: network is blocked")


def _blocked_getaddrinfo(host, *args, **kwargs):
    _log("getaddrinfo", repr(host))
    raise socket.gaierror("judge guard: DNS is blocked")


def _blocked_credential_init(cls_name):
    def __init__(self, *args, **kwargs):
        _log("credential", cls_name)
        raise RuntimeError(f"judge guard: {cls_name} was built")

    return __init__


def _patch(obj, name, value) -> None:
    _STATE["saved"].append((obj, name, getattr(obj, name)))
    setattr(obj, name, value)


def _patch_credentials() -> None:
    modules = []
    try:
        import azure.identity as identity

        modules.append(identity)
    except Exception:
        return
    try:
        import azure.identity.aio as identity_aio

        modules.append(identity_aio)
    except Exception:
        pass
    seen = set()
    for module in modules:
        for name in dir(module):
            cls = getattr(module, name, None)
            if not isinstance(cls, type) or not name.endswith("Credential"):
                continue
            if cls in seen:
                continue
            seen.add(cls)
            _patch(cls, "__init__", _blocked_credential_init(name))


def _audit(event: str, args) -> None:
    if _STATE["busy"]:
        return
    _STATE["busy"] = True
    try:
        if event == "open":
            path, mode, flags = (list(args) + [None, None, None])[:3]
            if isinstance(path, bytes):
                path = path.decode("utf-8", "replace")
            if isinstance(path, str):
                _log(
                    "open",
                    {"path": os.path.abspath(path), "mode": mode, "flags": flags},
                )
        elif event == "subprocess.Popen":
            _log("popen", repr(args[:2]))
        elif event == "os.system":
            _log("popen", repr(args))
    finally:
        _STATE["busy"] = False


def install(log_path: str, audit: bool = False) -> None:
    """Start the guard. Write events to log_path."""
    if _STATE["fd"] is None:
        _STATE["fd"] = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    _patch(socket.socket, "connect", _blocked_connect(socket.socket.connect))
    _patch(socket.socket, "connect_ex", _blocked_connect(socket.socket.connect_ex))
    _patch(socket, "create_connection", _blocked_create_connection)
    _patch(socket, "getaddrinfo", _blocked_getaddrinfo)
    _patch_credentials()
    if audit:
        sys.addaudithook(_audit)


def uninstall() -> None:
    """Stop the guard. Put back each original attribute."""
    while _STATE["saved"]:
        obj, name, value = _STATE["saved"].pop()
        setattr(obj, name, value)
    if _STATE["fd"] is not None:
        os.close(_STATE["fd"])
        _STATE["fd"] = None


def read_log(log_path: str) -> list[dict]:
    """Return the events in log_path as a list of dicts."""
    if not os.path.exists(log_path):
        return []
    with open(log_path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


if os.environ.get("ARRI_TEST_GUARD") == "1" and os.environ.get("ARRI_TEST_GUARD_LOG"):
    install(os.environ["ARRI_TEST_GUARD_LOG"], audit=True)
