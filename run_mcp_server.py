#!/usr/bin/env python
"""
This file starts the ARRI MCP server.

The preferred command is `arri-mcp`. `pip install -e .` or `pipx install`
makes that command. This file stays for MCP client configs that name it.

`src/arri/mcp_server.py` uses imports that are relative to the package. Thus
you cannot start that file directly. The command
`python src/arri/mcp_server.py` fails with this message: "attempted relative
import with no known parent package".

An MCP client does not always set the working directory of the server that it
starts. Thus you must not depend on the working directory. This file adds the
src/ folder of the repository to sys.path and then starts the server. Thus the
command operates from any directory, also when the package is not installed.

Use this file as the MCP server command, or use `arri-mcp`.
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from arri.mcp_server import main  # noqa: E402  (set sys.path before this import)

if __name__ == "__main__":
    main()
