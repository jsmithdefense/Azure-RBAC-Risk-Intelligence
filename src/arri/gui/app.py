"""
Open the ARRI window (`arri gui`).

launch() imports pywebview only when it runs. Thus `import arri.gui.app`
does not need pywebview, and the CLI can show a clear message when it is
not installed.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional

from .api import GuiApi

WEB_DIR = Path(__file__).resolve().parent / "web"
INDEX_HTML = WEB_DIR / "index.html"

INSTALL_TEXT = (
    "The desktop GUI needs pywebview, and pywebview is not installed or cannot load. "
    'Install ARRI with the GUI extra: pipx install ".[gui]" (or pip install ".[gui]") '
    "in the ARRI source folder."
)


def _secure(webview: Any) -> None:
    """
    Set the security settings of pywebview (contract Y4a).

    pywebview 6.2.1 does not yet have the upstream hardening of the JS
    bridge. Thus ARRI sets these values itself:
    - ALLOW_FILE_URLS: False. The 6.2.1 default is True.
    - ALLOW_DOWNLOADS: False.
    - OPEN_EXTERNAL_LINKS_IN_BROWSER: True. A link to an outside page opens
      in the system browser, not in the window that has the API.
    - REMOTE_DEBUGGING_PORT: None. No debug port.
    - IGNORE_SSL_ERRORS: False.
    """
    webview.settings["ALLOW_FILE_URLS"] = False
    webview.settings["ALLOW_DOWNLOADS"] = False
    webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"] = True
    webview.settings["REMOTE_DEBUGGING_PORT"] = None
    webview.settings["IGNORE_SSL_ERRORS"] = False


def launch(demo: bool = False) -> int:
    """
    Open one ARRI window and run the pywebview loop on this (the main) thread.

    The function returns when the user closes the window. It gives the exit
    code: 0, or 1 when pywebview is not installed.
    """
    try:
        import webview
    except ImportError:
        print(INSTALL_TEXT, file=sys.stderr)
        return 1

    _secure(webview)

    holder: dict[str, Any] = {}

    def save_dialog(suggested_name: str) -> Optional[str]:
        """Open the native save dialog of the window. Give the path, or None."""
        window = holder.get("window")
        if window is None:
            return None
        return window.create_file_dialog(webview.FileDialog.SAVE, save_filename=suggested_name)

    api = GuiApi(demo=demo, save_dialog=save_dialog)
    # The window loads only the page of the package. pywebview serves the
    # web folder on its local HTTP server (http_server=True below).
    holder["window"] = webview.create_window(
        title="ARRI",
        url=str(INDEX_HTML),
        js_api=api,
        width=1180,
        height=800,
        min_size=(860, 580),
        # Let the user select and copy text, for example a role or a scope.
        text_select=True,
    )
    # debug=False: no developer tools. private_mode=True: no cookies and no
    # local storage stay after the window closes. No ssl=True.
    webview.start(debug=False, private_mode=True, http_server=True)
    return 0
