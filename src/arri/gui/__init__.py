"""
The desktop GUI of ARRI (`arri gui`).

- api.py: GuiApi, the small API class that the page calls through the
  pywebview bridge. It does not import pywebview.
- app.py: launch(), which makes the window and starts pywebview.
- web/: the page (HTML, CSS and JavaScript). These are static files only.

This package does not import pywebview. Only app.launch() imports it.
"""
