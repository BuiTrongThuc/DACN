"""Web and Desktop (Edge WebView2) console package for GlobalBan."""

from globalban.web.api import create_web_app
from globalban.web.desktop import launch_desktop_app, run_web_only

__all__ = ["create_web_app", "launch_desktop_app", "run_web_only"]
