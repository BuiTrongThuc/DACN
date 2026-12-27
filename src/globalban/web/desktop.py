"""Desktop (Edge WebView2) and local web-only launchers for GlobalBan."""

from __future__ import annotations

import ctypes
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import urlopen

import uvicorn

from globalban.console.service import GlobalBanConsoleService
from globalban.web.api import create_web_app


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_health(port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/health"
    while time.monotonic() < deadline:
        try:
            with urlopen(url, timeout=0.5) as resp:
                if resp.status == 200:
                    return True
        except (OSError, URLError, ValueError):
            time.sleep(0.1)
    return False


def _apply_window_theme(window: Any, theme: str = "dark") -> None:
    """Apply Windows 10/11 dark or light titlebar safely via pywinstyles or dwmapi."""
    if sys.platform != "win32" or window is None:
        return
    is_light = str(theme).strip().lower() == "light"
    try:
        import pywinstyles

        pywinstyles.apply_style(window, "light" if is_light else "dark")
        return
    except Exception:
        pass
    try:
        hwnd = getattr(window, "hwnd", None)
        if not hwnd:
            return
        dwmapi = ctypes.windll.dwmapi
        value = ctypes.c_int(0 if is_light else 1)
        for attr in (20, 19):  # DWMWA_USE_IMMUTABLE_DARK_MODE
            dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(int(hwnd)),
                ctypes.c_int(attr),
                ctypes.byref(value),
                ctypes.sizeof(value),
            )
    except Exception:
        pass


def _apply_dark_titlebar(window: Any) -> None:
    """Apply Windows 10/11 dark titlebar safely via pywinstyles or dwmapi."""
    _apply_window_theme(window, "dark")


class _DesktopBridge:
    """Small pywebview JS API bridge for native file dialogs."""

    def __init__(self, service: GlobalBanConsoleService) -> None:
        self._service = service
        self._window: Any = None

    def attach(self, window: Any) -> None:
        self._window = window

    def set_theme(self, theme: str) -> str:
        normalized = "light" if str(theme).strip().lower() == "light" else "dark"
        self._service.set_theme(normalized)
        _apply_window_theme(self._window, normalized)
        return normalized

    def browse_config_file(self) -> str | None:
        if self._window is None:
            return None
        try:
            import webview

            dialog_type = getattr(getattr(webview, "FileDialog", None), "OPEN", None)
            if dialog_type is None:
                dialog_type = getattr(webview, "OPEN_DIALOG", 10)
            result = self._window.create_file_dialog(
                dialog_type,
                allow_multiple=False,
                file_types=("YAML files (*.yaml;*.yml)", "All files (*.*)"),
            )
            if result and len(result) > 0:
                selected = str(result[0])
                self._service.set_config_path(selected)
                return selected
        except Exception:
            return None
        return None

    def save_text_file(self, default_name: str, content: str) -> str | None:
        if self._window is None:
            return None
        try:
            import webview

            dialog_type = getattr(getattr(webview, "FileDialog", None), "SAVE", None)
            if dialog_type is None:
                dialog_type = getattr(webview, "SAVE_DIALOG", 30)
            result = self._window.create_file_dialog(
                dialog_type,
                save_filename=default_name or "globalban-export.txt",
                file_types=("Text / Log files (*.txt;*.log;*.json)", "All files (*.*)"),
            )
            if result:
                target = Path(result[0] if isinstance(result, (list, tuple)) else str(result))
                target.write_text(content, encoding="utf-8")
                return str(target)
        except Exception:
            return None
        return None


def _start_uvicorn_background(
    service: GlobalBanConsoleService,
    *,
    port: int,
    auth_token: str,
) -> tuple[uvicorn.Server, threading.Thread, int]:
    bound_port = port if port > 0 else _pick_free_port()
    web_app = create_web_app(service, auth_token=auth_token)
    config = uvicorn.Config(
        web_app,
        host="127.0.0.1",
        port=bound_port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name="globalban-uvicorn")
    thread.start()
    _wait_for_health(bound_port, timeout=10.0)
    return server, thread, bound_port


def launch_desktop_app(config_path: str | None = None, port: int = 0) -> None:
    """Launch the GlobalBan Enterprise Security Console inside an Edge WebView2 desktop window."""
    import webview

    service = GlobalBanConsoleService()
    if config_path:
        try:
            service.set_config_path(config_path)
        except (OSError, ValueError):
            pass

    token = secrets.token_urlsafe(32)
    server, thread, bound_port = _start_uvicorn_background(service, port=port, auth_token=token)
    url = f"http://127.0.0.1:{bound_port}/?token={token}"
    bridge = _DesktopBridge(service)

    window = webview.create_window(
        "GlobalBan | Enterprise Security Console",
        url,
        width=1480,
        height=880,
        min_size=(1160, 760),
        background_color="#090D14",
        js_api=bridge,
    )
    bridge.attach(window)

    def _on_started() -> None:
        _apply_dark_titlebar(window)

    try:
        webview.start(_on_started)
    finally:
        server.should_exit = True
        service.shutdown()
        thread.join(timeout=2.0)


def run_web_only(
    config_path: str | None = None,
    port: int = 8770,
    open_browser: bool = True,
) -> None:
    """Run the GlobalBan Security Console as a local-only HTTP server without pywebview."""
    service = GlobalBanConsoleService()
    if config_path:
        try:
            service.set_config_path(config_path)
        except (OSError, ValueError):
            pass

    token = secrets.token_urlsafe(32)
    server, thread, bound_port = _start_uvicorn_background(service, port=port, auth_token=token)
    url = f"http://127.0.0.1:{bound_port}/?token={token}"
    print(f"GlobalBan Security Console listening on {url}", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        while thread.is_alive():
            thread.join(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        service.shutdown()
        thread.join(timeout=2.0)
