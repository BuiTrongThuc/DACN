# -*- coding: utf-8 -*-
"""
redteam_web.desktop
===================
Desktop shell launcher for GlobalBan Red Team Attack Console:
  - Auto re-execs .venv\\Scripts\\python.exe if launched outside .venv (when present)
  - Binds FastAPI/Uvicorn strictly to 127.0.0.1 on a random free port
  - Opens Edge WebView2 via pywebview with Windows 10/11 dark titlebar
  - Supports --web-only to open in the default browser instead of WebView2
  - Cleanly shuts down all child processes on window close
"""

from __future__ import annotations

import atexit
import os
import secrets
import socket
import sys
import threading
import time
import webbrowser
from pathlib import Path
from urllib.request import urlopen

from attack_simulator.service import PROJECT_ROOT, RedTeamConsoleService
from redteam_web.api import create_app


def _maybe_reexec_venv() -> None:
    """Re-exec using local .venv\\Scripts\\python.exe if launched from system Python."""
    if os.environ.get("GLOBALBAN_NO_VENV_REEXEC") == "1":
        return
    venv_py = PROJECT_ROOT / ".venv" / "Scripts" / "python.exe"
    if not venv_py.is_file():
        return
    try:
        current = Path(sys.executable).resolve()
        target = venv_py.resolve()
        if current != target:
            env = os.environ.copy()
            env["GLOBALBAN_NO_VENV_REEXEC"] = "1"
            os.execve(str(target), [str(target), *sys.argv], env)
    except OSError:
        pass


def _reserve_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/health"
    while time.monotonic() < deadline:
        try:
            with urlopen(url, timeout=0.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.08)
    return False


def _apply_windows_dark_titlebar(window: object) -> None:
    if sys.platform != "win32":
        return
    try:
        import pywinstyles

        pywinstyles.apply_style(window, "dark")
    except Exception:
        pass
    try:
        import ctypes

        hwnd = ctypes.windll.user32.GetForegroundWindow()
        if hwnd:
            DWMWA_USE_IMMERSIVE_DARK_MODE = 20
            val = ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
    except Exception:
        pass


def launch_redteam_console(
    *,
    output_dir: Path | None = None,
    globalban_root: Path | None = None,
    web_only: bool = False,
    open_browser: bool = True,
) -> int:
    """Start the Red Team Attack Console (Edge WebView2 desktop window or --web-only)."""
    _maybe_reexec_venv()

    import uvicorn

    service = RedTeamConsoleService(
        output_dir=output_dir,
        globalban_root=globalban_root,
    )
    session_token = secrets.token_urlsafe(24)
    app = create_app(service=service, session_token=session_token)
    port = _reserve_loopback_port()

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True, name="redteam-uvicorn")
    server_thread.start()

    cleaned_up = False

    def _cleanup() -> None:
        nonlocal cleaned_up
        if cleaned_up:
            return
        cleaned_up = True
        try:
            service.shutdown()
        except Exception:
            pass
        server.should_exit = True

    atexit.register(_cleanup)

    if not _wait_for_health(port, timeout=12.0):
        print("[!] Khong the khoi dong may chu cuc bo FastAPI tren 127.0.0.1", file=sys.stderr)
        _cleanup()
        return 1

    url = f"http://127.0.0.1:{port}/?token={session_token}"

    if web_only:
        print("=" * 72)
        print(" GlobalBan | Red Team Attack Console (Web-Only Mode)")
        print(f" URL: {url}")
        print(" Nhan Ctrl+C de dung may chu.")
        print("=" * 72)
        if open_browser:
            webbrowser.open(url)
        try:
            while server_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            _cleanup()
        return 0

    try:
        import webview

        window = webview.create_window(
            "GlobalBan | Red Team Attack Console",
            url,
            width=1480,
            height=880,
            min_size=(1160, 760),
            background_color="#090D14",
        )

        def _on_shown() -> None:
            _apply_windows_dark_titlebar(window)

        def _on_closed() -> None:
            _cleanup()

        window.events.shown += _on_shown
        window.events.closed += _on_closed
        webview.start(gui="edgechromium")
    except Exception as exc:
        print(f"[WARN] PyWebView/Edge WebView2 khong kha dung ({exc}); chuyen sang trinh duyet web...", file=sys.stderr)
        if open_browser:
            webbrowser.open(url)
        try:
            while server_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
    finally:
        _cleanup()
    return 0
