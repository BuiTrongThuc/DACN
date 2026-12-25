from __future__ import annotations

from pathlib import Path
import tkinter as tk
from typing import TYPE_CHECKING

from attack_simulator.ui.main_window import ModernRedTeamStudioApp

if TYPE_CHECKING:
    from attack_simulator.service import RedTeamConsoleService


def launch_gui(
    output_dir: Path | None = None,
    globalban_root: Path | None = None,
    service: RedTeamConsoleService | None = None,
) -> None:
    root = tk.Tk()
    ModernRedTeamStudioApp(
        root,
        output_dir=output_dir,
        globalban_root=globalban_root,
        service=service,
    )
    root.mainloop()


__all__ = ["ModernRedTeamStudioApp", "launch_gui"]
