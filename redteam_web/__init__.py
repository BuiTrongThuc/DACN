# -*- coding: utf-8 -*-
"""GlobalBan Red Team Web Console & Desktop Shell."""

from redteam_web.api import create_app
from redteam_web.desktop import launch_redteam_console

__all__ = ["create_app", "launch_redteam_console"]
