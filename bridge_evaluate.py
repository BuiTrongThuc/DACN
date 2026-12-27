"""
bridge_evaluate.py
==================
Entrypoint cầu nối tại thư mục gốc, ủy quyền trực tiếp cho `redteam-harness/bridge_evaluate.py`
để tránh trùng lặp mã nguồn giữa thư mục gốc và gói triển khai VM.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

HARNESS_BRIDGE = Path(__file__).resolve().parent / "redteam-harness" / "bridge_evaluate.py"
_SPEC = importlib.util.spec_from_file_location("redteam_harness_bridge_evaluate", str(HARNESS_BRIDGE))
if _SPEC is None or _SPEC.loader is None:
    raise ImportError(f"Cannot load bridge_evaluate from {HARNESS_BRIDGE}")
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

ARTIFACTS_DIR = _MOD.ARTIFACTS_DIR
parse_utc = _MOD.parse_utc
resolve_case_dir = _MOD.resolve_case_dir
load_case_events = _MOD.load_case_events
main = _MOD.main

if __name__ == "__main__":
    main()
