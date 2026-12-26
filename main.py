"""Root launcher for GlobalBan (supports `python main.py`)."""

from pathlib import Path
import sys

_SRC_DIR = Path(__file__).resolve().parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))


def main() -> int:
    if len(sys.argv) > 1:
        from globalban.main import main as cli_main

        return cli_main()

    from globalban.app import main as app_main

    app_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
