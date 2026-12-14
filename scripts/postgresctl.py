#!/usr/bin/env python3
"""Ponto de entrada compatível com os automatismos locais."""

import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "src"), str(root)]

from postgres_manager.cli import main  # noqa: E402

if __name__ == "__main__":
    if sys.argv[1:2] == ["control"]:
        from postgres_manager.control import main as control_main

        sys.exit(control_main(sys.argv[2:]))
    if sys.argv[1:2] == ["admin"]:
        from scripts.pgmanager.__main__ import main as admin_main

        sys.exit(admin_main(sys.argv[2:]))
    sys.exit(main())
