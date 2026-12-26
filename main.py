#!/usr/bin/env python3
"""AI-NIDS entry point:  python3 main.py   (menu)   or   python3 main.py --help"""
import sys

# Make sure box-drawing characters and arrows print correctly on Windows consoles.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from ainids.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
