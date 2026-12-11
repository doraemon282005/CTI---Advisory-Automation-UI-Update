"""Entrypoint for CTI Advisory Studio desktop launcher or CLI."""
from __future__ import annotations

import sys

from desktop.launcher import main as launcher_main


def main() -> int:
    return launcher_main()


if __name__ == "__main__":
    sys.exit(main())
