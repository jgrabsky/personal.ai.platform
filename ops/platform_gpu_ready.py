#!/usr/bin/env python3
"""Bounded Ollama GPU readiness helper for systemd startup.

The helper is installed root-owned beside this file. Device waits run as the
Ollama service identity. Discovery qualification may run as root so the
service account does not need journal access.
"""

from __future__ import annotations

import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import platform_health


def main(argv: list[str] | None = None) -> int:
    return platform_health.main(argv)


if __name__ == "__main__":
    sys.exit(main())
