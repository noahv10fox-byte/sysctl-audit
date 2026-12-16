"""Command-line entry point for ``python -m sysctl_audit``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
