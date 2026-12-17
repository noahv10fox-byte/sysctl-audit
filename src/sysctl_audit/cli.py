"""Command-line interface for sysctl-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .audit import AuditError, audit_inputs, render_text, result_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sysctl-audit",
        description="Audit sysctl setting files against a hardening baseline.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "files",
        nargs="+",
        help="sysctl config files, a directory of *.conf files, or - for standard input",
    )
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with code 1 when the input has findings",
    )
    return parser


def _expand_inputs(names: Sequence[str]) -> tuple[list[tuple[str, str | None]], list[str]]:
    expanded: list[tuple[str, str | None]] = []
    errors: list[str] = []
    for name in names:
        if name == "-":
            expanded.append(("-", None))
            continue
        path = Path(name)
        if path.is_dir():
            found = sorted(item for item in path.glob("*.conf") if item.is_file())
            if not found:
                errors.append(f"error: directory {name} contains no *.conf files")
            for item in found:
                expanded.append((str(item), str(item)))
        elif path.is_file():
            expanded.append((name, name))
        else:
            errors.append(f"error: cannot read {name}: no such file or directory")
    return expanded, errors


def _read_source(name: str, path: str | None) -> tuple[str | None, str | None]:
    if path is None:
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is None:
            text: str = sys.stdin.read()
            return text, None
        data: bytes = buffer.read()
    else:
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            return None, f"error: cannot read {name}: {exc.strerror or exc}"
    try:
        return data.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return None, f"error: cannot read {name}: not valid UTF-8 text"


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    expanded, errors = _expand_inputs(args.files)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)
    inputs: list[tuple[str, str]] = []
    for name, path in expanded:
        text, error = _read_source(name, path)
        if error is not None:
            print(error, file=sys.stderr)
            had_error = True
            continue
        assert text is not None
        inputs.append((name, text))
    try:
        result = audit_inputs(inputs)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result_to_dict(result), indent=2))
    else:
        print(render_text(result))
    if had_error:
        return 1
    if args.strict and result.findings:
        return 1
    return 0
