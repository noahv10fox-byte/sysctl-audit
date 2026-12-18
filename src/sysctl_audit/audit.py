"""Parse sysctl key/value input and compare it with a hardening baseline."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

KEY_RE = re.compile(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$")


@dataclass(frozen=True)
class Rule:
    key: str
    allowed: frozenset[str]
    minimum: int | None
    severity: str
    reason: str


@dataclass(frozen=True)
class Assignment:
    key: str
    value: str
    location: str


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    key: str
    message: str


@dataclass(frozen=True)
class AuditResult:
    sources: tuple[str, ...]
    setting_count: int
    unknown_keys: tuple[str, ...]
    findings: tuple[Finding, ...]


def _allowed(*values: str) -> frozenset[str]:
    return frozenset(values)


RULES: tuple[Rule, ...] = (
    Rule(
        "kernel.randomize_va_space",
        _allowed("2"),
        None,
        "high",
        "enable full address space layout randomization",
    ),
    Rule(
        "kernel.kptr_restrict",
        _allowed("1", "2"),
        None,
        "high",
        "hide kernel pointers in /proc",
    ),
    Rule(
        "kernel.dmesg_restrict",
        _allowed("1"),
        None,
        "medium",
        "restrict kernel log access to privileged users",
    ),
    Rule(
        "kernel.unprivileged_bpf_disabled",
        _allowed("1", "2"),
        None,
        "high",
        "block unprivileged eBPF programs",
    ),
    Rule(
        "kernel.yama.ptrace_scope",
        _allowed("1", "2", "3"),
        None,
        "medium",
        "restrict ptrace to related or privileged processes",
    ),
    Rule(
        "kernel.perf_event_paranoid",
        frozenset(),
        2,
        "medium",
        "restrict access to performance events",
    ),
    Rule(
        "kernel.unprivileged_userns_clone",
        _allowed("0"),
        None,
        "medium",
        "disable unprivileged user namespace creation on kernels with this toggle",
    ),
    Rule(
        "fs.protected_hardlinks",
        _allowed("1"),
        None,
        "medium",
        "block hardlink creation on files the user does not own",
    ),
    Rule(
        "fs.protected_symlinks",
        _allowed("1"),
        None,
        "medium",
        "block following symlinks in sticky world-writable directories",
    ),
    Rule(
        "fs.protected_fifos",
        _allowed("1", "2"),
        None,
        "low",
        "block FIFO creation in sticky world-writable directories",
    ),
    Rule(
        "fs.protected_regular",
        _allowed("1", "2"),
        None,
        "low",
        "block regular file creation in sticky world-writable directories",
    ),
    Rule(
        "fs.suid_dumpable",
        _allowed("0"),
        None,
        "high",
        "prevent setuid processes from writing core dumps",
    ),
    Rule(
        "net.ipv4.conf.all.accept_redirects",
        _allowed("0"),
        None,
        "medium",
        "ignore ICMP redirects on all interfaces",
    ),
    Rule(
        "net.ipv4.conf.all.send_redirects",
        _allowed("0"),
        None,
        "medium",
        "do not send ICMP redirects",
    ),
    Rule(
        "vm.mmap_min_addr",
        frozenset(),
        65536,
        "high",
        "block mapping of low virtual addresses",
    ),
    Rule(
        "kernel.io_uring_disabled",
        _allowed("1", "2"),
        None,
        "medium",
        "disable or restrict io_uring",
    ),
    Rule(
        "net.ipv4.conf.all.rp_filter",
        _allowed("1"),
        None,
        "medium",
        "enable strict reverse path filtering",
    ),
    Rule(
        "net.ipv4.conf.all.accept_source_route",
        _allowed("0"),
        None,
        "medium",
        "ignore source-routed packets",
    ),
    Rule(
        "net.ipv4.conf.all.secure_redirects",
        _allowed("0"),
        None,
        "medium",
        "ignore secure ICMP redirects",
    ),
    Rule(
        "net.ipv4.tcp_syncookies",
        _allowed("1"),
        None,
        "medium",
        "enable SYN flood cookies",
    ),
    Rule(
        "net.ipv4.icmp_echo_ignore_broadcasts",
        _allowed("1"),
        None,
        "low",
        "ignore broadcast ICMP echo requests",
    ),
    Rule(
        "net.ipv6.conf.all.accept_redirects",
        _allowed("0"),
        None,
        "medium",
        "ignore IPv6 ICMP redirects",
    ),
    Rule(
        "net.ipv6.conf.all.accept_source_route",
        _allowed("0"),
        None,
        "medium",
        "ignore IPv6 source-routed packets",
    ),
    Rule(
        "kernel.kexec_load_disabled",
        _allowed("1"),
        None,
        "medium",
        "disable loading an alternate kernel with kexec",
    ),
    Rule(
        "vm.unprivileged_userfaultfd",
        _allowed("0"),
        None,
        "medium",
        "block unprivileged userfaultfd use",
    ),
)

RULES_BY_KEY = {rule.key: rule for rule in RULES}


class AuditError(ValueError):
    """Raised when sysctl input is not in key = value form."""


def _strip_comment(line: str) -> str:
    """Remove a # or ; comment that is not inside a quoted value."""

    quote: str | None = None
    for index, char in enumerate(line):
        if quote is not None:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char in "#;":
            return line[:index].rstrip()
    return line


def normalize_key(key: str) -> str:
    """Accept dotted keys, slash keys and /proc/sys paths."""

    key = key.strip()
    if key.startswith("/proc/sys/"):
        key = key[len("/proc/sys/") :]
    key = key.strip("/")
    return key.replace("/", ".")


def parse_assignments(text: str, source: str) -> list[Assignment]:
    """Parse sysctl configuration text into assignments."""

    if text.startswith("\ufeff"):
        text = text[1:]
    assignments: list[Assignment] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        line = _strip_comment(line)
        if not line:
            continue
        if "=" not in line:
            raise AuditError(f"{source}:{lineno}: expected key = value")
        raw_key, value = line.split("=", 1)
        key = normalize_key(raw_key)
        value = value.strip()
        if not key:
            raise AuditError(f"{source}:{lineno}: empty key")
        if not KEY_RE.fullmatch(key):
            raise AuditError(f"{source}:{lineno}: invalid key {raw_key.strip()!r}")
        if not value:
            raise AuditError(f"{source}:{lineno}: empty value for {key}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        assignments.append(Assignment(key=key, value=value, location=f"{source}:{lineno}"))
    return assignments


def _expected_text(rule: Rule) -> str:
    if rule.minimum is not None:
        return f">= {rule.minimum}"
    return " or ".join(sorted(rule.allowed))


def audit_inputs(inputs: list[tuple[str, str]]) -> AuditResult:
    """Audit a list of (source name, text) inputs in order."""

    values: dict[str, str] = {}
    locations: dict[str, str] = {}
    duplicate_findings: list[Finding] = []

    for source, text in inputs:
        for assignment in parse_assignments(text, source):
            previous = values.get(assignment.key)
            if previous is not None and previous != assignment.value:
                previous_source = locations[assignment.key].rsplit(":", 1)[0]
                if previous_source != source:
                    duplicate_findings.append(
                        Finding(
                            severity="medium",
                            code="conflicting-source",
                            key=assignment.key,
                            message=(
                                f"{assignment.key} differs between {previous_source} "
                                f"({previous!r}) and {source} ({assignment.value!r}); "
                                "the last value is used"
                            ),
                        )
                    )
                duplicate_findings.append(
                    Finding(
                        severity="low",
                        code="duplicate-setting",
                        key=assignment.key,
                        message=(
                            f"{assignment.key} is set to {previous!r} at "
                            f"{locations[assignment.key]} and to {assignment.value!r} at "
                            f"{assignment.location}; the last value is used"
                        ),
                    )
                )
            values[assignment.key] = assignment.value
            locations[assignment.key] = assignment.location

    findings: list[Finding] = list(duplicate_findings)
    for rule in RULES:
        expected = _expected_text(rule)
        if rule.key not in values:
            findings.append(
                Finding(
                    severity=rule.severity,
                    code="missing-setting",
                    key=rule.key,
                    message=(
                        f"{rule.key} is missing from the supplied input; expected {expected} "
                        f"({rule.reason})"
                    ),
                )
            )
            continue
        value = values[rule.key]
        if rule.minimum is not None:
            try:
                number = int(value, 10)
            except ValueError:
                findings.append(
                    Finding(
                        severity=rule.severity,
                        code="weak-setting",
                        key=rule.key,
                        message=(
                            f"{rule.key} = {value!r}; expected integer {expected}, "
                            f"got a non-integer value ({rule.reason})"
                        ),
                    )
                )
                continue
            if number < rule.minimum:
                findings.append(
                    Finding(
                        severity=rule.severity,
                        code="weak-setting",
                        key=rule.key,
                        message=(f"{rule.key} = {value}; expected {expected} ({rule.reason})"),
                    )
                )
        elif value not in rule.allowed:
            findings.append(
                Finding(
                    severity=rule.severity,
                    code="weak-setting",
                    key=rule.key,
                    message=f"{rule.key} = {value}; expected {expected} ({rule.reason})",
                )
            )

    unknown = sorted(key for key in values if key not in RULES_BY_KEY)
    return AuditResult(
        sources=tuple(source for source, _ in inputs),
        setting_count=len(values),
        unknown_keys=tuple(unknown),
        findings=tuple(findings),
    )


def result_to_dict(result: AuditResult) -> dict[str, Any]:
    counts = Counter(finding.severity for finding in result.findings)
    return {
        "sources": list(result.sources),
        "setting_count": result.setting_count,
        "unknown_keys": list(result.unknown_keys),
        "finding_count": len(result.findings),
        "counts": {
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "findings": [
            {
                "severity": finding.severity,
                "code": finding.code,
                "key": finding.key,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }


def render_text(result: AuditResult) -> str:
    counts = Counter(finding.severity for finding in result.findings)
    lines = [
        f"sources: {', '.join(result.sources) if result.sources else 'none'}",
        f"settings: {result.setting_count}",
        f"findings: {len(result.findings)} "
        f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, "
        f"low={counts.get('low', 0)})",
    ]
    for finding in result.findings:
        lines.append(f"  [{finding.severity}] {finding.code}: {finding.message}")
    if result.findings:
        lines.append("result: review the findings above")
    else:
        lines.append("result: all baseline sysctl settings match in the supplied input")
    return "\n".join(lines)
