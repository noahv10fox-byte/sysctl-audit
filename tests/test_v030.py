"""Tests for 0.3.0 features."""

from __future__ import annotations

from sysctl_audit.audit import audit_inputs

CLEAN = """kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
"""


def test_v030_conflicting_values_between_files() -> None:
    result = audit_inputs(
        [
            ("a.conf", "kernel.randomize_va_space = 2\n"),
            ("b.conf", "kernel.randomize_va_space = 0\n"),
        ]
    )
    conflicts = [f for f in result.findings if f.code == "conflicting-source"]
    assert len(conflicts) == 1
    assert conflicts[0].severity == "medium"
    assert "a.conf" in conflicts[0].message and "b.conf" in conflicts[0].message
    single = audit_inputs(
        [("a.conf", "kernel.randomize_va_space = 2\nkernel.randomize_va_space = 0\n")]
    )
    assert all(f.code != "conflicting-source" for f in single.findings)
    assert CLEAN
