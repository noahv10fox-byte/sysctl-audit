from __future__ import annotations

import io
import json
import sys

import pytest

from sysctl_audit.audit import (
    AuditError,
    audit_inputs,
    parse_assignments,
    render_text,
    result_to_dict,
)
from sysctl_audit.cli import main

CLEAN_VALUES = {
    "kernel.randomize_va_space": "2",
    "kernel.kptr_restrict": "1",
    "kernel.dmesg_restrict": "1",
    "kernel.unprivileged_bpf_disabled": "1",
    "kernel.yama.ptrace_scope": "1",
    "kernel.perf_event_paranoid": "2",
    "kernel.unprivileged_userns_clone": "0",
    "fs.protected_hardlinks": "1",
    "fs.protected_symlinks": "1",
    "fs.protected_fifos": "1",
    "fs.protected_regular": "1",
    "fs.suid_dumpable": "0",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "vm.mmap_min_addr": "65536",
    "kernel.io_uring_disabled": "2",
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.secure_redirects": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.all.accept_source_route": "0",
    "kernel.kexec_load_disabled": "1",
    "vm.unprivileged_userfaultfd": "0",
}


def _clean_text() -> str:
    return "\n".join(f"{key} = {value}" for key, value in CLEAN_VALUES.items()) + "\n"


def test_clean_input_has_no_findings() -> None:
    result = audit_inputs([("hardening.conf", _clean_text())])
    assert result.sources == ("hardening.conf",)
    assert result.setting_count == 25
    assert result.unknown_keys == ()
    assert result.findings == ()
    text = render_text(result)
    assert "sources: hardening.conf" in text
    assert "settings: 25" in text
    assert "findings: 0 (high=0, medium=0, low=0)" in text
    assert "result: all baseline sysctl settings match in the supplied input" in text


def test_weak_missing_and_unknown_settings() -> None:
    text = """\
kernel.randomize_va_space = 0
kernel.kptr_restrict = 2
kernel.perf_event_paranoid = 1
vm.mmap_min_addr = 4096
custom.vendor.setting = enabled
"""
    result = audit_inputs([("weak.conf", text)])
    assert result.setting_count == 5
    assert result.unknown_keys == ("custom.vendor.setting",)
    weak = {f.key: f for f in result.findings if f.code == "weak-setting"}
    assert set(weak) == {
        "kernel.randomize_va_space",
        "kernel.perf_event_paranoid",
        "vm.mmap_min_addr",
    }
    assert weak["kernel.randomize_va_space"].severity == "high"
    assert "expected 2" in weak["kernel.randomize_va_space"].message
    assert weak["kernel.perf_event_paranoid"].severity == "medium"
    assert "expected >= 2" in weak["kernel.perf_event_paranoid"].message
    assert weak["vm.mmap_min_addr"].severity == "high"
    missing = {f.key: f for f in result.findings if f.code == "missing-setting"}
    assert "kernel.dmesg_restrict" in missing
    assert "kernel.kptr_restrict" not in missing
    assert missing["kernel.dmesg_restrict"].severity == "medium"
    assert "missing from the supplied input" in missing["kernel.dmesg_restrict"].message
    assert len(missing) == 21


def test_numeric_rules_accept_boundary_and_reject_non_integers() -> None:
    values = dict(CLEAN_VALUES)
    values["vm.mmap_min_addr"] = "65535"
    values["kernel.perf_event_paranoid"] = "high"
    result = audit_inputs([("numeric.conf", "\n".join(f"{k} = {v}" for k, v in values.items()))])
    weak = {f.key: f for f in result.findings if f.code == "weak-setting"}
    assert set(weak) == {"vm.mmap_min_addr", "kernel.perf_event_paranoid"}
    assert "expected >= 65536" in weak["vm.mmap_min_addr"].message
    assert "non-integer" in weak["kernel.perf_event_paranoid"].message

    at_boundary = dict(CLEAN_VALUES)
    at_boundary["vm.mmap_min_addr"] = "65536"
    at_boundary["kernel.perf_event_paranoid"] = "3"
    clean = audit_inputs(
        [("boundary.conf", "\n".join(f"{k} = {v}" for k, v in at_boundary.items()))]
    )
    assert clean.findings == ()


def test_duplicate_settings_across_inputs() -> None:
    first = "kernel.randomize_va_space = 2\nkernel.kptr_restrict = 1\n"
    second = "kernel.randomize_va_space = 0\nkernel.kptr_restrict = 1\n"
    result = audit_inputs([("a.conf", first), ("b.conf", second)])
    duplicates = [f for f in result.findings if f.code == "duplicate-setting"]
    assert len(duplicates) == 1
    assert duplicates[0].key == "kernel.randomize_va_space"
    assert duplicates[0].severity == "low"
    assert "the last value is used" in duplicates[0].message
    weak = [f for f in result.findings if f.code == "weak-setting"]
    assert len(weak) == 1
    assert weak[0].key == "kernel.randomize_va_space"
    assert result.setting_count == 2

    reversed_order = audit_inputs([("b.conf", second), ("a.conf", first)])
    assert not any(
        f.code == "weak-setting" and f.key == "kernel.randomize_va_space"
        for f in reversed_order.findings
    )


def test_parse_comments_quotes_and_inline_comments() -> None:
    text = """\
# full line comment
; another comment
kernel.randomize_va_space = 2 # full ASLR
kernel.kptr_restrict = "1"
custom.quoted = 'value'
"""
    assignments = parse_assignments(text, "test.conf")
    assert [a.key for a in assignments] == [
        "kernel.randomize_va_space",
        "kernel.kptr_restrict",
        "custom.quoted",
    ]
    assert assignments[0].value == "2"
    assert assignments[1].value == "1"
    assert assignments[2].value == "value"
    assert assignments[0].location == "test.conf:3"

    result = audit_inputs([("test.conf", text)])
    weak = {f.key for f in result.findings if f.code == "weak-setting"}
    assert "kernel.randomize_va_space" not in weak
    assert "kernel.kptr_restrict" not in weak
    assert result.unknown_keys == ("custom.quoted",)


def test_empty_input_reports_missing_settings() -> None:
    result = audit_inputs([("empty.conf", "\n# nothing here\n")])
    assert result.setting_count == 0
    assert len(result.findings) == 25
    assert all(f.code == "missing-setting" for f in result.findings)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("kernel.foo\n", "expected key = value"),
        (" = 1\n", "empty key"),
        ("kernel.foo =\n", "empty value for kernel.foo"),
    ],
)
def test_parse_errors(text: str, message: str) -> None:
    with pytest.raises(AuditError, match=message):
        parse_assignments(text, "bad.conf")


def test_render_and_dict_with_findings() -> None:
    result = audit_inputs([("weak.conf", "kernel.randomize_va_space = 0\nfs.suid_dumpable = 0\n")])
    text = render_text(result)
    assert "sources: weak.conf" in text
    assert "settings: 2" in text
    assert "findings: 24 " in text
    assert "  [high] weak-setting: kernel.randomize_va_space = 0; expected 2" in text
    assert "result: review the findings above" in text
    data = result_to_dict(result)
    assert data["sources"] == ["weak.conf"]
    assert data["setting_count"] == 2
    assert data["unknown_keys"] == []
    assert data["finding_count"] == 24
    assert data["counts"]["high"] >= 1
    first = data["findings"][0]
    assert first["code"] == "weak-setting"
    assert first["key"] == "kernel.randomize_va_space"


def test_cli_files_json_strict_stdin_and_errors(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    clean = tmp_path / "clean.conf"
    clean.write_text(_clean_text(), encoding="utf-8")
    weak = tmp_path / "weak.conf"
    weak.write_text("kernel.randomize_va_space = 0\n", encoding="utf-8")

    assert main([str(clean)]) == 0
    out = capsys.readouterr().out
    assert "settings: 25" in out
    assert "result: all baseline sysctl settings match in the supplied input" in out
    assert main([str(clean), "--strict"]) == 0
    capsys.readouterr()

    assert main([str(weak)]) == 0
    assert "kernel.randomize_va_space = 0" in capsys.readouterr().out
    assert main([str(weak), "--strict"]) == 1
    assert "result: review the findings above" in capsys.readouterr().out

    assert main([str(weak), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["finding_count"] == 25

    second = tmp_path / "second.conf"
    second.write_text("kernel.randomize_va_space = 2\n", encoding="utf-8")
    assert main([str(weak), str(second), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["sources"] == [str(weak), str(second)]
    codes = {(f["code"], f["key"]) for f in data["findings"]}
    assert ("duplicate-setting", "kernel.randomize_va_space") in codes
    assert ("weak-setting", "kernel.randomize_va_space") not in codes

    monkeypatch.setattr(sys, "stdin", io.StringIO(_clean_text()))
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["sources"] == ["-"]
    assert stdin_data["finding_count"] == 0

    bad = tmp_path / "bad.conf"
    bad.write_text("not a setting\n", encoding="utf-8")
    assert main([str(bad)]) == 1
    assert "expected key = value" in capsys.readouterr().err

    assert main([str(tmp_path / "missing.conf")]) == 1
    assert "cannot read" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "sysctl-audit 0.3.0"


def test_slash_keys_proc_paths_and_quoted_comments() -> None:
    text = """\
/proc/sys/kernel/randomize_va_space = 2
net/ipv4/conf/all/rp_filter = 1
custom.value = "a#b;c" # trailing comment
"""
    assignments = parse_assignments(text, "slash.conf")
    assert [a.key for a in assignments] == [
        "kernel.randomize_va_space",
        "net.ipv4.conf.all.rp_filter",
        "custom.value",
    ]
    assert assignments[2].value == "a#b;c"
    result = audit_inputs([("slash.conf", text)])
    assert result.unknown_keys == ("custom.value",)
    weak = {f.key for f in result.findings if f.code == "weak-setting"}
    assert weak == set()


def test_invalid_key_and_bom() -> None:
    with pytest.raises(AuditError, match="invalid key"):
        parse_assignments("kernel bad key = 1\n", "bad.conf")
    result = audit_inputs([("bom.conf", "\ufeffkernel.randomize_va_space = 2\n")])
    weak = [f for f in result.findings if f.code == "weak-setting"]
    assert weak == []
    assert result.setting_count == 1


def test_directory_binary_and_stdin_buffer(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    conf_dir = tmp_path / "sysctl.d"
    conf_dir.mkdir()
    (conf_dir / "10-base.conf").write_text("kernel.randomize_va_space = 2\n", encoding="utf-8")
    (conf_dir / "20-override.conf").write_text(
        "kernel.randomize_va_space = 0\nkernel.kptr_restrict = 1\n", encoding="utf-8"
    )
    (conf_dir / "notes.txt").write_text("ignored\n", encoding="utf-8")
    assert main([str(conf_dir), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["sources"] == [
        str(conf_dir / "10-base.conf"),
        str(conf_dir / "20-override.conf"),
    ]
    assert data["setting_count"] == 2
    codes = {(f["code"], f["key"]) for f in data["findings"]}
    assert ("duplicate-setting", "kernel.randomize_va_space") in codes
    assert ("weak-setting", "kernel.randomize_va_space") in codes

    assert main([str(conf_dir), "--strict"]) == 1
    capsys.readouterr()

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert main([str(empty_dir)]) == 1
    assert "contains no *.conf files" in capsys.readouterr().err

    binary = tmp_path / "binary.conf"
    binary.write_bytes(b"\xff\xfe\x00kernel.randomize_va_space = 2\n")
    assert main([str(binary)]) == 1
    assert "not valid UTF-8" in capsys.readouterr().err

    import types

    monkeypatch.setattr(
        sys,
        "stdin",
        types.SimpleNamespace(buffer=io.BytesIO(b"kernel.randomize_va_space = 2\n")),
    )
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["setting_count"] == 1


def test_fuzz_random_sysctl_text_never_crashes() -> None:
    import random

    rng = random.Random(5150)
    alphabet = "abc./=_#;\"' \t\n0123456789-"
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 220)))
        try:
            parse_assignments(text, "fuzz")
        except AuditError:
            continue
