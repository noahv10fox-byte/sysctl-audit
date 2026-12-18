# sysctl-audit

[![CI](https://github.com/noahv10fox-byte/sysctl-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/sysctl-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`sysctl-audit` reads `sysctl.conf`/`sysctl.d` files offline and compares them
with a 25-setting Linux hardening baseline (kernel, memory, filesystem and
IPv4/IPv6 settings). It reports missing settings, weak values, conflicting
duplicates across files and unknown keys. It accepts dotted keys, slash keys
and `/proc/sys/...` paths, plain files, directories of `*.conf` files and stdin.

## Installation

```sh
python -m pip install -e .
sysctl-audit --version
```

## Showcase

Input (`demo-sysctl.conf`) with all baseline keys, three weak values and one
unknown key:

```text
kernel.randomize_va_space = 0
kernel.perf_event_paranoid = 1
net.ipv4.conf.all.rp_filter = 2
vm.mmap_min_addr = 65536
custom.vendor.setting = enabled
```

Run:

```console
$ sysctl-audit demo-sysctl.conf
sources: demo-sysctl.conf
settings: 26
findings: 3 (high=1, medium=2, low=0)
  [high] weak-setting: kernel.randomize_va_space = 0; expected 2 (enable full address space layout randomization)
  [medium] weak-setting: kernel.perf_event_paranoid = 1; expected >= 2 (restrict access to performance events)
  [medium] weak-setting: net.ipv4.conf.all.rp_filter = 2; expected 1 (enable strict reverse path filtering)
result: review the findings above
```

Layered sysctl.d audit:

```sh
sysctl-audit /etc/sysctl.d
sysctl-audit /etc/sysctl.conf /etc/sysctl.d/99-hardening.conf --strict
cat 99-hardening.conf | sysctl-audit - --json
```

- Multiple files are applied in the order given; the last value wins. When a
  key changes value between inputs, a `low` `duplicate-setting` finding shows
  both locations. Repeating the same value is not a finding.
- A directory audits its top-level `*.conf` files in name order (like
  `sysctl --system` does for a single directory).
- Keys can be written as `net.ipv4.ip_forward`, `net/ipv4/ip_forward` or
  `/proc/sys/net/ipv4/ip_forward`.
- Inline `#` and `;` comments are removed only outside quotes, so
  `custom.setting = "a#b"` keeps its value. A UTF-8 BOM is accepted.
- `--strict` exits with 1 when there are findings, 0 when clean and 1 on read,
  encoding or parse errors.
- JSON output contains `sources`, `setting_count`, `unknown_keys`,
  `finding_count`, `counts` and `findings` with severity, code, key and
  message.

## Hardening baseline

- **Kernel**: `randomize_va_space=2` (`high`), `kptr_restrict` 1 or 2 and
  `unprivileged_bpf_disabled` 1 or 2 (`high`), `dmesg_restrict=1`,
  `yama.ptrace_scope` 1-3, `io_uring_disabled` 1 or 2, `kexec_load_disabled=1`
  and `unprivileged_userns_clone=0` (`medium`).
- **Memory**: `vm.mmap_min_addr >= 65536` and `fs.suid_dumpable=0` (`high`),
  `vm.unprivileged_userfaultfd=0` (`medium`).
- **Filesystem**: `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`
  (`medium`), `fs.protected_fifos` and `fs.protected_regular` 1 or 2 (`low`).
- **Network**: `net.ipv4.conf.all.accept_redirects=0`, `send_redirects=0`,
  `accept_source_route=0`, `secure_redirects=0`, `rp_filter=1`,
  `tcp_syncookies=1`, `icmp_echo_ignore_broadcasts=1`,
  `net.ipv6.conf.all.accept_redirects=0` and `accept_source_route=0`.
- Numeric minimum rules (`perf_event_paranoid >= 2`, `mmap_min_addr >= 65536`)
  reject non-integers as weak. Comments, `key = value`, quoted values and
  duplicate detection work as shown above.

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
sysctl-audit demo.conf --format sarif > sysctl-audit.sarif

# Gate only on high findings, hide low findings from reports
sysctl-audit demo.conf --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
sysctl-audit demo.conf --write-baseline baseline.json
sysctl-audit demo.conf --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
sysctl-audit demo.conf --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a static comparison with a fixed baseline. It does not read the
  running kernel (`sysctl -a`), so settings that are active but absent from
  the supplied files are still reported as missing. Pass `/proc/sys` dumps
  converted to `key = value` text if you want to compare live values.
- The baseline is generic Linux hardening. Keys such as
  `kernel.unprivileged_userns_clone` exist only on some distributions, and
  some workloads need `io_uring`, user namespaces or `perf_event_paranoid`
  values that the baseline flags. Review each finding.
- `sysctl.d` drop-in ordering across `/etc`, `/run` and `/usr/lib` is not
  resolved; only the files you pass (or top-level `*.conf` in one directory)
  are applied in the given order. Globs are expanded by your shell, not by
  the tool.
- Key validation accepts letters, digits, `_`, `-` and dots after slash
  normalization. Unusual keys with other characters are rejected rather than
  audited. Values are not evaluated as booleans (`yes`/`no` are treated as
  strings).
- `sysctl` files are decoded as strict UTF-8 with optional BOM; binary files
  are rejected. There is no size limit and no directory recursion.

- - A finding has no per-file location once inputs are merged; SARIF uses the
  input file name for single-file runs and `sysctl` for multi-file runs.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
