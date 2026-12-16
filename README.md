# sysctl-audit

[![CI](https://github.com/noahv10fox-byte/sysctl-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/sysctl-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`sysctl-audit` checks sysctl configuration files offline against a small Linux
hardening baseline. It reports weak values, missing baseline keys, duplicate
definitions and unknown keys. It reads one or more files or standard input, and
can emit JSON for CI jobs. It never reads or changes live kernel settings.

## Installation

```sh
python -m pip install -e .
sysctl-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

For a file that contains the 16 baseline keys with recommended values except
`kernel.randomize_va_space = 0`:

```text
$ sysctl-audit weak.conf
sources: weak.conf
settings: 16
findings: 1 (high=1, medium=0, low=0)
  [high] weak-setting: kernel.randomize_va_space = 0; expected 2 (enable full address space layout randomization)
result: review the findings above
```

Use JSON, stdin, several files and the CI gate:

```sh
sysctl-audit weak.conf --json
sysctl-audit - < weak.conf
sysctl-audit 00-base.conf 99-local.conf
sysctl-audit weak.conf --strict
```

Files are processed in the order given. The last value for a key wins. When a
key has different values in more than one place, the tool adds a `low`
`duplicate-setting` finding. Without `--strict`, a valid input exits with code
0. `--strict` exits with code 1 when there is at least one finding. Parse
errors and unreadable files exit with code 1.

The JSON object has `sources`, `setting_count`, `unknown_keys`,
`finding_count`, `counts` (`high`, `medium`, `low`) and `findings` entries with
`severity`, `code`, `key` and `message`.

## Baseline

| Key | Expected | Severity |
| --- | --- | --- |
| `kernel.randomize_va_space` | `2` | high |
| `kernel.kptr_restrict` | `1` or `2` | high |
| `kernel.dmesg_restrict` | `1` | medium |
| `kernel.unprivileged_bpf_disabled` | `1` or `2` | high |
| `kernel.yama.ptrace_scope` | `1`, `2` or `3` | medium |
| `kernel.perf_event_paranoid` | integer `>= 2` | medium |
| `kernel.unprivileged_userns_clone` | `0` | medium |
| `fs.protected_hardlinks` | `1` | medium |
| `fs.protected_symlinks` | `1` | medium |
| `fs.protected_fifos` | `1` or `2` | low |
| `fs.protected_regular` | `1` or `2` | low |
| `fs.suid_dumpable` | `0` | high |
| `net.ipv4.conf.all.accept_redirects` | `0` | medium |
| `net.ipv4.conf.all.send_redirects` | `0` | medium |
| `vm.mmap_min_addr` | integer `>= 65536` | high |
| `kernel.io_uring_disabled` | `1` or `2` | medium |

Finding codes:

- `weak-setting`: the key is present but does not meet the expected value.
- `missing-setting`: the key is absent from the supplied input.
- `duplicate-setting`: the key has different values in the supplied input.

## Input rules

- Lines use `key = value` or `key=value` form. Empty lines and lines starting
  with `#` or `;` are ignored. Text from `#` or `;` to the end of a line is
  treated as a comment.
- Matching single or double quotes around a value are removed.
- A line without `=`, an empty key or an empty value is an error.
- Keys not in the baseline are stored as unknown keys and listed in JSON and
  in the setting count, but they do not create findings.

## Limits

- The audit checks only the text you supply. A missing key does not prove the
  running kernel lacks a setting: a value can come from another file, a boot
  argument, a kernel default or a systemd-sysctl drop-in not passed here.
- The baseline is generic. Routers, containers, desktops, older kernels and
  application hosts can require different values or may not have a key at all
  (for example `kernel.unprivileged_userns_clone` or
  `kernel.io_uring_disabled`).
- Numeric checks use unsigned base-10 parsing only. Values such as `0x10000`
  are reported as non-integers.
- The parser supports `key = value` text, not live `/proc/sys` trees, `sysctl
  -a` JSON output, or binary formats.
- The tool is read-only and works fully offline. It does not apply settings,
  check kernel version support, or verify that a file is loaded at boot.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
