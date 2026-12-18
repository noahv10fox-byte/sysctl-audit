# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added `conflicting-source` when two input files set the same sysctl key to
  different values; the last value still wins, matching `sysctl --system`.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- Nine more baseline rules: `rp_filter`, `accept_source_route`,
  `secure_redirects`, `tcp_syncookies`, `icmp_echo_ignore_broadcasts`,
  IPv6 redirects and source routes, `kexec_load_disabled` and
  `unprivileged_userfaultfd` (25 settings in total).
- Slash keys and `/proc/sys/...` paths are normalized to dotted keys.
- Directory audits for top-level `*.conf` files, clear errors for empty
  directories, missing files and invalid UTF-8.
- UTF-8 BOM handling.

### Fixed

- `#` and `;` inside quoted values are no longer stripped as comments.

### Changed

- Keys with invalid characters are rejected with a clear error.
- Files are decoded as strict UTF-8 instead of raising an unhandled error.

### Tests

- Added tests for slash/proc keys, quoted comments, BOM, invalid keys,
  directory audits, binary input, buffer stdin and a 300-case random fuzz
  loop; updated baseline counts for the new rules.

## [0.1.0] - 2026-12-16

### Added

- Offline sysctl audit against a 16-setting hardening baseline with
  missing-setting, weak-setting and duplicate-setting findings.
- Text and JSON output, stdin, multiple files and `--strict`.
- Tests, CI, tag-driven release workflow and MIT license.
