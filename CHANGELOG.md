# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Offline parser for sysctl `key = value` configuration files, including
  comments, continuations across multiple files and duplicate detection.
- Hardening baseline with 16 kernel, filesystem, network and VM settings,
  exact allowed values and integer minimum checks.
- Findings for weak, missing and duplicate settings plus unknown key listing.
- Human-readable report, `--json` output, stdin (`-`) and `--strict` exit code.
- Tests with clean, weak, numeric, duplicate and malformed inputs, CI,
  tag-driven release workflow and MIT license.
