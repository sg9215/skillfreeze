# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-30

### Added

- Initial public release.
- `freeze`: content-addressed baseline (SHA-256 per file, frontmatter name +
  description capture per skill, content snapshots for instruction files),
  written atomically; refuses to overwrite an existing baseline and refuses
  to freeze a partial scan.
- `check`: read-only drift detection with stable finding codes SKFRZ-001
  through SKFRZ-017: file modified/added/removed, skill new/vanished,
  trigger-drift (frontmatter description change), name-drift, shadow-skill
  detection, symlink skipping, oversize flagging, scan-bound fail-closed
  errors, corrupt-manifest fail-closed errors.
- `update`: explicit re-baselining after drift review.
- Reports: human text, `--json` machine output, `--report DIR` markdown
  report with instruction-level before/after diffs wrapped as untrusted
  data (dynamic fence sizing, control-character scrubbing, truncation).
- Security properties: zero dependencies, no network, no subprocesses, no
  eval/exec, symlink never followed, manifest treated as untrusted input
  with strict validation, resource bounds enforced fail-closed.
- 61 tests (core workflows, adversarial/security, report layer) and CI on
  Python 3.10-3.13 (Python 3.9 reached end of life in October 2025 and is no longer installable on current GitHub runners).
- Hardening from an independent adversarial review, each covered by a
  regression test in `tests/test_regressions.py`:
  - `.git`-named and non-active `.skillfreeze` directories are no longer a
    silent verification blind spot - they are excluded but always reported
    (new `SKFRZ-018`), and `--strict` fails on them.
  - `SKILL.md` frontmatter is never read through a symlink.
  - `--strict` now also fails on warnings (e.g. symlinks dropped into a
    frozen skill).
  - Operational failures (unreadable files/paths, unwritable report dirs,
    non-UTF-8 filenames) exit 2 with a clean message instead of a traceback
    with the drift exit code.
  - Manifests reject duplicate JSON keys, boolean `lock_version`, non-bool
    `oversize`, injected `created_utc`, and files larger than 64 MB.
  - Freeze writes baseline snapshots from the exact bytes that were hashed,
    and re-verifies after `update` so the baseline cannot diverge from what
    was approved.
  - A custom `--lock-dir` inside the audited library is rejected (the check
    would never converge).
  - Reports: control characters scrubbed from diff bodies, one diff block
    per changed file, `|` escaped in untrusted filenames, report-directory
    problems surfaced before analysis.

[0.1.0]: https://github.com/sg9215/skillfreeze/releases/tag/v0.1.0
