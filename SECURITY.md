# Security Policy

SkillFreeze is itself a security tool, so it is held to a higher bar: the
default answer is to fail closed, write nothing during verification, and
treat everything it reads as untrusted data.

## Security properties (by design, and covered by the test suite)

- Zero dependencies; Python 3.10+ standard library only.
- `check` is read-only: it writes nothing unless `--report DIR` is passed.
- No network access, no subprocesses, no `eval`/`exec`, no shell.
- Symlinks are never followed or hashed; they are reported.
- Manifests are untrusted input: strict schema validation, relative POSIX
  paths only, no `..`/absolute/backslash/NUL paths, no duplicates, snapshot
  paths must mirror file paths, version pinning on `lock_version`.
- Resource bounds (depth 8, 2,000 files/skill, 10,000 files total,
  256 KB snapshots) enforced with fail-closed `SKFRZ-011`.
- Output hygiene: terminal control characters scrubbed; drift content
  labeled UNTRUSTED DATA; dynamically-sized markdown fences.

## Reporting a vulnerability

Please open a GitHub issue marked **[security]** for low-severity problems,
or email the maintainer directly for anything that could be weaponized
before a fix ships. Include: the finding, a reproduction, affected version,
and your assessment of impact. You will get an acknowledgement and a fix
timeline. Please do not test against systems you do not own.

## Trust boundaries

The baseline is only as trustworthy as the storage it lives in. Read
[references/threat-model.md](references/threat-model.md) before relying on
SkillFreeze in an adversarial environment: it documents both what the tool
defends against and what it explicitly does not.
