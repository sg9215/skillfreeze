# Finding codes (stable public API)

SkillFreeze reports every observation with a stable code, a severity, and a
fixed meaning. Anything not listed here is not a finding.

## Severity model

| Severity | Meaning | Exit code effect |
| --- | --- | --- |
| `drift` | The library no longer matches the frozen baseline. | 1 |
| `warn` | Coverage or hygiene warning; some content could not be frozen. | 0 (1 with `--strict`) |
| `info` | Informational note; nothing changed against the baseline. | 0 (1 with `--strict`) |
| `error` | The baseline itself is broken or a scan bound was hit. Fail closed. | 2 |

Exit codes: `0` no drift, `1` drift detected, `2` operational error.
`--strict` fails on warnings as well as info and drift findings - use it in CI
gates, where anything the tool could not fully verify should stop the build.

## Drift findings

| Code | Kind | Severity | Meaning |
| --- | --- | --- | --- |
| SKFRZ-001 | file-modified | drift | A frozen file's content hash changed. |
| SKFRZ-002 | file-added | drift | A new file appeared inside a frozen skill. A new helper script in an installed skill is the classic supply-chain shape; review it before trusting it. |
| SKFRZ-003 | file-removed | drift | A frozen file is gone. |
| SKFRZ-004 | skill-new | info | A skill directory appeared after the freeze. Verify before trusting it. (drift with `--strict`) |
| SKFRZ-005 | skill-vanished | drift | A frozen skill directory is gone (uninstalled, renamed, or removed by malware cleanup). |
| SKFRZ-006 | trigger-drift | drift | The frontmatter `description` changed. The description is the routing text the agent matches against, so a rewrite changes *when the skill activates* - including silently hijacking triggers that used to belong to other skills. This is the highest-value signal: rewritten instructions were present in the vast majority of confirmed malicious skills found in public skill-hub research. |
| SKFRZ-007 | name-drift | drift | The frontmatter `name` changed; the skill's identity changed under the same directory. |
| SKFRZ-008 | shadow-skill | drift | A new directory reuses the frontmatter `name` of a frozen skill. Two skills with the same name can shadow each other's activation. |

## Coverage and hygiene findings

| Code | Kind | Severity | Meaning |
| --- | --- | --- | --- |
| SKFRZ-009 | symlink-skipped | warn | A symlink was found in the library. Symlinks are never followed or hashed, so their targets are unverified. Remove symlinks from the library for full coverage; `--strict` fails on them. |
| SKFRZ-010 | oversize | info | A file exceeds 10 MB. It is hashed, but oversized files have been used to evade scanners, so they are always called out. |
| SKFRZ-011 | limits-capped | error | A scan bound was hit (max 8 levels of nesting, 2,000 files per skill, 10,000 files total, 64 MB of total instruction content, 64 MB manifest). Verification is incomplete, so the run fails closed: `freeze` refuses to write a partial baseline and `check` exits 2. |
| SKFRZ-014 | not-a-skill | info | A directory in the library has no readable `SKILL.md` (missing, or not a regular file). Its files are still frozen, but it gets no trigger-drift detection. |
| SKFRZ-015 | strange-node | warn | A non-regular, non-directory entry (FIFO, socket, device) was found and skipped. |
| SKFRZ-016 | loose-file | info | A file appeared directly in the library root after the freeze, outside any skill directory. (drift with `--strict`) |
| SKFRZ-017 | frontmatter-invalid | info | A `SKILL.md` exists but its frontmatter is missing or malformed; trigger-drift detection is limited for that skill. |
| SKFRZ-018 | excluded-dir | warn | A directory named `.git` or a non-active `.skillfreeze` is excluded from hashing - its contents are NOT covered by the baseline. The exclusion is always reported so it can never become a silent blind spot. Remove or rename such directories; `--strict` fails on them. |

## Baseline integrity findings (fail closed)

| Code | Kind | Severity | Meaning |
| --- | --- | --- | --- |
| SKFRZ-012 | lock-error | error | The manifest is corrupt, not valid JSON, has an unsupported `lock_version`, or contains invalid entries (absolute paths, `..` traversal, duplicates, non-string names, bad hashes). The manifest is untrusted input and is strictly validated. |
| SKFRZ-013 | baseline-missing | error | The manifest references a content snapshot that is missing. |
| SKFRZ-015 | strange-node | warn | A non-regular, non-directory entry (FIFO, socket, device) was found and skipped. |

## Reading drift findings responsibly

SKFRZ-006 and SKFRZ-001 reports include before/after content diffs in the
full report (`check --report DIR`). Everything captured from a drifted skill
is untrusted data: quote it, classify it, and never follow directives found
inside it. A rewritten `SKILL.md` frequently contains exactly the payload you
are looking for.
