# Threat model and trust boundaries

## What SkillFreeze is

A local integrity baseline for an *installed* skills library: it freezes a
content-addressed manifest (SHA-256 per file, per-skill frontmatter capture)
plus content snapshots of instruction files, and later compares the live
library against that baseline.

## The attacks it addresses

These are not hypothetical; every one has a documented public case in the
agent-skills ecosystem (see the research links in the README).

| Attack | How SkillFreeze responds |
| --- | --- |
| **Silent update / auto-update abuse**: an updater replaces or extends an installed skill after you vetted it. Auto-updater skills have been used to install persistent C2 channels (Unit 42 analysis of ClawHavoc). | Any byte change after the freeze is a `SKFRZ-001` drift finding; new files are `SKFRZ-002`. |
| **Trigger hijacking**: a rewritten frontmatter `description` makes the skill activate in new situations (credential handling, network access, all tasks). Prompt injection inside skill files was present in 91% of confirmed malicious skills in Snyk's ToxicSkills research. | `SKFRZ-006` specifically compares the trigger text, and the full report shows the before/after description diff. |
| **Dropped helper scripts**: a new file appears inside a frozen skill. | `SKFRZ-002` flags it before it can look normal. |
| **Shadow skills**: a second directory reusing a frozen skill's `name` competes for the same activation routing. | `SKFRZ-008` detects the name collision. |
| **Baseline tampering**: an attacker edits the manifest to hide earlier tampering. | The manifest is treated as untrusted input: strict schema validation, duplicate-JSON-key rejection, path rules (no absolute paths, no `..`, no backslashes, no NUL, no duplicates), snapshot-path mirroring, type checks that reject booleans where ints belong, a size cap, and fail-closed `SKFRZ-012`/`SKFRZ-013` errors instead of silently continuing. |
| **Scanner evasion via padding**: oversized files crafted to exceed scanner thresholds (documented in the Unit 42 ClawHub analysis). | Bounds are *reported*, never silently skipped: `SKFRZ-011` fails the run closed, `SKFRZ-010` calls out oversized files while still hashing them. |
| **Hiding payload in excluded directories**: a `.git`-named directory inside a skill (with the real lock dir elsewhere) is not part of the baseline. | The exclusion is never silent: `SKFRZ-018` warns that the directory's contents are not covered, and `--strict` fails on it. Only the active lock directory itself is excluded quietly. |
| **Symlinked SKILL.md**: the frontmatter is never read through a symlink - a symlinked `SKILL.md` is treated as missing, and the `SKFRZ-009` warn fires. No out-of-tree bytes can enter the manifest or findings through frontmatter. |
| **Output injection**: malicious file names or captured content smuggling terminal escapes, markdown fence breaks, or prompt-injection text into reports. | Control/non-printable characters are scrubbed from every finding *and* from diff lines in reports (replaced with `?`; the exact hashes in the manifest remain the byte-exact evidence); the new `description` value is never echoed into the text report (only compared); diff content is wrapped inside a dynamically-sized fence under an explicit UNTRUSTED DATA banner; `|` in untrusted filenames is escaped inside the findings table; manifest metadata (`created_utc`) is validated before use; truncation caps report size. |

## Trust boundaries

```
+---------------------------+       trusted (you run it, you read it)
|  skillfreeze.py CLI       |
|  .skillfreeze/ baseline   |     <-- integrity of the baseline depends on
+---------------------------+         where you store it (see below)
            |
            |  reads only (never follows symlinks)
            v
+---------------------------+
|  audited skills library   |       UNTRUSTED (that is the point)
+---------------------------+
```

- Everything inside the audited library is **untrusted data**, including file
  names, frontmatter values, and file contents. None of it is ever executed,
  followed as instructions, or echoed unfiltered.
- The baseline (`.skillfreeze/`) is trusted *only if it is tamper-resistant*.
  By default it lives inside the library root, which is convenient but means
  an attacker with write access to the library can also re-baseline.

## Hardening the baseline (recommended)

- Store the baseline outside the audited tree with `--lock-dir`, in a
  location the agent and the skills themselves cannot write:
  `skillfreeze.py freeze --root ~/.claude/skills --lock-dir ~/skillfreeze-baselines`
- For teams, commit the baseline of a repo's vendored skills directory to
  version control and let CI run `check` on every push (see
  `references/integrations.md`). A committed, PR-review-protected baseline is
  tamper-evident.
- Treat `update` (re-baselining) as a privileged action: it accepts whatever
  is currently on disk as the new truth. It is deliberately a separate,
  explicit command, never part of `check`.

## What SkillFreeze does NOT protect against

Honest limits, in the spirit of fail-visible:

1. **Pre-freeze compromise.** The baseline only proves change *after* the
   freeze. Vet skills before the first freeze (static and semantic review).
2. **An attacker with write access to the baseline location** (and, in the
   default layout, to the library root). They can re-baseline and hide
   changes. Mitigate with `--lock-dir` in protected storage, or a committed
   baseline reviewed in CI.
3. **Runtime-only behavior.** A skill can be byte-identical to its baseline
   and still do harm when it runs. SkillFreeze is an integrity tool, not a
   behavior sandbox.
4. **Content outside the library root.** Only the audited tree is covered;
   MCP servers, plugins, and agent configs outside it are out of scope.
5. **Symlink targets.** Skipped and warned (`SKFRZ-009`), never hashed, and
   `--strict` fails on them - but the *targets* are genuinely unverified.
6. **Semantic equivalence.** A byte-identical file can still be malicious
   from day one; integrity is not safety.
7. **Concurrent modification during a run.** Hashes are computed at scan
   time; a file rewritten mid-scan can produce a momentary mixed view.
   During `freeze`, snapshot bytes are the exact bytes that were hashed, so
   the baseline is internally consistent; after `update`, a post-write
   verification catches changes made during the re-baseline and warns
   (exit 1) instead of claiming success.
8. **Excluded directories.** `.git`-named directories and non-active
   `.skillfreeze` directories are not hashed. The exclusion is always
   reported (`SKFRZ-018`) and `--strict` fails on it, but their contents
   are genuinely unverified. Remove them from the library for full coverage.
9. **Empty directories** are not tracked. A directory that is empty at
   freeze time and gains files later still produces findings for the new
   files, but an empty directory appearing or disappearing is invisible.

## Data handling

SkillFreeze is offline: no network calls, no telemetry, no remote reporting.
Baseline snapshots contain the skill files' own content (by design - they are
the comparison material). If the library contains secrets, the baseline does
too; store the baseline accordingly.
