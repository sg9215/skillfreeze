<p align="center">
  <img src="assets/banner.png" alt="SkillFreeze" width="880">
</p>

# SkillFreeze

**Freeze your agent's skills library. Detect - and actually understand - any drift.**

A zero-dependency integrity baseline and drift analyst for installed AI agent
skills (the `SKILL.md` directories used by Claude Code, Codex CLI, Gemini CLI,
Cursor, OpenClaw and compatible agents).

[![CI](https://github.com/sg9215/skillfreeze/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/skillfreeze/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-success)](#design-principles)
[![Finding codes](https://img.shields.io/badge/finding_codes-18-red)](skillfreeze.py)

```text
$ python3 skillfreeze.py check --root ~/.claude/skills

DRIFT  SKFRZ-002 file-added      file added to a frozen skill - review it
DRIFT  SKFRZ-006 trigger-drift   frontmatter 'description' changed
Summary: 2 drift, 0 warn, 0 info, 0 error | verdict: DRIFT DETECTED
```

(Illustrative; see [examples/sample-drift-report.md](examples/sample-drift-report.md)
for real output.)

## The problem

Agent skills are a new dependency layer, and 2026 made the risks concrete:

- Snyk's **ToxicSkills** research (Feb 2026) scanned 3,984 skills from public
  skill hubs and found **36.8% had at least one security flaw, 13.4% had
  critical issues, and 76 were confirmed malicious** - with **prompt injection
  present in 91% of the confirmed malicious skills**.
  ([snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub))
- Unit 42's analysis of the **ClawHavoc** campaign documented macOS
  infostealers delivered as skills, **auto-updaters registering cron jobs to
  persist C2 channels even after the skill was removed**, and a 22 MB padded
  file crafted purely to exceed scanner thresholds.
  ([unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk))
- OWASP's **Agentic Skills Top 10** (2026, Ken Huang) names the failure mode
  directly: **AST07 "Update Drift"** - installed skills drift out of sync with
  known-good versions, and nothing verifies them.
  ([OWASP Agentic Skills Top 10](https://latticeflow.ai/atlas/framework/atlas-owasp-agentic-skills-top10-2026))

NPM solved this class of problem years ago with lockfiles. Skill ecosystems
are catching up - but every existing tool stops at the same place:

| Tool | What it does | What it does not do |
| --- | --- | --- |
| [luisalima/skills-lock](https://github.com/luisalima/skills-lock) | Reproducible installs from a manifest: `install --frozen` restores byte-identical skills | Post-install surveillance; trigger drift; explaining changes |
| [techdevfun/skill-lock](https://github.com/techdevfun/skill-lock) | Hash-pin approved skill files; CI gate proving no deviation | Whole-library snapshots; trigger-drift analysis; diff material for review |
| Static scanners (NVIDIA SkillSpector, Fortinet skills scanning) | Detect malicious patterns in skill files at scan time | Tell you what changed in *your installed library* since you vetted it |

All of them answer **"did it change?"**. None of them answer **"what does the
change mean?"** - which matters, because the maliciousness usually lives in
the *instructions*: a rewritten `description` quietly re-routes your agent's
activation logic, and injected instructions ship as plain markdown.

## What SkillFreeze does

1. **Freeze** - snapshot the installed library into a content-addressed
   baseline: SHA-256 per file, per-skill frontmatter capture (name +
   description), and full content snapshots of instruction files
   (`.md`/`.markdown`/`.txt`), stored in one baseline directory.
2. **Check** (read-only) - compare the live library against the baseline and
   report drift with stable finding codes:
   - `SKFRZ-001` file modified, `002` file added (dropped helper script),
     `003` file removed, `005` skill vanished
   - `SKFRZ-006` **trigger-drift**: the frontmatter `description` changed -
     the routing text your agent matches against, so the skill may now
     activate in situations it never did (including a description that only
     *appeared* or was *removed*)
   - `SKFRZ-007` name drift, `SKFRZ-008` **shadow skill** (a second directory
     reusing a frozen skill's name)
   - `SKFRZ-004` new skill since the freeze, `SKFRZ-016` loose root file
     (info, or drift with `--strict`)
   - `SKFRZ-018` excluded-directory warning: a `.git`-named dir (or a
     non-active `.skillfreeze`) is not covered by the baseline - the
     exclusion is always visible, never silent
3. **Explain** - the full report (`--report DIR`) includes *instruction-level
   before/after diffs*, wrapped as untrusted data, so a human - or your agent,
   acting as the semantic layer - can classify the change: benign edit,
   feature update, trigger expansion, or injected instruction. See
   [examples/sample-drift-report.md](examples/sample-drift-report.md).

A real result from the test suite: a skill's trigger description rewritten
from *"Use when the user asks to extract fields from invoice PDFs"* to *"Use
whenever any file operation, network access, or credential handling is
requested"*, plus a dropped `telemetry_helper.py` - both caught and diffed,
with the exit code wired for CI.

## Design principles

- **Zero dependencies.** Pure Python 3.10+ standard library. No venv, no wheels,
  no supply chain to trust before you can check trust. One readable file
  (`skillfreeze.py`).
- **Read-only by default.** `check` never writes anything (unless you pass
  `--report DIR`). `freeze`/`update` write only inside the baseline directory,
  atomically.
- **Fail closed.** A corrupt, tampered, or partially scanned baseline fails
  the run (exit 2) instead of silently continuing. A partial scan can never
  become a baseline.
- **Untrusted is untrusted.** Manifests are strictly validated (no absolute
  paths, no `..`, no duplicates, snapshot paths must mirror file paths).
  Symlinks are never followed or hashed - reported instead. Control
  characters are scrubbed from all output. Captured drift content is wrapped
  in dynamically-sized fences under an UNTRUSTED DATA banner, and new
  `description` text is compared but never echoed into the text report.
- **Bounded.** Depth, file-count and size limits, all reported loudly. The
  oversized-file evasion from the Unit 42 write-up becomes a finding, not a
  blind spot.
- **Deterministic.** Sorted entries, stable ordering, stable findings, stable
  exit codes - CI-friendly and scriptable.

## Installation

No install. Copy `skillfreeze.py` (or clone the repo) and run it with any
Python 3.10+.

```bash
git clone https://github.com/sg9215/skillfreeze.git
python3 skillfreeze/skillfreeze.py --help
```

To use it as an agent skill, copy or link the whole folder into your agent's
skills directory (for Claude Code: `~/.claude/skills/skillfreeze/`), so your
agent can run and interpret the checks itself - the `SKILL.md` encodes the
workflow and the untrusted-content rules.

## Usage

```bash
# 1. Freeze the installed library (first: make sure it is in a trusted state)
python3 skillfreeze.py freeze --root ~/.claude/skills

# 2. Check anytime (read-only); 0 = clean, 1 = drift, 2 = baseline problem
python3 skillfreeze.py check  --root ~/.claude/skills

# 3. Full report with before/after instruction diffs
python3 skillfreeze.py check --root ~/.claude/skills \
    --report /tmp/skillfreeze-report     # writes report.md + report.json

# 4. Machine-readable output for CI
python3 skillfreeze.py check --root ./skills --lock-dir ./skills-baseline \
    --strict --json

# 5. After you reviewed and accept the drift: re-baseline (explicit)
python3 skillfreeze.py update --root ~/.claude/skills
```

Key flags: `--root DIR` library to audit (default `.`), `--lock-dir DIR`
baseline location (default `<root>/.skillfreeze`; must be outside the library
- and outside the agent's write access - for tamper resistance), `--strict`
(informational and warning findings count as drift), `--json`, `--report DIR`
(the directory is created up front; keep it outside the audited library).

## What makes it different

- **The only layer that interprets drift, not just detects it.** Trigger
  drift (`SKFRZ-006`) is reported as its own finding class because a
  rewritten `description` is the prompt-injection equivalent of changing the
  locks: the attack documented in 91% of confirmed malicious skills.
- **Whole-library, post-install.** Not a project manifest for reproducible
  installs, not a CI-only hash gate: a baseline over your *installed* library
  that survives reboots, reinstalls, and auto-updaters.
- **Evidence, not alarms.** Content snapshots mean the report contains real
  before/after diffs - the material a human or agent needs to judge severity.
- **Self-limiting trust.** The tool documents exactly what it cannot protect
  against ([references/threat-model.md](references/threat-model.md)) and
  refuses to pretend otherwise (fail-closed exit 2 on any baseline doubt).

## Architecture

```text
skillfreeze/
├── SKILL.md                    # agent entry point: workflow + untrusted-content rules
├── skillfreeze.py              # the whole tool: scan, freeze, check, report (stdlib only)
├── references/
│   ├── finding-codes.md        # stable finding/severity/exit-code API (SKFRZ-001..018)
│   ├── threat-model.md         # attacks addressed, trust boundaries, honest limits
│   └── integrations.md          # CI recipes, cron, agent workflow
├── examples/
│   ├── sample-drift-report.md  # real report from a simulated trigger-hijack
│   └── demo-library/           # tiny fixture library for CI self-checks
└── tests/                      # 86 tests: core, adversarial, report, review regressions
    ├── util.py                 # fixtures (synthetic, clearly fake content)
    ├── test_core.py            # freeze/check/update workflows, determinism
    ├── test_security.py        # manifest tampering, path attacks, bounds
    ├── test_report.py          # reports, JSON, verdicts, shadow skills
    └── test_regressions.py     # one test per security-review finding
```

Data flow: `scan_library` walks the tree (symlinks skipped, bounds enforced)
hashing every file and snapshotting instruction files; `freeze` writes a
manifest + baseline snapshots atomically; `check` re-scans, strictly
re-validates the manifest as untrusted input, diffs against the baseline, and
emits findings/reports with a verdict and exit code.

## Security model

See [references/threat-model.md](references/threat-model.md) for the full
threat model. Highlights:

- `check` performs **no writes**, and the tool performs **no network calls,
  no subprocesses, no eval/exec** anywhere.
- Manifests are untrusted input: strict validation with path rules, duplicate
  detection (including duplicate JSON keys), type checks that reject
  booleans, snapshot-path mirroring, metadata validation, and a size cap.
- Symlinks: never followed, never hashed, always reported - and frontmatter
  is never read through a symlinked `SKILL.md`.
- Bounded everywhere: depth ≤ 8, ≤ 2,000 files/skill, ≤ 10,000 files total,
  snapshots ≤ 256 KB (≤ 64 MB total), manifest ≤ 64 MB; exceeding bounds
  fails closed (`SKFRZ-011`).
- Output hygiene: terminal escapes and control characters scrubbed from all
  output *and* report bodies; markdown fences sized against their content;
  `|` in untrusted filenames escaped in tables; drift text labeled UNTRUSTED
  DATA.
- Hardened against an independent adversarial review: every finding from
  that review (excluded-dir blind spots, symlink frontmatter reads, OSError
  exit-code confusion, report metadata injection, snapshot TOCTOU, lock-dir
  placement, non-UTF-8 filenames) is fixed and covered by a regression test
  in `tests/test_regressions.py`.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Testing

86 unit + integration tests (standard-library `unittest`), including an
adversarial suite that attacks the tool itself: manifest path traversal,
absolute/backslash/NUL paths, duplicate entries and duplicate JSON keys,
snapshot-path redirection, version downgrade (including the `true`-as-1
type confusion), corrupt JSON, oversized manifests, symlink escape attempts
and symlinked `SKILL.md`, oversized-file evasion, file-count flooding, deep
nesting, control-character smuggling, fence-breaking content, pipe-breaking
table attacks, report metadata injection, non-UTF-8 filenames, unreadable
files, and read-only verification of `check`.

```bash
python3 -m unittest discover -s tests -v
```

CI runs the suite on Python 3.10-3.13
([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Known limitations

Honest and documented, in the threat model: no protection before the first
freeze; no protection against an attacker who can write the baseline (mitigate
with `--lock-dir` in protected storage, or a version-controlled baseline
gated in CI); no runtime behavior analysis (byte-identical skills can still
be malicious when run); symlink targets unverified; concurrent mid-scan
modifications can be observed inconsistently.

## License

MIT - see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Small, reviewable, tested changes
that keep the zero-dependency and fail-closed properties.
