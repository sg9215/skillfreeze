# Integrations: CI, hooks, and the agent workflow

## CI: gate a vendored skills directory

Teams that vendor skills into a repository (for example `./skills` committed
to the repo that Claude Code, Codex, or Cursor agents use) can freeze the
baseline in version control and fail the build on drift.

One-time setup (committed to the repo):

```bash
python3 skills/skillfreeze.py freeze --root ./skills --lock-dir ./skills-baseline
git add skills-baseline && git commit -m "freeze: baseline for vendored skills"
```

CI step (GitHub Actions example):

```yaml
- name: Verify vendored skills integrity
  run: python3 skills/skillfreeze.py check --root ./skills --lock-dir ./skills-baseline --strict
```

`--strict` also fails on warnings and new skills - including symlinks in the
library and excluded directories (`.git`-named and similar) - forcing an
explicit, reviewable re-baseline PR for every new skill and for anything the
tool could not fully verify. Because the baseline is version-controlled,
changing it requires a reviewable commit - the same tamper-evidence lockfiles
provide for dependencies.

A committed, PR-review-protected baseline turns an attacker's best move
("edit the skills and the baseline together") into a visible diff.

## Pre-flight check before starting work

Developers who keep installed skills in `~/.claude/skills` can run a check
before starting a sensitive session:

```bash
python3 /path/to/skillfreeze.py check --root ~/.claude/skills
```

Exit codes make it scriptable: `0` clean, `1` drift (look at the report),
`2` baseline problem (re-freeze consciously, after review).

## Periodic verification

```bash
# daily at 09:00, notify on drift (cron)
0 9 * * * python3 /path/to/skillfreeze.py check --root ~/.claude/skills \
    --report $HOME/skillfreeze-reports/$(date +\%F) || echo "SKILL DRIFT DETECTED"
```

Use `--lock-dir` to keep the baseline outside the audited library. A custom
lock directory *inside* the library is rejected: it would be scanned as
library content and the check would never converge.

## The agent workflow (what the skill orchestrates)

The `SKILL.md` in this repository turns your agent into the analyst:

1. `freeze` once, when the library is in a trusted state.
2. `check` on demand or on a schedule; read findings and exit code.
3. On drift: `check --report DIR` and read `report.md`. The report contains
   before/after diffs under an UNTRUSTED DATA banner.
4. The agent classifies the drift (trigger expansion, new external
   behavior, credential access, injected instructions, benign edit) and
   recommends revert / remove / re-baseline.
5. `update` only after the user explicitly approves the drift.
   `update` is intentionally a separate privileged verb: it accepts the
   current disk state as the new truth.

## Exit codes for scripting

| Code | Meaning | Script action |
| --- | --- | --- |
| 0 | No drift (notes possible) | proceed |
| 1 | Drift detected | stop and surface the report |
| 2 | Operational/baseline error | do not guess; fix the baseline deliberately |
