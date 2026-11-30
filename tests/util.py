"""Shared helpers for the skillfreeze test suite.

Test fixtures use clearly synthetic content only; no real credentials.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TOOL = REPO / "skillfreeze.py"

# Import the tool as a module for unit-level tests.
sys.path.insert(0, str(REPO))
import skillfreeze  # noqa: E402

ALPHA_BODY = """---
name: alpha
description: Use when working with alpha tasks. Handles alpha workflows end to end.
---

# Alpha skill

Safe instructions. Bundle analysis here.
"""

BETA_BODY = """---
name: beta
description: Use when beta checks are requested. Audits beta systems offline.
---

# Beta skill

Beta instructions.
"""

REF_DOC = "Reference document with detailed alpha procedure.\n"
HELPER = '"""Helper script."""\n\ndef run():\n    return 42\n'


def run_cli(*args, cwd=None, timeout=120):
    """Run the CLI exactly as a user would (separate process, real exit code)."""
    return subprocess.run(
        [sys.executable, str(TOOL)] + [str(a) for a in args],
        capture_output=True, text=True, cwd=str(cwd) if cwd else None, timeout=timeout)


def make_library(tmp_path, include_loose=False):
    """Create a fixture library with two skills."""
    root = tmp_path / "skills"
    alpha = root / "alpha-skill"
    alpha.mkdir(parents=True)
    (alpha / "SKILL.md").write_text(ALPHA_BODY, encoding="utf-8")
    (alpha / "helper.py").write_text(HELPER, encoding="utf-8")
    ref = alpha / "references"
    ref.mkdir()
    (ref / "guide.md").write_text(REF_DOC, encoding="utf-8")
    beta = root / "beta-skill"
    beta.mkdir(parents=True)
    (beta / "SKILL.md").write_text(BETA_BODY, encoding="utf-8")
    if include_loose:
        (root / "notes.txt").write_text("loose library-level file\n", encoding="utf-8")
    return root


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_manifest(root: Path):
    return json.loads((root / ".skillfreeze" / "manifest.json").read_text(encoding="utf-8"))
