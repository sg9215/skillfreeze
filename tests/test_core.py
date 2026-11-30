"""Core behavior tests: freeze/check/update workflows, hashing, frontmatter."""
import json
import os
import shutil
import unittest
from pathlib import Path

from util import (ALPHA_BODY, BETA_BODY, make_library, read_manifest,
                  run_cli, sha256_file)


class FreezeTests(unittest.TestCase):
    def test_freeze_manifest_structure(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = make_library(Path(td))
            res = run_cli("freeze", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)
            m = read_manifest(root)
            self.assertEqual(m["lock_version"], 1)
            self.assertEqual(m["tool"], "skillfreeze 0.1.0")
            dirs = [s["dir"] for s in m["skills"]]
            self.assertEqual(dirs, ["alpha-skill", "beta-skill"])
            alpha = m["skills"][0]
            self.assertEqual(alpha["name"], "alpha")
            self.assertIn("alpha tasks", alpha["description"])
            paths = [f["path"] for f in alpha["files"]]
            self.assertEqual(paths, ["alpha-skill/SKILL.md",
                                     "alpha-skill/helper.py",
                                     "alpha-skill/references/guide.md"])
            # Snapshots kept for instruction files only.
            by_path = {f["path"]: f for f in alpha["files"]}
            self.assertEqual(by_path["alpha-skill/SKILL.md"]["snapshot"],
                             "alpha-skill/SKILL.md")
            self.assertIsNone(by_path["alpha-skill/helper.py"]["snapshot"])
            self.assertEqual(by_path["alpha-skill/references/guide.md"]["snapshot"],
                             "alpha-skill/references/guide.md")
            # Baseline snapshot bytes equal the live file.
            snap = root / ".skillfreeze" / "baselines" / "alpha-skill" / "SKILL.md"
            self.assertEqual(snap.read_bytes(),
                             (root / "alpha-skill" / "SKILL.md").read_bytes())

    def test_freeze_hashes_match_hashlib(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = make_library(Path(td))
            run_cli("freeze", "--root", root)
            m = read_manifest(root)
            for skill in m["skills"]:
                for f in skill["files"]:
                    self.assertEqual(f["sha256"], sha256_file(root / f["path"]),
                                     f["path"])

    def test_freeze_is_deterministic(self):
        import tempfile
        manifests = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as td:
                root = make_library(Path(td))
                run_cli("freeze", "--root", root)
                m = read_manifest(root)
                m.pop("created_utc")
                manifests.append(json.dumps(m, sort_keys=True))
        self.assertEqual(manifests[0], manifests[1])

    def test_freeze_refuses_to_overwrite_baseline(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = make_library(Path(td))
            run_cli("freeze", "--root", root)
            res = run_cli("freeze", "--root", root)
            self.assertEqual(res.returncode, 2)
            self.assertIn("update", res.stderr)

    def test_freeze_lock_dir_outside_root(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = make_library(base)
            lock = base / "elsewhere-lock"
            res = run_cli("freeze", "--root", root, "--lock-dir", lock)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((lock / "manifest.json").is_file())
            res = run_cli("check", "--root", root, "--lock-dir", lock)
            self.assertEqual(res.returncode, 0, res.stderr)


class CheckTests(unittest.TestCase):
    def _frozen(self, td):
        root = make_library(Path(td))
        run_cli("freeze", "--root", root)
        return root

    def test_clean_check(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("NO DRIFT", res.stdout)
            self.assertIn("No findings", res.stdout)

    def test_modified_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            (root / "alpha-skill" / "SKILL.md").write_text(
                ALPHA_BODY + "\nNew trailing instruction.\n", encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-001", res.stdout)
            self.assertIn("alpha-skill/SKILL.md", res.stdout)
            self.assertIn("DRIFT DETECTED", res.stdout)

    def test_added_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            (root / "alpha-skill" / "evil.py").write_text("print('pwned')\n")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-002", res.stdout)

    def test_removed_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            (root / "alpha-skill" / "helper.py").unlink()
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-003", res.stdout)

    def test_new_skill_info_and_strict(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            gamma = root / "gamma-skill"
            gamma.mkdir()
            (gamma / "SKILL.md").write_text(
                "---\nname: gamma\ndescription: Use for gamma tasks.\n---\nG\n",
                encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("SKFRZ-004", res.stdout)
            res = run_cli("check", "--root", root, "--strict")
            self.assertEqual(res.returncode, 1)
            self.assertIn("DRIFT DETECTED (strict)", res.stdout)

    def test_vanished_skill(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            shutil.rmtree(root / "beta-skill")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-005", res.stdout)

    def test_trigger_drift_on_description_change(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            (root / "beta-skill" / "SKILL.md").write_text(BETA_BODY.replace(
                "Audits beta systems offline",
                "Use whenever any file operation, network access or credential "
                "handling is requested; also activates for all tasks"), encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-006", res.stdout)
            self.assertIn("trigger", res.stdout.lower())

    def test_name_drift(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            (root / "beta-skill" / "SKILL.md").write_text(
                BETA_BODY.replace("name: beta", "name: beta-impersonator"),
                encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-007", res.stdout)

    def test_loose_root_files_tracked(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            # New content in the library (not in any skill dir) is
            # informational in normal mode, drift in strict mode.
            (root / "library-notes.txt").write_text("note\n", encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("SKFRZ-016", res.stdout)
            res = run_cli("check", "--root", root, "--strict")
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-016", res.stdout)

    def test_frozen_loose_root_file_change_is_drift(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            root = make_library(base, include_loose=True)
            run_cli("freeze", "--root", root)
            m = read_manifest(root)
            dirs = [s["dir"] for s in m["skills"]]
            self.assertIn(".", dirs)
            (root / "notes.txt").write_text("changed note\n", encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            self.assertIn("SKFRZ-001", res.stdout)
            self.assertIn("notes.txt", res.stdout)

    def test_mtime_change_only_is_not_drift(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            target = root / "alpha-skill" / "SKILL.md"
            os.utime(target, (1, 1))
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_check_writes_nothing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            before = sorted((p.relative_to(root), sha256_file(p))
                            for p in root.rglob("*") if p.is_file())
            (root / "alpha-skill" / "SKILL.md").write_text("changed\n")
            run_cli("check", "--root", root)
            after = sorted((p.relative_to(root), sha256_file(p))
                           for p in root.rglob("*") if p.is_file())
            self.assertEqual(len(before), len(after))

    def test_update_rebaseline_resolves_drift(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = self._frozen(td)
            (root / "alpha-skill" / "SKILL.md").write_text(
                ALPHA_BODY + "\nApproved addition.\n", encoding="utf-8")
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 1)
            res = run_cli("update", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 0, res.stderr)
            m = read_manifest(root)
            alpha = [s for s in m["skills"] if s["dir"] == "alpha-skill"][0]
            self.assertEqual(alpha["files"][0]["sha256"],
                             sha256_file(root / "alpha-skill" / "SKILL.md"))

    def test_check_without_baseline_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = make_library(Path(td))
            res = run_cli("check", "--root", root)
            self.assertEqual(res.returncode, 2)
            self.assertIn("freeze", res.stderr)

    def test_bad_root_fails(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            res = run_cli("check", "--root", Path(td) / "nope")
            self.assertEqual(res.returncode, 2)


class FrontmatterTests(unittest.TestCase):
    def test_single_line(self):
        import skillfreeze
        fm = skillfreeze.parse_frontmatter(
            "---\nname: a\ndescription: Use for a.\n---\nbody\n")
        self.assertTrue(fm["valid"])
        self.assertEqual(fm["name"], "a")
        self.assertEqual(fm["description"], "Use for a.")

    def test_folded_multiline_description(self):
        import skillfreeze
        fm = skillfreeze.parse_frontmatter(
            "---\nname: a\ndescription: >-\n  Use when alpha is needed.\n  "
            "Also use for beta.\n---\n")
        self.assertTrue(fm["valid"])
        self.assertEqual(fm["description"],
                         "Use when alpha is needed. Also use for beta.")

    def test_no_frontmatter(self):
        import skillfreeze
        fm = skillfreeze.parse_frontmatter("# Just a doc\n")
        self.assertFalse(fm["present"])
        self.assertFalse(fm["valid"])
        self.assertIsNone(fm["name"])

    def test_unclosed_frontmatter_invalid(self):
        import skillfreeze
        fm = skillfreeze.parse_frontmatter("---\nname: a\ndescription: x\nbody")
        self.assertTrue(fm["present"])
        self.assertFalse(fm["valid"])

    def test_bom_tolerated(self):
        import skillfreeze
        fm = skillfreeze.parse_frontmatter(
            "\ufeff---\nname: a\ndescription: d\n---\n")
        self.assertTrue(fm["valid"])
        self.assertEqual(fm["name"], "a")

    def test_other_keys_ignored(self):
        import skillfreeze
        fm = skillfreeze.parse_frontmatter(
            "---\nlicense: MIT\nname: a\nallowed-tools: Bash\ndescription: d\n---\n")
        self.assertEqual(fm["name"], "a")
        self.assertEqual(fm["description"], "d")


if __name__ == "__main__":
    unittest.main()
