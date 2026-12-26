"""Gitleaks exits 0 with "no leaks" in several cases where it did not really look. These tests run
the real scanner through scripts/scan.sh and check that each case is caught or fails the scan.

In CI a missing Gitleaks is a failure, not a skip. Locally the tests are skipped without it.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

SCAN = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "scan.sh"))
# Stripe's published example key, not a credential. Split so the scan of this repo doesn't report it.
SECRET = "sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc"
LEAK = f'key = "{SECRET}"\n'


class SecretScan(unittest.TestCase):
    def setUp(self):
        if not shutil.which("gitleaks"):
            if os.environ.get("CI"):
                self.fail("gitleaks is not installed")
            self.skipTest("gitleaks is not on PATH")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = os.path.join(tmp.name, "repo")
        self.results = os.path.join(tmp.name, "results")
        os.mkdir(self.repo)
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("x = 1\n")

    def git(self, *args):
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        done = subprocess.run(["git", *identity, *args], cwd=self.repo, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def write(self, name, text):
        with open(os.path.join(self.repo, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def commit(self, text, name="a.py"):
        self.write(name, text)
        self.git("add", "--all")
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def scan(self, history_range="", path=None):
        env = {**os.environ, "SCAN_PATH": self.repo, "RESULTS": self.results, "EXCLUDE": "",
               "HISTORY_RANGE": history_range}
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
        return subprocess.run([SCAN, "gitleaks"], env=env, capture_output=True, text=True)

    def leaks(self, name):
        with open(os.path.join(self.results, name), encoding="utf-8") as fh:
            return json.load(fh)

    def test_clean_history_passes(self):
        self.commit("x = 2\n")
        done = self.scan(f"{self.base}..HEAD")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.leaks("gitleaks.json"), [])
        self.assertEqual(self.leaks("gitleaks-history.json"), [])

    def test_secret_added_then_deleted_is_found(self):
        self.commit(LEAK)
        self.commit("x = 1\n")
        self.assertEqual(self.scan(f"{self.base}..HEAD").returncode, 0)  # reports only; gate.py blocks
        self.assertEqual(self.leaks("gitleaks.json"), [])
        self.assertTrue(self.leaks("gitleaks-history.json"))

    def test_secret_value_is_in_no_report_and_not_in_the_log(self):
        """The reports are uploaded as artifacts, so they must not carry the secret itself."""
        self.commit(LEAK)
        done = self.scan(f"{self.base}..HEAD")
        reports = ["gitleaks.json", "gitleaks.sarif", "gitleaks-history.json"]
        self.assertEqual(sorted(os.listdir(self.results)), sorted(reports))
        for name in reports:
            with open(os.path.join(self.results, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("stripe-access-token", text, name)  # the finding is there
            self.assertIn("a.py", text, name)
            self.assertNotIn(SECRET, text, name)
        self.assertNotIn(SECRET, done.stdout + done.stderr)

    def test_secret_added_by_a_merge_commit_is_found(self):
        self.git("checkout", "-q", "-b", "side")
        self.commit("y = 1\n", "b.py")
        self.git("checkout", "-q", "main")
        self.commit("z = 1\n", "c.py")
        self.git("merge", "-q", "--no-ff", "--no-commit", "side")
        self.commit(LEAK, "d.py")
        self.commit("", "d.py")
        self.scan(f"{self.base}..HEAD")
        self.assertTrue(self.leaks("gitleaks-history.json"))

    def test_secret_hidden_from_diffs_is_found(self):
        self.write(".gitattributes", "*.py -diff\n")
        self.commit(LEAK)
        self.commit("x = 1\n")
        self.scan(f"{self.base}..HEAD")
        self.assertTrue(self.leaks("gitleaks-history.json"))

    def test_inline_allow_comment_does_not_hide_a_secret(self):
        self.commit(f'key = "{SECRET}"  # gitleaks:allow\n')
        self.scan()
        self.assertTrue(self.leaks("gitleaks.json"))

    def test_ignore_file_fails_the_scan(self):
        self.write(".gitleaksignore", "a.py:stripe-access-token:1\n")
        self.commit(LEAK)
        self.assertNotEqual(self.scan().returncode, 0)

    def test_unknown_base_fails_the_scan(self):
        self.assertNotEqual(self.scan("origin/missing..HEAD").returncode, 0)

    def test_empty_range_fails_the_scan(self):
        self.assertNotEqual(self.scan("HEAD..HEAD").returncode, 0)

    def test_logged_scanner_error_fails_the_scan(self):
        with tempfile.TemporaryDirectory() as fake:
            tool = os.path.join(fake, "gitleaks")
            with open(tool, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho '10:00AM ERR something went wrong' >&2\n")
            os.chmod(tool, 0o755)
            self.assertNotEqual(self.scan(path=fake).returncode, 0)


if __name__ == "__main__":
    unittest.main()
