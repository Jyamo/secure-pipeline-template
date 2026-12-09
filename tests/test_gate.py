"""Unit tests for the gate policy: what blocks, what only reports, and failing closed.
Run: python3 -m unittest discover tests
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import gate  # noqa: E402

with open(os.path.join(os.path.dirname(__file__), "..", "gate-policy.json"), encoding="utf-8") as fh:
    POLICY = json.load(fh)


def semgrep(sev, conf):
    return {"results": [{"check_id": "r.x", "path": "a.py", "start": {"line": 3},
                         "extra": {"severity": sev, "message": "m", "metadata": {"confidence": conf}}}]}


def trivy(sev, fixed):
    return {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-1", "Severity": sev, "PkgName": "p",
         "InstalledVersion": "1", "FixedVersion": fixed}]}]}


def checkov(check_id):
    return [{"results": {"failed_checks": [
        {"check_id": check_id, "check_name": "n", "file_path": "/main.tf", "file_line_range": [2, 9]}]}}]


class Policy(unittest.TestCase):
    def blocking(self, findings):
        return [f for f in findings if f["blocking"]]

    def test_semgrep_blocks_only_error_and_high_confidence(self):
        p = POLICY["semgrep"]
        self.assertEqual(len(self.blocking(gate.parse_semgrep(semgrep("ERROR", "HIGH"), p))), 1)
        self.assertEqual(len(self.blocking(gate.parse_semgrep(semgrep("ERROR", "MEDIUM"), p))), 0)
        self.assertEqual(len(self.blocking(gate.parse_semgrep(semgrep("WARNING", "HIGH"), p))), 0)

    def test_trivy_blocks_only_high_critical_with_a_fix(self):
        p = POLICY["trivy"]
        self.assertEqual(len(self.blocking(gate.parse_trivy(trivy("HIGH", "2.0"), p, "trivy"))), 1)
        self.assertEqual(len(self.blocking(gate.parse_trivy(trivy("CRITICAL", ""), p, "trivy"))), 0)
        self.assertEqual(len(self.blocking(gate.parse_trivy(trivy("MEDIUM", "2.0"), p, "trivy"))), 0)

    def test_checkov_blocks_only_named_checks(self):
        p = POLICY["checkov"]
        self.assertEqual(len(self.blocking(gate.parse_checkov(checkov("CKV_AWS_24"), p))), 1)
        self.assertEqual(len(self.blocking(gate.parse_checkov(checkov("CKV_DOCKER_2"), p))), 0)

    def test_gitleaks_blocks_everything(self):
        leak = [{"RuleID": "r", "File": "f", "StartLine": 1, "Description": "d"}]
        self.assertEqual(len(self.blocking(gate.parse_gitleaks(leak, POLICY["gitleaks"]))), 1)
        self.assertEqual(gate.parse_gitleaks(None, POLICY["gitleaks"]), [])


class Annotations(unittest.TestCase):
    def test_newlines_cannot_smuggle_a_second_workflow_command(self):
        evil = {"scanner": "x", "id": "a\n::add-mask::secret", "file": "a:b,c.py", "line": 1,
                "why": "100%\r", "fix": "f", "blocking": True}
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            gate.annotate(evil)
        out = buf.getvalue()
        self.assertEqual(out.count("\n"), 1)            # exactly one line printed
        self.assertNotIn("\n::add-mask", out)
        self.assertIn("file=a%3Ab%2Cc.py", out)           # ':' and ',' escaped in properties
        self.assertIn("100%25%0D", out)                   # '%' and CR escaped in the message

    def test_history_findings_are_labelled_and_block(self):
        leak = [{"RuleID": "r", "File": "f", "StartLine": 1, "Description": "d", "Commit": "abcdef0123456789"}]
        found = gate.parse_gitleaks(leak, POLICY["gitleaks"], history=True)
        self.assertTrue(found[0]["blocking"])
        self.assertIn("abcdef01", found[0]["why"])


class ImageOnly(unittest.TestCase):
    def test_image_only_gates_a_fixable_high_and_fails_closed_without_output(self):
        with tempfile.TemporaryDirectory() as d:
            findings, missing = gate.collect_image_only(d, POLICY)
            self.assertIsNone(findings)  # no trivy-image.json: must not pass
            with open(os.path.join(d, "trivy-image.json"), "w", encoding="utf-8") as fh:
                json.dump(trivy("HIGH", "1.2.3"), fh)
            findings, missing = gate.collect_image_only(d, POLICY)
            self.assertEqual(gate.run_gate(findings), 1)


class FailClosed(unittest.TestCase):
    def test_missing_scanner_output_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as d:
            findings, missing = gate.collect(d, POLICY)
            self.assertIsNone(findings)
            self.assertIn("semgrep.json", missing)

    def test_assert_mode_fails_when_expected_finding_is_absent(self):
        expected = {"expected": [{"scanner": "semgrep", "id": "r.x", "note": "n"}]}
        self.assertEqual(gate.run_assert([], expected), 1)
        found = gate.parse_semgrep(semgrep("ERROR", "HIGH"), POLICY["semgrep"])
        self.assertEqual(gate.run_assert(found, expected), 0)


if __name__ == "__main__":
    unittest.main()
