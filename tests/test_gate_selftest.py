"""Tests for the gate self-test: its checker, and the structure that keeps the hook safe.

The self-test itself runs in CI (gate-selftest.yml). These tests cover what can be checked offline:
(1) the checker really tells 'failed closed' from 'failed open', and
(2) the simulate-failure input is inert by default and only the self-test ever sets it.
"""
import glob
import importlib.util
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
WF = os.path.join(ROOT, ".github", "workflows")

spec = importlib.util.spec_from_file_location("check_gate_selftest", os.path.join(ROOT, "scripts", "check_gate_selftest.py"))
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)

P = "expected-failure: scanner crash"


def job(name, conclusion, steps=()):
    return {"name": f"{P} / {name}", "conclusion": conclusion,
            "steps": [{"name": n, "conclusion": c} for n, c in steps]}


def healthy():
    """What a correct gate produces when semgrep crashes."""
    return [
        job("semgrep", "failure", [(chk.SIMULATE_STEP, "failure")]),
        job("checkov", "success"), job("trivy", "success"), job("gitleaks", "success"),
        job("gate", "failure", [(chk.GATE_STEP, "failure"), ("Run actions/checkout", "skipped")]),
    ]


def replace(jobs, name, new):
    return [new if j["name"] == f"{P} / {name}" else j for j in jobs]


class Checker(unittest.TestCase):
    def test_passes_when_the_gate_failed_closed(self):
        self.assertEqual(chk.check("failure", healthy(), P), [])

    def test_fails_when_the_gate_was_skipped(self):
        """The original bug: gate needs a crashed job, so it is skipped and counts as passing."""
        jobs = replace(healthy(), "gate", job("gate", "skipped"))
        problems = chk.check("failure", jobs, P)  # the call still fails because semgrep failed
        self.assertTrue(any("FAILED OPEN" in p for p in problems), problems)

    def test_fails_when_the_gate_passed(self):
        jobs = replace(healthy(), "gate", job("gate", "success", [(chk.GATE_STEP, "success")]))
        self.assertTrue(chk.check("failure", jobs, P))

    def test_fails_when_the_gate_failed_in_some_other_step(self):
        """Gate failed, but only because a later step tripped, not the fail-closed check."""
        jobs = replace(healthy(), "gate", job("gate", "failure", [(chk.GATE_STEP, "skipped"), ("Decide", "failure")]))
        problems = chk.check("failure", jobs, P)
        self.assertTrue(any("not in the step" in p for p in problems), problems)

    def test_fails_when_the_check_step_was_removed(self):
        jobs = replace(healthy(), "gate", job("gate", "failure", [("Decide", "failure")]))
        self.assertTrue(chk.check("failure", jobs, P))

    def test_fails_when_the_crash_was_never_simulated(self):
        jobs = replace(healthy(), "semgrep", job("semgrep", "success", [(chk.SIMULATE_STEP, "skipped")]))
        problems = chk.check("failure", jobs, P)
        self.assertTrue(any("proves nothing" in p for p in problems), problems)

    def test_fails_when_the_call_succeeded_or_was_skipped(self):
        for result in ("success", "skipped", "cancelled", ""):
            self.assertTrue(chk.check(result, healthy(), P), result)

    def test_fails_when_jobs_are_missing(self):
        self.assertTrue(chk.check("failure", [], P))


class SimulateFailureInput(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(WF, "security-scan.yml"), encoding="utf-8") as fh:
            self.scan = fh.read()

    def test_input_exists_and_defaults_to_empty(self):
        m = re.search(r"(?m)^      simulate-failure:\n((?:        .*\n)+)", self.scan)
        self.assertIsNotNone(m, "security-scan.yml must declare the simulate-failure input")
        block = m.group(1)
        self.assertIn("type: string", block)
        self.assertRegex(block, r'(?m)^        default: ""\s*$')

    def test_each_scanner_job_starts_with_the_simulate_step(self):
        for name in ("semgrep", "checkov", "trivy", "gitleaks"):
            body = re.search(rf"(?m)^  {name}:\n    runs-on: ubuntu-latest\n    steps:\n((?:      .*\n|\n)+)", self.scan).group(1)
            first = body.split("\n      - ")[0]  # the first step only
            self.assertIn("Simulate a scanner crash", first, f"{name}: simulate step must come first, before any scanning")
            self.assertIn(f"inputs.simulate-failure == '{name}'", first)
            self.assertIn("exit 1", first)

    def test_only_the_selftest_ever_sets_it(self):
        for path in glob.glob(os.path.join(WF, "*.yml")):
            name = os.path.basename(path)
            if name == "security-scan.yml":
                continue  # declares and reads it
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            uses = "simulate-failure" in text
            if name == "gate-selftest.yml":
                self.assertRegex(text, r"(?m)^      simulate-failure: semgrep\s*$")
            else:
                self.assertFalse(uses, f"{name} must not set simulate-failure; only gate-selftest.yml may")

    def test_selftest_is_not_triggered_by_pushes_and_is_scoped(self):
        with open(os.path.join(WF, "gate-selftest.yml"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotRegex(text, r"(?m)^  push:", "keep the expected-red job off normal runs")
        for needed in ("security-scan.yml", "scripts/gate.py", "schedule:", "workflow_dispatch:"):
            self.assertIn(needed, text)


if __name__ == "__main__":
    unittest.main()
