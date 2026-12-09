#!/usr/bin/env python3
"""Check the result of the gate self-test: did the gate fail CLOSED when a scanner crashed?

gate-selftest.yml calls security-scan.yml with simulate-failure=semgrep. Then this script reads the
job list of that same workflow run (GitHub API JSON) and passes only if:

  1. the call as a whole ended as 'failure' (not 'success', not 'skipped'),
  2. the simulated crash really happened (the semgrep job's simulate step failed),
  3. the gate job ran and FAILED (conclusion 'failure', not 'skipped' or 'success'), and
  4. it failed in the step "Fail unless every scanner job succeeded", i.e. the fail-closed logic
     did the work, not a later step by accident.

Why not just look at the call's result? Because the call fails whenever ANY job in it fails. A
crashed scanner makes it red even if the gate was silently skipped, which is exactly the bug. The
gate job's own conclusion is what matters.

    check_gate_selftest.py --scan-result failure --jobs jobs.json --prefix "expected-failure: scanner crash"
"""
import argparse
import json
import sys

GATE_STEP = "Fail unless every scanner job succeeded"
SIMULATE_STEP = "Simulate a scanner crash (self-test only)"


def check(scan_result, jobs, prefix):
    """Return a list of problems; empty means the gate failed closed."""
    problems = []
    if scan_result != "failure":
        problems.append(f"the scan call ended as '{scan_result}', expected 'failure' (a crashed scanner must fail the run)")

    by_name = {j.get("name"): j for j in jobs}

    semgrep = by_name.get(f"{prefix} / semgrep")
    if semgrep is None:
        problems.append("no 'semgrep' job found in the run: was the scan call renamed?")
    else:
        step = next((s for s in semgrep.get("steps", []) if s.get("name") == SIMULATE_STEP), None)
        if step is None or step.get("conclusion") != "failure":
            problems.append("the simulated crash did not happen (simulate step missing or not failed), so this run proves nothing")

    gate = by_name.get(f"{prefix} / gate")
    if gate is None:
        problems.append("no 'gate' job found in the run")
    else:
        if gate.get("conclusion") != "failure":
            problems.append(
                f"the gate job ended as '{gate.get('conclusion')}', expected 'failure'. "
                "A scanner crashed and the gate did not fail: the gate FAILED OPEN")
        else:
            step = next((s for s in gate.get("steps", []) if s.get("name") == GATE_STEP), None)
            if step is None or step.get("conclusion") != "failure":
                problems.append(f"the gate failed, but not in the step '{GATE_STEP}': the fail-closed check is missing or renamed")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan-result", required=True)
    ap.add_argument("--jobs", required=True, help="JSON from GET /actions/runs/{id}/jobs")
    ap.add_argument("--prefix", required=True, help="name of the calling job, e.g. 'expected-failure: scanner crash'")
    args = ap.parse_args()
    with open(args.jobs, encoding="utf-8") as fh:
        jobs = json.load(fh).get("jobs", [])
    problems = check(args.scan_result, jobs, args.prefix)
    for p in problems:
        print(f"::error::{p}")
    if problems:
        return 1
    print("OK: a scanner crashed and the gate failed closed, in the expected step.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
