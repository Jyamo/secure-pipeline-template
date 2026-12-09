#!/usr/bin/env python3
"""Turn raw scanner output into a pass/fail decision.

The scanners only *report*. This script is the one place that decides what blocks a merge,
using gate-policy.json. Standard library only, so there is nothing extra to install or trust.

  gate.py --results DIR --policy gate-policy.json                  # gate mode
  gate.py --results DIR --policy gate-policy.json --expect FILE    # assert mode

Exit codes: 0 pass, 1 blocked (or an expected finding is missing), 2 a scanner's output is missing.
A scanner that did not run must fail the pipeline, never pass it quietly.
"""
import argparse
import json
import os
import sys

# Which result files each scanner produces. Trivy's image scan is optional.
REQUIRED = {
    "semgrep": ["semgrep.json"],
    "checkov": ["checkov.json"],
    "trivy": ["trivy-fs.json"],
    "gitleaks": ["gitleaks.json"],
}
OPTIONAL = {"trivy": ["trivy-image.json"]}


def load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    # Gitleaks writes "null" or nothing when it finds no leaks.
    return json.loads(text) if text and text != "null" else None


def finding(scanner, fid, where, line, why, fix, blocking):
    return {"scanner": scanner, "id": fid, "file": where, "line": line,
            "why": why, "fix": fix, "blocking": blocking}


def parse_semgrep(data, pol):
    out = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {})
        sev = extra.get("severity", "")
        conf = extra.get("metadata", {}).get("confidence", "")
        block = sev in pol["severity"] and conf in pol["confidence"]
        why = f"severity={sev} confidence={conf}"
        # Local rule packs get the config path as a prefix; drop it so IDs read cleanly.
        rule_id = r["check_id"].split("semgrep-rules.")[-1]
        out.append(finding("semgrep", rule_id, r["path"], r["start"]["line"],
                           why, extra.get("message", ""), block))
    return out


def parse_checkov(data, pol):
    # Checkov returns one object per framework (terraform, dockerfile...) or a single object.
    reports = data if isinstance(data, list) else [data or {}]
    out = []
    for rep in reports:
        for c in rep.get("results", {}).get("failed_checks", []):
            block = c["check_id"] in pol["block"]
            fix = pol["block"].get(c["check_id"]) or c.get("guideline") or "see the check's documentation"
            lines = c.get("file_line_range") or [1]
            out.append(finding("checkov", c["check_id"], c["file_path"].lstrip("/"), lines[0],
                               c.get("check_name", ""), fix, block))
    return out


def parse_trivy(data, pol, label):
    out = []
    for res in (data or {}).get("Results", []):
        for v in res.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion", "")
            block = v["Severity"] in pol["severity"] and (bool(fixed) or not pol["require_fix"])
            why = f"{v['Severity']} in {v['PkgName']} {v['InstalledVersion']}"
            fix = f"upgrade to {fixed}" if fixed else "no fix available yet (reported, not blocking)"
            out.append(finding(label, v["VulnerabilityID"], res["Target"], 1, why, fix, block))
    return out


def parse_gitleaks(data, pol, history=False):
    where = " (in git history, commit {c})" if history else ""
    return [finding("gitleaks", r["RuleID"], r["File"], r["StartLine"],
                    r.get("Description", "secret detected").rstrip(".")
                    + where.format(c=r.get("Commit", "")[:8]),
                    "remove it, rotate the credential, load it from a secret store",
                    bool(pol["block_all"]))
            for r in (data or [])]


def collect_image_only(results_dir, policy):
    """Gate just the pushed image (used by build-image.yml before it generates an SBOM or signs)."""
    path = os.path.join(results_dir, "trivy-image.json")
    if not os.path.exists(path):
        return None, ["trivy-image.json"]
    return parse_trivy(load(path), policy["trivy"], "trivy-image"), []


def collect(results_dir, policy):
    findings, missing = [], []
    for scanner, files in REQUIRED.items():
        for name in files:
            if not os.path.exists(os.path.join(results_dir, name)):
                missing.append(name)
    if missing:
        return None, missing
    findings += parse_semgrep(load(os.path.join(results_dir, "semgrep.json")), policy["semgrep"])
    findings += parse_checkov(load(os.path.join(results_dir, "checkov.json")), policy["checkov"])
    findings += parse_trivy(load(os.path.join(results_dir, "trivy-fs.json")), policy["trivy"], "trivy")
    image = os.path.join(results_dir, "trivy-image.json")
    if os.path.exists(image):
        findings += parse_trivy(load(image), policy["trivy"], "trivy-image")
    findings += parse_gitleaks(load(os.path.join(results_dir, "gitleaks.json")), policy["gitleaks"])
    # Optional: commits added by a pull request (a secret added then deleted is only visible here).
    history = os.path.join(results_dir, "gitleaks-history.json")
    if os.path.exists(history):
        findings += parse_gitleaks(load(history), policy["gitleaks"], history=True)
    return findings, []


def esc_data(value):
    """Escape the message part of a workflow command. Scanner output is untrusted text: without
    this, a newline in a finding could start a second command (e.g. ::add-mask:: or ::set-output)."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(value):
    """Property values (file=, title=) are stricter: ':' and ',' must be escaped too."""
    return esc_data(value).replace(":", "%3A").replace(",", "%2C")


def annotate(f):
    """GitHub turns this line into an inline annotation on the pull request diff."""
    msg = esc_data(f"{f['id']}: {f['why']}. Fix: {f['fix']}")
    print(f"::error file={esc_prop(f['file'])},line={esc_prop(f['line'])},"
          f"title={esc_prop(f['scanner'])}::{msg}")


def run_gate(findings):
    blocking = [f for f in findings if f["blocking"]]
    print(f"{len(findings)} findings, {len(blocking)} blocking.\n")
    for f in findings:
        mark = "BLOCK" if f["blocking"] else "info "
        print(f"[{mark}] {f['scanner']:<12} {f['id']}  {f['file']}:{f['line']}  ({f['why']})")
    for f in blocking:
        annotate(f)
    if blocking:
        print("\nBlocked. Each blocking finding is high-confidence and has a fix (see annotations).")
        return 1
    print("\nPassed: nothing high-confidence and fixable.")
    return 0


def run_assert(findings, expected):
    """Every expected finding must be present AND blocking: proves the scanner works and the gate bites."""
    blocking = [f for f in findings if f["blocking"]]
    failed = False
    for exp in expected["expected"]:
        hit = any(f["scanner"] == exp["scanner"] and f["id"].endswith(exp["id"]) for f in blocking)
        print(f"[{'ok' if hit else 'MISSING'}] {exp['scanner']:<12} {exp['id']}  - {exp['note']}")
        failed |= not hit
    if failed:
        print("\nA scanner stopped catching a known finding. Treat the scanner or its config as broken.")
        return 1
    print("\nAll known findings were caught and would block a merge.")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--policy", required=True)
    ap.add_argument("--expect")
    ap.add_argument("--image-only", action="store_true",
                    help="gate only trivy-image.json (the image that was pushed)")
    args = ap.parse_args()
    with open(args.policy, encoding="utf-8") as fh:
        policy = json.load(fh)
    gather = collect_image_only if args.image_only else collect
    findings, missing = gather(args.results, policy)
    if findings is None:
        print(f"Scanner output missing: {', '.join(missing)}. Failing closed.", file=sys.stderr)
        return 2
    if args.expect:
        with open(args.expect, encoding="utf-8") as fh:
            return run_assert(findings, json.load(fh))
    return run_gate(findings)


if __name__ == "__main__":
    sys.exit(main())
