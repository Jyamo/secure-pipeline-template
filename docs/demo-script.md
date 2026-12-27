# Demo guide (about 3 minutes)

How to demo this repository, step by step: what to run, what to show, and what you should see.
It suits a screen recording (asciinema or a screen recorder) or a live walkthrough. Each step has a
rough time budget.

## Before you start

- Python 3, and for steps 2 and 3 the four scanners on your `PATH`: `semgrep`, `checkov`, `trivy`,
  `gitleaks` (CI installs pinned versions; see [`security-scan.yml`](../.github/workflows/security-scan.yml)).
- For step 5: Docker, `kind` and `kubectl`.
- A terminal at the repository root and the repo's Actions tab open in a browser.

## 1. The problem (about 10 s)

**Show:** [`demo/vulnerable/README.md`](../demo/vulnerable/README.md).

**What it says:** a tiny app with five planted flaws: SQL injection, a leaked example key, an old
library, a container running as root, and SSH open to the world.

## 2. The gate blocks it, with the fix (about 40 s)

**Run:**

```bash
for t in semgrep checkov trivy gitleaks; do SCAN_PATH=demo/vulnerable RESULTS=results-demo SEMGREP_CONFIG=semgrep-rules scripts/scan.sh $t; done
python3 scripts/gate.py --results results-demo --policy gate-policy.json
```

**Expect:** five `BLOCK` lines, each with a `Fix:` hint. Lower-confidence or unfixable findings are
listed but don't block. That is the design: a gate people trust beats a noisy one
([why](gate-policy.md), [ADR 0001](adr/0001-block-only-high-confidence-fixable-findings.md)).

CI's assert job checks six expected findings, not five, because it also scans the built image, where the old library's CVE (`CVE-2018-18074`) appears a second time.

## 3. The fixed app passes (about 30 s)

**Run:** the same two commands with `SCAN_PATH=demo/fixed` (and a different `RESULTS` directory).

**Expect:** 0 blocking findings.

## 4. The pipeline tests itself (about 20 s)

**Show:** the Actions tab. `scanners-catch-known-findings` is green, and `gate-selftest` has the
`assert: gate failed closed` job green.

**What it means:** the first job fails if a scanner stops catching the planted findings, so a
silent scanner can't look like a clean repo. The second crashes a scanner on purpose and checks
that the gate fails closed. The job named `expected-failure: scanner crash` is red by design
([explained](gate-policy.md#the-gate-tests-its-own-fail-closed-logic)).

## 5. Run only what the pipeline built (about 60 s)

**Run:**

```bash
policy/test/run.sh
```

**Expect:** the admission policy rejects an image signed by a different identity (message contains
"none of the expected identities matched"), rejects an image with no signature ("no signatures
found"), rejects forged provenance, and admits an image outside the policy's scope and a really signed stand-in. The policy checks two different signing
identities ([admission policy](admission-policy.md), [ADR 0003](adr/0003-two-signers-at-admission.md)).

**Limit to state plainly:** the admitted image is a stand-in. Without `SIGNED_IMAGE`, the script prints
`NOT RUN` for an image that this repository signed. The [`admission` job](../.github/workflows/ci.yml) proves that
case on every signed `main` build.

## 6. Close (about 10 s)

**Show:** the architecture diagram, [`docs/diagrams/architecture.png`](diagrams/architecture.png).
