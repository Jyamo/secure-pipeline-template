# Threat model: the pipeline itself

This is a threat model of **the pipeline**, not of the demo app it scans. The question is: how
could someone make this pipeline report "safe" when it isn't, or ship something it shouldn't?

## Scope and assumptions

**In scope:** the GitHub Actions workflows, the scripts and gate policy, the build and publish
steps, the admission policy, and the repository's own settings.

**Out of scope:** the demo application's own bugs (that is what the scanners are for), the
internals of GitHub, Sigstore, GHCR or the scanners, and the cluster beyond the one admission
policy.

**Assumptions:**
- A pull request may come from someone who should not be trusted (a fork, a compromised account,
  a careless colleague). The code under review runs in CI before it is merged.
- `main` is the trust anchor. Whatever is merged to `main` is treated as approved.
- The repository is private today and has one maintainer. Branch-protection rules are **not
  enforced** on a private repository on a free plan
  ([REPO_SETTINGS.md](REPO_SETTINGS.md)), so any control that relies on them is listed as
  not exercised.
- Signing and provenance are **switched off** ([0004](adr/0004-keyless-signing-via-github-oidc.md)).

## How to read the Status column

| Status | Meaning |
|---|---|
| **Implemented and tested** | The control exists *and* CI exercises it on every run in a way that would turn red if it broke. |
| **Implemented, not yet exercised** | The control exists in the repo, but nothing in CI proves it works (no test, or the path is switched off, or it depends on a setting I can't verify from the repo). |
| **Documented only** | Described as the right fix; not built. |
| **Out of scope** | This repo doesn't try to address it. |

"Tested" is claimed only where CI proves it.

## Threats

| Threat | Example attack | Control in this repo | Status | Residual risk |
|---|---|---|---|---|
| **Poisoned pipeline execution** (a PR edits workflows or scripts) | A PR changes `security-scan.yml` to skip a scanner, or adds a step that exfiltrates a secret | Workflows trigger on `pull_request`, never `pull_request_target`, so fork code gets a read-only token and no secrets ([`ci.yml`](../.github/workflows/ci.yml)). `.github/`, `scripts/` and policy paths are in [`CODEOWNERS`](../.github/CODEOWNERS). Publishing only runs on `push` to `main` | Implemented, not yet exercised | The PR's own workflow file runs on the PR. Required review via CODEOWNERS needs branch protection, which isn't enforced while the repo is private and solo. A merged malicious workflow change would run with `main`'s permissions |
| **Compromised third-party action or tool download** | An action tag is repointed to malicious code; a scanner binary download is swapped | Every action is pinned to a commit SHA with a tag comment. Trivy, Gitleaks, Syft, Cosign, kind and the Kyverno install file are downloaded at a pinned version and checked against a SHA-256 in the workflow. Python packages, dependencies included, are installed with `pip install --require-hashes`, and [`tests/test_pip_hashes.py`](../tests/test_pip_hashes.py) fails if an install outside `demo/vulnerable` leaves that out. Dependabot proposes bumps with a 7-day cooldown ([`dependabot.yml`](../.github/dependabot.yml)) | Implemented, not yet exercised | Nothing in CI proves that a tampered download or an unpinned action would be caught (the checksum step runs every time and passes, which only shows it isn't broken). **Accepted exception:** the SLSA generator is pinned by **tag**, not SHA, because the generator requires it ([slsa.md](slsa.md#why-the-generator-is-pinned-by-tag)). If that tag were moved, the new code would be trusted. A hash proves that a package is the one that was pinned, not that it was safe to pin |
| **Malicious or typosquatted dependency** | A PR adds `reqeusts` that runs code at install time | None that detects it. Trivy finds **known** vulnerabilities in known packages; it does not detect a malicious or typosquatted package. Partial help: Dependabot's 7-day cooldown delays picking up brand-new releases, and every dependency change is visible in review | Out of scope (detection). Cooldown: Implemented, not yet exercised | A newly published malicious package, or a typosquat, passes every scanner here. Closing it needs a different control (a package-reputation or malware feed, an internal proxy with allow-lists). Hash-pinned installs don't help if the bad version is the one that was pinned |
| **Secret committed** (in files, or in commits a PR adds) | A key is added in one commit and deleted in the next, so the final tree looks clean | Gitleaks runs on the working tree, plus the commits a PR adds (`origin/<base>..HEAD`); any finding blocks ([`gate-policy.json`](../gate-policy.json)). A pre-commit hook runs Gitleaks locally ([`.pre-commit-config.yaml`](../.pre-commit-config.yaml)) | Implemented and tested | Detection is proven by the assert job, which fails if Gitleaks stops finding the demo's example key. The commit-range scan, and the cases where Gitleaks would pass without really looking, are proven by [`tests/test_scan_secrets.py`](../tests/test_scan_secrets.py). Only patterns Gitleaks knows are found. The pre-commit hook is optional and local. The whole history is not rescanned each run |
| **CI token theft or over-privilege** | A compromised step uses `GITHUB_TOKEN` to push code or write packages; an OIDC token is minted by a job that doesn't need it | Top-level `permissions: contents: read` in every workflow; `packages: write` only on build/sign/provenance jobs; `id-token: write` only on `sign` and `provenance`. `persist-credentials: false` on every checkout, so the token isn't left on disk | Implemented, not yet exercised | No test fails if someone adds a broad permission. The repo-level default-token setting is a manual step ([REPO_SETTINGS.md](REPO_SETTINGS.md)). Within a job, any step can use that job's token |
| **Scanner silently broken** | A scanner update changes its output format, or a rule pack stops loading, so it finds nothing and every run looks clean | The `scanners-catch-known-findings` job runs the scanners on a deliberately vulnerable app and **fails if any of 6 expected findings is missing or wouldn't block** ([`demo/vulnerable/`](../demo/vulnerable/README.md), [`ci.yml`](../.github/workflows/ci.yml)) | Implemented and tested | Covers only those six finding types, one per scanner path. A scanner could break for other rule families and the assert job would stay green |
| **Scanner crash causing a fail-open gate** | A scanner job fails; the `gate` job that depends on it is *skipped*; GitHub treats a skipped required check as passing, so the PR turns green | The `gate` job always runs (`if: ${{ !cancelled() }}`) and its first step fails unless every scanner job result is exactly `success` ([`security-scan.yml`](../.github/workflows/security-scan.yml)). [`gate.py`](../scripts/gate.py) also fails closed if a scanner's output file is missing, which is unit-tested ([`test_gate.py`](../tests/test_gate.py)). **Self-test:** [`gate-selftest.yml`](../.github/workflows/gate-selftest.yml) calls the real `security-scan.yml` with `simulate-failure: semgrep`, so the semgrep job exits 1 before scanning, and a checker ([`check_gate_selftest.py`](../scripts/check_gate_selftest.py)) passes only if the `gate` job failed in the step "Fail unless every scanner job succeeded". It runs on PRs touching the workflow, gate or checker, weekly, and on demand. I checked that it bites: removing `if: !cancelled()` (gate skipped) and removing the check step (gate fails elsewhere) each turned the checker red | Implemented and tested | The self-test is path-filtered, so it doesn't run on every PR; the weekly run is the backstop. It shows a red `expected-failure` job by design, so a reader must know which job counts ([gate-policy.md](gate-policy.md)). Someone could edit the workflow and the checker together, which is why both are under CODEOWNERS. A scanner that crashes *and* writes plausible output is a different failure, not covered here |
| **Shipped image differs from scanned image** | The image scanned on the PR is a different build from the one published, because the base image or `apt-get upgrade` moved | The pushed image is scanned **by digest** before the SBOM or signature, with the same policy ([`build-image.yml`](../.github/workflows/build-image.yml), [0002](adr/0002-scan-the-pushed-digest.md)). A structure test, [`tests/test_build_image_order.py`](../tests/test_build_image_order.py), fails unless that workflow pushes, then scans `<image>@<digest>` from the push step with `scan.sh trivy-image`, then runs `gate.py --image-only` on the result, then generates the SBOM, with none of those steps conditional or allowed to fail quietly. It also checks that nothing signs in the `build` job and that the `sign` job needs `build` and signs the same digest. I checked that deleting the scan, deleting the gate, scanning a tag instead of the digest, and moving the gate after the SBOM each turn the test red. The unit tests for `gate.py` cover the image-only gate, and the assert job covers the Trivy image-scan path on the demo | Implemented and tested | The test checks the workflow's structure, not a run: it can't tell you the scan found the right things, only that the publish job cannot skip it or reorder it. It doesn't make the build reproducible: a failing image is already in the registry (private, unsigned). Someone could still change the test along with the workflow, which is why test and workflow are both under CODEOWNERS review |
| **Image swapped in the registry / tag moved** | Someone overwrites a tag, or pushes a different image under the expected name | Images are referenced by digest, not tag. The Kyverno policy verifies the signature on the digest and rewrites references to digests ([`policy/`](../policy/kyverno-verify-images.yaml)). The kind test proves that an unsigned image and an image signed by another identity are both rejected ([`policy/test/run.sh`](../policy/test/run.sh)) | Implemented, not yet exercised | The rejection paths are tested; **admission of a correctly signed image is not**, because signing is off. Anyone with push access to the package could push an unsigned image, but it would not be admitted by a cluster running the policy. Clusters without the policy are unprotected |
| **Forged provenance** | An attacker produces a provenance document claiming the image came from this repo | A second, separate admission check requires provenance signed by `slsa-github-generator`'s own workflow identity, and naming this repo ([0003](adr/0003-two-signers-at-admission.md), [slsa.md](slsa.md)) | Implemented, not yet exercised | Switched off; the exact identity strings and the provenance field the policy reads are unconfirmed against a real signed run. The policy checks the source repository, not the branch. The build job is mine, not an isolated builder, so I claim Build L2, not L3. Anyone who can change `build-image.yml` on `main` controls what gets attested |
| **A PR weakening the gate policy** | A PR edits `gate-policy.json` or `gate.py` so that nothing blocks, in the same change that it relies on | `gate-policy.json`, `scripts/` and `.github/` are in CODEOWNERS. The assert job fails if a known finding would no longer block, which catches some weakening. **Loading policy from the base branch is documented, not built** ([gate-policy.md](gate-policy.md)) | Documented only | A PR runs its own copy of the policy, so it can grade its own homework. The assert job helps only for the six expected findings, and the same PR can edit the expected-findings file. Review is the only real control, and it isn't enforced while the repo is private and solo |
| **Maintainer account takeover** | An attacker steals the maintainer's credentials and pushes or merges a malicious change | Checklist in [REPO_SETTINGS.md](REPO_SETTINGS.md): signed commits, linear history, PR required, push protection. [`SECURITY.md`](../SECURITY.md) gives a reporting channel | Documented only | These are settings, not code, and several aren't enforced on a private free-plan repository. One maintainer means no second pair of eyes. A takeover can change the workflow, the policy and the trusted identity at once. Hardware-key MFA, a second maintainer with required review, and org-level rules are the real fix |

## Top 3 residual risks and what I'd do next

1. **A PR can weaken or bypass its own gate.** The policy and the script run from the code under
   review. *Next:* load `gate-policy.json` and `gate.py` from the base branch (or a central,
   protected repository) and run the PR's code only as scan input. Add a test that a PR editing
   the policy does not change the policy it is judged by. In production, enforce this with an
   org-level required workflow, so a repo can't opt out.
2. **The trust anchor is one repository, one maintainer.** Both signers, the workflow, the policy
   and the expected identity all derive from what is merged to `main`, and branch protection isn't
   enforced today. *Next:* make the repo public (or move to a plan with rulesets), turn on required
   review with a second maintainer, hardware-key MFA, and tighten the provenance rule to require
   the branch as well as the repository.
3. **The most valuable half of the chain is untested end to end.** Signing is off, so no real
   signed image has been admitted, and the forced-crash path for the gate has never been
   exercised. *Next:* switch on signing once the repo is public, run the verification commands in
   [signing.md](signing.md), add a positive admission test, and add a regression test that kills
   a scanner and asserts the gate goes red.
