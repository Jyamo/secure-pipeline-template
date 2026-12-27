# secure-pipeline-template

> **Reference implementation.** A secure-by-default GitHub Actions pipeline for a container
> service: it scans code, infrastructure and dependencies, gates only what is worth blocking,
> builds one image, and (when switched on) signs it so a cluster only runs what the pipeline built.

![Architecture](docs/diagrams/architecture.png)

Editable source: [`docs/diagrams/architecture.drawio`](docs/diagrams/architecture.drawio)
(open in diagrams.net).

## The problem

Many pipelines either scan nothing or scan so noisily that people learn to ignore the results or
bypass them. A pipeline is a security control only if developers trust it enough to obey it. And
even a clean scan doesn't tell you the thing that *runs* is the thing that was *scanned*.

This repo shows one way to close both gaps:

1. **Gates people can trust.** Everything is reported, but only findings that are high-confidence
   *and* fixable now block a merge, and the fix is printed next to the finding
   ([why, in plain language](docs/gate-policy.md)).
2. **A chain from commit to running pod.** The exact image digest that is scanned is the one that
   gets an SBOM and signature, and an admission policy refuses anything else.

## How to run

You need Docker, kind, kubectl, Cosign and jq for the cluster test; the scanners are optional locally (CI
installs pinned versions).

```bash
# Prove what the admission policy rejects and admits (about 4 minutes, throwaway kind cluster)
policy/test/run.sh
```

```bash
# Scan this repo and apply the gate (needs semgrep, checkov, trivy, gitleaks on your PATH)
for t in semgrep checkov trivy gitleaks; do EXCLUDE=demo/vulnerable SEMGREP_CONFIG=semgrep-rules scripts/scan.sh $t; done && python3 scripts/gate.py --results results --policy gate-policy.json
```

```bash
# Unit tests (the gate policy, escaping, fail-closed behaviour, sample documents)
python3 -m unittest discover tests
```

See [`docs/demo-script.md`](docs/demo-script.md) for a 3-minute walkthrough you can record.

## What it shows

| Capability | Tool (open-source equivalent) | Where |
|---|---|---|
| Reusable scan workflow: code, IaC, dependencies and image, secrets, plus a gate | Semgrep, Checkov, Trivy, Gitleaks | [`security-scan.yml`](.github/workflows/security-scan.yml), [gate policy](docs/gate-policy.md) |
| A deliberately vulnerable app, and a CI job that fails if a scanner stops catching it | Flask sample | [`demo/vulnerable/`](demo/vulnerable/README.md) |
| The same app fixed, passing the real gate | | [`demo/fixed/`](demo/fixed/README.md) |
| Build and push by digest, scan that digest, then SBOM | Docker, Trivy, Syft (CycloneDX) | [`build-image.yml`](.github/workflows/build-image.yml) |
| Keyless signing, SBOM attestation, SLSA provenance: built, **off unless `ENABLE_SIGNING` is set** | Cosign, slsa-github-generator | [how to enable](docs/signing.md), [SLSA level I claim](docs/slsa.md) |
| Admission policy: two separate identity checks, tested on a local cluster | Kyverno 1.20 on kind | [`policy/`](policy/kyverno-verify-images.yaml), [explained](docs/admission-policy.md) |
| VEX and a sample product-security advisory | OpenVEX, CSAF 2.0 | [`supply-chain/`](supply-chain/vex.openvex.json), [`docs/examples/`](docs/examples/csaf-advisory.json), [notes](docs/vex-and-advisories.md) |
| Repo hardening: CODEOWNERS, Dependabot with cooldown, pinned actions, least-privilege tokens, Scorecard | GitHub features, OpenSSF Scorecard | [settings checklist](docs/REPO_SETTINGS.md) |

## Controls mapped

| Control in this repo | NIST CSF 2.0 | NIST SSDF (SP 800-218) | PCI DSS 4.0 | Other |
|---|---|---|---|---|
| SAST, IaC and secret scanning in CI; gate on fixable findings | PR.PS-06, ID.RA-01 | PW.7, PW.8, RV.1 | 6.2.x (secure bespoke software), 6.3.1 | OWASP Top 10 A03 Injection; CIS Controls v8 16.12 |
| Dependency and image scanning, patched base image | ID.RA-01, PR.PS-02 | PW.4, RV.1, RV.2 | 6.3.1, 6.3.3 | OWASP Top 10 A06; CIS v8 16.4, 16.5 |
| SBOM on every publish | ID.AM-02 | PS.3 | 6.3.2 (software inventory) | CycloneDX; NTIA minimum elements |
| Signed image, signed provenance, admission check | GV.SC-07, PR.PS-06 | PS.2, PS.3 | 6.3.2 | SLSA Build L2 ([claim](docs/slsa.md)); OWASP CI/CD Top 10 SEC-9; MITRE ATT&CK T1195 (supply chain compromise) |
| Pinned actions and tools, cooldown on updates, least-privilege tokens | GV.SC-07, PR.PS-01, PR.AA-05 | PO.3, PO.5 | 6.3.2 | OWASP CI/CD Top 10 SEC-3, SEC-4, SEC-8; OpenSSF Scorecard |
| Secret scanning (pre-commit, CI, PR history) | PR.AA-01 | PS.1 | 6.2.x | MITRE ATT&CK T1552.001 (credentials in files) |
| CODEOWNERS on pipeline and policy; branch protection | GV.RR-02, PR.AA-05 | PO.2, PS.1 | 6.5.x (change control) | CIS Software Supply Chain Guide |
| VEX and advisories | ID.RA-08 (vulnerability disclosure) | RV.1 | 6.3.1 | CSAF 2.0, OpenVEX |

These are mappings of intent, written by me, not an audit or a compliance claim.

## Trade-offs

- **The gate allows some risk by design.** Medium findings and unfixable ones don't block. That is
  what keeps developers on side, and it moves risk acceptance to the triage queue.
- **The PR runs its own copy of the policy.** A change could weaken `gate-policy.json` and rely on the
  weaker gate in the same PR. Today the defence is CODEOWNERS review ([details](docs/gate-policy.md)).
- **Downloaded binaries instead of actions.** Trivy, Gitleaks, Syft, Cosign and kind are pinned by
  version and checksum. That is less to trust, but Dependabot can't bump them. Python packages are installed
  with hashes, dependencies included, and Dependabot can bump those.
- **A patch layer in the image** (`apt-get upgrade`) keeps it patched at the cost of reproducible builds.
- **Signing is a deliberate switch**, because keyless signing writes to the public Rekor log for good. The
  admission policy admits a really signed stand-in image in CI. Admission of this repo's own signed image
  has not yet run: it needs the first signed build ([what is and isn't proven](docs/admission-policy.md#what-is-and-isnt-proven)).
- **Images are signed in Cosign's older format**, because the SLSA generator still uses it and Kyverno can't
  read both on one image. Cosign plans to drop it, so this has to change when the generator moves on.
- **Local Semgrep rules** keep the "known finding is caught" assertion deterministic; the real-repo
  scan also uses the public `p/python` ruleset.

## What I'd do in production

- Load the gate policy and scripts from the base branch, so a PR can't change how it is graded.
- Use Kyverno in audit mode first, with namespace exclusions and expiring exceptions, and run it highly available.
- Scan on a schedule, not just on change, since new CVEs appear for unchanged code; feed results to a ticketing flow.
- Move to a builder-based SLSA design so the build itself, not just the provenance, is isolated (Build L3).
- Gate on the whole git history on first adoption.
- Sign and publish the VEX with each release, generated from triage records.

## What's next

`ai-agent-security-kit`, then `aws-keyless-identity` (GitHub Actions to AWS with no stored keys).

## Honest labels

Built from scratch on personal time with open-source tools. Not affiliated with, or derived from, any employer's systems or code.

## Architecture decisions and risk

- [Architecture decision records](docs/adr/README.md): why the gate blocks only high-confidence fixable findings, why the pushed digest is scanned, why two signers are checked at admission, and why signing is keyless (and a deliberate switch). Each names the downside I accepted.
- [Threat model of the pipeline itself](docs/threat-model.md): what could make the pipeline report "safe" wrongly, which controls exist, and which are tested, only built, or only described.
- [CISO brief](docs/ciso-brief.md): one page on what this reduces, what it costs and what it proves.
- [Rollout playbook](docs/rollout-playbook.md): adopting it across hundreds of repositories, report-only first, with central policy and expiring exceptions.

## Lessons learned

Problems found while building this, and what changed. Each links to the evidence.

- **Artifact-name collision.** Two scan calls in one run uploaded artifacts with the same name, so each gate read the other's results. The `scanners-catch-known-findings` assert job turned CI red; the fix was an `artifact-prefix` input ([gate policy](docs/gate-policy.md)).
- **First GHCR publish denied, and it failed safe.** The package wasn't linked to the repository, so the registry refused the push. Nothing was signed and no SBOM was produced. The Dockerfile now carries the `source` label and the manual step is documented ([REPO_SETTINGS.md](docs/REPO_SETTINGS.md#if-the-first-publish-is-denied)).
- **A skipped required check counts as passing.** A crashed scanner would have skipped the gate and left the check green. The gate now always runs and fails unless every scanner succeeded, and [`gate-selftest.yml`](.github/workflows/gate-selftest.yml) crashes a scanner on purpose to prove it ([gate policy](docs/gate-policy.md#the-gate-tests-its-own-fail-closed-logic)).
- **The signed image wasn't the scanned image.** The first design scanned one build and pushed a second, and `apt-get upgrade` means rebuilds can differ. The publish job now scans the pushed digest before any SBOM or signature, and a structure test fails if that order changes ([ADR 0002](docs/adr/0002-scan-the-pushed-digest.md), [`test_build_image_order.py`](tests/test_build_image_order.py)).
- **A policy test passed for the wrong reason.** The first "unsigned image" in the admission test was signed by another identity, so it proved a wrong-identity rejection. The test now covers both cases and asserts the specific rejection reason for each ([admission policy](docs/admission-policy.md)).
- **A correctly signed image would have been refused.** Cosign v3 and the SLSA generator store signatures in different formats, and Kyverno ignores the older one as soon as an image has the newer one. Nothing showed this while only rejections were tested. The workflow now signs in the older format, and the cluster test admits a really signed image ([admission policy](docs/admission-policy.md#one-signature-format-for-both-signers)).

## How this was built

I set the architecture, the controls and the acceptance bar, and directed the work. Implementation was drafted with an AI coding assistant. Every pull request then went through a separate review, by an independently prompted AI reviewer working to my brief, and I decided what to fix before merging. The findings, including a fail-open gate, an unscanned shipped image and a mislabeled policy test, and how each was fixed, are listed under [Lessons learned](#lessons-learned) and in the [threat model](docs/threat-model.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
