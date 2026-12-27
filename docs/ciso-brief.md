# CISO brief: secure-pipeline-template

*One page for a security leader. This is a reference implementation, not a product, and it is
small: the figures below come from one demo service, not from a fleet.*

## The problem

Many pipelines either scan nothing, or scan so noisily that developers learn to bypass the
results. And even a clean scan doesn't prove that the image that *runs* is the image that was
*scanned*.

## What this reduces

Each row maps to the [threat model](threat-model.md), which says plainly what is tested, what is
only built, and what is only described.

| Risk | What reduces it | State |
|---|---|---|
| Noisy gates get bypassed | Only high-confidence, fixable findings block; everything is still reported ([ADR 0001](adr/0001-block-only-high-confidence-fixable-findings.md)) | Tested |
| A scanner silently stops working | CI runs the scanners on a deliberately vulnerable app and fails if a known finding goes missing | Tested |
| A crashed scanner makes the gate pass | The gate always runs and fails unless every scanner succeeded; a weekly self-test crashes a scanner on purpose and checks that the gate fails | Tested |
| Shipped image differs from scanned image | The pushed image is scanned by digest before it gets an SBOM or signature ([ADR 0002](adr/0002-scan-the-pushed-digest.md)) | Tested |
| Unsigned or wrongly signed image runs in a cluster | A Kyverno admission policy checks two separate signers ([ADR 0003](adr/0003-two-signers-at-admission.md)) | Rejection tested, forged provenance included; admission of our own signed image proven on every signed `main` build ([`admission` job](../.github/workflows/ci.yml)) |
| Secrets, over-privileged tokens, unpinned actions | Gitleaks (including commits a PR adds), least-privilege tokens, SHA-pinned actions and checksummed tool downloads | Built; secret detection tested, the rest not yet exercised |

What it does **not** reduce: malicious or typosquatted packages (the scanners find known
vulnerabilities only), a compromised maintainer account, and a pull request that weakens its own
gate policy. The last one is the first thing to fix before relying on this at scale; see
"Top 3 residual risks" in the threat model.

## What it costs to adopt

These are estimates unless marked as observed. I have not run this at scale.

- **CI minutes.** Observed on this small repo: a pull-request run takes about 1 minute 40
  seconds of wall-clock time, and a run on `main` (which also builds, scans and pushes the image)
  about 2 minutes 40 seconds. Four scanner jobs run in parallel and the pipeline runs the scan
  workflow three times per pull request, so billed minutes are several times the wall-clock time.
  Larger repos will take longer. Estimate your own by running it on a representative repository.
- **Developer friction.** Low if the gate stays narrow, because a block comes with the fix next
  to the finding. It rises with every check added to the blocking list, and a block can appear
  without a code change when a fix is published for an existing dependency. This is the main
  adoption risk, and why rollout starts report-only.
- **Operations ownership.** Someone must own: the gate policy and the exceptions process, scanner
  and action version bumps (Dependabot proposes them, a person reviews), triage of reported but
  non-blocking findings, and the admission policy and its signer identities in each cluster. A
  small platform or AppSec team, part time, is a reasonable starting estimate.
- **Signing.** Keyless signing publishes the repository and workflow identity in a public log, so
  it needs a decision for private code. A KMS-backed key avoids that
  ([ADR 0004](adr/0004-keyless-signing-via-github-oidc.md)).

## Proof (real figures from this repo)

- **6 known findings** across the four scanners are planted in a deliberately vulnerable demo
  app. The assert job fails CI unless all 6 are caught and would block.
- **193 findings and 0 blocking** on the image that ships (the fixed demo, scanned by digest):
  everything is reported, nothing that a developer could fix is left blocking.
- The admission policy **rejects** an image signed by another identity and an image with no
  signature, and **admits** a really signed stand-in image, on a throwaway kind cluster in CI.
- The policy **admits this repository's own signed image**. The [`admission` job](../.github/workflows/ci.yml) proves
  it on every signed `main` build.
- The policy **rejects** build provenance that comes from another signer or names another repository.

## Rollout summary

Report-only everywhere first, then block for the highest-risk repositories, then org-wide, with
policy owned centrally and an exceptions process with expiry dates. Details and exit criteria are
in the [rollout playbook](rollout-playbook.md).

## Metrics I'd report monthly

- **Coverage:** share of repositories running the pipeline, by tier.
- **Block rate:** blocked PRs as a share of PRs, and the top blocking rules.
- **Time to fix:** median time from a blocking finding to a merged fix.
- **Exceptions:** count open, oldest age, and number expired or renewed.
- **Gate health:** assert-job pass rate, and any scanner outage or fail-closed event.
- **Bypass attempts:** changes to policy, workflows or required checks.
- **Reported-not-blocking backlog:** open high-severity findings that don't block, with age.
