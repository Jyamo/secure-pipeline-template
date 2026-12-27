# Architecture decision records

Short records of the decisions that shape this pipeline: what was decided, what else was
considered, and what it costs. Each one names the downside we accepted.

| # | Decision | Status |
|---|---|---|
| [0001](0001-block-only-high-confidence-fixable-findings.md) | Block only high-confidence, fixable findings | Accepted |
| [0002](0002-scan-the-pushed-digest.md) | Scan the pushed digest, not a rebuild | Accepted |
| [0003](0003-two-signers-at-admission.md) | Two signers at admission: our workflow signs the image, `slsa-github-generator` signs provenance | Accepted (proven on every signed `main` build by the [`admission` job](../../.github/workflows/ci.yml)) |
| [0004](0004-keyless-signing-via-github-oidc.md) | Keyless signing via GitHub OIDC | Accepted (off unless `ENABLE_SIGNING` is set) |

Related: [threat model of the pipeline](../threat-model.md), [CISO brief](../ciso-brief.md),
[rollout playbook](../rollout-playbook.md).
