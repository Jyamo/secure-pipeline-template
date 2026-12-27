# 0003. Two signers at admission

**Status:** Accepted. The policy is built and runs on a kind cluster in CI, where it rejects
wrongly signed images and admits a really signed stand-in. The [`admission` job](../../.github/workflows/ci.yml)
proves on every signed `main` build that this repository's own image is admitted
([admission-policy.md](../admission-policy.md#what-is-and-isnt-proven)).

## Context

A cluster should run only images this pipeline built. "Signed" alone doesn't say much: a
signature proves *who signed*, not *how the thing was built or whether the signer was trustworthy
for this artifact*. We want the cluster to check two different claims by two different parties.

## Decision

The Kyverno `ImageValidatingPolicy` in [`policy/`](../../policy/kyverno-verify-images.yaml) checks
two things, as separate rules with separate error messages:

1. **Image signature**, made by our own workflow: certificate identity
   `build-image.yml@refs/heads/main` in this repository.
2. **SLSA provenance**, signed by a *different* identity, the
   [`slsa-github-generator`](https://github.com/slsa-framework/slsa-github-generator) container
   workflow, and whose payload names this repository as the source.

The two signers differ on purpose. Provenance is created in the generator's isolated job, so our
build steps cannot forge it. See [slsa.md](../slsa.md) for the level this supports (Build L2, not L3).

## Alternatives considered

- **Signature only.** Simplest. Rejected: our workflow signs whatever our workflow built. It
  proves origin, not a record of the build, and nothing independent corroborates it.
- **Provenance only.** Rejected: the generator signs for *any* repository that calls it, so
  provenance alone says "someone built this", and only the payload check ties it to us. It also
  drops the direct check that our workflow, on `main`, produced the image. Two independent checks
  are harder to satisfy by accident or by a single mistake in one rule.

## Consequences

- An attacker has to satisfy two checks signed by two identities, and a rejection says which
  check failed.
- **Accepted downside: both identities still trace back to the same GitHub repository.** Someone
  who can merge to `main` can change `build-image.yml`, and the result is signed by the identity
  the policy trusts. Two signers narrow the problem; they do not remove it. See the threat model,
  rows "Forged provenance" and "Maintainer account takeover".
- **Accepted downside: the provenance rule checks the source repository, not the branch.** It
  reads `configSource.uri` from the payload. Tightening it to also require the ref is a known
  next step.
- **Accepted downside: brittle identity strings.** Renaming `build-image.yml` or the repository,
  or moving the generator off `v2.1.0`, breaks admission until the policy is updated. The
  `admission` job fails if the strings stop matching, but only after the image is published.
- **Accepted downside: both signers must use the same signature format.** The generator still uses
  Cosign's older one, so our workflow has to use it too, although Cosign has deprecated it
  ([admission-policy.md](../admission-policy.md#one-signature-format-for-both-signers)).
- The generator must be referenced by tag, not SHA, so it is the one deliberate exception to SHA
  pinning.
