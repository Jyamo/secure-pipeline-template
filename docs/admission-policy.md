# Admission policy: only run images that were built the right way

[`policy/kyverno-verify-images.yaml`](../policy/kyverno-verify-images.yaml) makes Kubernetes
refuse to start the demo image unless it can prove where it came from.

## Why two checks, from two different signers

A signature says *who* signed. A signature alone isn't enough: it proves an identity vouched for
the image, not how the image was built. So the policy also asks a second, separate party:

| Check | Must be signed by | What it proves |
|---|---|---|
| 1. Image signature | `…/secure-pipeline-template/.github/workflows/build-image.yml@refs/heads/main` (issuer `token.actions.githubusercontent.com`) | The image came out of our build workflow on `main`, not from a laptop or a branch |
| 2a. SLSA provenance | `slsa-framework/slsa-github-generator/.github/workflows/generator_container_slsa3.yml@refs/tags/v2.1.0` | A separate, isolated workflow (not ours) recorded how it was built |
| 2b. Provenance content | (the signed payload itself) | That record names this repository as the source |

Check 2 uses a *different signing identity* from check 1: the provenance has to come from a
separate, isolated builder that my build job can't impersonate. Limit: my workflow still tells the
generator *which digest* to attest, so a compromised build job could ask it to vouch for a bad
digest. That is the gap between SLSA Build L2 and L3 described in [slsa.md](slsa.md).

The policy also rewrites tags to digests (`mutateDigest`), so what was verified is what runs, and
it covers init and ephemeral containers, not just the main one. `failurePolicy: Fail` means that
if verification can't run, the pod is denied, not let through.

## Kyverno API note

Kyverno's older `ClusterPolicy` with `verifyImages` was deprecated in 1.19 and removed in 1.20.
This policy uses its replacement, `ImageValidatingPolicy` (`policies.kyverno.io/v1`), written
against the CRD and conformance tests of **Kyverno v1.20.0** (pinned in the test script).

## Test it (about 3 minutes, needs Docker, kind and kubectl)

```bash
policy/test/run.sh
```

It creates a throwaway kind cluster, installs Kyverno (checksum-verified), applies the policy and
shows three things, using public images the policy is pointed at:

1. an image **signed by the wrong identity is rejected**. `registry.k8s.io/pause` *is* signed, but
   by the Kubernetes release team, so the denial says "none of the expected identities matched";
2. an image with **no signature at all is rejected** (`docker.io/library/busybox`, "no signatures found");
3. an **image outside the policy is still admitted**.

Each rejection is checked for the policy's own message *and* the specific reason, so the test
can't pass because of an unrelated error. CI runs the same script
(`policy-test.yml`) when the policy changes.

## What is and isn't proven

| Claim | Status |
|---|---|
| The policy matches Kyverno 1.20's CRD schema and its CEL parses | Checked offline |
| Wrong-identity and unsigned covered images are rejected, an uncovered one admitted | Tested by `run.sh` / `policy-test.yml` |
| A **correctly signed** image is admitted | **Not tested.** Signing is off while the repo is private |
| The exact identity strings and the provenance `configSource.uri` match what the workflows really produce | **Not tested** until signing is enabled. Run the `cosign verify` commands in [signing.md](signing.md) once and compare |
| Kyverno reads signatures written by Cosign v3 (the version pinned in `build-image.yml`) | **Unknown.** Cosign v3 changed its default signature format. Check at the first signed run; if it fails, pin an older Cosign for signing |

The test script replaces the image glob with the two public test images, since our own package is
private and unsigned. Everything else in the policy is tested as written.

## Production notes

- Start in audit mode (`validationActions: [Audit]`) and read the reports before switching to `Deny`.
- Exclude system namespaces, and add a break-glass `PolicyException` with an owner and expiry.
- Run Kyverno highly available. With `failurePolicy: Fail`, an unavailable admission controller blocks pod creation.
- Widen `matchImageReferences` to every registry path you deploy from, and decide what happens to third-party images (verify, or mirror and sign them yourself).
