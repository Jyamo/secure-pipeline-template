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

## One signature format for both signers

Cosign has two formats: the older one, and the "bundle" that Cosign v3 writes by default. Kyverno 1.20 looks
for bundles first. If an image has one, it checks only the bundles and ignores everything in the older format.

The SLSA generator (`v2.1.0`, which uses Cosign 2.2.3) writes the older format. With our signature in the new
one, Kyverno would find the signature but not the provenance, and refuse a correctly signed image. So
[`build-image.yml`](../.github/workflows/build-image.yml) signs in the older format too, with
`--new-bundle-format=false --use-signing-config=false`.

**Limit:** Cosign has deprecated both options and plans to support only bundles. Cosign is pinned, so nothing
breaks by itself, but it can't move to a version without them until the generator writes bundles, or Kyverno
reads both formats on one image. The cluster test fails when Kyverno starts to do that.

## Kyverno API note

Kyverno's older `ClusterPolicy` with `verifyImages` was deprecated in 1.19 and removed in 1.20.
This policy uses its replacement, `ImageValidatingPolicy` (`policies.kyverno.io/v1`), written
against the CRD and conformance tests of **Kyverno v1.20.0** (pinned in the test script).

## Test it (about 5 minutes, needs Docker, kind, kubectl, Cosign and jq)

```bash
policy/test/run.sh
```

It creates a throwaway kind cluster, installs Kyverno (checksum-verified), applies the policy and checks:

1. an image **signed by the wrong identity is rejected**. `registry.k8s.io/pause` *is* signed, but
   by the Kubernetes release team, so the denial says "none of the expected identities matched";
2. an image with **no signature at all is rejected** (`docker.io/library/busybox`, "no signatures found");
3. an **image outside the policy is still admitted**;
4. an **image signed by this repository is admitted**. This only runs when `SIGNED_IMAGE` names one.
   Otherwise the script prints `NOT RUN`;
5. a **really signed stand-in is admitted**;
6. the same stand-in, **signed in Cosign v3's default format, is rejected**;
7. an image whose **provenance has the wrong signer is rejected** ("none of the expected identities matched");
8. an image whose **provenance names another repository is rejected**.

Each rejection is checked for the policy's own message *and* the specific reason, so the test
can't pass because of an unrelated error.

**Where the signed images come from.** Only `build-image.yml` on `main` can sign as this repository, so a pull
request can't produce such an image:

- **Case 4:** once `ENABLE_SIGNING` is on, the `admission` job in [`ci.yml`](../.github/workflows/ci.yml) runs
  the test on every image that `main` has just signed.
- **Cases 5 and 6:** the stand-in is Kyverno's own public image, copied to a local registry. Its provenance is
  real, from the same generator at the same version as ours. The signature and the SBOM attestation are made
  in the test, with the Cosign version and format of `build-image.yml`, but with a throwaway key. The copy of
  the policy differs only in the images it covers, that key, and the source repository.
- **Case 7:** an older Kyverno image, treated the same way. Its provenance is real and names the right source, but
  it was signed by an older version of the generator (`v2.0.0`), so only the signer is wrong.
- **Case 8:** the image from case 5, but the copy of the policy keeps our source check as shipped.

[`policy-test.yml`](../.github/workflows/policy-test.yml) runs it when the policy, the test or the signing
workflow changes.

## What is and isn't proven

| Claim | Status |
|---|---|
| Wrong-identity and unsigned covered images are rejected, an uncovered one admitted | Tested by `run.sh`, in `policy-test.yml` and in the `admission` job |
| Kyverno accepts a signature and SBOM made like ours, next to real provenance from our generator version | Tested with the stand-in |
| The provenance signer's identity in the policy is right | Tested with the stand-in, which has provenance from that signer |
| An image **signed by this repository** is admitted | **Proven on every signed `main` build** by the [`admission` job](../.github/workflows/ci.yml) ([runs](https://github.com/Jyamo/secure-pipeline-template/actions/workflows/ci.yml?query=branch%3Amain)) |
| Our own signing identity and the provenance `configSource.uri` match what the workflows really produce | Proven by the same job: the policy as shipped would refuse the image otherwise |
| Provenance from another signer, or naming another repository, is rejected | Tested with cases 7 and 8 |

**Limit:** the `admission` job runs after the image is published and signed. If it fails, the run turns red, but
the image is already in the registry.

## Production notes

- Start in audit mode (`validationActions: [Audit]`) and read the reports before switching to `Deny`.
- Exclude system namespaces, and add a break-glass `PolicyException` with an owner and expiry.
- Run Kyverno highly available. With `failurePolicy: Fail`, an unavailable admission controller blocks pod creation.
- Widen `matchImageReferences` to every registry path you deploy from, and decide what happens to third-party images (verify, or mirror and sign them yourself).
