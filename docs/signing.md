# Signing, SBOM attestation and provenance: how to switch them on

**Off by default.** Every push to `main` builds and pushes the image, scans it and creates an SBOM. It is
signed, and gets provenance, only if the repository variable `ENABLE_SIGNING` is `true`. In this repository it is.

## Why it's a switch

Keyless signing has no key to protect, which is the point. The price is that every signature is
recorded in **Rekor, a public transparency log**. The entry includes the repository name and the
workflow identity, and it can't be deleted. For this public repository that reveals nothing new. If you
copy this template into a private repository, it would publish those details, and the SLSA generator
refuses to run there unless you override it.

## What each piece does

| Piece | Where | What it gives you |
|---|---|---|
| Build + push to GHCR | `build-image.yml` job `build` | The image, identified by its digest (`sha256:...`), never by a tag |
| SBOM (CycloneDX, Syft) | same job | The ingredient list of the image, saved as the `sbom-cyclonedx` artifact. Always on, nothing public |
| Cosign signature | job `sign` (gated) | Proof the image was built by this workflow, not pushed by hand |
| SBOM attestation | job `sign` (gated) | The SBOM, signed and tied to that exact digest |
| SLSA provenance | `provenance` job in `ci.yml` (gated) | A signed record of how the image was built: source, workflow, builder |

## The digest we sign is the digest we scanned

`demo/fixed` is scanned in CI (`scan-fixed`), but the image that gets published is a **separate
build**: the `apt-get upgrade` layer pulls whatever Debian ships that day, so two builds of the
same commit can differ. Scanning the first and shipping the second would be a gap.

So `build-image.yml` scans **the pushed image itself, by digest** (`image@sha256:...`) with the
same Trivy version, mirror DB and `gate-policy.json`, and fails the job if anything blocks. The
SBOM, the signature and the attestation come after, so they only ever cover a digest that passed:

    build -> push -> scan that digest -> gate -> SBOM -> (if enabled) sign that digest

If the gate fails, the image is already in the registry, where anyone can pull it, but unsigned, with no
SBOM and no provenance. An unsigned image is exactly what the [admission policy](admission-policy.md) refuses.

## The signature format

Cosign v3 has a new default format. The SLSA generator still writes its provenance in the older one, and
Kyverno 1.20 reads only the new one once an image has any signature in it. So `build-image.yml` signs with
`--new-bundle-format=false --use-signing-config=false`, which keeps everything in the older format. More in
[admission-policy.md](admission-policy.md#one-signature-format-for-both-signers).

## Turn it on

1. Check that the repository and the **GHCR package** are both public (Profile → Packages → `demo-fixed` →
   Package settings → Change visibility). A public repository does not make its package public. Anyone
   verifying the signature has to be able to pull the image and its signature.
2. Set the switch (no code change needed):

   ```bash
   gh variable set ENABLE_SIGNING --body true --repo Jyamo/secure-pipeline-template
   ```

3. Merge a pull request. Only a push to `main` publishes an image, so running the workflow by hand signs
   nothing. The `sign`, `provenance` and `admission` jobs now run. `admission` starts the new image in a
   throwaway cluster that enforces the policy as shipped.

Turn it off again with `gh variable delete ENABLE_SIGNING`. Existing Rekor entries stay.

## Verify (after it's on)

The certificate identity is the *workflow* that signed. Run once with a pattern to see the exact
identity, then tighten it:

```bash
IMAGE=ghcr.io/jyamo/secure-pipeline-template/demo-fixed@sha256:<digest>

cosign verify "$IMAGE" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/Jyamo/secure-pipeline-template/\.github/workflows/build-image\.yml@refs/heads/main$'

cosign verify-attestation "$IMAGE" --type cyclonedx \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/Jyamo/secure-pipeline-template/\.github/workflows/build-image\.yml@refs/heads/main$'

slsa-verifier verify-image "$IMAGE" \
  --source-uri github.com/Jyamo/secure-pipeline-template --source-branch main
```

The two certificate identities (our workflow for the signature, the SLSA generator for
provenance) are different, so an admission policy checks them as **separate rules**. That policy is in
[`policy/`](../policy/kyverno-verify-images.yaml). The
[`admission` job](../.github/workflows/ci.yml) checks both identities on every signed `main` build. CI doesn't run the
commands above.

## Permissions

`id-token: write` (mint a short-lived identity) is granted only to the `sign` and `provenance`
jobs. `packages: write` only to `build`, `sign` and `provenance`. Everything else is read-only.
