# SLSA: the level I can defend

**Short answer: Build Level 2 today in design, with Level 3 properties for the provenance itself.
I claim L2, not L3, and only images built with signing switched on can be verified** (see
[signing.md](signing.md)).

## What the levels need (SLSA v1.0, Build track)

| Level | Requirement (simplified) | Here |
|---|---|---|
| 1 | Provenance exists | Yes, once `ENABLE_SIGNING` is on |
| 2 | Built on a hosted platform; provenance is **signed** by that platform | Yes: GitHub-hosted runners, provenance signed via Sigstore with the workflow's identity |
| 3 | Hardened builds: provenance can't be forged by the build, and builds are isolated from each other | Partly, see below |

## Why not L3

The container generator (`generator_container_slsa3.yml`) creates and signs the provenance in its
own isolated job, and my build steps can't reach its signing identity. That is the L3 property for
*provenance*.

The gap: the **build itself runs in my own workflow** (`build-image.yml`), not in an isolated
builder. My workflow tells the generator which digest to attest. So the provenance proves "this
workflow, at this commit, reported this digest", and it is only as trustworthy as my workflow's
build job. A change to that job (reviewed via PR and CODEOWNERS, but still mine) could report the
wrong digest. A builder-based design, where the builder also performs the build, closes this.

## Summary

The provenance is non-forgeable and tied to the commit and workflow. The build job is part of this
repository's own workflow, not an isolated builder, so the claim is Build L2. Reaching L3 needs a
builder that performs the build itself, as described above.

## Why the generator is pinned by tag

`slsa-github-generator` has to be referenced as `@v2.1.0`, not a commit SHA. Its verification
logic reads the tag ref from the workflow identity, and a SHA breaks that. This is the one
deliberate exception to "pin everything to a SHA". Dependabot still proposes bumps.
