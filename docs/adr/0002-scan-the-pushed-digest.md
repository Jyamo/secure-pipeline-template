# 0002. Scan the pushed digest, not a rebuild

**Status:** Accepted

## Context

CI scans the demo app's Dockerfile on every pull request (`scan-fixed`). The image that is
published is a **separate build** made later, on `main`. The Dockerfile runs `apt-get upgrade`, so
two builds of the same commit can contain different packages depending on what Debian shipped that
day. If we scanned the first build and signed the second, "what was scanned" and "what shipped"
would be different artifacts, and a signature would vouch for something nobody looked at.

## Decision

[`build-image.yml`](../../.github/workflows/build-image.yml) builds and pushes the image, then
scans **the pushed image by digest** (`image@sha256:...`) with the same Trivy version, DB mirror
and `gate-policy.json`, and fails the job if anything blocks. Only then does it generate the SBOM
and, if enabled, sign that same digest:

    build -> push -> scan that digest -> gate -> SBOM -> (if enabled) sign that digest

The earlier `scan-fixed` job stays as a fast pull-request check, but it is not the scan that
counts for the shipped artifact.

## Alternatives considered

- **Scan before push (scan the local build, then push it).** Closer to "shift left" and keeps bad
  images out of the registry. Rejected: the thing we sign and that the cluster verifies is the
  *registry* digest, which exists only after the push. Scanning a local image ID leaves a small
  gap between what was scanned and what the registry holds. Scanning the registry copy by digest
  has no gap to argue about.
- **Reproducible builds only** (rebuild twice, same digest, scan once). The strongest answer to
  "is this what you built?". Rejected for now: it needs every input pinned (base image digest, a
  dated Debian snapshot instead of `apt-get upgrade`) plus a rebuild-and-compare step. Worthwhile
  for a real product, too heavy for a small reference repo. It would also give up fresh security
  patches from the distribution unless someone bumps the snapshot.

## Consequences

- The digest that is signed is the digest that passed the gate. There is one image to reason
  about.
- **Accepted downside: a failing image is already in the registry.** It is public, but unsigned
  and without an SBOM. An unsigned image fails admission, but anyone can pull it. A registry cleanup policy
  for untagged or failed images is not built here.
- **Accepted downside: the image is scanned twice** (pull request and publish), so CI spends more
  minutes, and the two scans can disagree because the base image moved. That disagreement is the
  point, but it is a source of "it passed on the PR" friction.
- Two copies of the Trivy pin exist (the scan workflow and the build workflow).
  [`tests/test_pins.py`](../../tests/test_pins.py) fails if they drift apart.
