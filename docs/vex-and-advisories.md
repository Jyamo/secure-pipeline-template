# VEX and a sample advisory: what they're for

A scanner lists everything *present*. Customers need to know what *matters*. Two documents carry that
answer, and they sit beside the SBOM:

| Document | Question it answers | Audience | Here |
|---|---|---|---|
| **SBOM** (CycloneDX) | What is in this image? | Everyone | Generated on every publish by Syft |
| **VEX** (OpenVEX) | Of the known vulnerabilities in it, which actually affect *this* product, and why not the rest? | Customers' scanners and triage | [`supply-chain/vex.openvex.json`](../supply-chain/vex.openvex.json) |
| **Advisory** (CSAF 2.0) | We found a problem in our product, here is who is affected and what to do | Customers and their security teams | [`docs/examples/csaf-advisory.json`](examples/csaf-advisory.json) |

## The VEX sample

It describes the **published** `demo-fixed` image by its digest (`sha256:1c930f6b…`) and makes one
firm claim and two honest "not yet":

- `fixed`: `CVE-2018-18074` in `requests`. The vulnerable demo pinned 2.19.1, this image pins 2.34.2.
  This is the only statement that follows from something provable (the pinned dependency).
- `under_investigation`: `CVE-2026-76642` and `CVE-2026-54369`, two HIGH findings Trivy reports
  against this digest in Debian packages (confirmed in the build log of the scan). No exploitability
  claim is made, because nobody has analysed them. A `not_affected` statement needs a real analysis
  of whether the code is reachable; I didn't do one, so the file doesn't assert it.

## Scope: one digest, one release

The file covers **only the named digest**. Every push to `main` rebuilds the image (and the
`apt-get upgrade` layer means two builds of the same commit can differ), so the next publish has a
different digest and this document no longer describes it. It is a worked example of the format.
In production you would **regenerate VEX per release** from triage records, and sign it.

## Why it isn't fed to the image gate

Trivy can read a VEX file (`--vex`) and drop findings marked `not_affected` or `fixed`. I left that
out on purpose:

- A document bound to one digest never matches the next build, so it would suppress nothing.
- A VEX file in the repo is edited in the same PR it would excuse. That lets a change silence a
  finding it introduces, which is the "a PR grades its own homework" weakness already described in
  [gate-policy.md](gate-policy.md).

If you add it later, load VEX from the base branch or a separate signed source, not from the PR.

## The CSAF sample

A fictional vendor advisory about the deliberately vulnerable demo image, with a fixed version. It
shows the parts a product-security team produces: a tracking ID and revision history, a product
tree, affected and fixed product status, a remediation, and references. Both the VEX and the
advisory validate against the official OpenVEX 0.2.0 and CSAF 2.0 JSON schemas; `tests/` also checks
that every product ID the advisory mentions exists in its product tree.

## In production

Publish VEX alongside every release and sign it (Cosign attestation with the VEX predicate), so
consumers can fetch and verify it with the image. Generate statements from your triage records
instead of writing JSON by hand, and keep CSAF advisories in a feed customers can subscribe to.
