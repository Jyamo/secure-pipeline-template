# 0004. Keyless signing via GitHub OIDC

**Status:** Accepted. Built, and **off unless the repository variable `ENABLE_SIGNING` is `true`**.

## Context

Images need a signature that a cluster can verify. The signing method decides what has to be
protected, who can sign, and what is made public.

## Decision

Sign with Cosign **keyless**. The `sign` job asks GitHub for a short-lived OIDC token (`id-token:
write`, granted to that job only), Sigstore's Fulcio exchanges it for a short-lived certificate
that names the workflow, and Cosign signs with a throwaway key. The signature and certificate are
recorded in **Rekor**, a public transparency log. Verifiers check the certificate identity (which
workflow, which branch), not a key. See [signing.md](../signing.md).

## Alternatives considered

- **A long-lived Cosign key in a repository secret.** Works anywhere, no public log. Rejected:
  the key is exposed to any step or workflow change that can read the secret, so a poisoned PR
  or a compromised action can steal it, and it stays valid until someone notices and rotates it.
  A signature then proves "someone had the key", not "this workflow built it".
- **A KMS-backed key** (cloud key manager; the key never leaves the service). A good option, and
  the one I'd consider for private or internal repositories: the key can't be exported, use is
  logged by the cloud provider, and nothing is published. Rejected here: it needs a cloud account
  and an IAM trust to GitHub (which is OIDC again), it costs money, and it adds setup that
  visitors to a public reference repo can't reproduce. The identity binding to a workflow is also
  weaker: the key says "something with access signed", not which workflow.

## Consequences

- No signing key exists to steal or rotate, and the signature is bound to a specific workflow
  run.
- **Accepted downside: public Rekor.** Every signature publishes the repository name and the
  workflow path, permanently. It can't be deleted afterwards. That is why signing is a
  **deliberate switch**. It reveals nothing new about this public repository, but it would about a private
  copy of it. The SLSA generator refuses private repositories by default
  ([steps in signing.md](../signing.md)).
- **Accepted downside: dependency on public Sigstore services** (Fulcio, Rekor, the trust root).
  An outage blocks signing and online verification. Enterprises that can't accept this run their
  own Sigstore instance or use a KMS key.
- Verification depends on workflow identity strings that are unconfirmed until the first signed
  run.
- Until the first signed run, admission is only demonstrated with a stand-in image, not with one that this
  repository signed.
