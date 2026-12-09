# 0001. Block only high-confidence, fixable findings

**Status:** Accepted

## Context

Four scanners run on every pull request: Semgrep (code), Checkov (infrastructure as code), Trivy
(dependencies and the image) and Gitleaks (secrets). Together they report a lot. A gate that
blocks on everything gets bypassed, ignored or switched off, and then it protects nothing. A gate
that blocks on nothing is theatre. The question is where to draw the line.

## Decision

Scanners only **report**. A separate step, [`scripts/gate.py`](../../scripts/gate.py), decides
what blocks, using [`gate-policy.json`](../../gate-policy.json):

- **Semgrep:** severity `ERROR` and confidence `HIGH`.
- **Checkov:** a short named list of checks (open SSH/RDP/HTTP, public bucket settings, container
  as root), each with a one-line fix hint.
- **Trivy:** severity `HIGH` or `CRITICAL` **and** a fixed version exists.
- **Gitleaks:** any secret.

Everything else is still reported. The fix is printed next to the finding, in the pull request.

## Alternatives considered

- **Block on severity alone.** Simple to explain, and it is what most scanners do by default.
  Rejected: a `HIGH` CVE with no fixed version cannot be fixed by the developer, so the PR is
  stuck for a reason they can't act on. Medium-confidence code findings are where false positives
  live. Both teach people to distrust the gate.
- **Report-only.** No friction. Rejected: findings land in a dashboard nobody reads, and nothing
  stops a known-bad change from merging. Useful as an adoption phase, not as an end state (see the
  [rollout playbook](../rollout-playbook.md)).

## Consequences

- Developers see a block only when there is something they should and can fix now, so the gate
  can stay switched on.
- Policy is data in one file, reviewed like code, and unit-tested
  ([`tests/test_gate.py`](../../tests/test_gate.py)).
- **Accepted downside: real problems don't block.** An unfixed `HIGH` CVE, a medium-confidence
  injection pattern, or a Checkov issue that isn't on the list gets reported but merges. The
  allow-list for Checkov in particular is narrow. Someone has to read the reports and widen the
  list as trust grows; otherwise the gate is quietly weaker than it looks.
- **Accepted downside: a block can appear without a code change.** "A fix now exists" can become
  true overnight, so a PR that was green yesterday can be red today. That is correct behaviour,
  but it can surprise.
- Blocking is a policy choice, so a PR that edits the policy is itself a risk. See the threat
  model, row "A PR weakening the gate policy".
