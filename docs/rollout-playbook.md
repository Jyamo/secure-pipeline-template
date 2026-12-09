# Rollout playbook: adopting this across about 500 repositories

This describes how I'd roll the pipeline out; it is a plan, not something this repo has done.
Numbers marked "starting point" are proposals to tune against your own data, not measurements.

## Principles

- **Earn trust before blocking.** A gate people don't believe gets bypassed ([ADR 0001](adr/0001-block-only-high-confidence-fixable-findings.md)).
- **Central policy, local code.** Teams don't own the rules; they own fixing findings.
- **Every exception expires.**
- **Measure the gate itself,** not only the findings.

## Tiering

Sort repositories by risk first: **tier 1** (internet-facing, handles customer data, or deploys
to production), **tier 2** (internal services), **tier 3** (libraries, prototypes, docs). A rough
inventory is enough; ownership must be known for each.

## Phases

| Phase | What happens | Exit criteria (starting points) |
|---|---|---|
| **0. Pilot** | 5 to 10 volunteer repositories, report-only. Fix false positives and rule noise with the teams | Teams can say what each finding means; scanner jobs are stable (no crashes or timeouts on most runs); the assert job is green |
| **1. Report-only, wide** | Reusable workflow added to all tiers through a pull request opened by the platform team. Findings reported, nothing blocks | Coverage target met for tier 1; a baseline exists (findings per repo); the top noisy rules are tuned or removed; every repo has an owner |
| **2. Block, tier 1** | The narrow gate (high-confidence, fixable) becomes a required check on tier-1 repositories. Fix hints in the PR | Block rate is stable and low enough that teams aren't bypassing; median time to fix is steady; no unexplained exception growth; no gate outage left unreviewed |
| **3. Block org-wide** | Tier 2 and 3 follow, after the tier-1 results hold. Then widen the blocking list gradually, one rule at a time, with notice | Same as phase 2, per tier. Widening a rule needs its own baseline and notice period |
| **4. Supply chain** | Image scan by digest, SBOM, then signing and admission policy for production clusters first, in audit mode before enforce | Verified end to end on one service (including a correctly signed image being admitted); identities confirmed; rollback tested |

Don't move a repository to the next phase on a date; move it when the exit criteria are met.

## Who owns the policy

The gate policy ([`gate-policy.json`](../gate-policy.json)) and [`gate.py`](../scripts/gate.py)
are owned by the security team, in one central repository with `CODEOWNERS` and required review.

- Repositories call the reusable workflow from the central repository **pinned to a version**
  (a tag or SHA), and the workflow **loads the policy from that protected location, not from the
  pull request**. This closes the gap in this template, where a PR runs its own copy of the policy
  ([threat model](threat-model.md), top residual risk). It is documented here, not built.
- Make the workflow **required** through organisation-level rules (required workflows or
  rulesets, depending on your GitHub plan), so a team can't remove it from their repository.
- Policy changes go through the central repository: a pull request, review by the owners, the
  assert job, then a new version. Announce widening changes before they take effect.
- Teams may **tighten** locally (add a blocking rule for their repository); they may not loosen.

## Exceptions process

A blocking finding that can't be fixed now needs an exception, recorded as data in the central
repository (not a comment, not a disabled check):

| Field | Rule |
|---|---|
| Repository and finding (rule or CVE ID, and location) | Exact, not a pattern |
| Owner | A named team or person who is accountable |
| Reason | Why it can't be fixed now, and what reduces the risk meanwhile |
| Expiry date | Required. A maximum lifetime per severity (starting point: short for critical, longer for lower) |
| Review | The security team approves; the owner re-confirms before expiry |

The gate reads the exceptions file and treats an expired entry as no exception. An expired
exception blocks again, which is intended. A dashboard lists open exceptions by age, and an
exception that is renewed repeatedly is escalated, because it means the fix isn't being done.
This isn't built in this repository.

## Developer-experience guardrails

- **Block only what is fixable and high-confidence,** and print the fix next to the finding.
- **Fast feedback:** scanners run in parallel; cache vulnerability databases; keep the pull-request
  run short. If the gate becomes a wait, people route around it.
- **A clear path when blocked:** a "why was I blocked" page per rule, a support channel with a
  response target, and a quick exception route that still has an owner and an expiry.
- **No surprise blocks:** announce new blocking rules ahead of time, run them report-only first,
  and show their impact on existing repositories before enforcing.
- **Don't punish the messenger:** no leaderboards of repositories with findings; report trends and
  time to fix instead.
- **Break-glass for emergencies:** a documented, logged override for production incidents, with
  after-the-fact review.
- **Gate health is visible:** a crashed scanner fails closed with a clear message, not a mystery.

## Metrics

| Metric | What it tells you |
|---|---|
| **Coverage** | Share of repositories (by tier) running the pipeline. Unscanned repos are the biggest blind spot |
| **Block rate** | Blocked PRs as a share of all PRs, and top blocking rules. Rising rates mean noisy rules or a real problem; near zero may mean the gate is too weak |
| **Time to fix** | Median time from a blocking finding to a merged fix. Long times mean unclear fixes or low priority |
| **Exception count and age** | Open exceptions, oldest age, expired and renewed counts. Growth means the gate is being worked around |
| **Gate health** | Assert-job pass rate, scanner crashes and fail-closed events, policy changes |
| **Reported-not-blocking backlog** | High-severity findings that are reported but don't block, with age. The cost of the narrow gate (ADR 0001) |
