# Gate policy: what blocks a merge, and why

A gate that blocks on every finding gets bypassed, or ignored. So this pipeline separates
**reporting** (everything is recorded) from **blocking** (only what a developer should stop for).

A finding blocks only if it is **high-confidence** and **fixable now**. The rules live in
[`gate-policy.json`](../gate-policy.json) and are applied by [`scripts/gate.py`](../scripts/gate.py).

| Scanner | Blocks when | Why this line | Everything else |
|---|---|---|---|
| Semgrep | severity `ERROR` **and** confidence `HIGH` | Medium-confidence code findings are where false positives live | reported |
| Checkov | the check ID is on a short named list (open SSH/RDP/HTTP, public S3 bucket settings, container as root) | Each is unambiguous and a one-line fix. The hint is printed with the finding | reported |
| Trivy | severity `HIGH`/`CRITICAL` **and** a fixed version exists | If nothing can be upgraded to, blocking helps no one. It is still listed | reported |
| Gitleaks | any secret found | A leaked secret is always worth stopping, and the fix is always the same (rotate) | n/a |

## The fix is in the pull request

Blocking findings print as annotations on the changed line, with the fix next to the finding
(for example `upgrade to 2.20.0`), so a developer fixes it in the same PR.

## Fail closed

If a scanner doesn't produce output, `gate.py` exits with an error instead of passing. A
scanner that crashed must never look like a clean repo.

## A crashed scanner must not look like a pass

GitHub treats a **skipped** job as passing for a required check. If a scanner job fails, the job
that `needs` it is skipped, so a plain `gate` job would turn *green* after a crash. To prevent
that, the `gate` job in `security-scan.yml`:

1. runs even when a dependency failed (`if: ${{ !cancelled() }}`), and
2. starts with a step that fails unless every scanner job's result is exactly `success`.

`gate.py` also fails closed on missing output files, as a second layer. Don't remove either.

## The gate tests its own fail-closed logic

The paragraph above is a claim, so it has a test. [`gate-selftest.yml`](../.github/workflows/gate-selftest.yml)
calls the **real** `security-scan.yml` with `simulate-failure: semgrep`, which makes the semgrep job exit 1
before scanning. A correct gate then fails. A checker job
([`scripts/check_gate_selftest.py`](../scripts/check_gate_selftest.py)) reads that run's jobs and passes only
if the `gate` job **failed in the step "Fail unless every scanner job succeeded"**. If someone removes that
step, or the `if: ${{ !cancelled() }}` that lets the gate run after a crash, the gate is skipped or green
and the checker goes red.

Why the checker looks at the gate job and not just the call's result: the call fails whenever *any* job in it
fails, so a crashed scanner turns it red even when the gate was silently skipped, which is exactly the bug.

**You will see a red job. That is expected.** A job that calls a reusable workflow can't use
`continue-on-error`, so the self-test has two jobs:

| Job | Normally | Meaning |
|---|---|---|
| `expected-failure: scanner crash` | **red** | The simulated crash. Red is the correct outcome |
| `assert: gate failed closed` | **green** | The gate reacted correctly. If this one is red, the gate can fail open |

Only the second one carries information. Because of the red job, the whole `gate-selftest` run always
shows as failed. To keep that off normal work it runs only on pull requests that touch
`security-scan.yml`, `gate.py`, the checker or the workflow itself, plus weekly and on demand. **Do not make
either job a required check**: the first can never be green, and the workflow doesn't run on most PRs.

`simulate-failure` is empty by default and changes nothing. Only `gate-selftest.yml` sets it, and
[`tests/test_gate_selftest.py`](../tests/test_gate_selftest.py) fails if any other workflow does, or if a
scanner job runs scanning steps before the simulate step.

## A PR runs its own copy of the policy

The gate reads `gate-policy.json` and `scripts/gate.py` from the code under review. A malicious
or careless PR could weaken either in the same change that it relies on. Today the mitigation is
review: those files are in `CODEOWNERS`, and GitHub requires the owner's review once a second
maintainer exists. **Production fix (not built here):** check out the policy and script from the
base branch (`github.base_ref`) and run the PR's code only as scan input, so a PR can't grade
its own homework.

## The pipeline tests itself

The `scanners-catch-known-findings` job runs the scanners on `demo/vulnerable/` and fails if
any finding listed in `expected-findings.json` is missing *or* wouldn't block. So `main` stays
green because the repo is clean, and a silently broken scanner turns CI red.

## Trade-offs

- A short allow-list for Checkov means unlisted problems don't block. Widen it as the team's
  trust in the gate grows.
- Gitleaks scans the working tree on every run, plus the commits a pull request adds
  (`origin/<base>..HEAD`), so a secret added and deleted inside one PR is still caught. It does
  not rescan the whole repository history on each run.
- The secret scan has no exceptions apart from the workflow's `exclude` input. A `.gitleaksignore`
  file fails the scan and `gitleaks:allow` comments are ignored, because a PR could use either to
  hide its own secret. The cost: a false positive has to be fixed in the code, not waved through.
  The scan also fails if Gitleaks logs an error or the commit range is empty or unknown
  ([`tests/test_scan_secrets.py`](../tests/test_scan_secrets.py)).
- Gitleaks reports are redacted before they are uploaded: they give the rule, file, line and commit,
  never the secret. The gate and the assert job match on the rule, so they don't need it.
- The gate trusts scanner JSON formats. Scanner upgrades go through Dependabot PRs, where this
  pipeline's own tests run.
