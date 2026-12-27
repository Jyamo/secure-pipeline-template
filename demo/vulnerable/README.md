# demo/vulnerable: deliberately insecure, do not deploy

A tiny Flask app that exists so each scanner has something real to catch. Every weakness is
marked with a `FINDING` comment. `expected-findings.json` lists them, and CI fails if any
scanner stops catching its finding.

| Scanner | Finding | Where | Fix |
|---|---|---|---|
| Semgrep | SQL injection (`demo.sqli-string-formatting`) | `app.py` | parameterized query |
| Checkov | SSH open to the internet (`CKV_AWS_24`) | `infra/main.tf` | restrict the CIDR |
| Checkov | container runs as root (`CKV_DOCKER_3`) | `Dockerfile` | add a `USER` |
| Trivy | `requests` 2.19.1, CVE-2018-18074 (HIGH, fix in 2.20.0) | `requirements.txt`, built image | upgrade |
| Gitleaks | hardcoded payment key (`stripe-access-token`) | `config.py` | secret store, rotate |

**Example secrets only.** The key in `config.py` is the published example from Stripe's
documentation. It was never a real credential.

**When the repo goes public,** GitHub secret scanning will probably flag this Stripe example
key. That is expected: close the alert as **"Used in tests"**. Don't rotate anything; there is
nothing to rotate.

Gitleaks ignores AWS's documented example key (`AKIAIOSFODNN7EXAMPLE`) by design, so a
detectable documented example from another provider is used instead.

Other places keep this folder out of the way: the repo scan excludes it, and Dependabot
is told to ignore it, so it doesn't open pull requests that fix the old packages.
