# Repository settings checklist

These are admin actions that code can't make for you. Apply them once; each says why.

| Setting | Where | Why |
|---|---|---|
| Require a pull request before merging; **0 required approvals** while solo | Settings → Branches → rule for `main` | No direct pushes; every change goes through a PR and CI. One required approval with a single maintainer would deadlock merges |
| Require status checks to pass: `unit-tests`, `scan-repo / gate`, `scanners-catch-known-findings / gate`, `scan-fixed / gate` (they appear after the first CI run) | same rule | A red pipeline can't merge |
| Require signed commits; require linear history | same rule | Provenance of each change; "Squash and merge" gets a GitHub-signed commit |
| Workflow permissions: **Read repository contents** | Settings → Actions → General | Default-deny tokens; each job asks for more explicitly |
| Disable "Allow GitHub Actions to create and approve pull requests" | same page | A workflow can't approve its own PR |
| Dependabot alerts + security updates; secret scanning + push protection | Settings → Code security | Free on public repos; on private repos some need GitHub Advanced Security |
| Dismiss Dependabot alerts for `demo/vulnerable` as **Risk is tolerable to this project**, with the comment "used in tests" | Security → Dependabot | The old packages there are on purpose. [`dependabot.yml`](../.github/dependabot.yml) stops the pull requests, not the alerts. Dependabot has no "used in tests" reason, unlike secret scanning |
| Private vulnerability reporting | Settings → Code security | Gives `SECURITY.md` a working channel |
| Vigilant mode | Profile → Settings → SSH and GPG keys | Marks unsigned commits as unverified |
| Topics, description, social preview image | Settings → General | Discoverability (set when going public) |

**When a second maintainer joins:** raise required approvals to 1, turn on "Require review from Code Owners" (the `CODEOWNERS` file is already in place) and tick "Do not allow bypassing the above settings". Doing this solo would block your own merges, so it waits until review is possible.

**Private repos:** branch protection rules and rulesets on a private repository need a paid plan (GitHub Pro or higher). On the free plan they are only available once the repo is public, so until then the rules above are not enforced. This repository is public, and its ruleset is on.

Local one-time setup: `pip install pre-commit && pre-commit install` (Gitleaks runs on each commit).

## Signing switch

Signing and provenance are off unless the variable `ENABLE_SIGNING` (Settings → Secrets and variables →
Actions → Variables) is `true`. See [signing.md](signing.md) before setting it: signatures are public and
can't be deleted.

## If the first publish is denied

A first push to GHCR can fail with `error from registry: denied` even with `packages: write` (the
layers upload, the manifest push is refused). It happens when the package isn't linked to the
repository, so the workflow token has no rights on it. The Dockerfile's
`org.opencontainers.image.source` label links it on a new package. If the package already exists
unlinked, fix it by hand:

Profile → Packages → `demo-fixed` → Package settings → **Manage Actions access** → add this
repository with the **Write** role. Then re-run the failed `publish` job.
