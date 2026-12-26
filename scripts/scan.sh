#!/usr/bin/env bash
# Run ONE scanner and write its raw results. Used by the workflow and by you locally, so
# what you test on your laptop is exactly what CI runs. Scanners report only; gate.py decides.
#
# usage: SCAN_PATH=. RESULTS=results EXCLUDE="demo/vulnerable" SEMGREP_CONFIG=semgrep-rules \
#        DOCKERFILE="" scripts/scan.sh <semgrep|checkov|trivy|trivy-image|gitleaks>
set -euo pipefail

TOOL="${1:?usage: scan.sh <semgrep|checkov|trivy|trivy-image|gitleaks>}"
SCAN_PATH="${SCAN_PATH:-.}"
RESULTS="$(mkdir -p "${RESULTS:-results}" && cd "${RESULTS:-results}" && pwd)"
EXCLUDE="${EXCLUDE:-}"        # space-separated directory prefixes, relative to SCAN_PATH
SEMGREP_CONFIG="${SEMGREP_CONFIG:-}"
DOCKERFILE="${DOCKERFILE:-}"  # optional: also build and scan this image with Trivy
IMAGE_REF="${IMAGE_REF:-}"    # for trivy-image: a pushed image, name@sha256:digest
HISTORY_RANGE="${HISTORY_RANGE:-}"  # optional git range for Gitleaks, e.g. origin/main..HEAD

# Resolve repo-relative inputs to absolute paths before we move into SCAN_PATH.
# SEMGREP_CONFIG may list several space-separated rule sources (local directories or registry packs).
sg_args=()
for c in $SEMGREP_CONFIG; do
  if [ -e "$c" ]; then c="$(realpath "$c")"; fi
  sg_args+=(--config "$c")
done
[ -n "$DOCKERFILE" ] && DOCKERFILE="$(realpath "$DOCKERFILE")"

cd "$SCAN_PATH"

case "$TOOL" in
  semgrep)
    args=(); for d in $EXCLUDE; do args+=(--exclude "$d"); done
    # Not --error: a finding must not fail this step. The gate job decides.
    semgrep scan "${sg_args[@]}" --metrics=off --disable-version-check \
      --json-output "$RESULTS/semgrep.json" --sarif-output "$RESULTS/semgrep.sarif" \
      "${args[@]}" .
    ;;
  checkov)
    args=(); for d in $EXCLUDE; do args+=(--skip-path "$d"); done
    # --soft-fail: exit 0 even with findings. Checkov names its files results_<format>.<ext>.
    checkov -d . --quiet --compact --soft-fail -o json -o sarif \
      --output-file-path "$RESULTS/checkov-raw" "${args[@]}" || true
    mv "$RESULTS/checkov-raw/results_json.json" "$RESULTS/checkov.json"
    mv "$RESULTS/checkov-raw/results_sarif.sarif" "$RESULTS/checkov.sarif"
    ;;
  trivy)
    # Dependencies only (--scanners vuln): secrets are Gitleaks' job, misconfig is Checkov's.
    args=(); for d in $EXCLUDE; do args+=(--skip-dirs "$d"); done
    trivy fs --scanners vuln --format json --output "$RESULTS/trivy-fs.json" "${args[@]}" .
    trivy convert --format sarif --output "$RESULTS/trivy.sarif" "$RESULTS/trivy-fs.json"
    if [ -n "$DOCKERFILE" ]; then
      docker build -q -f "$DOCKERFILE" -t scan-target:local "$(dirname "$DOCKERFILE")"
      trivy image --scanners vuln --format json --output "$RESULTS/trivy-image.json" scan-target:local
    fi
    ;;
  trivy-image)
    # Scan the exact image that was pushed, by digest. Used by build-image.yml before SBOM/signing.
    trivy image --scanners vuln --format json --output "$RESULTS/trivy-image.json" "${IMAGE_REF:?set IMAGE_REF}"
    ;;
  gitleaks)
    # Excluded paths become an allowlist in a throwaway config that extends the default rules.
    conf="$(mktemp)"
    echo -e '[extend]\nuseDefault = true' > "$conf"
    if [ -n "$EXCLUDE" ]; then
      { echo '[[allowlists]]'; echo 'paths = ['
        for d in $EXCLUDE; do echo "  '''^${d%/}/'''," ; done; echo ']'; } >> "$conf"
    fi
    # Gitleaks says "no leaks" and exits 0 in several cases where it did not really look. The
    # guards below close them; tests/test_scan_secrets.py covers each one.
    if [ -e .gitleaksignore ]; then # always honoured, with no option to turn it off
      echo "refusing to scan: .gitleaksignore can hide findings" >&2
      exit 1
    fi
    log="$(mktemp)"
    # An inline "gitleaks:allow" comment must not hide a finding either. --redact keeps the secret
    # itself out of the log and the reports, which are uploaded; gate.py needs only rule and file.
    run_gitleaks() {
      gitleaks "$@" --config "$conf" --ignore-gitleaks-allow --redact --no-banner --no-color --exit-code 0 2>&1 |
        tee "$log"
      # When the git command it runs fails, Gitleaks only logs the error.
      if grep -qE '\b(ERR|FTL)\b' "$log"; then
        echo "refusing to pass: Gitleaks logged an error" >&2
        exit 1
      fi
    }
    for fmt in json sarif; do
      run_gitleaks dir . --report-format "$fmt" --report-path "$RESULTS/gitleaks.$fmt"
    done
    # The working-tree scan can't see a secret that was added and deleted in the same PR.
    # Scanning the commits in the range does.
    if [ -n "$HISTORY_RANGE" ]; then
      count="$(git rev-list --count "$HISTORY_RANGE" --)" # fails if either end is unknown
      if [ "$count" -eq 0 ]; then
        echo "refusing to pass: no commits in $HISTORY_RANGE" >&2
        exit 1
      fi
      # -m: also show what a merge commit changed. --text: a .gitattributes file can't hide a diff.
      run_gitleaks git . --log-opts "-m --text $HISTORY_RANGE" \
        --report-format json --report-path "$RESULTS/gitleaks-history.json"
    fi
    ;;
  *) echo "unknown tool: $TOOL" >&2; exit 64 ;;
esac
echo "$TOOL: done"
