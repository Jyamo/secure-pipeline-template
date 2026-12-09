#!/usr/bin/env bash
# Prove the admission policy bites, on a throwaway local cluster.
#
#   needs: docker, kind, kubectl, curl      run: policy/test/run.sh      (about 3 minutes)
#
# What it shows (all against images the policy covers):
#   1. an image signed by the WRONG identity is REJECTED (registry.k8s.io/pause is signed, but by
#      the Kubernetes release team, not by our workflow)
#   2. an image with NO signature at all is REJECTED (docker.io/library/busybox, which has no
#      Cosign signature)
#   3. an image the policy does NOT cover is still admitted (the policy is selective)
# It can't show the "correctly signed image is admitted" case: signing is off while the repo is
# private. The policy is tested as shipped, except its image glob is replaced by the two public
# test images above, because our own package is private and unsigned.
# (ghcr.io/kyverno/test-verify-image:unsigned was tried first and is not a good example: Kyverno
# rejected it with "x509: unsupported public key type", not "no signatures found". I infer it
# carries some signature material without a usable certificate, so it fails for a different reason.)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CLUSTER="${CLUSTER:-policy-test}"
KYVERNO_VERSION="v1.20.0"
KYVERNO_SHA256="a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e"
POLICY="require-signed-demo-image"
TMP="$(mktemp -d)"

cleanup() { kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

echo "== create cluster"
kind create cluster --name "$CLUSTER" --wait 120s

echo "== install Kyverno $KYVERNO_VERSION (checksum-verified)"
curl -fsSL -o "$TMP/install.yaml" "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/install.yaml"
echo "${KYVERNO_SHA256}  $TMP/install.yaml" | sha256sum --check --strict -
kubectl apply --server-side -f "$TMP/install.yaml" >/dev/null
kubectl -n kyverno wait --for=condition=Available deployment --all --timeout=300s

echo "== apply the policy (glob pointed at two public test images)"
sed 's#^\( *\)- glob: ghcr.io/jyamo/secure-pipeline-template/demo-fixed\*#\1- glob: registry.k8s.io/pause*\n\1- glob: docker.io/library/busybox*#' \
  "$HERE/../kyverno-verify-images.yaml" > "$TMP/policy.yaml"
grep -q 'registry.k8s.io/pause' "$TMP/policy.yaml" || fail "glob substitution did not apply"
grep -q 'docker.io/library/busybox' "$TMP/policy.yaml" || fail "second glob did not apply"
kubectl apply -f "$TMP/policy.yaml"
for i in $(seq 1 60); do
  ready="$(kubectl get ivpol "$POLICY" -o jsonpath='{.status.conditionStatus.ready}' 2>/dev/null || true)"
  [ "$ready" = "true" ] && break
  sleep 5
done
[ "$ready" = "true" ] || { kubectl get ivpol "$POLICY" -o yaml; fail "policy never became ready"; }
sleep 10 # let the admission webhook configuration propagate

SIG_MSG="image is not signed by Jyamo/secure-pipeline-template build-image.yml on main"

echo "== 1. a SIGNED image from the WRONG identity must be REJECTED"
if out="$(kubectl run wrong-identity --image=registry.k8s.io/pause:3.10 --restart=Never 2>&1)"; then
  fail "image signed by another identity was admitted"
fi
echo "$out"
# The denial must come from OUR signature check, and name the real reason:
echo "$out" | grep -qF "$SIG_MSG" || fail "rejected, but not by the signature check"
echo "$out" | grep -qF "none of the expected identities matched" || fail "rejected, but not for a wrong identity"

echo "== 2. an image with NO signature must be REJECTED"
if out="$(kubectl run unsigned --image=docker.io/library/busybox:1.36 --restart=Never 2>&1)"; then
  fail "unsigned image was admitted"
fi
echo "$out"
echo "$out" | grep -qF "$SIG_MSG" || fail "rejected, but not by the signature check"
echo "$out" | grep -qF "no signatures found" || fail "rejected, but not because it has no signature"

echo "== 3. an image outside the policy must be ADMITTED"
kubectl run other --image=docker.io/library/alpine:3.20 --restart=Never --command -- sleep 1 >/dev/null \
  || fail "image outside the policy was rejected"

echo "PASS: wrong-identity and unsigned images rejected; uncovered image admitted"
