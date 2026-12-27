#!/usr/bin/env bash
# Prove the admission policy on a throwaway local cluster.
#
#   needs: docker, kind, kubectl, cosign v3.1.6, curl, jq    run: policy/test/run.sh    (about 5 minutes)
#   to also test an image this repo signed: SIGNED_IMAGE=ghcr.io/...@sha256:<digest> policy/test/run.sh
#
# With the policy as shipped (two public test images are added to the images it covers):
#   1. an image signed by the WRONG identity is REJECTED (registry.k8s.io/pause is signed, but by
#      the Kubernetes release team, not by our workflow)
#   2. an image with NO signature at all is REJECTED (docker.io/library/busybox)
#   3. an image the policy does NOT cover is still admitted (the policy is selective)
#   4. the image in SIGNED_IMAGE is ADMITTED. Without SIGNED_IMAGE this is NOT RUN, and the script
#      says so. ci.yml runs it on every image it has just signed, once signing is on.
# With a stand-in, which works before signing is on:
#   5. a really signed image is ADMITTED, and 6. REJECTED if it is signed in Cosign v3's default format.
#   7. an image whose provenance has the WRONG SIGNER is REJECTED
#   8. an image whose provenance names ANOTHER REPOSITORY is REJECTED
#      The stand-in is Kyverno's own public image, copied to a local registry. Its provenance is real: it
#      comes from the same generator, at the same version, as ours. The signature and the SBOM
#      attestation are made here, with the Cosign version and options of build-image.yml, but with a
#      throwaway key, because only build-image.yml on main can get our real identity. So the policy
#      copy differs in three places: which images it covers, that key, and the source repository.
#      Case 7 uses an older Kyverno image. Its provenance is real too, and only the signer is wrong: an
#      older version of the generator. Case 8 is the image of case 5, with our source check as shipped.
# (ghcr.io/kyverno/test-verify-image:unsigned was tried first for case 2 and is not a good example:
# Kyverno rejected it with "x509: unsupported public key type", not "no signatures found". I infer it
# carries some signature material without a usable certificate, so it fails for a different reason.)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CLUSTER="${CLUSTER:-policy-test}"
SIGNED_IMAGE="${SIGNED_IMAGE:-}"
KYVERNO_VERSION="v1.20.0"
KYVERNO_SHA256="a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e"
REGISTRY_IMAGE="docker.io/library/registry:3@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586"
STAND_IN="ghcr.io/kyverno/kyverno@sha256:9de49c5416ea536f00a205527197ac048abdf32c5a75d633cd9afff8928f359d"
# Kyverno v1.13.6: same source repository, but signed by generator v2.0.0, not v2.1.0.
OLD_SIGNER="ghcr.io/kyverno/kyverno@sha256:7ad82e65a0bdabc6c7d7d3a652528b767b96a794fc88acb31f1536a0df95e2c1"
SHIPPED="$HERE/../kyverno-verify-images.yaml"
POLICY="require-signed-demo-image"
REGISTRY="$CLUSTER-registry"
TMP="$(mktemp -d)"

cleanup() {
  docker rm -f "$REGISTRY" >/dev/null 2>&1 || true
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

wait_ready() {
  local ready=""
  for _ in $(seq 1 60); do
    ready="$(kubectl get ivpol "$1" -o jsonpath='{.status.conditionStatus.ready}' 2>/dev/null || true)"
    [ "$ready" = "true" ] && return
    sleep 5
  done
  kubectl get ivpol "$1" -o yaml
  fail "policy $1 never became ready"
}

admit() { # name image
  kubectl run "$1" --image="$2" --restart=Never --command -- sleep 1 || fail "$1 was rejected"
}

reject() { # name image expected-text...
  local name="$1" image="$2" out text
  shift 2
  if out="$(kubectl run "$name" --image="$image" --restart=Never 2>&1)"; then
    fail "$name was admitted"
  fi
  echo "$out"
  # The denial must name the check and the real reason, not some unrelated error.
  for text in "$@"; do
    grep -qF "$text" <<<"$out" || fail "$name was rejected, but not with: $text"
  done
}

if [ -n "$SIGNED_IMAGE" ]; then
  [[ "$SIGNED_IMAGE" =~ ^ghcr\.io/jyamo/secure-pipeline-template/demo-fixed@sha256:[0-9a-f]{64}$ ]] \
    || fail "SIGNED_IMAGE must be a demo-fixed image with a digest, or the policy wouldn't cover it"
fi

echo "== create cluster"
kind create cluster --name "$CLUSTER" --wait 120s

echo "== install Kyverno $KYVERNO_VERSION (checksum-verified)"
curl -fsSL -o "$TMP/install.yaml" "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/install.yaml"
echo "${KYVERNO_SHA256}  $TMP/install.yaml" | sha256sum --check --strict -
kubectl apply --server-side -f "$TMP/install.yaml" >/dev/null
kubectl -n kyverno wait --for=condition=Available deployment --all --timeout=300s

echo "== copy the stand-in images to a local registry and sign them"
docker run -d --name "$REGISTRY" --network kind "$REGISTRY_IMAGE" >/dev/null
ADDRESS="$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' "$REGISTRY"):5000"
for _ in $(seq 1 30); do curl -fsS --noproxy '*' "http://$ADDRESS/v2/" >/dev/null 2>&1 && break; sleep 1; done
export COSIGN_PASSWORD=""
(cd "$TMP" && cosign generate-key-pair)
echo '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}' > "$TMP/sbom.cdx.json"
echo '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}' > "$TMP/offline.json"
for copy in stand-in/good stand-in/default-format other-source/good; do
  cosign copy "$STAND_IN" "$ADDRESS/$copy:test"
done
cosign copy "$OLD_SIGNER" "$ADDRESS/stand-in/old-signer:test"
GOOD="$ADDRESS/stand-in/good@${STAND_IN#*@}"
DEFAULT_FORMAT="$ADDRESS/stand-in/default-format@${STAND_IN#*@}"
WRONG_SIGNER="$ADDRESS/stand-in/old-signer@${OLD_SIGNER#*@}"
OTHER_SOURCE="$ADDRESS/other-source/good@${STAND_IN#*@}"
# Case 7 is only about the signer if the source is the one that the stand-in's policy asks for.
cosign download attestation "$WRONG_SIGNER" | jq -r '.payload | @base64d | fromjson | .predicate.invocation.configSource.uri' \
  | grep "^git+https://github.com/kyverno/kyverno@" || fail "the older image's provenance names another source"
# The same format options as build-image.yml (tests/test_pins.py checks). --key and --tlog-upload=false
# are only for the test: nothing here is written to the public log.
for image in "$GOOD" "$WRONG_SIGNER" "$OTHER_SOURCE"; do
  cosign sign --yes --new-bundle-format=false --use-signing-config=false \
    --key "$TMP/cosign.key" --tlog-upload=false "$image"
done
cosign attest --yes --new-bundle-format=false --use-signing-config=false \
  --type cyclonedx --predicate "$TMP/sbom.cdx.json" --key "$TMP/cosign.key" --tlog-upload=false "$GOOD"
cosign sign --yes --signing-config "$TMP/offline.json" --key "$TMP/cosign.key" "$DEFAULT_FORMAT"

echo "== apply the policy as shipped (covering two more public images), and two copies for the stand-ins"
kubectl create --dry-run=client -f "$SHIPPED" -o json > "$TMP/shipped.json"
jq '.spec.matchImageReferences += [{glob: "registry.k8s.io/pause*"}, {glob: "docker.io/library/busybox*"}]' \
  "$TMP/shipped.json" | kubectl apply -f -
copy_policy() { # name: covers $ADDRESS/<name>/* and trusts the throwaway key in place of our workflow
  jq --rawfile key "$TMP/cosign.pub" --arg name "$1" --arg glob "$ADDRESS/$1/*" '
    .metadata.name = $name
    | .spec.matchImageReferences = [{glob: $glob}]
    | .spec.attestors[0].cosign = {key: {data: $key}, ctlog: {insecureIgnoreTlog: true, insecureIgnoreSCT: true}}' \
    "$TMP/shipped.json"
}
copy_policy other-source > "$TMP/other-source.json" # checks for our repository, as shipped
copy_policy stand-in | jq '.spec.validations[2].expression |= sub("Jyamo/secure-pipeline-template@"; "kyverno/kyverno@")' \
  > "$TMP/stand-in.json"
[ "$(jq -r '.spec.attestors[0].name' "$TMP/shipped.json")" = build ] || fail "the first signer is no longer ours"
grep -q "github.com/kyverno/kyverno@" "$TMP/stand-in.json" || fail "source repository was not replaced"
kubectl apply -f "$TMP/stand-in.json" -f "$TMP/other-source.json"
wait_ready "$POLICY"
wait_ready stand-in
wait_ready other-source
sleep 10 # let the admission webhook configuration propagate

SIG_MSG="image is not signed by Jyamo/secure-pipeline-template build-image.yml on main"
PROVENANCE_MSG="image has no SLSA provenance signed by slsa-github-generator"

echo "== 1. a SIGNED image from the WRONG identity must be REJECTED"
reject wrong-identity registry.k8s.io/pause:3.10 "$SIG_MSG" "none of the expected identities matched"

echo "== 2. an image with NO signature must be REJECTED"
reject unsigned docker.io/library/busybox:1.36 "$SIG_MSG" "no signatures found"

echo "== 3. an image outside the policy must be ADMITTED"
admit other docker.io/library/alpine:3.20

echo "== 4. an image signed by this repository must be ADMITTED"
if [ -n "$SIGNED_IMAGE" ]; then
  admit signed "$SIGNED_IMAGE"
  OURS="an image signed by this repository was admitted"
else
  OURS="NOT RUN: admission of an image signed by this repository (no SIGNED_IMAGE)"
  echo "$OURS"
fi

echo "== 5. the stand-in, signed like build-image.yml does it, must be ADMITTED"
admit stand-in "$GOOD"

echo "== 6. the stand-in, signed in Cosign v3's default format, must be REJECTED"
# If this starts to be admitted, Kyverno can read both formats at once, and build-image.yml no longer
# needs its two format options.
reject default-format "$DEFAULT_FORMAT" "$PROVENANCE_MSG"

echo "== 7. provenance from the WRONG SIGNER must be REJECTED"
reject wrong-signer "$WRONG_SIGNER" "$PROVENANCE_MSG" "none of the expected identities matched"

echo "== 8. provenance that names ANOTHER REPOSITORY must be REJECTED"
reject other-source "$OTHER_SOURCE" "SLSA provenance does not describe a build of Jyamo/secure-pipeline-template"

echo "PASS: wrong or missing signatures and forged provenance rejected; uncovered image and signed stand-in admitted"
echo "$OURS"
