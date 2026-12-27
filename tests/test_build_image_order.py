"""Structure test: build-image.yml must scan the pushed image BY DIGEST, and gate on it, before
anything is given an SBOM or a signature.

Why a text test: nothing else in CI fails if someone deletes or reorders the digest scan. The assert
job proves Trivy can scan an image; this proves the publish workflow actually does it, on the image
it pushed, and that a failing gate stops the job before Syft or Cosign run.

Stdlib only (the unit-test job installs no packages), so the workflow is split into steps by text.
"""
import os
import re
import unittest

PATH = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows", "build-image.yml")

PUSHED_REF = "${{ steps.push.outputs.image }}@${{ steps.push.outputs.digest }}"


def load():
    with open(PATH, encoding="utf-8") as fh:
        text = fh.read()
    jobs = re.split(r"(?m)^  (\w+):\n", text)  # [header, name, body, name, body, ...]
    return {jobs[i]: jobs[i + 1] for i in range(1, len(jobs) - 1, 2)}


def steps(job_body):
    """Split a job body into step blocks (each starts at '      - ')."""
    parts = re.split(r"(?m)^      - ", job_body)
    return ["- " + p for p in parts[1:]]


def find(step_list, pattern):
    hits = [i for i, s in enumerate(step_list) if re.search(pattern, s)]
    return hits


class DigestScanComesBeforeSbomAndSigning(unittest.TestCase):
    def setUp(self):
        self.jobs = load()
        self.build = steps(self.jobs["build"])

    def one(self, pattern, what):
        hits = find(self.build, pattern)
        self.assertEqual(len(hits), 1, f"expected exactly one {what} step in job 'build', found {len(hits)}")
        return hits[0]

    def test_scan_step_scans_the_pushed_image_by_digest(self):
        i = self.one(r"scripts/scan\.sh trivy-image", "digest scan")
        step = self.build[i]
        self.assertIn(f"IMAGE_REF: {PUSHED_REF}", step, "scan must target <image>@<digest> from the push step")
        self.assertNotRegex(step, r"continue-on-error|\|\|\s*true", "the scan must not be allowed to fail quietly")
        self.assertNotRegex(step, r"(?m)^\s+if:", "the scan must not be conditional")

    def test_gate_runs_on_the_scan_output_and_cannot_be_bypassed(self):
        i = self.one(r"scripts/gate\.py", "gate")
        step = self.build[i]
        self.assertIn("--results image-scan", step)
        self.assertIn("--image-only", step)
        self.assertNotRegex(step, r"continue-on-error|\|\|\s*true", "the gate must not be allowed to fail quietly")
        self.assertNotRegex(step, r"(?m)^\s+if:", "the gate must not be conditional")

    def test_order_push_then_scan_then_gate_then_sbom(self):
        push = self.one(r"docker push", "push")
        scan = self.one(r"scripts/scan\.sh trivy-image", "digest scan")
        gate = self.one(r"scripts/gate\.py", "gate")
        sbom = self.one(r"syft \"\$\{IMAGE\}@\$\{DIGEST\}\"", "SBOM")
        self.assertLess(push, scan, "scan the image only after it is pushed (the digest exists)")
        self.assertLess(scan, gate)
        self.assertLess(gate, sbom, "the SBOM must come after the gate has passed")

    def test_nothing_signs_in_the_build_job(self):
        self.assertEqual(find(self.build, r"cosign "), [], "signing belongs to the 'sign' job, after build")

    def test_sign_job_runs_only_after_build_and_signs_the_same_digest(self):
        sign = self.jobs["sign"]
        self.assertRegex(sign, r"(?m)^    needs: build\s*$", "the sign job must need the build job (and so its gate)")
        self.assertRegex(sign, r"cosign sign --yes --new-bundle-format=false --use-signing-config=false \"\$REF\"\n")
        self.assertIn("REF: ${{ needs.build.outputs.image }}@${{ needs.build.outputs.digest }}", sign)

    def test_sbom_and_signature_use_the_digest_that_was_pushed(self):
        push = self.build[self.one(r"docker push", "push")]
        self.assertIn('echo "digest=${ref#*@}"', push)
        sbom = self.build[self.one(r"syft ", "SBOM")]
        self.assertIn("IMAGE: ${{ steps.push.outputs.image }}", sbom)
        self.assertIn("DIGEST: ${{ steps.push.outputs.digest }}", sbom)


if __name__ == "__main__":
    unittest.main()
