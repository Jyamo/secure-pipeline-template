"""Some tool versions, checksums and signing options each appear in two places. They must not drift apart."""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows")


def pin(tool, name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        text = fh.read()
    block = text[text.index(f"Install {tool}"):]
    version = re.search(r'VERSION: "?([^"\s]+)', block).group(1)
    sha = re.search(r"SHA256: ([0-9a-f]{64})", block).group(1)
    return version, sha


class Pins(unittest.TestCase):
    def test_trivy_pin_is_identical_in_both_workflows(self):
        self.assertEqual(pin("Trivy", "security-scan.yml"), pin("Trivy", "build-image.yml"))

    def test_gitleaks_pin_is_identical_in_both_workflows(self):
        self.assertEqual(pin("Gitleaks", "security-scan.yml"), pin("Gitleaks", "ci.yml"))

    def test_cosign_pin_is_identical_in_both_workflows(self):
        self.assertEqual(pin("Cosign", "build-image.yml"), pin("Cosign", "policy-test.yml"))

    def test_images_are_signed_in_the_format_that_admission_can_read(self):
        """The admission test only proves something about build-image.yml if both sign the same way."""
        options = "--yes --new-bundle-format=false --use-signing-config=false "
        for path in ("build-image.yml", os.path.join("..", "..", "policy", "test", "run.sh")):
            with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
                commands = re.findall(r"(?m)^ *cosign (sign|attest) (.*)$", fh.read())
            # run.sh also signs once in the default format, to show that it is rejected.
            used = [kind for kind, rest in commands if rest.startswith(options)]
            self.assertEqual(used, ["sign", "attest"], path)
            others = [rest for _, rest in commands if not rest.startswith(options)]
            self.assertEqual(len(others), 0 if path == "build-image.yml" else 1, path)

    def test_every_signed_image_goes_through_admission(self):
        with open(os.path.join(ROOT, "ci.yml"), encoding="utf-8") as fh:
            job = fh.read().split("\n  admission:\n")[1]
        self.assertIn("needs: [publish, provenance]", job)
        self.assertIn("if: ${{ vars.ENABLE_SIGNING == 'true' }}", job)
        self.assertIn("signed-image: ${{ needs.publish.outputs.image }}@${{ needs.publish.outputs.digest }}", job)


if __name__ == "__main__":
    unittest.main()
