"""The Trivy version and checksum appear in two workflows. They must not drift apart."""
import os
import re
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..", ".github", "workflows")


def trivy_pin(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        text = fh.read()
    block = text[text.index("Install Trivy"):]
    version = re.search(r'VERSION: "([^"]+)"', block).group(1)
    sha = re.search(r"SHA256: ([0-9a-f]{64})", block).group(1)
    return version, sha


class Pins(unittest.TestCase):
    def test_trivy_pin_is_identical_in_both_workflows(self):
        self.assertEqual(trivy_pin("security-scan.yml"), trivy_pin("build-image.yml"))


if __name__ == "__main__":
    unittest.main()
