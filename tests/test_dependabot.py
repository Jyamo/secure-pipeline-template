"""Dependabot must leave demo/vulnerable alone: its old packages are what the scanners have to find."""
import os
import re
import unittest

CONFIG = os.path.join(os.path.dirname(__file__), "..", ".github", "dependabot.yml")


def ignores_vulnerable_demo(text):
    """True if one pip entry covers demo/vulnerable and ignores every version of every package.

    Plain text matching, because the tests use only the standard library.
    """
    lines = [line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
    entries = re.split(r"(?m)^  - (?=package-ecosystem:)", "\n".join(lines))[1:]
    mine = [entry for entry in entries if re.search(r"(?m)^    directory: /demo/vulnerable$", entry)]
    if len(mine) != 1:
        return False
    entry = mine[0]
    # `versions` is what makes the rule count for security updates; a name alone doesn't.
    rule = '\n    ignore:\n      - dependency-name: "*"\n        versions: [">= 0"]'
    return (
        entry.startswith("package-ecosystem: pip\n")
        and (entry.rstrip() + "\n").count(rule + "\n") == 1
        and "target-branch:" not in entry  # with it, security updates don't use the entry
    )


class Dependabot(unittest.TestCase):
    def setUp(self):
        with open(CONFIG, encoding="utf-8") as fh:
            self.text = fh.read()

    def test_vulnerable_demo_is_ignored(self):
        self.assertTrue(ignores_vulnerable_demo(self.text))

    def test_a_weakened_ignore_is_caught(self):
        rule = '    ignore:\n      - dependency-name: "*"\n        versions: [">= 0"]\n'
        edits = {
            "ignore removed": (rule, ""),
            "ignore commented out": (rule, "".join("#" + line + "\n" for line in rule.splitlines())),
            "no versions": ('        versions: [">= 0"]\n', ""),
            "only some versions": ('versions: [">= 0"]', 'versions: [">= 3"]'),
            "only one package": ('dependency-name: "*"', "dependency-name: requests"),
            "other folder": ("directory: /demo/vulnerable", "directory: /demo/other"),
            "version updates only": (rule, "    target-branch: main\n" + rule),
        }
        for name, (old, new) in edits.items():
            with self.subTest(name):
                self.assertEqual(self.text.count(old), 1)
                self.assertFalse(ignores_vulnerable_demo(self.text.replace(old, new)))


if __name__ == "__main__":
    unittest.main()
