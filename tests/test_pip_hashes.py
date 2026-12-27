"""Every `pip install` outside demo/vulnerable must use --require-hashes.

With that option pip refuses a package, or a dependency of one, that has no hash in the requirements
file or doesn't match it. Without it, whatever the package index serves is installed and run.

Checked: all files in git except Markdown (docs aren't run by the pipeline) and comment lines.
"""
import os
import re
import subprocess
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SKIP = ("demo/vulnerable/", "tests/test_pip_hashes.py")


def installs(text):
    """Every pip install command in the text, one string per command."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith(("#", "//"))]
    text = re.sub(r"\\\n", " ", "\n".join(lines))
    commands = re.split(r"\n|&&|\|\||[;|]", text)
    words = [re.sub(r"[\"',\[\]()`]", " ", command).split() for command in commands]
    found = []
    for command in words:
        pip = [i for i, w in enumerate(command) if re.fullmatch(r"(.*/)?pip[\d.]*", w)]
        if pip and "install" in command[pip[0]:]:
            found.append(" ".join(command))
    return found


def unhashed(text):
    return [command for command in installs(text) if "--require-hashes" not in command.split()]


class PipInstallsUseHashes(unittest.TestCase):
    def test_every_install_in_the_repo(self):
        listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True)
        found, bad = set(), []
        for path in filter(None, listed.stdout.split("\0")):
            full = os.path.join(ROOT, path)
            if path.startswith(SKIP) or path.endswith(".md") or not os.path.isfile(full):
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if installs(text):
                found.add(path)
            bad += [f"{path}: {command}" for command in unhashed(text)]
        self.assertEqual(bad, [], "add --require-hashes")
        # If this fails, the search above may have stopped working. Update the list if an install moved.
        self.assertEqual(found, {".github/workflows/ci.yml", ".github/workflows/security-scan.yml",
                                 "demo/fixed/Dockerfile"})

    def test_the_search_finds_installs_without_hashes(self):
        for text in ("pip install flask",
                     "      - run: pip install -r requirements.txt",
                     "RUN pip3 install --no-cache-dir flask",
                     "python3 -m pip --quiet install flask",
                     "/venv/bin/pip3.12 install flask",
                     "uv pip install flask",
                     'RUN ["pip", "install", "flask"]',
                     "pip install --require-hashes -r a.txt && pip install flask",
                     "pip install --no-cache-dir \\\n  flask",
                     "pip install flask  # --require-hashes-later"):
            self.assertEqual(len(unhashed(text)), 1, text)

    def test_the_search_accepts_installs_with_hashes(self):
        for text in ("pip install --require-hashes -r a.txt",
                     "pip install --no-cache-dir \\\n  --require-hashes -r a.txt",
                     "# pip install flask",
                     "pip --version"):
            self.assertEqual(unhashed(text), [], text)


if __name__ == "__main__":
    unittest.main()
