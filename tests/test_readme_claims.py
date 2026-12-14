"""README factual-claims test (O1).

Pins the claims a reader relies on, without pinning the test count:

  1. pyproject.toml version == whodid.__version__
  2. README states the Python floor from pyproject.toml (3.10+)
  3. README states the package is not on PyPI
  4. README's test-family list matches the test files that exist
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

import whodid  # noqa: E402


class ReadmeClaimsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (REPO / "README.md").read_text(encoding="utf-8")
        cls.pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")

    def test_version_matches_package(self):
        m = re.search(r'^version\s*=\s*"([^"]+)"', self.pyproject, re.M)
        self.assertIsNotNone(m, "pyproject.toml has no version")
        self.assertEqual(m.group(1), whodid.__version__)

    def test_readme_states_python_floor(self):
        floor = re.search(r'requires-python\s*=\s*">=(\d+\.\d+)"', self.pyproject)
        self.assertIsNotNone(floor, "pyproject.toml has no requires-python floor")
        self.assertIn(floor.group(1), self.readme,
                      "README does not state the Python floor from pyproject.toml")

    def test_readme_says_not_on_pypi(self):
        self.assertRegex(self.readme.lower(), r"not (yet )?on pypi")

    def test_readme_test_list_matches_repository(self):
        # README line: "# unit, integration, adversarial, scope, release"
        # "unit" is the suite in tests/test_whodid.py; the others map by name.
        mapping = {"unit": "whodid", "integration": "integration",
                   "adversarial": "adversarial", "scope": "scope", "release": "release"}
        present = {p.name[len("test_"):-len(".py")]
                   for p in (REPO / "tests").glob("test_*.py")}
        listed = set(re.findall(r"\b(?:unit|integration|adversarial|scope|release)\b",
                               self.readme.lower()))
        for token in listed:
            self.assertIn(token, mapping, f"unknown test family in README: {token}")
            self.assertIn(mapping[token], present,
                          f"README names a test family that does not exist: {token}")
        # Every test file is covered by the README, except this new claims test,
        # which is added by O1 and named in the release notes.
        covered = {mapping[t] for t in listed} | {"readme_claims"}
        missing = present - covered
        self.assertFalse(missing, f"test files not named in README: {sorted(missing)}")


if __name__ == "__main__":
    unittest.main()
