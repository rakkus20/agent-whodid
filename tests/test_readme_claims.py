"""README factual-claims test (O1).

Two distinct things are checked here, and they are kept apart on purpose:

  * Release consistency (does NOT read README): the version in pyproject.toml
    equals whodid.__version__.
  * README claims: Python floor, "not on PyPI", and the test-family line.

The README family line is the comment on the unittest command:
    python -m unittest discover -s tests -v   # unit, integration, ...
Only that line is parsed; the rest of the README is ignored for the family check.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

import whodid  # noqa: E402

# README names the families; "unit" is the suite in tests/test_whodid.py.
FAMILY_MAP = {"unit": "whodid", "integration": "integration",
              "adversarial": "adversarial", "scope": "scope", "release": "release"}

# This task adds tests/test_readme_claims.py and cannot edit README, so that
# one file is exempt until the release notes name it. The exemption is asserted
# below so it cannot quietly widen.
EXEMPT_FAMILIES = {"readme_claims"}


def readme_family_line(text: str) -> str:
    """Return the comment on the unittest-discover line, e.g. 'unit, integration'."""
    for line in text.splitlines():
        if "unittest discover" in line and "#" in line:
            return line.split("#", 1)[1].strip()
    raise AssertionError("README has no '# ...' test-family line on the unittest command")


class ReadmeClaimsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (REPO / "README.md").read_text(encoding="utf-8")
        cls.pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")

    # -- release consistency (does not read README) ----------------------

    def test_pyproject_version_equals_package_version(self):
        m = re.search(r'^version\s*=\s*"([^"]+)"', self.pyproject, re.M)
        self.assertIsNotNone(m, "pyproject.toml has no version")
        self.assertEqual(m.group(1), whodid.__version__)

    # -- README claims ---------------------------------------------------

    def test_readme_states_python_floor(self):
        floor = re.search(r'requires-python\s*=\s*">=(\d+\.\d+)"', self.pyproject)
        self.assertIsNotNone(floor, "pyproject.toml has no requires-python floor")
        want = f"Python {floor.group(1)}+"
        self.assertIn(want, self.readme,
                      f"README does not state the anchored floor {want!r}")

    def test_readme_pypi_claims(self):
        low = self.readme.lower()
        self.assertIn("not yet on pypi", low, "README must state it is not yet on PyPI")
        self.assertNotIn("available on pypi", low, "README must not claim it is on PyPI")
        # An unqualified install of the published name would be a false claim;
        # the source install ("-e .") is the documented one.
        for line in self.readme.splitlines():
            if "pip install agent-whodid" in line:
                self.fail(f"README must not show an unqualified install: {line.strip()}")

    def test_readme_test_family_line_matches_repository(self):
        line = readme_family_line(self.readme)
        tokens = [t.strip() for t in re.split(r"[,\s]+", line) if t.strip()]
        for token in tokens:
            self.assertIn(token, FAMILY_MAP, f"unknown test family in README: {token!r}")
        listed = {FAMILY_MAP[t] for t in tokens}
        present = {p.name[len("test_"):-len(".py")]
                   for p in (REPO / "tests").glob("test_*.py")}
        # The exemption is exactly the new file added by O1, and it exists.
        self.assertEqual(EXEMPT_FAMILIES, {"readme_claims"})
        self.assertIn("readme_claims", present)
        missing = present - listed - EXEMPT_FAMILIES
        self.assertFalse(missing, f"test files not named on the README family line: {sorted(missing)}")
        extra = listed - present
        self.assertFalse(extra, f"README names families with no test file: {sorted(extra)}")


if __name__ == "__main__":
    unittest.main()
