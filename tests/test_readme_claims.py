"""README factual-claims test (O1).

Two distinct things are checked here, and they are kept apart on purpose:

  * Release consistency (does NOT read README): the version in pyproject.toml
    equals whodid.__version__.
  * README claims: Python floor, the unpinned PyPI install command + project URL,
    version-neutral install text, and the test-family line. Release-specific status
    belongs in RELEASE_NOTES.md, not README.md.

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
        cls.notes = (REPO / "RELEASE_NOTES.md").read_text(encoding="utf-8")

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

    def _project_name(self):
        m = re.search(r'^name\s*=\s*"([^"]+)"', self.pyproject, re.M)
        self.assertIsNotNone(m, "pyproject.toml has no project name")
        return m.group(1)

    def test_readme_pypi_claims(self):
        # README install claims are version-neutral so the same text is correct
        # before and after a release. Release-specific status lives in the notes.
        name = self._project_name()
        want = f"pip install {name}"
        self.assertIn(want, self.readme, f"README must show the install: {want!r}")
        self.assertNotRegex(
            self.readme, rf"pip install {re.escape(name)}==",
            "README install must stay unpinned (version-neutral), not claim a specific release",
        )
        self.assertIn(f"https://pypi.org/project/{name}/", self.readme,
                      "README must link the PyPI project page")
        low = self.readme.lower()
        norm = re.sub(r"\s+", " ", low)
        self.assertNotIn("not yet on pypi", norm, "README must not say not yet on PyPI")
        self.assertNotIn("not on pypi", norm, "README must not say not on PyPI")
        self.assertNotIn("test.pypi.org", low, "README must not point at TestPyPI")
        self.assertNotIn("testpypi pre-release", norm,
                         "README must not call it a TestPyPI pre-release")
        self.assertNotIn("release-pending", low,
                         "README must not carry pending release wording")
        self.assertNotIn("pending", norm, "README must not carry pending release wording")
        self.assertNotIn("0.3.0", self.readme,
                         "README must not carry the prior current release")
        current = re.search(r"Current PyPI release: \*\*([0-9.]+)\*\*", self.readme)
        self.assertIsNotNone(current, "README must state the current PyPI release")
        notes_current = re.search(
            r"current PyPI release is \*\*([0-9.]+)\*\*", self.notes, re.I)
        self.assertIsNotNone(notes_current,
                             "RELEASE_NOTES must state the current PyPI release")
        self.assertIn("**Status:** **released.**", self.notes)
        self.assertEqual(current.group(1), notes_current.group(1),
                         "README current release must match RELEASE_NOTES")
        self.assertEqual(current.group(1), whodid.__version__,
                         "README current release must match the package version")
        self.assertEqual(notes_current.group(1), whodid.__version__,
                         "RELEASE_NOTES current release must match the package version")
        self.assertNotIn("release-pending", self.notes[:400].lower(),
                         "RELEASE_NOTES must not be release-pending after release")
        # The console script is what a reader runs: documented in README and pyproject.
        self.assertIn("whodid demo", self.readme, "README must show the console script in use")
        self.assertRegex(self.pyproject, r"(?m)\[project\.scripts\][\s\S]*?^whodid\s*=")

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
