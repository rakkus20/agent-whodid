"""Release-condition tests: T1-shape fixture, redaction, build id, edge cases.

Every name here comes from the synthetic fixture. No real account identifiers,
role names or account IDs appear in this file.

Run:  python -m unittest tests.test_release -v
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SRC = REPO / "src"
PY = sys.executable
sys.path.insert(0, str(SRC))

import whodid  # noqa: E402
from whodid import cli as whodid_cli  # noqa: E402

FIX = REPO / "tests" / "fixtures" / "t1_shape"
TRAIL = FIX / "cloudtrail.json"
AGENTS = FIX / "agents.yml"

# The fixture's own role names: the only strings a leak test may look for.
SYNTH_NAMES = ("PlatformHeartbeat", "PlatformLogs", "TaskExecution",
               "AgentAlpha", "AgentBeta", "SharedOps")


def cli(*args, timeout=600):
    env = dict(os.environ, PYTHONPATH=str(SRC))
    return subprocess.run([PY, "-m", "whodid", *args], capture_output=True, text=True,
                          env=env, cwd=str(REPO), timeout=timeout)


def leaks_in(directory: Path, skip=("agents.yml",)) -> list:
    found = []
    for p in sorted(directory.rglob("*")):
        if not p.is_file() or p.name in skip:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for name in SYNTH_NAMES:
            if name in text:
                found.append(f"{p.name}:{name}")
    return found


class FixtureTests(unittest.TestCase):
    """The synthetic fixture reproduces the real export's three numbers."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def analyze(self, out, *extra):
        return cli("analyze", str(TRAIL), "--agents", str(AGENTS), "--out", str(out), *extra)

    def test_expected_json_matches_reality(self):
        expected = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))
        out = self.root / "whole"
        r = self.analyze(out)
        self.assertEqual(r.returncode, 0, r.stderr)
        a = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
        self.assertEqual(a["non_human_mutating"], expected["whole_export"]["non_human_mutating"])
        self.assertEqual(a["attributed_to_named_agent"], expected["whole_export"]["attributed"])
        self.assertEqual(a["coverage"], expected["whole_export"]["coverage"])
        self.assertEqual(expected["total_records"], len(
            json.loads(TRAIL.read_text(encoding="utf-8"))["Records"]))

    def test_generator_is_reproducible(self):
        """Regenerating the fixture must produce byte-identical output."""
        before = TRAIL.read_bytes()
        expected = (FIX / "expected.json").read_bytes()
        regen = Path(self._tmp.name) / "regen"
        r = subprocess.run([PY, str(FIX / "make_fixture.py"), str(regen)],
                           capture_output=True, text=True, cwd=str(REPO), timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((regen / "cloudtrail.json").read_bytes(), before,
                         "make_fixture.py is not deterministic")
        self.assertEqual((regen / "expected.json").read_bytes(), expected)

    def test_plumbing_reproduces_38_10(self):
        out = self.root / "p"
        r = self.analyze(out, "--exclude-plumbing")
        self.assertEqual(r.returncode, 0, r.stderr)
        pay = json.loads(r.stdout)
        self.assertEqual(pay["coverage"], "0.3810")
        self.assertEqual(pay["whole_export_coverage"], "0.0154")
        sc = json.loads((out / "receipt.json").read_text(encoding="utf-8"))["scope"]
        self.assertEqual(sc["excluded_non_human_mutating"], 498)
        self.assertEqual(sc["in_scope"]["non_human_mutating"], 21)

    def test_roles_reproduce_36_36(self):
        out = self.root / "r"
        r = self.analyze(out, "--exclude-role", "PlatformHeartbeat",
                         "--exclude-role", "PlatformLogs")
        self.assertEqual(r.returncode, 0, r.stderr)
        pay = json.loads(r.stdout)
        self.assertEqual(pay["coverage"], "0.3636")
        self.assertEqual(pay["whole_export_coverage"], "0.0154")
        sc = json.loads((out / "receipt.json").read_text(encoding="utf-8"))["scope"]
        self.assertEqual(sc["excluded_non_human_mutating"], 497)
        self.assertEqual(sc["in_scope"]["non_human_mutating"], 22)


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def redacted(self, out, *extra):
        return cli("analyze", str(TRAIL), "--agents", str(AGENTS), "--exclude-plumbing",
                   "--redact", "--out", str(out), *extra)

    def plain(self, out):
        return cli("analyze", str(TRAIL), "--agents", str(AGENTS), "--exclude-plumbing",
                   "--out", str(out))

    # --- positive control ------------------------------------------------

    def test_positive_control_names_are_present_without_redaction(self):
        out = self.root / "plain"
        self.assertEqual(self.plain(out).returncode, 0)
        found = leaks_in(out)
        self.assertTrue(found, "an unredacted run must contain role names; the leak test "
                               "would otherwise be vacuous")
        names = {f.split(":", 1)[1] for f in found}
        self.assertTrue(names & set(SYNTH_NAMES))

    def test_scan_failure_leaves_output_empty(self):
        out = self.root / "scan-fail"
        with mock.patch.object(whodid_cli, "_assert_no_leaks",
                               side_effect=SystemExit("simulated leak")):
            with self.assertRaises(SystemExit):
                whodid_cli._analyse(TRAIL, out, FIX / "agents.yml", redact=True)
        self.assertEqual(list(out.iterdir()), [],
                         "a failed scan must not publish a partial run")

    def test_redaction_removes_every_name(self):
        out = self.root / "red"
        r = self.redacted(out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(leaks_in(out), [], "redacted output must contain no role names")

    def test_a_noop_redactor_would_fail_the_leak_test(self):
        """Proves the leak test has teeth, in process and on disk."""
        out = self.root / "noop"
        out.mkdir()
        (out / "report.md").write_text("made by AgentBeta\n", encoding="utf-8")
        self.assertEqual(leaks_in(out), ["report.md:AgentBeta"])

        # A redactor that returns its input must not pass the post-write scan.
        alias = {"AgentBeta": "role-01"}
        self.assertEqual(whodid_cli._redact("made by AgentBeta", alias), "made by role-01")
        noop = lambda obj, a: obj  # noqa: E731 - the bug this guards against
        (out / "report.md").write_text(noop("made by AgentBeta", alias), encoding="utf-8")
        with self.assertRaises(SystemExit):
            whodid_cli._assert_no_leaks(out, alias)

    def test_ambiguous_alias_aborts(self):
        """A real role already named role-01 must stop redaction, not collide."""
        with self.assertRaises(SystemExit):
            whodid_cli._check_alias_safe({"role-01": "role-01"})

    # --- redaction mechanics --------------------------------------------

    def test_aliases_replace_names(self):
        out = self.root / "a"
        self.assertEqual(self.redacted(out).returncode, 0)
        report = (out / "report.md").read_text(encoding="utf-8")
        self.assertRegex(report, r"role-0\d")
        section = report.split("## Attribution by role", 1)[1].split("##", 1)[0]
        rows = [line for line in section.splitlines()
                if line.startswith("| `") and line.count("|") == 4]
        self.assertTrue(rows)
        for line in rows:
            cell = line.split("`")[1]
            self.assertRegex(cell, r"^(role-\d\d|[Uu]nknown)$", line)

    def test_alias_map_is_scope_independent(self):
        """The same export must get the same aliases whatever the scope."""
        a = whodid_cli._alias_map({}, None)
        scoped = whodid_cli._alias_map({"agent_roles": ["AgentAlpha"]}, None)
        full = whodid_cli._alias_map({"agent_roles": ["AgentBeta", "AgentAlpha"]}, None)
        self.assertEqual(full["AgentAlpha"], scoped["AgentAlpha"])
        self.assertEqual(a, {})

    def test_receipt_records_hash_not_names(self):
        out = self.root / "h"
        self.assertEqual(self.redacted(out).returncode, 0)
        receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
        self.assertTrue(receipt["redacted"])
        self.assertRegex(receipt["alias_map_sha256"], r"^[0-9a-f]{64}$")
        blob = json.dumps(receipt)
        for name in SYNTH_NAMES:
            self.assertNotIn(name, blob)

    def test_verify_replays_redaction(self):
        out = self.root / "v"
        self.assertEqual(self.redacted(out).returncode, 0)
        r = cli("verify", str(out), "--input", str(TRAIL), "--agents", str(AGENTS))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(json.loads(r.stdout)["ok"])
        self.assertEqual([n for n in SYNTH_NAMES if n in r.stdout + r.stderr], [])

    def test_verify_with_external_agents_file(self):
        """A redacted run may ship without agents.yml; verify takes a local copy."""
        out = self.root / "ext"
        self.assertEqual(self.redacted(out).returncode, 0)
        self.assertFalse((out / "agents.yml").exists(),
                         "redacted run must not ship the real agent list")
        r = cli("verify", str(out), "--input", str(TRAIL), "--agents", str(AGENTS))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_no_run_pointer_and_no_event_dump(self):
        out = self.root / "np"
        self.assertEqual(self.redacted(out).returncode, 0)
        self.assertFalse((out / ".whodid-run.json").exists(), "redacted run must not write a path")
        self.assertFalse((out / "events.normalised.jsonl").exists())

    def test_reused_directory_drops_stale_raw_files(self):
        out = self.root / "reuse"
        self.assertEqual(self.plain(out).returncode, 0)
        self.assertTrue((out / "events.normalised.jsonl").exists())
        self.assertTrue((out / ".whodid-run.json").exists())
        self.assertEqual(self.redacted(out).returncode, 0)
        self.assertFalse((out / "events.normalised.jsonl").exists(), "stale raw dump survived")
        self.assertFalse((out / ".whodid-run.json").exists(), "stale path pointer survived")

    def test_bundle_refuses_redaction_on_a_plain_run(self):
        out = self.root / "plain2"
        self.assertEqual(cli("analyze", str(TRAIL), "--agents", str(AGENTS),
                             "--out", str(out)).returncode, 0)
        r = cli("bundle", str(out), "--redact")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not redacted", r.stdout)

    def test_bundle_inherits_redaction(self):
        out = self.root / "b"
        self.assertEqual(self.redacted(out).returncode, 0)
        self.assertEqual(cli("bundle", str(out)).returncode, 0)
        bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
        self.assertTrue(bundle["redacted"])
        for name in SYNTH_NAMES:
            self.assertNotIn(name, json.dumps(bundle))


class BuildIdTests(unittest.TestCase):
    def test_build_id_is_present_and_stable(self):
        self.assertTrue(whodid.BUILD_ID.startswith(whodid.__version__ + "+"))
        self.assertRegex(whodid.BUILD_ID, r"^\d+\.\d+\.\d+\+[0-9a-f]{12}$")
        with tempfile.TemporaryDirectory() as d:
            ids = []
            for i in range(2):
                out = Path(d) / f"run{i}"
                r = cli("analyze", str(TRAIL), "--agents", str(AGENTS), "--out", str(out))
                self.assertEqual(r.returncode, 0, r.stderr)
                ids.append(json.loads((out / "receipt.json").read_text(encoding="utf-8"))["build_id"])
            self.assertEqual(ids[0], ids[1])
            self.assertEqual(ids[0], whodid.BUILD_ID)
            self.assertEqual(cli("bundle", str(Path(d) / "run0")).returncode, 0)
            bundle = json.loads((Path(d) / "run0" / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["build_id"], whodid.BUILD_ID)

    def test_old_receipt_without_build_id_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "old"
            self.assertEqual(cli("analyze", str(TRAIL), "--agents", str(AGENTS),
                                 "--out", str(out)).returncode, 0)
            rp = out / "receipt.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc.pop("build_id", None)
            rp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            r = cli("verify", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(cli("bundle", str(out)).returncode, 0)
            bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["build_id"], "unknown",
                             "an old receipt must not inherit the current build id")


class EdgeCaseTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def _run(self, *extra):
        return cli("analyze", str(TRAIL), "--agents", str(AGENTS),
                   "--out", str(self.root / "o"), *extra)

    def test_empty_exclusion_is_rejected(self):
        for flag in ("--exclude-role", "--exclude-event"):
            with self.subTest(flag=flag):
                r = self._run(flag, "")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("cannot be empty", r.stderr + r.stdout)

    def test_exclusion_is_case_sensitive_exact(self):
        r = self._run("--exclude-role", "platformheartbeat")
        self.assertEqual(r.returncode, 0, r.stderr)
        sc = json.loads((self.root / "o" / "receipt.json").read_text(encoding="utf-8"))["scope"]
        self.assertEqual(sc["excluded_events"], 0)
        self.assertEqual(sc["unmatched_roles"], ["platformheartbeat"])
        report = (self.root / "o" / "report.md").read_text(encoding="utf-8")
        self.assertIn("case-sensitive", report)

    def test_glob_is_not_supported(self):
        r = self._run("--exclude-role", "Platform*")
        self.assertEqual(r.returncode, 0, r.stderr)
        sc = json.loads((self.root / "o" / "receipt.json").read_text(encoding="utf-8"))["scope"]
        self.assertEqual(sc["excluded_events"], 0)

    def test_candidate_mode_with_scope_shows_marker_and_no_percentage(self):
        out = self.root / "cand"
        r = cli("analyze", str(TRAIL), "--exclude-plumbing", "--out", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        md = (out / "report.md").read_text(encoding="utf-8")
        html = (out / "report.html").read_text(encoding="utf-8")
        for doc in (md, html):
            self.assertIn("SCOPED", doc)
            body = re.sub(r"<style.*?</style>", "", doc, flags=re.S)
            self.assertNotIn("%", body, "candidate mode must print no percentage")

    def test_scoped_html_has_badge_and_both_numbers(self):
        out = self.root / "html"
        r = cli("analyze", str(TRAIL), "--agents", str(AGENTS),
                "--exclude-plumbing", "--out", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        html = (out / "report.html").read_text(encoding="utf-8")
        self.assertIn("SCOPED RUN", html)
        self.assertIn("38.10%", html)
        self.assertIn("1.54%", html)
        self.assertIn("scope-badge", html)

    def test_fanout_instability_warning(self):
        records = {
            "Records": [
                {"eventVersion": "1.09", "eventID": "f1", "eventTime": "2026-12-12T00:00:00Z",
                 "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "readOnly": False,
                 "eventCategory": "Management", "mutationClass": "create",
                 "userIdentity": {"type": "AssumedRole",
                                  "arn": "arn:aws:sts::000000000000:assumed-role/AgentAlpha/s1",
                                  "sessionContext": {"sessionIssuer": {"userName": "AgentAlpha"}}}},
                {"eventVersion": "1.09", "eventID": "f2", "eventTime": "2026-12-12T00:00:30Z",
                 "eventSource": "s3.amazonaws.com", "eventName": "PutObject", "readOnly": False,
                 "eventCategory": "Management", "mutationClass": "create",
                 "userIdentity": {"type": "AssumedRole",
                                  "arn": "arn:aws:sts::000000000000:assumed-role/AgentAlpha/s2",
                                  "sessionContext": {"sessionIssuer": {"userName": "AgentAlpha"}}}},
            ]
        }
        trail = self.root / "fan.json"
        trail.write_text(json.dumps(records), encoding="utf-8")
        agents = self.root / "a.yml"
        agents.write_text("roles:\n  - AgentAlpha\n", encoding="utf-8")
        out = self.root / "fan"
        r = cli("analyze", str(trail), "--agents", str(agents), "--out", str(out))
        self.assertEqual(r.returncode, 0, r.stderr)
        md = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("60-second", md)
        self.assertIn("heuristic, not a proof", md)


class ScannerTests(unittest.TestCase):
    """The structural scanner is shared by the runtime guard and these tests."""

    def test_planted_identifiers_are_detected(self):
        from whodid import scan as scanner
        cases = {
            "arn": "role arn:aws:iam::123:role/x",
            "account_id": "account 123456789012 here",
            "windows_path": "C:\\\\Users\\\\someone\\\\file",
            "uuid": "id 8f1c2b3d-4e5f-6a7b-8c9d-0e1f2a3b4c5d end",
        }
        for kind, text in cases.items():
            with self.subTest(kind=kind):
                self.assertIn(kind, scanner.scan_text(text))
        self.assertIn("home_path", scanner.scan_text("/home/user/trail.json"))

    def test_hashes_are_not_mistaken_for_account_ids(self):
        from whodid import scan as scanner
        digest = "a" * 8 + "123456789012" + "b" * 20
        self.assertNotIn("account_id", scanner.scan_text(digest))

    def test_bom_and_utf16_are_decoded_before_scanning(self):
        from whodid import scan as scanner
        text = "arn:aws:iam::123456789012:role/x"
        self.assertIn("arn", scanner.scan_text(scanner.decode(b"\xef\xbb\xbf" + text.encode())))
        self.assertIn("arn", scanner.scan_text(scanner.decode(text.encode("utf-16"))))

    def test_clean_text_passes(self):
        from whodid import scan as scanner
        self.assertEqual(scanner.scan_text("scoped coverage 38.10% over 21 events"), [])


class PipelineGuardTests(unittest.TestCase):
    """The runtime guard, not just the tests, must stop a leaking run."""

    def test_identity_redactor_is_refused_in_process(self):
        from whodid import cli as c
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)
            (out / "report.md").write_text("made by AgentBeta\n", encoding="utf-8")
            original = c._redact
            try:
                c._redact = lambda obj, alias: obj  # the bug this guards against
                with self.assertRaises(SystemExit):
                    c._assert_no_leaks(out, {"AgentBeta": "role-01"})
            finally:
                c._redact = original

    def test_role_scoped_redacted_run_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "r"
            r = cli("analyze", str(TRAIL), "--agents", str(AGENTS), "--redact",
                    "--exclude-role", "PlatformHeartbeat", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            v = cli("verify", str(out), "--input", str(TRAIL), "--agents", str(AGENTS))
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
            self.assertEqual([n for n in SYNTH_NAMES if n in v.stdout], [])

    def test_listed_but_absent_agent_is_aliased(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            agents = root / "a.yml"
            agents.write_text("roles:\n  - AgentAlpha\n  - AgentBeta\n  - GhostRole\n", encoding="utf-8")
            out = root / "run"
            r = cli("analyze", str(TRAIL), "--agents", str(agents), "--redact", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            for p in out.iterdir():
                if p.name == "agents.yml":
                    continue
                self.assertNotIn("GhostRole", p.read_text(encoding="utf-8", errors="replace"))

    def test_no_event_ids_in_redacted_attribution(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "e"
            r = cli("analyze", str(TRAIL), "--agents", str(AGENTS), "--redact", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            a = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            keys = list((a.get("reasons_by_event") or {}).keys())
            self.assertTrue(all(k.startswith("event-") for k in keys), keys[:3])
            blob = json.dumps(a)
            self.assertNotRegex(blob, r"fixture-\d{6}")


if __name__ == "__main__":
    unittest.main()
