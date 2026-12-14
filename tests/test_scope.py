"""Scope-control tests: explicit, recorded, reproducible, never hidden.

Run:  python -m unittest tests.test_scope -v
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

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SRC = REPO / "src"
PY = sys.executable
sys.path.insert(0, str(SRC))

from whodid import attribution as attr  # noqa: E402

AGENTS = "roles:\n  - agent-alpha\n"
REAL = REPO / "evidence" / "T1" / "cloudtrail.json"
REAL_AGENTS = REPO / "evidence" / "T1" / "agents.yml"


def ev(eid, role, session, source, name, mclass, when, human=False):
    if human:
        ident = {"type": "IAMUser", "arn": "arn:aws:iam::1:user/alice", "userName": "alice"}
    else:
        ident = {"type": "AssumedRole",
                 "arn": f"arn:aws:sts::1:assumed-role/{role}/{session}",
                 "sessionContext": {"sessionIssuer": {"userName": role}}}
    body = {"eventVersion": "1.09", "eventID": eid, "eventTime": when,
            "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
            "readOnly": mclass is None, "userIdentity": ident, "eventCategory": "Management"}
    if mclass:
        body["mutationClass"] = mclass
    return body


def fixture_records():
    t = "2026-11-01T00:00:00Z"
    return [
        ev("a1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create", t),
        ev("a2", "agent-alpha", "s2", "s3.amazonaws.com", "PutObject", "create", "2026-11-01T05:00:00Z"),
        ev("p1", "shared-ops", "s9", "ssm.amazonaws.com", "UpdateInstanceInformation", "update", t),
        ev("p2", "shared-ops", "s9", "logs.amazonaws.com", "CreateLogStream", "create", t),
        ev("p3", "shared-ops", "s9", "monitoring.amazonaws.com", "PutMetricData", "update", t),
        ev("s1", "shared-ops", "s9", "s3.amazonaws.com", "CreateBucket", "create", t),
        ev("d1", "shared-ops", "s9", "s3.amazonaws.com", "DeleteObject", "delete", t),
        ev("h1", "", "", "s3.amazonaws.com", "PutObject", "create", t, human=True),
    ]


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.trail = self.root / "trail.json"
        self.trail.write_text(json.dumps({"Records": fixture_records()}), encoding="utf-8")
        self.agents = self.root / "agents.yml"
        self.agents.write_text(AGENTS, encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def cli(self, *args):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        return subprocess.run([PY, "-m", "whodid", *args], capture_output=True, text=True,
                              env=env, cwd=str(REPO), timeout=300)

    def analyze(self, out, *extra, agents=True):
        args = ["analyze", str(self.trail)]
        if agents:
            args += ["--agents", str(self.agents)]
        args += ["--out", str(out), *extra]
        return self.cli(*args)

    def read(self, out, name):
        return json.loads((Path(out) / name).read_text(encoding="utf-8"))


class PlumbingListTests(unittest.TestCase):
    def test_list_is_exact_and_has_no_deletions(self):
        self.assertEqual(set(attr.PLUMBING_EVENTS),
                         {"UpdateInstanceInformation", "CreateLogStream",
                          "PutRetentionPolicy", "PutMetricData"})
        self.assertNotIn("DeleteLogStream", attr.PLUMBING_EVENTS)
        self.assertNotIn("SendHeartBeat", attr.PLUMBING_EVENTS)


class ScopeTests(Base):
    def test_unscoped_baseline(self):
        out = self.root / "base"
        self.assertEqual(self.analyze(out).returncode, 0)
        a = self.read(out, "attribution.json")
        self.assertEqual(a["non_human_mutating"], 7)
        self.assertEqual(a["attributed_to_named_agent"], 2)
        receipt = self.read(out, "receipt.json")
        self.assertNotIn("scope", receipt)
        self.assertNotIn("scoped", receipt)
        stdout = json.loads(self.cli("analyze", str(self.trail), "--agents", str(self.root / "agents.yml"),
                                     "--out", str(self.root / "b2")).stdout)
        self.assertFalse(stdout["scoped"])

    def test_exclude_plumbing_splits_counts_and_records_scope(self):
        out = self.root / "plumb"
        r = self.analyze(out, "--exclude-plumbing")
        self.assertEqual(r.returncode, 0, r.stderr)
        stdout = json.loads(r.stdout)
        self.assertTrue(stdout["scoped"])
        self.assertEqual(stdout["whole_export_coverage"], "0.2857")

        a = self.read(out, "attribution.json")
        self.assertEqual(a["non_human_mutating"], 4)  # a1,a2,s1,d1
        self.assertEqual(a["coverage"], "0.5000")

        sc = self.read(out, "receipt.json")["scope"]
        self.assertEqual(sc["excluded_events"], 3)
        self.assertEqual(sc["excluded_non_human_mutating"], 3)
        self.assertEqual(sc["whole_export"]["non_human_mutating"] - sc["in_scope"]["non_human_mutating"],
                         sc["excluded_non_human_mutating"])
        self.assertEqual(set(sc["excluded_by_event"]),
                         {"UpdateInstanceInformation", "CreateLogStream", "PutMetricData"})
        self.assertEqual(set(sc["plumbing_list"]),
                         {"UpdateInstanceInformation", "CreateLogStream",
                          "PutRetentionPolicy", "PutMetricData"})
        self.assertEqual(self.read(out, "receipt.json")["scoped"], True)
        self.assertEqual(self.read(out, "receipt.json")["whole_export_denominator"], 7)

        md = (Path(out) / "report.md").read_text(encoding="utf-8")
        html = (Path(out) / "report.html").read_text(encoding="utf-8")
        for doc in (md, html):
            self.assertNotIn("The denominator is all non-human mutating management events in this export, not only the roles in agents.yml.", doc)
            self.assertIn("Scoped run: the denominator is the 4 in-scope", doc)
            self.assertIn("50.00%", doc)
            self.assertIn("28.57%", doc)
            self.assertIn("SCOPED", doc.upper())

    def test_plumbing_does_not_exclude_create_bucket(self):
        out = self.root / "exact"
        self.assertEqual(self.analyze(out, "--exclude-plumbing").returncode, 0)
        sc = self.read(out, "receipt.json")["scope"]
        self.assertNotIn("CreateBucket", sc["excluded_by_event"])
        self.assertEqual(sc["in_scope"]["non_human_mutating"], 4)

    def test_role_and_event_counts_are_split_by_unit(self):
        out = self.root / "split"
        self.assertEqual(self.analyze(out, "--exclude-role", "shared-ops").returncode, 0)
        sc = self.read(out, "receipt.json")["scope"]
        cell = sc["excluded_by_role"]["shared-ops"]
        self.assertEqual(cell["records"], 5)                       # p1,p2,p3,s1,d1
        self.assertEqual(cell["non_human_mutating_removed"], 5)
        self.assertEqual(sc["excluded_events"], 5)
        self.assertEqual(sc["whole_export"]["non_human_mutating"] - sc["in_scope"]["non_human_mutating"], 5)

    def test_role_and_event_compose_without_double_counting(self):
        out = self.root / "compose"
        r = self.analyze(out, "--exclude-role", "shared-ops", "--exclude-event", "CreateBucket")
        self.assertEqual(r.returncode, 0, r.stderr)
        sc = self.read(out, "receipt.json")["scope"]
        self.assertEqual(sc["excluded_by_role"]["shared-ops"]["records"], 5)
        self.assertEqual(sc["excluded_by_event"], {})
        self.assertEqual(sc["unmatched_events"], ["CreateBucket"])

    def test_warns_when_excluding_a_listed_agent(self):
        out = self.root / "listed"
        self.assertEqual(self.analyze(out, "--exclude-role", "agent-alpha").returncode, 0)
        sc = self.read(out, "receipt.json")["scope"]
        self.assertTrue(any("listed in agents.yml" in w for w in sc["warnings"]), sc["warnings"])
        self.assertGreater(sc["attributed_excluded"], 0)

    def test_warns_on_destructive_excluded(self):
        out = self.root / "destructive"
        self.assertEqual(self.analyze(out, "--exclude-role", "shared-ops").returncode, 0)
        sc = self.read(out, "receipt.json")["scope"]
        self.assertTrue(any("destructive or permission" in w for w in sc["warnings"]), sc["warnings"])

    def test_warns_on_unmatched_and_case_sensitivity(self):
        out = self.root / "unmatched"
        self.assertEqual(self.analyze(out, "--exclude-role", "Shared-Ops").returncode, 0)
        sc = self.read(out, "receipt.json")["scope"]
        self.assertEqual(sc["unmatched_roles"], ["Shared-Ops"])
        self.assertTrue(any("case-sensitive" in w for w in sc["warnings"]))
        self.assertEqual(sc["excluded_events"], 0)

    def test_all_events_excluded_fails_loudly(self):
        out = self.root / "all"
        r = self.analyze(out, "--exclude-role", "shared-ops", "--exclude-role", "agent-alpha")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("nothing left to analyse", (r.stdout + r.stderr).lower())


class CandidateScopeTests(Base):
    def test_candidate_mode_with_scope_prints_no_percentage(self):
        out = self.root / "cand"
        r = self.analyze(out, "--exclude-plumbing", agents=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        md = (Path(out) / "report.md").read_text(encoding="utf-8")
        html = (Path(out) / "report.html").read_text(encoding="utf-8")
        import re as _re
        for doc in (md, html):
            self.assertIn("not computable", doc.lower())
            body = _re.sub(r"<style.*?</style>", "", doc, flags=_re.S)
            self.assertNotIn("%", body, "candidate mode must not print any percentage")
        sc = self.read(out, "receipt.json")["scope"]
        self.assertEqual(sc["in_scope"]["non_human_mutating"], 4)


class DemoTests(Base):
    def test_demo_rejects_scope_flags(self):
        r = self.cli("demo", "--out", str(self.root / "d"), "--exclude-plumbing")
        self.assertEqual(r.returncode, 2)
        self.assertIn("does not accept scope flags", r.stdout)

    def test_demo_without_scope_still_works(self):
        r = self.cli("demo", "--out", str(self.root / "d2"))
        self.assertEqual(r.returncode, 0, r.stderr)


class RecordTests(Base):
    def test_bundle_has_whole_export_fields_and_no_role_names(self):
        out = self.root / "b"
        self.assertEqual(self.analyze(out, "--exclude-role", "shared-ops").returncode, 0)
        self.assertEqual(self.cli("bundle", str(out)).returncode, 0)
        blob = (Path(out) / "bundle.json").read_text(encoding="utf-8")
        self.assertNotIn("shared-ops", blob)
        self.assertNotIn("agent-alpha", blob)
        bundle = json.loads(blob)
        self.assertTrue(bundle["scoped"])
        self.assertEqual(bundle["whole_export_denominator"], 7)
        self.assertEqual(bundle["whole_export_coverage"], "0.2857")
        self.assertEqual(bundle["denominator"], 2)
        self.assertEqual(bundle["scope"]["excluded_role_count"], 1)

    def test_stdout_markers_on_every_command(self):
        out = self.root / "s"
        self.assertEqual(self.analyze(out, "--exclude-plumbing").returncode, 0)
        for cmd in (("bundle", str(out)), ("receipt", str(out)), ("verify", str(out))):
            r = self.cli(*cmd)
            payload = json.loads(r.stdout)
            self.assertIn("scoped", payload, cmd[0])
            self.assertTrue(payload["scoped"], cmd[0])
            self.assertEqual(payload["whole_export_coverage"], "0.2857", cmd[0])

    def test_old_receipt_without_scope_still_verifies(self):
        out = self.root / "old"
        self.assertEqual(self.analyze(out).returncode, 0)
        self.assertNotIn("scope", json.loads((Path(out) / "receipt.json").read_text(encoding="utf-8")))
        r = self.cli("verify", str(out))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(json.loads(r.stdout)["scoped"])

    def test_scope_tamper_fails_verify(self):
        out = self.root / "t"
        self.assertEqual(self.analyze(out, "--exclude-plumbing").returncode, 0)
        rp = Path(out) / "receipt.json"
        doc = json.loads(rp.read_text(encoding="utf-8"))
        doc["scope"]["exclude_plumbing"] = False
        rp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        r = self.cli("verify", str(out))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("receipt_field_mismatch", r.stdout)

    def test_all_excluding_tampered_scope_returns_structured_json(self):
        out = self.root / "tamper"
        self.assertEqual(self.analyze(out, "--exclude-plumbing").returncode, 0)
        rp = Path(out) / "receipt.json"
        doc = json.loads(rp.read_text(encoding="utf-8"))
        doc["scope"]["exclude_roles"] = ["agent-alpha", "shared-ops"]
        rp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        r = self.cli("verify", str(out))
        self.assertNotEqual(r.returncode, 0)
        payload = json.loads(r.stdout)  # must be JSON, not a traceback
        self.assertFalse(payload["ok"])
        self.assertTrue(any("scope_invalid" in p for p in payload["problems"]), payload["problems"])


@unittest.skipUnless((REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json").exists(),
                     "synthetic T1 fixture not present")
class FixtureShapeTests(unittest.TestCase):
    """The two scoped numbers, asserted against the synthetic fixture."""

    FIX = REPO / "tests" / "fixtures" / "t1_shape"

    def cli(self, *args):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        return subprocess.run([PY, "-m", "whodid", *args], capture_output=True, text=True,
                              env=env, cwd=str(REPO), timeout=600)

    def test_plumbing_and_role_scopes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "p"
            r = self.cli("analyze", str(self.FIX / "cloudtrail.json"),
                         "--agents", str(self.FIX / "agents.yml"),
                         "--exclude-plumbing", "--out", str(p))
            self.assertEqual(r.returncode, 0, r.stderr)
            pay = json.loads(r.stdout)
            self.assertEqual(pay["coverage"], "0.3810")
            self.assertEqual(pay["whole_export_coverage"], "0.0154")

            q = Path(d) / "q"
            r2 = self.cli("analyze", str(self.FIX / "cloudtrail.json"),
                          "--agents", str(self.FIX / "agents.yml"),
                          "--exclude-role", "PlatformHeartbeat",
                          "--exclude-role", "PlatformLogs", "--out", str(q))
            self.assertEqual(r2.returncode, 0, r2.stderr)
            pay2 = json.loads(r2.stdout)
            self.assertEqual(pay2["coverage"], "0.3636")
            self.assertEqual(pay2["whole_export_coverage"], "0.0154")


class CandidateModeNoPercentageTests(unittest.TestCase):
    """O5: without an agents file, candidate mode must never print a percentage."""

    FIXTURE = REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json"
    AGENTS_YML = REPO / "tests" / "fixtures" / "t1_shape" / "agents.yml"
    PCT = re.compile(r"\d+\s*%")

    def run_cli(self, out, agents=None, extra=()):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        args = [PY, "-m", "whodid", "analyze", str(self.FIXTURE), "--out", str(out)]
        if agents:
            args[5:5] = ["--agents", str(agents)]
        args += list(extra)
        return subprocess.run(args, capture_output=True, text=True, env=env,
                              cwd=str(REPO), timeout=300)

    @staticmethod
    def visible_html(html: str) -> str:
        return re.sub(r"<style.*?</style>", "", html, flags=re.S)

    def test_candidate_mode_has_no_percentage(self):
        self.assertTrue(self.FIXTURE.exists(), "committed fixture is required")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = self.run_cli(out)
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["mode"], "candidate")
            self.assertIsNone(payload["coverage"])
            self.assertFalse(payload["named_coverage_available"])

            coverage = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            self.assertIn("data_events", coverage, "coverage.json must be the candidate run's")
            self.assertEqual(coverage["management_events"]["count"], 519)

            attribution = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            self.assertEqual(attribution["mode"], "candidate")
            self.assertFalse(attribution["named_coverage_available"])
            self.assertIsNone(attribution["coverage"])

            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("not computable", md.lower())
            self.assertIsNone(self.PCT.search(md), "candidate markdown must print no percentage")
            self.assertNotIn("Scoped:", md)

            html = self.visible_html((out / "report.html").read_text(encoding="utf-8"))
            self.assertIn("not computable", html.lower())
            self.assertIsNone(self.PCT.search(html), "candidate HTML must print no percentage")
            self.assertNotIn("Scoped:", html)

    def test_with_agents_shows_a_percentage(self):
        """Positive control: the same fixture with agents does print one."""
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = self.run_cli(out, agents=self.AGENTS_YML, extra=("--exclude-plumbing",))
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["mode"], "named")
            self.assertIsNotNone(payload["coverage"])
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIsNotNone(self.PCT.search(md), "positive control must show a percentage")
            self.assertIn("Scoped:", md)


if __name__ == "__main__":
    unittest.main()
