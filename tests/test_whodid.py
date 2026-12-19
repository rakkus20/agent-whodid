"""Tests for the whodid core: generator, parser, attribution, report, CLI.

Run:  python -m unittest tests.test_whodid -v
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

from whodid import attribution as attr  # noqa: E402
from whodid import report  # noqa: E402
from whodid import reversibility  # noqa: E402
from whodid import gen as generator  # noqa: E402
from whodid import parse as parser  # noqa: E402

PY = sys.executable


def _ev(role, session, when, source, name, mclass, human=False, ptype="AssumedRole"):
    if human:
        ident = {"type": "AssumedRole",
                 "arn": f"arn:aws:sts::1:assumed-role/AWSReservedSSO_Admin/{session}",
                 "sessionContext": {"sessionIssuer": {"userName": "AWSReservedSSO_Admin"}}}
    else:
        ident = {"type": ptype,
                 "arn": f"arn:aws:sts::1:assumed-role/{role}/{session}",
                 "accessKeyId": "ASIAEXAMPLEKEY12345",
                 "sessionContext": {"sessionIssuer": {"userName": role}}}
    return {
        "eventID": f"{role}-{session}-{when}-{name}",
        "eventTime": when,
        "eventSource": source,
        "eventName": name,
        "awsRegion": "us-east-1",
        "recipientAccountId": "1",
        "userIdentity": ident,
        "readOnly": mclass is None,
        "mutationClass": mclass or "",
    }


class GeneratorTests(unittest.TestCase):
    def test_deterministic_same_seed_same_bytes(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            generator.write(a, "shared-role", 11)
            generator.write(b, "shared-role", 11)
            self.assertEqual((Path(a) / "trail.json").read_bytes(), (Path(b) / "trail.json").read_bytes())
            self.assertEqual((Path(a) / "truth.json").read_bytes(), (Path(b) / "truth.json").read_bytes())

    def test_different_seed_differs(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            generator.write(a, "clean", 1)
            generator.write(b, "clean", 2)
            self.assertNotEqual((Path(a) / "trail.json").read_bytes(), (Path(b) / "trail.json").read_bytes())

    def test_computed_coverage_equals_truth_for_every_scenario(self):
        for scenario in generator.SCENARIOS:
            with self.subTest(scenario=scenario):
                bundle = generator.generate(scenario, 7)
                parsed = parser.normalise(bundle["records"], bundle["meta"])
                got = attr.compute(parsed["events"], bundle["truth"]["agent_roles"])
                truth = bundle["truth"]
                self.assertEqual(got["total_mutating"], truth["total_mutating"])
                self.assertEqual(got["non_human_mutating"], truth["non_human_mutating"])
                self.assertEqual(got["attributed_to_named_agent"], truth["attributed_to_named_agent"])
                self.assertEqual(got["coverage"], truth["coverage"])
                self.assertEqual(got["reason_counts"], truth["reason_counts"])
                self.assertRegex(got["coverage"], r"^\d+\.\d{4}$")

    def test_human_and_service_principals_are_excluded(self):
        bundle = generator.generate("clean", 7)
        parsed = parser.normalise(bundle["records"], bundle["meta"])
        humans = [e for e in parsed["events"] if e["is_mutating"] and e["principal"]["is_human"]]
        services = [e for e in parsed["events"] if e["principal"]["is_service"]]
        self.assertTrue(humans, "generator should include human mutations")
        self.assertTrue(services, "generator should include service-linked events")
        self.assertEqual(bundle["truth"]["human_mutating"], len(humans))


class ParserTests(unittest.TestCase):
    def test_records_and_jsonl_agree(self):
        with tempfile.TemporaryDirectory() as d:
            generator.write(d, "shared-role", 7)
            a = parser.normalise(*parser.load_source(Path(d) / "trail.json")[:2])
            b = parser.normalise(*parser.load_source(Path(d) / "trail.jsonl")[:2])
            self.assertEqual(len(a["events"]), len(b["events"]))
            self.assertEqual([e["event_id"] for e in a["events"]], [e["event_id"] for e in b["events"]])

    def test_secret_fields_redacted_and_counted(self):
        with tempfile.TemporaryDirectory() as d:
            generator.write(d, "shared-role", 7)
            records, meta, _ = parser.load_source(Path(d) / "trail.json")
            parsed = parser.normalise(records, meta)
            blob = json.dumps(parsed)
            self.assertNotIn("hunter2-do-not-leak", blob)
            self.assertNotIn("not-a-real-secret-value", blob)
            red = parsed["coverage"]["redacted"]
            self.assertGreaterEqual(red.get("secret_fields", 0), 2, red)
            # Only allowlisted request parameters survive, so the value is dropped outright.
            self.assertNotIn("password", blob)

    def test_access_key_redacted_but_present_as_prefix(self):
        records = [_ev("agent-alpha", "s1", "2026-11-01T00:00:00Z", "s3.amazonaws.com", "PutObject", "create")]
        parsed = parser.normalise(records, {})
        red = parsed["events"][0]["principal"]["access_key_id_redacted"]
        self.assertTrue(red.endswith("…"))
        self.assertNotIn("EXAMPLEKEY", red)

    def test_unknown_event_counted_not_dropped(self):
        with tempfile.TemporaryDirectory() as d:
            generator.write(d, "clean", 7)
            records, meta, _ = parser.load_source(Path(d) / "trail.json")
            records = list(records) + [_ev("agent-alpha", "s1", "2026-11-02T00:00:00Z",
                                           "frobnicate.amazonaws.com", "DoThing", "create")]
            parsed = parser.normalise(records, meta)
            self.assertIn("DoThing", parsed["coverage"]["unrecognised_event_names"])
            self.assertTrue(any(e["event_name"] == "DoThing" for e in parsed["events"]))

    def test_errors_excluded_from_mutating_but_counted(self):
        with tempfile.TemporaryDirectory() as d:
            generator.write(d, "clean", 7)
            records, meta, _ = parser.load_source(Path(d) / "trail.json")
            e = _ev("agent-alpha", "s1", "2026-11-03T00:00:00Z", "s3.amazonaws.com", "PutObject", "create")
            e["errorCode"] = "AccessDenied"
            parsed = parser.normalise(list(records) + [e], meta)
            self.assertEqual(parsed["coverage"]["excluded_error_events"], 4)  # 3 generator + 1
            self.assertEqual(sum(1 for x in parsed["events"] if x["is_mutating"] and x["error_code"]), 0)

    def test_partial_regions_marks_complete_false(self):
        for scenario, expected in (("shared-role", False), ("clean", True)):
            with self.subTest(scenario=scenario):
                with tempfile.TemporaryDirectory() as d:
                    generator.write(d, scenario, 7)
                    records, meta, _ = parser.load_source(Path(d) / "trail.json")
                    parsed = parser.normalise(records, meta)
                    self.assertIs(parsed["coverage"]["management_events"]["complete"], expected)


class AttributionTests(unittest.TestCase):
    def test_candidate_mode_labels_itself_a_guess(self):
        bundle = generator.generate("clean", 7)
        parsed = parser.normalise(bundle["records"], bundle["meta"])
        got = attr.compute(parsed["events"], None)
        self.assertEqual(got["mode"], "candidate")
        self.assertFalse(got["named_coverage_available"])
        self.assertIsNone(got["coverage"])
        self.assertIn("NOT COMPUTABLE", got["metric"])

    def test_named_mode_uses_the_agent_list(self):
        bundle = generator.generate("clean", 7)
        parsed = parser.normalise(bundle["records"], bundle["meta"])
        got = attr.compute(parsed["events"], bundle["truth"]["agent_roles"])
        self.assertEqual(got["mode"], "named")
        self.assertEqual(got["coverage"], bundle["truth"]["coverage"])

    def test_unnamed_role_is_shared_role(self):
        bundle = generator.generate("shared-role", 7)
        parsed = parser.normalise(bundle["records"], bundle["meta"])
        got = attr.compute(parsed["events"], bundle["truth"]["agent_roles"])
        self.assertGreater(got["reason_counts"]["shared_role"], 0)
        roles = {c["role"] for c in got["candidate_roles"]}
        self.assertIn("shared-ops", roles)

    def test_fanout_59s_is_shared_session(self):
        base = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
        recs = []
        for session, offset in (("s1", 0), ("s2", 59)):
            for i, (src, name) in enumerate([("s3.amazonaws.com", "PutObject"),
                                             ("ec2.amazonaws.com", "RunInstances")]):
                t = (base + timedelta(seconds=offset + i)).strftime("%Y-%m-%dT%H:%M:%SZ")
                recs.append(_ev("agent-alpha", session, t, src, name, "create"))
        parsed = parser.normalise(recs, {})
        got = attr.compute(parsed["events"], ["agent-alpha"])
        self.assertEqual(got["reason_counts"]["shared_session"], 4)
        self.assertEqual(got["attributed_to_named_agent"], 0)

    def test_fanout_61s_is_attributed(self):
        base = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)
        recs = []
        for session, offset in (("s1", 0), ("s2", 61)):
            for i, (src, name) in enumerate([("s3.amazonaws.com", "PutObject"),
                                             ("ec2.amazonaws.com", "RunInstances")]):
                t = (base + timedelta(seconds=offset + i)).strftime("%Y-%m-%dT%H:%M:%SZ")
                recs.append(_ev("agent-alpha", session, t, src, name, "create"))
        parsed = parser.normalise(recs, {})
        got = attr.compute(parsed["events"], ["agent-alpha"])
        self.assertEqual(got["reason_counts"]["shared_session"], 0)
        self.assertEqual(got["attributed_to_named_agent"], 4)


class CliTests(unittest.TestCase):
    def _run(self, *args, cwd=None):
        env = dict(**__import__("os").environ)
        env["PYTHONPATH"] = str(SRC)
        return subprocess.run([PY, "-m", "whodid", *args], capture_output=True, text=True,
                              env=env, cwd=cwd or str(REPO), timeout=180)

    def test_demo_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            r = self._run("demo", "--out", d, "--scenario", "shared-role", "--seed", "7")
            self.assertEqual(r.returncode, 0, r.stderr)
            payload = json.loads(r.stdout)
            self.assertTrue(payload["matches_truth"], payload)
            for f in ("report.md", "report.html", "attribution.json", "coverage.json",
                      "receipt.json", "truth.json"):
                self.assertTrue((Path(d) / f).exists(), f)
            html = (Path(d) / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("http://", html.replace("http://www.w3.org", ""))
            self.assertNotIn("https://", html)

    def test_analyze_with_and_without_agents(self):
        with tempfile.TemporaryDirectory() as d:
            generator.write(d, "clean", 7)
            out1 = Path(d) / "named"
            r = self._run("analyze", str(Path(d) / "trail.json"), "--agents",
                          str(Path(d) / "agents.yml"), "--out", str(out1))
            self.assertEqual(r.returncode, 0, r.stderr)
            named = json.loads((out1 / "attribution.json").read_text(encoding="utf-8"))
            self.assertEqual(named["mode"], "named")

            out2 = Path(d) / "cand"
            r = self._run("analyze", str(Path(d) / "trail.jsonl"), "--out", str(out2))
            self.assertEqual(r.returncode, 0, r.stderr)
            cand = json.loads((out2 / "attribution.json").read_text(encoding="utf-8"))
            self.assertEqual(cand["mode"], "candidate")

    def test_verify_ok_then_tamper_fails(self):
        with tempfile.TemporaryDirectory() as d:
            r = self._run("demo", "--out", d)
            self.assertEqual(r.returncode, 0, r.stderr)

            v = self._run("verify", d)
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)

            ap = Path(d) / "attribution.json"
            doc = json.loads(ap.read_text(encoding="utf-8"))
            doc["coverage"] = "0.9999"
            ap.write_text(json.dumps(doc), encoding="utf-8")
            v2 = self._run("verify", d)
            self.assertNotEqual(v2.returncode, 0)
            self.assertTrue("arithmetic_mismatch" in v2.stdout or "recompute_mismatch" in v2.stdout, v2.stdout)

    def test_gen_writes_four_artefacts(self):
        with tempfile.TemporaryDirectory() as d:
            r = self._run("gen", "--scenario", "runaway-loop", "--seed", "3", "--out", d)
            self.assertEqual(r.returncode, 0, r.stderr)
            for f in ("trail.json", "trail.jsonl", "truth.json", "agents.yml"):
                self.assertTrue((Path(d) / f).exists(), f)


SENTENCE = ("object-level S3, DynamoDB item and SNS message changes cannot be "
            "measured from this management-only export")


def minimal_ctx(present: bool) -> dict:
    attribution = {
        "mode": "named", "named_coverage_available": True, "coverage": "0.5000",
        "attributed_to_named_agent": 2, "non_human_mutating": 4,
        "candidate_role_count": 1, "reason_counts": {"attributed": 2, "shared_role": 2},
        "reasons_by_event": {"e1": "attributed", "e2": "attributed",
                             "e3": "shared_role", "e4": "shared_role"},
        "unused_agent_roles": [], "agent_roles": ["role-01", "role-02"],
    }
    coverage = {
        "data_events": {"present": present, "count": 0,
                        "note": "no data events in this export" if not present else "present"},
        "management_events": {"count": 4, "complete": True},
        "limitations": ["management events only unless a data-event trail was enabled"],
        "warnings": [], "window": {"from": "2026-12-12T05:00:00Z", "to": "2026-12-12T06:00:00Z"},
        "regions": ["us-east-1"],
    }
    events = [{"event_id": "e1", "event_name": "PutObject", "mutation_class": "create",
               "is_mutating": True, "error_code": None, "event_source": "s3.amazonaws.com",
               "principal": {"role_name": "role-01", "type": "AssumedRole", "is_human": False}}]
    return report.build(attribution, coverage, events)


class DataEventsConsequenceTests(unittest.TestCase):
    def test_sentence_when_absent_in_md_and_html(self):
        ctx = minimal_ctx(present=False)
        md = report.render_md(ctx)
        html = report.render_html(ctx)
        self.assertIn(SENTENCE, md)
        self.assertIn("S3, DynamoDB item and SNS message", html)
        self.assertIn("management-only export", html)

    def test_sentence_absent_when_present(self):
        ctx = minimal_ctx(present=True)
        md = report.render_md(ctx)
        html = report.render_html(ctx)
        self.assertNotIn(SENTENCE, md)
        self.assertNotIn("management-only export", html)

    def test_scoped_numbers_unchanged_by_the_sentence(self):
        ctx = minimal_ctx(present=False)
        md = report.render_md(ctx)
        self.assertIn("50.00%", md)
        self.assertIn("2 of 4", md)



class InvertibilityTests(unittest.TestCase):
    """V14.0: conservative invertibility classification."""

    @staticmethod
    def ev(eid, name, source, role="role-01", error=None, read_only=False, cls="create"):
        return {"event_id": eid, "event_name": name, "event_source": source,
                "is_mutating": not read_only and error is None, "error_code": error,
                "event_class": "management", "mutation_class": cls,
                "principal": {"role_name": role, "type": "AssumedRole", "is_human": False}}

    def attribution(self, ids):
        return {"reasons_by_event": {i: "attributed" for i in ids}}

    def test_classes_a_b_c_d_u_and_sum(self):
        events = [
            self.ev("a", "AttachRolePolicy", "iam.amazonaws.com", "r1"),
            self.ev("b", "CreateBucket", "s3.amazonaws.com", "r2"),
            self.ev("c", "DeleteBucket", "s3.amazonaws.com", "r3"),
            self.ev("d", "ScheduleKeyDeletion", "kms.amazonaws.com", "r4"),
            self.ev("u", "SomeUnknownApi", "ec2.amazonaws.com", "r5"),
        ]
        with mock.patch.dict(reversibility.TABLE, {
                ("iam.amazonaws.com", "AttachRolePolicy"): ("A", "test fixture"),
                ("kms.amazonaws.com", "ScheduleKeyDeletion"): ("D", "test fixture")}):
            rev = reversibility.summarize(self.attribution([e["event_id"] for e in events]), events)
        self.assertEqual(rev["counts"], {"A": 1, "B": 1, "C": 1, "D": 1, "U": 1})
        self.assertEqual(rev["total"], 5)
        self.assertEqual(sum(rev["counts"].values()), rev["total"])
        self.assertEqual({r["event_name"] for r in rev["rows"]},
                         {"AttachRolePolicy", "CreateBucket", "DeleteBucket",
                          "ScheduleKeyDeletion", "SomeUnknownApi"})
        self.assertEqual(rev["removed_unknown"], 2)  # C + D only
        self.assertEqual(rev["unclassified"], 1)

    def test_failed_and_read_only_are_excluded(self):
        events = [
            self.ev("ok", "CreateBucket", "s3.amazonaws.com"),
            self.ev("err", "DeleteBucket", "s3.amazonaws.com", error="AccessDenied"),
            self.ev("ro", "GetObject", "s3.amazonaws.com", read_only=True),
        ]
        rev = reversibility.summarize(self.attribution(["ok", "err", "ro"]), events)
        self.assertEqual(rev["total"], 1)
        self.assertEqual(rev["counts"]["B"], 1)
        self.assertEqual([r["role"] for r in rev["rows"]], ["role-01"])

    def test_unknown_is_u_and_create_is_not_a(self):
        rev = reversibility.summarize(self.attribution(["x"]),
                                      [self.ev("x", "MakeTea", "iot.amazonaws.com")])
        self.assertEqual(rev["counts"]["U"], 1)
        for (src, name), (cls, _ev) in reversibility.TABLE.items():
            with self.subTest(name=name):
                if name.startswith(("Create", "Put", "Update", "Modify", "Delete")):
                    self.assertNotEqual(cls, "A", f"{src}/{name} must not be A")
                if name.startswith("Delete"):
                    self.assertEqual(cls, "C", f"{src}/{name} should be C")

    def test_table_integrity(self):
        self.assertTrue(reversibility.TABLE)
        for key, entry in reversibility.TABLE.items():
            with self.subTest(key=key):
                self.assertIsInstance(key, tuple)
                self.assertEqual(len(key), 2)
                cls, evidence = entry
                self.assertIn(cls, ("A", "B", "C", "D"))
                self.assertTrue(evidence and "real export" in evidence or "docs" in evidence)

    def test_md_html_section_and_no_banned_words(self):
        events = [self.ev("b", "CreateBucket", "s3.amazonaws.com"),
                  self.ev("c", "DeleteTopic", "sns.amazonaws.com")]
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 2, "non_human_mutating": 2,
                    "candidate_role_count": 1, "reason_counts": {"attributed": 2},
                    "reasons_by_event": {"b": "attributed", "c": "attributed"},
                    "agent_roles": ["role-01"]}
        ctx = report.build(attr_doc, {"data_events": {"present": True}, "warnings": [],
                                      "limitations": [], "window": {}, "regions": ["us-east-1"],
                                      "management_events": {"count": 2, "complete": True}},
                           events)
        md = report.render_md(ctx)
        html = report.render_html(ctx)
        self.assertIn("Invertibility of attributed changes", md)
        self.assertIn("Invertibility of attributed changes", html)
        for banned in ("undo", "reversible", "rollback", "restore"):
            self.assertNotIn(banned, md.lower(), banned)
            self.assertNotIn(banned, html.lower(), banned)
        self.assertIn("1 of 2 agent changes involve resources whose contents or prior state", md)
        self.assertIn("classified per event, not net state", md.lower())

    def test_classification_does_not_change_numbers(self):
        events = [self.ev("b", "CreateBucket", "s3.amazonaws.com")]
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 1, "non_human_mutating": 1,
                    "candidate_role_count": 0, "reason_counts": {"attributed": 1},
                    "reasons_by_event": {"b": "attributed"}, "agent_roles": ["role-01"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"],
               "management_events": {"count": 1, "complete": True}}
        before_attr = json.dumps(attr_doc, sort_keys=True)
        before_events = json.dumps(events, sort_keys=True)
        ctx = report.build(attr_doc, cov, events)
        self.assertEqual(json.dumps(attr_doc, sort_keys=True), before_attr)
        self.assertEqual(json.dumps(events, sort_keys=True), before_events)
        self.assertEqual(ctx["attribution"]["coverage"], "1.0000")
        self.assertEqual(ctx["attribution"]["attributed_to_named_agent"], 1)

    def test_action_sentence_cases(self):
        cases = [
            (0, 0, 0, "No attributed agent changes in scope."),
            (0, 8, 0, "None of the 8 agent changes involve resources"),
            (0, 8, 2, "No classified agent change involves a resource"),
            (3, 8, 2, "At least 3 of 8 agent changes involve resources"),
            (3, 8, 0, "3 of 8 agent changes involve resources"),
        ]
        for n, m, u, want in cases:
            with self.subTest(n=n, m=m, u=u):
                s = reversibility.action_sentence(
                    {"removed_unknown": n, "total": m, "unclassified": u})
                self.assertIn(want, s)
                if n == 0:
                    self.assertNotIn("Consider enabling", s)

    def test_event_names_are_data_not_prose(self):
        # A real event name may contain a word from the prose ban list (RestoreTable is factual).
        events = [self.ev("x", "RestoreTable", "dynamodb.amazonaws.com")]
        rev = reversibility.summarize(self.attribution(["x"]), events)
        self.assertEqual(rev["total"], 1)
        self.assertEqual(rev["rows"][0]["event_name"], "RestoreTable")
        static = " ".join(rev["notes"]) + " " + reversibility.action_sentence(rev) + " " + " ".join(rev["labels"].values())
        for banned in ("undo", "reversible", "rollback", "restore"):
            self.assertNotIn(banned, static.lower(), banned)

    def test_missing_readonly_handling(self):
        def rec(eid, name, ro="omit"):
            e = {"eventVersion": "1.09", "eventID": eid, "eventTime": "2026-12-12T00:00:00Z",
                 "eventSource": "s3.amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
                 "eventCategory": "Management",
                 "userIdentity": {"type": "AssumedRole",
                                  "arn": "arn:aws:sts::000000000000:assumed-role/agent-alpha/s1",
                                  "sessionContext": {"sessionIssuer": {"userName": "agent-alpha"}}}}
            if ro != "omit":
                e["readOnly"] = ro
            return e
        parsed = parser.normalise([rec("m", "CreateBucket"), rec("r", "GetObject"),
                                   rec("t", "CreateBucket", ro=True)], {})
        by = {e["event_id"]: e for e in parsed["events"]}
        self.assertTrue(by["m"]["is_mutating"])       # missing readOnly + mutating name
        self.assertFalse(by["r"]["is_mutating"])      # missing readOnly + read name
        self.assertFalse(by["t"]["is_mutating"])      # readOnly true

    def test_scoped_mode_population_matches_scoped_numerator(self):
        fixture = REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json"
        agents = REPO / "tests" / "fixtures" / "t1_shape" / "agents.yml"
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            env = dict(__import__("os").environ, PYTHONPATH=str(SRC))
            r = subprocess.run([sys.executable, "-m", "whodid", "analyze", str(fixture),
                                "--agents", str(agents), "--exclude-plumbing",
                                "--out", str(out)], capture_output=True, text=True,
                               env=env, cwd=str(REPO), timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            attr_doc = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            md = (out / "report.md").read_text(encoding="utf-8")
            sec = md.split("Invertibility of attributed changes", 1)[1].split("##", 1)[0]
            self.assertIn(f"**Total** | **attributed agent changes in scope** | **{attr_doc['attributed_to_named_agent']}**", sec)

    def test_html_escapes_event_name_and_role(self):
        events = [self.ev("x", "<script>alert(1)</script>", "s3.amazonaws.com")]
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 1, "non_human_mutating": 1,
                    "candidate_role_count": 0, "reason_counts": {"attributed": 1},
                    "reasons_by_event": {"x": "attributed"}, "agent_roles": ["role-01"]}
        ctx = report.build(attr_doc, {"data_events": {"present": True}, "warnings": [],
                                      "limitations": [], "window": {}, "regions": ["us-east-1"],
                                      "management_events": {"count": 1, "complete": True}}, events)
        html = report.render_html(ctx)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_candidate_mode_has_no_rows(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            fixture = REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json"
            env = dict(__import__("os").environ, PYTHONPATH=str(SRC))
            r = subprocess.run([sys.executable, "-m", "whodid", "analyze", str(fixture),
                                "--out", str(out)], capture_output=True, text=True,
                               env=env, cwd=str(REPO), timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            sec = md.split("Invertibility of attributed changes", 1)[1].split("##", 1)[0]
            self.assertNotIn(" by `", sec)
            self.assertNotIn("AgentAlpha", sec)

    def test_redacted_rows_use_alias(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            fixture = REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json"
            agents = REPO / "tests" / "fixtures" / "t1_shape" / "agents.yml"
            env = dict(__import__("os").environ, PYTHONPATH=str(SRC))
            r = subprocess.run([sys.executable, "-m", "whodid", "analyze", str(fixture),
                                "--agents", str(agents), "--redact", "--exclude-plumbing",
                                "--out", str(out)], capture_output=True, text=True,
                               env=env, cwd=str(REPO), timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            sec = md.split("Invertibility of attributed changes", 1)[1].split("##", 1)[0]
            self.assertIn("role-0", sec)
            self.assertNotIn("AgentAlpha", sec)
            self.assertNotIn("AgentBeta", sec)

    def test_population_equals_numerator_on_mixed_events(self):
        raw = []
        def rec(eid, name="CreateBucket", cat="Management", ro="omit", err=None):
            e = {"eventVersion": "1.09", "eventID": eid, "eventTime": "2026-12-12T00:00:00Z",
                 "eventSource": "s3.amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
                 "eventCategory": cat,
                 "userIdentity": {"type": "AssumedRole",
                                  "arn": "arn:aws:sts::000000000000:assumed-role/agent-alpha/s1",
                                  "sessionContext": {"sessionIssuer": {"userName": "agent-alpha"}}}}
            if ro != "omit":
                e["readOnly"] = ro
            if err:
                e["errorCode"] = err
            return e
        raw = [rec("a"), rec("b", name="DeleteBucket"), rec("c", err="AccessDenied"),
               rec("d", cat="Data"), rec("e", ro=True), rec("f", ro="omit")]
        parsed = parser.normalise(raw, {})
        attr_doc = attr.compute(parsed["events"], ["agent-alpha"])
        rev = reversibility.summarize(attr_doc, parsed["events"])
        self.assertEqual(rev["total"], attr_doc["attributed_to_named_agent"])
        self.assertEqual(rev["total"], 3)  # a, b, f; c failed, d data class, e read-only
        self.assertEqual(sum(rev["counts"].values()), rev["total"])

    def test_artifacts_bytes_unchanged(self):
        fixture = REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json"
        agents = REPO / "tests" / "fixtures" / "t1_shape" / "agents.yml"
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            env = dict(__import__("os").environ, PYTHONPATH=str(SRC))
            r = subprocess.run([sys.executable, "-m", "whodid", "analyze", str(fixture),
                                "--agents", str(agents), "--out", str(out)],
                               capture_output=True, text=True, env=env, cwd=str(REPO), timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            recs, meta, manifest = parser.load_source(fixture)
            parsed = parser.normalise(recs, meta, manifest)
            mean = attr.compute(parsed["events"], attr.load_agents(agents))
            self.assertEqual((out / "attribution.json").read_text(encoding="utf-8"),
                             json.dumps(mean, indent=2, sort_keys=True) + "\n")
            self.assertEqual((out / "coverage.json").read_text(encoding="utf-8"),
                             json.dumps(parsed["coverage"], indent=2, sort_keys=True) + "\n")

    def test_candidate_mode_block_has_no_percentage(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            fixture = REPO / "tests" / "fixtures" / "t1_shape" / "cloudtrail.json"
            env = dict(__import__("os").environ, PYTHONPATH=str(SRC))
            r = subprocess.run([sys.executable, "-m", "whodid", "analyze", str(fixture),
                                "--out", str(out)], capture_output=True, text=True,
                               env=env, cwd=str(REPO), timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("Invertibility of attributed changes", md)
            self.assertNotIn("%", md)



if __name__ == "__main__":
    unittest.main()
