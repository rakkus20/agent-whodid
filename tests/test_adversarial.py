"""Adversarial tests for the post-build fixes.

Run:  python -m unittest tests.test_adversarial -v
"""

from __future__ import annotations

import gzip
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SRC = REPO / "src"
ORACLE = HERE / "oracle" / "cases.json"
PY = sys.executable
sys.path.insert(0, str(SRC))

from whodid import attribution as attr  # noqa: E402
from whodid import cli as cli  # noqa: E402
from whodid import parse as parser  # noqa: E402


def _event(eid, role, session, source, name, mclass, when,
           human=False, service=False, category="Management", extra=None):
    if service:
        ident = {"type": "AWSService", "invokedBy": "elasticloadbalancing.amazonaws.com"}
    elif human:
        ident = {"type": "AssumedRole",
                 "arn": "arn:aws:sts::1:assumed-role/AWSReservedSSO_Admin/alice",
                 "sessionContext": {"sessionIssuer": {"userName": "AWSReservedSSO_Admin"}}}
    else:
        ident = {"type": "AssumedRole",
                 "arn": f"arn:aws:sts::1:assumed-role/{role}/{session}" if session
                 else f"arn:aws:sts::1:assumed-role/{role}/",
                 "accessKeyId": "ASIAEXAMPLEKEY12345",
                 "sessionContext": {"sessionIssuer": {"userName": role}}}
    ev = {"eventVersion": "1.09", "eventID": eid, "eventTime": when,
          "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
          "recipientAccountId": "1", "eventCategory": category,
          "readOnly": mclass is None, "userIdentity": ident}
    if mclass:
        ev["mutationClass"] = mclass
    if extra:
        ev["requestParameters"] = extra
    return ev


def _from_case(case):
    out = []
    for e in case["events"]:
        out.append(_event(e["id"], e.get("role", ""), e.get("session", ""),
                          e.get("source", "s3.amazonaws.com"), e.get("name", "PutObject"),
                          e.get("class"), e["t"], human=e.get("human", False),
                          service=e.get("service", False)))
    return out


class OracleTests(unittest.TestCase):
    """Hand-computed expectations. If these fail, the rule changed, not the test."""

    def test_oracle_cases(self):
        doc = json.loads(ORACLE.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(doc["cases"]), 5)
        for case in doc["cases"]:
            with self.subTest(case=case["name"]):
                parsed = parser.normalise(_from_case(case), {})
                got = attr.compute(parsed["events"], case["agents"])
                exp = case["expect"]
                self.assertEqual(got["non_human_mutating"], exp["non_human"])
                self.assertEqual(got["attributed_to_named_agent"], exp["attributed"])
                for reason, count in exp["reasons"].items():
                    self.assertEqual(got["reason_counts"][reason], count, reason)
                total = got["attributed_to_named_agent"] + sum(got["reason_counts"].values())
                self.assertEqual(total, exp["non_human"], "reasons must account for every non-human event")


class SeedSweepTests(unittest.TestCase):
    def test_every_scenario_matches_truth_across_seeds_1_to_50(self):
        from whodid import gen as generator
        checked = 0
        for scenario in generator.SCENARIOS:
            for seed in range(1, 51):
                with self.subTest(scenario=scenario, seed=seed):
                    b = generator.generate(scenario, seed)
                    parsed = parser.normalise(b["records"], b["meta"])
                    got = attr.compute(parsed["events"], b["truth"]["agent_roles"])
                    self.assertEqual(got["coverage"], b["truth"]["coverage"])
                    self.assertEqual(got["reason_counts"], b["truth"]["reason_counts"])
                    checked += 1
        self.assertEqual(checked, 200)


class IngestionTests(unittest.TestCase):
    def _write_tree(self, root: Path):
        d = root / "AWSLogs" / "123456789012" / "CloudTrail" / "us-east-1" / "2026" / "11" / "01"
        d.mkdir(parents=True)
        recs = [_event("g1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                       "2026-11-01T00:00:00Z"),
                _event("g2", "shared-ops", "s9", "s3.amazonaws.com", "PutObject", "create",
                       "2026-11-01T00:01:00Z")]
        payload = json.dumps({"Records": recs}).encode()
        (d / "123_CloudTrail_us-east-1_20261101T0000Z.json.gz").write_bytes(gzip.compress(payload))
        return root

    def test_nested_gz_tree_is_ingested(self):
        with tempfile.TemporaryDirectory() as d:
            root = self._write_tree(Path(d))
            records, meta, manifest = parser.load_source(root)
            self.assertEqual(len(records), 2)
            self.assertEqual(manifest["input_files"], 1)
            self.assertTrue(manifest["files"][0]["path"].endswith(".json.gz"))
            self.assertRegex(manifest["root_sha256"], r"^[0-9a-f]{64}$")

    def test_bom_file_and_eventversion_first_jsonl(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            ev = _event("b1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                        "2026-11-01T00:00:00Z")
            line = json.dumps(ev, sort_keys=True)
            (p / "with-bom.jsonl").write_text("\ufeff" + line + "\n", encoding="utf-8")
            records, _, manifest = parser.load_source(p)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["eventID"], "b1")

    def test_one_bad_line_is_counted_not_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            ev = _event("x1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                        "2026-11-01T00:00:00Z")
            (p / "mixed.jsonl").write_text(json.dumps(ev) + "\n{not json}\n", encoding="utf-8")
            records, _, manifest = parser.load_source(p)
            self.assertEqual(len(records), 1)
            self.assertEqual(manifest["bad_lines"], 1)

    def test_zero_events_fails_loudly(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "empty.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(SystemExit):
                parser.load_source(p)


class LookupEventsTests(unittest.TestCase):
    """AWS CLI lookup-events JSON wrapper; fixture derives from T1_second shapes.

    The fixture is synthetic: event shapes follow T1_second, while identities,
    account IDs, session names and resource names are replaced.
    """

    FIXTURE = REPO / "tests" / "fixtures" / "lookup_events_t1_second.json"

    def test_lookup_events_unwraps_string_and_object_and_dedups(self):
        records, meta, manifest = parser.load_source(self.FIXTURE)
        self.assertEqual(len(records), 9)
        self.assertEqual(manifest["total_events"], 9)
        self.assertEqual(manifest["bad_lines"], 0)
        self.assertEqual(manifest["files"][0]["events"], 9)
        self.assertEqual(records[0]["eventName"], "CreateBucket")
        self.assertEqual(records[6]["eventName"], "CreateLogStream")
        self.assertIsInstance(records[6]["userIdentity"], dict)
        parsed = parser.normalise(records, meta, manifest)
        self.assertEqual(len(parsed["events"]), 8)
        self.assertEqual(parsed["coverage"]["duplicate_events"], 1)
        self.assertEqual(parsed["coverage"]["excluded_error_events"], 1)
        self.assertEqual(parsed["coverage"]["management_events"]["count"], 7)
        self.assertEqual(len({e["event_id"] for e in parsed["events"]}), 8)
        self.assertTrue(any("NextToken" in w and "paginated" in w and "truncated" in w
                            for w in parsed["coverage"]["warnings"]),
                        parsed["coverage"]["warnings"])

    def test_lookup_wrapper_matches_records_shape(self):
        data = json.loads(self.FIXTURE.read_text(encoding="utf-8"))
        inner = []
        for item in data["Events"]:
            raw = item["CloudTrailEvent"]
            inner.append(json.loads(raw) if isinstance(raw, str) else raw)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "records.json"
            p.write_text(json.dumps({"Records": inner}), encoding="utf-8")
            records_lookup, _, manifest_lookup = parser.load_source(self.FIXTURE)
            records_records, _, manifest_records = parser.load_source(p)
            self.assertEqual(len(records_lookup), len(records_records))
            one = parser.normalise(records_lookup, {}, manifest_lookup)
            two = parser.normalise(records_records, {}, manifest_records)
            self.assertEqual([e["event_id"] for e in one["events"]],
                             [e["event_id"] for e in two["events"]])
            self.assertEqual(one["coverage"]["duplicate_events"],
                             two["coverage"]["duplicate_events"])
            self.assertEqual(one["coverage"]["excluded_error_events"],
                             two["coverage"]["excluded_error_events"])
            self.assertEqual(one["coverage"]["management_events"]["count"],
                             two["coverage"]["management_events"]["count"])

    def test_malformed_lookup_entries_are_counted_not_fatal(self):
        data = json.loads(self.FIXTURE.read_text(encoding="utf-8"))
        valid_string = data["Events"][0]["CloudTrailEvent"]
        valid_object = data["Events"][6]["CloudTrailEvent"]
        self.assertIsInstance(valid_string, str)
        self.assertIsInstance(valid_object, dict)
        payload = {"Events": [
            {"CloudTrailEvent": valid_string},
            {"EventId": "missing-cloudtrail-event"},
            {"CloudTrailEvent": "{not valid json"},
            {"CloudTrailEvent": 42},
            "not-an-object",
            {"CloudTrailEvent": {}},
            {"CloudTrailEvent": valid_object},
        ]}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "lookup.json"
            p.write_text(json.dumps(payload), encoding="utf-8")
            records, _, manifest = parser.load_source(p)
            self.assertEqual(len(records), 2)
            self.assertEqual(manifest["total_events"], 2)
            self.assertEqual(manifest["bad_lines"], 5)
            self.assertEqual(manifest["files"][0]["events"], 2)

    def test_bare_array_of_wrappers_unwraps(self):
        data = json.loads(self.FIXTURE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "events.json"
            p.write_text(json.dumps(data["Events"]), encoding="utf-8")
            records, _, manifest = parser.load_source(p)
            self.assertEqual(len(records), 9)
            self.assertEqual(manifest["total_events"], 9)
            self.assertEqual(manifest["bad_lines"], 0)

    def test_jsonl_wrappers_unwrap(self):
        data = json.loads(self.FIXTURE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "events.jsonl"
            p.write_text("".join(json.dumps(item) + "\n" for item in data["Events"]),
                         encoding="utf-8")
            records, _, manifest = parser.load_source(p)
            self.assertEqual(len(records), 9)
            self.assertEqual(manifest["total_events"], 9)
            self.assertEqual(manifest["bad_lines"], 0)

    def test_non_list_events_is_counted_bad(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "lookup.json"
            p.write_text(json.dumps({"Events": {"not": "a list"}}), encoding="utf-8")
            records, _, manifest = parser.load_source(p, allow_empty=True)
            self.assertEqual(records, [])
            self.assertEqual(manifest["bad_lines"], 1)


class VerifyTests(unittest.TestCase):
    def _demo(self, tmp: str) -> Path:
        out = Path(tmp) / "run"
        env = dict(os.environ, PYTHONPATH=str(SRC))
        r = subprocess.run([PY, "-m", "whodid", "demo", "--out", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out

    def _verify(self, out: Path):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        return subprocess.run([PY, "-m", "whodid", "verify", str(out)],
                              capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)

    def test_coherent_edit_of_all_three_numbers_fails(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            a = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            new_num = a["non_human_mutating"]  # claim everything is attributed
            a["attributed_to_named_agent"] = new_num
            a["coverage"] = "%.4f" % (new_num / a["non_human_mutating"])
            (out / "attribution.json").write_text(json.dumps(a, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            r = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            r["numerator"] = new_num
            r["value"] = a["coverage"]
            (out / "receipt.json").write_text(json.dumps(r, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0, v.stdout)
            self.assertIn("recompute_mismatch", v.stdout)

    def test_edited_report_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            p = out / "report.html"
            p.write_text(p.read_text(encoding="utf-8").replace("whodid report", "whodid report (edited)"),
                         encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("artifact_mismatch", v.stdout)

    def test_deleted_truth_does_not_hide_a_bad_number(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            (out / "truth.json").unlink()
            a = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            a["coverage"] = "0.4242"
            (out / "attribution.json").write_text(json.dumps(a, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("artifact_mismatch", v.stdout)

    def test_edited_agents_file_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            ap = out / "agents.yml"
            ap.write_text(ap.read_text(encoding="utf-8") + "  - injected-role\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("agents_mismatch", v.stdout)

    def test_verify_works_on_a_directory_input(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            r = self._verify(out)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertTrue(json.loads(r.stdout)["recomputed"])


class PrivacyTests(unittest.TestCase):
    def test_near_miss_secret_keys_are_redacted(self):
        ev = _event("p1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                    "2026-11-01T00:00:00Z",
                    extra={"DB_PASSWORD": "s3cr3t-value", "apiKey": "abc123def456",
                           "SecretString": "{\"k\":\"v\"}", "masterUserPassword": "pw",
                           "bucketName": "prod-logs"})
        parsed = parser.normalise([ev], {})
        blob = json.dumps(parsed)
        for secret in ("s3cr3t-value", "abc123def456", "masterUserPassword"):
            self.assertNotIn(secret, blob)
        red = parsed["coverage"]["redacted"]
        self.assertGreaterEqual(red.get("secret_fields", 0), 4, red)
        # Only the allowlisted parameter survives.
        self.assertEqual(parsed["events"][0]["request_parameters"], {"bucketName": "prod-logs"})

    def test_pem_and_jwt_values_are_redacted(self):
        ev = _event("p2", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                    "2026-11-01T00:00:00Z",
                    extra={"note": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
                           "blob": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"})
        parsed = parser.normalise([ev], {})
        blob = json.dumps(parsed)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", blob)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", blob)
        red = parsed["coverage"]["redacted"]
        self.assertTrue(red.get("secret_values_pem") or red.get("secret_values_jwt"), red)

    def test_hostile_event_names_are_sanitised_in_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            env = dict(os.environ, PYTHONPATH=str(SRC))
            subprocess.run([PY, "-m", "whodid", "demo", "--out", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
            cov = json.loads((out / "coverage.json").read_text(encoding="utf-8"))
            cov["unrecognised_event_names"] = [
                "<script>alert(1)</script>", "A" * 200, "ok:Name-1", "sp ace", "λambda"]
            (out / "coverage.json").write_text(json.dumps(cov, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            subprocess.run([PY, "-m", "whodid", "bundle", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
            bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
            names = bundle["unrecognised_event_names"]
            self.assertLessEqual(len(names), 50)
            for n in names:
                self.assertRegex(n, r"^[A-Za-z0-9_.:-]{1,64}$")

    def test_no_outbound_socket_during_a_full_run(self):
        original = socket.socket
        def boom(*a, **k):
            raise AssertionError("network access attempted")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(socket, "socket", boom):
            rc = cli.main(["demo", "--out", str(Path(d) / "run")])
            self.assertEqual(rc, 0)
            rc2 = cli.main(["verify", str(Path(d) / "run")])
            self.assertEqual(rc2, 0)
        self.assertIs(socket.socket, original)


class HonestyTests(unittest.TestCase):
    def test_candidate_mode_prints_no_percentage(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            env = dict(os.environ, PYTHONPATH=str(SRC))
            r = subprocess.run([PY, "-m", "whodid", "demo", "--out", str(out)],
                               capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
            self.assertEqual(r.returncode, 0, r.stderr)
            r2 = subprocess.run([PY, "-m", "whodid", "analyze", str(out / "trail.json"), "--out", str(Path(d) / "c")],
                                capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            md = (Path(d) / "c" / "report.md").read_text(encoding="utf-8")
            headline = md.split("## Findings")[0]
            self.assertIn("not computable", headline.lower())
            self.assertNotIn("%", headline, "candidate mode must not print a coverage percentage")

    def test_agents_yml_handles_bom_quotes_and_utf16(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "a.yml").write_text("\ufeffroles:\n  - \"agent-alpha\"\n  - 'agent-beta'\n", encoding="utf-8")
            self.assertEqual(attr.load_agents(p / "a.yml"), ["agent-alpha", "agent-beta"])
            (p / "b.yml").write_text("roles:\n  - agent-alpha\n", encoding="utf-16")
            self.assertEqual(attr.load_agents(p / "b.yml"), ["agent-alpha"])

    def test_empty_agents_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "empty.yml"
            p.write_text("roles:\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                attr.load_agents(p)

    def test_data_events_are_excluded_from_the_denominator(self):
        mgmt = _event("m1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                      "2026-11-01T00:00:00Z")
        data = _event("d1", "shared-ops", "s9", "s3.amazonaws.com", "PutObject", "create",
                      "2026-11-01T00:05:00Z", category="Data")
        parsed = parser.normalise([mgmt, data], {})
        self.assertTrue(parsed["coverage"]["data_events"]["present"])
        got = attr.compute(parsed["events"], ["agent-alpha"])
        self.assertEqual(got["non_human_mutating"], 1, "data events must not inflate the denominator")

    def test_region_warning_without_meta(self):
        ev = _event("r1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                    "2026-11-01T00:00:00Z")
        parsed = parser.normalise([ev], {})
        self.assertTrue(any("meta.json" in w for w in parsed["coverage"]["warnings"]))


class AgentsRetentionTests(unittest.TestCase):
    """A receipt that cannot be re-checked is not a receipt."""

    def _run(self, *args):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        return subprocess.run([PY, "-m", "whodid", *args], capture_output=True,
                              text=True, env=env, cwd=str(REPO), timeout=180)

    def test_analyze_with_agents_then_verify(self):
        with tempfile.TemporaryDirectory() as d:
            trail = Path(d) / "trail.json"
            ev = _event("z1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                        "2026-11-01T00:00:00Z")
            trail.write_text(json.dumps({"Records": [ev]}), encoding="utf-8")
            agents = Path(d) / "agents.yml"
            agents.write_text("roles:\n  - agent-alpha\n", encoding="utf-8")
            out = Path(d) / "out"

            r = self._run("analyze", str(trail), "--agents", str(agents), "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((out / "agents.yml").exists(), "agents.yml must be retained with the run")

            v = self._run("verify", str(out))
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
            self.assertTrue(json.loads(v.stdout)["recomputed"])


class VerifyDepthTests(unittest.TestCase):
    def _demo(self, tmp: str) -> Path:
        out = Path(tmp) / "run"
        env = dict(os.environ, PYTHONPATH=str(SRC))
        r = subprocess.run([PY, "-m", "whodid", "demo", "--out", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out

    def _verify(self, out: Path):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        return subprocess.run([PY, "-m", "whodid", "verify", str(out)],
                              capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)

    def test_stripped_artifact_list_fails(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            p = out / "receipt.json"
            r = json.loads(p.read_text(encoding="utf-8"))
            r["artifact_sha256"] = {k: v for k, v in r["artifact_sha256"].items() if k == "attribution.json"}
            p.write_text(json.dumps(r, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("artifact_sha256_incomplete", v.stdout)

    def test_edited_findings_fails(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            p = out / "findings.json"
            doc = json.loads(p.read_text(encoding="utf-8"))
            doc[0]["title"] = "an edited finding"
            p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("artifact_mismatch", v.stdout)

    def test_edited_bundle_numerator_fails(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            env = dict(os.environ, PYTHONPATH=str(SRC))
            subprocess.run([PY, "-m", "whodid", "bundle", str(out)], capture_output=True,
                           text=True, env=env, cwd=str(REPO), timeout=180)
            p = out / "bundle.json"
            b = json.loads(p.read_text(encoding="utf-8"))
            b["numerator"] = b["numerator"] + 1
            p.write_text(json.dumps(b, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("bundle_mismatch", v.stdout)


class AgentsValidationTests(unittest.TestCase):
    def test_inline_comment_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.yml"
            p.write_text("roles:\n  - agent-alpha  # our bot\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                attr.load_agents(p)

    def test_arn_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.yml"
            p.write_text("roles:\n  - arn:aws:iam::1:role/agent-alpha\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                attr.load_agents(p)


class RealShapeTests(unittest.TestCase):
    def test_auth_events_are_not_mutations_even_with_readonly_false(self):
        for name in ("AssumeRole", "ConsoleLogin", "GetSessionToken"):
            with self.subTest(name=name):
                ev = _event("x", "agent-alpha", "s1", "sts.amazonaws.com", name, "create",
                            "2026-11-01T00:00:00Z")
                ev["readOnly"] = False
                parsed = parser.normalise([ev], {})
                self.assertFalse(parsed["events"][0]["is_mutating"])

    def test_root_and_federated_are_human(self):
        root = {"type": "Root", "arn": "arn:aws:iam::1:root"}
        fed = {"type": "FederatedUser", "arn": "arn:aws:sts::1:federated-user/x",
               "sessionContext": {"sessionIssuer": {"type": "Federated", "userName": "corp"}}}
        for ident, label in ((root, "root"), (fed, "federated")):
            with self.subTest(kind=label):
                ev = {"eventID": "h1", "eventTime": "2026-11-01T00:00:00Z",
                      "eventSource": "s3.amazonaws.com", "eventName": "PutObject",
                      "readOnly": False, "userIdentity": ident}
                p = parser.normalise([ev], {})
                self.assertTrue(p["events"][0]["principal"]["is_human"])

    def test_web_identity_is_treated_as_human(self):
        ident = {"type": "AssumedRole",
                 "arn": "arn:aws:sts::1:assumed-role/oidc/x",
                 "sessionContext": {"sessionIssuer": {"type": "WebIdentity", "userName": "oidc"}}}
        ev = {"eventID": "w1", "eventTime": "2026-11-01T00:00:00Z",
              "eventSource": "s3.amazonaws.com", "eventName": "PutObject",
              "readOnly": False, "userIdentity": ident}
        p = parser.normalise([ev], {})
        self.assertTrue(p["events"][0]["principal"]["is_human"])

    def test_duplicate_event_ids_are_deduped(self):
        ev = _event("dup1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                    "2026-11-01T00:00:00Z")
        parsed = parser.normalise([ev, dict(ev)], {})
        self.assertEqual(len(parsed["events"]), 1)
        self.assertEqual(parsed["coverage"]["duplicate_events"], 1)

    def test_fanout_ignores_reads_when_deciding(self):
        # Two sessions with identical *mutations* but different reads must still fan out.
        base = "2026-11-01T00:00:00Z"
        m1 = _event("f1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create", base)
        m2 = _event("f2", "agent-alpha", "s2", "s3.amazonaws.com", "PutObject", "create",
                    "2026-11-01T00:00:30Z")
        r1 = _event("r1", "agent-alpha", "s1", "s3.amazonaws.com", "GetObject", None, base)
        parsed = parser.normalise([m1, m2, r1], {})
        got = attr.compute(parsed["events"], ["agent-alpha"])
        self.assertEqual(got["reason_counts"]["shared_session"], 2)


class ForgeryTests(unittest.TestCase):
    def _demo(self, tmp):
        out = Path(tmp) / "run"
        env = dict(os.environ, PYTHONPATH=str(SRC))
        r = subprocess.run([PY, "-m", "whodid", "demo", "--out", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out

    def _verify(self, out, *extra):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        return subprocess.run([PY, "-m", "whodid", "verify", str(out), *extra],
                              capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)

    def test_coherent_numeric_edit_fails(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            r = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            r["numerator"] = r["denominator"]
            r["value"] = "1.0000"
            (out / "receipt.json").write_text(json.dumps(r, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("receipt_field_mismatch", v.stdout)

    def test_stripping_both_artifact_fields_fails(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            r = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            r.pop("artifacts_expected", None)
            r.pop("artifact_sha256", None)
            (out / "receipt.json").write_text(json.dumps(r, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("artifacts_expected_mismatch", v.stdout)

    def test_deleted_bundle_fails_when_receipt_records_one(self):
        with tempfile.TemporaryDirectory() as d:
            out = self._demo(d)
            env = dict(os.environ, PYTHONPATH=str(SRC))
            subprocess.run([PY, "-m", "whodid", "bundle", str(out)], capture_output=True,
                           text=True, env=env, cwd=str(REPO), timeout=180)
            (out / "bundle.json").unlink()
            v = self._verify(out)
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("bundle_missing", v.stdout)


class CandidateReportTests(unittest.TestCase):
    def test_candidate_report_and_html_have_no_percentage_or_human_blame(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            env = dict(os.environ, PYTHONPATH=str(SRC))
            subprocess.run([PY, "-m", "whodid", "demo", "--out", str(out)],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
            subprocess.run([PY, "-m", "whodid", "analyze", str(out / "trail.json"),
                            "--out", str(Path(d) / "c")], capture_output=True, text=True,
                           env=env, cwd=str(REPO), timeout=180)
            run = Path(d) / "c"
            md = (run / "report.md").read_text(encoding="utf-8")
            html = (run / "report.html").read_text(encoding="utf-8")
            for doc, label in ((md, "md"), (html, "html")):
                low = doc.lower()
                self.assertIn("not computable", low, label)
                self.assertNotIn("human did it", low, label)
                self.assertNotIn("log blame", low, label)
            # The headline must not carry a coverage percentage.
            self.assertNotIn("%", md.split("## What this export cannot show")[0])

    def test_unused_roles_are_a_count_in_the_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            env = dict(os.environ, PYTHONPATH=str(SRC))
            trail = out.parent / "t.json"
            ev = _event("u1", "agent-alpha", "s1", "s3.amazonaws.com", "PutObject", "create",
                        "2026-11-01T00:00:00Z")
            trail.write_text(json.dumps({"Records": [ev]}), encoding="utf-8")
            agents = out.parent / "a.yml"
            agents.write_text("roles:\n  - agent-alpha\n  - never-seen\n", encoding="utf-8")
            subprocess.run([PY, "-m", "whodid", "analyze", str(trail), "--agents", str(agents),
                            "--out", str(out)], capture_output=True, text=True, env=env,
                           cwd=str(REPO), timeout=180)
            subprocess.run([PY, "-m", "whodid", "bundle", str(out)], capture_output=True,
                           text=True, env=env, cwd=str(REPO), timeout=180)
            bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["unused_agent_role_count"], 1)
            self.assertNotIn("never-seen", json.dumps(bundle))


class IdentityShapeTests(unittest.TestCase):
    def test_identity_types_are_human(self):
        for t in ("WebIdentityUser", "SAMLUser", "IdentityCenterUser", "AWSIdentityCenterUser"):
            with self.subTest(t=t):
                ev = {"eventID": f"i-{t}", "eventTime": "2026-11-01T00:00:00Z",
                      "eventSource": "s3.amazonaws.com", "eventName": "PutObject",
                      "readOnly": False, "userIdentity": {"type": t, "arn": "arn:aws:x"}}
                p = parser.normalise([ev], {})
                self.assertTrue(p["events"][0]["principal"]["is_human"])

    def test_console_login_is_not_mutating_even_with_readonly_false(self):
        ev = _event("c1", "", "", "signin.amazonaws.com", "ConsoleLogin", "create",
                    "2026-11-01T00:00:00Z", human=True)
        ev["readOnly"] = False
        p = parser.normalise([ev], {})
        self.assertFalse(p["events"][0]["is_mutating"])

    def test_iam_permission_buckets(self):
        cases = {"PutUserPolicy": "permission", "CreateRole": "permission",
                 "UpdateAssumeRolePolicy": "permission", "SetDefaultPolicyVersion": "permission",
                 "EnableMFADevice": "permission", "DisableMFADevice": "permission",
                 "DeleteRole": "delete"}
        for name, expected in cases.items():
            with self.subTest(name=name):
                ev = _event("p", "agent-alpha", "s1", "iam.amazonaws.com", name, "create",
                            "2026-11-01T00:00:00Z")
                p = parser.normalise([ev], {})
                self.assertEqual(p["events"][0]["mutation_class"], expected, name)


class FinalHardeningTests(unittest.TestCase):
    """Bundle hash and receipt key-set bypasses found by Cowork."""

    def _run(self, args):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(SRC)
        return subprocess.run([PY, *args], cwd=REPO, env=env,
                              capture_output=True, text=True, timeout=120)

    def _demo_with_bundle(self, td):
        out = Path(td) / "demo"
        r = self._run(["-m", "whodid", "demo", "--out", str(out)])
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        r = self._run(["-m", "whodid", "bundle", str(out)])
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        return out

    def test_bundle_without_receipt_hash_fails(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._demo_with_bundle(td)
            rp = out / "receipt.json"
            receipt = json.loads(rp.read_text(encoding="utf-8-sig"))
            receipt.pop("bundle_sha256", None)
            rp.write_text(json.dumps(receipt), encoding="utf-8")
            r = self._run(["-m", "whodid", "verify", str(out)])
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("bundle_unrecorded", r.stdout + r.stderr)

    def test_dropped_receipt_key_fails(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._demo_with_bundle(td)
            rp = out / "receipt.json"
            receipt = json.loads(rp.read_text(encoding="utf-8-sig"))
            receipt.pop("value", None)
            rp.write_text(json.dumps(receipt), encoding="utf-8")
            r = self._run(["-m", "whodid", "verify", str(out)])
            self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("receipt_key_set_mismatch", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
