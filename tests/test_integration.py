"""End-to-end integration: bundle, receipt, verify, launch packet, packaging.

Run:  python -m unittest tests.test_integration -v
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
import venv
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SRC = REPO / "src"
PY = sys.executable

sys.path.insert(0, str(SRC))

import whodid  # noqa: E402
from whodid import BUILD_ID, __version__  # noqa: E402
from whodid import attribution as attr  # noqa: E402
from whodid import asff  # noqa: E402
from whodid import parse as parser  # noqa: E402
from whodid import report as reporter  # noqa: E402

# Patterns that must never appear in a shareable bundle.
RAW_PATTERNS = {
    "arn": r"arn:aws:",
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "account_id": r"123456789012",
    "session_name": r"s-alpha-1|s-beta-1|s-shared-1|s-loop|dup-1|dup-2",
    "object_key": r"prod-logs",
    "secret_value": r"hunter2|not-a-real-secret",
    "access_key": r"ASIA[A-Z0-9]{10,}",
}


def _env(**extra):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.update(extra)
    return env


def run(args, cwd=None, env=None):
    return subprocess.run(args, cwd=str(cwd or REPO), capture_output=True, text=True,
                          env=env or _env(), timeout=300)


def whodid(*args, cwd=None):
    env = _env(PYTHONPATH=str(SRC))
    return run([PY, "-m", "whodid", *args], cwd=cwd, env=env)


class RoundTripTests(unittest.TestCase):
    def test_demo_analyze_bundle_receipt_verify(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            r = whodid("demo", "--out", str(out), "--scenario", "shared-role", "--seed", "7")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(json.loads(r.stdout)["matches_truth"])

            b = whodid("bundle", str(out))
            self.assertEqual(b.returncode, 0, b.stderr)
            self.assertTrue((out / "bundle.json").exists())

            c = whodid("receipt", str(out))
            self.assertEqual(c.returncode, 0, c.stderr)

            v = whodid("verify", str(out))
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
            payload = json.loads(v.stdout)
            self.assertTrue(payload["input_verified"])
            self.assertEqual(payload["problems"], [])

    def test_bundle_carries_no_raw_identifiers(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            self.assertEqual(whodid("demo", "--out", str(out)).returncode, 0)
            self.assertEqual(whodid("bundle", str(out)).returncode, 0)
            text = (out / "bundle.json").read_text(encoding="utf-8")
            for name, pattern in RAW_PATTERNS.items():
                with self.subTest(pattern=name):
                    self.assertIsNone(re.search(pattern, text),
                                      f"bundle.json leaks {name}: {re.search(pattern, text)}")
            doc = json.loads(text)
            for required in ("coverage", "denominator", "reason_counts",
                             "unrecognised_event_names", "coverage_gaps",
                             "input_root_sha256", "build_id", "not_proven"):
                self.assertIn(required, doc)
            self.assertIsInstance(doc["denominator"], int)

    def test_receipt_has_limits_and_no_anchoring(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            self.assertEqual(whodid("demo", "--out", str(out)).returncode, 0)
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["schema"], "whodid-receipt/0.2")
            self.assertEqual(receipt["anchoring"], "none")
            self.assertTrue(receipt["not_proven"])
            self.assertIn("authority_not_observed", receipt["not_proven"])
            self.assertRegex(receipt["input_manifest"]["root_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(receipt["issued_at"], r"^\d{4}-\d{2}-\d{2}T")

    def test_tampered_bundle_fails_verify(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            self.assertEqual(whodid("demo", "--out", str(out)).returncode, 0)
            self.assertEqual(whodid("bundle", str(out)).returncode, 0)
            bp = out / "bundle.json"
            doc = json.loads(bp.read_text(encoding="utf-8"))
            doc["coverage"] = "0.9999"
            bp.write_text(json.dumps(doc), encoding="utf-8")
            v = whodid("verify", str(out))
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("bundle_mismatch", v.stdout)

    def test_tampered_receipt_fails_verify(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            self.assertEqual(whodid("demo", "--out", str(out)).returncode, 0)
            rp = out / "receipt.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["value"] = "0.1111"
            rp.write_text(json.dumps(doc), encoding="utf-8")
            v = whodid("verify", str(out))
            self.assertNotEqual(v.returncode, 0)
            self.assertTrue("receipt_field_mismatch" in v.stdout or "arithmetic_mismatch" in v.stdout, v.stdout)

    def test_stripping_limits_fails_verify(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "run"
            self.assertEqual(whodid("demo", "--out", str(out)).returncode, 0)
            rp = out / "receipt.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["not_proven"] = []
            rp.write_text(json.dumps(doc), encoding="utf-8")
            v = whodid("verify", str(out))
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("limits_missing", v.stdout)


class LaunchPacketTests(unittest.TestCase):
    def test_hash_is_stable_across_a_second_boundary(self):
        script = REPO / "scripts" / "launch_packet.py"
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a.json", Path(d) / "b.json"
            self.assertEqual(run([PY, str(script), "--out", str(a)]).returncode, 0)
            time.sleep(1.1)
            self.assertEqual(run([PY, str(script), "--out", str(b)]).returncode, 0)
            pa = json.loads(a.read_text(encoding="utf-8"))
            pb = json.loads(b.read_text(encoding="utf-8"))
            self.assertEqual(pa["packet_sha256"], pb["packet_sha256"])
            self.assertNotIn("generated_at", pa)

    def test_dirty_tree_is_reported(self):
        script = REPO / "scripts" / "launch_packet.py"
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "p.json"
            r = run([PY, str(script), "--out", str(out)])
            self.assertEqual(r.returncode, 0, r.stderr)
            packet = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("dirty", packet)
            if packet["dirty"]:
                self.assertIn("warning", packet)
                self.assertIn("changed_paths", packet)
            head = run(["git", "rev-parse", "HEAD"])
            if head.returncode == 0:
                self.assertEqual(packet["head"], head.stdout.strip())

    def test_strict_mode_fails_on_dirty_tree(self):
        script = REPO / "scripts" / "launch_packet.py"
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "p.json"
            r = run([PY, str(script), "--out", str(out), "--strict"])
            packet = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(r.returncode, 2 if packet["dirty"] else 0)


class PackagingTests(unittest.TestCase):
    def test_offline_editable_install_and_demo(self):
        with tempfile.TemporaryDirectory() as d:
            venv_dir = Path(d) / "venv"
            venv.EnvBuilder(with_pip=True, clear=True).create(str(venv_dir))
            vpy = venv_dir / ("Scripts" if os.name == "nt" else "bin") / "python.exe"
            if not vpy.exists():
                vpy = venv_dir / "bin" / "python"
            self.assertTrue(vpy.exists(), "venv interpreter missing")

            # Prefer a real build. If the build backend is unavailable offline
            # (wheel is not installed here), skip with the exact reason rather
            # than pretending a legacy develop path proves distributability.
            inst = run([str(vpy), "-m", "pip", "install", ".", "--no-deps",
                        "--no-build-isolation", "--no-index", "--disable-pip-version-check"],
                       cwd=REPO)
            if inst.returncode != 0:
                text = inst.stdout + inst.stderr
                lines = [l.strip() for l in text.splitlines() if l.strip()]
                detail = next((l for l in lines if "bdist_wheel" in l or l.startswith("error:")),
                              lines[-1] if lines else "unknown")
                self.skipTest(f"offline build unavailable: {detail}")

            out = Path(d) / "demo"
            demo = run([str(vpy), "-m", "whodid", "demo", "--out", str(out)],
                       env=_env())  # no PYTHONPATH: this must be the installed package
            self.assertEqual(demo.returncode, 0, demo.stdout + demo.stderr)
            self.assertTrue((out / "report.html").exists())
            self.assertTrue((out / "receipt.json").exists())

            script = venv_dir / ("Scripts" if os.name == "nt" else "bin") / "whodid.exe"
            if script.exists():
                ver = run([str(script), "--version"])
                self.assertEqual(ver.returncode, 0, ver.stderr)
                self.assertIn(f"whodid/{BUILD_ID}", ver.stdout)



class WindowAndAsffTests(unittest.TestCase):
    """v0.3.0: changes/incident windows and Security Hub ASFF output."""

    ANCHOR = "2026-12-10T12:00:00Z"

    def _record(self, eid, when, role, session="s-1", name="CreateBucket",
                source="s3.amazonaws.com", account="123456789012", read_only=False,
                category="Management", error=None):
        ident = {"type": "AssumedRole",
                 "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}",
                 "sessionContext": {"sessionIssuer": {"userName": role}}}
        ev = {"eventVersion": "1.09", "eventID": eid, "eventTime": when,
              "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
              "recipientAccountId": account, "eventCategory": category,
              "readOnly": read_only, "userIdentity": ident}
        if error:
            ev["errorCode"] = error
        return ev

    def _human(self, eid, when, name="CreateBucket"):
        ident = {"type": "IAMUser", "userName": "human-user",
                 "arn": "arn:aws:iam::123456789012:user/human-user"}
        return {"eventVersion": "1.09", "eventID": eid, "eventTime": when,
                "eventSource": "s3.amazonaws.com", "eventName": name,
                "awsRegion": "us-east-1", "recipientAccountId": "123456789012",
                "eventCategory": "Management", "readOnly": False, "userIdentity": ident}

    def _case(self, root: Path):
        records = [
            self._record("e-old", "2026-11-01T00:00:00Z", "synth-alpha"),
            self._record("e-before1s", "2026-12-03T11:59:59Z", "synth-alpha"),
            self._record("e-edge7", "2026-12-03T12:00:00Z", "synth-alpha"),
            self._record("e-mid", "2026-12-09T00:00:00Z", "synth-beta",
                         name="CreateTable", source="dynamodb.amazonaws.com"),
            self._record("e-edge2", "2026-12-10T10:00:00Z", "synth-alpha",
                         name="CreateTopic", source="sns.amazonaws.com"),
            self._record("e-anchor-a", "2026-12-10T12:00:00Z", "synth-beta",
                         name="DeleteTable", source="dynamodb.amazonaws.com"),
            self._record("e-anchor-u", "2026-12-10T12:00:00Z", "synth-shared",
                         session="s-shared"),
        ]
        trail = root / "trail.json"
        agents = root / "agents.yml"
        trail.write_text(json.dumps({"Records": records}), encoding="utf-8")
        agents.write_text("roles:\n  - synth-alpha\n  - synth-beta\n", encoding="utf-8")
        return trail, agents

    def test_changes_window_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "changes"
            r = whodid("changes", str(trail), "--agents", str(agents), "--since", "7d",
                       "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["command"], "changes")
            self.assertEqual(payload["window"]["since"], "7d")
            self.assertEqual(payload["window"]["duration_seconds"], 604800)
            self.assertEqual(payload["window"]["events_in_window"], 5)
            self.assertEqual(payload["window"]["events_before_window"], 2)
            self.assertEqual(payload["window"]["anchor"], self.ANCHOR)
            self.assertEqual(payload["window"]["from"], "2026-12-03T12:00:00Z")
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["window"], payload["window"])
            attr = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            self.assertEqual(attr["non_human_mutating"], 5)
            self.assertEqual(attr["attributed_to_named_agent"], 4)
            self.assertEqual(attr["coverage"], "0.8000")
            md = (out / "report.md").read_text(encoding="utf-8")
            html = (out / "report.html").read_text(encoding="utf-8")
            self.assertIn("## Window", md)
            self.assertIn("**changes**", md)
            self.assertIn("Window", html)
            self.assertEqual(whodid("verify", str(out)).returncode, 0)
            b = whodid("bundle", str(out))
            self.assertEqual(b.returncode, 0, b.stdout + b.stderr)
            bundle = json.loads((out / "bundle.json").read_text(encoding="utf-8"))
            self.assertEqual(bundle["window"], payload["window"])

    def test_incident_default_window_and_verify(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "incident"
            r = whodid("incident", str(trail), "--agents", str(agents), "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            payload = json.loads(r.stdout)
            self.assertEqual(payload["window"]["since"], "2h")
            self.assertEqual(payload["window"]["duration_seconds"], 7200)
            self.assertEqual(payload["window"]["events_in_window"], 3)
            self.assertEqual(payload["window"]["events_before_window"], 4)
            attr = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            self.assertEqual(attr["non_human_mutating"], 3)
            self.assertEqual(attr["attributed_to_named_agent"], 2)
            self.assertEqual(attr["coverage"], "0.6667")
            self.assertIn("## Window", (out / "report.md").read_text(encoding="utf-8"))
            self.assertEqual(whodid("verify", str(out)).returncode, 0)

    def test_invalid_since_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            for value in ("3x", "0d", "7", "99999999999w"):
                with self.subTest(value=value):
                    r = whodid("changes", str(trail), "--agents", str(agents),
                               "--since", value, "--out", str(root / f"bad-{value}"))
                    self.assertNotEqual(r.returncode, 0)
                    self.assertIn("invalid --since", r.stdout + r.stderr)

    def test_asff_finding_has_required_fields_and_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "asff"
            r = whodid("changes", str(trail), "--agents", str(agents), "--since", "7d",
                       "--format", "asff", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            findings = json.loads((out / "findings.asff.json").read_text(encoding="utf-8"))
            self.assertIsInstance(findings, list)
            self.assertEqual(len(findings), 2)
            required = ("SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId",
                        "Types", "CreatedAt", "UpdatedAt", "Title", "Description",
                        "Severity", "Resources")
            by_severity = {}
            for finding in findings:
                for key in required:
                    self.assertIn(key, finding)
                self.assertEqual(finding["SchemaVersion"], "2018-10-08")
                self.assertEqual(finding["AwsAccountId"], "123456789012")
                self.assertRegex(finding["ProductArn"],
                                 r"^arn:aws:securityhub:us-east-1:123456789012:product/123456789012/default$")
                self.assertIsInstance(finding["Types"], list)
                self.assertTrue(finding["Types"])
                self.assertIn(finding["Severity"]["Label"], ("INFORMATIONAL", "HIGH"))
                self.assertIsInstance(finding["Resources"], list)
                self.assertTrue(finding["Resources"])
                for res in finding["Resources"]:
                    self.assertIn("Type", res)
                    self.assertIn("Id", res)
                by_severity[finding["Severity"]["Label"]] = finding
            info = by_severity["INFORMATIONAL"]
            high = by_severity["HIGH"]
            self.assertEqual(info["ProductFields"]["whodid_reason"], "shared_role")
            self.assertNotIn("may be benign", info["Description"])
            self.assertEqual(info["ProductFields"]["whodid_event_source"], "s3.amazonaws.com")
            # The finding Id is independent of the generator/version.
            self.assertEqual(info["Id"],
                             "whodid/" + hashlib.sha256(
                                 b"e-anchor-u|123456789012|us-east-1").hexdigest())
            self.assertEqual(high["ProductFields"]["whodid_reason"], "attributed")
            self.assertEqual(high["ProductFields"]["whodid_mutation_class"], "delete")
            self.assertEqual(high["ProductFields"]["whodid_agent_role"], "synth-beta")
            self.assertIn("DeleteTable", high["Title"])
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertRegex(receipt["asff_sha256"], r"^[0-9a-f]{64}$")
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("## Security Hub ASFF", md)
            self.assertIn("**2** ASFF findings", md)
            self.assertEqual(whodid("verify", str(out)).returncode, 0)
            # A modified ASFF file fails verification.
            (out / "findings.asff.json").write_text("[]\n", encoding="utf-8")
            v = whodid("verify", str(out))
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("asff_mismatch", v.stdout)

    def test_stale_asff_is_removed_on_rerun_and_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "stale"
            r = whodid("analyze", str(trail), "--agents", str(agents),
                       "--format", "asff", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((out / "findings.asff.json").exists())
            r2 = whodid("analyze", str(trail), "--agents", str(agents), "--out", str(out))
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
            self.assertFalse((out / "findings.asff.json").exists(),
                             "a run without ASFF must remove the stale ASFF file")
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertNotIn("asff_sha256", receipt)
            self.assertEqual(whodid("verify", str(out)).returncode, 0)

    def test_zero_denominator_window_and_active_scope_error(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail = root / "human.json"
            trail.write_text(json.dumps({"Records": [
                self._human("e-human", "2026-12-10T12:00:00Z")]}), encoding="utf-8")
            agents = root / "agents.yml"
            agents.write_text("roles:\n  - synth-alpha\n", encoding="utf-8")
            out = root / "zero"
            r = whodid("changes", str(trail), "--agents", str(agents), "--since", "7d",
                       "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["window"]["events_in_window"], 1)
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("Named coverage is not computable for this window", md)
            self.assertIn("denominator 0", md)
            self.assertNotIn("%", md)
            self.assertEqual(whodid("verify", str(out)).returncode, 0)
            # Active scope that removes every non-human mutation keeps the loud error.
            case_trail, case_agents = self._case(root)
            scoped = whodid("incident", str(case_trail), "--agents", str(case_agents),
                            "--exclude-role", "synth-alpha", "--exclude-role", "synth-beta",
                            "--exclude-role", "synth-shared", "--out", str(root / "scoped-zero"))
            self.assertNotEqual(scoped.returncode, 0)
            self.assertIn("nothing left to analyse", (scoped.stdout + scoped.stderr).lower())

    def test_old_receipt_without_window_and_asff_verifies(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "old"
            r = whodid("analyze", str(trail), "--agents", str(agents), "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertNotIn("window", receipt)
            self.assertNotIn("asff_sha256", receipt)
            # Also emulate an older receipt that predates build_id.
            receipt.pop("build_id", None)
            (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                                              encoding="utf-8")
            self.assertEqual(whodid("verify", str(out)).returncode, 0)

    def test_tampered_window_anchor_fails_verify(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "win"
            r = whodid("changes", str(trail), "--agents", str(agents), "--since", "7d",
                       "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rp = out / "receipt.json"
            doc = json.loads(rp.read_text(encoding="utf-8"))
            doc["window"]["anchor"] = "2026-12-10T11:00:00Z"
            rp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            v = whodid("verify", str(out))
            self.assertNotEqual(v.returncode, 0)
            self.assertIn("window_anchor_mismatch", v.stdout + v.stderr)

    def test_zero_event_window(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail = root / "empty.json"
            trail.write_text(json.dumps({"Records": []}), encoding="utf-8")
            agents = root / "agents.yml"
            agents.write_text("roles:\n  - synth-alpha\n", encoding="utf-8")
            out = root / "zero-events"
            r = whodid("changes", str(trail), "--agents", str(agents), "--since", "1s",
                       "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            receipt = json.loads((out / "receipt.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["window"]["events_in_window"], 0)
            self.assertEqual(receipt["window"]["anchor"], "")
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("window is empty", md)
            self.assertNotIn("%", md)
            self.assertEqual(whodid("verify", str(out)).returncode, 0)

    def test_analyze_accepts_asff_format(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            out = root / "analyze"
            r = whodid("analyze", str(trail), "--agents", str(agents),
                       "--format", "asff", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue((out / "findings.asff.json").exists())
            self.assertEqual(whodid("verify", str(out)).returncode, 0)

    def test_candidate_window_and_redacted_asff_have_no_leaks(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            trail, agents = self._case(root)
            cand = root / "cand"
            r = whodid("changes", str(trail), "--since", "7d", "--out", str(cand))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = (cand / "report.md").read_text(encoding="utf-8")
            html = (cand / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("%", md)
            self.assertNotIn("%", re.sub(r"<style.*?</style>", "", html, flags=re.S))
            red = root / "red"
            r = whodid("changes", str(trail), "--agents", str(agents), "--since", "7d",
                       "--redact", "--out", str(red))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            report_text = (red / "report.md").read_text(encoding="utf-8")
            for name in ("synth-alpha", "synth-beta", "synth-shared"):
                self.assertNotIn(name, report_text)
            self.assertEqual(whodid("verify", str(red), "--agents", str(agents), "--input", str(trail)).returncode, 0)
            combo = whodid("changes", str(trail), "--agents", str(agents), "--since", "7d",
                           "--redact", "--format", "asff", "--out", str(root / "red-asff"))
            self.assertNotEqual(combo.returncode, 0)
            self.assertIn("cannot combine --redact with --format asff", combo.stdout + combo.stderr)
            cand_asff = whodid("changes", str(trail), "--since", "7d", "--format", "asff",
                               "--out", str(root / "cand-asff"))
            self.assertNotEqual(cand_asff.returncode, 0)
            self.assertIn("requires --agents", cand_asff.stdout + cand_asff.stderr)





class V031CorrectnessTests(unittest.TestCase):
    """v0.3.1 correctness: IAM-user agents, actions, denials and redaction."""

    BAD = REPO / "tests" / "fixtures" / "bad_day"
    BAD_TRAIL = BAD / "cloudtrail.json"
    BAD_AGENTS = BAD / "agents.yml"

    def test_bad_day_report_actions_denied_and_asff(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "incident"
            r = whodid("incident", str(self.BAD_TRAIL), "--agents", str(self.BAD_AGENTS),
                       "--since", "2h", "--format", "asff", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            a = json.loads((out / "attribution.json").read_text(encoding="utf-8"))
            self.assertEqual(a["non_human_mutating"], 5)
            self.assertEqual(a["attributed_to_named_agent"], 4)
            self.assertEqual(a["coverage"], "0.8000")
            self.assertEqual(a["reason_counts"].get("shared_role"), 1)
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("1 listed name(s) matched IAM users: user-level attribution, session = key type (AKIA/ASIA)", md)
            html = (out / "report.html").read_text(encoding="utf-8")
            self.assertIn("## Non-human actions", md)
            self.assertIn("Deletes and permission or protection changes", md)
            self.assertIn("| Attribution |", md)
            self.assertIn("Access-denied mutating attempts (not in coverage)", md)
            self.assertIn("non-human IAM, permission and protection changes", md)
            self.assertIn("may be benign", md)
            self.assertNotIn("highest-blast-radius", md)
            self.assertIn("1 destructive action could not be attributed to one named agent", md)
            self.assertNotIn("1 destructive actions", md)
            self.assertIn("<h2>Non-human actions</h2>", html)
            ac = md.split("## Non-human actions", 1)[1].split("## ", 1)[0]
            for text in ("agent-alpha", "ci-bot-claude", "PutBucketPolicy",
                         "DeleteBucket", "prod-backups", "AttachRolePolicy", "AccessDenied"):
                self.assertIn(text, ac)
            self.assertIn("AKIA", ac)  # effective session from access-key prefix
            findings = json.loads((out / "findings.asff.json").read_text(encoding="utf-8"))
            self.assertEqual(len(findings), 5)
            sev = [f["Severity"]["Label"] for f in findings]
            self.assertEqual(sev.count("HIGH"), 2)
            self.assertEqual(sev.count("MEDIUM"), 3)
            self.assertEqual(sev.count("INFORMATIONAL"), 0)
            high = next(f for f in findings if f["Severity"]["Label"] == "HIGH"
                        and f["ProductFields"].get("whodid_reason") == "attributed")
            self.assertIn("DeleteBucket", high["Title"])
            self.assertEqual(high["ProductFields"]["whodid_agent_role"], "ci-bot-claude")
            self.assertEqual(high["ProductFields"]["whodid_agent_session"], "AKIA")
            self.assertEqual(high["ProductFields"]["whodid_mutation_class"], "delete")
            medium = next(f for f in findings if f["Severity"]["Label"] == "MEDIUM")
            self.assertIn("permission or protection change", medium["Title"])
            self.assertNotIn("high-risk change", medium["Title"])
            self.assertIn("may be benign", medium["Description"])
            shared_high = next(f for f in findings if f["Severity"]["Label"] == "HIGH"
                               and f["ProductFields"].get("whodid_reason") == "shared_role")
            self.assertIn("not attributable", shared_high["Title"].lower())
            self.assertIn("could not attribute", shared_high["Description"].lower())
            for f in findings:
                self.assertNotEqual(f["ProductFields"].get("whodid_event_name"),
                                    "AttachRolePolicy")
            self.assertEqual(whodid("verify", str(out)).returncode, 0)

    def test_iam_user_agent_is_agent_and_unlisted_stays_human(self):
        records, meta, manifest = parser.load_source(self.BAD_TRAIL)
        roles = ["agent-alpha", "ci-bot-claude"]
        parsed = parser.normalise(records, meta, manifest, roles)
        by_id = {e["event_id"]: e for e in parsed["events"]}
        p = by_id["bd-4"]["principal"]
        self.assertFalse(p["is_human"])
        self.assertEqual(p["role_name"], "ci-bot-claude")
        self.assertEqual(p["session_name"], "AKIA")
        got = attr.compute(parsed["events"], roles)
        self.assertEqual(got["non_human_mutating"], 5)
        self.assertEqual(got["attributed_to_named_agent"], 4)
        self.assertEqual(got["coverage"], "0.8000")

        unlisted = parser.normalise(records, meta, manifest, ["agent-alpha"])
        u = {e["event_id"]: e for e in unlisted["events"]}
        self.assertTrue(u["bd-4"]["principal"]["is_human"])
        got2 = attr.compute(unlisted["events"], ["agent-alpha"])
        self.assertEqual(got2["non_human_mutating"], 4)
        self.assertEqual(got2["attributed_to_named_agent"], 3)
        self.assertEqual(got2["coverage"], "0.7500")

        candidate = parser.normalise(records, meta, manifest, None)
        self.assertTrue({e["event_id"]: e for e in candidate["events"]}
                        ["bd-4"]["principal"]["is_human"])
        cand = attr.compute(candidate["events"], None)
        self.assertEqual(cand["mode"], "candidate")
        self.assertIsNone(cand["coverage"])
        self.assertFalse(cand["named_coverage_available"])

        def iam_event(eid, key, when, name, read_only=False):
            return {"eventVersion": "1.09", "eventID": eid, "eventTime": when,
                    "eventSource": "s3.amazonaws.com", "eventName": name,
                    "awsRegion": "us-east-1", "recipientAccountId": "123456789012",
                    "eventCategory": "Management", "readOnly": read_only,
                    "requestParameters": {"bucketName": "prod-backups"},
                    "userIdentity": {"type": "IAMUser", "userName": "ci-bot-claude",
                                     "arn": "arn:aws:iam::123456789012:user/ci-bot-claude",
                                     "accessKeyId": key}}
        both = parser.normalise([
            iam_event("k1", "AKIAEXAMPLEKEY12345", "2026-12-20T20:00:00Z", "DeleteBucket"),
            iam_event("k2", "ASIAEXAMPLEKEY12345", "2026-12-20T20:00:30Z", "DeleteBucket"),
        ], {}, {}, ["ci-bot-claude"])
        self.assertEqual({e["principal"]["session_name"] for e in both["events"]},
                         {"AKIA", "ASIA"})
        both_attr = attr.compute(both["events"], ["ci-bot-claude"])
        self.assertEqual(both_attr["reason_counts"]["shared_session"], 2)
        self.assertEqual(both_attr["coverage"], "0.0000")
        read_only = parser.normalise([
            iam_event("r1", "AKIAEXAMPLEKEY12345", "2026-12-20T20:00:00Z",
                      "ListBuckets", read_only=True),
        ], {}, {}, ["ci-bot-claude"])
        self.assertFalse(read_only["events"][0]["principal"]["is_human"])
        read_attr = attr.compute(read_only["events"], ["ci-bot-claude"])
        self.assertEqual(read_attr["non_human_mutating"], 0)
        self.assertIsNone(read_attr["coverage"])

    def test_high_risk_classification_oracle_per_row(self):
        rows = {
            "PutBucketPolicy": ("s3.amazonaws.com", "permission"),
            "PutKeyPolicy": ("kms.amazonaws.com", "permission"),
            "PutBucketPublicAccessBlock": ("s3.amazonaws.com", "permission"),
            "PutAccountPublicAccessBlock": ("s3.amazonaws.com", "permission"),
            "PutBucketEncryption": ("s3.amazonaws.com", "permission"),
            "ModifySnapshotAttribute": ("ec2.amazonaws.com", "permission"),
            "AddPermission": ("lambda.amazonaws.com", "permission"),
            "AddUserToGroup": ("iam.amazonaws.com", "permission"),
            "PutBucketAcl": ("s3.amazonaws.com", "permission"),
            "PutObjectAcl": ("s3.amazonaws.com", "permission"),
            "PutResourcePolicy": ("secretsmanager.amazonaws.com", "permission"),
            "CreateGrant": ("kms.amazonaws.com", "permission"),
            "ModifyImageAttribute": ("ec2.amazonaws.com", "permission"),
            "ModifyDBSnapshotAttribute": ("rds.amazonaws.com", "permission"),
            "StopLogging": ("cloudtrail.amazonaws.com", "delete"),
            "UpdateTrail": ("cloudtrail.amazonaws.com", "permission"),
            "PutEventSelectors": ("cloudtrail.amazonaws.com", "permission"),
            "PutBucketVersioning": ("s3.amazonaws.com", "permission"),
            "PutBucketLifecycleConfiguration": ("s3.amazonaws.com", "permission"),
            "ScheduleKeyDeletion": ("kms.amazonaws.com", "delete"),
        }
        for name, (source, expected) in rows.items():
            with self.subTest(name=name):
                ev = {"eventName": name, "eventSource": source, "readOnly": False}
                self.assertEqual(parser.classify_mutation(ev), expected)
                ev.pop("readOnly")
                self.assertEqual(parser.classify_mutation(ev), expected)
                self.assertIsNone(parser.classify_mutation(
                    {"eventName": name, "eventSource": source, "readOnly": True}))

    def test_demo_redaction_succeeds_and_has_no_hardcoded_name(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            demo = root / "demo"
            r = whodid("demo", "--out", str(demo))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            red = root / "red"
            r = whodid("analyze", str(demo / "trail.json"), "--agents",
                       str(demo / "agents.yml"), "--redact", "--out", str(red))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = (red / "report.md").read_text(encoding="utf-8")
            html = (red / "report.html").read_text(encoding="utf-8")
            for name in ("agent-alpha", "agent-beta"):
                self.assertNotIn(name, md)
                self.assertNotIn(name, html)
            self.assertIn("Give each agent its own IAM role", md)
            self.assertIn("Give each agent its own IAM role", html)

    def test_redaction_keeps_40_char_role_in_identity_fields(self):
        role = "R" * 40
        session = "S" * 40
        bucket = "B" * 40
        ev = {"eventVersion": "1.09", "eventID": "long-role",
              "eventTime": "2026-12-20T00:00:00Z", "eventSource": "s3.amazonaws.com",
              "eventName": "PutObject", "awsRegion": "us-east-1",
              "recipientAccountId": "123456789012", "eventCategory": "Management",
              "readOnly": False, "requestParameters": {"bucketName": bucket},
              "userIdentity": {"type": "AssumedRole",
                               "arn": f"arn:aws:sts::123456789012:assumed-role/{role}/{session}",
                               "principalId": f"AROAYOIPCKO4BEQWCWPQT:{session}",
                               "sessionContext": {"sessionIssuer": {"userName": role}}}}
        parsed = parser.normalise([ev], {})
        principal = parsed["events"][0]["principal"]
        self.assertEqual(principal["role_name"], role)
        self.assertEqual(principal["session_name"], session)
        self.assertEqual(parsed["events"][0]["resource"], bucket)

    def test_single_placeholder_and_headline_context(self):
        attr_doc = {"mode": "named", "named_coverage_available": True,
                    "coverage": "0.5000", "attributed_to_named_agent": 1,
                    "non_human_mutating": 2, "total_mutating": 4,
                    "candidate_role_count": 0, "reason_counts": {"attributed": 1,
                                                                  "shared_role": 1},
                    "reasons_by_event": {"a": "attributed", "s": "shared_role"},
                    "agent_roles": []}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"],
               "management_events": {"complete": True}, "excluded_error_events": 2}
        events = [{"event_id": "a", "event_name": "CreateBucket", "mutation_class": "create",
                   "is_mutating": True, "error_code": None, "event_source": "s3.amazonaws.com",
                   "principal": {"role_name": "agent-alpha", "is_human": False,
                                 "session_name": "s1"}}]
        ctx = reporter.build(attr_doc, cov, events)
        md = reporter.render_md(ctx)
        html = reporter.render_html(ctx)
        self.assertEqual(md.count("No additional finding in this export"), 1)
        self.assertEqual(html.count("No additional finding in this export"), 1)
        self.assertIn("Context: this headline excludes 2 human, IAM-user or federated mutating management event(s) and 2 error event(s) of any kind.", md)
        self.assertIn("Context: this headline excludes 2 human, IAM-user or federated mutating management event(s) and 2 error event(s) of any kind.", html)



    def test_bad_day_redaction_has_no_resource_or_role_leaks(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "red"
            r = whodid("incident", str(self.BAD_TRAIL), "--agents", str(self.BAD_AGENTS),
                       "--redact", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            html = (out / "report.html").read_text(encoding="utf-8")
            for text in ("prod-backups", "prod-shared", "ci-bot-claude", "agent-alpha"):
                self.assertNotIn(text, md)
                self.assertNotIn(text, html)
            self.assertIn("## Non-human actions", md)
            self.assertIn("Access-denied mutating attempts (not in coverage)", md)
            v = whodid("verify", str(out), "--agents", str(self.BAD_AGENTS),
                       "--input", str(self.BAD_TRAIL))
            self.assertEqual(v.returncode, 0, v.stdout + v.stderr)

    def test_listed_iam_user_without_access_key_redacts(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ev = {"eventVersion": "1.09", "eventID": "u1",
                  "eventTime": "2026-12-20T20:00:00Z", "eventSource": "s3.amazonaws.com",
                  "eventName": "DeleteBucket", "awsRegion": "us-east-1",
                  "recipientAccountId": "123456789012", "eventCategory": "Management",
                  "readOnly": False, "requestParameters": {"bucketName": "prod-backups"},
                  "userIdentity": {"type": "IAMUser", "userName": "ci-bot-claude",
                                   "arn": "arn:aws:iam::123456789012:user/ci-bot-claude"}}
            trail = root / "trail.json"
            agents = root / "agents.yml"
            trail.write_text(json.dumps({"Records": [ev]}), encoding="utf-8")
            agents.write_text("roles:\n  - agent-alpha\n  - ci-bot-claude\n", encoding="utf-8")
            out = root / "red"
            r = whodid("analyze", str(trail), "--agents", str(agents),
                       "--redact", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            for text in ("prod-backups", "ci-bot-claude"):
                self.assertNotIn(text, md)

    def test_denied_attempt_filter_human_nonaccess_and_cap(self):
        events = []
        for i in range(55):
            events.append({"event_id": f"d{i:02d}", "event_name": "AttachRolePolicy",
                           "event_source": "iam.amazonaws.com", "event_time": "2026-12-20T20:00:00Z",
                           "error_code": "AccessDenied", "is_mutating": False,
                           "attempted_mutation_class": "permission",
                           "principal": {"role_name": "agent-alpha", "session_name": "s1",
                                         "is_human": False}})
        events += [
            {"event_id": "h1", "event_name": "AttachRolePolicy", "event_source": "iam.amazonaws.com",
             "event_time": "2026-12-20T20:00:00Z", "error_code": "AccessDenied", "is_mutating": False,
             "attempted_mutation_class": "permission",
             "principal": {"role_name": "human-user", "session_name": "s1", "is_human": True}},
            {"event_id": "o1", "event_name": "PutBucketPolicy", "event_source": "s3.amazonaws.com",
             "event_time": "2026-12-20T20:00:00Z", "error_code": "ThrottlingException",
             "is_mutating": False, "attempted_mutation_class": "permission",
             "principal": {"role_name": "agent-alpha", "session_name": "s1", "is_human": False}},
            {"event_id": "s1", "event_name": "AttachRolePolicy", "event_source": "iam.amazonaws.com",
             "event_time": "2026-12-20T20:00:00Z", "error_code": "Client.UnauthorizedOperation",
             "is_mutating": False, "attempted_mutation_class": "permission",
             "principal": {"role_name": "agent-alpha", "session_name": "s1", "is_human": False}},
            {"event_id": "s2", "event_name": "AttachRolePolicy", "event_source": "iam.amazonaws.com",
             "event_time": "2026-12-20T20:00:00Z", "error_code": "SomethingUnauthorizedException",
             "is_mutating": False, "attempted_mutation_class": "permission",
             "principal": {"role_name": "agent-alpha", "session_name": "s1", "is_human": False}},
        ]
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 0, "non_human_mutating": 0,
                    "total_mutating": 0, "candidate_role_count": 0, "reason_counts": {},
                    "reasons_by_event": {}, "candidate_roles": [], "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 60}
        ctx = reporter.build(attr_doc, cov, events)
        self.assertEqual(len(ctx["denied_attempts"]), 50)
        self.assertEqual(ctx["denied_more"], 7)
        self.assertEqual(ctx["other_failed_attempts"], 1)
        self.assertNotIn("human-user", [x["role"] for x in ctx["denied_attempts"]])
        md = reporter.render_md(ctx)
        self.assertIn("7 more access-denied attempt(s) not shown.", md)
        self.assertIn("Other failed mutating attempts (not shown): 1.", md)
        self.assertNotIn("ThrottlingException", md)



    def test_denied_unlisted_role_and_service_principal(self):
        def attempt(eid, role, service=False):
            return {"event_id": eid, "event_name": "AttachRolePolicy",
                    "event_source": "iam.amazonaws.com", "event_time": "2026-12-20T20:00:00Z",
                    "error_code": "AccessDenied", "is_mutating": False,
                    "attempted_mutation_class": "permission",
                    "principal": {"role_name": role, "session_name": "s1",
                                  "is_human": False, "is_service": service}}
        events = [attempt("l1", "agent-alpha"), attempt("u1", "unlisted-bot"),
                  attempt("svc1", "ssm.amazonaws.com", service=True)]
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 0, "non_human_mutating": 0,
                    "total_mutating": 0, "candidate_role_count": 0, "reason_counts": {},
                    "reasons_by_event": {}, "candidate_roles": [], "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 3}
        ctx = reporter.build(attr_doc, cov, events)
        self.assertEqual([x["role"] for x in ctx["denied_attempts"]], ["agent-alpha"])
        self.assertEqual(ctx["denied_unlisted"], 1)
        self.assertEqual(ctx["denied_candidate_count"], 0)
        md = reporter.render_md(ctx)
        self.assertIn("| Agent | Session | Attempted action", md)
        self.assertIn("1 denied attempt by roles not in agents.yml.", md)
        self.assertNotIn("unlisted-bot", md)
        self.assertNotIn("ssm.amazonaws.com", md)

    def test_denied_candidate_mode_is_count_only(self):
        def attempt(eid, role):
            return {"event_id": eid, "event_name": "AttachRolePolicy",
                    "event_source": "iam.amazonaws.com", "event_time": "2026-12-20T20:00:00Z",
                    "error_code": "AccessDenied", "is_mutating": False,
                    "attempted_mutation_class": "permission",
                    "principal": {"role_name": role, "session_name": "s1",
                                  "is_human": False, "is_service": False}}
        events = [attempt("c1", "candidate-one"), attempt("c2", "candidate-two")]
        attr_doc = {"mode": "candidate", "named_coverage_available": False, "coverage": None,
                    "attributed_to_named_agent": 0, "non_human_mutating": 0,
                    "total_mutating": 0, "candidate_role_count": 2, "reason_counts": {},
                    "reasons_by_event": {}, "candidate_roles": [], "agent_roles": []}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 2}
        ctx = reporter.build(attr_doc, cov, events)
        self.assertEqual(ctx["denied_attempts"], [])
        self.assertEqual(ctx["denied_candidate_count"], 2)
        md = reporter.render_md(ctx)
        self.assertIn("2 access-denied mutating attempt(s) in candidate mode", md)
        self.assertNotIn("| Agent | Session | Attempted action", md)
        self.assertNotIn("candidate-one", md)
        self.assertNotIn("candidate-two", md)



    def test_redaction_alias_boundaries_preserve_event_names_for_short_session(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ev = {"eventVersion": "1.09", "eventID": "put-session",
                  "eventTime": "2026-12-20T20:00:00Z", "eventSource": "s3.amazonaws.com",
                  "eventName": "PutBucketPolicy", "awsRegion": "us-east-1",
                  "recipientAccountId": "123456789012", "eventCategory": "Management",
                  "readOnly": False, "requestParameters": {"bucketName": "prod-backups"},
                  "userIdentity": {"type": "AssumedRole",
                                   "arn": "arn:aws:sts::123456789012:assumed-role/agent-alpha/Put",
                                   "sessionContext": {"sessionIssuer": {"userName": "agent-alpha"}}}}
            trail = root / "trail.json"
            agents = root / "agents.yml"
            trail.write_text(json.dumps({"Records": [ev]}), encoding="utf-8")
            agents.write_text("roles:\n  - agent-alpha\n", encoding="utf-8")
            out = root / "red"
            r = whodid("analyze", str(trail), "--agents", str(agents),
                       "--redact", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn("PutBucketPolicy", md)
            self.assertNotIn("role-02BucketPolicy", md)
            self.assertNotIn("prod-backups", md)



    def test_agent_actions_are_capped_at_50(self):
        events = []
        for i in range(55):
            events.append({"event_id": f"a{i:02d}", "event_name": "DeleteBucket",
                           "event_source": "s3.amazonaws.com", "event_time": "2026-12-20T20:00:00Z",
                           "mutation_class": "delete", "is_mutating": True, "error_code": None,
                           "principal": {"role_name": "agent-alpha", "session_name": "s1",
                                         "is_human": False, "is_service": False}})
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 55, "non_human_mutating": 55,
                    "total_mutating": 55, "candidate_role_count": 0,
                    "reason_counts": {"attributed": 55},
                    "reasons_by_event": {f"a{i:02d}": "attributed" for i in range(55)},
                    "candidate_roles": [], "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 0}
        ctx = reporter.build(attr_doc, cov, events)
        self.assertEqual(len(ctx["agent_actions"]), 50)
        self.assertEqual(ctx["agent_actions_more"], 5)
        md = reporter.render_md(ctx)
        html = reporter.render_html(ctx)
        self.assertIn("5 more attributed action(s) not shown.", md)
        self.assertIn("5 more attributed action(s) not shown.", html)



    def test_agent_actions_include_unattributed_and_candidate_count(self):
        def action(eid, role, mutation_class, name, resource):
            return {"event_id": eid, "event_name": name, "event_source": "s3.amazonaws.com",
                    "event_time": "2026-12-20T20:00:00Z", "mutation_class": mutation_class,
                    "is_mutating": True, "error_code": None, "resource": resource,
                    "principal": {"role_name": role, "session_name": "s1",
                                  "is_human": False, "is_service": False}}
        events = [action("a1", "agent-alpha", "delete", "DeleteBucket", "bucket-a"),
                  action("u1", "shared-ops", "permission", "PutBucketPolicy", "bucket-u")]
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 0}
        named = {"mode": "named", "named_coverage_available": True, "coverage": "0.5000",
                 "attributed_to_named_agent": 1, "non_human_mutating": 2,
                 "total_mutating": 2, "candidate_role_count": 0,
                 "reason_counts": {"attributed": 1, "shared_role": 1},
                 "reasons_by_event": {"a1": "attributed", "u1": "shared_role"},
                 "candidate_roles": [], "agent_roles": ["agent-alpha"]}
        ctx = reporter.build(named, cov, events)
        self.assertEqual(len(ctx["agent_actions"]), 2)
        self.assertEqual({x["reason"] for x in ctx["agent_actions"]},
                         {"attributed", "shared_role"})
        md = reporter.render_md(ctx)
        self.assertIn("| Principal | Session | Action | Resource | Attribution | Event time |", md)
        self.assertIn("shared_role", md)
        self.assertIn("bucket-u", md)
        candidate = {"mode": "candidate", "named_coverage_available": False, "coverage": None,
                     "attributed_to_named_agent": 0, "non_human_mutating": 2,
                     "total_mutating": 2, "candidate_role_count": 2, "reason_counts": {},
                     "reasons_by_event": {}, "candidate_roles": [], "agent_roles": []}
        cctx = reporter.build(candidate, cov, events)
        self.assertEqual(cctx["agent_actions"], [])
        self.assertEqual(cctx["agent_actions_candidate_count"], 2)
        cmd = reporter.render_md(cctx)
        self.assertIn("2 delete/permission event(s) in candidate mode (not listed).", cmd)
        self.assertNotIn("| Agent | Session | Action", cmd)

    def test_redaction_bucket_named_data_does_not_fail(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ev = {"eventVersion": "1.09", "eventID": "data-bucket",
                  "eventTime": "2026-12-20T20:00:00Z", "eventSource": "s3.amazonaws.com",
                  "eventName": "DeleteBucket", "awsRegion": "us-east-1",
                  "recipientAccountId": "123456789012", "eventCategory": "Management",
                  "readOnly": False, "requestParameters": {"bucketName": "data"},
                  "userIdentity": {"type": "AssumedRole",
                                   "arn": "arn:aws:sts::123456789012:assumed-role/agent-alpha/s1",
                                   "sessionContext": {"sessionIssuer": {"userName": "agent-alpha"}}}}
            trail = root / "trail.json"
            agents = root / "agents.yml"
            trail.write_text(json.dumps({"Records": [ev]}), encoding="utf-8")
            agents.write_text("roles:\n  - agent-alpha\n", encoding="utf-8")
            out = root / "red"
            r = whodid("analyze", str(trail), "--agents", str(agents),
                       "--redact", "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            md = (out / "report.md").read_text(encoding="utf-8")
            ac = md.split("## Non-human actions", 1)[1].split("## ", 1)[0]
            self.assertNotIn("| data |", ac)
            self.assertIn("DeleteBucket", ac)

    def test_scoped_context_uses_scoped_error_count(self):
        attr_doc = {"mode": "named", "named_coverage_available": True,
                    "coverage": "0.5000", "attributed_to_named_agent": 1,
                    "non_human_mutating": 2, "total_mutating": 4,
                    "candidate_role_count": 0, "reason_counts": {},
                    "reasons_by_event": {}, "agent_roles": []}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 99}
        events = [{"event_id": "e", "event_name": "CreateBucket", "mutation_class": "create",
                   "is_mutating": True, "error_code": None, "event_source": "s3.amazonaws.com",
                   "principal": {"role_name": "agent-alpha", "is_human": False,
                                 "session_name": "s1"}},
                  {"event_id": "err", "event_name": "DeleteBucket", "mutation_class": None,
                   "is_mutating": False, "error_code": "AccessDenied",
                   "event_source": "s3.amazonaws.com",
                   "principal": {"role_name": "agent-alpha", "is_human": False,
                                 "session_name": "s1"}}]
        ctx = reporter.build(attr_doc, cov, events, scope={"exclude_roles": []})
        md = reporter.render_md(ctx)
        self.assertIn("excludes 2 human, IAM-user or federated mutating management event(s) and 1 error event(s) of any kind.", md)



    def test_data_event_action_is_excluded(self):
        ev = {"event_id": "data1", "event_name": "DeleteObject",
              "event_source": "s3.amazonaws.com", "event_time": "2026-12-20T20:00:00Z",
              "mutation_class": "delete", "is_mutating": True, "error_code": None,
              "event_class": "data", "resource": "data-bucket",
              "principal": {"role_name": "agent-alpha", "session_name": "s1",
                            "is_human": False, "is_service": False}}
        ev_acl = {"event_id": "data2", "event_name": "PutObjectAcl",
                  "event_source": "s3.amazonaws.com", "event_time": "2026-12-20T20:00:01Z",
                  "mutation_class": "permission", "is_mutating": True, "error_code": None,
                  "event_class": "data", "resource": "data-bucket",
                  "principal": {"role_name": "agent-alpha", "session_name": "s1",
                                "is_human": False, "is_service": False}}
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 2, "non_human_mutating": 2,
                    "total_mutating": 2, "candidate_role_count": 0,
                    "reason_counts": {"attributed": 2},
                    "reasons_by_event": {"data1": "attributed", "data2": "attributed"},
                    "candidate_roles": [], "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 0}
        ctx = reporter.build(attr_doc, cov, [ev, ev_acl])
        self.assertEqual(ctx["agent_actions"], [])
        self.assertEqual(ctx["agent_actions_more"], 0)
        self.assertEqual(ctx["destructive_unattributed"], 0)
        self.assertEqual(ctx["permission_changes"], 0)
        self.assertEqual(ctx["by_role"], [])
        candidate = dict(attr_doc, mode="candidate", named_coverage_available=False,
                         coverage=None, agent_roles=[], attributed_to_named_agent=0)
        cctx = reporter.build(candidate, cov, [ev, ev_acl])
        self.assertEqual(cctx["agent_actions_candidate_count"], 0)
        self.assertEqual(asff.build_findings(candidate, [ev, ev_acl]), [])

    def test_priority_sort_keeps_listed_agent_action_under_cap(self):
        events = []
        for i in range(55):
            events.append({"event_id": f"u{i:02d}", "event_name": "DeleteBucket",
                           "event_source": "s3.amazonaws.com",
                           "event_time": "2026-12-20T20:00:00Z",
                           "mutation_class": "delete", "is_mutating": True,
                           "error_code": None, "event_class": "management",
                           "principal": {"role_name": "zz-unlisted", "session_name": "s1",
                                         "is_human": False, "is_service": False}})
        events.append({"event_id": "listed", "event_name": "PutBucketPolicy",
                       "event_source": "s3.amazonaws.com",
                       "event_time": "2026-12-20T20:00:00Z",
                       "mutation_class": "permission", "is_mutating": True,
                       "error_code": None, "event_class": "management",
                       "principal": {"role_name": "agent-alpha", "session_name": "s1",
                                     "is_human": False, "is_service": False}})
        reasons = {f"u{i:02d}": "shared_role" for i in range(55)}
        reasons["listed"] = "attributed"
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 1, "non_human_mutating": 56,
                    "total_mutating": 56, "candidate_role_count": 0,
                    "reason_counts": {"attributed": 1, "shared_role": 55},
                    "reasons_by_event": reasons, "candidate_roles": [],
                    "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 0}
        ctx = reporter.build(attr_doc, cov, events)
        self.assertEqual(len(ctx["agent_actions"]), 50)
        self.assertEqual(ctx["agent_actions_more"], 6)
        self.assertTrue(any(x["role"] == "agent-alpha" and x["event_name"] == "PutBucketPolicy"
                            for x in ctx["agent_actions"]))



    def test_hidden_action_counts_use_hidden_rows_not_shown(self):
        events = []
        for i in range(50):
            events.append({"event_id": f"l{i:02d}", "event_name": "DeleteBucket",
                           "event_source": "s3.amazonaws.com",
                           "event_time": "2026-12-20T20:00:00Z",
                           "mutation_class": "delete", "is_mutating": True,
                           "error_code": None, "event_class": "management",
                           "principal": {"role_name": "agent-alpha", "session_name": "s1",
                                         "is_human": False, "is_service": False}})
        for i in range(5):
            events.append({"event_id": f"u{i:02d}", "event_name": "DeleteBucket",
                           "event_source": "s3.amazonaws.com",
                           "event_time": "2026-12-20T20:00:00Z",
                           "mutation_class": "delete", "is_mutating": True,
                           "error_code": None, "event_class": "management",
                           "principal": {"role_name": "zz-unlisted", "session_name": "s1",
                                         "is_human": False, "is_service": False}})
        reasons = {f"l{i:02d}": "attributed" for i in range(50)}
        reasons.update({f"u{i:02d}": "shared_role" for i in range(5)})
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "1.0000",
                    "attributed_to_named_agent": 50, "non_human_mutating": 55,
                    "total_mutating": 55, "candidate_role_count": 0,
                    "reason_counts": {"attributed": 50, "shared_role": 5},
                    "reasons_by_event": reasons, "candidate_roles": [],
                    "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 0}
        ctx = reporter.build(attr_doc, cov, events)
        self.assertEqual(len(ctx["agent_actions"]), 50)
        self.assertEqual(ctx["agent_actions_more"], 5)
        self.assertEqual(ctx["agent_actions_hidden"][("shared_role", "delete")], 5)
        md = reporter.render_md(ctx)
        html = reporter.render_html(ctx)
        self.assertIn("5 more action(s) not shown.", md)
        self.assertIn("5 more action(s) not shown.", html)
        self.assertNotIn("5 more attributed action(s) not shown.", md)
        self.assertNotIn("5 more attributed action(s) not shown.", html)



    def test_service_linked_delete_in_action_table_and_asff(self):
        ev = {"event_id": "svc1", "event_name": "DeleteBucket",
              "event_source": "s3.amazonaws.com", "event_time": "2026-12-20T20:00:00Z",
              "account_id": "123456789012", "aws_region": "us-east-1",
              "mutation_class": "delete", "is_mutating": True, "error_code": None,
              "event_class": "management", "resource": "bucket",
              "principal": {"role_name": "s3.amazonaws.com", "session_name": "none",
                            "is_human": False, "is_service": True}}
        attr_doc = {"mode": "named", "named_coverage_available": True, "coverage": "0.0000",
                    "attributed_to_named_agent": 0, "non_human_mutating": 1,
                    "total_mutating": 1, "candidate_role_count": 0,
                    "reason_counts": {"service_linked": 1},
                    "reasons_by_event": {"svc1": "service_linked"},
                    "candidate_roles": [], "agent_roles": ["agent-alpha"]}
        cov = {"data_events": {"present": True}, "warnings": [], "limitations": [],
               "window": {}, "regions": ["us-east-1"], "management_events": {"complete": True},
               "excluded_error_events": 0}
        ctx = reporter.build(attr_doc, cov, [ev])
        self.assertEqual(len(ctx["agent_actions"]), 1)
        self.assertEqual(ctx["agent_actions"][0]["reason"], "service_linked")
        candidate = dict(attr_doc, mode="candidate", named_coverage_available=False,
                         coverage=None, agent_roles=[], attributed_to_named_agent=0)
        self.assertEqual(reporter.build(candidate, cov, [ev])["agent_actions_candidate_count"], 1)
        findings = asff.build_findings(attr_doc, [ev])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["Severity"]["Label"], "HIGH")
        self.assertEqual(findings[0]["ProductFields"]["whodid_reason"], "service_linked")

    def test_version_output_and_discussion_hint(self):
        v = whodid("--version")
        self.assertEqual(v.returncode, 0, v.stdout + v.stderr)
        self.assertIn(f"whodid/{BUILD_ID}", v.stdout)
        with tempfile.TemporaryDirectory() as d:
            r = whodid("analyze", str(self.BAD_TRAIL), "--agents", str(self.BAD_AGENTS),
                       "--out", str(Path(d) / "h"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("https://github.com/rakkus20/agent-whodid/discussions/6", r.stderr)


if __name__ == "__main__":
    unittest.main()
