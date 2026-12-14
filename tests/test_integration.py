"""End-to-end integration: bundle, receipt, verify, launch packet, packaging.

Run:  python -m unittest tests.test_integration -v
"""

from __future__ import annotations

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
                self.assertIn("whodid/0.1.0", ver.stdout)


if __name__ == "__main__":
    unittest.main()
