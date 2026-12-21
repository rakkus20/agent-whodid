#!/usr/bin/env python3
"""Build a content-addressed launch packet from the repository.

The packet hash covers content only: no timestamp, no absolute paths. Building
it twice a second apart produces the same `packet_sha256`.

    python scripts/launch_packet.py --out reports/launch/packet.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

INCLUDE = [
    "src/whodid/__init__.py",
    "src/whodid/__main__.py",
    "src/whodid/gen.py",
    "src/whodid/parse.py",
    "src/whodid/attribution.py",
    "src/whodid/report.py",
    "src/whodid/cli.py",
    "src/whodid/asff.py",
    "tests/test_whodid.py",
    "tests/test_integration.py",
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "SECURITY.md",
    ".gitignore",
    "scripts/launch_packet.py",
    "MANIFEST.in",
    "tests/oracle/cases.json",
    "tests/test_adversarial.py",
    "tests/fixtures/lookup_events_t1_second.json",
    "tests/fixtures/bad_day/cloudtrail.json",
    "tests/fixtures/bad_day/agents.yml",
    "tests/test_scope.py",
    "tests/test_release.py",
    "src/whodid/scan.py",
    "setup.py",
    ".github/workflows/ci.yml",
]


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git(*args) -> str | None:
    try:
        r = subprocess.run(["git", *args], cwd=str(ROOT), capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def build() -> dict:
    head = git("rev-parse", "HEAD") or "no-git"
    porcelain = git("status", "--porcelain")
    dirty = bool(porcelain)

    tasks = {}
    tdir = ROOT / "tasks"
    if tdir.exists():
        for p in sorted(tdir.glob("*.json")):
            tasks[p.name] = sha_file(p)

    artifacts = {}
    for rel in INCLUDE:
        p = ROOT / rel
        artifacts[rel] = sha_file(p) if p.exists() else None

    core = {
        "schema": "whodid-launch-packet/0.1",
        "head": head,
        "dirty": dirty,
        "tasks": tasks,
        "artifacts": artifacts,
    }
    packet = dict(core)
    packet["packet_sha256"] = sha_bytes(canon(core))
    if dirty:
        changed = [l[3:] for l in (porcelain or "").splitlines() if len(l) > 3]
        packet["warning"] = f"working tree dirty: {len(changed)} path(s) differ from HEAD; packet describes the tree, not the commit"
        packet["changed_paths"] = sorted(changed)
    return packet


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "reports" / "launch" / "packet.json"))
    ap.add_argument("--strict", action="store_true", help="exit non-zero if the tree is dirty or an artefact is missing")
    args = ap.parse_args(argv)

    packet = build()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(packet, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(json.dumps({"ok": True, "out": str(out), "packet_sha256": packet["packet_sha256"],
                      "head": packet["head"], "dirty": packet["dirty"],
                      "tasks": len(packet["tasks"]), "missing_artifacts":
                      [k for k, v in packet["artifacts"].items() if v is None]}, indent=2))
    missing = [k for k, v in packet["artifacts"].items() if v is None]
    if args.strict and packet["dirty"]:
        return 2
    if args.strict and missing:
        # A packet that omits a required artefact is degenerate; strict CI must fail.
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
