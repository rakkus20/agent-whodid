#!/usr/bin/env python3
"""Measure whodid on a synthetic 100,000-event export. Stdlib only.

Two passes, so timing is not distorted by the memory tracer:

  1. parse + attribute with tracemalloc OFF  -> elapsed seconds
  2. parse + attribute with tracemalloc ON   -> peak Python allocation

This is a measuring tool, not a gate: it prints the numbers and exits 0.
Nothing in CI or the test suite asserts these timings.

    python scripts/perf_check.py --events 100000
    python scripts/perf_check.py --events 100000 --keep   # keep the temp export
"""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from whodid import attribution, gen, parse  # noqa: E402


def os_label() -> str:
    """Windows 11 still reports release '10'; the build number distinguishes them."""
    if platform.system() == "Windows":
        ver = platform.win32_ver()
        build = int(ver[1].split(".")[-1]) if ver[1] else 0
        name = "Windows 11" if build >= 22000 else "Windows 10"
        return f"{name} (build {ver[1]}; platform.release={platform.release()})"
    return f"{platform.system()} {platform.release()}"


def build_records(count: int, seed: int) -> tuple:
    """Tile the generator's records into `count` distinct events."""
    base = gen.generate("clean", seed)
    template = base["records"]
    if not template:
        raise SystemExit("generator produced no records")
    start = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
    out = []
    for i in range(count):
        rec = dict(template[i % len(template)])
        rec["eventID"] = f"perf-{i:07d}"
        rec["eventTime"] = (start + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.append(rec)
    return out, base["agents_yml"]


def run_pass(trail: Path, agents: Path) -> tuple:
    recs, meta, manifest = parse.load_source(trail)
    parsed = parse.normalise(recs, meta, manifest)
    roles = attribution.load_agents(agents)
    mean = attribution.compute(parsed["events"], roles)
    return parsed, mean


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Synthetic performance check for whodid")
    ap.add_argument("--events", type=int, default=100000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--keep", action="store_true", help="keep the temp export on disk")
    args = ap.parse_args(argv)

    work = Path(tempfile.mkdtemp(prefix="whodid-perf-"))
    try:
        t_generate = time.perf_counter()
        records, agents_yml = build_records(args.events, args.seed)
        trail = work / "cloudtrail.json"
        trail.write_text(json.dumps({"Records": records}, separators=(",", ":")),
                         encoding="utf-8")
        agents = work / "agents.yml"
        agents.write_text(agents_yml, encoding="utf-8")
        generate_seconds = time.perf_counter() - t_generate

        # Pass 1: timing only, no tracemalloc.
        t0 = time.perf_counter()
        parsed, mean = run_pass(trail, agents)
        elapsed = time.perf_counter() - t0

        # Pass 2: memory only. Elapsed here is not reported: the tracer slows it.
        tracemalloc.start()
        run_pass(trail, agents)
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        if len(parsed["events"]) != args.events:
            print(f"WARNING: parsed {len(parsed['events'])} events, requested {args.events}",
                  file=sys.stderr)

        print(json.dumps({
            "events_requested": args.events,
            "events_parsed": len(parsed["events"]),
            "non_human_mutating": mean["non_human_mutating"],
            "attributed_to_named_agent": mean["attributed_to_named_agent"],
            "coverage": mean["coverage"],
            "mode": mean["mode"],
            "elapsed_seconds": round(elapsed, 3),
            "peak_memory_mb": round(peak / (1024 * 1024), 1),
            "generate_seconds": round(generate_seconds, 3),
            "export_bytes": trail.stat().st_size,
            "python": platform.python_version(),
            "os": os_label(),
            "timing_pass": "no tracemalloc",
            "memory_pass": "tracemalloc, second run",
            "kept": str(work) if args.keep else None,
        }, indent=2))
        return 0
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
