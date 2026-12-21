"""Command line: demo, gen, analyze, bundle, receipt, verify."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import BUILD_ID, __version__
from . import attribution as attr
from . import gen as generator
from . import parse as parser
from . import scan as scanner
from . import report as reporter
from . import asff

TOOL = f"whodid/{BUILD_ID}"
NOT_PROVEN = [
    "authority_not_observed",
    "artifact_not_observed",
    "events not logged in this export",
    "actions by principals without a distinct identity",
    "causal intent of any action",
]
ARTIFACTS = ("attribution.json", "coverage.json", "findings.json", "report.md", "report.html")
ASFF_FILE = "findings.asff.json"
ARTIFACT_SET = frozenset(ARTIFACTS)
AGENTS_ARTIFACT = "agents.yml"
NAME_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")
MAX_NAMES = 50


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(p: Path):
    raw = Path(p).read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return json.loads(raw.decode("utf-16"))
    return json.loads(raw.decode("utf-8-sig"))


def _sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _parse_since(value: str) -> int:
    m = re.fullmatch(r"(\d+)([smhdw])", str(value).strip())
    if not m:
        raise SystemExit(f"invalid --since {value!r}: use a positive duration such as 7d or 2h")
    try:
        n = int(m.group(1))
        if n <= 0:
            raise ValueError
        seconds = n * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
        timedelta(seconds=seconds)
    except (ValueError, OverflowError):
        raise SystemExit(f"invalid --since {value!r}: use a positive duration such as 7d or 2h")
    return seconds


def _parse_event_time(value):
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _fmt_event_time(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _resolve_window(records, window):
    """Filter raw records to the window ending at the latest eventTime in the export."""
    if not window:
        return records, None
    since = str(window.get("since") or "")
    if not since:
        raise SystemExit("window is missing a --since duration")
    seconds = _parse_since(since)
    parsed = [(r, _parse_event_time(r.get("eventTime"))) for r in records]
    times = [t for _r, t in parsed if t is not None]
    latest = max(times) if times else None
    if window.get("anchor"):
        recorded = _parse_event_time(window.get("anchor"))
        if recorded is None or latest is None or recorded != latest:
            raise SystemExit("window_anchor_mismatch: recorded window anchor does not match "
                             "the export's latest eventTime")
        anchor = recorded
    else:
        anchor = latest
    if anchor is None:
        # A zero-record/sizeless export: keep the window empty and explicit.
        return [], {
            "command": window.get("command", ""),
            "since": since,
            "duration_seconds": seconds,
            "anchor": "",
            "from": "",
            "to": "",
            "events_in_window": 0,
            "events_before_window": 0,
            "excluded_without_event_time": len(parsed),
        }
    start = anchor - timedelta(seconds=seconds)
    kept, before, missing = [], 0, 0
    for r, ts in parsed:
        if ts is None:
            missing += 1
        elif start <= ts <= anchor:
            kept.append(r)
        elif ts < start:
            before += 1
    spec = {
        "command": window.get("command", ""),
        "since": since,
        "duration_seconds": seconds,
        "anchor": _fmt_event_time(anchor),
        "from": _fmt_event_time(start),
        "to": _fmt_event_time(anchor),
        "events_in_window": len(kept),
        "events_before_window": before,
        "excluded_without_event_time": missing,
    }
    return kept, spec


def _emit_hint() -> None:
    print('whodid: ran this on your own export? Share a redacted result in the "I ran it" '
          'thread on GitHub Discussions: '
          'https://github.com/rakkus20/agent-whodid/discussions/6',
          file=sys.stderr)


def _coverage_gaps(coverage: dict, mean: dict | None = None) -> list:
    gaps = list(coverage.get("warnings", []))

    complete = coverage.get("management_events", {}).get("complete")
    if complete is False:
        gaps.append("partial_regions: management events are incomplete")
    elif complete is None:
        gaps.append("region_coverage_unverified: no meta.json supplied")
    if not coverage.get("data_events", {}).get("present"):
        gaps.append("data_events.absent")
    if coverage.get("excluded_error_events"):
        gaps.append(f"excluded_error_events:{coverage['excluded_error_events']}")
    return gaps


def _analyse(source, out_dir, agents_path=None, scope=None, redact=False,
             window=None, asff_format=False) -> dict:
    if redact and asff_format:
        raise SystemExit("cannot combine --redact with --format asff: Security Hub ASFF requires "
                         "the AWS account ID in AwsAccountId and ProductArn; run --format asff "
                         "without --redact, or use --redact without ASFF")
    roles = attr.load_agents(agents_path)
    records, meta, manifest = parser.load_source(source, allow_empty=window is not None)
    window_spec = None
    if window is not None:
        records, window_spec = _resolve_window(records, window)
    parsed = parser.normalise(records, meta, manifest, roles)
    if asff_format and not roles:
        raise SystemExit("--format asff requires --agents (named mode); candidate mode cannot "
                         "emit ASFF findings")

    # The alias map must be scope-independent so a redacted receipt, which only
    # stores aliases, can be replayed: invert it to recover the real role names.
    alias = _alias_map({"agent_roles": roles or []}, parsed["events"])
    if redact and scope:
        inverse = {v: k for k, v in alias.items()}
        scope = dict(scope)
        scope["exclude_roles"] = [inverse.get(r, r) for r in (scope.get("exclude_roles") or [])]

    active = attr.scope_is_active(scope)
    if active:
        scoped_events, scope_stats = attr.apply_scope(parsed["events"], scope)
    else:
        scoped_events, scope_stats = parsed["events"], {"excluded_events": 0,
                                                        "excluded_by_role": {},
                                                        "excluded_by_event": {},
                                                        "excluded_role_count": 0,
                                                        "excluded_event_count": 0}

    mean = attr.compute(scoped_events, roles)
    whole = attr.compute(parsed["events"], roles) if active else mean

    # An exclusion that removes every non-human mutation leaves nothing to report.
    if active and mean["non_human_mutating"] == 0:
        detail = ("" if redact else
                  f" excluded={scope_stats['excluded_events']}"
                  f" roles={sorted(scope_stats['excluded_by_role'])}"
                  f" events={sorted(scope_stats['excluded_by_event'])}")
        raise SystemExit("scope removes every non-human mutating event: nothing left to "
                         f"analyse.{detail}")

    scope_meta = None
    if active:
        removed = scope_stats["excluded_non_human_mutating"]
        expected = whole["non_human_mutating"] - mean["non_human_mutating"]
        if removed != expected:
            raise SystemExit(
                f"scope accounting error: counted {removed} excluded non-human mutations, "
                f"denominator moved by {expected}")

        attributed_excluded = sum(
            1 for eid, reason in whole.get("reasons_by_event", {}).items()
            if reason == "attributed" and eid in set(scope_stats["excluded_ids"]))
        warnings = []
        clash = sorted(set((scope or {}).get("exclude_roles") or []) & set(roles or []))
        if clash:
            warnings.append("excluded role(s) that are listed in agents.yml: " + ", ".join(clash)
                            + " — their attributed events were removed")
        if attributed_excluded:
            warnings.append(f"{attributed_excluded} event(s) that would have been attributed were excluded")
        expected_attr = whole.get("attributed_to_named_agent", 0) - attributed_excluded
        if mean.get("attributed_to_named_agent", 0) != expected_attr:
            warnings.append(
                "scope changed fan-out classification: in-scope attributed "
                f"{mean.get('attributed_to_named_agent', 0)} != whole attributed "
                f"{whole.get('attributed_to_named_agent', 0)} - excluded attributed {attributed_excluded}; "
                "treat this scoped number as unstable")
        if scope_stats["unmatched_roles"]:
            warnings.append("exclusion matched nothing (case-sensitive exact match): roles "
                            + ", ".join(scope_stats["unmatched_roles"]))
        if scope_stats["unmatched_events"]:
            warnings.append("exclusion matched nothing (case-sensitive exact match): events "
                            + ", ".join(scope_stats["unmatched_events"]))
        if scope_stats["destructive_or_permission"]:
            warnings.append(f"{scope_stats['destructive_or_permission']} destructive or permission event(s) "
                            "were inside the excluded set and are not in the findings below")

        scope_meta = {
            "exclude_roles": sorted((scope or {}).get("exclude_roles") or []),
            "exclude_events": sorted((scope or {}).get("exclude_events") or []),
            "exclude_plumbing": bool((scope or {}).get("exclude_plumbing")),
            "plumbing_list": list((scope or {}).get("plumbing_list") or attr.PLUMBING_EVENTS),
            "excluded_events": scope_stats["excluded_events"],
            "excluded_non_human_mutating": removed,
            "excluded_role_count": len(scope_stats["excluded_by_role"]),
            "excluded_event_count": len(scope_stats["excluded_by_event"]),
            "excluded_by_role": scope_stats["excluded_by_role"],
            "excluded_by_event": scope_stats["excluded_by_event"],
            "attributed_excluded": attributed_excluded,
            "warnings": warnings,
            "unmatched_roles": scope_stats["unmatched_roles"],
            "unmatched_events": scope_stats["unmatched_events"],
            "destructive_or_permission": scope_stats["destructive_or_permission"],
            "whole_export": {"non_human_mutating": whole["non_human_mutating"],
                             "total_mutating": whole["total_mutating"],
                             "attributed": whole["attributed_to_named_agent"],
                             "coverage": whole["coverage"]},
            "in_scope": {"non_human_mutating": mean["non_human_mutating"],
                         "total_mutating": mean["total_mutating"],
                         "attributed": mean["attributed_to_named_agent"],
                         "coverage": mean["coverage"]},
        }
    alias = None
    resource_names = []
    if redact:
        # Fail closed before touching anything.
        # Replaces every role name in every rendered artefact. The map is derived
        # from the data, so verify rebuilds the same aliases from the same input.
        alias = _alias_map({"agent_roles": mean.get("agent_roles") or []}, parsed["events"])
        resource_names = sorted({str(e.get("resource")) for e in scoped_events
                                 if e.get("resource")})
        mean = _redact(mean, alias)
        _check_alias_safe(alias)
        scope_meta = _redact(scope_meta, alias) if scope_meta else None

    build_events = _redact_events(scoped_events, alias) if redact else scoped_events
    asff_findings = None
    if asff_format:
        try:
            asff_findings = asff.build_findings(mean, build_events)
        except ValueError as exc:
            raise SystemExit(str(exc))
    ctx = reporter.build(mean, parsed["coverage"], build_events, scope_meta)
    if window_spec is not None:
        ctx["window"] = window_spec
    if asff_findings is not None:
        ctx["asff"] = {"file": ASFF_FILE, "findings": len(asff_findings),
                       "schema_version": asff.SCHEMA_VERSION}
    if redact:
        ctx = _redact(ctx, alias)
    real_out = Path(out_dir)
    real_out.mkdir(parents=True, exist_ok=True)
    if redact:
        # Build the whole run in a scratch directory: nothing leaks into --out
        # until the post-write scan has passed.
        for stale in ("bundle.json", "truth.json", "events.normalised.jsonl",
                      ".whodid-run.json", "attribution.json", "coverage.json",
                      "findings.json", "findings.asff.json", "report.md", "report.html",
                      "receipt.json", "agents.yml"):
            (real_out / stale).unlink(missing_ok=True)
        # System temp, not next to --out: a crash must not leave raw scratch data
        # inside the repository tree.
        out = Path(tempfile.mkdtemp(prefix="whodid-redact-"))
    else:
        out = real_out
    out.mkdir(parents=True, exist_ok=True)
    rendered = reporter.write(out, ctx)
    if asff_findings is not None:
        (out / ASFF_FILE).write_text(
            json.dumps(asff_findings, indent=2, sort_keys=True) + "\n",
            encoding="utf-8", newline="\n")
    else:
        (out / ASFF_FILE).unlink(missing_ok=True)

    if not redact:
        # The normalised dump carries raw principals; a redacted run omits it.
        (out / "events.normalised.jsonl").write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in parsed["events"]),
            encoding="utf-8", newline="\n")
    attr_doc = mean
    if redact and isinstance(mean.get("reasons_by_event"), dict):
        # Event ids never leave the machine in a redacted artefact.
        attr_doc = dict(mean, reasons_by_event={
            f"event-{i:05d}": r for i, r in enumerate(mean["reasons_by_event"].values())})
    (out / "attribution.json").write_text(
        json.dumps(attr_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    (out / "coverage.json").write_text(
        json.dumps(parsed["coverage"], indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    (out / "findings.json").write_text(
        json.dumps(ctx["findings"], indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    agents_sha = None
    if agents_path and Path(agents_path).exists():
        if redact:
            # A redacted run must not ship the real agent list. Record only its
            # hash; verify takes a local copy via --agents.
            agents_sha = _sha_file(Path(agents_path))
            (out / "agents.yml").unlink(missing_ok=True)
        else:
            # Keep a copy with the run: verify needs the same agent list to
            # reproduce the numbers, and a receipt without it cannot be rechecked.
            dest = (out / "agents.yml").resolve()
            if Path(agents_path).resolve() != dest:
                shutil.copyfile(agents_path, dest)
            agents_sha = _sha_file(out / "agents.yml")
    else:
        # A reused out dir must not silently inherit a previous run's agent list.
        (out / "agents.yml").unlink(missing_ok=True)
    expected = list(ARTIFACTS) + (["agents.yml"] if agents_sha and not redact else [])
    hashes = {name: _sha_file(out / name) for name in expected if (out / name).exists()}

    receipt = {
        "schema": "whodid-receipt/0.2",
        "tool_version": __version__,
        "build_id": BUILD_ID,
        "issued_at": _now(),
        "input_manifest": _redact_manifest(manifest) if redact else manifest,
        "input_format": manifest.get("input_files", 0) > 1 and "directory" or "file",
        "mode": mean["mode"],
        "metric": mean["metric"],
        "value": mean["coverage"],
        "numerator": mean["attributed_to_named_agent"],
        "denominator": mean["non_human_mutating"],
        "named_coverage_available": mean["named_coverage_available"],
        "agents_sha256": agents_sha,
        "artifact_sha256": hashes,
        "artifacts_expected": expected,
        "not_proven": list(NOT_PROVEN),
        "anchoring": "none",
    }
    if redact:
        receipt["redacted"] = True
        receipt["alias_map_sha256"] = hashlib.sha256(
            json.dumps(alias, sort_keys=True).encode("utf-8")).hexdigest()
    if scope_meta:
        receipt["scoped"] = True
        receipt["whole_export_denominator"] = scope_meta["whole_export"]["non_human_mutating"]
        receipt["whole_export_value"] = scope_meta["whole_export"]["coverage"]
        receipt["metric"] = "scoped - " + receipt["metric"]
        receipt["scope"] = scope_meta
    if window_spec is not None:
        receipt["window"] = window_spec
    if asff_findings is not None:
        receipt["asff_sha256"] = _sha_file(out / ASFF_FILE)
    (out / "receipt.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")

    # Local pointer for re-verification. Never part of the receipt: it holds a
    # path, so a redacted run does not write one.
    if redact:
        (out / ".whodid-run.json").unlink(missing_ok=True)
    else:
        (out / ".whodid-run.json").write_text(
            json.dumps({"input_path": str(Path(source).resolve())}, indent=2) + "\n",
            encoding="utf-8", newline="\n")
    if redact:
        (out / "events.normalised.jsonl").unlink(missing_ok=True)
        # Scan the scratch directory; only a clean run is published.
        try:
            _assert_no_leaks(out, alias, skip=("agents.yml",), extra_names=resource_names)
            # Publish the receipt last: it is the run's commit marker.
            ordered = [p for p in out.iterdir() if p.name != "receipt.json"]
            ordered += [p for p in out.iterdir() if p.name == "receipt.json"]
            for p in ordered:
                shutil.move(str(p), str(real_out / p.name))
        finally:
            shutil.rmtree(out, ignore_errors=True)
        out = real_out
        rendered = {
            "report_md": str(real_out / "report.md"),
            "report_html": str(real_out / "report.html"),
            "markdown": rendered["markdown"],
        }

    return {"attribution": mean, "coverage": parsed["coverage"], "receipt": receipt,
            "rendered": rendered, "manifest": manifest, "out": out,
            "window": window_spec,
            "asff_findings": (len(asff_findings) if asff_findings is not None else None)}


def _write_bundle(out: Path) -> dict:
    mean = _read_json(out / "attribution.json")
    cov = _read_json(out / "coverage.json")
    receipt = _read_json(out / "receipt.json")
    names = [n for n in (cov.get("unrecognised_event_names") or []) if NAME_RE.match(str(n))][:MAX_NAMES]
    bundle = {
        "schema": "whodid-bundle/0.2",
        "build_id": receipt.get("build_id") or "unknown",
        "input_root_sha256": receipt["input_manifest"]["root_sha256"],
        "input_files": receipt["input_manifest"].get("input_files", 0),
        "mode": mean["mode"],
        "named_coverage_available": mean.get("named_coverage_available", False),
        "coverage": mean.get("coverage"),
        "numerator": mean["attributed_to_named_agent"],
        "denominator": mean["non_human_mutating"],
        "total_mutating": mean["total_mutating"],
        "candidate_role_count": mean.get("candidate_role_count", 0),
        "unused_agent_role_count": len(mean.get("unused_agent_roles") or []),
        "reason_counts": mean["reason_counts"],
        "unrecognised_event_names": names,
        "coverage_gaps": _coverage_gaps(cov, mean),
        "not_proven": list(NOT_PROVEN),
    }
    bundle["redacted"] = bool(receipt.get("redacted"))
    if receipt.get("window"):
        bundle["window"] = receipt["window"]
    if receipt.get("asff_sha256"):
        bundle["asff_sha256"] = receipt["asff_sha256"]
    sc = receipt.get("scope")
    if sc:
        bundle["scoped"] = True
        bundle["whole_export_denominator"] = (sc.get("whole_export") or {}).get("non_human_mutating", 0)
        bundle["whole_export_coverage"] = (sc.get("whole_export") or {}).get("coverage")
        bundle["scoped_total_mutating"] = (sc.get("in_scope") or {}).get("total_mutating")
        bundle["whole_export_total_mutating"] = (sc.get("whole_export") or {}).get("total_mutating")
        bundle["scope"] = {
            "exclude_plumbing": sc.get("exclude_plumbing", False),
            "excluded_role_count": sc.get("excluded_role_count", 0),
            "excluded_event_count": sc.get("excluded_event_count", 0),
            "excluded_events": sc.get("excluded_events", 0),
            "excluded_non_human_mutating": sc.get("excluded_non_human_mutating", 0),
            # Event NAMES are not customer data. Role names are, and never appear here.
            "excluded_event_names": [n for n in sorted((sc.get("excluded_by_event") or {}).keys())
                                     if NAME_RE.match(str(n))][:50],
        }
    (out / "bundle.json").write_text(
        json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    # Record the bundle in the receipt so verify knows one was issued.
    rp = out / "receipt.json"
    if rp.exists():
        receipt = _read_json(rp)
        receipt["bundle_sha256"] = _sha_file(out / "bundle.json")
        rp.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8", newline="\n")
    return bundle

def _redact_events(events: list, alias: dict) -> list:
    """Alias principals and remove resources from a redacted report event."""
    out = []
    for e in events:
        p = dict(e.get("principal") or {})
        for key in ("role_name", "session_name", "user_name", "invoked_by"):
            if p.get(key):
                p[key] = alias.get(p[key], p[key])
        item = dict(e, principal=p)
        if item.get("resource"):
            item["resource"] = "—"
        out.append(item)
    return out


def _redact_manifest(manifest: dict) -> dict:
    """Replace input file names with stable indexes; keep the hashes."""
    out = dict(manifest)
    files = manifest.get("files") or []
    if isinstance(files, list):
        out["files"] = [dict(f, path=f"input-{i:02d}") if isinstance(f, dict) else f
                        for i, f in enumerate(files, 1)]
    return out


def _alias_map(attribution: dict, events=None) -> dict:
    """Deterministic alias: sorted role names -> role-01, role-02, ...

    Built from every principal in the export plus the agent list, so the map is
    independent of the scope and can be inverted when verify replays a redacted
    receipt that only stores aliases.
    """
    names = set(attribution.get("agent_roles") or [])
    names |= {r.get("role") for r in (attribution.get("candidate_roles") or []) if r.get("role")}
    names |= set(attribution.get("unused_agent_roles") or [])
    for e in (events or []):
        p = e.get("principal") or {}
        for key in ("role_name", "user_name", "invoked_by"):
            if p.get(key):
                names.add(p[key])
        session = p.get("session_name")
        # Synthetic IAM-user sessions (key-prefix fallback or "none") are not
        # identities to alias and must not become global alias keys.
        if (session and session != "none" and not p.get("session_is_synthetic")):
            names.add(session)
    names.discard("")
    names.discard(None)
    return {n: f"role-{i:02d}" for i, n in enumerate(sorted(names), 1)}


def _check_alias_safe(alias: dict) -> None:
    """Refuse to redact if a real name already looks like an alias."""
    for name in alias:
        if re.fullmatch(r"role-\d\d", name):
            raise SystemExit("redaction aborted: a real role name already looks like an "
                             "alias (role-NN); refusing to produce ambiguous output")


def _redact(obj, alias: dict):
    """Replace every role name, longest first, in one regex pass.

    One alternation is not just faster than repeated str.replace: sequential
    replacement can re-substitute a name that a previous replacement produced.
    """
    if not alias:
        return obj
    pattern = re.compile(r"(?<![A-Za-z0-9_-])(?:"
                         + "|".join(re.escape(n) for n in sorted(alias, key=len, reverse=True))
                         + r")(?![A-Za-z0-9_-])")

    def walk(value):
        if isinstance(value, dict):
            return {walk(k) if isinstance(k, str) else k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, str):
            return pattern.sub(lambda m: alias[m.group(0)], value)
        return value

    return walk(obj)


def _action_section(text: str) -> str:
    """Return the report's Non-human actions section, where resource values appear."""
    for start_marker, end_marker in (("## Non-human actions", "\n## "),
                                     ("<h2>Non-human actions</h2>", "<h2>")):
        start = text.find(start_marker)
        if start != -1:
            body = start + len(start_marker)
            end = text.find(end_marker, body)
            return text[start:end if end != -1 else len(text)]
    return ""


def _assert_no_leaks(out: Path, alias: dict, skip=(), extra_names=()) -> None:
    """Post-write guard. Reports counts and file names, never the leaked string."""
    scan_names = list(alias)
    resource_names = [n for n in extra_names if n and n not in alias]
    bad = []
    for p in sorted(out.rglob("*")):
        if not p.is_file() or p.name in skip:
            continue
        try:
            text = scanner.decode(p.read_bytes())
        except OSError:
            continue
        kinds = set(scanner.scan_text(text, names=scan_names))
        if resource_names:
            section = _action_section(text)
            if section and scanner.scan_text(section, names=resource_names):
                kinds.add("resource_name")
        if kinds:
            bad.append(f"{p.name} ({', '.join(sorted(kinds))})")
    if bad:
        raise SystemExit(f"redaction failed closed: {len(bad)} file(s) still contain "
                         "identifiers: " + ", ".join(sorted(bad)[:5]))


def _scope_from_args(args) -> dict:
    roles = list(getattr(args, "exclude_role", None) or [])
    events = list(getattr(args, "exclude_event", None) or [])
    for label, values in (("--exclude-role", roles), ("--exclude-event", events)):
        if any(not str(v).strip() for v in values):
            raise SystemExit(f"{label} cannot be empty")
    return {
        "exclude_roles": roles,
        "exclude_events": events,
        "exclude_plumbing": bool(getattr(args, "exclude_plumbing", False)),
    }


def cmd_gen(args) -> int:
    b = generator.write(args.out, args.scenario, args.seed)
    print(json.dumps({"ok": True, "out": str(Path(args.out).resolve()), "scenario": args.scenario,
                      "seed": args.seed, "truth": b["truth"]}, indent=2, sort_keys=True))
    return 0


def _asff_payload(res, out_dir) -> dict:
    return {"file": str(Path(out_dir).resolve() / ASFF_FILE),
            "findings": res.get("asff_findings", 0),
            "schema_version": asff.SCHEMA_VERSION}


def cmd_analyze(args) -> int:
    res = _analyse(args.path, args.out, args.agents, scope=_scope_from_args(args),
                   redact=bool(getattr(args, "redact", False)),
                   asff_format=(getattr(args, "format", "report") == "asff"))
    payload = {"ok": True, "out": str(Path(args.out).resolve()),
               "mode": res["attribution"]["mode"],
               "coverage": res["attribution"]["coverage"],
               "named_coverage_available": res["attribution"]["named_coverage_available"],
               "scoped": bool(res["receipt"].get("scoped")),
               "redacted": bool(res["receipt"].get("redacted")),
               "build_id": res["receipt"].get("build_id"),
               "whole_export_coverage": ((res["receipt"].get("scope") or {}).get("whole_export") or {}).get("coverage"),
               "report": res["rendered"]["report_md"]}
    if res["receipt"].get("asff_sha256"):
        payload["asff"] = _asff_payload(res, args.out)
    print(json.dumps(payload, indent=2))
    _emit_hint()
    return 0


def _window_command(args, command: str) -> int:
    res = _analyse(args.path, args.out, args.agents, scope=_scope_from_args(args),
                   redact=bool(getattr(args, "redact", False)),
                   window={"command": command, "since": args.since},
                   asff_format=(getattr(args, "format", "report") == "asff"))
    win = res["receipt"].get("window") or {}
    payload = {"ok": True, "command": command, "since": win.get("since"),
               "window": win, "out": str(Path(args.out).resolve()),
               "mode": res["attribution"]["mode"],
               "coverage": res["attribution"]["coverage"],
               "named_coverage_available": res["attribution"]["named_coverage_available"],
               "scoped": bool(res["receipt"].get("scoped")),
               "redacted": bool(res["receipt"].get("redacted")),
               "build_id": res["receipt"].get("build_id"),
               "whole_export_coverage": ((res["receipt"].get("scope") or {}).get("whole_export") or {}).get("coverage"),
               "report": res["rendered"]["report_md"]}
    if res["receipt"].get("asff_sha256"):
        payload["asff"] = _asff_payload(res, args.out)
    print(json.dumps(payload, indent=2))
    _emit_hint()
    return 0


def cmd_changes(args) -> int:
    return _window_command(args, "changes")


def cmd_incident(args) -> int:
    return _window_command(args, "incident")


def cmd_demo(args) -> int:
    if attr.scope_is_active(_scope_from_args(args)):
        print(json.dumps({"ok": False,
                          "reason": "demo does not accept scope flags: the synthetic ground truth is "
                                    "defined for the whole scenario. Run analyze --exclude-* on a real "
                                    "export instead."}))
        return 2
    out = Path(args.out)
    generator.write(out, args.scenario, args.seed)
    res = _analyse(out / "trail.json", out, out / "agents.yml", scope=_scope_from_args(args))
    matches, truth_cov = None, None
    tp = out / "truth.json"
    if tp.exists():
        truth_cov = _read_json(tp)["coverage"]
        matches = truth_cov == res["attribution"]["coverage"]
    print(json.dumps({"ok": bool(matches), "out": str(out.resolve()),
                      "coverage": res["attribution"]["coverage"],
                      "matches_truth": matches,
                      "report": res["rendered"]["report_md"]}, indent=2))
    if matches is False:
        print("demo: computed coverage does not match truth.json", file=sys.stderr)
        return 1
    return 0


def cmd_bundle(args) -> int:
    out = Path(args.out)
    if not (out / "attribution.json").exists():
        print(json.dumps({"ok": False, "reason": "run `whodid analyze` first"}))
        return 1
    if getattr(args, "redact", False):
        receipt_doc = _read_json(out / "receipt.json") if (out / "receipt.json").exists() else {}
        if not receipt_doc.get("redacted"):
            print(json.dumps({"ok": False,
                              "reason": "this run was not redacted; re-run analyze --redact"}))
            return 2
    b = _write_bundle(out)
    print(json.dumps({"ok": True, "bundle": str(out / "bundle.json"),
                      "coverage": b["coverage"], "denominator": b["denominator"],
                      "named_coverage_available": b["named_coverage_available"],
                      "scoped": bool(b.get("scoped")),
                      "redacted": bool(b.get("redacted")),
                      "build_id": b.get("build_id"),
                      "whole_export_coverage": b.get("whole_export_coverage"),
                      "bytes": (out / "bundle.json").stat().st_size}, indent=2))
    return 0


def cmd_receipt(args) -> int:
    out = Path(args.out)
    if not (out / "receipt.json").exists():
        print(json.dumps({"ok": False, "reason": "run `whodid analyze` first"}))
        return 1
    r = _read_json(out / "receipt.json")
    print(json.dumps({"ok": True, "receipt": str(out / "receipt.json"), "value": r.get("value"),
                      "anchoring": r.get("anchoring"), "not_proven": len(r.get("not_proven", [])),
                      "scoped": bool(r.get("scoped")),
                      "whole_export_coverage": ((r.get("scope") or {}).get("whole_export") or {}).get("coverage"),
                      "artifacts": len(r.get("artifact_sha256", {}))}, indent=2))
    return 0


class _ScopeAbort(Exception):
    """Internal signal: the recorded scope cannot be replayed."""


def _resolve_input(out: Path, override):
    if override:
        return Path(override)
    pointer = out / ".whodid-run.json"
    if pointer.exists():
        try:
            p = Path(_read_json(pointer)["input_path"])
            if p.exists():
                return p
        except (OSError, json.JSONDecodeError, KeyError):
            pass
    return None


def cmd_verify(args) -> int:
    """Re-derive the run from the input and compare every recorded field."""
    out = Path(args.out)
    problems = []
    try:
        receipt = _read_json(out / "receipt.json")
    except (OSError, json.JSONDecodeError) as e:
        print(json.dumps({"ok": False, "problems": [f"cannot read receipt: {e}"]}, indent=2))
        return 1
    window_spec = receipt.get("window")
    asff_hash = receipt.get("asff_sha256")
    asff_path = out / ASFF_FILE

    # 1. The expected artefact set is fixed in code, not taken from the receipt.
    want = set(ARTIFACT_SET) | ({AGENTS_ARTIFACT} if receipt.get("agents_sha256") else set())
    declared = set(receipt.get("artifacts_expected") or [])
    recorded = set(receipt.get("artifact_sha256") or {})
    # A redacted run may be shipped without agents.yml; --agents supplies it, so it
    # is no longer an artefact that has to exist inside the run directory.
    if getattr(args, "agents", None) and not (out / AGENTS_ARTIFACT).exists():
        want = want - {AGENTS_ARTIFACT}
        declared = declared - {AGENTS_ARTIFACT}
        recorded = recorded - {AGENTS_ARTIFACT}
    if declared != want:
        problems.append(f"artifacts_expected_mismatch: receipt declares {sorted(declared)}, "
                        f"expected {sorted(want)}")
    if recorded != want:
        problems.append(f"artifact_sha256_incomplete: recorded {sorted(recorded)}, "
                        f"expected {sorted(want)}")
    # 2. Every recorded artefact must still hash the same.
    for name, expected_hash in {n: (receipt.get("artifact_sha256") or {}).get(n) for n in recorded}.items():
        p = out / name
        if not p.exists():
            problems.append(f"artifact_missing: {name}")
        elif _sha_file(p) != expected_hash:
            problems.append(f"artifact_mismatch: {name}")

    if asff_hash:
        if not asff_path.exists():
            problems.append("asff_missing: findings.asff.json is missing")
        elif _sha_file(asff_path) != asff_hash:
            problems.append("asff_mismatch: findings.asff.json does not match its recorded hash")
    elif asff_path.exists():
        problems.append("asff_unrecorded: findings.asff.json exists but the receipt has no asff_sha256")

    # 3. Limits and anchoring are part of what a receipt is.
    if not receipt.get("not_proven"):
        problems.append("limits_missing: receipt.not_proven is empty")
    if receipt.get("anchoring") != "none":
        problems.append("anchoring_mismatch: v0 receipts are unanchored")

    # 4. Re-run the analysis and compare every receipt field except the timestamp.
    src = _resolve_input(out, args.input)
    recomputed = False
    if src is None:
        problems.append("input_missing: no reachable input (pass --input or keep .whodid-run.json)")
    else:
        try:
            records, meta, manifest = parser.load_source(src, allow_empty=bool(window_spec))
        except SystemExit as e:
            records = None
            problems.append(f"input_unreadable: {e}")
        if records is not None:
            if manifest["root_sha256"] != receipt.get("input_manifest", {}).get("root_sha256"):
                problems.append("input_mismatch: input manifest root hash differs from the receipt")
            else:
                agents = out / AGENTS_ARTIFACT if (out / AGENTS_ARTIFACT).exists() else None
                if getattr(args, "agents", None) and Path(args.agents).exists():
                    agents = Path(args.agents)
                if receipt.get("agents_sha256"):
                    if agents is None:
                        problems.append("agents_missing: receipt records an agents.yml that is gone "
                                        "(pass --agents with a local copy)")
                    elif _sha_file(agents) != receipt["agents_sha256"]:
                        problems.append("agents_mismatch: agents.yml changed since the run")
                tmp = Path(tempfile.mkdtemp(prefix="whodid-verify-"))
                try:
                    try:
                        _analyse(src, tmp, agents, scope=receipt.get("scope"),
                                 redact=bool(receipt.get("redacted")),
                                 window=window_spec, asff_format=bool(asff_hash))
                    except SystemExit as e:
                        msg = str(e)
                        if msg.startswith("window_anchor_mismatch:"):
                            problems.append(msg)
                        else:
                            problems.append(f"scope_invalid: {e}")
                        raise _ScopeAbort()
                    fresh = _read_json(tmp / "receipt.json")
                    # Fields added after a receipt was issued are optional: an old
                    # receipt must keep verifying, it just cannot assert them.
                    OPTIONAL_NEW = {"build_id", "redacted", "alias_map_sha256",
                                    "scoped", "whole_export_denominator", "whole_export_value",
                                    "window", "asff_sha256"}
                    allowed_extra = {"bundle_sha256"} if "bundle_sha256" in receipt else set()
                    if not (set(fresh) - set(receipt)) <= OPTIONAL_NEW | allowed_extra:
                        problems.append(
                            "receipt_key_set_mismatch: receipt keys differ from a fresh run")
                    for key, value in receipt.items():
                        if key in ("issued_at", "bundle_sha256"):
                            continue  # timestamp varies; the bundle is checked separately
                        if key not in fresh and key in OPTIONAL_NEW:
                            continue  # this receipt predates the field
                        if key not in fresh:
                            problems.append(f"receipt_field_missing: {key} is not produced by this version")
                        elif fresh[key] != value:
                            problems.append(f"receipt_field_mismatch: {key} differs from a fresh run")
                    artifact_diffs = []
                    for name in sorted(want):
                        a, b = out / name, tmp / name
                        if not a.exists() or not b.exists():
                            continue
                        if a.read_bytes() != b.read_bytes():
                            artifact_diffs.append(name)
                    if asff_hash:
                        fresh_asff = tmp / ASFF_FILE
                        if not fresh_asff.exists():
                            problems.append("asff_recompute_missing: fresh run did not produce findings.asff.json")
                        elif _sha_file(fresh_asff) != asff_hash:
                            problems.append("asff_mismatch: findings.asff.json differs from a fresh run")
                        elif asff_path.exists() and asff_path.read_bytes() != fresh_asff.read_bytes():
                            problems.append("asff_mismatch: findings.asff.json differs from a fresh run")
                    counts_match = (fresh.get("numerator") == receipt.get("numerator")
                                    and fresh.get("denominator") == receipt.get("denominator")
                                    and fresh.get("value") == receipt.get("value"))
                    # Only narrative differences count as a stale build. A change to the
                    # data artefact itself is a count change, never a cosmetic one.
                    narrative_only = "attribution.json" not in artifact_diffs
                    if artifact_diffs and counts_match and narrative_only:
                        problems.append("stale_artifacts: the counts match, but "
                                        + ", ".join(artifact_diffs)
                                        + " were produced by a different build; re-run analyze")
                    else:
                        for name in artifact_diffs:
                            problems.append(f"recompute_mismatch: {name} differs from a fresh run")

                    # The bundle is checked whenever it exists. Deleting
                    # bundle_sha256 from the receipt must not silence it.
                    bp = out / "bundle.json"
                    if bp.exists():
                        if not receipt.get("bundle_sha256"):
                            problems.append("bundle_unrecorded: bundle.json exists but the receipt has no hash")
                        else:
                            _write_bundle(tmp)
                            if _sha_file(bp) != receipt["bundle_sha256"]:
                                problems.append("bundle_mismatch: bundle.json does not match its recorded hash")
                            elif bp.read_bytes() != (tmp / "bundle.json").read_bytes():
                                problems.append("bundle_mismatch: bundle.json differs from a freshly built one")
                    elif receipt.get("bundle_sha256"):
                        problems.append("bundle_missing: receipt records a bundle that is gone")
                except _ScopeAbort:
                    pass
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)
                recomputed = True

    # 5. Demo runs carry ground truth; a mismatch is evidence, not noise.
    truth = out / "truth.json"
    if truth.exists():
        t = _read_json(truth)
        if t.get("coverage") != receipt.get("value"):
            problems.append(f"truth_mismatch: truth {t.get('coverage')} != {receipt.get('value')}")
    sc_sum = None
    if receipt.get("scope"):
        sc = receipt["scope"]
        sc_sum = {"exclude_roles": sc.get("exclude_roles"),
                  "exclude_events": sc.get("exclude_events"),
                  "exclude_plumbing": sc.get("exclude_plumbing"),
                  "excluded_events": sc.get("excluded_events"),
                  "excluded_non_human_mutating": sc.get("excluded_non_human_mutating"),
                  "in_scope": (sc.get("in_scope") or {}).get("non_human_mutating"),
                  "whole_export": (sc.get("whole_export") or {}).get("non_human_mutating")}
    print(json.dumps({"ok": not problems, "recomputed": recomputed,
                      "input_verified": recomputed and not any(p.startswith("input_") for p in problems),
                      "artifacts_checked": len(want), "coverage": receipt.get("value"),
                      "scoped": bool(receipt.get("scoped")),
                      "whole_export_coverage": ((receipt.get("scope") or {}).get("whole_export") or {}).get("coverage"),
                      "scope": sc_sum,
                      "problems": problems}, indent=2))
    return 0 if not problems else 1

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="whodid", description="Attribution of AWS changes to named AI agents")
    ap.add_argument("--version", action="version", version=TOOL)
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="generate a synthetic trail, analyse it, write a report")
    d.add_argument("--out", required=True)
    d.add_argument("--scenario", default="shared-role", choices=generator.SCENARIOS)
    d.add_argument("--seed", type=int, default=7)
    d.set_defaults(fn=cmd_demo)

    g = sub.add_parser("gen", help="write a synthetic trail with ground truth")
    g.add_argument("--scenario", required=True, choices=generator.SCENARIOS)
    g.add_argument("--seed", type=int, default=7)
    g.add_argument("--out", required=True)
    g.set_defaults(fn=cmd_gen)
    d.add_argument("--exclude-role", action="append", default=None, metavar="ROLE")
    d.add_argument("--exclude-event", action="append", default=None, metavar="EVENT")
    d.add_argument("--exclude-plumbing", action="store_true")

    a = sub.add_parser("analyze", help="analyse an export (file, .jsonl, .json.gz, or a directory)")
    a.add_argument("path")
    a.add_argument("--agents", default=None)
    a.add_argument("--exclude-role", action="append", default=None, metavar="ROLE",
                   help="exclude events for this role; case-sensitive exact match (repeatable)")
    a.add_argument("--exclude-event", action="append", default=None, metavar="EVENT",
                   help="exclude this event name; case-sensitive exact match (repeatable)")
    a.add_argument("--exclude-plumbing", action="store_true",
                   help="exclude the documented platform-plumbing event list")
    a.add_argument("--redact", action="store_true",
                   help="replace role names with stable role-NN aliases in every output")
    a.add_argument("--format", choices=("report", "asff"), default="report",
                   help="write findings.asff.json for Security Hub in addition to the report")
    a.add_argument("--out", required=True)
    a.set_defaults(fn=cmd_analyze)

    def _add_window_command(name, default_since, help_text, fn):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("path")
        p.add_argument("--agents", default=None)
        p.add_argument("--exclude-role", action="append", default=None, metavar="ROLE",
                       help="exclude events for this role; case-sensitive exact match (repeatable)")
        p.add_argument("--exclude-event", action="append", default=None, metavar="EVENT",
                       help="exclude this event name; case-sensitive exact match (repeatable)")
        p.add_argument("--exclude-plumbing", action="store_true",
                       help="exclude the documented platform-plumbing event list")
        p.add_argument("--redact", action="store_true",
                       help="replace role names with stable role-NN aliases in every output")
        p.add_argument("--since", default=default_since, metavar="DURATION",
                       help=f"window length ending at the latest eventTime in the export (default: {default_since})")
        p.add_argument("--format", choices=("report", "asff"), default="report",
                       help="write findings.asff.json for Security Hub in addition to the report")
        p.add_argument("--out", required=True)
        p.set_defaults(fn=fn)
        return p

    _add_window_command("changes", "7d",
                        "weekly view of changes in the export (default --since 7d)",
                        cmd_changes)
    _add_window_command("incident", "2h",
                        "incident view of the last window in the export (default --since 2h)",
                        cmd_incident)

    b = sub.add_parser("bundle", help="write a counts-only bundle.json")
    b.add_argument("out")
    b.add_argument("--redact", action="store_true",
                   help="redact role names recorded in this run")
    b.set_defaults(fn=cmd_bundle)

    r = sub.add_parser("receipt", help="show the local receipt for a run")
    r.add_argument("out")
    r.set_defaults(fn=cmd_receipt)

    v = sub.add_parser("verify", help="re-compute from the input and verify every artefact")
    v.add_argument("out")
    v.add_argument("--agents", default=None,
                   help="agent list for a redacted run whose agents.yml was not shipped")
    v.add_argument("--input", default=None, help="where the original export is now")
    v.set_defaults(fn=cmd_verify)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
