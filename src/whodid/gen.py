"""Synthetic CloudTrail generator with recorded ground truth.

Deterministic: the same scenario and seed produce byte-identical output.
The `truth.json` numbers are derived from construction labels, not from the
attribution code, so a test that compares them is a real cross-check.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from typing import Any

ACCOUNT = "123456789012"

AGENT_ALPHA = "agent-alpha"
AGENT_BETA = "agent-beta"
SHARED = "shared-ops"
SSO_ROLE = "AWSReservedSSO_PlatformAdmin"
SERVICE_LINKED = "AWSServiceRoleForElasticLoadBalancing"

MUTATING = {
    "create": [("s3.amazonaws.com", "PutObject"), ("lambda.amazonaws.com", "CreateFunction"),
               ("ec2.amazonaws.com", "RunInstances"), ("dynamodb.amazonaws.com", "PutItem")],
    "update": [("lambda.amazonaws.com", "UpdateFunctionCode"), ("s3.amazonaws.com", "PutBucketPolicy")],
    "delete": [("s3.amazonaws.com", "DeleteObject"), ("ec2.amazonaws.com", "TerminateInstances"),
               ("iam.amazonaws.com", "DeleteRole")],
    "permission": [("iam.amazonaws.com", "AttachRolePolicy"), ("iam.amazonaws.com", "CreateAccessKey"),
                   ("iam.amazonaws.com", "PutRolePolicy")],
}
READ_ONLY = [("s3.amazonaws.com", "GetObject"), ("ec2.amazonaws.com", "DescribeInstances"),
             ("sts.amazonaws.com", "GetCallerIdentity")]

SCENARIOS = ("clean", "shared-role", "human-sso-agent", "runaway-loop")

START = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _assumed(role: str, session: str) -> dict:
    return {
        "type": "AssumedRole",
        "principalId": f"AROAEXAMPLE:{session}",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}",
        "accessKeyId": "ASIA" + "X" * 16,
        "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{role}",
                                            "userName": role}},
    }


def _sso(session: str) -> dict:
    return {
        "type": "AssumedRole",
        "principalId": f"AROASSO:{session}",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{SSO_ROLE}/{session}",
        "accessKeyId": "ASIA" + "Y" * 16,
        "sessionContext": {"sessionIssuer": {"type": "Role", "arn": f"arn:aws:iam::{ACCOUNT}:role/{SSO_ROLE}",
                                            "userName": SSO_ROLE}},
    }


def _service() -> dict:
    return {"type": "AWSService", "invokedBy": "elasticloadbalancing.amazonaws.com"}


def _event(rng: random.Random, when: datetime, ident: dict, source: str, name: str,
           mutation_class: str | None, region: str, error: str | None = None,
           extra: dict | None = None) -> dict:
    ev = {
        "eventID": "%032x" % rng.getrandbits(128),
        "eventTime": _iso(when),
        "eventName": name,
        "eventSource": source,
        "awsRegion": region,
        "sourceIPAddress": "203.0.113.%d" % rng.randint(2, 250),
        "userAgent": "aws-cli/2.15.0",
        "recipientAccountId": ACCOUNT,
        "userIdentity": ident,
        "readOnly": mutation_class is None,
        "eventCategory": "Management",
    }
    if mutation_class:
        ev["mutationClass"] = mutation_class
    if error:
        ev["errorCode"] = error
    if extra:
        ev["requestParameters"] = extra
    return ev


def _pick(rng: random.Random, mutation_class: str):
    return rng.choice(MUTATING[mutation_class])


def _spread(rng: random.Random, day_start: datetime, count: int) -> list:
    return sorted(day_start + timedelta(seconds=rng.randrange(0, 86400)) for _ in range(count))



def generate(scenario: str, seed: int = 7) -> dict:
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
    rng = random.Random(seed)
    raw: list[dict] = []
    labelled: list[tuple[dict, str | None]] = []  # (event, truth_reason or None for human)

    region_main = "us-east-1"
    region_alt = "eu-west-1"

    def emit(ident, source, name, mclass, when, region, error=None, extra=None, human=False, reason=None):
        ev = _event(rng, when, ident, source, name, mclass, region, error, extra)
        raw.append(ev)
        if human or mclass is None or error:
            labelled.append((ev, None))
        else:
            labelled.append((ev, reason))

    # ---- planned sessions: (role, session, session_start_offset_seconds) ----
    plan = []
    if scenario == "clean":
        plan = [(AGENT_ALPHA, "s-alpha-1", 3600, 45), (AGENT_BETA, "s-beta-1", 9000, 30),
                (SHARED, "s-shared-1", 14000, 6)]
    elif scenario == "shared-role":
        plan = [(AGENT_ALPHA, "s-alpha-1", 3600, 40), (AGENT_BETA, "s-beta-1", 9000, 25),
                (SHARED, "s-shared-1", 14000, 55), (SHARED, "s-shared-2", 50000, 35),
                (SHARED, "s-shared-3", 90000, 20)]
    elif scenario == "human-sso-agent":
        # a fan-out pair on a listed role, plus name confusion in both directions
        plan = [(AGENT_ALPHA, "dup-1", 3600, 20), (AGENT_ALPHA, "dup-2", 3600 + 30, 20),
                (AGENT_ALPHA, "s-alpha-unique", 40000, 30), (AGENT_BETA, "s-beta-1", 9000, 25)]
    else:  # runaway-loop
        plan = [(AGENT_ALPHA, "s-loop", 3600, 320)]

    # ---- build sessions and their pair sets, so fan-out can be computed ----
    sessions = {}  # session_key -> {"role","pairs":set,"first":int,"events":[...]}
    dup_cache = {}
    for role, session, offset, count in plan:
        key = (role, session)
        if session.startswith("dup-"):
            # An indistinguishable pair: identical events at identical times, so the
            # 60-second fan-out rule must flag both sessions as shared_session.
            if "dup" not in dup_cache:
                start = START + timedelta(seconds=offset)
                times = sorted(start + timedelta(seconds=rng.randrange(0, 3600)) for _ in range(count))
                pairs, evs = set(), []
                for t in times:
                    mclass = rng.choice(list(MUTATING))
                    source, name = _pick(rng, mclass)
                    pairs.add((source, mclass))
                    evs.append((t, source, name, mclass))
                dup_cache["dup"] = {"pairs": pairs, "events": evs}
            cached = dup_cache["dup"]
            sessions[key] = {"role": role, "pairs": set(cached["pairs"]),
                             "first": int(cached["events"][0][0].timestamp()),
                             "events": list(cached["events"])}
            continue
        start = START + timedelta(seconds=offset)
        times = sorted(start + timedelta(seconds=rng.randrange(0, 6 * 3600)) for _ in range(count))
        pairs, evs = set(), []
        for t in times:
            mclass = rng.choice(list(MUTATING))
            source, name = _pick(rng, mclass)
            pairs.add((source, mclass))
            evs.append((t, source, name, mclass))
        sessions[key] = {"role": role, "pairs": pairs, "first": int(times[0].timestamp()), "events": evs}


    listed_roles = {AGENT_ALPHA, AGENT_BETA}
    if scenario == "runaway-loop":
        listed_roles = {AGENT_ALPHA}
    if scenario == "shared-role":
        listed_roles = {AGENT_ALPHA, AGENT_BETA}

    # ---- emit the planned sessions with their truth labels ----
    for (role, session), s in sessions.items():
        ident = _assumed(role, session)
        for (t, source, name, mclass) in s["events"]:
            # Label by construction. No fan-out re-derivation here: the generator
            # knows which sessions it built to be indistinguishable.
            if session.startswith("dup-"):
                reason = "shared_session"
            elif role not in listed_roles:
                reason = "shared_role"
            else:
                reason = "attributed"
            emit(ident, source, name, mclass, t, region_main, reason=reason)

    # ---- noise: humans, services, errors, reads, oddities ----
    for i in range(6):
        t = START + timedelta(days=i * 4, hours=9, minutes=rng.randrange(0, 60))
        source, name = rng.choice(READ_ONLY)
        emit(_sso(f"alice-{i}"), source, name, None, t, region_main, human=True)

    for i in range(3):
        t = START + timedelta(days=i * 7, hours=3)
        emit(_sso("bob"), "s3.amazonaws.com", "DeleteObject", "delete", t, region_main)

    for i in range(4):
        t = START + timedelta(days=i * 5, hours=6)
        emit(_service(), "elasticloadbalancing.amazonaws.com", "CreateLoadBalancer", "create", t, region_alt, reason="service_linked")

    for i in range(3):
        t = START + timedelta(days=i * 6, hours=11)
        emit(_assumed(AGENT_ALPHA, "s-alpha-1"), "ec2.amazonaws.com", "TerminateInstances", "delete", t,
             region_main, error="AccessDenied")

    # unknown event name, on a listed role and a unique session
    emit(_assumed(AGENT_ALPHA, "s-alpha-1"), "frobnicate.amazonaws.com", "DoThing", "create",
         START + timedelta(days=12, hours=4), region_main, reason="attributed")

    # agent acting with a human-looking session name (still non-human)
    if scenario == "human-sso-agent":
        emit(_assumed(AGENT_ALPHA, SSO_ROLE), "iam.amazonaws.com", "PutRolePolicy", "permission",
             START + timedelta(days=9, hours=10), region_main, reason="attributed")
        # a human whose session name looks like an agent — still human
        emit(_sso(AGENT_ALPHA), "s3.amazonaws.com", "DeleteObject", "delete",
             START + timedelta(days=9, hours=11), region_main, human=True)

    # an assumed role with no session name -> no_session
    if scenario in ("shared-role", "human-sso-agent"):
        ident = {"type": "AssumedRole", "principalId": "AROAEMPTY", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{AGENT_BETA}/"}
        emit(ident, "s3.amazonaws.com", "PutObject", "create", START + timedelta(days=15, hours=2),
             region_main, reason="no_session")

    # secret-named field in one fixture (must be redacted by the parser)
    secret_extra = None
    if scenario == "shared-role":
        secret_extra = {"bucketName": "prod-logs", "password": "hunter2-do-not-leak",
                        "secretAccessKey": "not-a-real-secret-value"}
    emit(_assumed(AGENT_ALPHA, "s-alpha-1"), "s3.amazonaws.com", "PutObject", "create",
         START + timedelta(days=3, hours=5), region_main, extra=secret_extra, reason="attributed")

    # ---- ground truth from labels ----
    # Ground truth is the set of labels assigned at construction. This file does
    # not re-implement human detection or the fan-out rule: that would make the
    # comparison circular.
    total_mutating = 0
    non_human = 0
    attributed = 0
    human = 0
    reasons = {"shared_role": 0, "shared_session": 0, "unknown_principal": 0,
               "service_linked": 0, "no_session": 0}
    for ev, reason in labelled:
        if ev.get("readOnly") or ev.get("errorCode"):
            continue
        total_mutating += 1
        if reason is None:
            human += 1
            continue
        non_human += 1
        if reason == "attributed":
            attributed += 1
        elif reason in reasons:
            reasons[reason] += 1

    coverage = "%.4f" % (attributed / non_human) if non_human else "0.0000"
    truth = {
        "scenario": scenario,
        "seed": seed,
        "window": {"from": _iso(START), "to": _iso(START + timedelta(days=30))},
        "total_mutating": total_mutating,
        "non_human_mutating": non_human,
        "attributed_to_named_agent": attributed,
        "coverage": coverage,
        "reason_counts": reasons,
        "agent_roles": sorted(listed_roles),
        "human_mutating": human,
    }

    records = sorted(raw, key=lambda e: (e["eventTime"], e["eventID"]))
    meta = {
        "scenario": scenario,
        "seed": seed,
        "regions": [region_main, region_alt],
        "partial_regions": scenario == "shared-role",
        "management_events_complete": scenario != "shared-role",
        "synthetic": True,
    }
    return {"records": records, "truth": truth, "meta": meta,
            "agents_yml": "roles:\n" + "".join(f"  - {r}\n" for r in sorted(listed_roles))}


def write(outdir, scenario: str, seed: int = 7) -> dict:
    """Write trail.json, trail.jsonl, truth.json, agents.yml, meta.json."""
    from pathlib import Path

    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    bundle = generate(scenario, seed)

    (out / "trail.json").write_text(
        json.dumps({"Records": bundle["records"]}, indent=1, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    with (out / "trail.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for ev in bundle["records"]:
            f.write(json.dumps(ev, sort_keys=True) + "\n")
    (out / "truth.json").write_text(
        json.dumps(bundle["truth"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    (out / "agents.yml").write_text(bundle["agents_yml"], encoding="utf-8", newline="\n")
    (out / "meta.json").write_text(
        json.dumps(bundle["meta"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8", newline="\n")
    return bundle
