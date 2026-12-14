"""Generate the synthetic T1-shape fixture.

The real T1 export is one account's CloudTrail and cannot be committed. This
script reproduces its *shape* with synthetic names so the two scoped numbers can
be asserted in CI forever:

    whole export   519 non-human mutating, 8 attributed -> 1.54 %
    --exclude-plumbing          498 excluded -> 21 in scope -> 38.10 %
    --exclude-role PlatformHeartbeat --exclude-role PlatformLogs
                                497 excluded -> 22 in scope -> 36.36 %

Run from the repository root:

    python tests/fixtures/t1_shape/make_fixture.py

It writes cloudtrail.json, agents.yml and expected.json next to itself.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE
OUT.mkdir(parents=True, exist_ok=True)

# Real counts, synthetic names.
HEARTBEATS = 336          # PlatformHeartbeat -> UpdateInstanceInformation
LOG_STREAMS = 161         # PlatformLogs      -> CreateLogStream
EXTRA_LOG_STREAM = 1      # TaskExecution     -> CreateLogStream (the 162nd)
AGENT_EVENTS = 4          # per agent role
UNKNOWN_EVENTS = 8        # principal-less / unknown type
SERVICE_EVENTS = 1        # AWSService principal

READ_ONLY_BULK = 1000     # keeps the error/read split realistic without 10 MB
ERROR_BULK = 500

BASE_TIME = "2026-12-12T05:00:00Z"


def _ident_role(role: str, session: str) -> dict:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::000000000000:assumed-role/{role}/{session}",
        "sessionContext": {"sessionIssuer": {"type": "Role", "userName": role}},
    }


def _event(i: int, role: str, session: str, source: str, name: str,
           mutation: str | None, *, read_only: bool, error: str | None = None,
           ident: dict | None = None) -> dict:
    minute, second = divmod(i, 60)
    body = {
        "eventVersion": "1.09",
        "eventID": f"fixture-{i:06d}",
        "eventTime": f"2026-12-12T{5 + minute // 60:02d}:{minute % 60:02d}:{second:02d}Z",
        "eventSource": source,
        "eventName": name,
        "awsRegion": "us-east-1",
        "readOnly": read_only,
        "eventCategory": "Management",
        "userIdentity": ident if ident is not None else _ident_role(role, session),
    }
    if not read_only:
        body["readOnly"] = False
    if mutation:
        body["mutationClass"] = mutation
    if error:
        body["errorCode"] = error
        body["errorMessage"] = "Synthetic error for the T1 fixture"
    return body


def build() -> list:
    out = []
    i = 0

    for _ in range(HEARTBEATS):
        out.append(_event(i, "PlatformHeartbeat", f"hb-{i}", "ssm.amazonaws.com",
                          "UpdateInstanceInformation", "update", read_only=False))
        i += 1

    for _ in range(LOG_STREAMS):
        out.append(_event(i, "PlatformLogs", f"logs-{i}", "logs.amazonaws.com",
                          "CreateLogStream", "create", read_only=False))
        i += 1

    for _ in range(EXTRA_LOG_STREAM):
        out.append(_event(i, "TaskExecution", "ecs-task", "logs.amazonaws.com",
                          "CreateLogStream", "create", read_only=False))
        i += 1

    for n, role in enumerate(("AgentAlpha", "AgentBeta", "SharedOps")):
        for action, source, mutation in (("CreateBucket", "s3.amazonaws.com", "create"),
                                         ("PutObject", "s3.amazonaws.com", "create"),
                                         ("DeleteObject", "s3.amazonaws.com", "delete"),
                                         ("CreateTable", "dynamodb.amazonaws.com", "create")):
            out.append(_event(i, role, f"{role.lower()}-{n}", source, action, mutation,
                              read_only=False))
            i += 1

    for _ in range(UNKNOWN_EVENTS):
        out.append(_event(i, "", "", "iam.amazonaws.com", "CreateUser", "create",
                          read_only=False,
                          ident={"type": "Unknown", "arn": "", "principalId": "AIDAFIXTURE"}))
        i += 1

    for _ in range(SERVICE_EVENTS):
        out.append(_event(i, "", "", "ecs.amazonaws.com", "CreateService", "create",
                          read_only=False,
                          ident={"type": "AWSService", "invokedBy": "ecs.amazonaws.com"}))
        i += 1

    for _ in range(READ_ONLY_BULK):
        out.append(_event(i, "AgentAlpha", "alpha-read", "s3.amazonaws.com", "GetObject",
                          None, read_only=True))
        i += 1

    for _ in range(ERROR_BULK):
        out.append(_event(i, "SharedOps", "shared-err", "s3.amazonaws.com", "PutObject",
                          "create", read_only=False, error="AccessDenied"))
        i += 1

    return out


EXPECTED = {
    "note": "Synthetic T1-shape fixture. Counts mirror the 13 Dec 2026 real export; names are fake.",
    "total_records": None,
    "whole_export": {"non_human_mutating": 519, "attributed": 8, "coverage": "0.0154"},
    "plumbing": {"excluded_non_human_mutating": 498, "in_scope": 21, "coverage": "0.3810"},
    "roles": {"excluded_non_human_mutating": 497, "in_scope": 22, "coverage": "0.3636"},
    "exclude_roles": ["PlatformHeartbeat", "PlatformLogs"],
}


def main() -> None:
    records = build()
    (OUT / "cloudtrail.json").write_text(
        json.dumps({"Records": records}, indent=None, separators=(",", ":")) + "\n",
        encoding="utf-8", newline="\n")
    (OUT / "agents.yml").write_text("roles:\n  - AgentAlpha\n  - AgentBeta\n",
                                     encoding="utf-8", newline="\n")
    expected = dict(EXPECTED, total_records=len(records))
    (OUT / "expected.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n",
                                        encoding="utf-8", newline="\n")
    print(f"wrote {len(records)} records -> {OUT}")


if __name__ == "__main__":
    main()
