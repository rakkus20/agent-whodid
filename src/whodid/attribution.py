"""Attribution: which mutating management events trace to one named agent.

Two modes, never conflated:

  * **named**     — `agents.yml` lists agent roles; coverage is a named-agent share.
  * **candidate** — no list; the tool reports *how many* roles look like agents and
    states that named coverage is **not computable**. It does not print a
    percentage, because a percentage would be a guess wearing a number.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

FANOUT_WINDOW_SECONDS = 60


class AgentsError(SystemExit):
    """Raised when an agents file is supplied but cannot be used. Fail closed."""


def _decode(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-16", errors="replace")


def _strip(v: str) -> str:
    v = v.strip().rstrip(",").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v.strip()


def load_agents(path) -> list | None:
    """Read `roles:` + `  - name`. Returns None when no file is given.

    A file that is supplied but yields no roles raises instead of silently
    falling back to candidate mode.
    """
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        raise AgentsError(f"agents file not found: {p}")
    text = _decode(p)
    roles, in_roles = [], False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.lower().startswith("roles:"):
            in_roles = True
            rest = s.split(":", 1)[1].strip()
            if rest.startswith("["):
                roles.extend(_strip(x) for x in rest.strip("[]").split(",") if _strip(x))
            continue
        if in_roles and s.startswith("-"):
            raw = s[1:].strip()
            if "#" in raw:
                raise AgentsError(f"agents file {p}: inline comment on a role line ({raw!r})")
            val = _strip(raw)
            if "arn:" in val.lower():
                raise AgentsError(f"agents file {p}: {val!r} looks like an ARN; list role NAMES only")
            if val:
                roles.append(val)
    roles = sorted({r for r in roles if r})
    if not roles:
        raise AgentsError(f"agents file {p} parsed to zero roles; refusing to fall back to candidate mode")
    return roles


def _first_seconds(event_time: str):
    """Seconds since epoch, or None when the timestamp cannot be parsed."""
    try:
        dt = datetime.strptime(event_time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None
    return int(dt.timestamp())


def _fanout(events: list) -> dict:
    """(role, session) -> True when a sibling session is indistinguishable.

    Same role, identical (event_source, mutation_class) set, first events within
    60 seconds (inclusive). Unparseable timestamps never fan in.
    """
    roles: dict = {}
    for e in events:
        # Fan-out is computed over in-scope mutations only: a read, an error or a
        # data event must not change whether a session looks duplicated.
        if not e.get("is_mutating") or e.get("error_code") or e.get("event_class") != "management":
            continue
        p = e["principal"]
        if p["is_human"] or p["is_service"]:
            continue
        role, session = p["role_name"], p["session_name"]
        if not role:
            continue
        rec = roles.setdefault(role, {}).setdefault((role, session), {"pairs": set(), "first": None})
        rec["pairs"].add((e["event_source"], e["mutation_class"]))
        t = _first_seconds(e["event_time"])
        if t is not None:
            rec["first"] = t if rec["first"] is None else min(rec["first"], t)

    # Sort-and-window: group by (role, pair-set), sort by first event, compare
    # adjacent entries only. O(n log n) instead of O(n^2); a run of sessions
    # chained within the window is still caught.
    groups: dict = {}
    for role, sessions in roles.items():
        for key, rec in sessions.items():
            if rec["first"] is None:
                continue
            sig = tuple(sorted(rec["pairs"]))
            groups.setdefault((role, sig), []).append((rec["first"], key))

    fanned = {}
    for _, items in groups.items():
        items.sort()
        for idx in range(1, len(items)):
            t_prev, k_prev = items[idx - 1]
            t_cur, k_cur = items[idx]
            if t_cur - t_prev <= FANOUT_WINDOW_SECONDS:
                fanned[k_prev] = True
                fanned[k_cur] = True
    return fanned


def compute(events: list, agent_roles: list | None = None) -> dict:
    mode = "named" if agent_roles else "candidate"
    listed = set(agent_roles or [])
    fanned = _fanout(events)

    total_mutating = 0
    non_human = 0
    attributed = 0
    reasons = {"shared_role": 0, "shared_session": 0, "unknown_principal": 0,
               "service_linked": 0, "no_session": 0}
    reasons_by_event = {}
    candidate_roles = {}

    for e in events:
        if not e["is_mutating"] or e["error_code"]:
            continue
        if e.get("event_class") != "management":
            continue  # data events never enter the management denominator
        total_mutating += 1
        p = e["principal"]
        if p["is_human"]:
            continue
        non_human += 1

        role, session = p["role_name"], p["session_name"]
        if p["is_service"]:
            reason = "service_linked"
        elif not role:
            reason = "unknown_principal"
        elif not session:
            reason = "no_session"
        elif mode == "named" and role not in listed:
            candidate_roles[role] = candidate_roles.get(role, 0) + 1
            reason = "shared_role"
        elif (role, session) in fanned:
            reason = "shared_session"
        elif mode == "candidate":
            candidate_roles[role] = candidate_roles.get(role, 0) + 1
            reason = "candidate"
        else:
            reason = "attributed"

        reasons_by_event[e["event_id"]] = reason
        if reason == "attributed":
            attributed += 1
        elif reason in reasons:
            reasons[reason] += 1

    unused = sorted(listed - set(candidate_roles) - {r for r in
                    {e["principal"]["role_name"] for e in events}})
    coverage = "%.4f" % (attributed / non_human) if (mode == "named" and non_human) else None

    return {
        "schema": "whodid-attribution/2",
        "mode": mode,
        "metric": ("share of mutating non-human management events traceable to one named agent"
                   if mode == "named" else
                   "named coverage is NOT COMPUTABLE without agents.yml"),
        "agent_roles": sorted(listed),
        "total_mutating": total_mutating,
        "non_human_mutating": non_human,
        "attributed_to_named_agent": attributed,
        "coverage": coverage,
        "named_coverage_available": mode == "named",
        "denominator": non_human,
        "reason_counts": reasons,
        "reasons_by_event": reasons_by_event,
        "candidate_roles": [{"role": r, "events": n} for r, n in
                            sorted(candidate_roles.items(), key=lambda kv: (-kv[1], kv[0]))],
        "candidate_role_count": len(candidate_roles),
        "unused_agent_roles": unused,
        "candidate_note": ("roles not in agents.yml; named coverage is not claimed"
                           if mode == "named" else
                           "no agents.yml supplied: named coverage is not computable"),
    }

# --- scope ----------------------------------------------------------------
#
# A conservative list of CONTROL-PLANE PLUMBING: calls an agent platform makes on
# its own behalf to stay running, plus one log-retention setting. It is NOT a
# read-only filter and it is NOT a general noise filter. Each name is here
# because it says nothing about what an operator or an agent chose to do:
#
#   UpdateInstanceInformation - SSM agent heartbeat
#   CreateLogStream           - one stream per container start
#   PutRetentionPolicy        - a log retention setting, applied per stack
#   PutMetricData             - custom metric writes
#
# Deletions are deliberately absent: DeleteLogStream was removed from this list
# because hiding a deletion inside "plumbing" is exactly the kind of silent
# scope this feature exists to prevent.
PLUMBING_EVENTS = (
    "UpdateInstanceInformation",
    "CreateLogStream",
    "PutRetentionPolicy",
    "PutMetricData",
)


def scope_is_active(scope: dict | None) -> bool:
    if not scope:
        return False
    return bool(scope.get("exclude_roles") or scope.get("exclude_events")
                or scope.get("exclude_plumbing"))


def _is_non_human_mutating(e: dict) -> bool:
    return bool(e.get("is_mutating")) and not e.get("error_code") \
        and e.get("event_class") == "management" and not e["principal"]["is_human"]


def apply_scope(events: list, scope: dict | None = None) -> tuple:
    """Filter events. Returns (kept, stats) with counts split by unit.

    `records` counts every record removed; `non_human_mutating_removed` counts
    only the ones the denominator actually loses. Conflating the two is how a
    scope becomes misleading.
    """
    scope = scope or {}
    roles = set(scope.get("exclude_roles") or [])
    names = set(scope.get("exclude_events") or [])
    if scope.get("exclude_plumbing"):
        # Replay the recorded list when verifying, so an older receipt is
        # reproduced with the list it was created under.
        names |= set(scope.get("plumbing_list") or PLUMBING_EVENTS)

    kept = []
    by_role: dict = {}
    by_event: dict = {}
    excluded_ids = []
    destructive_or_permission = 0
    non_human_total = 0

    def bump(bucket, key, nhm):
        cell = bucket.setdefault(key, {"records": 0, "non_human_mutating_removed": 0})
        cell["records"] += 1
        if nhm:
            cell["non_human_mutating_removed"] += 1

    for e in events:
        role = e["principal"]["role_name"]
        nhm = _is_non_human_mutating(e)
        hit_role = bool(role and role in roles)
        hit_event = e["event_name"] in names
        if not (hit_role or hit_event):
            kept.append(e)
            continue
        excluded_ids.append(e.get("event_id"))
        non_human_total += 1
        if nhm:
            pass
        if e.get("mutation_class") in ("delete", "permission"):
            destructive_or_permission += 1
        # A role exclusion wins: the event is attributed to the role bucket only.
        if hit_role:
            bump(by_role, role, nhm)
        else:
            bump(by_event, e["event_name"], nhm)

    stats = {
        "excluded_events": sum(v["records"] for v in by_role.values())
                          + sum(v["records"] for v in by_event.values()),
        "excluded_non_human_mutating": sum(v["non_human_mutating_removed"] for v in by_role.values())
                                       + sum(v["non_human_mutating_removed"] for v in by_event.values()),
        "excluded_by_role": by_role,
        "excluded_by_event": by_event,
        "excluded_ids": [i for i in excluded_ids if i],
        "destructive_or_permission": destructive_or_permission,
        "unmatched_roles": sorted(roles - set(by_role)),
        "unmatched_events": sorted(set(scope.get("exclude_events") or []) - set(by_event)),
    }
    return kept, stats