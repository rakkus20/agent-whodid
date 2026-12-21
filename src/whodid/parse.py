"""CloudTrail ingestion, normalisation and redaction.

Handles what a real S3 export looks like: nested directories, `.json`, `.jsonl`
and `.json.gz`, UTF-8 BOMs, and JSONL whose first key is `eventVersion` rather
than `eventID`. It also unwraps AWS CLI `cloudtrail lookup-events --output json`
documents (top-level `Events`, each with a `CloudTrailEvent` string or object).
Bad records are counted, never fatal; zero records is fatal.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
from pathlib import Path

# --- redaction -------------------------------------------------------------

SECRET_SUBSTRINGS = ("password", "passwd", "secret", "token", "privatekey",
                     "apikey", "credential", "authorization", "passphrase")

VALUE_PATTERNS = (
    ("pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("aws_secret", re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])")),
)

ACCESS_KEY_RE = re.compile(r"^(ASIA|AKIA|AIDA|AROA)")
# Identity fields are preserved during the value scan: a 40-char session name or
# principal id must not be mistaken for a secret value and destroy the session.
IDENTITY_VALUE_KEYS = {
    "arn", "principalid", "username", "accesskeyid", "accountid",
    "recipientaccountid", "invokedby", "sourceidentity", "bucketname",
}


KEEP_REQUEST_PARAMS = {"bucketName"}

KNOWN_EVENTS = {
    ("s3.amazonaws.com", "PutObject"), ("s3.amazonaws.com", "DeleteObject"),
    ("s3.amazonaws.com", "PutBucketPolicy"), ("s3.amazonaws.com", "GetObject"),
    ("lambda.amazonaws.com", "CreateFunction"), ("lambda.amazonaws.com", "UpdateFunctionCode"),
    ("ec2.amazonaws.com", "RunInstances"), ("ec2.amazonaws.com", "TerminateInstances"),
    ("ec2.amazonaws.com", "DescribeInstances"), ("dynamodb.amazonaws.com", "PutItem"),
    ("iam.amazonaws.com", "DeleteRole"), ("iam.amazonaws.com", "AttachRolePolicy"),
    ("iam.amazonaws.com", "CreateAccessKey"), ("iam.amazonaws.com", "PutRolePolicy"),
    ("sts.amazonaws.com", "GetCallerIdentity"),
    ("elasticloadbalancing.amazonaws.com", "CreateLoadBalancer"),
}
NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
MAX_NAMES = 50

AUTH_ONLY = {"AssumeRole", "AssumeRoleWithSAML", "AssumeRoleWithWebIdentity",
             "GetSessionToken", "GetFederationToken", "ConsoleLogin", "GetCallerIdentity"}

MUTATING_PREFIXES = ("Put", "Create", "Delete", "Update", "Attach", "Detach", "Run",
                     "Terminate", "Modify", "Remove", "Set", "Start", "Stop", "Associate",
                     "Disassociate", "Add", "Revoke", "Authorize", "Enable", "Disable")


def _norm_key(k: str) -> str:
    return re.sub(r"[^a-z]", "", str(k).lower())


def is_secret_key(k: str) -> bool:
    n = _norm_key(k)
    return any(s in n for s in SECRET_SUBSTRINGS)


def scan_value(v) -> str | None:
    if not isinstance(v, str) or len(v) < 16:
        return None
    for name, rx in VALUE_PATTERNS:
        if rx.search(v):
            return name
    return None


def _redact(obj, counter: dict):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if is_secret_key(k):
                if v not in (None, ""):
                    counter["secret_fields"] += 1
                out[k] = "[REDACTED]"
            elif isinstance(v, str):
                if _norm_key(k) in IDENTITY_VALUE_KEYS:
                    out[k] = v
                else:
                    hit = scan_value(v)
                    if hit:
                        counter["secret_values"] += 1
                        counter[f"secret_values_{hit}"] += 1
                        out[k] = "[REDACTED]"
                    else:
                        out[k] = v
            else:
                out[k] = _redact(v, counter)
        return out
    if isinstance(obj, list):
        return [_redact(v, counter) for v in obj]
    return obj


def redact_access_key(key: str) -> str:
    if not key:
        return ""
    return (key[:4] + "…") if ACCESS_KEY_RE.match(key) else "…"


# --- classification --------------------------------------------------------

# Explicit high-risk overrides; checked before the generic prefix rules.
EXPLICIT_MUTATION_CLASSES = {
    "PutBucketPolicy": "permission",
    "PutKeyPolicy": "permission",
    "PutBucketPublicAccessBlock": "permission",
    "PutAccountPublicAccessBlock": "permission",
    "PutBucketEncryption": "permission",
    "PutBucketAcl": "permission",
    "PutObjectAcl": "permission",
    "PutResourcePolicy": "permission",
    "PutBucketVersioning": "permission",
    "PutBucketLifecycleConfiguration": "permission",
    "PutEventSelectors": "permission",
    "CreateGrant": "permission",
    "ModifySnapshotAttribute": "permission",
    "ModifyImageAttribute": "permission",
    "ModifyDBSnapshotAttribute": "permission",
    "AddPermission": "permission",
    "AddUserToGroup": "permission",
    "UpdateTrail": "permission",
    "ScheduleKeyDeletion": "delete",
    "StopLogging": "delete",
}


def _classify_event(ev: dict, *, attempt: bool = False) -> str | None:
    if ev.get("errorCode") and not attempt:
        return None
    name = ev.get("eventName", "")
    if name in AUTH_ONLY:
        # Authentication events record who got a session, not a change to state.
        return None
    ro = ev.get("readOnly")
    if ro is True:
        return None
    if name in EXPLICIT_MUTATION_CLASSES:
        return EXPLICIT_MUTATION_CLASSES[name]
    if ro is None and not name.startswith(MUTATING_PREFIXES):
        return None
    source = str(ev.get("eventSource", ""))
    if source == "iam.amazonaws.com":
        # IAM actions change who may do what: that is its own class, not "update".
        if name.startswith(("Delete", "Remove", "Detach")):
            return "delete"
        if name.startswith(("Put", "Create", "Update", "Attach", "Set", "Enable", "Disable")):
            return "permission"
    for cls, prefixes in (("delete", ("Delete", "Terminate", "Remove", "Detach", "Revoke")),
                          ("permission", ("Attach", "Authorize", "Set", "Enable", "Disable")),
                          ("update", ("Update", "Modify", "Put")),
                          ("create", ("Create", "Run", "Start", "Add", "Associate"))):
        if name.startswith(prefixes):
            return cls
    return ev.get("mutationClass") or "update"


def classify_mutation(ev: dict) -> str | None:
    return _classify_event(ev)


def classify_attempt(ev: dict) -> str | None:
    # Classify the attempted action of an error event, for reporting only.
    return _classify_event(ev, attempt=True) if ev.get("errorCode") else None


def principal_of(ev: dict, agent_roles=None) -> dict:
    ui = ev.get("userIdentity") or {}
    ptype = ui.get("type", "unknown")
    arn = ui.get("arn", "") or ""
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    role_name, session_name = "", ""
    listed = set(agent_roles or [])
    listed_iam_agent = False
    if ptype == "AssumedRole":
        role_name = issuer.get("userName") or ""
        tail = arn.split("assumed-role/", 1)[1] if "assumed-role/" in arn else ""
        parts = tail.split("/", 1)
        if not role_name and parts:
            role_name = parts[0]
        session_name = parts[1] if len(parts) > 1 else ""
    elif ptype == "IAMUser":
        role_name = ui.get("userName", "") or ""
        if role_name in listed:
            # A listed IAM user is an agent role. Use a non-secret effective session
            # from the access-key type; an absent key becomes "none".
            listed_iam_agent = True
            key = str(ui.get("accessKeyId") or "")
            session_name = key[:4] if len(key) >= 4 else (key or "none")
    elif ptype == "AWSService":
        role_name = ui.get("invokedBy", "") or ""

    is_service = ptype == "AWSService" or role_name.startswith("AWSServiceRoleFor")
    HUMAN_TYPES = {"IAMUser", "Root", "FederatedUser", "IdentityCenterUser",
                   "WebIdentityUser", "SAMLUser", "AWSIdentityCenterUser"}
    issuer_type = str(issuer.get("type", "")).lower()
    is_human = ((ptype in HUMAN_TYPES
                 or (ptype == "AssumedRole" and role_name.startswith("AWSReservedSSO_"))
                 or issuer_type in {"federated", "saml", "webidentity"})
                and not listed_iam_agent)
    KNOWN_TYPES = {"AssumedRole", "IAMUser", "Root", "FederatedUser", "IdentityCenterUser",
                   "WebIdentityUser", "SAMLUser", "AWSIdentityCenterUser", "AWSService", "Unknown"}
    is_unknown = ptype not in KNOWN_TYPES
    return {
        "type": ptype,
        "arn": arn,
        "role_name": role_name,
        "session_name": session_name,
        "session_is_synthetic": bool(listed_iam_agent),
        "is_human": is_human,
        "is_service": is_service,
        "is_unknown_type": is_unknown,
        "access_key_id_redacted": redact_access_key(ui.get("accessKeyId", "") or ""),
    }


# --- ingest ----------------------------------------------------------------

SUPPORTED_SUFFIXES = (".json", ".jsonl", ".json.gz")


def collect_files(path: Path) -> list:
    p = Path(path)
    if p.is_file():
        return [p]
    if not p.is_dir():
        raise SystemExit(f"input not found: {p}")
    found = [f for f in sorted(p.rglob("*")) if f.is_file() and f.name.lower().endswith(SUPPORTED_SUFFIXES)]
    if not found:
        raise SystemExit(f"no .json, .jsonl or .json.gz files under {p}")
    return found


def _read_text(p: Path) -> str:
    raw = p.read_bytes()
    if p.name.lower().endswith(".gz"):
        try:
            raw = gzip.decompress(raw)
        except OSError as e:
            raise SystemExit(f"cannot gunzip {p}: {e}")
    return raw.decode("utf-8-sig", errors="replace")


def _unwrap_lookup_events(items: list) -> tuple:
    """Unwrap AWS CLI lookup-events entries; return (records, malformed_entries)."""
    records, bad = [], 0
    for item in items:
        if not isinstance(item, dict):
            bad += 1
            continue
        raw = item.get("CloudTrailEvent")
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (json.JSONDecodeError, TypeError, ValueError):
                bad += 1
                continue
        if not isinstance(raw, dict) or not raw:
            bad += 1
            continue
        records.append(raw)
    return records, bad


def _unwrap_wrapper_items(items: list) -> tuple:
    """Unwrap only lookup wrappers inside a mixed list; return (records, bad)."""
    records, bad = [], 0
    for item in items:
        if isinstance(item, dict) and "CloudTrailEvent" in item:
            recs, nbad = _unwrap_lookup_events([item])
            records.extend(recs)
            bad += nbad
        else:
            records.append(item)
    return records, bad


def _records_from_text(text: str) -> tuple:
    """Return (records, bad_lines, next_token). Sniffs JSON document vs JSONL."""
    stripped = text.strip()
    if not stripped:
        return [], 0, False
    if stripped[0] == "[":
        try:
            doc = json.loads(stripped)
            if isinstance(doc, list):
                records, bad = _unwrap_wrapper_items(doc)
                return records, bad, False
            return [], 0, False
        except json.JSONDecodeError:
            return [], 1, False
    if stripped[0] == "{":
        # A single JSON document, or JSONL. Try the document first.
        try:
            doc = json.loads(stripped)
            if isinstance(doc, dict):
                if "Events" in doc:
                    if isinstance(doc["Events"], list):
                        recs, bad = _unwrap_lookup_events(doc["Events"])
                        return recs, bad, bool(doc.get("NextToken"))
                    return [], 1, bool(doc.get("NextToken"))
                if "CloudTrailEvent" in doc:
                    recs, bad = _unwrap_lookup_events([doc])
                    return recs, bad, bool(doc.get("NextToken"))
                if isinstance(doc.get("Records"), list):
                    return doc["Records"], 0, False
                if any(k in doc for k in ("eventID", "eventName", "eventVersion")):
                    return [doc], 0, False  # a single JSONL record that also parsed as a document
                return [], 0, False
            if isinstance(doc, list):
                records, bad = _unwrap_wrapper_items(doc)
                return records, bad, False
        except json.JSONDecodeError:
            pass  # fall through to line-by-line
    records, bad = [], 0
    next_token = False
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad += 1
            continue
        if isinstance(obj, dict):
            if "Events" in obj:
                if isinstance(obj["Events"], list):
                    recs, nbad = _unwrap_lookup_events(obj["Events"])
                    records.extend(recs)
                    bad += nbad
                else:
                    bad += 1
                if obj.get("NextToken"):
                    next_token = True
            elif "CloudTrailEvent" in obj:
                recs, nbad = _unwrap_lookup_events([obj])
                records.extend(recs)
                bad += nbad
            elif isinstance(obj.get("Records"), list):
                records.extend(obj["Records"])
            else:
                records.append(obj)
        elif isinstance(obj, list):
            recs, nbad = _unwrap_wrapper_items(obj)
            records.extend(recs)
            bad += nbad
    return records, bad, next_token


def load_source(path, allow_empty: bool = False) -> tuple:
    """Load records from a file or a tree. Returns (records, meta, manifest)."""
    p = Path(path)
    files = collect_files(p)
    root = p if p.is_dir() else p.parent
    records, per_file, bad_total = [], [], 0
    next_token = False
    for f in files:
        text = _read_text(f)
        recs, bad, file_next_token = _records_from_text(text)
        bad_total += bad
        next_token = next_token or file_next_token
        rel = f.relative_to(root).as_posix()
        per_file.append({
            "path": rel,
            "sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
            "events": len(recs),
            "bad_lines": bad,
        })
        records.extend(recs)

    if not records and not allow_empty:
        raise SystemExit(f"no CloudTrail events found under {p} (files={len(files)}, bad_lines={bad_total})")

    manifest = {
        "root_sha256": hashlib.sha256(
            json.dumps(per_file, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "files": per_file,
        "total_events": len(records),
        "bad_lines": bad_total,
        "input_files": len(files),
    }
    if next_token:
        manifest["next_token"] = True
    meta = {}
    mp = (root / "meta.json") if root.is_dir() else (p.parent / "meta.json")
    if mp.is_file():
        try:
            meta = json.loads(mp.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            meta = {}
    return records, meta, manifest


# --- normalise -------------------------------------------------------------

def normalise(records: list, meta: dict | None = None, manifest: dict | None = None,
               agent_roles=None) -> dict:
    counter = {"secret_fields": 0, "secret_values": 0, "secret_values_access_key": 0,
               "secret_values_pem": 0, "secret_values_jwt": 0, "secret_values_aws_secret": 0}
    events, errors, reads, data_events = [], 0, 0, 0
    seen_ids, duplicates = set(), 0
    regions, names = set(), set()
    unknown = set()

    for ev in records:
        clean = _redact(ev, counter)
        eid = clean.get("eventID", "")
        if eid and eid in seen_ids:
            duplicates += 1
            continue
        if eid:
            seen_ids.add(eid)
        name, source = clean.get("eventName", ""), clean.get("eventSource", "")
        names.add(name)
        if clean.get("errorCode"):
            errors += 1
        mclass = classify_mutation(clean)
        # Only mutating events count as "unrecognised": auth and read events are
        # deliberately out of scope, not unknown.
        if mclass is not None and (source, name) not in KNOWN_EVENTS:
            unknown.add(name)
        is_data = str(clean.get("eventCategory", "")).lower() == "data"
        if is_data and mclass:
            data_events += 1
        if mclass is None:
            reads += 1
        if clean.get("awsRegion"):
            regions.add(clean["awsRegion"])
        rp = {k: v for k, v in (clean.get("requestParameters") or {}).items() if k in KEEP_REQUEST_PARAMS}
        events.append({
            "event_id": clean.get("eventID", ""),
            "event_time": clean.get("eventTime", ""),
            "event_source": source,
            "event_name": name,
            "aws_region": clean.get("awsRegion", ""),
            "account_id": clean.get("recipientAccountId", ""),
            "principal": principal_of(clean, agent_roles),
            "resource": rp.get("bucketName", ""),
            "is_mutating": mclass is not None,
            "mutation_class": mclass,
            "attempted_mutation_class": classify_attempt(clean),
            "error_code": clean.get("errorCode"),
            "event_class": "data" if is_data else "management",
            "request_parameters": rp,
        })

    meta = meta or {}
    partial = bool(meta.get("partial_regions"))
    warnings = []
    if not meta:
        warnings.append("no meta.json supplied: region coverage is unverified, and partial regions cannot be detected")
    if partial:
        warnings.append("partial regions: management events are incomplete")
    if manifest and manifest.get("bad_lines"):
        warnings.append(f"{manifest['bad_lines']} unparsable line(s) were skipped")
    if manifest and manifest.get("next_token"):
        warnings.append("lookup-events output contains NextToken: the export may be paginated or truncated")
    iam_matched = sorted({e["principal"]["role_name"] for e in events
                          if e["principal"].get("session_is_synthetic")
                          and e["principal"].get("role_name")})
    if iam_matched:
        warnings.append(f"{len(iam_matched)} listed name(s) matched IAM users: "
                        "user-level attribution, session = key type (AKIA/ASIA)")

    coverage = {
        "window": {
            "from": min((e["event_time"] for e in events if e["event_time"]), default=""),
            "to": max((e["event_time"] for e in events if e["event_time"]), default=""),
        },
        "regions": sorted(regions),
        "management_events": {
            "count": sum(1 for e in events if e["is_mutating"] and e["event_class"] == "management"),
            "complete": (False if partial else (None if not meta else True)),
        },
        "data_events": {
            "count": data_events,
            "present": data_events > 0,
            "note": ("data events were logged and are excluded from the management denominator"
                     if data_events else "no data events in this export; console history carries management events only"),
        },
        "unrecognised_event_names": sorted(n for n in unknown if NAME_RE.match(str(n)))[:MAX_NAMES],
        "excluded_error_events": errors,
        "duplicate_events": duplicates,
        "non_mutating_events": len(events) - sum(1 for e in events if e["is_mutating"]),
        "non_mutating_note": "includes error events, which are reported separately",
        "allowlist": {"known_events": len(KNOWN_EVENTS),
                      "unknown_event_count": len(unknown),
                      "note": "a small allowlist; unknown names are expected on real exports"},
        "redacted": {k: v for k, v in counter.items() if v},
        "warnings": warnings,
        "limitations": [
            "management events only unless a data-event trail was enabled",
            "not retroactive: data events exist only if logged at the time",
            "IAM users with both AKIA and ASIA credentials (for example GetSessionToken) appear as two sessions and can trip the 60-second fan-out heuristic",
        ],
    }
    return {"events": events, "coverage": coverage, "event_names": sorted(n for n in names if n)}