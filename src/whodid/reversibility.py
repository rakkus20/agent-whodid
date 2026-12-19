"""Conservative invertibility classification for attributed agent changes.

Classification only. It never produces an execution plan, never names an inverse
API as an instruction, and never claims a change can be reconstructed. Every
table entry cites the evidence it was verified against; anything not in the table
is class U (unclassified) by default.
"""

from __future__ import annotations

TITLE = "Invertibility of attributed changes"

CLASSES = ("A", "B", "C", "D", "U")

LABELS = {
    "A": "Inverse call derivable from the record - additive metadata or association only",
    "B": "Inverse call derivable from the record, but the resource can accumulate state",
    "C": "Prior state is not in the record - the old value or contents cannot be reconstructed",
    "D": "Cannot be derived: by design, time-gated, or destroys keys/data",
    "U": "Unclassified - not in the verified table",
}

# (eventSource, eventName) -> (class, evidence)
# Only entries whose requestParameters were checked against the real export
# (evidence/T1_second, 15 December 2026) are listed. Everything else is U.
TABLE = {
    ("s3.amazonaws.com", "CreateBucket"): (
        "B", "real export 2026-12-15 requestParameters: bucketName, Host"),
    ("s3.amazonaws.com", "DeleteBucket"): (
        "C", "real export 2026-12-15 requestParameters: bucketName, Host (contents not in the record)"),
    ("dynamodb.amazonaws.com", "CreateTable"): (
        "B", "real export 2026-12-15 requestParameters: attributeDefinitions, keySchema, billingMode, tableName"),
    ("dynamodb.amazonaws.com", "DeleteTable"): (
        "C", "real export 2026-12-15 requestParameters: tableName; schema only in responseElements"),
    ("sns.amazonaws.com", "CreateTopic"): (
        "B", "real export 2026-12-15 requestParameters: name"),
    ("sns.amazonaws.com", "DeleteTopic"): (
        "C", "real export 2026-12-15 requestParameters: topicArn (subscriptions not in the record)"),
}


def classify_event(event: dict) -> str:
    """A/B/C/D from the verified table, U for anything else."""
    key = (str(event.get("event_source") or ""), str(event.get("event_name") or ""))
    entry = TABLE.get(key)
    return entry[0] if entry else "U"


def in_population(event: dict, reasons_by_event: dict) -> bool:
    """Attributed AND successful AND non-read-only AND management."""
    if not event.get("is_mutating"):
        return False
    if event.get("error_code"):
        return False
    if event.get("event_class") != "management":
        return False
    return (reasons_by_event or {}).get(event.get("event_id")) == "attributed"


def summarize(attribution: dict, events: list) -> dict:
    """Classify the population. Counts always sum to the total."""
    reasons = attribution.get("reasons_by_event") or {}
    counts = {c: 0 for c in CLASSES}
    rows = []
    for e in events or []:
        if not in_population(e, reasons):
            continue
        cls = classify_event(e)
        counts[cls] += 1
        p = e.get("principal") or {}
        rows.append({
            "event_name": e.get("event_name", ""),
            "role": p.get("role_name") or p.get("type") or "",
            "class": cls,
        })
    total = sum(counts.values())
    # C and D only: U is not an assessment, it is an absence of one.
    removed_unknown = counts["C"] + counts["D"]
    return {
        "title": TITLE,
        "classes": list(CLASSES),
        "labels": dict(LABELS),
        "counts": counts,
        "total": total,
        "rows": rows,
        "removed_unknown": removed_unknown,
        "unclassified": counts["U"],
        "notes": [
            "Classified per event, not net state.",
            "This export is management events only; data events are not present.",
            "The classification is not an execution plan and nothing here is executed.",
        ],
    }


def action_sentence(summary: dict) -> str:
    """The one actionable line. C+D only, U-aware, safe when the population is zero."""
    n, m = summary["removed_unknown"], summary["total"]
    u = summary["unclassified"]
    if m == 0:
        return "No attributed agent changes in scope."
    if n == 0 and u == 0:
        return (f"None of the {m} agent changes involve resources whose contents or prior "
                "state are not in CloudTrail.")
    if n == 0 and u > 0:
        return (f"No classified agent change involves a resource whose contents or prior "
                f"state are not in CloudTrail; {u} unclassified change(s) could not be assessed.")
    lead = f"{n} of {m}" if u == 0 else f"At least {n} of {m}"
    s = (f"{lead} agent changes involve resources whose contents or prior state are not "
         "in CloudTrail.")
    if u:
        s += f" {u} unclassified change(s) could not be assessed."
    s += (" Consider enabling Config history, versioning or backups for these "
          "resource types.")
    return s
