"""AWS Security Hub ASFF findings (SchemaVersion 2018-10-08).

Field names are pinned from the AWS Security Hub documentation retrieved
2026-12-18:

* Required top-level attributes:
  https://docs.aws.amazon.com/securityhub/latest/userguide/asff-required-attributes.html
  AwsAccountId, CreatedAt, Description, GeneratorId, Id, ProductArn, Resources,
  SchemaVersion, Severity, Title, Types, UpdatedAt.
* Resource object: Id and Type are required; Type "Other" is used when the event
  does not match a documented AWS resource type:
  https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_Resource.html
* Private product ARN format:
  arn:aws:securityhub:<region>:<account-id>:product/<account-id>/default

The output is a JSON array for AWS Security Hub's BatchImportFindings API, which
accepts at most 100 findings per call. whodid itself makes no AWS call.
"""

from __future__ import annotations

import hashlib

from . import __version__

SCHEMA_VERSION = "2018-10-08"
GENERATOR_ID = f"whodid/{__version__}/attribution"
TITLE = "whodid: agent mutation not attributable to a named agent"


def _product_arn(region: str, account: str) -> str:
    return f"arn:aws:securityhub:{region}:{account}:product/{account}/default"


SEVERITY_BY_CLASS = {"delete": "HIGH", "permission": "MEDIUM"}


def build_findings(attribution: dict, events: list) -> list:
    """ASFF findings for unattributed mutations and attributed high-risk actions.

    One finding is emitted per unattributed non-human mutating management event
    and per attributed delete/permission action. Severity comes from the mutation
    class for every finding: delete HIGH, permission MEDIUM, other INFORMATIONAL.
    User-facing titles call non-delete classes "permission or protection change".
    Unattributed findings retain the not-attributable reason wording.
    ``attribution`` is the computed document for the same
    events; the caller is responsible for redacting events on a redacted run
    (ASFF itself is refused with --redact).
    """
    reasons = attribution.get("reasons_by_event") or {}
    default_account = next((str(e.get("account_id")) for e in events
                            if e.get("account_id")), "")
    default_region = next((str(e.get("aws_region")) for e in events
                           if e.get("aws_region")), "")
    findings = []
    for e in events:
        if not e.get("is_mutating") or e.get("error_code"):
            continue
        if e.get("event_class") != "management":
            continue
        reason = reasons.get(e.get("event_id"))
        if reason is None:
            continue
        is_attributed = reason == "attributed"
        mutation_class = str(e.get("mutation_class") or "")
        if is_attributed and mutation_class not in ("delete", "permission"):
            continue
        account = str(e.get("account_id") or default_account)
        region = str(e.get("aws_region") or default_region)
        created = str(e.get("event_time") or "")
        if not account or not region or not created:
            raise ValueError("ASFF output requires recipientAccountId, awsRegion and "
                             "eventTime in the export")
        p = e.get("principal") or {}
        role = str(p.get("role_name") or p.get("type") or "unknown")
        session = str(p.get("session_name") or "")
        event_name = str(e.get("event_name") or "")
        source = str(e.get("event_source") or "")
        event_id = str(e.get("event_id") or f"{source}:{event_name}:{created}:{len(findings)}")
        resource_id = str(e.get("resource") or event_id)
        # The Id is deliberately independent of the tool version: an upgrade must not
        # create duplicate Security Hub findings for the same event.
        key = f"{event_id}|{account}|{region}"
        severity = SEVERITY_BY_CLASS.get(mutation_class, "INFORMATIONAL")
        hedge = (" Some permission or protection changes (for example enabling versioning) "
                 "may be benign." if mutation_class == "permission" else "")
        if is_attributed:
            label = "delete" if mutation_class == "delete" else "permission or protection change"
            title = f"whodid: attributed agent {label}: {event_name}"
            description = (
                f"whodid attributed this {label} to named agent role "
                f"{role}" + (f" (session {session})" if session else "")
                + f". Event: {source} {event_name}"
                + (f"; resource: {resource_id}" if e.get("resource") else "")
                + "." + hedge + " This is arithmetic over the supplied export, not an audit opinion."
            )
        else:
            title = f"{TITLE}: {event_name}"
            description = (
                f"whodid could not attribute this non-human mutating management event to "
                f"one named agent (reason: {reason}). Event: {source} {event_name}; "
                f"principal role: {role}." + hedge + " This is arithmetic over the supplied export, "
                f"not an audit opinion."
            )
        product_fields = {
            "whodid_version": __version__,
            "whodid_reason": str(reason),
            "whodid_event_source": source,
            "whodid_event_name": event_name,
        }
        if is_attributed:
            product_fields.update({
                "whodid_mutation_class": mutation_class,
                "whodid_agent_role": role,
                "whodid_agent_session": session or "none",
            })
        findings.append({
            "SchemaVersion": SCHEMA_VERSION,
            "Id": "whodid/" + hashlib.sha256(key.encode("utf-8")).hexdigest(),
            "ProductArn": _product_arn(region, account),
            "GeneratorId": GENERATOR_ID,
            "AwsAccountId": account,
            "Types": ["Unusual Behaviors"],
            "CreatedAt": created,
            "UpdatedAt": created,
            "Title": title,
            "Description": description,
            "Severity": {"Label": severity},
            "Resources": [{"Type": "Other", "Id": resource_id, "Region": region}],
            "ProductFields": product_fields,
        })
    return findings
