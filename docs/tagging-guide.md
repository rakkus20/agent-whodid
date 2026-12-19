# Tagging guide: declare an agent context in CloudTrail with `AWS_SDK_UA_APP_ID`

> **v0.3.0 documentation.** This guide is planned for the v0.3.0 release on
> 3 January 2027. The current PyPI release is 0.2.0. It describes a
> documentation technique and makes no change to `whodid`'s attribution or
> coverage results.

`AWS_SDK_UA_APP_ID` sets a **declared context label** for the SDK process that
sets it. The environment variable is process-wide. Boto3 clients created in that
process are expected to add the label to their requests; that is general SDK
behavior and the December 2026 test did not verify it. In that test the label
appeared as **`app/<id>`** inside `userAgent` on events from tagged Boto3 client
calls. It is **self-asserted**: it records what the calling code says about
itself, not who the caller is.

This is **not an identity, ownership or approval mechanism**.

## Set it (Boto3 example)

```python
import os
import boto3

# Set this before creating the Boto3 client. Use a stable, non-secret
# identifier for the agent/session (no credentials, no personal data).
os.environ["AWS_SDK_UA_APP_ID"] = "my-agent-20261219"

s3 = boto3.client("s3", region_name="us-east-1")
s3.list_buckets()
```

**Illustrative example; not the exact command used in the December 2026 test.**

The December 2026 test was run from CloudShell under a single account-level
identity (root); other identities are untested. Run agents under non-root
credentials. **AWS CLI and other SDKs were not tested in that capture**; do not
assume the tag appears there.

In that capture, `app/` appeared in **6 of 50** CloudTrail events across two Boto3
sessions. This is a count, not a coverage rate. The CLI calls in that capture
carried `sid/`, not `app/`; CLI behavior with this variable is untested.

## Verify it in the export

Search the CloudTrail export for `app/` in `userAgent`. For a
`{"Records": [...]}` export:

```python
import json

my_id = "my-agent-20261219"
with open("cloudtrail-export.json", encoding="utf-8-sig") as fh:
    data = json.load(fh)

if isinstance(data, list):
    records = data
elif isinstance(data, dict):
    records = data.get("Records") or data.get("Events") or []
else:
    records = []

hits = []
for r in records:
    if isinstance(r.get("CloudTrailEvent"), str):   # lookup-events shape
        r = json.loads(r["CloudTrailEvent"])
    tokens = (r.get("userAgent") or "").split()
    if f"app/{my_id}" in tokens:
        hits.append(r)
for r in hits[:5]:
    print(r.get("eventTime"), r.get("eventName"), r.get("userAgent"))
print(f"events with app/{my_id}:", len(hits))
```

```python
# Optional: list the app/ tags seen (after unwrapping CloudTrailEvent for lookup-events output).
from collections import Counter

tags = Counter()
for r in records:
    if isinstance(r.get("CloudTrailEvent"), str):   # lookup-events shape
        r = json.loads(r["CloudTrailEvent"])
    tags.update(t for t in (r.get("userAgent") or "").split() if t.startswith("app/"))
print(tags.most_common())
```

If no events carry `app/`, the tag was not sent or the calls are not in the
export. Check that the value was set before client creation, the SDK and version,
and that the export covers those calls. Allow for CloudTrail delivery delay:
events can take minutes to appear, so read the events again later. Setting the
value before client creation and CloudTrail delivery delay are expected behavior;
the December 2026 test did not verify either. Use characters the SDK permits and
keep the value short; check the SDK's documented character set and length limit
before choosing an id.

## Limits

- **Self-asserted, and anyone can set it.** The label is a client-supplied
  string. The code that sets the variable can set any value or none, and other
  code in the same process can change it before client creation. Overwriting
  after client creation is untested. It is not an identity or ownership signal.
- **No native agent identity marker was found in that test.** `sourceIdentity`,
  `onBehalfOf`, `subjectType` and approval markers (`op.system.apr`) were absent;
  no approval evidence was found.
- **Does not establish which agent in a shared role made a call.** The test did
  not demonstrate shared-role attribution. Because the label is self-asserted,
  it cannot establish which agent in a shared role made a call.
- **No change to `whodid` results.** This guide does not name agents and does not
  change any attribution or coverage figure.
- **Limits of the December 2026 test.** It was tested from CloudShell under a
  single account-level identity (root); other identities are untested. Beyond the
  tested Boto3 calls it is untested; other roles, regions, services and SDK
  versions are unrecorded. The label may be absent or overwritten,
  and per-call coverage was not measured. A caller can set any value, including
  another id.
- **Visible to CloudTrail readers.** The value is written to CloudTrail and can
  be read by anyone with access to the logs.
- **Child processes and other tools are untested.** Code in other processes,
  including CLI tools, was not tested; the CLI calls in the capture carried
  `sid/`, not `app/`.
- **Management events; not a complete record.** This reads management events from
  your export; it is not an exhaustive record of every action.
- **Checking for agent calls that carry no tag** is not covered here.

## Rules for using the label

- Treat `app/<id>` as a **declared context label** and say so in any report
  where it appears.
- Do not use it to claim agent ownership or approval, and do not add it to
  coverage arithmetic.
- Use a stable, non-secret identifier; do not put credentials, tokens or personal
  data in the value.
- Treat the label as untrusted input: it is visible to CloudTrail readers and
  anyone can set it.

## Links

- [Method and definitions](method.html)
- [Weekly changes view](weekly-use.html)
- [Proof: two real exports](proof.html)
- [Source and release notes](https://github.com/rakkus20/agent-whodid)

---

*Management events; not a complete record.*
