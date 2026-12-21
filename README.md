# whodid

**Which of my AWS changes can I trace to a named AI agent?** Attribution by role and session.

A local, read-only CLI. It reads a CloudTrail export, works out how many mutating
events can be tied to one named agent, and writes a report you can hand to someone.

- **No AWS credentials.** It never calls AWS.
- **No network.** Nothing is uploaded; there is no telemetry.
- **No data leaves the machine.** Your export stays where it is.

---

## 60-second quickstart

```bash
python -m pip install agent-whodid   # or: python -m pip install -e . (source)
whodid demo --out ./demo     # synthetic trail → report, no AWS needed
# Windows: start .\demo\report.html   |   macOS/Linux: open ./demo/report.html
```

> **On PyPI.** Install the package **`agent-whodid`** — the console script is **`whodid`**:
>
> ```bash
> python -m pip install agent-whodid
> ```
>
> PyPI project: <https://pypi.org/project/agent-whodid/>. Source install remains the
> alternative (`python -m pip install -e .`); the sdist and wheel are built from the release tag.
>
> PyPI release status and notes: [RELEASE_NOTES.md](https://github.com/rakkus20/agent-whodid/blob/main/RELEASE_NOTES.md).
>
> If you use `uv`, the synthetic demo can be run without a separate install:
>
> ```bash
> uvx --from agent-whodid whodid demo --out ./demo
> ```

Then on your own export:

```bash
whodid analyze ./my-cloudtrail-export --agents ./agents.yml --out ./out
whodid bundle ./out          # counts-only summary, safe to share
whodid verify ./out          # re-computes from the input and checks every artefact
```

`agents.yml` lists your agent role names:

```yaml
roles:
  - agent-alpha
  - agent-beta
```

**Without `agents.yml`** the tool runs in **candidate mode**: it prints *no percentage*,
lists how many distinct non-human roles it saw, and states that named coverage is not
computable. It will not guess a number and call it coverage.

---

## Export formats and a local `lookup-events` recipe

whodid reads local `.json`, `.jsonl` and `.json.gz` files, or a directory of them.

- **Trail log archives:** CloudTrail JSON with a top-level `Records` array, or per-event JSONL.
- **AWS CLI `lookup-events` JSON:** output from `aws cloudtrail lookup-events --output json` has a top-level `Events` array; each item's `CloudTrailEvent` string or object is unwrapped.
- **Console Event history JSON downloads:** JSON downloads in the `Records` shape are accepted; this has not been tested against a live download. The CSV download is not parsed.

Wrappers in a bare array or JSONL are also unwrapped. Malformed lines or lookup entries are skipped and counted in `bad_lines`; duplicate `eventID` values are removed by normalisation. If the lookup-events document carries a top-level `NextToken`, whodid warns that the export may be paginated or truncated.

whodid makes no AWS call. To create a local management-event export for one region and window, run the AWS CLI yourself:

```bash
aws cloudtrail lookup-events \
  --region us-east-1 \
  --start-time 2026-12-08T00:00:00Z \
  --end-time 2026-12-15T00:00:00Z \
  --output json > lookup-events.json

whodid analyze ./lookup-events.json --agents ./agents.yml --out ./out
```

Leave the CLI's default pagination enabled for a complete result set. `lookup-events` returns management events from the last 90 days; the JSON can contain account IDs, ARNs, session names and object keys, so keep it local. On Windows PowerShell, write the JSON with `Out-File -Encoding utf8` rather than `>`, because `>` can produce UTF-16.

---

## Weekly changes and incident views

`whodid changes` and `whodid incident` run the same attribution over a window of
the export. The window ends at the latest `eventTime` in the export; `--since`
sets its length (`7d` by default for `changes`, `2h` for `incident`). Scope flags
and `--redact` work here too.

```bash
whodid changes ./my-cloudtrail-export --agents ./agents.yml --since 7d --out ./out
whodid incident ./my-cloudtrail-export --agents ./agents.yml --since 2h --out ./out
```

The report and receipt record the window (anchor, start, end and event counts),
and `verify` replays it. Events outside the window are outside the view.
`events_in_window` counts **raw records** in the window **before duplicate-ID
removal**; attribution and coverage use the normalised event set.

`--format asff` adds `findings.asff.json`: a JSON array of AWS Security Hub ASFF
findings (SchemaVersion `2018-10-08`). Findings cover every unattributed non-human
mutating management event in the view (with its reason text) and attributed delete,
permission or protection actions. Severity follows mutation class: delete **HIGH**, permission
**MEDIUM**, other **INFORMATIONAL**. The output is shaped to the documented
required fields; it is **not validated by Security Hub** here. Import is a
customer-side step and is not a single-command import: Security Hub's
`BatchImportFindings` accepts at most **100 findings per call**, so split larger
arrays into chunks of 100 or fewer and import each chunk. Import each chunk in the
region and AWS account named by its findings' `ProductArn` and `AwsAccountId` (one
import per region for a multi-region export). `--format asff` requires `--agents`
(named mode); `--redact` and `--format asff` cannot be combined because ASFF
carries the account ID. The findings include every unattributed non-human
mutating management event in scope, **including `service_linked` events**.
whodid makes no AWS call. OCSF is not included in this release.

---

## What the report tells you

Page one is the number, with its denominator — or, with no `agents.yml`, the words
**not computable** and a role count instead of a percentage. Then **what the export cannot show**,
then three findings:

1. A shared role carrying most non-human mutations.
2. Destructive actions with no named-agent attribution — **named-agent mode only**; suppressed in candidate mode because it would be a tautology.
3. Non-human IAM, permission and protection changes.

Then a **Non-human actions** section lists non-human deletes and permission or
protection changes by agent, session, resource and attribution reason (attributed
or e.g. `shared_role`); in candidate mode it shows a one-line delete/permission
count. It also lists access-denied mutating attempts outside coverage and a count
of other failed mutating attempts. Access-denied attempts are listed in the report only and are not emitted as ASFF findings. **Resource** is populated only for
S3 bucket calls (`bucketName`); IAM, KMS, EC2, Lambda and other calls show `—`.
Then an attribution-by-role table, the reason breakdown, and a five-step fix list.

## Scope and redaction

Platform plumbing (SSM heartbeats, log-stream keep-alives) can dominate a real
export. Scope flags make the denominator explicit:

```bash
whodid analyze export.json --agents agents.yml --exclude-plumbing --out out
whodid analyze export.json --agents agents.yml --exclude-role SharedOps --out out
```

The report always shows **scoped** and **whole-export** numbers together.
`--redact` replaces role and session names with stable aliases in the report,
bundle and receipt, and replaces action resources with `—` in the report, so
a run can be shared without those identities. Synthetic IAM-user sessions
(`none` or a key-type fallback such as `AKIA`/`ASIA`) are not added as alias keys. The real `agents.yml`
stays local and is never copied into a redacted output.

---

## Privacy

| Question | Answer |
|---|---|
| Does it need credentials? | **No.** It reads a file. |
| Does it call AWS? | **No.** |
| Does it phone home? | **No.** No telemetry, no update check. |
| What does `bundle.json` contain? | Counts, hashes and AWS event names. No ARNs, IPs, session names, object keys or account IDs. |
| What does it send anywhere? | **Nothing**, unless you send `bundle.json` yourself. |

Secret-named fields (`password`, `secret`, `secretAccessKey`, `privateKey`, `token`)
are replaced with `[REDACTED]` and counted. Access key **IDs** are reduced to their
first four characters. The file is never refused for containing them.

---

## Limits — read these

- **Management events only**, unless your trail logged data events. The report says which were absent.
- **Session fan-out is a heuristic.** Same role, identical event set, first events within 60 seconds → not attributed. An adversary who varies names or timing evades it.
- **Coverage is arithmetic over the records supplied.** It is not a safety, security or compliance claim.
- **This is a factual analysis, not an audit opinion.**
- **The receipt is local and unanchored** (`anchoring: none`). It **detects accidental edits** to the output after the run — it does not prove the logs are true, and it is not a signature.
- **IAM-user agents are user-level.** A listed `IAMUser` is treated as an agent using the access-key type (`AKIA`/`ASIA`, or `none`) as its effective session; two keys on the same user are indistinguishable, and a listed role name equal to an IAM user name also marks that user. A listed IAM user's access keys count as that agent even if another person uses them. An IAM user with both `AKIA` and `ASIA` credentials (for example `GetSessionToken`) appears as two sessions and can trip the 60-second fan-out heuristic.
- **Non-human actions need `--agents`.** Without a role list, candidate mode shows a one-line delete/permission count and a denied-attempt count, with no per-agent rows.
- **ASFF `Resource.Id`:** the bucket name for S3 calls and the event ID otherwise.
- **ASFF re-imports:** findings set `CreatedAt` and `UpdatedAt` to the event time; Security Hub may ignore a changed title or severity when an existing finding `Id` is re-imported unless `UpdatedAt` is newer. Verify before relying on re-import.
- **Redaction aliases session names too.** `--redact` aliases role and session names, so a session name equal to an ordinary report word or a number can alter that text. 
- **Risk table is curated, not complete.** The explicit IAM/permission/protection table covers common high-risk calls; other mutating names fall through to the prefix rules and their default class.

---

## Status

**Early release.** **Two real CloudTrail exports have been run** against `whodid`
(one account, two windows, one region, management events only). The numbers and
their limits are in [RELEASE_NOTES.md](https://github.com/rakkus20/agent-whodid/blob/main/RELEASE_NOTES.md): 8/519 = 1.54 % on the
first run, 8/538 = 1.49 % on the second. That is validation evidence, **not
market proof**. The committed examples (`whodid demo`, `tests/fixtures/`) remain
synthetic: they test the code path, not the world.

---

## Development

See [CONTRIBUTING.md](https://github.com/rakkus20/agent-whodid/blob/main/CONTRIBUTING.md).

```bash
cd src && python -m whodid demo --out ./demo     # run without installing
python -m unittest discover -s tests -v           # unit, integration, adversarial, scope, release
python scripts/launch_packet.py                   # content-addressed release packet
```

Python 3.10+. Standard library only — no runtime dependencies.

---

## License

Apache-2.0. See [LICENSE](https://github.com/rakkus20/agent-whodid/blob/main/LICENSE).
