# Weekly changes view

**whodid counts non-human mutations. Non-human does not mean AI agent.**

**whodid is a local, read-only CLI.** It reads a CloudTrail export you already
have and starts from the account log: it lists non-human mutations that cannot be
attributed to a named agent from the log alone. It makes no AWS calls, no network
calls, and does not upload your export. Management events; not a complete record.

`whodid changes --since 7d` reads the last 7 days of a supplied export. The window
ends at the latest `eventTime` in the export. The command name is `changes`; in
v0.3.1 it reads a window and does not compare two weeks or produce a week-over-week
diff.

## Why a weekly read?

Agent changes can be ordinary work, and the account log already records them. A
weekly read gives you a repeatable count:

- how many non-human mutating management events the export contains;
- how many can be attributed to a named agent by declared role;
- where shared roles, shared sessions, unknown principals or service-linked
  actions stop the log from naming an agent.

When a role or session is shared, the report shows the limit. It does not guess a
named agent for that event.

## Install and try the synthetic sample

```bash
python -m pip install "agent-whodid>=0.3.1"
whodid demo --out ./demo
```

If you use `uv`, the same synthetic demo can be run without a separate install:

```bash
uvx --from agent-whodid whodid demo --out ./demo
```

`demo` writes a synthetic trail and a sample `agents.yml`; this is a practice run,
not an analysis of your account. No AWS credentials are needed. Read the generated
synthetic demo report: [sample-report.html](sample-report.html) (also
[Markdown](sample-report.md)); it opens without install and contains demo data.

## Try the weekly changes view

Run the synthetic demo with a 30-day window (the demo's latest event is 2026-11-21; this matches the sample report's 36.81%, 67 of 182):

```bash
whodid changes ./demo/trail.json --agents ./demo/agents.yml --since 30d --out ./demo-week
```

The 7-day window on this demo only contains the last 5 events (2 non-human), so it shows 0.00%; use `--since 7d` on your own fresh export.

## Run it on your export

```bash
python -m pip install "agent-whodid>=0.3.1"
whodid changes ./my-cloudtrail-export --agents ./agents.yml --since 7d --out ./weekly-report
whodid verify ./weekly-report
```

`agents.yml` is a local list of the role names that are your named agents. It
takes role names, not ARNs, and is not copied into a redacted output:

```yaml
roles:
  - agent-role-name
```

How you get the export is your process. whodid reads `.json`, `.jsonl`,
`.json.gz` files or a directory; it does not fetch data from AWS.

## What the report tells you

- **The number:** attributed non-human mutating management events divided by
  all non-human mutating management events in the view. Scoped runs also show the
  whole-export number beside the scoped one.
- **The reasons:** `shared_role`, `shared_session`, `unknown_principal`,
  `service_linked`, `no_session`, and (in candidate mode) `candidate`.
- **Roles and sessions:** where attribution succeeds or stops.
- **The window:** the anchor `eventTime`, start, end and event counts.
- **Limits and verification:** what the export cannot show, and how to replay the
  receipt with `verify`.

Attributed means the role is listed in `agents.yml` and no sibling-session fan-out
was flagged. It does not verify that the agent performed the action.

Without `agents.yml`, whodid runs in candidate mode, reports the distinct
non-human roles it saw, and prints no percentage. It will not guess a number and
call it coverage.

## Weekly recipe and cron

Refresh your own export before running the tool. The window anchors on the
export's latest `eventTime`, not on wall-clock time.

`run-weekly.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail

EXPORT="${1:?usage: run-weekly.sh /path/to/cloudtrail-export}"
AGENTS="${AGENTS:-/path/to/agents.yml}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT_DIR:-/var/lib/whodid}/weekly-${STAMP}"

whodid changes "$EXPORT" --agents "$AGENTS" --since 7d --out "$OUT"
whodid verify "$OUT"
printf '%s\n' "$OUT"
```

Cron entry (run after your export refresh; use absolute paths for the tool and
script, and protect the output directory):

```cron
0 7 * * 1 /usr/local/bin/run-weekly.sh /path/to/cloudtrail-export >> /var/log/whodid-weekly.log 2>&1
```

The cron line does not refresh the export; a stale export reports a stale week.
On Windows, run the same `whodid` commands from Task Scheduler. `--since` accepts
positive durations such as `1d`, `7d` and `14d`; the default for `changes` is `7d`.

Optional flags:

```bash
whodid changes ./export --agents ./agents.yml --since 7d --format asff --out ./out
whodid changes ./export --agents ./agents.yml --since 7d --exclude-plumbing --out ./out
```

`--format asff` adds a `findings.asff.json` array for AWS Security Hub CSPM. It is shaped
to the documented required fields; it is not validated by AWS Security Hub CSPM and is not
submitted there. A file can hold more than the 100-finding `BatchImportFindings`
limit; split larger arrays before import. ASFF output requires `--agents` and
cannot be combined with `--redact`.

## Share without pasting raw exports

Raw CloudTrail exports can contain account IDs, ARNs, session names and object
keys. Keep them local. To share a result:

- use [`i-ran-it.html`](i-ran-it.html) and post the report lines and receipt input
  SHA-256 that the template asks for;
- `bundle.json` contains counts, hashes and event names; it omits role names, ARNs,
  session names, object keys and account IDs. Inspect it before sending;
- `--redact` replaces role names with stable aliases in outputs, and the local
  `agents.yml` is not copied into a redacted run.

Redaction is a sharing aid, not a guarantee about every field. Inspect what you
send.

## Limits

- **Management events; not a complete record.** Data events are reported
  separately when the trail logged them, and do not enter the management
  denominator.
- **The export bounds the answer.** One export, its accounts, regions and window.
  There is no multi-account merge in v0.3.1.
- **A stale export reports a stale week:** the window ends at the export's latest
  `eventTime`; refresh the export before the run.
- **Attribution depends on roles and sessions.** Shared roles and shared sessions
  reduce attribution; the 60-second fan-out rule is a heuristic and can be evaded.
- **Principals classed as human are outside the denominator.** An IAM user is human unless its name is listed in `agents.yml` (0.3.1+), in which case it is treated as an agent at user level (session = access-key type `AKIA`/`ASIA`, or `none`; two keys on one user are indistinguishable). Root, federated and SSO principals are classed human.
- **The percentage is arithmetic over the supplied records.** It is not a claim
  about intent, security or business impact, and it is not an audit opinion.
- **The receipt is local and unanchored.** `verify` recomputes the run and checks
  edits to artifacts after issuance; it does not establish that the underlying
  logs are true, and it is not a cryptographic signature.
- **ASFF is a finding-shaped output.** It is not AWS Security Hub CSPM validation or
  submission; importing is a customer-side step.
- **A weekly read is not monitoring or response.** whodid does not watch the
  account, call AWS, prevent changes, or perform remediation.

## Links

- [Method and definitions](method.html) — measurement definition v0.1
- [What the two real exports showed](proof.html)
- [The incident view, once you have the export](incident.html)
- [Threat model](threat-model.html) and the product [SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md)
- [I ran it: report template](i-ran-it.html)
- [Source and release notes](https://github.com/rakkus20/agent-whodid)
