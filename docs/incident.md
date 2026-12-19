# When an AI agent changed something in AWS: the incident view, once you have the export

**whodid counts non-human mutations. Non-human does not mean AI agent.**

> **v0.3.0 preview.** `whodid incident` is planned for 3 January 2027 and is not in the current 0.2.0 PyPI release.

**whodid is a local, read-only CLI.** It reads a CloudTrail export you supply and
starts from the account log: it lists non-human mutations that cannot be attributed to
a named agent from the log alone. It makes no AWS calls, opens no network
connection, and does not upload your export. Management events; not a complete
record.

This page is for the short view during an incident. It is not a substitute for
your incident-response process, legal holds, backup or AWS support.

## Get the export

1. **Your process may require preserving the relevant CloudTrail event history and
   recording the account, region, window and export time.** Retention is finite and
   managed by you.
2. **Export the window you need.** Your process may require exporting it through
   your normal CloudTrail path to a local file or directory. The console Event
   history download is CSV or JSON; whodid reads JSON, JSONL and `.json.gz` files and
   does not parse CSV, so choose the JSON download or a trail log archive. Your
   process may call for keeping the original files unchanged.
3. **Remember who does what.** whodid does not call AWS, does not create or
   change resources, and does not preserve logs or create a legal hold. It is not
   a preservation tool.

**whodid output.** whodid writes a local receipt and input manifest; the receipt is
unanchored and is not proof that the underlying logs are true.

## Run the 2-hour view

Requires v0.3.0. `pip install agent-whodid` installs 0.2.0 until release.

```bash
python -m pip install agent-whodid
whodid incident ./export.json --agents ./agents.yml --since 2h --out ./incident-view
whodid verify ./incident-view
```

`incident --since 2h` is a preset window over the supplied export. The window ends
at the export's latest `eventTime`, and both ends are inclusive. There is no
explicit anchor or `--until` flag in v0.3.0: if you need a particular period,
export records up to the period end (or use a different positive `--since`
duration). The window is not anchored to wall-clock time.

`--agents` points at your local list of named agent role names. Without it,
whodid runs in candidate mode, lists the distinct non-human roles, and prints no
percentage.

## What to read

- **The number:** how many non-human mutating management events were attributed to
  a named agent by declared role, out of the non-human mutating management events in
  the window. Scoped runs show the whole-window number beside the scoped one.
- **Why events were not attributed:** `shared_role`, `shared_session`,
  `unknown_principal`, `service_linked`, `no_session`, and `candidate` in
  candidate mode.
- **The role and session table:** which principals carry the mutations.
- **The window block:** the anchor, start, end and event counts. Window counts are
  raw records before duplicate-ID removal; attribution uses the normalised event
  set.
- **Limits:** what the export cannot show. Management events are not a complete
  record.

Attributed means the role is listed in `agents.yml` and no sibling-session fan-out
was flagged. It does not verify that the agent performed the action.

The report answers what the supplied export can tie to named agents. It does not
determine intent, business impact, data-plane effects, endpoint activity or
whether a person authorised an action.

## If you use Security Hub CSPM

Requires v0.3.0.

```bash
whodid incident ./export.json --agents ./agents.yml --since 2h --format asff --out ./incident-view
```

This adds `findings.asff.json`, a JSON array shaped to the documented ASFF
required fields. It is **not** a Security Hub CSPM submission and is **not validated
by Security Hub CSPM** here. BatchImportFindings accepts at most 100 findings per call,
so split larger arrays; import each chunk in the region and AWS account named by
`ProductArn` and `AwsAccountId`. ASFF output requires `--agents` (named mode) and
cannot be combined with `--redact`. whodid makes no AWS call.

## Share with responders

Use your normal private channel. Do not post raw exports, account IDs, ARNs,
session names, object keys or customer data in public threads. Useful shareable
outputs:

- `bundle.json` — counts, hashes and event names; it omits role names, ARNs,
  session names, object keys and account IDs; inspect it before sending;
- the receipt input SHA-256 and report lines requested in
  [`i-ran-it.html`](i-ran-it.html);
- a redacted report from `--redact` when role names cannot be shared.

Redaction replaces role names with stable aliases and avoids copying the local
`agents.yml` into the redacted run. It is a sharing aid, not a guarantee about
every field. Inspect what you send.

## Limits

- **Window:** 2h is a preset value; change `--since` when the incident needs a
  different slice. The anchor is the export's latest eventTime, not wall-clock
  time.
- **CloudTrail delivery lag:** CloudTrail delivery lag means the export's latest
  `eventTime` may precede the incident end. Check the anchor against your incident
  time.
- **Management events; not a complete record.** Data events are reported
  separately when present and do not enter the management denominator.
- **Attribution depends on roles and sessions.** Shared roles and sessions reduce
  attribution. The 60-second fan-out rule is a heuristic and can be evaded.
- **Principals classed as human (including IAM users, even when used by automation)
  are outside the denominator.** Root, federated and SSO principals are classed
  human.
- **No live view.** whodid reads a local export; it does not watch the account,
  call AWS, preserve logs, prevent changes or perform remediation.
- **The receipt is local and unanchored.** `verify` checks edits to artifacts;
  it does not establish that the underlying logs are true, and it is not a
  cryptographic signature.
- **Local host risk.** A compromised machine can alter the tool, its input or its
  output. Run on a trusted host and keep the export under your controls.
- **ASFF:** shaped to the required fields, not Security Hub CSPM validated or
  submitted; importing is a customer-side step.
- **Not legal advice.** Preservation, spoliation and incident-response obligations
  are your process and your advisers' call.

## Links

- [Method and definitions](method.html)
- [What the two real exports showed](proof.html)
- [Weekly view and recipe](weekly-use.html)
- [Threat model](threat-model.html) and the product [SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md)
- [I ran it: report template](i-ran-it.html)
- [Source and release notes](https://github.com/rakkus20/agent-whodid)
