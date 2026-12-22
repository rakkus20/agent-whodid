# Two real exports and a control rerun

**whodid counts non-human mutations. Non-human does not mean AI agent.**

**The unattributed events are non-human principals the log can't tie to a named agent. They may include CI, automation, service and platform roles, and may include agents whose roles were not listed in `agents.yml`. They are not all AI agents.**

**What this shows.** Two real CloudTrail exports from the project's
test/trading account were analysed. In Run 1, `whodid` attributed 8 of 519
non-human mutating management events to named agents: **1.54 %** whole-export
coverage. In Run 2, it attributed 8 of 538: **1.49 %** whole-export coverage, with
**33.33 %** (8/24) with platform plumbing excluded and **20.51 %** (8/39) with two
platform roles excluded. A control rerun of v0.1.1 on the Run 1 export reproduced
8/519 = 1.54 %.

These are real measurements from one account and limited windows. They are
**not market proof**, not a benchmark and not an audit opinion.

## The numbers

| Measure | Run 1 (13 Dec 2026) | Run 2 (15 Dec 2026) |
|---|---:|---:|
| CloudTrail records | 10,215 | 8,557 |
| Start–end eventTime (UTC) | 2026-12-12T05:00:11Z to 2026-12-13T04:57:13Z | 2026-12-14T01:05:22Z to 2026-12-15T01:03:46Z |
| Mutating events | 853 | 589 |
| Non-human mutating management denominator | 519 | 538 |
| Attributed to named agents | 8 | 8 |
| Listed roles in `agents.yml` | 2 | 2 |
| Tool version | `v0.1.0` | `v0.1.1` (`0.1.1+3aacc917e5f3`) |
| Whole-export coverage | **1.54 %** (8/519) | **1.49 %** (8/538) |
| Platform plumbing excluded | 8/21 = 38.10 % | 8/24 = **33.33 %** |
| Two platform roles excluded | 8/22 = 36.36 % | 8/39 = **20.51 %** |

**Named-mode reason counts:**

| Reason | Run 1 | Run 2 |
|---|---:|---:|
| `attributed` | 8 | 8 |
| `shared_role` | 502 | 524 |
| `shared_session` | 0 | 0 |
| `unknown_principal` | 8 | 2 |
| `service_linked` | 1 | 4 |
| `no_session` | 0 | 0 |

Run 2 is the latest run. The scoped figures depend on the exclusion set and are
shown beside the whole-export figure; they are not a replacement for it. **Mutating events
exclude failed events:** records with an `errorCode` are not counted. Run 1's tool
version is from its run summary; its receipt predates the `build_id` field. Run 2's
receipt records `build_id` `0.1.1+3aacc917e5f3`. Both `agents.yml` files list two
roles. The historical figures above were produced by whodid v0.1.0 (Run 1) and
v0.1.1 (Run 2). v0.1.0 supported
the `--exclude-plumbing` and `--exclude-role` flags used for the Run 1 scoped
figures; both run summaries record `us-east-1`. The gap between mutating events
and the denominator is human-classed principals (Run 1: 853 - 519 = 334; Run 2:
589 - 538 = 51); non-management events are outside the mutating count. Each window is
about 24 hours.

**Scope definitions and provenance.** Platform plumbing is the documented
four-event list (`UpdateInstanceInformation`, `CreateLogStream`,
`PutRetentionPolicy`, `PutMetricData`) defined on the [method page](method.html). The
'two platform roles' are the two roles that generated the heartbeat and
log-stream mutations in this account. The project selected the two scoped exclusion sets after Run 1 (13 Dec 2026);
they were not pre-registered before the export.

## Control rerun

The control rerun shows v0.1.1 reproduces the Run 1 figures on the same export:
**853 mutating events, 519 denominator, 8 attributed, 1.54 %**. This is the Run 1
export processed by the later tool version; it is a regression control, not
another account or window.

## v0.3.0 rerun (released package)

The released `agent-whodid` 0.3.0 package (build `0.3.0+2f257474ab4f`) was rerun
privately on both exports. It reproduced the counts: T1 (Run 1) 8/519 = 1.54 %
whole, 8/21 = 38.10 % plumbing-scoped and 8/22 = 36.36 %
two-platform-role-scoped; T1_second (Run 2) 8/538 = 1.49 % whole, 8/24 = 33.33 %
plumbing-scoped and 8/39 = 20.51 % two-platform-role-scoped. All six runs verified
(`ok: true`; no problems). These released-package results are separate from the
historical v0.1.0/v0.1.1 figures and do not change the historical figures.


## How to read the numbers

- **Denominator:** successful non-human mutating management events in the view.
  Errors, read-only events, authentication events, data events and human
  mutations do not enter it. The [method page](method.html) gives the definitions.
- **Numerator:** events traceable to one named agent by role and session in named
  mode. Shared roles, shared sessions, unknown principals, service-linked
  actions and events without a session are reported rather than guessed.
- **Whole export vs scoped:** the whole-export figure uses all non-human mutating
  management events in the supplied export. Scoped figures remove named roles,
  named events or the documented plumbing list; the report shows both.
- **What the numbers are not:** they are arithmetic over the supplied records.
  They are not a claim about intent, impact, security, or business value.

## Limits

- **One project account:** a trading/test account, not a clean sandbox. No
  customer environments or customer data are used in these runs or shown here.
- **Both run summaries record `us-east-1`:** activity in other regions was not
  checked. The findings do not describe other accounts, agents or time periods.
- **Management events:** both exports lacked data events. Management events are
  not a complete record.
- **Attribution limits:** shared roles and sessions reduce attribution. The
  60-second fan-out rule is a heuristic and can be evaded.
- **Declared-role limit:** coverage is measured against 2 declared roles. Undeclared
  roles are reported as `shared_role` even if each is a single agent. A low figure
  reflects the declared list and the log, not a finding about the account.
- **Principals classed as human (including IAM users, even when used by automation)
  are outside the denominator.** Root, federated and SSO principals are classed
  human. In these v0.1.x runs, all IAM users were classed human. From 0.3.1, an
  IAM user whose name is listed in `agents.yml` is treated as an agent at user
  level (session = access-key type `AKIA`/`ASIA`, or `none`); unlisted IAM users
  remain human. The figures on this page predate that rule.
- **No external test:** no customer pipeline, no benchmark, no market test and no
  independent customer result is claimed. These runs are the project's own
  evidence, not customer proof.
- **Local receipt:** the receipt is unanchored; `verify` checks edits to artifacts
  and recomputes the run. It does not establish that the underlying logs are true
  and is not a cryptographic signature.
- **No raw exports here:** raw CloudTrail exports are not posted. This page
  contains no raw records, account IDs, ARNs or customer identifiers.

## Sources

- The two exports and their run summaries are held privately by the project; raw
  exports are not posted.
- The measurement definitions are on the [method page](method.html).

## Links

- [Method and definitions](method.html)
- [Weekly view and recipe](weekly-use.html)
- [The incident view, once you have the export](incident.html)
- [Threat model](threat-model.html) and the product [SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md)
- [Source and release notes](https://github.com/rakkus20/agent-whodid)
