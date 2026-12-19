# agent-whodid 0.3.0 — changes, incident, Security Hub ASFF

**Status:** **release-pending.** The current PyPI release is **0.1.5** (`agent-whodid`; console script `whodid`). 0.3.0 adds windowed commands (`changes`, `incident`) and Security Hub ASFF output; the attribution numbers are unchanged.

## Changes since 0.2.0

- **`whodid changes --since 7d`** (default 7d) and **`whodid incident --since 2h`** (default 2h): windowed views of a supplied export. The window ends at the latest `eventTime` in the export; the report and receipt record its anchor, start, end and event counts, and `verify` replays it. The scope and redaction flags apply. A zero-denominator window reports no named coverage instead of a percentage.
- **Security Hub ASFF output:** `--format asff` on `analyze`, `changes` or `incident` adds `findings.asff.json`, a JSON array of ASFF SchemaVersion `2018-10-08` findings with one finding per unattributed non-human mutating management event. Field names were pinned from the AWS Security Hub documentation retrieved 2026-12-18; private product ARN `arn:aws:securityhub:<region>:<account>:product/<account>/default`; Resource `Type` `Other`. The customer imports it with `aws securityhub batch-import-findings`; whodid makes no AWS call. ASFF carries the account ID, so `--redact` and `--format asff` cannot be combined. OCSF is not included.
- **"I ran it" hint** on stderr for `analyze`, `changes` and `incident` (links the GitHub Discussions thread).
- Version bump to 0.3.0.

## Changes in 0.2.0

**0.2.0 release status:** **released.** **0.2.0** is live on PyPI (`agent-whodid`; console script `whodid`), published **19 December 2026 UTC**; **0.1.5** is the prior release. 0.2.0 adds one report section and changes no numbers.

- **Invertibility of attributed changes** — a new section in `report.md` and
  `report.html`, in named and candidate mode. It classifies every **attributed,
  successful, non-read-only management** mutation into A (inverse call derivable,
  additive only), B (inverse call derivable, the resource can accumulate state),
  C (prior state not in the record), D (cannot be derived), or U (unclassified).
  The table is keyed on `eventSource` + `eventName` and holds **six entries**, all six
  event types present in the second real export (`CreateBucket`, `DeleteBucket`,
  `CreateTable`, `DeleteTable`, `CreateTopic`, `DeleteTopic`); each entry's
  `requestParameters` was checked against that export. Everything else is U.
  **No execution plan, no inverse API calls, no recovery promise.** On the second
  real export the result is 0 A / 5 B / 3 C / 0 D / 0 U, and the coverage numbers
  (1.49 % whole, 33.33 % and 20.51 % scoped) are unchanged.
- Version bump to 0.2.0.

## What it is

A **local, offline, read-only** CLI: it reads a CloudTrail export and reports how
many mutating management events can be traced to one named AI agent, by role and
session. It does not call AWS, does not use the network, and is **not an audit** —
it is arithmetic over the records you give it.

## The real runs

**First run (v0.1.0, historical):** 10,215 records, 519 non-human mutating, 8
attributed → **1.54 %**; plumbing excluded → 8/21 = **38.10 %**.

**Second run (v0.1.1, 15 December 2026 UTC (14 December 2026 ET)):** 8,557 records
(10 duplicate IDs dropped), 589 mutating, 538 non-human mutating, 8 attributed →
**1.49 %**; plumbing excluded → 8/24 = **33.33 %**; two platform roles excluded →
8/39 = **20.51 %**.

| Run | Whole | Plumbing | Roles |
|---|---:|---:|---:|
| First (v0.1.0) | 8/519 = 1.54% | 8/21 = 38.10% | 8/22 = 36.36% |
| Second (v0.1.1) | 8/538 = 1.49% | 8/24 = 33.33% | 8/39 = 20.51% |

**Control:** v0.1.1 on the first export gives 853 mutating, 519 non-human, 8
attributed, 1.54 % — identical to v0.1.0. The run-to-run change is **data, not a
tool regression**.

**Test roles in both runs:** `WhodidT1AgentAlpha` 4/4 attributed,
`WhodidT1AgentBeta` 4/4, `WhodidT1SharedOps` 4/**0**.

**Quote rule:** `1.49%` must always be quoted with the scoped comparisons
`33.33%` and `20.51%`; none of them is a market claim.

## Limits

- **One trading account, two windows, one region** (`us-east-1`). The account is
  not a clean sandbox.
- **Management events only.** No data events were present in either export, so
  object-level S3, DynamoDB item and SNS message changes cannot be measured from
  them.
- **No market proof** — no customer data, one account, two windows.
- **No `meta.json`** was supplied, so region coverage is unverified and partial
  regions cannot be detected.
- **Scoped percentages depend on the chosen exclusions**; they are comparisons,
  not a fixed metric.
- **The control covers unscoped figures only.**
- **Real-export check for 0.2.0:** the second real export was re-run in the 0.2.0
  readiness check; invertibility is 0 A / 5 B / 3 C / 0 D / 0 U and coverage is
  unchanged at 1.49 %. The earlier validation runs used v0.1.0 (first) and v0.1.1
  (second and control). **0.3.0 was not run on real exports**; it adds windowed
  commands and ASFF output and changes no attribution numbers.
- Coverage is arithmetic over the supplied records; it is not a safety claim.
- Fan-out across identical concurrent sessions is a heuristic, not a proof.

## Tests and CI

- **154 tests**, 1 known **local** skip:
  `test_integration.PackagingTests.test_offline_editable_install_and_demo` — it
  builds an install offline and skips when the `wheel` package is absent; CI has
  network and runs it.
- CI matrix: **8 jobs** (Ubuntu + Windows × Python 3.10–3.13), plus
  `python -m build`, `twine check`, wheel install in a clean venv, sdist install
  in a clean venv, demo/verify, and the strict launch packet.

## Version

`pyproject.toml` version **0.3.0** == `whodid.__version__` **0.3.0**.

## Not in this release

No customer data. No market proof.
