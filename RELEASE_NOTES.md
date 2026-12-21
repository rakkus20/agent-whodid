# agent-whodid 0.3.1 — correctness fixes

**Status:** **release-pending.** The current PyPI release is **0.3.0** (`agent-whodid`; console script `whodid`). 0.3.1 fixes correctness in agent-action reporting, IAM-user agents, high-risk classification, denied attempts, redaction and the `--version` build ID; attribution numbers on the existing real exports are unchanged.

**Post-publish release step:** after the PyPI upload and `pip index versions agent-whodid` confirms 0.3.1, flip this status to **released** with the publish date and current PyPI release 0.3.1, update the site current-release references to 0.3.1, and re-run the full suite, build/twine and strict launch packet. README stays version-neutral.

## Changes in 0.3.1

- **IAM-user agents:** an `IAMUser` whose name is listed in `agents.yml` is treated as an agent, with an effective session from the access-key type (`AKIA`/`ASIA`, or `none` when absent). This is user-level attribution: two keys on the same user are indistinguishable, and a listed role name equal to an IAM-user name also marks that user. A listed IAM user's access keys count as that agent even if another person uses them. An IAM user with both `AKIA` and `ASIA` credentials (for example `GetSessionToken`) appears as two sessions and can trip the 60-second fan-out heuristic. An unlisted IAM user remains human; candidate mode is unchanged.
- **High-risk classification:** an explicit table before the prefix rules classifies `PutBucketPolicy`, `PutKeyPolicy`, `PutBucketPublicAccessBlock`, `PutAccountPublicAccessBlock`, `PutBucketEncryption`, `PutBucketAcl`, `PutObjectAcl`, `PutResourcePolicy`, `CreateGrant`, `ModifySnapshotAttribute`, `ModifyImageAttribute`, `ModifyDBSnapshotAttribute`, `PutEventSelectors`, `PutBucketVersioning`, `PutBucketLifecycleConfiguration`, `UpdateTrail`, `AddPermission` and `AddUserToGroup` as `permission`, and `ScheduleKeyDeletion`/`StopLogging` as `delete`. The table is a small curated list, not complete coverage.
- **Non-human actions:** the report shows every non-human delete and permission or protection change by agent, session, resource and attribution reason (attributed or e.g. `shared_role`); **Resource** is populated only for S3 bucket calls (`bucketName`), and IAM, KMS, EC2, Lambda and other calls show `—`. Non-human action rows need `--agents`; candidate mode shows a one-line delete/permission count and a denied-attempt count. ASFF covers unattributed non-human mutating events and attributed delete, permission or protection actions; severity follows mutation class for every finding: delete **HIGH**, permission **MEDIUM**, other **INFORMATIONAL**; ASFF `Resource.Id` is the bucket name for S3 calls and the event ID otherwise. Unattributed findings retain their reason text. Access-denied mutating attempts are listed in the report only and are not emitted as ASFF findings. Unattributed deletes, including service-linked ones, also emit HIGH ASFF findings. ASFF `UpdatedAt` equals event time, so re-importing an existing finding `Id` may not update a changed title or severity unless `UpdatedAt` is newer; verify before relying on re-import.
- **Denied mutating attempts:** non-human access-denied mutating attempts (`AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation`, `Client.UnauthorizedOperation`, and codes ending in `Unauthorized...`) are listed by agent/session, capped at 50 with a remaining count; other failed mutating attempts appear as a count only. They stay outside coverage.
- **Redaction and identity fields:** fixed the demo `--redact` failure; forty-character ARN/session identities are no longer mistaken for secret values; session names are aliased except synthetic IAM sessions (`none` or key-type fallback), and a session name equal to an ordinary report word can alter that word's text; action resources are replaced with `—`, and real resource names are in the leak-check list. Unredacted `receipt.json` can expose account IDs through file names in its input manifest and role names through scope fields.
- **Report cleanup:** the coverage headline sits next to the human, IAM-user or federated and error-of-any-kind counts it excludes; one placeholder finding is shown instead of repeated blocks; unused/misleading scope counters are removed.
- **Documentation:** removed the README drift sentence; updated the "I ran it" template with the direct Discussion #6 link, receipt-file/scope warning, self-declared Tier B rule (hash changes on refresh, replacement or a file inside it renamed), `mode` location, user-chosen `--out` paths and `--version` build ID; the CLI hint links Discussion #6. `whodid --version` now prints the build ID.
- **Regenerate 0.3.0 runs:** report structure and ASFF content changed. Existing 0.3.0 receipts and ASFF files must be regenerated and fail `verify` as stale under 0.3.1.
- **Frozen re-check:** six v0.3.1 source analyses and verifies on the two real exports exited 0: T1 8/519 = 1.54 %, 8/21 = 38.10 % (plumbing), 8/22 = 36.36 % (roles); T1_second 8/538 = 1.49 %, 8/24 = 33.33 %, 8/39 = 20.51 %. The 8/538 = 1.49 % frozen figure is unchanged.
- **Tests:** updated and expanded; current count below. Version bump to 0.3.1.

## Changes in 0.3.0

**0.3.0 release status:** **released.** **0.3.0** is live on PyPI (`agent-whodid`; console script `whodid`), released **20 December 2026 (US Eastern)**; **0.2.0** was the prior release. 0.3.0 adds windowed commands (`changes`, `incident`) and Security Hub ASFF output; the attribution numbers are unchanged.

## Changes since 0.2.0

- **AWS CLI `lookup-events` input:** the parser unwraps top-level `Events` documents from `aws cloudtrail lookup-events --output json`; each entry's `CloudTrailEvent` string or object is accepted. Malformed entries are skipped and counted in `bad_lines`; duplicate IDs are removed by normalisation. Bare-array and JSONL wrappers are also unwrapped, and a top-level `NextToken` adds a pagination/truncation warning. Existing `Records`/JSONL and `.json`/`.jsonl`/`.json.gz` behavior is unchanged. Console Event history JSON downloads in the `Records` shape are accepted but not tested against a live download; CSV is not parsed. The README has a local `lookup-events` recipe; whodid makes no AWS call.
- **`whodid changes --since 7d`** (default 7d) and **`whodid incident --since 2h`** (default 2h): windowed views of a supplied export. The window ends at the latest `eventTime` in the export; the report and receipt record its anchor, start, end and event counts, and `verify` replays it. The scope and redaction flags apply; `events_in_window` counts raw records before duplicate-ID removal. A non-scoped window with no non-human mutating management events reports named coverage as not computable (denominator 0) without a percentage; a scope that excludes every non-human mutating event keeps the existing "nothing left to analyse" error.
- **Security Hub ASFF output:** `--format asff` on `analyze`, `changes` or `incident` adds `findings.asff.json`, a JSON array of ASFF SchemaVersion `2018-10-08` findings with one finding per unattributed non-human mutating management event. Field names were pinned from the AWS Security Hub documentation retrieved 2026-12-18; private product ARN `arn:aws:securityhub:<region>:<account>:product/<account>/default`; Resource `Type` `Other`. The output is **shaped to the documented required fields, not validated by Security Hub** and **was not imported**. Security Hub's `BatchImportFindings` accepts at most **100 findings per call**: split larger arrays into chunks of 100 or fewer, import in the region and AWS account named by `ProductArn`/`AwsAccountId` (one import per region), and expect a customer-side step rather than a single command. `--format asff` requires `--agents` (named mode); `--redact` and `--format asff` cannot be combined because ASFF carries the account ID. The findings include every unattributed non-human mutating management event in scope, including `service_linked` events. whodid makes no AWS call. OCSF is not included.
- **"I ran it" hint** on stderr for `analyze`, `changes` and `incident` (links the general GitHub Discussions page, where the "I ran it" thread lives).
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
  (second and control).
- **Local real-export runs only (0.3.0):** `changes` and `incident` were run locally
  on the second real export (8,557 events in the 7d window; 794 in the 2h window).
  The whole-export/frozen figure remains **8/538 = 1.49 %** (and the scoped 33.33 %
  / 20.51 %); the 2h window is a separate slice, not a new frozen number. **ASFF
  files were not imported into Security Hub.** The ASFF schema is shaped to the
  required fields, not validated by Security Hub.
- Coverage is arithmetic over the supplied records; it is not a safety claim.
- Fan-out across identical concurrent sessions is a heuristic, not a proof.

## Tests and CI

- **186 tests**, 1 known **local** skip:
  `test_integration.PackagingTests.test_offline_editable_install_and_demo` — it
  builds an install offline and skips when the `wheel` package is absent; CI has
  network and runs it.
- CI matrix: **8 jobs** (Ubuntu + Windows × Python 3.10–3.13), plus
  `python -m build`, `twine check`, wheel install in a clean venv, sdist install
  in a clean venv, demo/verify, and the strict launch packet.

## Version

`pyproject.toml` version **0.3.1** == `whodid.__version__` **0.3.1**.

## Not in this release

No customer data. No market proof.
