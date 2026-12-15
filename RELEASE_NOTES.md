# agent-whodid 0.1.2 — private pre-release

**Status:** private pre-release. **Not on PyPI.** Install from source or a local
wheel built from this tree.

## What it is

A **local, offline, read-only** CLI: it reads a CloudTrail export and reports how
many mutating management events can be traced to one named AI agent, by role and
session. It does not call AWS, does not use the network, and is **not an audit** —
it is arithmetic over the records you give it.

## Changes since 0.1.1

- **Second real validation run** (v0.1.1) on a second CloudTrail export.
- **Control rerun**: v0.1.1 on the first export reproduces the v0.1.0 numbers.
- **Cleanup (Owner-reported CloudShell run)**: `remaining: buckets=0 tables=0 topics=0`;
  the three `WhodidT1*` roles are absent, the runner user was already absent, and a
  post-check from a new session shows only root. CloudTrail history and the export
  files remain. This cleanup did not remove the runner.
- **No product logic change** in 0.1.2; it is a validation and notes release.

## The real runs

**First run (v0.1.0, historical):** 10,215 records, 519 non-human mutating, 8
attributed → **1.54 %**; plumbing excluded → 8/21 = **38.10 %**.

**Second run (v0.1.1, 15 December 2026 UTC):** 8,557 records (10 duplicate IDs dropped), 589 mutating,
538 non-human mutating, 8 attributed → **1.49 %**; plumbing excluded → 8/24 =
**33.33 %**; two platform roles excluded → 8/39 = **20.51 %**.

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
- **Scoped percentages depend on the chosen exclusions** (which roles/events are
  excluded); they are comparisons, not a fixed metric.
- **The control covers unscoped figures only**: v0.1.1 on the first export matches
  v0.1.0's 1.54 %; the scoped runs were not re-checked the same way.
- **0.1.2 itself was not run on real exports**: the validation runs used v0.1.1
  (and control v0.1.0); 0.1.2 changes only version metadata and these notes.
- Coverage is arithmetic over the supplied records; it is not a safety claim.
- Fan-out across identical concurrent sessions is a heuristic, not a proof.

## Tests and CI

- **132 tests**, 1 known **local** skip:
  `test_integration.PackagingTests.test_offline_editable_install_and_demo` — it
  builds an install offline and skips when the `wheel` package is absent; CI has
  network and runs it.
- CI matrix: **8 jobs** (Ubuntu + Windows × Python 3.10–3.13), plus
  `python -m build`, `twine check`, wheel install in a clean venv, sdist install
  in a clean venv, demo/verify, and the strict launch packet.

## Version

`pyproject.toml` version **0.1.2** == `whodid.__version__` **0.1.2**.

Build id (recorded after `python -m build`): `0.1.2+c066720ada4c`.

## Not in this release

No customer data. No market proof. No PyPI, no public release.
