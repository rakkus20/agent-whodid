# agent-whodid 0.1.3 — pre-release

**Status:** pre-release. **Not yet on PyPI.** Install from source or a local wheel
built from this tree; `pip install agent-whodid` will work once it is published.

## What it is

A **local, offline, read-only** CLI: it reads a CloudTrail export and reports how
many mutating management events can be traced to one named AI agent, by role and
session. It does not call AWS, does not use the network, and is **not an audit** —
it is arithmetic over the records you give it.

## Changes since 0.1.2

Public-readiness documentation only — **no product logic change**:

- **SECURITY.md** is public-ready: report privately through GitHub Security
  Advisories (Security → Report a vulnerability); do not open public issues with
  details; never attach real exports.
- **README** status now says **two real CloudTrail exports have been run**, links
  these notes, and states that this is **not market proof**. It still says *not yet
  on PyPI*.
- **pyproject.toml** gains `[project.urls]` (Homepage, Repository, Issues).
- **CONTRIBUTING.md** added (synthetic data only, run the tests, private security
  reports).
- **`.github/ISSUE_TEMPLATE/config.yml`** disables blank issues and routes security
  reports to advisories.
- Dead `REAL`/`REAL_AGENTS` test constants that pointed at local evidence were
  removed; no test reads a real export.

## The real runs

**First run (v0.1.0, historical):** 10,215 records, 519 non-human mutating, 8
attributed → **1.54 %**; plumbing excluded → 8/21 = **38.10 %**.

**Second run (v0.1.1, 15 December 2026 UTC):** 8,557 records (10 duplicate IDs
dropped), 589 mutating, 538 non-human mutating, 8 attributed → **1.49 %**;
plumbing excluded → 8/24 = **33.33 %**; two platform roles excluded → 8/39 =
**20.51 %**.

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
- **0.1.3 itself was not run on real exports**: the validation runs used v0.1.1
  (and control v0.1.0); 0.1.3 changes version metadata and documentation.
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

`pyproject.toml` version **0.1.3** == `whodid.__version__` **0.1.3**.

## Not in this release

No customer data. No market proof. No PyPI, no public release yet.
