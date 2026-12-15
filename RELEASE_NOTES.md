# agent-whodid 0.2.0 — invertibility classification

**Status:** **on PyPI** (`agent-whodid`; console script `whodid`). 0.1.5 is on PyPI as
the documentation follow-up to 0.1.4, the first PyPI release. 0.2.0 adds one report
section and changes no numbers.

## Changes since 0.1.5

- **Invertibility of attributed changes** — a new section in `report.md` and
  `report.html`, in named and candidate mode. It classifies every **attributed,
  successful, non-read-only management** mutation into A (inverse call derivable,
  additive only), B (inverse call derivable, the resource can accumulate state),
  C (prior state not in the record), D (cannot be derived), or U (unclassified).
  The table is keyed on `eventSource` + `eventName` and holds **six entries verified
  against the real export** (`CreateBucket`, `DeleteBucket`, `CreateTable`,
  `DeleteTable`, `CreateTopic`, `DeleteTopic`); everything else is U.
  **No execution plan, no inverse API calls, no recovery promise.** On the second
  real export the result is 0 A / 5 B / 3 C / 0 D / 0 U, and the coverage numbers
  (1.49 % whole, 33.33 % and 20.51 % scoped) are unchanged.
- Version bump to 0.2.0.



**Status:** **on PyPI** (`agent-whodid`; console script `whodid`). **0.1.5 is a
documentation follow-up to 0.1.4, the first PyPI release.**
Install 0.1.5 with `python -m pip install agent-whodid==0.1.5`, or this source tree
with `python -m pip install -e .`.

## What it is

A **local, offline, read-only** CLI: it reads a CloudTrail export and reports how
many mutating management events can be traced to one named AI agent, by role and
session. It does not call AWS, does not use the network, and is **not an audit** —
it is arithmetic over the records you give it.

## Changes since 0.1.4

Documentation and release metadata only — **no attribution logic change**:

- **README** now gives the real install of the PyPI project
  (`python -m pip install agent-whodid==0.1.5`, console script `whodid`), links
  <https://pypi.org/project/agent-whodid/>, and keeps the source install as the
  alternative. The "not yet on PyPI" / TestPyPI pre-release wording is gone.
- **`tests/test_readme_claims.py`**: the README's PyPI claim is now checked as a
  *positive* claim — the real install line and the PyPI project URL must be present,
  and "not yet on PyPI" must not reappear.
- Version bump to 0.1.5.

### 0.1.4 publication (for the record)

`0.1.4` was published to PyPI through the manual `publish.yml` workflow: the PyPI job
downloaded the exact sdist and wheel from TestPyPI, verified both SHA-256 digests
against the TestPyPI JSON, and published those files.

| Artifact | SHA-256 |
|---|---|
| `agent_whodid-0.1.4.tar.gz` | `ed2060a126c25a98436e3fb6910ebd0e4114a2a3130971560b1a00d71ea5a189` |
| `agent_whodid-0.1.4-py3-none-any.whl` | `ebbd9f630376c044a14b10a993a06ea9f82deca89fae45e4dfbb3f8b4a45ce87` |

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
- **0.1.5 itself was not run on real exports**; it changes documentation, the
  README-claims test and the version. The validation runs used v0.1.1 (and control
  v0.1.0).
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

`pyproject.toml` version **0.1.5** == `whodid.__version__` **0.1.5**.

## Not in this release

No customer data. No market proof.
