# agent-whodid 0.1.0 — private pre-release

**Status:** private pre-release. **Not on PyPI.** Install from source or a local
wheel. (The two are the same tag; this note is the short version.)

## What it is

A **local, offline, read-only** CLI: it reads a CloudTrail export and reports how
many mutating management events can be traced to one named AI agent, by role and
session. It does not call AWS, does not use the network, and is **not an audit** —
it is arithmetic over the records you give it.

## The real run

From one real export (`us-east-1`, one day, 10,215 records, 519 non-human
mutating events), quoted together as always:

| Scope | Attributed | Denominator | Coverage |
|---|---:|---:|---:|
| Whole export | 8 | 519 | **1.54%** |
| Plumbing excluded | 8 | 21 | **38.10%** |

The first is the honest default. The second excludes four documented platform
plumbing event names and is comparison only — the receipt records which scope
was used.

## Limits

- **Management events only.** The real export contained **no data events**, so
  object-level S3, DynamoDB item and SNS message changes cannot be measured from it.
- **One account, one day, one region.** No second export, no trend yet.
- Coverage is arithmetic over the supplied records; it is not a safety claim.
- Fan-out across identical concurrent sessions is a heuristic, not a proof.

## Tests and CI

- **132 tests**, 1 known **local** skip: the offline wheel-build test (`wheel` is
  not installed here; CI has network and runs it).
- CI matrix: **8 jobs** (Ubuntu + Windows × Python 3.10–3.13), plus build, wheel
  install, sdist install, demo/verify and the strict launch packet.

## Version

`pyproject.toml` version **0.1.0** == `whodid.__version__` **0.1.0**; tag `v0.1.0`
is at commit `2e57eba`.

## Unreleased on main after v0.1.0 (not yet tagged)

- **O8a** — `BASELINE.md`: frozen build id and fixture hashes at the tag.
- **O1** — `tests/test_readme_claims.py`: README factual-claims test.
- **O4** — data-events consequence stated in report MD/HTML when data events are absent.
- **O5** — candidate-mode (no `agents.yml`) test proving no percentage is printed.
- **O2** — `launch_packet.py --strict` in CI, and it now fails on a missing artefact.
- **O3** — sdist installed in a clean venv in CI.

These are merged to `main` after the tag and are **not** part of v0.1.0.

## Not in this release

No customer data. No market proof — one account, one day. No PyPI, no public release.
