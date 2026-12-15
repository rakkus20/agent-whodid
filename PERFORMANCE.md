# PERFORMANCE — 100,000-event synthetic run

One measurement, not a benchmark suite. It is recorded here so a future change
can be compared against something concrete; nothing in CI or the tests asserts
these numbers (`--events` is a flag, and the script always exits 0 on success).

## Result

| Field | Value |
|---|---|
| Date | 2026-12-14 |
| Python | 3.11.9 |
| OS | Windows 10 |
| Events generated | **100,000** |
| Events parsed | 100,000 |
| Non-human mutating | 87,880 |
| Attributed to a named agent | 77,780 |
| Coverage | 0.8851 |
| **Elapsed (parse + attribute)** | **31.3 s** |
| **Peak memory (tracemalloc)** | **321.4 MB** |
| Synthetic export size | 62.2 MB (`cloudtrail.json`) |

## Command

```bash
python scripts/perf_check.py --events 100000
```

The script writes the 100,000-record export to a temporary directory at
runtime and deletes it afterwards; no fixture is committed. `--keep` leaves the
temporary directory on disk for inspection.

## What is measured

`parse.load_source` + `parse.normalise` + `attribution.load_agents` +
`attribution.compute`, timed with `time.perf_counter`; peak Python allocation
via `tracemalloc`. The synthetic export is the `clean` scenario tiled to the
requested count with unique `eventID`s and one-second timestamps.

## Caveats

- One machine, one run; disk cache and background load are not controlled.
- `tracemalloc` measures Python allocations, not the OS resident set.
- The input is synthetic; real exports have different shapes and secret
  redaction paths. The real T1 export (10,215 records) is an order of magnitude
  smaller.
