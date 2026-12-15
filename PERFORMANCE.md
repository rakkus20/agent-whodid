# PERFORMANCE — 100,000-event synthetic run

One measurement, not a benchmark suite. It is recorded here so a future change
can be compared against something concrete; nothing in CI or the tests asserts
these numbers (`--events` is a flag, and the script always exits 0 on success).

## Result

| Field | Value |
|---|---|
| Date | 2026-12-14 |
| Python | 3.11.9 |
| OS | Windows 11 (build 10.0.26300; `platform.release` reports 10) |
| Events generated | **100,000** |
| Events parsed | 100,000 |
| Non-human mutating | 87,880 |
| Attributed to a named agent | 77,780 |
| Coverage | 0.8851 |
| **Elapsed (parse + attribute, no tracemalloc)** | **4.5 s** |
| **Peak memory (tracemalloc, second run)** | **321.3 MB** |
| Synthetic export size | 62.2 MB (`cloudtrail.json`) |

## Command

```bash
python scripts/perf_check.py --events 100000
```

Two passes, so timing is not distorted by the memory tracer:

1. parse + attribute with **tracemalloc off** → elapsed (4.5 s);
2. parse + attribute again with **tracemalloc on** → peak Python allocation (321.3 MB).

The script writes the 100,000-record export to a temporary directory at
runtime and deletes it afterwards; no fixture is committed. `--keep` leaves the
temporary directory on disk for inspection. It prints a warning if the parsed
event count differs from the requested count.

## What is measured

`parse.load_source` + `parse.normalise` + `attribution.load_agents` +
`attribution.compute`, timed with `time.perf_counter`. Peak memory is
`tracemalloc.get_traced_memory()` peak, i.e. **Python allocations only, not the
OS resident set**, and only allocations made **after** `tracemalloc.start()`
in the second pass — the generated records and export bytes are not included.

## Caveats

- **100,000 events is a tiling of one small scenario.** The generator's 99-record
  `clean` export is repeated to the requested count; distinct principals and
  event shapes are few, and session names repeat across tiles. This is a **cost
  check**, not a shape or benchmark proxy.
- One machine, one run; disk cache and background load are not controlled.
- `tracemalloc` slows execution roughly 3–7× — that is why the timed pass runs
  without it.
- The input is synthetic; real exports have different shapes and secret
  redaction paths. The real T1 export (10,215 records) is an order of magnitude
  smaller.
