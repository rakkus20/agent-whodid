# Contributing

Pull requests are welcome. This project is a small, local CLI; it prefers a
small correct change over a broad one.

## Before you open a PR

1. **Never attach real CloudTrail exports, `bundle.json` from a real account,
   account IDs, ARNs, role names, access keys or session tokens.** Use the
   synthetic fixture in `tests/fixtures/t1_shape/` or `whodid demo`.
2. Run the tests:

   ```bash
   # macOS / Linux
   PYTHONPATH=src python -m unittest discover -s tests -v
   # Windows (PowerShell)
   $env:PYTHONPATH = "src"; python -m unittest discover -s tests -v
   ```
   The suite must pass. One test is skipped locally when the `wheel` package
   is absent (the offline wheel-build test); it runs in CI.
3. Keep the acceptance deterministic: no network, no AWS, no clock or timing
   assertion.
4. If your change touches report text, check `tests/test_whodid.py` and
   `tests/test_readme_claims.py`; a factual claim in the README has a test.

## What gets merged

- A short, focused diff with a test that fails without the change.
- No new runtime dependency. `whodid` is standard-library only.
- No change to the fail-closed guarantees: receipts stay unanchored, `verify`
  re-computes, `not_proven` stays non-empty, redaction stays fail-closed.

## Security

Do **not** open a public issue for a suspected vulnerability. Report it privately
through GitHub Security Advisories on this repository (Security → Report a
vulnerability). See `SECURITY.md`.

## Commits

- One logical change per commit; a message that says what and why.
- Do not force-push a branch that has been reviewed.
- Do not rewrite the history of `main`.
