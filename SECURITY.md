# Security policy

## What this tool does with your data

`whodid` is a **local, read-only** analyser of CloudTrail exports.

- It **does not** call AWS, and requires no credentials.
- It **does not** open network connections. There is no telemetry, no update check, no crash reporting.
- It **does not** upload anything. The only way data leaves your machine is if *you* send `bundle.json` somewhere.

## What it collects

Nothing. There is no collection.

`bundle.json` is the only artefact designed to be shared. It contains **counts, reason
counts, and event *names*** (sanitised to `[A-Za-z0-9]{1,64}`, capped at 50 entries),
plus a hash of the input manifest. It contains **no ARNs, IP addresses, session names,
object keys, account IDs or payloads.** It is a few hundred bytes and you can read it
before you send it.

## Redaction

When parsing, fields named `password`, `secret`, `secretAccessKey`, `privateKey`,
`token` and their common variants are replaced with `[REDACTED]` and counted in
`coverage.json → redacted.secret_fields`. Access key **IDs** are reduced to their
first four characters. Parsing never stops because a secret-shaped field is present.

If you find a field that should have been redacted but was not, that is a bug and
we want to know.

## Reporting a vulnerability

**Report privately through GitHub Security Advisories** — the **Security** tab →
**Report a vulnerability** on this repository. That channel is private to the
maintainers until an advisory is published.

- Do **not** open a public issue with the details of a suspected vulnerability.
- Do **not** attach real CloudTrail exports, account IDs, ARNs or credentials to
  any issue or advisory; a synthetic export is ideal.
- Include the `whodid --version` output, a minimal reproduction, and what you
  expected versus what happened.

## Known limitations, stated plainly

- **Session fan-out detection is a heuristic**, not a security control. It can be evaded.
- **The receipt is unanchored** (`anchoring: none`). It detects edits to the output after issuance; it does not prove provenance of the underlying logs and is not a signature.
- **A local tool cannot defend against a compromised machine.** If your host is compromised, so is any output.

## Supported versions

`0.1.x`. Security fixes go to the latest 0.1 release; there are no backports.
