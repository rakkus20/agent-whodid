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

This repository is a **private pre-release**. There is no public vulnerability
reporting channel yet.

- Do not open a public issue for anything that could expose data.
- If you have repository access, report privately to the repository owner
  through GitHub.
- Before any public release, the owner must enable GitHub private vulnerability
  reporting and update this section with the real reporting path.

Include the `whodid --version` output, a minimal reproduction (a synthetic export
is ideal — never send real customer data), and what you expected and what happened.

## Known limitations, stated plainly

- **Session fan-out detection is a heuristic**, not a security control. It can be evaded.
- **The receipt is unanchored** (`anchoring: none`). It detects edits to the output after issuance; it does not prove provenance of the underlying logs and is not a signature.
- **A local tool cannot defend against a compromised machine.** If your host is compromised, so is any output.

## Supported versions

`0.1.x`, pre-release. No backports.
