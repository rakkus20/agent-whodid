# Threat model — local, offline analysis

This is the one-page threat model. It is not legal advice and not a third-party security review.

**One-line model.** `whodid` is a local, read-only CLI that reads a CloudTrail
export you supply and writes local output. It makes no AWS calls, no network
connections, uses no credentials, keeps no telemetry and does not upload data.
The product security policy is
[SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md).

```text
[ local CloudTrail export ] -> [ whodid on your host ] -> [ local report / receipt / bundle / optional ASFF (since v0.3.0) ]
```

The operator's host, input files and output directory are inside the trust
boundary. whodid does not establish that an input came from AWS, that the export
is complete, or that the host is trustworthy.

## Assets and trust boundary

- **Input:** CloudTrail export files and an optional `agents.yml` role list. These
  contain account, role, session, resource and time metadata.
- **Output:** reports, receipts, `bundle.json`, optional `findings.asff.json` (since v0.3.0) and
  normalised event data under the output directory. Unredacted output can carry
  account IDs, ARNs, session names and object keys.
- **Tool:** the installed package, its source, the Python runtime and the host.
- **Integrity signals:** the receipt hashes artifacts and the input manifest; it
  is **unanchored** (`anchoring: none`) and is not a cryptographic signature.

## Threats and controls

| Threat | What can happen | Controls and residual risk |
|---|---|---|
| **Compromised host** | The tool, input, output or receipt can be altered on that host. A local tool cannot defend a compromised machine. | Run on a trusted host; limit access; retain originals; compare receipt/input hashes through a separate channel; recompute on a clean host where the risk warrants it. Residual risk remains on the host. |
| **Malicious or tampered export** | False or incomplete records produce a false or incomplete report. Input manifest hashes bind the supplied files; they do not establish that the records came from AWS. | Preserve originals, record export time and hashes, compare against your CloudTrail log retention, and use provider-side digest/log validation externally where available. Provider digest verification is not in v0.3.1. |
| **Untrusted text in records** | Event names can contain instruction-like text, control characters or HTML; the HTML report escapes event names (committed test). Session names are not rendered in report.html; role names and other record fields remain untrusted data. whodid does not execute record content. | Treat report content as untrusted data. A reader can still be misled by prompt-injection text. whodid calls no LLM. |
| **Unanchored receipt** | `verify` recomputes from the input and checks artifact hashes, but a party that can rewrite the output can also rewrite the receipt. The receipt is not a signature and is not anchored to a provider source. | Retain the receipt and input hash in a separate channel; compare input root SHA-256; use `verify` on a trusted host; do not treat the receipt as proof of log origin. |
| **Redaction and sharing** | Raw exports and unredacted reports can expose account IDs, ARNs, session names and object keys. `--redact` aliases role and session names and omits `agents.yml`; secret-named fields are replaced during parsing. ASFF output cannot be combined with `--redact`. | Inspect every shareable file; prefer the report template fields, `bundle.json` and a redacted run; do not post raw exports in public threads. Redaction is a sharing aid, not a guarantee about every field. |
| **Supply chain** | A tampered package, install path or Python runtime can change results. whodid has no runtime dependencies, no network at runtime, no auto-update and no telemetry; the package is source plus a pure-Python wheel. | Install from the documented package source; verify release assets and checksums when published; review the source; use the project's CI checks. No third-party security review has been performed. |
| **Attribution evasion** | Shared roles, shared sessions and timing changes degrade attribution. The 60-second fan-out rule is a heuristic and can be evaded. | Read the reasons and limits; treat low coverage as a finding about identity hygiene, not as proof of no agent activity. |
| **Local resource use** | Very large exports, compressed `.json.gz` files (decompression bombs), and directory or symlink inputs can consume local CPU, memory and disk or reach unexpected files. | Run on a host sized for the input; use trusted local paths; inspect compressed and directory inputs before running; keep the output directory under your controls. There is no network or remote service involved. |

**Verification references.** HTML escaping: `tests/test_whodid.py::test_html_escapes_event_name_and_role`.
Secret-field redaction: `tests/test_adversarial.py::PrivacyTests::test_near_miss_secret_keys_are_redacted`
and `PrivacyTests::test_pem_and_jwt_values_are_redacted`.

## What is outside this model

- Live AWS monitoring, tamper protection, access control, detection, prevention,
  containment, backup and remediation. whodid performs none of these and makes no
  AWS calls.
- Endpoint memory, disk or transcript evidence. whodid reads the CloudTrail
  export you supply.
- Log preservation, legal holds or spoliation process. Those are the operator's
  process; whodid writes local output and does not preserve or delete AWS logs.
- A promise that the input is complete. CloudTrail management events are not a
  complete record; data events are reported separately when present.
- Any claim of Security Hub CSPM validation or submission. ASFF is shaped to the
  documented required fields and importing is a customer-side step.

## Reporting a vulnerability

Follow the product [SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md):
report privately through GitHub Security Advisories, do not open a public issue
with vulnerability details, and do not attach real CloudTrail exports, account
IDs, ARNs or credentials. A synthetic export is the preferred reproduction.

## Links

- [Method and definitions](method.html)
- [Proof: two real exports](proof.html)
- [Weekly view and recipe](weekly-use.html)
- [The incident view, once you have the export](incident.html)
- [Security policy](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md)
- [Source and release notes](https://github.com/rakkus20/agent-whodid)
