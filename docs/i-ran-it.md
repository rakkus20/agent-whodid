# I ran it — report template

Use this template in the GitHub Discussions "I ran it" thread:
<https://github.com/rakkus20/agent-whodid/discussions>.

**Reports are self-reported and not verified by the project.**

## Pick a label

- **`[Tier A sample]`** — a run on the synthetic `whodid demo` sample or another
  shipped sample. This is practice and demonstrates the output; it is not an
  own-export report.
- **`[Tier B own-export]`** — a run on a CloudTrail export from your own account;
  its receipt input SHA-256 differs from the shipped samples.

## Template

```text
Label: [Tier A sample] / [Tier B own-export]
whodid version:
Build ID (from receipt or version output, optional):
Command used (include --since and --format if used; redact paths):
Agents mode: named / candidate
Window: changes 7d / incident 2h / other (include --since)
Coverage line (redact identities if needed):
Reason counts (optional):
Receipt input SHA-256 (receipt.json -> input_manifest.root_sha256):
receipt.json SHA-256 (hash of the file):
May we quote this report publicly? yes / no / private
I confirm no raw exports, account IDs, ARNs, session names, object keys,
credentials or customer data are included: yes
```

## Where to find the two SHA-256 values

- **Receipt input SHA-256:** the `input_manifest.root_sha256` value in
  `receipt.json`.
- **`receipt.json` SHA-256:** hash the `receipt.json` file itself after the run
  (`sha256sum out/receipt.json` on macOS/Linux; `Get-FileHash out\receipt.json
  -Algorithm SHA256` in PowerShell). Share the hash, not the file, if you prefer
  not to post the receipt contents.

Do not include raw exports, account IDs, ARNs, session names, object keys,
credentials or customer data in a public post. `bundle.json` contains counts,
hashes and event names and omits role names, ARNs, session names, object keys and
account IDs; inspect it before sharing. If role names are sensitive,
run with `--redact` and share the redacted report lines; ASFF cannot be combined
with `--redact`.

## Links

- [Method and definitions](method.html)
- [Weekly view and recipe](weekly-use.html)
- [The incident view, once you have the export](incident.html)
- [Proof: two real exports](proof.html)
- [Threat model](threat-model.html) and the product [SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md)
- [GitHub Discussions](https://github.com/rakkus20/agent-whodid/discussions)
