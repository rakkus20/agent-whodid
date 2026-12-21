# I ran it — report template

Use this template in the GitHub Discussions "I ran it" thread (Discussion #6):
<https://github.com/rakkus20/agent-whodid/discussions/6>.

**Reports are self-reported and not verified by the project.**

## Pick a label

- **`[Tier A sample]`** — a run on the synthetic `whodid demo` sample or another
  shipped sample. This is practice and demonstrates the output; it is not an
  own-export report.
- **`[Tier B own-export]`** — a self-declared label for a run on a CloudTrail
  export from your own account. The label is not verified by the project; the
  receipt input SHA-256 identifies the file supplied at run time and changes if the
  export is refreshed, replaced or a file inside it renamed.

## Template

```text
Label: [Tier A sample] / [Tier B own-export]
whodid version (receipt.json -> tool_version):
Build ID (from receipt.json or whodid --version, optional):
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

## Where to find the values and mode

- **Receipt input SHA-256:** the `input_manifest.root_sha256` value in
  `receipt.json`.
- **`receipt.json` SHA-256:** hash the `receipt.json` file itself after the run.
  Use the directory you passed to `--out`: `shasum -a 256 <your-out>/receipt.json`
  on macOS/Linux; `Get-FileHash <your-out>\receipt.json -Algorithm SHA256` in
  PowerShell. Hash `receipt.json` after your last whodid command (`bundle`
  rewrites it). Share the hash, not the file, if you prefer not to post the
  receipt contents.
- **Agents mode:** the `mode` field in `receipt.json` (also in `attribution.json`):
  `named` or `candidate`.
- **Build ID:** `whodid --version` prints `whodid/<build ID>`; the same value is
  `receipt.json` -> `build_id`. `--version` prints the build ID from 0.3.1.

**Unredacted receipt warning:** an unredacted `receipt.json` can expose your AWS
account ID through file names in its input manifest, and real role names through
scope fields (`exclude_roles`, `excluded_by_role`), `warnings` and
`unmatched_roles`. An unredacted `--out` directory also holds
`events.normalised.jsonl`, `agents.yml` and `.whodid-run.json` (a local path); do
not zip or upload the directory unless it came from `--redact`. Review or redact
before sharing; if in doubt, share only the SHA-256 values.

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
- ["I ran it" Discussion #6](https://github.com/rakkus20/agent-whodid/discussions/6)
