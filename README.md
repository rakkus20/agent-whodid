# whodid

**Which of my AWS changes can I trace to a named AI agent?** Attribution by role and session.

A local, read-only CLI. It reads a CloudTrail export, works out how many mutating
events can be tied to one named agent, and writes a report you can hand to someone.

- **No AWS credentials.** It never calls AWS.
- **No network.** Nothing is uploaded; there is no telemetry.
- **No data leaves the machine.** Your export stays where it is.

---

## 60-second quickstart

```bash
python -m pip install agent-whodid==0.1.5   # current PyPI release; or: python -m pip install -e . (source)
whodid demo --out ./demo     # synthetic trail → report, no AWS needed
# Windows: start .\demo\report.html   |   macOS/Linux: open ./demo/report.html
```

> **Release-pending (0.2.0).** The current PyPI release is **0.1.5**; the console script is **`whodid`**. Install the current release:
>
> ```bash
> python -m pip install agent-whodid==0.1.5
> ```
>
> PyPI project: <https://pypi.org/project/agent-whodid/>. Source install remains the
> alternative (`python -m pip install -e .`). The 0.2.0 sdist and wheel will be built from the `v0.2.0` tag at release.

Then on your own export:

```bash
whodid analyze ./my-cloudtrail-export --agents ./agents.yml --out ./out
whodid bundle ./out          # counts-only summary, safe to share
whodid verify ./out          # re-computes from the input and checks every artefact
```

`agents.yml` lists your agent role names:

```yaml
roles:
  - agent-alpha
  - agent-beta
```

**Without `agents.yml`** the tool runs in **candidate mode**: it prints *no percentage*,
lists how many distinct non-human roles it saw, and states that named coverage is not
computable. It will not guess a number and call it coverage.

---

## What the report tells you

Page one is the number, with its denominator — or, with no `agents.yml`, the words
**not computable** and a role count instead of a percentage. Then **what the export cannot show**,
then three findings:

1. A shared role carrying most non-human mutations.
2. Destructive actions with no named-agent attribution — **named-agent mode only**; suppressed in candidate mode because it would be a tautology.
3. Non-human IAM/permission changes.

Then an attribution-by-role table, the reason breakdown, and a five-step fix list.

## Scope and redaction

Platform plumbing (SSM heartbeats, log-stream keep-alives) can dominate a real
export. Scope flags make the denominator explicit:

```bash
whodid analyze export.json --agents agents.yml --exclude-plumbing --out out
whodid analyze export.json --agents agents.yml --exclude-role SharedOps --out out
```

The report always shows **scoped** and **whole-export** numbers together.
`--redact` replaces role names with stable aliases in the report, bundle and
receipt, so a run can be shared without the real identities. The real
`agents.yml` stays local and is never copied into a redacted output.

---

## Privacy

| Question | Answer |
|---|---|
| Does it need credentials? | **No.** It reads a file. |
| Does it call AWS? | **No.** |
| Does it phone home? | **No.** No telemetry, no update check. |
| What does `bundle.json` contain? | Counts, hashes and AWS event names. No ARNs, IPs, session names, object keys or account IDs. |
| What does it send anywhere? | **Nothing**, unless you send `bundle.json` yourself. |

Secret-named fields (`password`, `secret`, `secretAccessKey`, `privateKey`, `token`)
are replaced with `[REDACTED]` and counted. Access key **IDs** are reduced to their
first four characters. The file is never refused for containing them.

---

## Limits — read these

- **Management events only**, unless your trail logged data events. The report says which were absent.
- **Session fan-out is a heuristic.** Same role, identical event set, first events within 60 seconds → not attributed. An adversary who varies names or timing evades it.
- **Coverage is arithmetic over the records supplied.** It is not a safety, security or compliance claim.
- **This is a factual analysis, not an audit opinion.**
- **The receipt is local and unanchored** (`anchoring: none`). It **detects accidental edits** to the output after the run — it does not prove the logs are true, and it is not a signature.

---

## Status

**Early release (0.2.x).** **Two real CloudTrail exports have been run** against `whodid`
(one account, two windows, one region, management events only). The numbers and
their limits are in [RELEASE_NOTES.md](https://github.com/rakkus20/agent-whodid/blob/main/RELEASE_NOTES.md): 8/519 = 1.54 % on the
first run, 8/538 = 1.49 % on the second. That is validation evidence, **not
market proof**. The committed examples (`whodid demo`, `tests/fixtures/`) remain
synthetic: they test the code path, not the world.

---

## Development

See [CONTRIBUTING.md](https://github.com/rakkus20/agent-whodid/blob/main/CONTRIBUTING.md).

```bash
cd src && python -m whodid demo --out ./demo     # run without installing
python -m unittest discover -s tests -v           # unit, integration, adversarial, scope, release
python scripts/launch_packet.py                   # content-addressed release packet
```

Python 3.10+. Standard library only — no runtime dependencies.

---

## License

Apache-2.0. See [LICENSE](https://github.com/rakkus20/agent-whodid/blob/main/LICENSE).
