# Method and measurement definition

**Measurement definition:** v0.1 (December 2026; this page). This is a versioned
definition, not a product release number.
**Current PyPI release:** 0.3.1.
**Attribution JSON schema string:** `attribution.json` since v0.3.0 carries
`"schema": "whodid-attribution/2"`. This schema string is separate from the
measurement-definition version; it names the shape of the JSON output, not the
definitions on this page.

In short: whodid starts from the account log and lists non-human mutations that
cannot be attributed to a named agent from the log alone.
CloudTrail management events; not a complete record.

## Inputs and the unit of measure

**Export.** One or more local CloudTrail files (`.json`, `.jsonl`, `.json.gz`) or
a directory. whodid reads the supplied files. It makes no AWS calls, opens no
network connection, and keeps no telemetry.

**Record and event.** `events_in_window` counts raw records in the window before
duplicate-ID removal. Normalisation removes duplicate `eventID` values and
classifies each event. Attribution and coverage use the normalised events.

**Management event.** An event classified as a management event. Data events do
not enter the management denominator; the report notes when they are absent.

**Mutation.** A successful event that is not read-only and not an authentication event,
and that classifies as a mutating create, update, delete or permission action.
Error events, read-only events and authentication events never enter the
denominator.

**Non-human principal.** The parser classifies these as human: `IAMUser` (unless listed in `agents.yml` in 0.3.1+), `Root`,
`FederatedUser`, `IdentityCenterUser`, `WebIdentityUser`, `SAMLUser`,
`AWSIdentityCenterUser`, assumed roles whose role name starts with
`AWSReservedSSO_`, and principals whose issuer is federated, SAML or web
identity. Every other principal is non-human, including `AWSService` and unknown
non-human types. Non-human principals include CI and other automation, not just
AI agents.

## The measurement

**Denominator — `non_human_mutating` / `denominator`.** Successful non-human
mutating management events in the view. Human mutations, errors, read-only
events, authentication events and data events are excluded. A run without
`agents.yml` is in candidate mode and has no named-agent percentage.

**Numerator — `attributed_to_named_agent`.** In named mode, events whose principal
is tied to one named agent by the attribution rules below. In this definition,
`attributed` means the role is declared in `agents.yml` and no sibling-session
fan-out was flagged. It does not verify that the declared agent performed the
action.

**Coverage.** `attributed / denominator`, rendered as a four-decimal string in
`attribution.json` and as a percentage in the report. In named mode with a zero
denominator, coverage is not computable and no percentage is printed. The report
says so.

**Scoped runs.** `--exclude-role`, `--exclude-event` and `--exclude-plumbing`
remove events from the in-scope set. The documented plumbing list is
`UpdateInstanceInformation`, `CreateLogStream`, `PutRetentionPolicy` and
`PutMetricData`; it is applied when `--exclude-plumbing` is requested. The
report shows the scoped number and the whole-export number beside it. An active
scope that removes every non-human mutating event fails with the existing
"nothing left to analyse" error.

## Attribution by role and session

Named mode requires `agents.yml`, a local list of agent role names (role names,
not ARNs). For each successful non-human mutating management event:

- a service-linked principal is `service_linked` and is not attributed;
- a missing role is `unknown_principal`;
- a missing session is `no_session`;
- a role not declared in `agents.yml` is `shared_role`; the role may be shared, a
  single agent, or non-agent automation. It is counted in the candidate roles and
  not attributed;
- same-role sibling sessions flagged by the fan-out heuristic are
  `shared_session`;
- otherwise the event is `attributed`.

**Fan-out heuristic.** Two sessions are flagged when they share a role, have the
same set of `(event_source, mutation_class)` pairs, and their earliest events are
within 60 seconds (inclusive). Unparseable timestamps never fan in. This is a
heuristic; a principal can vary names or timing and avoid it.

**Reason codes.** `attributed`, `shared_role`, `shared_session`,
`unknown_principal`, `service_linked`, `no_session` and (candidate mode)
`candidate`.

## Windows in v0.3.1

`whodid changes` defaults to `--since 7d`; `whodid incident` defaults to
`--since 2h`. `--since` accepts positive `<n><s|m|h|d|w>` durations.

The window is `[anchor - since, anchor]`, inclusive at both ends, where `anchor` is
the export's latest parseable `eventTime`. It is not anchored to wall-clock time.
The window record is written to the report and receipt and replayed by `verify`;
`verify` rejects a recorded anchor that does not equal the export's latest
`eventTime`.

`events_in_window` counts raw records in the window before duplicate-ID removal;
`events_before_window` and `excluded_without_event_time` are disclosed beside it.
An empty export or a zero-event window reports an empty window and verifies.
These are windowed views: v0.3.1 does not produce a week-over-week diff and has no
explicit anchor or `--until` flag.

## Outputs

- `attribution.json` — the measurement record (`whodid-attribution/2`).
- `coverage.json` — export coverage, warnings and limits.
- `findings.json`, `report.md`, `report.html` — the report and its findings.
- `receipt.json` — local receipt with input manifest, optional window and ASFF
  hash; unanchored (`anchoring: none`).
- `findings.asff.json` — optional ASFF output, described below.
- `bundle.json` — shareable counts, hashes and event names; no role names, ARNs,
  session names, object keys or account IDs.
- `verify` — recomputes the run and checks artifacts; it is not a claim that the
  underlying logs are true.

## ASFF and OCSF status (0.3.1)

**ASFF.** `--format asff` on `analyze`, `changes` or `incident` writes
`findings.asff.json`, a JSON array with one ASFF finding per unattributed
non-human mutating management event in the view (including `service_linked`),
plus one per attributed delete, permission or protection action. Severity
follows mutation class: delete HIGH, permission MEDIUM, other INFORMATIONAL.
`Resource.Id` is the bucket name for S3 calls and the event ID otherwise.
Access-denied attempts are listed in the report only and are not emitted as
findings. `SchemaVersion` is `2018-10-08`. Field names and required top-level
attributes were pinned from the AWS Security Hub CSPM documentation retrieved
2026-12-18. The finding uses the private default product ARN form
`arn:aws:securityhub:<region>:<account>:product/<account>/default`, resource type
`Other` and the documented namespace `Unusual Behaviors`. The finding `Id` hashes
`event_id|account|region` without the tool version, so an upgrade does not create
duplicate import IDs.

ASFF output requires `--agents` (named mode) and cannot be combined with
`--redact`. It is shaped to the documented required fields; it is **not validated
by AWS Security Hub CSPM** and **not submitted or imported** by whodid. BatchImportFindings
accepts at most 100 findings per call: split larger arrays, and import each chunk
in the region and AWS account named by `ProductArn` and `AwsAccountId`. Import is a
customer-side step.

**OCSF.** Not implemented in 0.3.1. No OCSF claim is made.

## Test-vector pointers

Repository paths in the v0.3.1 tree:

- `tests/oracle/cases.json` — hand-computed oracle written from the rules, not
  produced by the generator. Cases cover an unlisted role, fan-out at exactly 60
  seconds, fan-out at 61 seconds, service-linked and no-session principals, and a
  human SSO principal outside the denominator.
- `tests/fixtures/t1_shape/` — synthetic T1-shape fixture with `expected.json`
  (whole-export 0.0154, plumbing-scoped 0.3810, role-scoped 0.3636; fake names).
  `make_fixture.py` documents its construction.
- `tests/test_whodid.py` (including `test_html_escapes_event_name_and_role` for report
  HTML escaping), `tests/test_scope.py`, `tests/test_adversarial.py` (including
  `PrivacyTests` secret-field redaction tests), `tests/test_integration.py`,
  `tests/test_release.py` — unit, scope, adversarial, integration, release and
  public-claims checks.

The [proof page](proof.html) gives the counts and limits.

## Limits

- Definitions describe arithmetic over the supplied export; they do not measure
  intent, business impact, data-plane effects or endpoint activity.
- Management events; not a complete record. Data events are reported separately.
- Shared roles and sessions reduce attribution; the fan-out rule is a heuristic.
- The receipt is unanchored and is not a cryptographic signature.
- ASFF is not AWS Security Hub CSPM validation or submission.
- OCSF is absent in 0.3.1.
- Denied/failed mutation attempts are not counted.
- **Principals classed as human are outside the denominator.** An IAM user is human unless its name is listed in `agents.yml` (0.3.1+), in which case it is treated as an agent at user level (session = access-key type `AKIA`/`ASIA`, or `none`; two keys on one user are indistinguishable). Root, federated and SSO principals are classed human.
- No live AWS calls, network calls, telemetry or uploads are part of the tool.

## Links

- [Weekly view and recipe](weekly-use.html)
- [The incident view, once you have the export](incident.html)
- [Proof: two real exports](proof.html)
- [Threat model](threat-model.html) and the product [SECURITY.md](https://github.com/rakkus20/agent-whodid/blob/main/SECURITY.md)
- [Source and release notes](https://github.com/rakkus20/agent-whodid)
