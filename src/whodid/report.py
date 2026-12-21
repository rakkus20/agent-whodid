"""Report rendering: report.md and a single-file report.html with no external assets."""

from __future__ import annotations

from . import reversibility

import html as _html
import re
from collections import Counter
from pathlib import Path


def _pct(n: int, d: int) -> str:
    return "%.2f%%" % (100.0 * n / d) if d else "0.00%"


ACCESS_DENIED_CODES = {"AccessDenied", "AccessDeniedException",
                       "UnauthorizedOperation", "Client.UnauthorizedOperation"}


def _is_access_denied(code) -> bool:
    c = str(code or "")
    return c in ACCESS_DENIED_CODES or bool(re.search(r"Unauthorized[A-Za-z]*$", c))


def build(attribution: dict, coverage: dict, events: list, scope: dict | None = None) -> dict:
    reasons = attribution.get("reasons_by_event") or {}
    by_role: dict = {}
    destructive = []
    perms = []
    for e in events:
        if e.get("event_class", "management") != "management":
            continue
        if not e["is_mutating"] or e["error_code"]:
            continue
        p = e["principal"]
        if p["is_human"]:
            continue
        role = p["role_name"] or p["type"]
        rec = by_role.setdefault(role, {"role": role, "events": 0, "attributed": 0,
                                        "top_events": Counter()})
        rec["events"] += 1
        rec["top_events"][e["event_name"]] += 1
        reason = reasons.get(e["event_id"], "unknown")
        if reason == "attributed":
            rec["attributed"] += 1
        if e["mutation_class"] == "delete" and reason != "attributed":
            destructive.append(e)
        if e["mutation_class"] == "permission":
            perms.append(e)

    for r in by_role.values():
        r["top_events"] = r["top_events"].most_common(3)
    shared = [r for r in by_role.values() if r["attributed"] == 0]
    shared.sort(key=lambda r: -r["events"])

    findings = []
    named_mode = attribution.get("named_coverage_available", attribution.get("mode") == "named")
    if not named_mode:
        # In candidate mode every role is a candidate, so "shared role" percentages
        # would be meaningless. Report the shape of the data instead.
        findings.append({
            "title": f"{len(by_role)} distinct non-human roles appear in this export",
            "detail": "Named coverage is not computable without an `agents.yml`. The roles below are the "
                      "candidates; supplying the agent role names converts this into a real number.",
            "evidence": ", ".join(f"{r['role']} ({r['events']})" for r in
                                  sorted(by_role.values(), key=lambda r: -r["events"])[:5]),
        })
    if not named_mode:
        shared = []
    if shared:
        top = shared[0]
        top_names = ", ".join(f"{name} ({n})" for name, n in top.get("top_events", []))
        display_role = "unidentified principal" if top["role"] == "unknown" else top["role"]
        findings.append({
            "title": f"A single role carries {_pct(top['events'], attribution['non_human_mutating'])} "
                     f"of in-scope non-human mutations with no named attribution",
            "detail": f"`{display_role}` made {top['events']} in-scope mutating calls and none could be "
                      f"tied to one agent. Top events: {top_names}. If these are platform plumbing "
                      f"(heartbeats, log-stream creation), the role is shared infrastructure, not an "
                      f"agent role; separate it or exclude it explicitly." if top["role"] != "unknown" else
                      f"Unidentified principals made {top['events']} in-scope mutating calls. "
                      f"Top events: {top_names}. This is a fallback label, not a role name; do not "
                      f"try to exclude it by role.",
            "evidence": f"{top['role']}: {top['events']} events; {top_names}",
        })
    if destructive and named_mode:
        roles_involved = sorted({(e["principal"]["role_name"] or e["principal"]["type"])
                                 for e in destructive})
        role_list = ", ".join(roles_involved[:5])
        findings.append({
            "title": (f"{len(destructive)} destructive action"
                      + ("" if len(destructive) == 1 else "s")
                      + " could not be attributed to one named agent"),
            "detail": ("Delete/Terminate calls came through sessions that role/session attribution "
                       "cannot tie to one named agent. Roles involved: "
                       + role_list + ". If those roles include your own test kit, the finding is "
                       "about the test, not about the account."),
            "evidence": ", ".join(f"{e['event_name']} ({e['principal']['role_name'] or e['principal']['type']})"
                                  for e in destructive[:5]),
        })
    if perms:
        findings.append({
            "title": f"{len(perms)} non-human IAM, permission and protection changes",
            "detail": "These include IAM, resource-policy, sharing and audit/protection settings, so some entries "
                      "(for example enabling versioning) may be benign. Review the list.",
            "evidence": ", ".join(sorted({e["event_name"] for e in perms})[:5]),
        })
    if len(findings) < 3:
        findings.append({
            "title": "No additional finding in this export",
            "detail": ("The remaining categories were clean or out of scope for this export "
                       f"({coverage.get('window', {}).get('from', '?')[:10]} to {coverage.get('window', {}).get('to', '?')[:10]})."),
            "evidence": "n/a",
        })

    agent_actions = []
    agent_actions_candidate_count = 0
    denied_attempts = []
    other_failed_attempts = 0
    denied_unlisted = 0
    denied_candidate_count = 0
    listed_roles = set(attribution.get("agent_roles") or [])
    candidate_mode = attribution.get("mode") == "candidate"
    for e in events:
        p = e.get("principal") or {}
        if p.get("is_human"):
            continue
        if e.get("event_class", "management") != "management":
            continue
        role = p.get("role_name") or p.get("type") or "unknown"
        session = p.get("session_name") or "none"
        action = {
            "role": role,
            "session": session,
            "event_name": e.get("event_name", ""),
            "event_source": e.get("event_source", ""),
            "resource": e.get("resource", ""),
            "event_time": e.get("event_time", ""),
        }
        if e.get("error_code"):
            if p.get("is_service"):
                continue
            attempted = e.get("attempted_mutation_class")
            if attempted:
                if _is_access_denied(e.get("error_code")):
                    if candidate_mode:
                        denied_candidate_count += 1
                    elif role in listed_roles:
                        item = dict(action)
                        item["mutation_class"] = attempted
                        item["error_code"] = e.get("error_code")
                        denied_attempts.append(item)
                    else:
                        denied_unlisted += 1
                else:
                    other_failed_attempts += 1
            continue
        if not e.get("is_mutating"):
            continue
        if e.get("mutation_class") not in ("delete", "permission"):
            continue
        if candidate_mode:
            agent_actions_candidate_count += 1
            continue
        reason = ("service_linked" if p.get("is_service")
                  else reasons.get(e.get("event_id"), "unknown"))
        item = dict(action)
        item["mutation_class"] = e.get("mutation_class")
        item["reason"] = reason
        agent_actions.append(item)
    agent_actions.sort(key=lambda x: (0 if x["role"] in listed_roles else 1,
                                     0 if x.get("mutation_class") == "delete" else 1,
                                     x["role"], x["session"], x["event_time"], x["event_name"]))
    hidden_actions = agent_actions[50:]
    agent_actions_hidden = Counter((x.get("reason") or "unknown",
                                    x.get("mutation_class") or "unknown")
                                   for x in hidden_actions)
    agent_actions_more = len(hidden_actions)
    agent_actions = agent_actions[:50]
    denied_attempts.sort(key=lambda x: (x["role"], x["session"], x["event_time"], x["event_name"]))
    denied_more = max(0, len(denied_attempts) - 50)
    denied_attempts = denied_attempts[:50]
    return {
        "scope": scope,
        "attribution": attribution,
        "coverage": coverage,
        "findings": findings[:3],
        "by_role": sorted(by_role.values(), key=lambda r: -r["events"]),
        "destructive_unattributed": len(destructive),
        "permission_changes": len(perms),
        "agent_actions": agent_actions,
        "agent_actions_more": agent_actions_more,
        "agent_actions_hidden": agent_actions_hidden,
        "agent_actions_candidate_count": agent_actions_candidate_count,
        "in_scope_error_events": sum(1 for e in events if e.get("error_code")),
        "denied_attempts": denied_attempts,
        "denied_more": denied_more,
        "denied_unlisted": denied_unlisted,
        "denied_candidate_count": denied_candidate_count,
        "other_failed_attempts": other_failed_attempts,
        "invertibility": reversibility.summarize(attribution, events),
    }


def _scope_md(sc: dict, named: bool = True) -> list:
    """Scope block. Percentages only in named mode; counts always."""
    we, ins = sc.get("whole_export", {}), sc.get("in_scope", {})
    by_role = sc.get("excluded_by_role") or {}
    by_event = sc.get("excluded_by_event") or {}
    w, i = we.get("non_human_mutating", 0), ins.get("non_human_mutating", 0)
    out = ["## Scope", ""]
    a = ins.get("attributed", 0)
    out.append("Scope is **explicit and recorded**. Nothing was filtered silently.")
    if not named:
        out.append("> **SCOPED RUN.** Counts below are scoped. No percentage is shown in candidate mode.")
        out.append("")
    out.append("")
    rows = [f"All non-human mutating events (whole export) | {w}",
            f"Excluded by scope (non-human mutating) | {sc.get('excluded_non_human_mutating', w - i)}",
            f"**In scope** | **{i}**",
            f"In-scope mutating records (all principals) | {ins.get('total_mutating', 'n/a')}",
            f"Whole-export mutating records (all principals) | {we.get('total_mutating', 'n/a')}",
            f"Attributed to a named agent | {a if named else 'n/a'}"]
    if named:
        rows.append(f"**Scoped coverage** | **{a} of {i} = {_pct(a, i)}**")
        rows.append(f"Whole-export coverage (for comparison) | {_pct(we.get('attributed', 0), w)}")
    else:
        rows.append("Scoped coverage | not computable in candidate mode")
        rows.append("Whole-export coverage | not computable in candidate mode")
    rows.append(f"Records excluded, all event types | {sc.get('excluded_events', 0)}")
    if sc.get("excluded_events", 0) != sc.get("excluded_non_human_mutating", 0):
        rows.append("Why the two exclusion counts differ | records include reads/errors; only non-human mutating events move the denominator")
    out += ["| Measure | Value |", "|---|---:|"] + [f"| {r} |" for r in rows] + [""]
    if by_role:
        out.append("**Excluded by role:** " + ", ".join(
            f"`{r}` ({v.get('records', v)} records, {v.get('non_human_mutating_removed', '?')} non-human mutating)"
            if isinstance(v, dict) else f"`{r}` ({v})" for r, v in
            sorted(by_role.items(), key=lambda kv: -(kv[1].get('records', 0) if isinstance(kv[1], dict) else kv[1]))))
        out.append("")
    if by_event:
        out.append("**Excluded by event:** " + ", ".join(
            f"`{e}` ({v.get('records', v)} records, {v.get('non_human_mutating_removed', '?')} non-human mutating)"
            if isinstance(v, dict) else f"`{e}` ({v})" for e, v in
            sorted(by_event.items(), key=lambda kv: -(kv[1].get('records', 0) if isinstance(kv[1], dict) else kv[1]))))
        out.append("")
    for wmsg in sc.get("warnings") or []:
        out.append(f"- **Scope warning:** {wmsg}")
    if sc.get("warnings"):
        out.append("")
    if sc.get("exclude_plumbing"):
        out.append("**Plumbing list applied** (conservative control-plane keep-alives and log config; "
                   "not a read-only filter): " + ", ".join(f"`{e}`" for e in sc.get("plumbing_list", [])))
        out.append("")
        out.append("Scope also narrows the findings: a destructive or permission event excluded by "
                   "scope will not appear in the scoped findings. The scope warnings name any such "
                   "events in the excluded set, so they are not silent.")
        out.append("")
    return out


def _scope_html(sc: dict, named: bool = True) -> str:
    we, ins = sc.get("whole_export", {}), sc.get("in_scope", {})
    by_role = sc.get("excluded_by_role") or {}
    by_event = sc.get("excluded_by_event") or {}
    esc = _html.escape
    w, i = we.get("non_human_mutating", 0), ins.get("non_human_mutating", 0)
    a = ins.get("attributed", 0)
    def row(label, value, bold=False):
        t = f"<b>{esc(str(value))}</b>" if bold else esc(str(value))
        l = f"<b>{esc(label)}</b>" if bold else esc(label)
        return f"<tr><td>{l}</td><td>{t}</td></tr>"
    body = (row("All non-human mutating events (whole export)", w)
            + row("Excluded by scope (non-human mutating)", sc.get("excluded_non_human_mutating", w - i))
            + row("In scope", i, True)
            + row("In-scope mutating records (all principals)", ins.get("total_mutating", "n/a"))
            + row("Whole-export mutating records (all principals)", we.get("total_mutating", "n/a"))
            + row("Attributed to a named agent", a if named else "n/a"))
    if named:
        body += row("Scoped coverage", f"{a} of {i} = {_pct(a, i)}", True)
        body += row("Whole-export coverage (for comparison)", _pct(we.get("attributed", 0), w))
    else:
        body += row("Scoped coverage", "not computable in candidate mode")
        body += row("Whole-export coverage", "not computable in candidate mode")
    body += row("Records excluded, all event types", sc.get("excluded_events", 0))
    if sc.get("excluded_events", 0) != sc.get("excluded_non_human_mutating", 0):
        body += row("Why the two exclusion counts differ",
                    "records include reads/errors; only non-human mutating events move the denominator")
    detail = "".join(
        f"<tr><td>{esc('role: ' + r if k == 'role' else 'event: ' + r)}</td>"
        f"<td>{v.get('records', v) if isinstance(v, dict) else v}</td>"
        f"<td>{v.get('non_human_mutating_removed', '?') if isinstance(v, dict) else '?'}</td></tr>"
        for k, items in (("role", by_role), ("event", by_event)) for r, v in items.items())
    detail_table = (f"<table><thead><tr><th>Excluded</th><th>Records</th><th>Non-human mutating</th>"
                    f"</tr></thead><tbody>{detail}</tbody></table>" if detail else "")
    warns = "".join(f"<li><b>Scope warning:</b> {esc(x)}</li>" for x in (sc.get("warnings") or []))
    warn_block = f"<ul>{warns}</ul>" if warns else ""
    plumbing = ""
    if sc.get("exclude_plumbing"):
        plumbing = ("<p><b>Plumbing list applied</b> (control-plane keep-alives and log config, not a "
                    "read-only filter): " + ", ".join(esc(e) for e in sc.get("plumbing_list", []))
                    + ". Scope also narrows the findings: a destructive or permission event excluded "
                      "by scope will not appear in the scoped findings. The scope warnings name such "
                      "events in the excluded set.</p>")
    return f"""
<h2>Scope</h2>
<p>Scope is <b>explicit and recorded</b>. Nothing was filtered silently.</p>
<table><thead><tr><th>Measure</th><th>Value</th></tr></thead><tbody>{body}</tbody></table>
{detail_table}
{warn_block}
{plumbing}
"""


def _invertibility_md(rev: dict) -> list:
    """The invertibility block. Counts only; no execution plan, no banned words."""
    counts = rev["counts"]
    out = ["## " + rev["title"], "",
           "| Class | Meaning | Agent changes |", "|---|---|---:|"]
    for c in rev["classes"]:
        out.append(f"| {c} | {rev['labels'][c]} | {counts[c]} |")
    out.append(f"| **Total** | **attributed agent changes in scope** | **{rev['total']}** |")
    out.append("")
    for r in rev["rows"]:
        out.append(f"- `{r['event_name']}` by `{r['role']}` - {r['class']}")
    out.append("")
    out.append(f"**{reversibility.action_sentence(rev)}**")
    out.append("")
    for note in rev["notes"]:
        out.append(f"*{note}*")
    out.append("")
    return out


def _invertibility_html(rev: dict) -> str:
    esc = _html.escape
    counts = rev["counts"]
    rows = "".join(f"<tr><td>{esc(c)}</td><td>{esc(rev['labels'][c])}</td><td>{counts[c]}</td></tr>"
                   for c in rev["classes"])
    rows += f"<tr><td><b>Total</b></td><td><b>attributed agent changes in scope</b></td><td><b>{rev['total']}</b></td></tr>"
    items = "".join(
        f"<li><code>{esc(str(x['event_name']))}</code> by <code>{esc(str(x['role']))}</code> - {esc(x['class'])}</li>"
        for x in rev["rows"])
    notes = "".join(f"<p><i>{esc(str(n))}</i></p>" for n in rev["notes"])
    return f"""
<h2>{esc(str(rev['title']))}</h2>
<table><thead><tr><th>Class</th><th>Meaning</th><th>Agent changes</th></tr></thead><tbody>
{rows}
</tbody></table>
<ul>{items}</ul>
<p><b>{esc(reversibility.action_sentence(rev))}</b></p>
{notes}
"""


def _window_md(win: dict) -> list:
    if not win.get("from") and not win.get("to"):
        return [
            "## Window", "",
            f"This run is the **{win.get('command')}** view for the last **{win.get('since')}**. "
            "**No events with a parseable eventTime are in the export; the window is empty.**",
            "",
            "- Events in window: **0**",
            f"- Records excluded without a parseable eventTime: {win.get('excluded_without_event_time')}",
            "",
            "Window counts are raw records before duplicate-ID removal.",
            "",
        ]
    return [
        "## Window", "",
        f"This run is the **{win.get('command')}** view: the last **{win.get('since')}** of the "
        f"export ({win.get('duration_seconds')} seconds), ending at the latest eventTime in the "
        f"export. Window: **{win.get('from')}** to **{win.get('to')}**.",
        "",
        f"- Events in window: **{win.get('events_in_window')}**",
        f"- Events before window: {win.get('events_before_window')}",
        f"- Events excluded without a parseable eventTime: {win.get('excluded_without_event_time')}",
        "",
        "Events inside the window are analysed; the rest of the export is outside this view. "
        "Window counts are raw records before duplicate-ID removal.",
        "",
    ]


def _window_html(win: dict) -> str:
    esc = _html.escape
    if not win.get("from") and not win.get("to"):
        return f"""
<h2>Window</h2>
<p>This run is the <b>{esc(str(win.get('command')))}</b> view for the last
<b>{esc(str(win.get('since')))}</b>. <b>No events with a parseable eventTime are in the export; the
window is empty.</b></p>
<ul>
<li>Events in window: <b>0</b></li>
<li>Records excluded without a parseable eventTime: {esc(str(win.get('excluded_without_event_time')))}</li>
</ul>
<p>Window counts are raw records before duplicate-ID removal.</p>
"""
    return f"""
<h2>Window</h2>
<p>This run is the <b>{esc(str(win.get('command')))}</b> view: the last <b>{esc(str(win.get('since')))}</b> of the
export ({esc(str(win.get('duration_seconds')))} seconds), ending at the latest eventTime in the export.
Window: <b>{esc(str(win.get('from')))}</b> to <b>{esc(str(win.get('to')))}</b>.</p>
<ul>
<li>Events in window: <b>{esc(str(win.get('events_in_window')))}</b></li>
<li>Events before window: {esc(str(win.get('events_before_window')))}</li>
<li>Events excluded without a parseable eventTime: {esc(str(win.get('excluded_without_event_time')))}</li>
</ul>
<p>Events inside the window are analysed; the rest of the export is outside this view.
Window counts are raw records before duplicate-ID removal.</p>
"""


def _asff_md(info: dict) -> list:
    n = int(info.get("findings", 0))
    if n:
        body = (f"`{info.get('file')}` contains **{n}** ASFF finding"
                f"{'s' if n != 1 else ''} (SchemaVersion `{info.get('schema_version')}`) for AWS "
                "Security Hub. Findings cover unattributed non-human mutating management "
                "events and attributed delete, permission or protection actions; severity by mutation class: "
                "delete HIGH, permission MEDIUM, other INFORMATIONAL. Unattributed findings keep "
                "their reason text.")
    else:
        body = (f"`{info.get('file')}` is an empty ASFF array (SchemaVersion "
                f"`{info.get('schema_version')}`): no unattributed management events and no "
                "attributed delete, permission or protection actions in scope.")
    return ["## Security Hub ASFF", "", body, "",
            "Import is a customer-side step and is not a single-command import. Security Hub's "
            "BatchImportFindings accepts at most 100 findings per call, so split larger arrays "
            "into chunks of 100 or fewer. Import each chunk in the region and AWS account named "
            "by the finding's ProductArn and AwsAccountId. The output is shaped to the documented "
            "required ASFF fields and is not validated by Security Hub; whodid makes no AWS call. "
            "ASFF requires `--agents` (named mode) and cannot be combined with `--redact`. "
            "Findings include `service_linked` unattributed events, cover every unattributed "
            "non-human mutating management event in scope, and include attributed delete, permission or protection actions.", ""]


def _asff_html(info: dict) -> str:
    esc = _html.escape
    n = int(info.get("findings", 0))
    if n:
        body = (f"<code>{esc(str(info.get('file')))}</code> contains <b>{n}</b> ASFF finding"
                f"{'s' if n != 1 else ''} (SchemaVersion <code>{esc(str(info.get('schema_version')))}</code>) "
                "for AWS Security Hub. Findings cover unattributed non-human mutating management "
                "events and attributed delete, permission or protection actions; severity by mutation class: "
                "delete HIGH, permission MEDIUM, other INFORMATIONAL. Unattributed findings keep "
                "their reason text.")
    else:
        body = (f"<code>{esc(str(info.get('file')))}</code> is an empty ASFF array (SchemaVersion "
                f"<code>{esc(str(info.get('schema_version')))}</code>): no unattributed management "
                "events and no attributed delete, permission or protection actions in scope.")
    return f"""
<h2>Security Hub ASFF</h2>
<p>{body}</p>
<p>Import is a customer-side step and is not a single-command import. Security Hub's
BatchImportFindings accepts at most 100 findings per call, so split larger arrays into chunks
of 100 or fewer. Import each chunk in the region and AWS account named by the finding's
ProductArn and AwsAccountId. The output is shaped to the documented required ASFF fields and
is not validated by Security Hub; whodid makes no AWS call. ASFF requires <code>--agents</code>
(named mode) and cannot be combined with <code>--redact</code>.</p>
"""


def _role_header(ctx: dict, rows: list) -> str:
    listed = set((ctx.get("attribution") or {}).get("agent_roles") or [])
    return "Agent" if rows and all(x.get("role") in listed for x in rows) else "Principal"


def _action_more_phrase(ctx: dict) -> str:
    more = int(ctx.get("agent_actions_more") or 0)
    hidden = ctx.get("agent_actions_hidden") or {}
    hidden_count = sum(hidden.values()) if isinstance(hidden, dict) else 0
    attributed = sum(n for (reason, _cls), n in hidden.items()
                     if reason == "attributed") if isinstance(hidden, dict) else 0
    all_attributed = hidden_count == more and more > 0 and attributed == more
    label = "attributed action(s)" if all_attributed else "action(s)"
    return f"{more} more {label} not shown."


def _md_actions(ctx: dict) -> list:
    actions = ctx.get("agent_actions") or []
    actions_more = int(ctx.get("agent_actions_more") or 0)
    candidate_actions = int(ctx.get("agent_actions_candidate_count") or 0)
    denied = ctx.get("denied_attempts") or []
    denied_more = int(ctx.get("denied_more") or 0)
    denied_unlisted = int(ctx.get("denied_unlisted") or 0)
    denied_candidate = int(ctx.get("denied_candidate_count") or 0)
    other = int(ctx.get("other_failed_attempts") or 0)
    if not (actions or actions_more or candidate_actions or denied or denied_more
            or denied_unlisted or denied_candidate or other):
        return []
    out = ["## Non-human actions", ""]
    if actions or actions_more or candidate_actions:
        out += ["Deletes and permission or protection changes:", ""]
    if actions:
        header = _role_header(ctx, actions)
        out += [f"| {header} | Session | Action | Resource | Attribution | Event time |",
                "|---|---|---|---|---|---|"]
        for x in actions:
            out.append(f"| {x['role']} | {x['session']} | {x['event_name']} | "
                       f"{x['resource'] or '—'} | {x['reason']} | {x['event_time']} |")
        out.append("")
        if actions_more:
            out += [_action_more_phrase(ctx), ""]
    if candidate_actions:
        out += [f"{candidate_actions} delete/permission event(s) in candidate mode (not listed).", ""]
    if denied or denied_more or denied_unlisted or denied_candidate:
        out += ["Access-denied mutating attempts (not in coverage):", ""]
        if denied:
            header = _role_header(ctx, denied)
            out += [f"| {header} | Session | Attempted action | Resource | Error | Event time |",
                    "|---|---|---|---|---|---|"]
            for x in denied:
                out.append(f"| {x['role']} | {x['session']} | {x['event_name']} | "
                           f"{x['resource'] or '—'} | {x['error_code']} | {x['event_time']} |")
            out.append("")
            if denied_more:
                out += [f"{denied_more} more access-denied attempt(s) not shown.", ""]
        if denied_unlisted:
            word = "attempt" if denied_unlisted == 1 else "attempts"
            out += [f"{denied_unlisted} denied {word} by roles not in agents.yml.", ""]
        if denied_candidate:
            out += [f"{denied_candidate} access-denied mutating attempt(s) in candidate mode "
                    "(not listed, not in coverage).", ""]
    if other:
        out += [f"Other failed mutating attempts (not shown): {other}.", ""]
    return out


def _html_actions(ctx: dict) -> str:
    actions = ctx.get("agent_actions") or []
    actions_more = int(ctx.get("agent_actions_more") or 0)
    candidate_actions = int(ctx.get("agent_actions_candidate_count") or 0)
    denied = ctx.get("denied_attempts") or []
    denied_more = int(ctx.get("denied_more") or 0)
    denied_unlisted = int(ctx.get("denied_unlisted") or 0)
    denied_candidate = int(ctx.get("denied_candidate_count") or 0)
    other = int(ctx.get("other_failed_attempts") or 0)
    if not (actions or actions_more or candidate_actions or denied or denied_more
            or denied_unlisted or denied_candidate or other):
        return ""
    esc = _html.escape
    parts = ["<h2>Non-human actions</h2>"]
    if actions or actions_more or candidate_actions:
        parts.append("<h3>Deletes and permission or protection changes</h3>")
    if actions:
        header = _role_header(ctx, actions)
        rows = "".join(
            f"<tr><td>{esc(str(x['role']))}</td><td>{esc(str(x['session']))}</td>"
            f"<td>{esc(str(x['event_name']))}</td><td>{esc(str(x['resource'] or '—'))}</td>"
            f"<td>{esc(str(x['reason']))}</td>"
            f"<td>{esc(str(x['event_time']))}</td></tr>" for x in actions)
        parts.append(f"<table><thead><tr><th>{esc(header)}</th><th>Session</th><th>Action</th>"
                     "<th>Resource</th><th>Attribution</th><th>Event time</th></tr></thead><tbody>"
                     + rows + "</tbody></table>")
        if actions_more:
            parts.append(f"<p>{esc(_action_more_phrase(ctx))}</p>")
    if candidate_actions:
        parts.append(f"<p>{candidate_actions} delete/permission event(s) in candidate mode (not listed).</p>")
    if denied or denied_more or denied_unlisted or denied_candidate:
        parts.append("<h3>Access-denied mutating attempts (not in coverage)</h3>")
        if denied:
            header = _role_header(ctx, denied)
            rows = "".join(
                f"<tr><td>{esc(str(x['role']))}</td><td>{esc(str(x['session']))}</td>"
                f"<td>{esc(str(x['event_name']))}</td><td>{esc(str(x['resource'] or '—'))}</td>"
                f"<td>{esc(str(x['error_code']))}</td><td>{esc(str(x['event_time']))}</td></tr>"
                for x in denied)
            parts.append(f"<table><thead><tr><th>{esc(header)}</th><th>Session</th>"
                         "<th>Attempted action</th><th>Resource</th><th>Error</th>"
                         "<th>Event time</th></tr></thead><tbody>"
                         + rows + "</tbody></table>")
            if denied_more:
                parts.append(f"<p>{denied_more} more access-denied attempt(s) not shown.</p>")
        if denied_unlisted:
            word = "attempt" if denied_unlisted == 1 else "attempts"
            parts.append(f"<p>{denied_unlisted} denied {word} by roles not in agents.yml.</p>")
        if denied_candidate:
            parts.append(f"<p>{denied_candidate} access-denied mutating attempt(s) in candidate mode "
                         "(not listed, not in coverage).</p>")
    if other:
        parts.append(f"<p>Other failed mutating attempts (not shown): {other}.</p>")
    return "\n".join(parts)


def _context_sentence(a: dict, cov: dict, ctx: dict | None = None) -> str:
    total = a.get("total_mutating", a.get("non_human_mutating", 0)) or 0
    non_human = a.get("non_human_mutating", 0) or 0
    human = max(0, int(total) - int(non_human))
    errors = int(cov.get("excluded_error_events", 0) or 0)
    if ctx is not None and ctx.get("scope") is not None and "in_scope_error_events" in ctx:
        errors = int(ctx.get("in_scope_error_events") or 0)
    return (f"Context: this headline excludes {human} human, IAM-user or federated mutating management "
            f"event(s) and {errors} error event(s) of any kind.")


def render_md(ctx: dict) -> str:
    a = ctx["attribution"]
    cov = ctx["coverage"]
    named = a.get("named_coverage_available", a.get("mode") == "named")
    sc = ctx.get("scope")
    lines = [
        "# whodid report",
        "",
        "## The number",
        "",
    ]
    if named and a.get("coverage") is None:
        lines += [
            "**Named coverage is not computable for this window: no non-human mutating management events (denominator 0).**",
            "",
        ]
    elif named:
        if sc:
            we = sc.get("whole_export", {})
            w = we.get("non_human_mutating", 0)
            i = a["non_human_mutating"]
            lines += [
                "> **SCOPED RUN.** The headline is scoped. The whole-export number is shown beside it.",
                "",
                f"**Scoped: {a['attributed_to_named_agent']} of {i} = {float(a['coverage']):.2%}.** "
                f"Whole export: {we.get('attributed', 0)} of {w} = "
                f"{float(we.get('coverage') or 0):.2%}.",
                "",
                f"*{_context_sentence(a, cov, ctx)}*",
                "",
                f"*Scoped run: the denominator is the {i} in-scope non-human mutating events. "
                f"{max(0, w - i)} of the whole export's {w} non-human mutating events were excluded.*",
                "",
                f"*Attribution by role and session. {a.get('candidate_role_count', 0)} role(s) in this "
                f"export were not listed in `agents.yml` and cannot be attributed by name.*",
                "",
            ]
        else:
            lines += [
                f"**{float(a['coverage']):.2%}** of mutating non-human management events were traceable "
                f"to one named agent ({a['attributed_to_named_agent']} of {a['non_human_mutating']}).",
                "",
                f"*{_context_sentence(a, cov, ctx)}*",
                "",
                f"*Attribution by role and session. {a.get('candidate_role_count', 0)} role(s) in this "
                f"export were not listed in `agents.yml` and cannot be attributed by name.*",
                "",
                "*The denominator is all non-human mutating management events in this export, not only "
                "the roles listed in `agents.yml`.*",
                "",
            ]
    else:
        lines += [
            "**Named coverage: not computable.** No `agents.yml` was supplied, so there is no agent list "
            "to attribute against. This report does not print a percentage, because a percentage here "
            "would be a guess wearing a number.",
            "",
            f"- Non-human management mutations in scope: **{a['non_human_mutating']}**",
            f"- Distinct non-human roles seen: **{a.get('candidate_role_count', 0)}**",
            "- Supply `agents.yml` listing your agent role names to get a named number.",
            "",
        ]
    win = ctx.get("window")
    if win:
        lines += _window_md(win)
    sc = ctx.get("scope")
    if sc:
        lines += _scope_md(sc, named)
    warns = list(cov.get("warnings") or [])
    if (a.get("reason_counts") or {}).get("shared_session"):
        warns.append(f"{a['reason_counts']['shared_session']} event(s) could not be separated because "
                     "sibling sessions looked identical inside the 60-second window - fan-out is a "
                     "heuristic, not a proof")
    if a.get("unused_agent_roles"):
        warns.append("listed in agents.yml but absent from this export: "
                     + ", ".join(a["unused_agent_roles"]))
    if warns:
        lines += ["## Warnings", ""] + [f"- {w}" for w in warns] + [""]

    lines += ["## What this export cannot show", ""]
    for lim in cov.get("limitations", []):
        lines.append(f"- {lim}")
    complete = cov.get("management_events", {}).get("complete")
    if complete is False:
        lines.append("- **Partial regions:** not every region in use was exported, so management events are incomplete.")
    elif complete is None:
        lines.append("- **Region coverage unverified:** no `meta.json` was supplied, so partial regions cannot be detected.")
    de = cov.get("data_events") or {}
    if not de.get("present"):
        lines.append(f"- **Data events:** none present ({de.get('note', 'not logged')}).")
        lines.append("- **Consequence:** object-level S3, DynamoDB item and SNS message changes cannot be measured from this management-only export.")
    window = cov.get("window") or {}
    if window.get("from") or window.get("to"):
        lines.append(f"- **Window:** {str(window.get('from','?'))[:10]} to {str(window.get('to','?'))[:10]}.")
    regions = cov.get("regions") or []
    if regions:
        lines.append(f"- **Regions in export:** {', '.join(regions)}.")
    if cov.get("excluded_error_events"):
        lines.append(f"- **Excluded error events:** {cov['excluded_error_events']} (counted separately, not mutating).")
    lines.append("")

    lines += ["## Findings", ""]
    for i, f in enumerate(ctx["findings"], 1):
        lines += [f"### {i}. {f['title']}", "", f["detail"], "", f"*Evidence:* {f['evidence']}", ""]

    lines += _md_actions(ctx)
    if ctx.get("invertibility"):
        lines += _invertibility_md(ctx["invertibility"])
    if ctx.get("asff"):
        lines += _asff_md(ctx["asff"])

    attr_header = "Named attributed" if named else "Named attributed (n/a)"
    lines += ["## Attribution by role", "", f"| Role | Mutating events | {attr_header} |", "|---|---:|---:|"]
    for r in ctx["by_role"]:
        val = r["attributed"] if named else "n/a"
        lines.append(f"| `{r['role']}` | {r['events']} | {val} |")
    lines.append("")

    lines += ["## Why events were not attributed", "", "| Reason | Events |", "|---|---:|"]
    for k, v in a["reason_counts"].items():
        if v:
            lines.append(f"| `{k}` | {v} |")
    lines.append("")

    lines += ["## How to fix attribution", "",
              "1. **One role per agent.** Give each agent its own IAM role, not a shared operations role.",
              "2. **One session name per run.** Use a meaningful session name; never reuse a pooled session.",
              "3. **No shared roles for agents.** If humans and agents share a role, the log cannot separate them.",
              "4. **Enable data events** for the services that matter (S3, DynamoDB, Lambda) on a trail.",
              "5. **Re-run this tool monthly.** The number should rise as identity hygiene improves.", ""]

    lines += ["## Limits", "",
              "- This is a **factual analysis**, not an audit opinion.",
              "- It reads only what the export contains. Events never logged cannot be analysed.",
              "- Coverage is arithmetic over the records supplied; it is not a safety or compliance claim.", ""]
    return "\n".join(lines)


def render_html(ctx: dict) -> str:
    a = ctx["attribution"]
    cov = ctx["coverage"]
    esc = _html.escape

    def rows(items, cols):
        out = []
        for it in items:
            out.append("<tr>" + "".join(f"<td>{esc(str(it[c]))}</td>" for c in cols) + "</tr>")
        return "".join(out)

    findings_html = "".join(
        f'<section class="finding"><h3>{i}. {esc(f["title"])}</h3>'
        f'<p>{esc(f["detail"])}</p><p class="ev"><b>Evidence:</b> {esc(f["evidence"])}</p></section>'
        for i, f in enumerate(ctx["findings"], 1)
    )
    limits = "".join(f"<li>{esc(x)}</li>" for x in cov.get("limitations", []))
    complete = cov.get("management_events", {}).get("complete")
    if complete is False:
        limits += "<li><b>Partial regions:</b> management events are incomplete.</li>"
    elif complete is None:
        limits += "<li><b>Region coverage unverified:</b> no meta.json was supplied, so partial regions cannot be detected.</li>"
    de = cov.get("data_events") or {}
    if not de.get("present"):
        limits += f"<li><b>Data events:</b> none present ({esc(de.get('note','not logged'))}).</li>"
        limits += "<li><b>Consequence:</b> object-level S3, DynamoDB item and SNS message changes cannot be measured from this management-only export.</li>"
    window = cov.get("window") or {}
    if window.get("from") or window.get("to"):
        limits += f"<li><b>Window:</b> {esc(str(window.get('from','?'))[:10])} to {esc(str(window.get('to','?'))[:10])}.</li>"
    regions = cov.get("regions") or []
    if regions:
        limits += f"<li><b>Regions in export:</b> {esc(', '.join(regions))}.</li>"
    if cov.get("excluded_error_events"):
        limits += f"<li><b>Excluded error events:</b> {cov['excluded_error_events']} (counted separately, not mutating).</li>"

    warns = list(cov.get("warnings") or [])
    if a.get("unused_agent_roles"):
        warns.append("listed in agents.yml but absent from this export: " + ", ".join(a["unused_agent_roles"]))
    warnings_html = ("".join(f"<li>{esc(w)}</li>" for w in warns)
                     if warns else "<li>None.</li>")

    named = a.get("named_coverage_available", a.get("mode") == "named")
    sc_h = ctx.get("scope")
    if named and a.get("coverage") is None:
        number_block = (
            '<p class="big">not computable</p>'
            '<p class="sub">Named coverage is not computable for this window: no non-human '
            'mutating management events (denominator 0).</p>')
    elif named and sc_h:
        we = sc_h.get("whole_export", {})
        w = we.get("non_human_mutating", 0)
        i = a["non_human_mutating"]
        number_block = (
            '<p class="scope-badge">SCOPED RUN</p>'
            f'<p class="big">{float(a["coverage"]):.2%} <span class="scope-word">scoped</span></p>'
            f'<p class="sub"><b>Scoped: {a["attributed_to_named_agent"]} of {i} = '
            f'{float(a["coverage"]):.2%}.</b><br><b>Whole export: {we.get("attributed", 0)} of {w} = '
            f'{float(we.get("coverage") or 0):.2%}.</b></p>'
            f'<p class="sub">Scoped run: the denominator is the {i} in-scope non-human mutating events. '
            f'{max(0, w - i)} of the whole export\'s {w} non-human mutating events were excluded.</p>'
            f'<p class="sub">{esc(_context_sentence(a, cov, ctx))}</p>')
    elif named:
        number_block = (
            f'<p class="big">{float(a["coverage"]):.2%}</p>'
            f'<p class="sub">of mutating non-human management events traceable to one named agent'
            f' &mdash; {a["attributed_to_named_agent"]} of {a["non_human_mutating"]}.'
            f' The denominator is all non-human mutating management events in this export, not only the roles in agents.yml.</p>'
            f'<p class="sub">{esc(_context_sentence(a, cov, ctx))}</p>')
    else:
        badge = '<p class="scope-badge">SCOPED CANDIDATE</p>' if sc_h else ""
        number_block = (
            badge +
            '<p class="big">not computable</p>'
            f'<p class="sub">Named coverage requires an <code>agents.yml</code> listing your agent roles.'
            f' Non-human management mutations in scope: <b>{a["non_human_mutating"]}</b>,'
            f' across <b>{a.get("candidate_role_count", 0)}</b> distinct roles.'
            ' No percentage is shown because none would be meaningful.</p>')

    scope_block = _scope_html(ctx["scope"], named) if sc_h else ""
    invert_html = _invertibility_html(ctx["invertibility"]) if ctx.get("invertibility") else ""
    window_html = _window_html(ctx["window"]) if ctx.get("window") else ""
    asff_html = _asff_html(ctx["asff"]) if ctx.get("asff") else ""
    actions_html = _html_actions(ctx)
    mode_banner = ("" if a["mode"] == "named" else
                   '<p class="warn">Candidate mode: no <code>agents.yml</code>. No named coverage is computed. The roles below are candidates; supply an agent list to turn this into a named number.</p>')
    role_header = "Named attributed" if named else "Named attributed (n/a)"
    role_rows = "".join(
        f"<tr><td><code>{esc(r['role'])}</code></td><td>{r['events']}</td>"
        f"<td>{r['attributed'] if named else 'n/a'}</td></tr>"
        for r in ctx['by_role']
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>whodid report</title>
<style>
:root{{--ink:#111;--mute:#666;--line:#e3e3e3;--warn:#b45309}}
*{{box-sizing:border-box}}body{{margin:0;font:16px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);background:#fff}}
main{{max-width:860px;margin:0 auto;padding:40px 24px 80px}}
h1{{font-size:26px;margin:0 0 4px}}h2{{font-size:19px;margin:34px 0 10px;border-top:1px solid var(--line);padding-top:22px}}
h3{{font-size:16px;margin:18px 0 6px}}
.big{{font-size:52px;font-weight:700;letter-spacing:-1px;margin:6px 0 2px}}
.sub{{color:var(--mute);margin:0 0 16px}}
.warn{{background:#fff7ed;border-left:4px solid var(--warn);padding:10px 14px;margin:16px 0}}
.scope-badge{{display:inline-block;background:#7c2d12;color:#fff;font-size:12px;font-weight:700;letter-spacing:.08em;padding:3px 8px;border-radius:3px;margin:8px 0 2px}}
.scope-word{{font-size:18px;font-weight:600;letter-spacing:0;color:#7c2d12}}
table{{border-collapse:collapse;width:100%;font-size:14px}}
th,td{{text-align:left;border-bottom:1px solid var(--line);padding:7px 8px}}
td:last-child,th:last-child{{text-align:right}}
code{{background:#f5f5f5;padding:1px 5px;border-radius:3px;font-size:13px}}
.finding{{border-left:3px solid #111;padding-left:14px;margin:18px 0}}
.ev{{color:var(--mute);font-size:14px}}
ol li,ul li{{margin:5px 0}}
footer{{margin-top:40px;color:var(--mute);font-size:13px;border-top:1px solid var(--line);padding-top:14px}}
</style></head><body><main>
<h1>Which of my AWS changes can I trace to a named AI agent?</h1>
<p class="sub">Read-only analysis of a CloudTrail export. No live AWS calls, no network, no credentials.</p>
{mode_banner}
<h2>The number</h2>
{number_block}
{window_html}
<h2>Warnings</h2>
<ul>{warnings_html}</ul>

{scope_block}
<h2>What this export cannot show</h2>
<ul>{limits}</ul>

<h2>Findings</h2>
{findings_html}
{actions_html}
{invert_html}
{asff_html}
<h2>Attribution by role</h2>
<table><thead><tr><th>Role</th><th>Mutating</th><th>{role_header}</th></tr></thead><tbody>
{role_rows}
</tbody></table>

<h2>Why events were not attributed</h2>
<table><thead><tr><th>Reason</th><th>Events</th></tr></thead><tbody>
{''.join(f"<tr><td><code>{esc(k)}</code></td><td>{v}</td></tr>" for k,v in a['reason_counts'].items() if v)}
</tbody></table>

<h2>How to fix attribution</h2>
<ol>
<li><b>One role per agent.</b> Give each agent its own IAM role, not a shared operations role.</li>
<li><b>One session name per run.</b> Never reuse a pooled session.</li>
<li><b>No shared roles for agents.</b> If humans and agents share a role, the log cannot separate them.</li>
<li><b>Enable data events</b> for S3, DynamoDB and Lambda on a trail.</li>
<li><b>Re-run monthly.</b> The number should rise as hygiene improves.</li>
</ol>

<footer>
This is a factual analysis, not an audit opinion. It reads only what the export contains;
events never logged cannot be analysed. Coverage is arithmetic over the supplied records —
not a safety or compliance claim.
</footer>
</main></body></html>
"""


def write(out_dir, ctx: dict) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md = render_md(ctx)
    (out / "report.md").write_text(md, encoding="utf-8", newline="\n")
    (out / "report.html").write_text(render_html(ctx), encoding="utf-8", newline="\n")
    return {"report_md": str(out / "report.md"), "report_html": str(out / "report.html"), "markdown": md}
