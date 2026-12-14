"""Compliance report: turns the audit log into evidence an auditor can read."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from .audit import AuditLog
from .llm import generate_text

_SYSTEM = (
    "You write the executive summary of an AI-agent oversight report for a compliance officer. "
    "Use only the statistics given. Four to six sentences, plain language, no marketing. Point out "
    "anything that needs attention (denied or expired approvals, errors, broken audit chain, rate "
    "limits). Do not claim legal compliance; describe the evidence."
)


def stats(audit: AuditLog) -> dict:
    events = audit.events()
    approvals = audit.approvals()
    chain = audit.verify_chain()
    decided = [a for a in approvals if a["status"] in ("approved", "denied") and a["decided_at"]]
    waits = []
    for a in decided:
        try:
            t0 = datetime.fromisoformat(a["ts"])
            t1 = datetime.fromisoformat(a["decided_at"])
            waits.append((t1 - t0).total_seconds())
        except (TypeError, ValueError):
            pass
    return {
        "total_calls": len(events),
        "by_status": dict(Counter(e["status"] for e in events)),
        "by_initial_decision": dict(Counter(e["action"] for e in events)),
        "by_risk": dict(Counter(e["risk"] for e in events)),
        "top_tools": Counter(f"{e['server']}.{e['tool']}" for e in events).most_common(10),
        "blocked_by_rule": Counter(e["rule"] for e in events if e["status"] == "blocked").most_common(10),
        "approvals": dict(Counter(a["status"] for a in approvals)),
        "approvers": dict(Counter(a["decided_by"] for a in decided)),
        "median_approval_seconds": sorted(waits)[len(waits) // 2] if waits else None,
        "chain_ok": chain.ok,
        "chain_detail": chain.detail,
        "first_event": events[-1]["ts"] if events else None,
        "last_event": events[0]["ts"] if events else None,
    }


def _table(rows: list[tuple], headers: tuple) -> str:
    if not rows:
        return "_none_\n"
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def build_report(audit: AuditLog, use_claude: bool = True) -> tuple[str, str]:
    """Return (markdown report, summary source)."""
    s = stats(audit)
    summary = generate_text(_SYSTEM, json.dumps(s, default=str), max_tokens=2000) if use_claude else None
    source = "Claude" if summary else "Rule-based"
    if not summary:
        blocked = s["by_status"].get("blocked", 0)
        summary = (
            f"The gateway recorded {s['total_calls']} agent tool calls between {s['first_event']} and "
            f"{s['last_event']}. {blocked} were blocked before reaching a system, and "
            f"{sum(s['approvals'].values())} needed a human decision "
            f"({s['approvals'].get('approved', 0)} approved, {s['approvals'].get('denied', 0)} denied, "
            f"{s['approvals'].get('expired', 0)} expired, {s['approvals'].get('pending', 0)} still pending). "
            + ("The audit chain verified intact." if s["chain_ok"] else
               f"WARNING: the audit chain failed verification ({s['chain_detail']}).")
        )
    events = audit.events()
    flagged = [(e["id"], e["ts"][:19], f"{e['server']}.{e['tool']}", e["status"], e["rule"], e["reason"][:80])
               for e in events if e["status"] in ("blocked", "error", "tool_error")][:25]
    human = [(a["id"], f"{a['server']}.{a['tool']}", a["status"], a["decided_by"] or "-", (a["decided_at"] or "-")[:19])
             for a in audit.approvals()][:25]
    md = f"""# AI agent oversight report

Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} by guardgate.

## Summary ({source})

{summary}

## Activity

{_table(sorted(s['by_status'].items()), ('Outcome', 'Calls'))}
{_table(sorted(s['by_risk'].items()), ('Risk', 'Calls'))}
**Most used tools**

{_table(s['top_tools'], ('Tool', 'Calls'))}
## Human oversight

Median time to a human decision: {s['median_approval_seconds'] if s['median_approval_seconds'] is not None else 'n/a'} seconds.

{_table(human, ('Approval', 'Tool', 'Status', 'Decided by', 'Decided at'))}
## Blocked and failed calls

{_table(flagged, ('Event', 'Time', 'Tool', 'Outcome', 'Rule', 'Reason'))}
## Record integrity

Events are hash-chained (SHA-256). Verification result: **{'intact' if s['chain_ok'] else 'BROKEN'}**:
{s['chain_detail']}

## How this maps to common AI governance requirements

| Requirement | Evidence in this report |
|---|---|
| Automatic record-keeping of system events (e.g. EU AI Act Art. 12) | Every tool call logged with time, tool, arguments (PII masked), decision and outcome; tamper-evident chain |
| Human oversight and the ability to intervene (e.g. EU AI Act Art. 14) | Approval queue with named approvers and timestamps; denied and expired calls never executed |
| Data minimisation (e.g. GDPR Art. 5(1)(c)) | Personal data masked in logs and, when enabled, in results returned to the agent |
| Risk controls (e.g. NIST AI RMF "Manage") | Versioned YAML policy, rate limits, blocked argument patterns |

_This report is evidence to support an assessment. It is not a legal opinion or a certification._
"""
    return md, source
