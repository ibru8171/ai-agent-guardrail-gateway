"""Command line: python -m guardgate <serve|verify|approvals|decide|report> ..."""
from __future__ import annotations

import argparse
import sys

import anyio


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="guardgate", description="Policy gateway for AI agent tool calls.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="Run the MCP gateway over stdio.")
    s.add_argument("--config", required=True, help="Gateway YAML (upstreams + policy).")
    for name, help_ in (("verify", "Verify the audit hash chain."),
                        ("approvals", "List pending approvals."),
                        ("report", "Print the compliance report (markdown).")):
        c = sub.add_parser(name, help=help_)
        c.add_argument("--db", default="guardgate_audit.db")
    d = sub.add_parser("decide", help="Approve or deny a pending call.")
    d.add_argument("approval_id", type=int)
    d.add_argument("decision", choices=["approve", "deny"])
    d.add_argument("--by", required=True, help="Your name, recorded in the audit trail.")
    d.add_argument("--db", default="guardgate_audit.db")
    args = p.parse_args(argv)

    if args.cmd == "serve":
        from .proxy import serve
        anyio.run(serve, args.config)
        return 0

    from .audit import AuditLog
    audit = AuditLog(args.db)
    if args.cmd == "verify":
        check = audit.verify_chain()
        print(f"{'OK' if check.ok else 'BROKEN'}: {check.events} events. {check.detail}"
              + (f" First bad event: {check.first_bad_id}" if check.first_bad_id else ""))
        return 0 if check.ok else 1
    if args.cmd == "approvals":
        for a in audit.approvals("pending"):
            print(f"#{a['id']}  {a['ts'][:19]}  {a['server']}.{a['tool']}  {a['args']}  ({a['reason']})")
        return 0
    if args.cmd == "decide":
        ok = audit.decide(args.approval_id, args.decision == "approve", by=args.by)
        print("Recorded." if ok else "That request is no longer pending.")
        return 0 if ok else 1
    from .report import build_report
    md, _ = build_report(audit)
    sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
