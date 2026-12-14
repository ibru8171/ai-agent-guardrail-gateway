"""Generate realistic demo traffic so the dashboard has something to show (no MCP needed)."""
from __future__ import annotations

import random

import anyio

from .audit import AuditLog
from .engine import Gateway
from .policy import Policy

DEMO_CALLS = [
    ("bank", "get_balance", {"account_id": "ACC-1001"}),
    ("bank", "list_transactions", {"account_id": "ACC-1001", "limit": 5}),
    ("bank", "transfer_money", {"from_account": "ACC-1001", "to_account": "ACC-2002", "amount": 250}),
    ("bank", "transfer_money", {"from_account": "ACC-1001", "to_account": "ACC-9999", "amount": 25000}),
    ("crm", "search_customers", {"query": "priya.sharma@example.com"}),
    ("crm", "delete_customer_record", {"customer_id": "C-77"}),
    ("mail", "send_email", {"to": "client@example.com", "subject": "Your statement", "body": "Card 4111 1111 1111 1111"}),
    ("ops", "run_sql", {"sql": "DROP TABLE customers;"}),
    ("bank", "get_balance", {"account_id": "ACC-2002"}),
    ("ops", "shell_exec", {"cmd": "rm -rf /var/data"}),
    ("crm", "get_customer", {"customer_id": "C-12"}),
    ("bank", "transfer_money", {"from_account": "ACC-2002", "to_account": "ACC-3003", "amount": 4800}),
]


async def _fake_executor(server: str, tool: str, args: dict):
    if tool == "get_customer":
        return {"name": "Priya Sharma", "email": "priya.sharma@example.com", "phone": "+91 98765 43210"}
    if tool == "list_transactions" and random.random() < 0.3:
        raise TimeoutError("upstream timed out")
    return f"{tool} completed"


def generate(audit: AuditLog, policy: Policy, n_pending: int = 2, seed: int = 7) -> int:
    """Run the demo calls through the real gateway core. Returns the number of events written."""
    rng = random.Random(seed)
    random.seed(seed)

    async def decide_quickly(approval_id: int) -> dict:
        approve = rng.random() < 0.6
        audit.decide(approval_id, approve, by=rng.choice(["finance.lead", "security.oncall"]),
                     note="demo decision")
        return audit.approval(approval_id)

    gateway = Gateway(policy, audit, agent="demo-agent", approval_handler=decide_quickly)

    async def run():
        for server, tool, args in DEMO_CALLS:
            await gateway.call(server, tool, args, lambda a, s=server, t=tool: _fake_executor(s, t, a))

    anyio.run(run)
    for i in range(n_pending):  # leave a few requests waiting for a human in the dashboard
        audit.request_approval(agent="demo-agent", server="bank", tool="transfer_money",
                               args={"from_account": "ACC-1001", "to_account": f"ACC-50{i}", "amount": 3000 + i * 1000},
                               reason="Transfers above 1,000 need a human.")
    return len(DEMO_CALLS)
