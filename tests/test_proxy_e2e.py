"""End to end: MCP client -> guardgate (stdio) -> demo bank MCP server (stdio)."""
import os
import sys
from pathlib import Path

import anyio
import pytest
from mcp import Client, StdioServerParameters

from guardgate import AuditLog

ROOT = Path(__file__).resolve().parent.parent


def _text(result) -> str:
    return "\n".join(getattr(c, "text", "") for c in result.content)



def test_gateway_guards_real_mcp_calls(tmp_path):
    db = tmp_path / "audit.db"
    env = {**os.environ, "GUARDGATE_DB": str(db), "AI_OFFLINE": "1", "PYTHONPATH": str(ROOT)}
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "guardgate", "serve", "--config", str(ROOT / "examples" / "gateway.yaml")],
                                   env=env, cwd=str(ROOT))
    audit = AuditLog(db)

    async def approve_when_asked():
        for _ in range(200):
            pending = audit.approvals("pending")
            if pending:
                audit.decide(pending[0]["id"], True, by="test.supervisor")
                return
            await anyio.sleep(0.1)

    async def run():
        async with Client(params) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert {"bank__get_balance", "bank__transfer_money", "bank__delete_customer_record"} <= names

            ok = await client.call_tool("bank__get_balance", {"account_id": "ACC-1001"})
            assert not ok.is_error and "12500.00" in _text(ok)

            denied = await client.call_tool("bank__delete_customer_record", {"customer_id": "C-12"})
            assert denied.is_error and "Blocked by guardgate" in _text(denied)

            pii = await client.call_tool("bank__get_customer", {"customer_id": "C-12"})
            # get_customer is allowed by the "bank.get_*" rule; contact details are masked
            assert "[EMAIL]" in _text(pii) and "priya.sharma@example.com" not in _text(pii)

            async with anyio.create_task_group() as tg:
                tg.start_soon(approve_when_asked)
                big = await client.call_tool("bank__transfer_money",
                                             {"from_account": "ACC-1001", "to_account": "ACC-2002", "amount": 5000})
            assert not big.is_error and "Transferred 5000.00" in _text(big)

    anyio.run(run)
    events = list(reversed(audit.events()))
    assert [e["status"] for e in events] == ["ok", "blocked", "ok", "ok"]
    assert events[-1]["approver"] == "test.supervisor"
    assert audit.verify_chain().ok
