import sqlite3

import anyio
import pytest

from guardgate import AuditLog, Gateway, Policy, build_report
from guardgate.demo import generate

POLICY = {
    "default": "allow",
    "rate_limit_per_minute": 3,
    "approval_timeout_seconds": 0.3,
    "rules": [
        {"name": "no-delete", "tool": "*delete*", "action": "deny"},
        {"name": "pay-approval", "tool": "pay", "action": "approve"},
    ],
}


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.db")


def run(gw, tool, args, result="done"):
    calls = []

    async def executor(a):
        calls.append(a)
        if isinstance(result, Exception):
            raise result
        return result

    outcome = anyio.run(gw.call, "srv", tool, args, executor)
    return outcome, calls


def test_allow_deny_and_redacted_results(audit):
    gw = Gateway(Policy.from_dict(POLICY), audit)
    ok, calls = run(gw, "lookup", {"q": "x"}, result={"email": "a@b.io"})
    assert ok.allowed and calls and ok.result == {"email": "[EMAIL]"}
    denied, calls = run(gw, "delete_all", {})
    assert not denied.allowed and not calls  # the tool never ran
    assert [e["status"] for e in audit.events()] == ["blocked", "ok"]


def test_human_approval_and_timeout(audit):
    async def approver(aid):
        audit.decide(aid, True, by="alice")
        return audit.approval(aid)

    gw = Gateway(Policy.from_dict(POLICY), audit, approval_handler=approver)
    approved, calls = run(gw, "pay", {"amount": 5})
    assert approved.allowed and calls and approved.approver == "alice"

    gw_wait = Gateway(Policy.from_dict(POLICY), audit)  # waits on the DB; nobody answers
    expired, calls = run(gw_wait, "pay", {"amount": 5})
    assert not expired.allowed and not calls and "No human approved" in expired.decision.reason
    assert audit.approvals()[0]["status"] == "expired"


def test_rate_limit_and_executor_errors(audit):
    gw = Gateway(Policy.from_dict(POLICY), audit)
    outcomes = [run(gw, "lookup", {})[0] for _ in range(4)]
    assert [o.allowed for o in outcomes] == [True, True, True, False]
    err, _ = run(gw, "other", {}, result=RuntimeError("boom"))
    assert err.allowed and err.error == "RuntimeError: boom"
    assert audit.events()[0]["status"] == "error"


def test_hash_chain_detects_tampering(audit):
    gw = Gateway(Policy.from_dict(POLICY), audit)
    for _ in range(3):
        run(gw, "lookup", {})
    assert audit.verify_chain().ok
    with sqlite3.connect(audit.path) as con:
        con.execute("UPDATE events SET status = 'ok', tool = 'harmless' WHERE id = 2")
    check = audit.verify_chain()
    assert not check.ok and check.first_bad_id == 2


def test_decide_requires_name_and_only_once(audit):
    aid = audit.request_approval(agent="a", server="s", tool="t", args={}, reason="r")
    with pytest.raises(ValueError):
        audit.decide(aid, True, by="  ")
    assert audit.decide(aid, False, by="bob")
    assert not audit.decide(aid, True, by="eve")
    assert audit.approval(aid)["status"] == "denied"


def test_demo_traffic_and_report(audit, tmp_path):
    from pathlib import Path
    policy = Policy.load(Path(__file__).resolve().parent.parent / "examples" / "gateway.yaml")
    n = generate(audit, policy)
    assert len(audit.events()) == n
    assert len(audit.approvals("pending")) == 2
    md, source = build_report(audit)
    assert source == "Rule-based"
    assert "Record integrity" in md and "intact" in md
    assert "4111 1111 1111 1111" not in md and "priya.sharma@example.com" not in md
