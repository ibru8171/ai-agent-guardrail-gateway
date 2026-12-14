"""The gateway core: policy check, rate limit, human approval, execution, redaction, audit.

It does not know about MCP. ``Gateway.call`` takes an ``executor`` coroutine that performs the
real tool call, so the same core can guard MCP tools, HTTP APIs or plain Python functions.
"""
from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional

from .audit import AuditLog
from .policy import Decision, Policy
from .redact import redact_obj, redact_text

Executor = Callable[[dict], Awaitable[Any]]
# Given an approval id, return the final approval row. Default: wait for a human in the dashboard.
ApprovalHandler = Callable[[int], Awaitable[dict]]


@dataclass
class CallOutcome:
    allowed: bool
    decision: Decision
    result: Any = None
    error: Optional[str] = None
    event_id: Optional[int] = None
    approval_id: Optional[int] = None
    approver: Optional[str] = None

    @property
    def message(self) -> str:
        if self.allowed:
            return self.error or "ok"
        return f"Blocked by guardgate: {self.decision.reason}"


def result_text(result: Any) -> str:
    """Best-effort plain text of a tool result (str, dict, or an MCP CallToolResult)."""
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    content = getattr(result, "content", None)
    if isinstance(content, list):
        parts = [getattr(c, "text", None) or f"<{getattr(c, 'type', 'content')}>" for c in content]
        return "\n".join(parts)
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except TypeError:
        return str(result)


def redact_result(result: Any) -> Any:
    if isinstance(result, (str, dict, list)):
        return redact_obj(result)
    content = getattr(result, "content", None)
    if isinstance(content, list) and hasattr(result, "model_copy"):
        new_content = [
            c.model_copy(update={"text": redact_text(c.text)}) if isinstance(getattr(c, "text", None), str) else c
            for c in content
        ]
        update = {"content": new_content}
        if getattr(result, "structured_content", None) is not None:
            update["structured_content"] = redact_obj(result.structured_content)
        return result.model_copy(update=update)
    return result


class Gateway:
    def __init__(self, policy: Policy, audit: AuditLog, agent: str = "agent",
                 approval_handler: Optional[ApprovalHandler] = None):
        self.policy = policy
        self.audit = audit
        self.agent = agent
        self._approval_handler = approval_handler
        self._recent: dict[str, deque] = defaultdict(deque)

    def _rate_limited(self, key: str) -> bool:
        limit = self.policy.rate_limit_per_minute
        if not limit:
            return False
        now, window = time.monotonic(), self._recent[key]
        while window and now - window[0] > 60:
            window.popleft()
        if len(window) >= limit:
            return True
        window.append(now)
        return False

    async def _wait_for_human(self, approval_id: int) -> dict:
        return await self.audit.wait_for_decision(approval_id, self.policy.approval_timeout_seconds)

    async def call(self, server: str, tool: str, args: dict | None, executor: Executor) -> CallOutcome:
        args = args or {}
        started = time.perf_counter()
        decision = self.policy.decide(server, tool, args)
        if decision.action != "deny" and self._rate_limited(f"{server}.{tool}"):
            decision = Decision("deny", f"Rate limit of {self.policy.rate_limit_per_minute} calls/minute "
                                        f"reached for {server}.{tool}.", "rate_limit", "medium")
        logged_args = redact_obj(args) if self.policy.redact_pii else args
        outcome = CallOutcome(allowed=decision.action != "deny", decision=decision)

        if decision.action == "approve":
            outcome.approval_id = self.audit.request_approval(
                agent=self.agent, server=server, tool=tool, args=logged_args, reason=decision.reason)
            handler = self._approval_handler or self._wait_for_human
            row = await handler(outcome.approval_id)
            outcome.approver = row.get("decided_by") or None
            if row["status"] == "approved":
                outcome.decision = Decision("allow", f"Approved by {outcome.approver}. {decision.reason}",
                                            decision.rule, decision.risk)
            else:
                why = {"denied": f"Denied by {outcome.approver}.",
                       "expired": f"No human approved within {self.policy.approval_timeout_seconds:g}s."}
                outcome.allowed = False
                outcome.decision = Decision("deny", f"{why.get(row['status'], 'Not approved.')} {decision.reason}",
                                            decision.rule, decision.risk)

        status = "blocked"
        if outcome.allowed:
            try:
                outcome.result = await executor(args)
                status = "tool_error" if getattr(outcome.result, "is_error", False) else "ok"
            except Exception as exc:  # the agent gets a clean error; the audit log keeps the detail
                outcome.error = f"{type(exc).__name__}: {exc}"
                status = "error"
            if self.policy.redact_results:
                outcome.result = redact_result(outcome.result)

        preview = outcome.error or (result_text(outcome.result) if outcome.allowed else outcome.message)
        if self.policy.redact_pii:
            preview = redact_text(preview)
        outcome.event_id = self.audit.log_event(
            agent=self.agent, server=server, tool=tool, args=logged_args,
            action=decision.action, rule=outcome.decision.rule, risk=outcome.decision.risk,
            reason=outcome.decision.reason, status=status, result_preview=preview[:500],
            duration_ms=(time.perf_counter() - started) * 1000,
            approval_id=outcome.approval_id, approver=outcome.approver)
        return outcome
