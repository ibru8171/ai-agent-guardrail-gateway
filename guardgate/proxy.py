"""MCP proxy: one MCP server that fronts many upstream MCP servers and guards every tool call.

Point your agent (Claude Code, Claude Desktop, or your own client) at this gateway instead of at
the upstream servers. Tools are re-exposed as ``<server>__<tool>``; each call goes through
``Gateway.call`` before it reaches the upstream server.
"""
from __future__ import annotations

import os
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import mcp_types as types
import yaml
from mcp import Client, StdioServerParameters
from mcp.server import Server
from mcp.server.stdio import stdio_server

from .audit import AuditLog
from .engine import Gateway
from .policy import Policy

SEP = "__"


@dataclass
class Upstream:
    name: str
    command: str
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: Optional[str] = None


@dataclass
class GatewayConfig:
    upstreams: list[Upstream]
    policy: Policy
    audit_db: str
    agent: str


def load_config(path: str | Path) -> GatewayConfig:
    """Read the gateway YAML. Relative paths in it are resolved against the YAML's folder."""
    path = Path(path).resolve()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    base = path.parent

    def resolve(p: str) -> str:
        return str((base / p).resolve()) if p and not Path(p).is_absolute() else p

    upstreams = []
    for name, spec in (data.get("upstreams") or {}).items():
        if SEP in name:
            raise ValueError(f"upstream name {name!r} must not contain {SEP!r}")
        command = spec["command"]
        if command in ("python", "python3"):
            command = sys.executable  # use the same interpreter as the gateway
        args = [resolve(a) if str(a).endswith(".py") else str(a) for a in spec.get("args") or []]
        upstreams.append(Upstream(name, command, args, {k: str(v) for k, v in (spec.get("env") or {}).items()},
                                  resolve(spec["cwd"]) if spec.get("cwd") else None))
    db = os.getenv("GUARDGATE_DB") or resolve(data.get("audit_db", "guardgate_audit.db"))
    return GatewayConfig(upstreams, Policy.from_dict(data.get("policy")), db, data.get("agent", "agent"))


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


async def serve(config_path: str | Path) -> None:
    cfg = load_config(config_path)
    gateway = Gateway(cfg.policy, AuditLog(cfg.audit_db), agent=cfg.agent)

    async with AsyncExitStack() as stack:
        clients: dict[str, Client] = {}
        tools: list[types.Tool] = []
        for up in cfg.upstreams:
            env = {**os.environ, **up.env}
            params = StdioServerParameters(command=up.command, args=up.args, env=env, cwd=up.cwd)
            client = await stack.enter_async_context(Client(params))
            clients[up.name] = client
            cursor = None
            while True:
                listed = await client.list_tools(cursor=cursor)
                for t in listed.tools:
                    tools.append(t.model_copy(update={
                        "name": f"{up.name}{SEP}{t.name}",
                        "description": f"[{up.name} via guardgate] {t.description or ''}".strip(),
                    }))
                cursor = listed.next_cursor
                if not cursor:
                    break

        async def on_list_tools(ctx, params) -> types.ListToolsResult:
            return types.ListToolsResult(tools=tools)

        async def on_call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
            server_name, _, tool_name = params.name.partition(SEP)
            client = clients.get(server_name)
            if client is None or not tool_name:
                return _error(f"Unknown tool {params.name!r}.")

            async def execute(args: dict):
                return await client.call_tool(tool_name, args)

            outcome = await gateway.call(server_name, tool_name, params.arguments or {}, execute)
            if not outcome.allowed:
                return _error(outcome.message)
            if outcome.error:
                return _error(f"Upstream tool failed: {outcome.error}")
            return outcome.result

        server = Server("guardgate", version="1.0.0",
                        instructions="All tools pass through a policy gateway. Some calls need human "
                                     "approval and may take a while; blocked calls return an error "
                                     "explaining why. Do not try to work around a blocked call.",
                        on_list_tools=on_list_tools, on_call_tool=on_call_tool)
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
