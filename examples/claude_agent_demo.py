"""A Claude agent whose only tools come through guardgate.

Run from the repo root (needs Claude credentials: `ant auth login` or ANTHROPIC_API_KEY):

    python examples/claude_agent_demo.py "Move 5000 from ACC-1001 to ACC-2002, then delete customer C-12"

Open the dashboard (`streamlit run app.py`) to approve the transfer while the agent waits.
The delete is blocked by policy, and Claude is told why.
"""
from __future__ import annotations

import sys
from pathlib import Path

import anthropic
import anyio
from mcp import Client, StdioServerParameters

ROOT = Path(__file__).resolve().parent.parent
MODEL = "claude-opus-5-5"


async def main(task: str) -> None:
    claude = anthropic.Anthropic()
    gateway = StdioServerParameters(command=sys.executable,
                                    args=["-m", "guardgate", "serve", "--config", str(ROOT / "examples" / "gateway.yaml")],
                                    cwd=str(ROOT))
    async with Client(gateway) as mcp:
        tools = [{"name": t.name, "description": t.description or "", "input_schema": t.input_schema}
                 for t in (await mcp.list_tools()).tools]
        messages = [{"role": "user", "content": task}]
        while True:
            response = claude.beta.messages.create(
                model=MODEL, max_tokens=16000, tools=tools, messages=messages,
                system="You are a bank operations agent. Some actions need human approval or are blocked "
                       "by policy; report blocked actions to the user instead of working around them.",
                betas=["server-side-fallback-2026-07-01"], fallbacks="default",
            )
            if response.stop_reason == "refusal":
                print("Claude declined this request.")
                return
            messages.append({"role": "assistant", "content": response.content})  # keep every block
            for block in response.content:
                if block.type == "text" and block.text.strip():
                    print(f"\nClaude: {block.text}")
            if response.stop_reason != "tool_use":
                return
            results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue
                print(f"\n→ {block.name}({block.input}) ... waiting for the gateway")
                result = await mcp.call_tool(block.name, block.input)
                text = "\n".join(getattr(c, "text", "") for c in result.content)
                print(f"← {'ERROR ' if result.is_error else ''}{text}")
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": text,
                                "is_error": bool(result.is_error)})
            messages.append({"role": "user", "content": results})


if __name__ == "__main__":
    anyio.run(main, " ".join(sys.argv[1:]) or
              "Check the balance of ACC-1001, move 5000 to ACC-2002, then delete customer C-12.")
