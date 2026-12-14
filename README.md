# 🛡️ AI Agent Guardrail Gateway

> A policy, human-approval and tamper-evident audit layer for AI agents. Put it between any MCP-speaking agent (Claude Code, Claude Desktop, your own) and the tools it can use.

[![tests](https://github.com/ibru8171/ai-agent-guardrail-gateway/actions/workflows/tests.yml/badge.svg)](https://github.com/ibru8171/ai-agent-guardrail-gateway/actions/workflows/tests.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![Streamlit](https://img.shields.io/badge/UI-Streamlit-red) ![Claude](https://img.shields.io/badge/LLM-Claude-orange) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

![🛡️ AI Agent Guardrail Gateway screenshot](docs/screenshot.png)

## The problem it solves

Companies are giving AI agents real tools: payments, CRMs, email, databases, shells. Security and
compliance teams then ask the same questions: *What did the agent do? Who allowed it? Can it delete
things? Did customer data leak into the model? Can we prove the logs weren't edited?* Regulations
such as the EU AI Act (record-keeping and human oversight) make those questions mandatory.

guardgate answers them without changing the agent or the tools. It is an **MCP proxy**: the agent
connects to guardgate, guardgate connects to the real MCP servers, and every tool call passes through
a policy check first.

## Features

- **Policy as YAML**: allow, deny or *require human approval* per tool, with argument conditions
  (`amount > 1000`), glob patterns (`*delete*`), and blocked argument patterns (`rm -rf`, `DROP TABLE`).
- **Human-in-the-loop approvals**: risky calls wait while a person approves or denies them in the
  dashboard or from the CLI. Unanswered requests expire and are never executed.
- **Tamper-evident audit log**: every call is hash-chained (SHA-256). Edit or delete one row and
  verification points at the exact event.
- **PII and secret masking** in logs and, optionally, in tool results before the model sees them
  (emails, phones, Luhn-checked card numbers, SSN, Aadhaar, IBAN, API keys).
- **Risk triage for unknown tools**: tool-name heuristics first, then an optional Claude risk judge;
  anything still unclear goes to a human (fail-safe).
- **Rate limits** per tool.
- **Compliance report** (Markdown) mapping the evidence to common requirements (EU AI Act Art. 12
  and 14, GDPR data minimisation, NIST AI RMF), with an optional Claude-written executive summary.
- **Dashboard**: live log, approval queue, policy tester, chain verification, report export.

## How it works

```
 Agent (Claude Code / Desktop / your app)
        │  MCP (stdio)
        ▼
 ┌──────────────── guardgate ────────────────┐
 │ 1. blocked argument patterns  → deny        │
 │ 2. YAML rules (first match)   → allow/deny/approve
 │ 3. default / heuristics / Claude judge      │
 │ 4. rate limit                               │
 │ 5. approval queue (SQLite) ◄── dashboard / CLI (human)
 │ 6. call upstream, mask PII in the result    │
 │ 7. append hash-chained audit event          │
 └──────────────┬──────────────────────────────┘
                │  MCP (stdio)
   bank server, CRM server, mail server, ...
```

Upstream tools are re-exposed as `<server>__<tool>` (for example `bank__transfer_money`).

### Put it in front of your agent

1. List your MCP servers and your policy in a YAML file (see [examples/gateway.yaml](examples/gateway.yaml)).
2. Register guardgate with your agent instead of the individual servers. For Claude Code:

   ```bash
   claude mcp add guardgate -- python -m guardgate serve --config examples/gateway.yaml
   ```

3. Run the dashboard (`streamlit run app.py`) to watch calls and approve risky ones.

Approvals also work from the terminal:

```bash
python -m guardgate approvals                       # list pending
python -m guardgate decide 7 approve --by "A. Shah" # or: deny
python -m guardgate verify                          # check the audit chain
python -m guardgate report > oversight_report.md
```

### Try it with a Claude agent

[examples/claude_agent_demo.py](examples/claude_agent_demo.py) runs a Claude agent whose only tools come
through the gateway, against a fake bank server. Ask it to move 5,000 and delete a customer: the transfer
waits for your approval in the dashboard, and the delete is blocked with a reason Claude reports back.

## Quick start

```bash
git clone https://github.com/ibru8171/ai-agent-guardrail-gateway.git
cd ai-agent-guardrail-gateway
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

The app opens at http://localhost:8501. **It works without any API key**: the machine-learning
and rule-based parts run fully offline.

### Turn on the Claude features (optional)

With Claude enabled, tools that no rule or heuristic covers are risk-rated by Claude (cached per tool, arguments masked first), and the compliance report gets a written executive summary. The demo agent script also needs credentials.

Sign in once with the Anthropic CLI (`ant auth login`), **or** set an API key from
https://console.anthropic.com:

```bash
# macOS/Linux
export ANTHROPIC_API_KEY=sk-ant-...
# Windows PowerShell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
```

| Variable | Default | Purpose |
|---|---|---|
| `CLAUDE_MODEL` | `claude-opus-5-5` | Claude model to use |
| `CLAUDE_EFFORT` | `medium` | Reasoning effort: `low`, `medium`, `high`, `xhigh`, `max` |
| `AI_OFFLINE` | unset | Set to `1` to force offline mode |

If Claude declines a request, the API retries it automatically on a fallback model (server-side
fallback). If Claude is unreachable, the app falls back to its built-in logic, so it never breaks.

## Run the tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Project structure

```
guardgate/
  policy.py    YAML policy, rules, conditions, heuristics, Claude risk judge
  engine.py    the gateway core: decide, rate-limit, approve, execute, mask, log
  audit.py     SQLite hash-chained audit log + approval queue
  redact.py    PII / secret detection and masking
  proxy.py     MCP proxy server (fronts many upstream MCP servers)
  report.py    compliance report
  demo.py      demo traffic generator
  __main__.py  CLI: serve, approvals, decide, verify, report
examples/
  gateway.yaml           sample config + policy
  demo_bank_server.py    fake bank MCP server
  claude_agent_demo.py   Claude agent behind the gateway
app.py         Streamlit dashboard
tests/         unit tests + an end-to-end MCP test (client → gateway → server)
```

## Security notes and limitations

- guardgate protects the tools routed through it. An agent with other direct access (its own shell,
  other MCP servers not behind the gateway) is not covered. Route every tool through it.
- The hash chain proves the log was not *edited* after the fact. Someone with write access could still
  delete the whole file, so ship the log or its latest hash to separate storage for stronger guarantees.
- PII masking is pattern-based. It catches common formats, not every possible identifier.
- Supports stdio upstream servers today. Streamable HTTP upstreams are a natural next step.
- The compliance report is evidence to support an assessment, not legal advice or a certification.

## License

MIT. See [LICENSE](LICENSE).
