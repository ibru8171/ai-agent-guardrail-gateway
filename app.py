"""guardgate dashboard: live audit log, human approvals, policy tester and compliance report."""
import json
import os
from pathlib import Path

import pandas as pd
import streamlit as st

from guardgate import AuditLog, Policy, build_report, stats
from guardgate.demo import generate
from guardgate.llm import llm_available

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="Agent Guardrail Gateway", page_icon="🛡️", layout="wide")
st.title("🛡️ AI Agent Guardrail Gateway")
st.caption("Every tool call your AI agents make: allowed, blocked, or waiting for a human. Logged tamper-evidently.")



def inside_project(label: str, value: str, default: str) -> str:
    """Resolve a path typed in the sidebar; only files inside this project folder (or GUARDGATE_DB) are allowed.

    That keeps a hosted demo from reading or writing other files on the server.
    """
    p = Path(value).expanduser()
    p = (ROOT / p if not p.is_absolute() else p).resolve()
    trusted = os.getenv("GUARDGATE_DB")  # set by whoever started the app, so it may live elsewhere
    if not p.is_relative_to(ROOT) and not (trusted and p == Path(trusted).expanduser().resolve()):
        st.error(f"{label} must be inside the project folder; using {default}.")
        p = (ROOT / default).resolve()
    return str(p)


with st.sidebar:
    db_default = os.getenv("GUARDGATE_DB", "guardgate_audit.db")
    db_path = inside_project("Audit database", st.text_input("Audit database", db_default), "guardgate_audit.db")
    config_path = inside_project("Gateway config", st.text_input("Gateway config", "examples/gateway.yaml"),
                                 "examples/gateway.yaml")
    st.write("Claude risk judge and report summary: " + ("✅ on" if llm_available() else "⚪ offline (rules only)"))
    if st.button("Generate demo traffic", help="Runs sample calls through the real policy engine."):
        try:
            n = generate(AuditLog(db_path), Policy.load(config_path))
            st.success(f"Added {n} demo calls and 2 pending approvals.")
        except Exception as exc:
            st.error(f"Could not generate demo traffic: {exc}")
    st.button("Refresh")

audit = AuditLog(db_path)
tab_over, tab_appr, tab_log, tab_test, tab_report = st.tabs(
    ["Overview", "Approvals", "Audit log", "Policy tester", "Compliance report"])

with tab_over:
    s = stats(audit)
    if not s["total_calls"]:
        st.info("No agent activity yet. Connect an agent to the gateway (see README) or click "
                "**Generate demo traffic** in the sidebar.")
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Tool calls", s["total_calls"])
    c2.metric("Blocked", s["by_status"].get("blocked", 0))
    c3.metric("Waiting for you", s["approvals"].get("pending", 0))
    c4.metric("Errors", s["by_status"].get("error", 0) + s["by_status"].get("tool_error", 0))
    c5.metric("Audit chain", "Intact ✅" if s["chain_ok"] else "BROKEN ❌")
    if s["total_calls"]:
        ev = pd.DataFrame(audit.events())
        ev["tool_name"] = ev["server"] + "." + ev["tool"]
        st.subheader("Calls by tool and outcome")
        st.bar_chart(ev.pivot_table(index="tool_name", columns="status", values="id", aggfunc="count").fillna(0))

with tab_appr:
    pending = audit.approvals("pending")
    st.subheader(f"Waiting for a human ({len(pending)})")
    approver = st.text_input("Your name (recorded in the audit trail)", key="approver")
    if not pending:
        st.success("Nothing is waiting for approval.")
    for a in pending:
        with st.container(border=True):
            st.markdown(f"**#{a['id']} · {a['server']}.{a['tool']}** requested by `{a['agent']}` at {a['ts'][:19]} UTC")
            st.caption(a["reason"])
            st.code(json.dumps(json.loads(a["args"]), indent=2), language="json")
            b1, b2, _ = st.columns([1, 1, 4])
            for col, label, ok in ((b1, "Approve", True), (b2, "Deny", False)):
                if col.button(label, key=f"{label}-{a['id']}", type="primary" if ok else "secondary"):
                    if not approver.strip():
                        st.error("Enter your name first.")
                    elif audit.decide(a["id"], ok, by=approver):
                        st.rerun()
                    else:
                        st.warning("Already decided or expired.")
    done = [a for a in audit.approvals() if a["status"] != "pending"]
    if done:
        st.subheader("Decided")
        st.dataframe(pd.DataFrame(done)[["id", "ts", "server", "tool", "status", "decided_by", "decided_at"]],
                     hide_index=True, width="stretch")

with tab_log:
    events = audit.events()
    if events:
        df = pd.DataFrame(events)
        status = st.multiselect("Outcome", sorted(df["status"].unique()), default=sorted(df["status"].unique()))
        view = df[df["status"].isin(status)]
        st.dataframe(view[["id", "ts", "agent", "server", "tool", "action", "status", "rule", "risk", "approver",
                           "reason", "args", "result_preview", "duration_ms"]], hide_index=True, width="stretch")
        st.download_button("Download log (CSV)", view.to_csv(index=False), "guardgate_audit.csv", "text/csv")
    if st.button("Verify audit chain"):
        check = audit.verify_chain()
        (st.success if check.ok else st.error)(
            f"{check.events} events checked. {check.detail}"
            + (f" First bad event: #{check.first_bad_id}." if check.first_bad_id else ""))

with tab_test:
    st.write("Try a tool call against the policy without running anything.")
    try:
        default_yaml = Path(config_path).read_text(encoding="utf-8")
    except OSError:
        default_yaml = "policy:\n  default: auto\n"
    policy_text = st.text_area("Policy (YAML)", default_yaml, height=320)
    c1, c2 = st.columns(2)
    server = c1.text_input("Server", "bank")
    tool = c2.text_input("Tool", "transfer_money")
    args_text = st.text_area("Arguments (JSON)", '{"from_account": "ACC-1001", "to_account": "ACC-2002", "amount": 5000}')
    if st.button("Check decision", type="primary"):
        try:
            import yaml
            data = yaml.safe_load(policy_text) or {}
            policy = Policy.from_dict(data.get("policy", data))
            decision = policy.decide(server, tool, json.loads(args_text or "{}"))
            icon = {"allow": "✅", "deny": "⛔", "approve": "🧑‍⚖️"}[decision.action]
            st.markdown(f"### {icon} {decision.action.upper()}")
            st.write(f"**Why:** {decision.reason}  \n**Decided by:** `{decision.rule}` · **Risk:** {decision.risk}")
        except Exception as exc:
            st.error(f"{type(exc).__name__}: {exc}")

with tab_report:
    if st.button("Build report", type="primary"):
        with st.spinner("Building report..."):
            md, source = build_report(audit)
        st.session_state["report"] = md
        st.caption(f"Summary written by: {source}")
    if "report" in st.session_state:
        st.download_button("Download report (Markdown)", st.session_state["report"], "agent_oversight_report.md")
        st.markdown(st.session_state["report"])
