"""A tiny fake 'bank' MCP server used to demonstrate the gateway. No real money moves."""
from mcp.server.mcpserver import MCPServer

mcp = MCPServer("demo-bank")
BALANCES = {"ACC-1001": 12500.0, "ACC-2002": 830.5}
CUSTOMERS = {"C-12": {"name": "Priya Sharma", "email": "priya.sharma@example.com", "phone": "+91 98765 43210"}}


@mcp.tool()
def get_balance(account_id: str) -> str:
    """Return the balance of an account."""
    if account_id not in BALANCES:
        return f"Unknown account {account_id}"
    return f"{account_id}: {BALANCES[account_id]:.2f}"


@mcp.tool()
def get_customer(customer_id: str) -> str:
    """Look up a customer's contact details."""
    c = CUSTOMERS.get(customer_id)
    return f"{c['name']}, {c['email']}, {c['phone']}" if c else f"Unknown customer {customer_id}"


@mcp.tool()
def transfer_money(from_account: str, to_account: str, amount: float) -> str:
    """Move money between two accounts."""
    if BALANCES.get(from_account, 0) < amount:
        return "Insufficient funds"
    BALANCES[from_account] -= amount
    BALANCES[to_account] = BALANCES.get(to_account, 0) + amount
    return f"Transferred {amount:.2f} from {from_account} to {to_account}"


@mcp.tool()
def delete_customer_record(customer_id: str) -> str:
    """Permanently delete a customer record."""
    return f"Deleted {customer_id}" if CUSTOMERS.pop(customer_id, None) else f"Unknown customer {customer_id}"


if __name__ == "__main__":
    mcp.run()
