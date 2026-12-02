"""MCP server so AI agents can pay inside UPI Lab.

Two modes:
- remote (default when UPILAB_URL is set): tools call a running UPI Lab over HTTP;
- local: tools use an in-process ledger (handy for quick experiments).

Amounts are in paise. Agents should only ever be given a grant_id, never a PIN.
"""
from __future__ import annotations

import os

import httpx
try:  # MCP Python SDK 2.x
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # 1.x
    from mcp.server.fastmcp import FastMCP as _Server

from .ledger import Ledger
from .api import seed

mcp = _Server("upi-lab", instructions=(
    "UPI Lab is a payments simulator for testing. Pay only with the grant you were given; "
    "amounts are integer paise (₹1 = 100). A FAILED status with a GRANT_* code means a spending "
    "rule stopped you: report it to the user instead of retrying with other values."))

_URL = os.environ.get("UPILAB_URL")
_local: Ledger | None = None


def _ledger() -> Ledger:
    global _local
    if _local is None:
        _local = Ledger(os.environ.get("UPILAB_DB", ":memory:"))
        if _local.total_money() == 0:
            seed(_local)
    return _local


def _http(method: str, path: str, **kw):
    r = httpx.request(method, _URL.rstrip("/") + path, timeout=10, **kw)
    return r.json()


@mcp.tool()
def resolve_vpa(vpa: str) -> dict:
    """Look up the registered name and bank for a VPA before paying it."""
    if _URL:
        return _http("GET", f"/v1/vpas/{vpa}")
    return _ledger().resolve(vpa)


@mcp.tool()
def check_grant(grant_id: str) -> dict:
    """Show the limits of your spending grant and how much budget remains (paise)."""
    if _URL:
        return _http("GET", f"/v1/grants/{grant_id}")
    return _ledger().get_grant(grant_id)


@mcp.tool()
def pay(grant_id: str, agent_id: str, payee_vpa: str, amount_paise: int, note: str = "",
        idempotency_key: str | None = None) -> dict:
    """Pay a merchant under your grant. Returns the payment with status SUCCESS or FAILED and a failure_code."""
    body = {"grant_id": grant_id, "agent_id": agent_id, "payee_vpa": payee_vpa, "amount": amount_paise, "note": note}
    if _URL:
        headers = {"idempotency-key": idempotency_key} if idempotency_key else {}
        return _http("POST", "/v1/agent-payments", json=body, headers=headers)
    return _ledger().agent_pay(grant_id, agent_id, payee_vpa, amount_paise, note or None, idempotency_key)


@mcp.tool()
def payment_status(txn_id: str) -> dict:
    """Check the status of a payment by its txn_id."""
    if _URL:
        return _http("GET", f"/v1/payments/{txn_id}")
    return _ledger().status(txn_id)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
