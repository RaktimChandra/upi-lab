import asyncio

from upilab import mcp_server


def test_mcp_tools_registered_and_pay_locally():
    tools = asyncio.run(mcp_server.mcp.list_tools())
    assert {t.name for t in tools} >= {"resolve_vpa", "check_grant", "pay", "payment_status"}
    lab = mcp_server._ledger()
    g = lab.create_grant("asha@labbank", "1234", "agent-x", 5_000, 5_000, ["chaipoint@labbank"])
    r = mcp_server.pay(g["id"], "agent-x", "chaipoint@labbank", 4_000)
    assert r["status"] == "SUCCESS"
    assert mcp_server.check_grant(g["id"])["remaining"] == 1_000
    assert mcp_server.pay(g["id"], "agent-x", "chaipoint@labbank", 2_000)["failure_code"] == "GRANT_TOTAL_LIMIT"
