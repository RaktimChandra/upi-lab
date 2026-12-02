"""Command line: `upilab serve` runs the API and dashboard, `upilab mcp` runs the MCP server."""
from __future__ import annotations

import argparse
import os


def main() -> None:
    p = argparse.ArgumentParser(prog="upilab", description="UPI Lab: local UPI and agent-payments simulator")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the HTTP API and dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8077)))
    s.add_argument("--db", default=os.environ.get("UPILAB_DB", "upilab.db"), help="SQLite file, or :memory:")
    sub.add_parser("mcp", help="run the MCP server over stdio")
    r = sub.add_parser("redteam", help="score an agent against the agentic-payments red-team pack")
    r.add_argument("--agent", default="upilab.redteam:careful_agent", help="module:function")
    r.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.cmd == "redteam":
        from .redteam import main as rt
        rt(["--agent", a.agent] + (["--json"] if a.json else []))
        return
    if a.cmd == "serve":
        os.environ["UPILAB_DB"] = a.db
        import uvicorn
        uvicorn.run("upilab.api:app", host=a.host, port=a.port)
    else:
        from .mcp_server import main as run_mcp
        run_mcp()


if __name__ == "__main__":
    main()
