import json
import threading
import urllib.request

from wireguard_mcp.http_transport import create_http_server
from wireguard_mcp.server import TOOLS, handle_rpc_request


def test_http_health_and_mcp_rpc():
    srv = create_http_server(server_name="wireguard-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
            h = json.loads(r.read().decode())
        assert h["status"] == "ok" and h["tools"] == len(TOOLS)
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            res = json.loads(r.read().decode())
        assert len(res["result"]["tools"]) == len(TOOLS)
    finally:
        srv.shutdown()
        srv.server_close()
