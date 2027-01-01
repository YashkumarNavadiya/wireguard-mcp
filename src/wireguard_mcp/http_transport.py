"""Zero-dependency Streamable HTTP transport for MCP servers."""
from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable


def create_http_server(
    *,
    server_name: str,
    tools_count: int,
    rpc_handler: Callable[[dict[str, Any]], dict[str, Any] | None],
    host: str = "127.0.0.1",
    port: int = 8000,
    bearer_token: str | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer serving /mcp, /health, and /.well-known/oauth-protected-resource."""
    expected_token = (bearer_token if bearer_token is not None else os.environ.get("MCP_HTTP_TOKEN", "")).strip()

    class _MCPHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            if not expected_token:
                return True
            auth = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                self._send_json(401, {"error": "unauthorized"})
                return False
            supplied = auth[len(prefix):].strip()
            if not hmac.compare_digest(supplied, expected_token):
                self._send_json(401, {"error": "invalid_token"})
                return False
            return True

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, {"status": "ok", "server": server_name, "tools": tools_count, "transport": "streamable-http"})
                return
            if path == "/.well-known/oauth-protected-resource":
                self._send_json(200, {
                    "resource": f"http://{host}:{port}/mcp",
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["openid", "profile", "email"],
                })
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path != "/mcp":
                self._send_json(404, {"error": "not_found"})
                return
            if not self._check_auth():
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if length <= 0 or length > 4 * 1024 * 1024:
                self._send_json(400, {"error": "invalid_body_size"})
                return
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                req = json.loads(raw)
            except json.JSONDecodeError as exc:
                self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                return
            resp = rpc_handler(req)
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(200, resp)

    return ThreadingHTTPServer((host, port), _MCPHttpHandler)


def serve_http(
    *,
    server_name: str,
    tools_count: int,
    rpc_handler: Callable[[dict[str, Any]], dict[str, Any] | None],
    host: str = "127.0.0.1",
    port: int = 8000,
) -> None:
    srv = create_http_server(
        server_name=server_name,
        tools_count=tools_count,
        rpc_handler=rpc_handler,
        host=host,
        port=port,
    )
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
