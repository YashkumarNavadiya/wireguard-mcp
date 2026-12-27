from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from typing import Any

logger = logging.getLogger("wireguard_mcp")


def _tool(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = required
    return {"name": name, "description": description, "inputSchema": schema}


TOOLS: list[dict[str, Any]] = [
    _tool("wg_status", "Check wg and wg-quick availability", {}),
    _tool(
        "wg_inspect",
        "Inspect WireGuard & generate keys: show_interfaces, show, generate_keypair, generate_psk",
        {
            "action": {"type": "string", "enum": ["show_interfaces", "show", "generate_keypair", "generate_psk"]},
            "params": {"type": "object", "default": {}},
        },
        ["action"],
    ),
    _tool(
        "wg_config",
        "Render a WireGuard peer/interface .conf template",
        {
            "address": {"type": "string"},
            "listen_port": {"type": "integer", "default": 51820},
            "private_key_placeholder": {"type": "string", "default": "<PRIVATE_KEY>"},
            "peers": {"type": "array", "items": {"type": "object"}, "default": []},
        },
        ["address"],
    ),
]


def _wg_bin() -> str:
    found = shutil.which("wg")
    if not found:
        raise RuntimeError("'wg' binary not found in PATH")
    return found


def _run_wg(args: list[str], stdin_data: str | None = None) -> str:
    proc = subprocess.run([_wg_bin(), *args], input=stdin_data, capture_output=True, text=True, timeout=15, check=False)  # nosec B603 - validated list without shell=True
    if proc.returncode != 0:
        raise RuntimeError(f"wg {' '.join(args)} failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def _parse_wg_dump(raw: str) -> dict[str, Any]:
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    if not lines:
        return {"interface": None, "peers": []}
    iface_cols = lines[0].split("\t")
    iface = {
        "public_key": iface_cols[1] if len(iface_cols) > 1 else None,
        "listen_port": int(iface_cols[2]) if len(iface_cols) > 2 and iface_cols[2].isdigit() else None,
    }
    peers = []
    for ln in lines[1:]:
        cols = ln.split("\t")
        if len(cols) >= 8:
            peers.append({
                "public_key": cols[0],
                "endpoint": cols[2] if cols[2] != "(none)" else None,
                "allowed_ips": cols[3],
                "latest_handshake_epoch": int(cols[4]) if cols[4].isdigit() else 0,
                "rx_bytes": int(cols[5]) if cols[5].isdigit() else 0,
                "tx_bytes": int(cols[6]) if cols[6].isdigit() else 0,
                "persistent_keepalive": cols[7],
            })
    return {"interface": iface, "peers": peers}


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    if name == "wg_status":
        return {"wg": shutil.which("wg"), "wg_quick": shutil.which("wg-quick")}

    if name == "wg_inspect":
        act = args["action"]
        p = args.get("params", {})
        if act == "show_interfaces":
            out = _run_wg(["show", "interfaces"]).strip()
            return {"interfaces": out.split() if out else []}
        if act == "show":
            iface = str(p.get("interface", "wg0"))
            raw = _run_wg(["show", iface, "dump"])
            return {"interface_name": iface, **_parse_wg_dump(raw)}
        if act == "generate_keypair":
            priv = _run_wg(["genkey"]).strip()
            pub = _run_wg(["pubkey"], stdin_data=priv + "\n").strip()
            return {"private_key": priv, "public_key": pub}
        if act == "generate_psk":
            return {"preshared_key": _run_wg(["genpsk"]).strip()}
        raise ValueError(f"Unknown action: {act}")

    if name == "wg_config":
        lines = [
            "[Interface]",
            f"Address = {args['address']}",
            f"ListenPort = {int(args.get('listen_port', 51820))}",
            f"PrivateKey = {args.get('private_key_placeholder', '<PRIVATE_KEY>')}",
        ]
        for peer in args.get("peers", []):
            lines.extend([
                "",
                "[Peer]",
                f"PublicKey = {peer['public_key']}",
                f"AllowedIPs = {peer['allowed_ips']}",
            ])
            if peer.get("endpoint"):
                lines.append(f"Endpoint = {peer['endpoint']}")
            if peer.get("persistent_keepalive"):
                lines.append(f"PersistentKeepalive = {int(peer['persistent_keepalive'])}")
        return {"config": "\n".join(lines) + "\n"}

    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}, "prompts": {}, "resources": {}}, "serverInfo": {"name": "wireguard-mcp", "version": "0.1.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": [{"name": "mesh_status", "description": "Check WireGuard interfaces and peer handshakes", "arguments": []}]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": [{"uri": "wireguard://capabilities", "name": "WireGuard MCP Capabilities", "mimeType": "application/json"}]}}
    if method == "resources/read":
        uri = str((req.get("params") or {}).get("uri") or "")
        if uri == "wireguard://capabilities":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({"tools": [t["name"] for t in TOOLS]})}]}}
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
