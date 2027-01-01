import json
from wireguard_mcp.server import TOOLS, handle_rpc_request


def test_wg_keygen_and_config():
    assert len(TOOLS) == 3
    status = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "wg_status", "arguments": {}}})
    data = json.loads(status["result"]["content"][0]["text"])
    assert data["wg"] is not None

    kp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "wg_inspect", "arguments": {"action": "generate_keypair"}}})
    keys = json.loads(kp["result"]["content"][0]["text"])
    assert len(keys["public_key"]) > 20

    cfg = handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "wg_config", "arguments": {"address": "10.100.0.2/24", "peers": [{"public_key": keys["public_key"], "allowed_ips": "10.100.0.1/32"}]}}})
    assert "[Peer]" in json.loads(cfg["result"]["content"][0]["text"])["config"]


def test_dry_run_preview():
    from wireguard_mcp.server import _DRY_RUN, _run_bin

    tok = _DRY_RUN.set(True)
    try:
        out = json.loads(_run_bin("wg", ["show", "wg0"]))
        assert out["dry_run"] is True and out["command"] == ["wg", "show", "wg0"]
    finally:
        _DRY_RUN.reset(tok)
