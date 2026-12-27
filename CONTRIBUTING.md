# Contributing to wireguard-mcp

Contributions are welcome! Whether you're adding new WireGuard Python API tools, improving headless export support, or fixing bugs, thank you for helping make WireGuard automation accessible to everyone.

## Development Setup

```bash
git clone https://github.com/YashkumarNavadiya/wireguard-mcp.git
cd wireguard-mcp
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
pip install pytest bandit
```

## Running Tests & Security Checks

Before opening a Pull Request, make sure all unit tests and `bandit` security checks pass:

```bash
PYTHONPATH=src pytest -q tests/
bandit -q -ll src/wireguard_mcp/server.py
```

## Adding a New WireGuard Tool
1. Implement the action handler inside `plugin/wireguard_mcp_bridge/bridge.py` (with clear error handling and HTTP status codes).
2. Add the tool schema to `TOOLS` and map it in `_LIVE_ACTIONS` (or `_dispatch_tool`) inside `src/wireguard_mcp/server.py`.
3. Add a unit test in `tests/test_server.py` verifying the tool schema and dispatch.
4. Update `README.md` with the new tool name.

## Pull Request Rules
- Keep PRs focused and well-tested.
- Never hardcode credentials, tokens, or external URLs.
- All bridge URLs must remain restricted to `localhost` / `127.0.0.1`.
