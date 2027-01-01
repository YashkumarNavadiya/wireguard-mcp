# wireguard-mcp

[![Wireguard MCP server](https://mcprush.com/badge/wireguard-mcp/card.svg)](https://mcprush.com/to/wireguard-mcp?ref=badge)

[![PyPI](https://img.shields.io/pypi/v/wireguard-mcp.svg)](https://pypi.org/project/wireguard-mcp/) [![CI](https://github.com/YashkumarNavadiya/wireguard-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/wireguard-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient Model Context Protocol (MCP) server for WireGuard VPN (mesh status, peers, keygen, and config generation)

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "wireguard": {
      "command": "uvx",
      "args": [
        "wireguard-mcp"
      ]
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install wireguard-mcp
wireguard-mcp           # stdio (default)
wireguard-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (3)

| Tool | Description | Parameters |
|---|---|---|
| `wg_status` | Check wg and wg-quick availability | — |
| `wg_inspect` | Inspect WireGuard & manage peers: show_interfaces, show, latest_handshakes, transfer, generate_keypair, generate_psk, up, down, set_peer, remove_peer | `action`*, `params` |
| `wg_config` | Render a WireGuard peer/interface .conf template | `address`*, `listen_port`, `private_key_placeholder`, `peers` |

*Parameters marked with `*` are required.*

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/wireguard-mcp -->
