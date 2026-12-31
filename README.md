# wireguard-mcp

[![WireGuard MCP server](https://mcprush.com/badge/wireguard-mcp/card.svg)](https://mcprush.com/to/wireguard-mcp?ref=badge)

[![CI](https://github.com/YashkumarNavadiya/wireguard-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/wireguard-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Token-efficient, zero-dependency **MCP server for WireGuard** — inspect interfaces and peer handshakes (redacting private keys), generate keypairs/PSKs, and render peer configs.

## Installation
```json
{
  "mcpServers": {
    "wireguard": {
      "command": "uvx",
      "args": ["wireguard-mcp"]
    }
  }
}
```

## License
MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/wireguard-mcp -->
