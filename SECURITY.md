# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.3.x` | Yes |
| `< 0.3` | No |

## Built-In Security Boundaries
- **Localhost-Only Bridge:** `wireguard-mcp` enforces that `bridge_url` targets `http://127.0.0.1` or `http://localhost` only, preventing SSRF to remote hosts.
- **No Arbitrary Shell Execution:** All WireGuard CLI invocations use parameterized `subprocess.run([...])` argument lists (`shell=False`) with `DISPLAY`/`WAYLAND_DISPLAY` unset for headless isolation.
- **Static Analysis:** All changes are scanned with `bandit -ll`.

## Reporting a Vulnerability
Please **do not** open a public issue for security vulnerabilities.
Instead, report privately via GitHub Security Advisories on `YashkumarNavadiya/wireguard-mcp` (or email the repository maintainer) with reproduction steps and impact details. You will receive an acknowledgment within 72 hours.
