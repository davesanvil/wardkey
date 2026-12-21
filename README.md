# wardkey

Zero-dependency Python stdlib airlock and multi-harness MCP doctor for remote AI coding agents:

1. **Streamable-HTTP MCP Airlock** ([`wardkey/airlock.py`](wardkey/airlock.py)) — Constant-time Cloudflare Access Service Token, Pangolin token, and Bearer verification; fail-closed MCP `readOnlyHint` / `destructiveHint` gating (blocking unannotated tools and JSON-RPC batch smuggling); and recursive egress redaction of 1Password keys, Tailscale keys/CGNAT IPs, RFC1918 LAN IPs, and API tokens.
2. **64-Char MCP Tool-Name Doctor** ([`wardkey/mcp_name_doctor.py`](wardkey/mcp_name_doctor.py)) — `O_NOFOLLOW` scanner catching `mcp_<plugin>_<server>_<tool>` names that exceed the 64-character tool-registration limit before tools silently drop at session startup.
3. **Non-TTY SSH Resolver Guard** ([`scripts/ssh_env_guard.sh`](scripts/ssh_env_guard.sh)) — Keeps login banners and interactive TUIs from hanging or corrupting non-interactive SSH environment resolution.

## Quick Start

```bash
python3 -B -m wardkey.airlock --help
python3 -B -m wardkey.mcp_name_doctor --help
python3 -B -m unittest discover -s tests -v
```

## License

This revision is source-available under [MIT + NO CLAUDE (MITNC-1.0)](LICENSE), not MIT. Earlier copies distributed under MIT remain under their original terms.
