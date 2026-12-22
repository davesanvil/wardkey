# Changelog

All notable changes to `wardkey` are documented in this file.

## [Unreleased]

### Security
- Request bodies with repeated object keys, including keys that differ only in letter case, are refused.
  This includes tool arguments, such as header maps, whose names differ only in case.
- Malformed replies from an upstream server are handled as upstream errors.
- `initialize` and `tools/list` are forwarded with the standard JSON-RPC members only.
- Egress redaction covers values that follow escape sequences, quoted values in serialized JSON, more
  token and address formats, and credentials in URLs and Basic authorization values.
- The doctor's text output escapes non-printing characters.
- Egress redaction also covers camelCase secret names, more URL credentials, values that follow any common
  terminal code, and IPv6 addresses after a hexadecimal label. Paging tokens and true/false flags stay readable.
- Upstream replies that are nested too deeply are reported as upstream errors, and no longer stop the doctor.

## [0.1.0] - 2026-12-05

### Added
- **JSON-response MCP Airlock** (`wardkey/airlock.py`):
  - Constant-time dual-layer authentication supporting Cloudflare Access Service Tokens (`CF-Access-Client-Id` / `CF-Access-Client-Secret`), Pangolin Zero-Trust tokens (`X-Pangolin-Token-Id` / `X-Pangolin-Token-Secret`), `Authorization: Bearer`, and optional timestamped HMAC-SHA256 body signatures (not replay prevention) (`X-Wardkey-Signature`).
  - Fail-closed MCP 2026-07-28 tool and annotation gate (`readOnlyHint=true`, `destructiveHint=false`, `hardDenyPatterns`, JSON-RPC batch array rejection, and `O_NOFOLLOW` allowlist loading).
  - Recursive egress scrubber redacting 1Password (`ops_*`, `A3-*`), Tailscale (`tskey-*` and `100.64/10` RFC 6598 CGNAT), RFC1918 private LAN IPs, GitHub tokens, API keys, and sensitive JSON fields.
- **64-Char MCP Tool-Name Doctor** (`wardkey/mcp_name_doctor.py`):
  - `O_NOFOLLOW` plugin and `mcp_config.json` scanner catching `mcp_<plugin>_<server>_<tool>` identifiers exceeding the 64-character `^[a-zA-Z0-9_-]{1,64}$` registration limit with deterministic collision-free slug suggestions.
- **Non-TTY SSH Environment Guard** (`scripts/ssh_env_guard.sh`):
  - Inline login shell snippet for keeping interactive banners and TUIs from corrupting non-interactive SSH environment resolution (`ANTIGRAVITY_RESOLVING_ENVIRONMENT=1`, `TERM=dumb`, or non-interactive shells).
- Comprehensive stdlib test suite (`tests/test_wardkey.py`) with live ephemeral `AirlockAsyncServer` + mock upstream MCP tests, `mypy --strict` typing, and zero-dependency CI workflows.
