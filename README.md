<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/banner-dark.svg">
  <img src="docs/banner-light.svg" width="100%" alt="wardkey. An airlock between remote agents and your MCP tools.">
</picture>

[![CI](https://github.com/davesanvil/wardkey/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davesanvil/wardkey/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-DC9E01)](pyproject.toml)
[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-DC9E01)](LICENSE)

You want an agent in the cloud to use an MCP server at home, but only the tools you picked. `wardkey` sits in
front of that server and lets through the tools on your list that are marked read-only. Everything else is refused.

It is Python's standard library and nothing else.

## See it work

The server behind this airlock offers three tools. The policy allows one.

| The agent sends | What comes back |
|---|---|
| `tools/list` | `list_orders` only |
| `tools/call list_orders` | `order 7 shipped from [REDACTED:LAN_IP]` |
| `tools/call refund_order` | `403` policy denied |
| Any `/mcp` request without its credentials | `401` |

## Quick start

```sh
pip install git+https://github.com/davesanvil/wardkey
```

Write a policy. The one in the package allows a single tool, `status_check`, so yours has to name the tools you want.

```json
{
  "policyName": "orders-read-only",
  "defaultDecision": "deny",
  "allowedJsonRpcMethods": ["initialize", "notifications/initialized", "tools/list", "tools/call"],
  "allowedTools": {
    "list_orders": { "mode": "read_only" }
  }
}
```

Set the credentials, check the policy, then start it in front of your server:

```sh
export WARDKEY_AIRLOCK_BEARER_TOKEN=...   # at least 24 characters
export CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=...

wardkey-airlock --allowlist policy.json --check-config
wardkey-airlock --allowlist policy.json --upstream-url http://localhost:8080/mcp
```

It listens on `127.0.0.1:8094`, meant to sit behind a Cloudflare Tunnel with an Access service token.
For a Pangolin tunnel, add `--ingress-mode pangolin` and set `PANGOLIN_TOKEN_ID` and `PANGOLIN_TOKEN_SECRET`.

## What a request passes through

1. **Credentials.** The tunnel's service token and your bearer token both have to match.
2. **Method.** Only the JSON-RPC methods in your policy. Batches and repeated or case-variant keys are refused.
3. **Tool.** On your list, and marked `readOnlyHint: true` and `destructiveHint: false` by the server. A missing hint counts as unsafe.
4. **Answer.** Common token formats and private IPv4 addresses are redacted on the way out.

## Airlock policy

Start with the [bundled policy](wardkey/mcp_allowlist.json). Check your copy
with `wardkey-airlock --allowlist policy.json --check-config`. Use trusted HTTP(S)
endpoints only, including for the doctor's optional live probe. Requests go
directly to the configured URL without environment proxies or redirects.

- Set `defaultDecision` to `deny`. The `allowedJsonRpcMethods` string list enables
  only the named methods. The default handles `ping` and `notifications/initialized`
  locally, filters `tools/list` and `tools/call`, and forwards `initialize`.
  No other method passes through automatically.
- For `resources/read`, explicitly add that method **and** list literal URI
  prefixes in `allowedResourceUris` (e.g. `docs://public/`). Include the trailing
  slash to delimit a subtree. Use simple paths without escapes, parent segments,
  query strings or fragments. Resource listing is unsupported.
- `allowedTools` maps exact names to rules. `hardDenyPatterns` are case-insensitive
  substrings that take priority. Only `status_check` is bundled. Read-only tools
  require explicit `readOnlyHint: true` and `destructiveHint: false`. A call
  requires a fresh unambiguous entry on the first upstream list page.
- `allowedArgs` is an optional list of accepted argument names. For
  `mode: bounded_a2a_write`, pass only flat strings; each is scrubbed and
  bounded by `maxMessageChars`. Explicitly set `requireReadOnlyHint: false` for
  writes; destructive tools are still denied. The default write argument set
  is empty except for `board_post` (actor, to, message, idempotency_key).
  The server sets the actor from `pinnedCloudActor` and restricts post recipients
  to `allowedA2ARecipients`. `maxRequestBytes` caps the entire request body.
- Bind to loopback behind trusted TLS ingress. Invalid credentials receive the
  same HTTP 401; policy refusals are 403. The listener admits 64 active handlers
  with a ten-second deadline. Optional v1 HMAC uses the bearer token to sign
  timestamp and body and accepts 300 seconds of clock skew. It is **not**
  independent authentication or replay protection; it does not bind method
  or path, and repeated valid messages can be accepted.

## Also in the box

**`wardkey-mcp-doctor`** finds MCP tool names that are too long to register. Antigravity CLI builds them as
`mcp_<plugin>_<server>_<tool>` and drops any over 64 characters.

```
VIOLATION: mcp_my-long-plugin-name_internal-orders-service_export_all_orders_as_csv (72 chars):
length 72 exceeds 64-char limit -> fix: set serverKey='ios'
```

**[`ssh_env_guard.sh`](scripts/ssh_env_guard.sh)** keeps login banners from breaking tools that read your
environment over SSH. Paste its lines near the top of your `.bashrc` or `.zshrc`, below any exports those
tools need: a non-interactive shell stops reading there. Don't source it as a separate file: that only
returns from the snippet.

## Limits

- Redaction is **best-effort pattern matching, not a DLP boundary**. Only expose trusted tools whose unredacted results the caller may receive.
- It handles plain JSON responses. Event streams and MCP sessions are not supported.
- `readOnlyHint` is a hint from the server behind it, not a security boundary. Only list tools you have checked yourself.

## Read more

[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Report a security problem](SECURITY.md)

## License

This revision is source-available under [MIT + NO CLAUDE (MITNC-1.0)](LICENSE), not MIT. Earlier copies distributed under MIT remain under their original terms.
