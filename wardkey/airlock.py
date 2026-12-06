#!/usr/bin/env python3
"""Upstream MCP Cloud Airlock — Zero-Trust Streamable-HTTP MCP Proxy for Cloud Remote Agents.

Designed to sit on `edge-host` (`127.0.0.1:8094` -> upstream Upstream MCP `127.0.0.1:8080`)
behind **Cloudflare Tunnel + Cloudflare Access Service Tokens** (or **Pangolin**
`fosrl/pangolin` Newt zero-trust tunnel).

Security invariants (Ponytail + MCP 2026-07-28 fail-closed proxy):
1. Constant-time dual-layer authentication:
   - Ingress Zero-Trust token (`CF-Access-Client-Id` + `CF-Access-Client-Secret`,
     or `X-Pangolin-Token-Id` + `X-Pangolin-Token-Secret`)
   - Application-layer `Authorization: Bearer <secret>` (plus optional timestamped
     HMAC-SHA256 `X-Wardkey-Signature: v1=<ts>:<hex>` replay-window verification)
   All secret comparisons hash both sides with SHA-256 before `hmac.compare_digest`
   so neither prefix nor secret length leaks via timing.
2. Fail-closed MCP 2026-07-28 tool & annotation gate (`mcp_allowlist.json`):
   - Rejects JSON-RPC batch arrays and unknown RPC methods.
   - Enforces MCP 2026-07-28 default annotation rule: omitted `annotations` default
     to `readOnlyHint=False, destructiveHint=True` -> BLOCKED.
   - Blocks all host shell, firewall/VPN, physical IoT/microgrid/printer/lock,
     and privileged mutation tools by default.
   - Pins `board_post` / `board_ack` caller attribution to `mcp:wardkey:remote-agent`
     and bounds recipient + payload size.
3. Recursive Egress Scrubber:
   - Redacts 1Password (`ops_*`, `A3-*`), Tailscale (`tskey-*` & `100.64/10` IPs),
     RFC1918 LAN IPs (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`), GitHub PATs,
     Cloudflare/API keys, and `.env` secrets before any byte leaves the host.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8094
DEFAULT_UPSTREAM_URL = "http://localhost:8080/mcp"
MAX_HEADER_BYTES = 32 * 1024
MAX_ALLOWLIST_BYTES = 512 * 1024
HMAC_CLOCK_SKEW_SECONDS = 300

# Egress scrubbing patterns (compiled once at import time)
_SCRUB_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # 1Password Service Account tokens (`ops_...`) & Secret Keys (`A3-XXXXXX-...`)
    (re.compile(r"\bops_[A-Za-z0-9+/=_-]{16,}\b"), "[REDACTED:1PASSWORD_SA]"),
    (re.compile(r"\bA3-[A-Z0-9]{6}-[A-Z0-9-]{11,}\b"), "[REDACTED:1PASSWORD_KEY]"),
    # Tailscale auth/API/OAuth keys & 100.64.x.x/10 CGNAT addresses
    (
        re.compile(r"\btskey-(?:auth|api|client|webhook)-[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED:TAILSCALE_KEY]",
    ),
    (
        re.compile(
            r"(?<![0-9.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"
        ),
        "[REDACTED:TAILSCALE_IP]",
    ),
    # RFC1918 private LAN addresses (192.168.0.0/16)
    (
        re.compile(
            r"(?<![0-9.])192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"
        ),
        "[REDACTED:LAN_IP]",
    ),
    (
        re.compile(
            r"(?<![0-9.])10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"
        ),
        "[REDACTED:LAN_IP]",
    ),
    (
        re.compile(
            r"(?<![0-9.])172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"
        ),
        "[REDACTED:LAN_IP]",
    ),
    # GitHub tokens & PATs
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    # LLM / Cloud provider keys
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{18,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\bxai-[A-Za-z0-9_-]{18,}\b"), "[REDACTED:API_KEY]"),
    # Authorization Bearer tokens in logs/headers (ignoring ${ENV_VAR} & [REDACTED:...])
    (
        re.compile(r"(?i)\bBearer\s+(?!\$\{[A-Z0-9_]+\}|\[REDACTED:)[A-Za-z0-9._~+/=-]{16,}"),
        "Bearer [REDACTED:TOKEN]",
    ),
    # Generic key=value / JSON secret assignments (ignoring ${ENV_VAR}, <placeholder>, & [REDACTED:...])
    (
        re.compile(
            r"(?i)(\"?\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|cloudflare[_-]?token|password|passwd)\b\"?\s*[:=]\s*\"?)(?!\$\{[A-Z0-9_]+\}|<[A-Za-z0-9_./-]+>|\[REDACTED:)([^\"'\s,}]{8,})"
        ),
        r"\1[REDACTED:SECRET]",
    ),
)


def constant_time_equals(provided: str | None, expected: str | None) -> bool:
    """Compare two secrets in constant time without leaking length."""
    if not provided or not expected:
        return False
    digest_a = hashlib.sha256(provided.encode("utf-8")).digest()
    digest_b = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(digest_a, digest_b)


def compute_request_hmac(secret: str, timestamp_str: str, raw_body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), digestmod=hashlib.sha256)
    mac.update(timestamp_str.encode("utf-8"))
    mac.update(b".")
    mac.update(raw_body)
    return mac.hexdigest()


def verify_request_hmac(
    secret: str,
    signature_header: str,
    raw_body: bytes,
    now_epoch: float | None = None,
) -> tuple[bool, str]:
    """Verify `v1=<unix_ts>:<hex_hmac_sha256>` within ±300s replay window."""
    if not signature_header.startswith("v1="):
        return False, "malformed X-Wardkey-Signature prefix"
    rest = signature_header[3:]
    ts_str, sep, provided_hex = rest.partition(":")
    if not sep or not ts_str.isdigit() or len(provided_hex) != 64:
        return False, "malformed X-Wardkey-Signature timestamp/digest"

    now = now_epoch if now_epoch is not None else time.time()
    ts_val = int(ts_str)
    if abs(now - ts_val) > HMAC_CLOCK_SKEW_SECONDS:
        return False, "X-Wardkey-Signature outside 300s replay window"

    expected_hex = compute_request_hmac(secret, ts_str, raw_body)
    if not hmac.compare_digest(provided_hex.lower(), expected_hex.lower()):
        return False, "X-Wardkey-Signature HMAC mismatch"
    return True, "ok"


def scrub_egress_text(text: str) -> str:
    scrubbed = text
    for pattern, replacement in _SCRUB_RULES:
        scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed


def scrub_egress(value: Any) -> Any:
    """Recursively scrub secrets and internal LAN/Tailscale IPs from JSON values."""
    if isinstance(value, str):
        return scrub_egress_text(value)
    if isinstance(value, list):
        return [scrub_egress(item) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            scrubbed_key = scrub_egress_text(key_str)
            if re.search(
                r"(?i)^(?:client_secret|api_key|private_key|auth_token|cf_access_client_secret)$",
                key_str,
            ):
                cleaned[scrubbed_key] = "[REDACTED:SECRET]"
            else:
                cleaned[scrubbed_key] = scrub_egress(v)
        return cleaned
    return value


def load_allowlist_nofollow(path: Path) -> dict[str, Any]:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"allowlist is not a regular file: {path}")
        if st.st_size > MAX_ALLOWLIST_BYTES:
            raise ValueError(f"allowlist exceeds {MAX_ALLOWLIST_BYTES} bytes: {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_ALLOWLIST_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    cfg = json.loads(raw.decode("utf-8"))
    if not isinstance(cfg, dict) or cfg.get("defaultDecision") != "deny":
        raise ValueError("allowlist MUST be a JSON object with defaultDecision == 'deny'")
    if not isinstance(cfg.get("allowedTools"), dict):
        raise ValueError("allowlist missing 'allowedTools' map")
    return cfg


@dataclass
class AirlockConfig:
    upstream_url: str
    allowlist: dict[str, Any]
    bearer_secret: str
    cf_client_id: str = ""
    cf_client_secret: str = ""
    pangolin_token_id: str = ""
    pangolin_token_secret: str = ""
    ingress_mode: str = "cloudflare"  # "cloudflare" | "pangolin" | "either"
    require_hmac_signature: bool = False
    upstream_timeout_sec: float = 10.0
    tool_annotation_cache: dict[str, dict[str, Any]] = field(default_factory=dict)


def verify_airlock_headers(
    headers: Mapping[str, str],
    raw_body: bytes,
    config: AirlockConfig,
    now_epoch: float | None = None,
) -> tuple[bool, int, str]:
    """Verify Zero-Trust ingress headers + Bearer secret (+ optional body HMAC)."""
    lower_headers = {k.lower(): v for k, v in headers.items()}

    cf_ok = bool(config.cf_client_id and config.cf_client_secret) and (
        constant_time_equals(lower_headers.get("cf-access-client-id"), config.cf_client_id)
        and constant_time_equals(
            lower_headers.get("cf-access-client-secret"), config.cf_client_secret
        )
    )
    pangolin_ok = bool(config.pangolin_token_id and config.pangolin_token_secret) and (
        constant_time_equals(
            lower_headers.get("x-pangolin-token-id"), config.pangolin_token_id
        )
        and constant_time_equals(
            lower_headers.get("x-pangolin-token-secret"), config.pangolin_token_secret
        )
    )

    if config.ingress_mode == "cloudflare" and not cf_ok:
        return False, 401, "missing or invalid Cloudflare Access Service Token headers"
    if config.ingress_mode == "pangolin" and not pangolin_ok:
        return False, 401, "missing or invalid Pangolin Zero-Trust headers"
    if config.ingress_mode == "either" and not (cf_ok or pangolin_ok):
        return False, 401, "missing or invalid Zero-Trust ingress Service Token headers"
    if config.ingress_mode not in ("cloudflare", "pangolin", "either"):
        return False, 500, "invalid ingress_mode configuration"

    auth_hdr = lower_headers.get("authorization", "")
    if not auth_hdr.startswith("Bearer "):
        return False, 401, "missing Authorization: Bearer header"
    bearer_token = auth_hdr[len("Bearer ") :].strip()
    if not constant_time_equals(bearer_token, config.bearer_secret):
        return False, 403, "invalid Authorization Bearer credential"

    sig_hdr = lower_headers.get("x-wardkey-signature")
    if config.require_hmac_signature or sig_hdr is not None:
        if not sig_hdr:
            return False, 403, "missing required X-Wardkey-Signature HMAC header"
        sig_ok, sig_reason = verify_request_hmac(
            config.bearer_secret, sig_hdr, raw_body, now_epoch=now_epoch
        )
        if not sig_ok:
            return False, 403, sig_reason

    return True, 200, "ok"


def is_tool_permitted_by_policy(
    tool_name: str,
    upstream_annotations: Mapping[str, Any] | None,
    allowlist: Mapping[str, Any],
) -> tuple[bool, str]:
    """Evaluate tool name + MCP 2026-07-28 annotations fail-closed."""
    lowered = tool_name.lower()
    for deny_pat in allowlist.get("hardDenyPatterns", []):
        if str(deny_pat).lower() in lowered:
            return False, f"tool '{tool_name}' matched hardDenyPattern '{deny_pat}'"

    allowed_tools = allowlist.get("allowedTools", {})
    rule = allowed_tools.get(tool_name)
    if not isinstance(rule, dict):
        return False, f"tool '{tool_name}' is not in fail-closed allowedTools"

    # Per MCP 2026-07-28 spec: omitted or non-boolean hints fail closed (readOnlyHint=False, destructiveHint=True)
    ann = upstream_annotations if isinstance(upstream_annotations, Mapping) else {}
    raw_ro = ann.get("readOnlyHint")
    raw_dest = ann.get("destructiveHint")
    read_only_hint = raw_ro is True
    destructive_hint = raw_dest is not False

    if allowlist.get("enforceReadOnlyAnnotations", True):
        if rule.get("requireReadOnlyHint", True):
            if not read_only_hint or destructive_hint:
                return (
                    False,
                    f"tool '{tool_name}' blocked: upstream annotations lack readOnlyHint=true/destructiveHint=false",
                )
        elif rule.get("requireNonDestructive", True) and destructive_hint:
            return (
                False,
                f"tool '{tool_name}' blocked: upstream destructiveHint is true (or omitted)",
            )

    return True, "ok"


def sanitize_and_validate_tool_call(
    tool_name: str,
    arguments: Any,
    rpc_id: Any,
    config: AirlockConfig,
) -> tuple[bool, str, dict[str, Any]]:
    """Validate `tools/call` against allowlist, upstream annotations, and argument bounds."""
    if not isinstance(arguments, dict):
        return False, "tool arguments must be a JSON object", {}

    cached_ann = config.tool_annotation_cache.get(tool_name)
    # If annotations haven't been cached yet, fetch upstream `tools/list` once to verify
    if cached_ann is None:
        refresh_annotation_cache(config)
        cached_ann = config.tool_annotation_cache.get(tool_name)

    ok, reason = is_tool_permitted_by_policy(tool_name, cached_ann, config.allowlist)
    if not ok:
        return False, reason, {}

    rule = config.allowlist["allowedTools"][tool_name]
    sanitized = dict(arguments)
    pinned_actor = str(config.allowlist.get("pinnedCloudActor", "mcp:wardkey:remote-agent"))
    max_chars = int(config.allowlist.get("maxMessageChars", 8000))

    if rule.get("mode") == "bounded_a2a_write":
        # Pin caller identity so remote agents can never impersonate local operators
        sanitized["actor"] = pinned_actor
        if tool_name == "board_post":
            recipient = str(sanitized.get("to", "main")).strip().lstrip("@").lower()
            allowed_recipients = {
                str(r).lower() for r in config.allowlist.get("allowedA2ARecipients", ["main"])
            }
            if recipient not in allowed_recipients:
                return False, f"recipient '{recipient}' is not in allowedA2ARecipients", {}
            sanitized["to"] = recipient

            msg = sanitized.get("message", "")
            if not isinstance(msg, str) or not msg.strip():
                return False, "board_post requires non-empty string 'message'", {}
            if len(msg) > max_chars:
                return False, f"board_post message exceeds {max_chars} chars", {}
            sanitized["message"] = scrub_egress_text(msg)
            if not sanitized.get("idempotency_key"):
                digest = hashlib.sha256(
                    f"{rpc_id}:{recipient}:{sanitized['message']}".encode("utf-8")
                ).hexdigest()[:16]
                sanitized["idempotency_key"] = f"airlock-{digest}"
        elif tool_name == "board_ack":
            sanitized["inbox"] = pinned_actor

    return True, "ok", sanitized


def _post_upstream_json(
    upstream_url: str,
    payload: Mapping[str, Any],
    timeout_sec: float,
    extra_headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    raw = json.dumps(payload).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "X-Wardkey-Airlock": "cloud-remote-v1",
        "X-Wardkey-Caller": "mcp:wardkey:remote-agent",
    }
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(upstream_url, data=raw, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        resp_bytes = resp.read(2 * 1024 * 1024)
    parsed = json.loads(resp_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("upstream MCP server returned non-object JSON")
    return parsed


def refresh_annotation_cache(config: AirlockConfig) -> None:
    """Fetch upstream `tools/list` to populate verified MCP 2026-07-28 annotations."""
    probe = {"jsonrpc": "2.0", "id": "airlock-ann-sync", "method": "tools/list", "params": {}}
    try:
        upstream_resp = _post_upstream_json(
            config.upstream_url, probe, timeout_sec=config.upstream_timeout_sec
        )
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return
    tools = upstream_resp.get("result", {}).get("tools", [])
    if isinstance(tools, list):
        new_cache: dict[str, dict[str, Any]] = {}
        for item in tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                ann = item.get("annotations")
                new_cache[item["name"]] = dict(ann) if isinstance(ann, dict) else {}
        config.tool_annotation_cache = new_cache


def process_mcp_jsonrpc(
    payload: Any,
    config: AirlockConfig,
    caller_meta: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    """Process one JSON-RPC 2.0 request fail-closed and return `(http_status, scrubbed_body)`."""
    # Reject JSON-RPC batch arrays to prevent batch policy smuggling
    if isinstance(payload, list):
        return 400, {
            "jsonrpc": "2.0",
            "id": None,
            "error": {
                "code": -32600,
                "message": "JSON-RPC batch arrays are disabled on Upstream MCP Cloud Airlock",
            },
        }
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        return 400, {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request object"},
        }

    rpc_id = payload.get("id")
    method = payload.get("method")
    if not isinstance(method, str) or method not in config.allowlist.get(
        "allowedJsonRpcMethods", []
    ):
        return 403, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32601,
                "message": f"Method '{method}' is not permitted by Upstream MCP Cloud Airlock",
            },
        }

    # MCP notifications carry no `id` and expect 202 Accepted
    if method == "notifications/initialized" and "id" not in payload:
        return 202, None

    if method == "ping":
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {}}

    forward_headers: dict[str, str] = {}
    if caller_meta:
        if caller_meta.get("user-agent"):
            forward_headers["X-Forwarded-User-Agent"] = caller_meta["user-agent"][:200]

    if method == "tools/list":
        try:
            upstream = _post_upstream_json(
                config.upstream_url,
                payload,
                timeout_sec=config.upstream_timeout_sec,
                extra_headers=forward_headers,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return 502, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32002,
                    "message": scrub_egress_text(f"Upstream Upstream MCP unreachable: {exc}"),
                },
            }

        raw_tools = upstream.get("result", {}).get("tools", [])
        filtered_tools: list[dict[str, Any]] = []
        new_cache: dict[str, dict[str, Any]] = {}
        if isinstance(raw_tools, list):
            for tool in raw_tools:
                if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                    continue
                tname = tool["name"]
                ann = tool.get("annotations")
                ann_dict = dict(ann) if isinstance(ann, dict) else {}
                new_cache[tname] = ann_dict
                ok, _ = is_tool_permitted_by_policy(tname, ann_dict, config.allowlist)
                if ok:
                    filtered_tools.append(tool)
        config.tool_annotation_cache = new_cache
        upstream_result = dict(upstream.get("result", {}))
        upstream_result["tools"] = filtered_tools
        return 200, scrub_egress({"jsonrpc": "2.0", "id": rpc_id, "result": upstream_result})

    if method == "tools/call":
        params = payload.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return 400, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32602, "message": "Missing string params.name"},
            }
        tool_name = params["name"]
        ok, reason, sanitized_args = sanitize_and_validate_tool_call(
            tool_name, params.get("arguments", {}), rpc_id, config
        )
        if not ok:
            return 403, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32003,
                    "message": f"Upstream MCP Cloud Airlock policy denied '{tool_name}': {reason}",
                },
            }

        forwarded_payload = {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": sanitized_args},
        }
        try:
            upstream = _post_upstream_json(
                config.upstream_url,
                forwarded_payload,
                timeout_sec=config.upstream_timeout_sec,
                extra_headers=forward_headers,
            )
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return 502, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32002,
                    "message": scrub_egress_text(f"Upstream Upstream MCP call failed: {exc}"),
                },
            }
        return 200, scrub_egress(upstream)

    # initialize / resources/list / resources/read
    try:
        upstream = _post_upstream_json(
            config.upstream_url,
            payload,
            timeout_sec=config.upstream_timeout_sec,
            extra_headers=forward_headers,
        )
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return 502, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32002,
                "message": scrub_egress_text(f"Upstream Upstream MCP error: {exc}"),
            },
        }
    return 200, scrub_egress(upstream)


_HTTP_STATUS_TEXT = {
    200: "OK",
    202: "Accepted",
    204: "No Content",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Payload Too Large",
    415: "Unsupported Media Type",
    500: "Internal Server Error",
    502: "Bad Gateway",
}


class AirlockAsyncServer:
    """Minimal production-hardened asyncio HTTP/1.1 server for Streamable-HTTP MCP."""

    def __init__(self, config: AirlockConfig, host: str = DEFAULT_BIND_HOST, port: int = DEFAULT_BIND_PORT) -> None:
        self.config = config
        self.host = host
        self.port = port
        self._server: asyncio.Server | None = None

    @property
    def bound_port(self) -> int:
        if not self._server or not self._server.sockets:
            return self.port
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        body: Mapping[str, Any] | None,
    ) -> None:
        reason = _HTTP_STATUS_TEXT.get(status, "OK")
        payload_bytes = json.dumps(body, sort_keys=True).encode("utf-8") if body is not None else b""
        headers = [
            f"HTTP/1.1 {status} {reason}",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(payload_bytes)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Connection: close",
            "",
            "",
        ]
        writer.write("\r\n".join(headers).encode("ascii") + payload_bytes)
        await writer.drain()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            if len(raw_head) > MAX_HEADER_BYTES:
                await self._send_json(writer, 400, {"error": "headers too large"})
                return

            head_lines = raw_head.decode("iso-8859-1").split("\r\n")
            req_line = head_lines[0].split(" ")
            if len(req_line) < 2:
                await self._send_json(writer, 400, {"error": "malformed request line"})
                return
            http_method, req_path = req_line[0].upper(), req_line[1].split("?", 1)[0]

            headers: dict[str, str] = {}
            for line in head_lines[1:]:
                if not line:
                    continue
                k, sep, v = line.partition(":")
                if sep:
                    headers[k.strip().lower()] = v.strip()

            if http_method == "GET" and req_path == "/healthz":
                await self._send_json(
                    writer,
                    200,
                    {"ok": True, "service": "wardkey-airlock", "posture": "fail-closed"},
                )
                return

            if req_path != "/mcp":
                await self._send_json(writer, 404, {"error": "not found"})
                return

            max_bytes = int(self.config.allowlist.get("maxRequestBytes", 262144))
            content_len_str = headers.get("content-length", "0")
            if not content_len_str.isdigit():
                await self._send_json(writer, 400, {"error": "invalid Content-Length"})
                return
            content_len = int(content_len_str)
            if content_len > max_bytes:
                await self._send_json(writer, 413, {"error": "request body exceeds cap"})
                return

            raw_body = await asyncio.wait_for(reader.readexactly(content_len), timeout=10.0) if content_len > 0 else b""

            auth_ok, auth_status, auth_reason = verify_airlock_headers(
                headers, raw_body, self.config
            )
            if not auth_ok:
                await self._send_json(
                    writer,
                    auth_status,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32001, "message": auth_reason},
                    },
                )
                return

            if http_method == "DELETE":
                await self._send_json(writer, 204, None)
                return
            if http_method != "POST":
                await self._send_json(writer, 405, {"error": "POST required for /mcp"})
                return

            ctype = headers.get("content-type", "")
            if "application/json" not in ctype.lower():
                await self._send_json(writer, 415, {"error": "Content-Type must be application/json"})
                return

            try:
                parsed_json = json.loads(raw_body.decode("utf-8"))
            except ValueError:
                await self._send_json(
                    writer,
                    400,
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                )
                return

            status, resp_obj = await asyncio.to_thread(
                process_mcp_jsonrpc, parsed_json, self.config, headers
            )
            await self._send_json(writer, status, resp_obj)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
            try:
                await self._send_json(writer, 400, {"error": "incomplete or oversized HTTP stream"})
            except OSError:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


def build_config_from_env(allowlist_path: Path, upstream_url: str, ingress_mode: str) -> AirlockConfig:
    bearer = os.environ.get("WARDKEY_AIRLOCK_BEARER_TOKEN", "").strip()
    if len(bearer) < 24:
        raise ValueError(
            "WARDKEY_AIRLOCK_BEARER_TOKEN must be set (>= 24 chars) before starting Upstream MCP Cloud Airlock"
        )
    cf_id = os.environ.get("CF_ACCESS_CLIENT_ID", "").strip()
    cf_secret = os.environ.get("CF_ACCESS_CLIENT_SECRET", "").strip()
    pg_id = os.environ.get("PANGOLIN_TOKEN_ID", "").strip()
    pg_secret = os.environ.get("PANGOLIN_TOKEN_SECRET", "").strip()

    if ingress_mode == "cloudflare" and (not cf_id or not cf_secret):
        raise ValueError("CF_ACCESS_CLIENT_ID and CF_ACCESS_CLIENT_SECRET are required in cloudflare mode")
    if ingress_mode == "pangolin" and (not pg_id or not pg_secret):
        raise ValueError("PANGOLIN_TOKEN_ID and PANGOLIN_TOKEN_SECRET are required in pangolin mode")

    allowlist = load_allowlist_nofollow(allowlist_path)
    return AirlockConfig(
        upstream_url=upstream_url,
        allowlist=allowlist,
        bearer_secret=bearer,
        cf_client_id=cf_id,
        cf_client_secret=cf_secret,
        pangolin_token_id=pg_id,
        pangolin_token_secret=pg_secret,
        ingress_mode=ingress_mode,
        require_hmac_signature=os.environ.get("WARDKEY_AIRLOCK_REQUIRE_HMAC", "0") == "1",
    )


async def _serve_forever(server: AirlockAsyncServer) -> None:
    await server.start()
    print(
        f"[wardkey-airlock] listening on http://{server.host}:{server.bound_port}/mcp "
        f"(upstream={server.config.upstream_url}, mode={server.config.ingress_mode}, default=deny)",
        flush=True,
    )
    assert server._server is not None
    async with server._server:
        await server._server.serve_forever()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Upstream MCP Cloud Airlock — Zero-Trust MCP proxy for Antigravity Cloud Remote Agents."
    )
    parser.add_argument("--bind-host", default=DEFAULT_BIND_HOST)
    parser.add_argument("--bind-port", type=int, default=DEFAULT_BIND_PORT)
    parser.add_argument(
        "--upstream-url",
        default=os.environ.get("WARDKEY_UPSTREAM_URL", DEFAULT_UPSTREAM_URL),
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path(__file__).resolve().parent / "mcp_allowlist.json",
    )
    parser.add_argument(
        "--ingress-mode",
        choices=("cloudflare", "pangolin", "either"),
        default=os.environ.get("WARDKEY_AIRLOCK_INGRESS_MODE", "cloudflare"),
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate allowlist schema without starting listener",
    )
    args = parser.parse_args(argv)

    if args.check_config:
        allowlist = load_allowlist_nofollow(args.allowlist)
        print(
            json.dumps(
                {
                    "ok": True,
                    "policy": allowlist.get("policyName"),
                    "defaultDecision": allowlist.get("defaultDecision"),
                    "allowedTools": len(allowlist.get("allowedTools", {})),
                    "hardDenyPatterns": len(allowlist.get("hardDenyPatterns", [])),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    cfg = build_config_from_env(args.allowlist, args.upstream_url, args.ingress_mode)
    srv = AirlockAsyncServer(cfg, host=args.bind_host, port=args.bind_port)
    try:
        asyncio.run(_serve_forever(srv))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
