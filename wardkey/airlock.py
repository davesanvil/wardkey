#!/usr/bin/env python3
"""JSON-response MCP airlock. No SSE or session support.

The allowlist and fresh tool annotations control access. Egress filtering is
best-effort pattern redaction, not a DLP boundary. Optional v1 signatures
check body and timestamp with the bearer, not uniqueness or request routing.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import stat
import sys
import time
import urllib.error
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from wardkey._http import post

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8094
DEFAULT_UPSTREAM_URL = "http://localhost:8080/mcp"
MAX_HEADER_BYTES = 32 * 1024
MAX_ALLOWLIST_BYTES = 512 * 1024
HMAC_CLOCK_SKEW_SECONDS = 300

# Escape sequences (serialized text, URL encoding, terminal colour) can end in an
# alphanumeric character, so a token or address may start right after one.
_ESC = (
    r"(?<=\\[abfnrtv0-7])|(?<=\\[0-7]{3})|(?<=\\x[0-9a-fA-F]{2})|(?<=\\u[0-9a-fA-F]{4})"
    r"|(?<=\\U[0-9a-fA-F]{8})|(?<=%[0-9a-fA-F]{2})"
    r"|(?<=[\[;][A-Za-z])|(?<=[\[;][0-9][A-Za-z])|(?<=[\[;][0-9]{2}[A-Za-z])|(?<=[\[;][0-9]{3}[A-Za-z])"
)
# Other terminal codes have no fixed length, which a lookbehind needs. While
# scrubbing, a noncharacter marks where each one ends.
_BREAK = "\ufdd0"
_TERMINAL = re.compile(
    r"(?:\[|%1[bB]%5[bB]|\x9b)(?:[0-9;:?]|%3[abfABF])*[0-9](?!(?i:auth))(?:[A-Za-z]| q)"
    r"|(?:%1[bB]%5[bB]|\x9b)[HJKm]"
    r"|(?:\x1b|\\(?:(?:x|u00)1[bB]|0?33|e)|%1[bB])(?:\(|%28)(?:0|B(?!earer|asic))"
)
_B = rf"(?:(?<![A-Za-z0-9])|{_ESC})"
_GAP = r"(?:\s|\\+[nrt]|%20)"

# Egress scrubbing patterns (compiled once at import time)
_SCRUB_RULES: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = tuple(
    (re.compile(pattern), replacement) for pattern, replacement in (
        # 1Password Service Account tokens (`ops_...`) & Secret Keys (`A3-XXXXXX-...`)
        (_B + r"ops_[A-Za-z0-9+/=_-]{16,}", "[REDACTED:1PASSWORD_SA]"),
        (_B + r"A3-[A-Z0-9]{6}-[A-Z0-9-]{11,}", "[REDACTED:1PASSWORD_KEY]"),
        # Tailscale keys of every type
        (_B + r"tskey-[a-z]+-[A-Za-z0-9_-]{8,}", "[REDACTED:TAILSCALE_KEY]"),
        # GitHub tokens & PATs
        (_B + r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}", "[REDACTED:GITHUB_TOKEN]"),
        (_B + r"github_pat_[A-Za-z0-9_]{20,}", "[REDACTED:GITHUB_TOKEN]"),
        # LLM / Cloud provider keys
        # (but not the words in `[ask-me-anything-...`)
        (_B + r"(?!(?<=[\[;][Aa])sk-[a-z]+-[a-z]+-)sk-(?:proj-|ant-)?[A-Za-z0-9_-]{18,}", "[REDACTED:API_KEY]"),
        (_B + r"xai-[A-Za-z0-9_-]{18,}", "[REDACTED:API_KEY]"),
        (_B + r"AIza[A-Za-z0-9_-]{30,}", "[REDACTED:API_KEY]"),
        # Authorization Bearer/Basic values (ignoring ${ENV_VAR} & [REDACTED:...])
        (
            r"(?i)" + _B + r"Bearer" + _GAP + r"+(?!\$\{[A-Z0-9_]+\}|\[REDACTED:)[A-Za-z0-9._~+/=-]{16,}",
            "Bearer [REDACTED:TOKEN]",
        ),
        (
            r"(?i)(Authorization(?:\\*[\"'])?" + _GAP + r"*[:=]" + _GAP + r"*(?:\\*[\"'])?Basic"
            + _GAP + r"+)[A-Za-z0-9+/_=-]+",
            r"\1[REDACTED:TOKEN]",
        ),
        # Passwords embedded in URLs, but not `host:port` before a quote or a serialized line
        # break; and long random-looking user names, which are usually tokens
        (
            r"(?:(?<=://)|(?<=:\\/\\/))(?:[^/\s\"'?#:@]*:(?![0-9]{1,5}(?:\\+[nrt]|'))[^/\s\"?#]*"
            r"|(?=[^/\s\"'?#:@]*[0-9])(?=[^/\s\"'?#:@]*[A-Za-z0-9]{20})[^/\s\"'?#:@]+)@",
            "[REDACTED:URL_CREDENTIALS]@",
        ),
        (_B + r"(?:AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}(?![A-Z0-9]))", "[REDACTED:AWS]"),
        (_B + r"(?:xoxb-[A-Za-z0-9-]+|(?:xox[acdeoprs]|xapp)-[A-Za-z0-9%-]{8,})", "[REDACTED:SLACK]"),
        (_B + r"eyJ[\w-]*+(\.[\w-]+\.[\w-]*)?", lambda m: "[REDACTED:JWT]" if m[1] else m[0]),
    )
)
_BASIC = re.compile(_B + r"(Basic" + _GAP + r"+)([A-Za-z0-9+/]{8,}={0,2})")

_SECRET = r"(?:pass(?:word|wd)?|secret|token|api[_.-]?key|private[_.-]?key|credential)"
_SECRET_KEY = re.compile(_SECRET, re.I)
# The key may start a word or end a camelCase name; its quotes may be escaped.
# Paging tokens are not secrets, and neither is the value of a flag such as `hasSecret`.
_CAMEL = (
    r"(?P<camel>(?-i:(?<=[A-Za-z0-9])(?=Password|PASSWORD|Passwd|PASSWD|Secret|Credential"
    r"|A(?:pi|PI)[_-]?Key|Private[_-]?Key|(?<![Pp]age)(?<![Nn]ext)(?<![Ss]ync)(?<![Cc]ursor)"
    r"(?<![Rr]esume)(?<![Cc]ontinuation)Token)))"
)
_FLAG = re.compile(r"""(?i)(?:true|false|null)[\\"')\]]*(?=[\s,;}]|\Z)""")  # the whole value, not a prefix
_ASSIGN = re.compile(
    rf"(?i)(?:{_B}|{_CAMEL})(?:client|access|cloudflare)?[_-]?{_SECRET}"
    rf"""(?:(?:[_-]?access)?[_-]?key)?(?:\\+u0022|\\*["'])?{_GAP}*(?:[:=]|%3[ad]){_GAP}*"""
)
_OPEN_QUOTE = re.compile(r"""\\+u0022|\\*["']""")
_SCHEME = re.compile(rf"(?i)(?:Bearer|Basic){_GAP}+")
_PEM = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----")
_V4 = re.compile(rf"(?:(?<![0-9])(?<![0-9]\.)|{_ESC})(?:[0-9]{{1,3}}\.){{3}}[0-9]{{1,3}}(?!\d)(?!\.\d)")
_V6 = re.compile(rf"(?:(?<![a-fA-F0-9:])|(?<=[a-fA-F0-9]{{5}}:)|{_ESC})[a-fA-F0-9]{{0,4}}:[a-fA-F0-9:.]{{1,44}}")
_ULA = ipaddress.IPv6Network("fc00::/7")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_LAN = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _private_tag(token: str) -> str:
    if re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", token):
        token = ".".join(str(int(part)) for part in token.split("."))  # drop zero padding
    try:
        addr = ipaddress.ip_address(token)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT:
            return "[REDACTED:TAILSCALE_IP]"
        private = any(addr in net for net in _LAN)
    else:
        private = addr.ipv4_mapped is not None or addr in _ULA
    return "[REDACTED:LAN_IP]" if private or addr.is_loopback or addr.is_link_local else ""


def _address(match: re.Match[str]) -> str:
    token = match[0].rstrip(".")
    label = ""
    # A label's colon or a sentence's colon is not part of the address.
    if token.startswith(":") and (not token.startswith("::") or token.startswith(":::")):
        label, token = ":", token[1:]
    if token.endswith(":") and not token.endswith("::"):
        token = token[:-1]
    tail = match[0][len(label) + len(token):]
    while not (tag := _private_tag(token)):
        # Global addresses start with 2 or 3, so a first group that starts with a
        # letter may be a label such as `db:`.
        head, _, rest = token.partition(":")
        if not rest or not head[:1].isalpha():
            return match[0]
        label, token = f"{label}{head}:", rest
    return label + tag + tail


def _redact_fields(text: str) -> str:
    parts: list[str] = []
    start = 0
    while match := _ASSIGN.search(text, start):
        i = match.end()
        parts.append(text[start:i])
        if match["camel"] is not None and _FLAG.match(text, i):
            start = i
            continue
        if opening := _OPEN_QUOTE.match(text, i):
            # `depth` backslashes before the quote: the value is serialized text.
            # Its closing quote has the same escaping level.
            quote = opening[0].lstrip("\\")
            depth = len(opening[0]) - len(quote)
            i = opening.end()
            while (end := text.find(quote, i)) >= 0:
                run = end
                while text[run - 1] == "\\":
                    run -= 1
                i = end + len(quote)
                if (end - run) % (2 * depth + 2) == depth:
                    break
            else:
                i = len(text)
        else:
            if scheme := _SCHEME.match(text, i):
                i = scheme.end()  # the value is the credential, not the scheme word
            while i < len(text) and text[i] not in ",;}" and not text[i].isspace():
                i += 1
        parts.append("[REDACTED:SECRET]")
        start = i
    return "".join(parts) + text[start:]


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
    """Verify `v1=<unix_ts>:<hex_hmac_sha256>` within ±300s clock skew (does not prevent replay)."""
    if not signature_header.startswith("v1="):
        return False, "malformed X-Wardkey-Signature prefix"
    rest = signature_header[3:]
    ts_str, sep, provided_hex = rest.partition(":")
    if not sep or not re.fullmatch("[0-9]{1,12}", ts_str) or not re.fullmatch("[a-fA-F0-9]{64}", provided_hex):
        return False, "malformed X-Wardkey-Signature timestamp/digest"

    now = now_epoch if now_epoch is not None else time.time()
    ts_val = int(ts_str)
    if abs(now - ts_val) > HMAC_CLOCK_SKEW_SECONDS:
        return False, "Signature timestamp outside 300s clock skew (possible replay)"

    expected_hex = compute_request_hmac(secret, ts_str, raw_body)
    if not hmac.compare_digest(provided_hex.lower(), expected_hex.lower()):
        return False, "X-Wardkey-Signature HMAC mismatch"
    return True, "ok"


def _basic(match: re.Match[str]) -> str:
    """Redact a bare `Basic` value only when it decodes to printable `user:password`."""
    try:
        pair = base64.b64decode(match[2] + "=" * (-len(match[2]) % 4), validate=True).decode("utf-8")
    except ValueError:
        return match[0]
    return match[1] + "[REDACTED:TOKEN]" if ":" in pair and pair.isprintable() else match[0]


def scrub_egress_text(text: str) -> str:
    text = _TERMINAL.sub(rf"\g<0>{_BREAK}", text.replace(_BREAK, "\ufffd"))
    parts: list[str] = []
    start = 0
    inside = False
    for marker in _PEM.finditer(text):
        if not inside and marker[1] == "BEGIN":
            parts.extend((text[start:marker.start()], "[REDACTED:PEM]"))
            inside = True
        elif inside and marker[1] == "END":
            start = marker.end()
            inside = False
    if not inside:
        parts.append(text[start:])
    scrubbed = _redact_fields("".join(parts))
    for pattern, replacement in _SCRUB_RULES:
        scrubbed = pattern.sub(replacement, scrubbed)
    scrubbed = _BASIC.sub(_basic, scrubbed)
    return _V4.sub(_address, _V6.sub(_address, scrubbed)).replace(_BREAK, "")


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
            if _SECRET_KEY.search(key_str):
                cleaned[scrubbed_key] = "[REDACTED:SECRET]"
            else:
                cleaned[scrubbed_key] = scrub_egress(v)
        return cleaned
    return value


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Refuse objects that another JSON parser could read differently."""
    if (len({key.casefold() for key, _ in pairs}) != len(pairs)
            or any(re.search("[\0\ud800-\udfff]", key) for key, _ in pairs)):
        raise ValueError("ambiguous JSON object keys")
    return dict(pairs)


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
    for key in ("allowedJsonRpcMethods", "allowedResourceUris", "allowedA2ARecipients", "hardDenyPatterns"):
        _string_list(cfg, key)
    for key in ("maxMessageChars", "maxRequestBytes"):
        if key in cfg and (type(cfg[key]) is not int or cfg[key] <= 0):
            raise ValueError(f"invalid {key}")
    if cfg.get("enforceReadOnlyAnnotations", True) is not True:
        raise ValueError("annotation enforcement is required")
    for rule in cfg["allowedTools"].values():
        if not isinstance(rule, dict) or rule.get("mode", "read_only") not in ("read_only", "bounded_a2a_write"):
            raise ValueError("invalid tool rule")
        _string_list(rule, "allowedArgs")
        if rule.get("requireNonDestructive", True) is not True or type(rule.get("requireReadOnlyHint", True)) is not bool:
            raise ValueError("invalid annotation policy")
    return cfg


def _string_list(obj: Mapping[str, Any], key: str) -> list[str]:
    items = obj.get(key, [])
    if not isinstance(items, list) or any(not isinstance(x, str) or not x.strip() for x in items):
        raise ValueError(f"invalid {key}")
    return items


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


def _has_credentials(lower_headers: Mapping[str, str], config: AirlockConfig) -> bool:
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

    ingress = {"cloudflare": cf_ok, "pangolin": pangolin_ok, "either": cf_ok or pangolin_ok}
    auth = lower_headers.get("authorization", "")
    bearer = auth.startswith("Bearer ") and constant_time_equals(auth[7:].strip(), config.bearer_secret)
    return ingress.get(config.ingress_mode, False) and bearer


def _signature_error(headers: Mapping[str, str], body: bytes, config: AirlockConfig,
                     now_epoch: float | None = None) -> str | None:
    signature = headers.get("x-wardkey-signature")
    if signature is None:
        return _MISSING_SIGNATURE if config.require_hmac_signature else None
    valid, reason = verify_request_hmac(config.bearer_secret, signature, body, now_epoch)
    return None if valid else reason


def verify_airlock_headers(
    headers: Mapping[str, str],
    raw_body: bytes,
    config: AirlockConfig,
    now_epoch: float | None = None,
) -> tuple[bool, int, str]:
    lowered = {k.lower(): v for k, v in headers.items()}
    if not _has_credentials(lowered, config):
        return False, 401, "Unauthorized"
    if reason := _signature_error(lowered, raw_body, config, now_epoch):
        return False, 403, reason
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
    if not isinstance(upstream_annotations, Mapping):
        return False, "missing annotations"
    ann = upstream_annotations
    raw_ro = ann.get("readOnlyHint")
    raw_dest = ann.get("destructiveHint")
    read_only_hint = raw_ro is True
    destructive_hint = raw_dest is not False

    bounded = rule.get("mode") == "bounded_a2a_write"
    write_hint = bounded and rule.get("requireReadOnlyHint") is False and raw_ro is False
    if destructive_hint or not (read_only_hint or write_hint):
        return False, "missing required safe tool annotations"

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

    if tool_name not in config.allowlist["allowedTools"]:
        return False, "unknown tool", {}
    annotations = _current_annotations(config, tool_name)
    if annotations is None:
        return False, "no verified annotations", {}
    ok, reason = is_tool_permitted_by_policy(tool_name, annotations, config.allowlist)
    if not ok:
        return False, reason, {}

    rule = config.allowlist["allowedTools"][tool_name]
    sanitized = dict(arguments)
    pinned_actor = str(config.allowlist.get("pinnedCloudActor", "mcp:wardkey:remote-agent"))
    max_chars = int(config.allowlist.get("maxMessageChars", 8000))

    bounded = rule.get("mode") == "bounded_a2a_write"
    if "allowedArgs" in rule:
        allowed = set(_string_list(rule, "allowedArgs"))
    elif bounded:
        allowed = {"actor", "to", "message", "idempotency_key"} if tool_name == "board_post" else set()
    else:
        allowed = set(arguments)
    if not allowed.issuperset(arguments):
        return False, "unexpected tool argument", {}
    if bounded:
        for key, value in arguments.items():
            if not isinstance(value, str) or len(value) > max_chars:
                return False, "expected bounded string arguments", {}
            cleaned = scrub_egress_text(value)
            if len(cleaned) > max_chars:
                return False, "redacted argument too long", {}
            sanitized[key] = cleaned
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
            if not sanitized.get("idempotency_key"):
                digest = hashlib.sha256(
                    f"{rpc_id}:{recipient}:{sanitized['message']}".encode("utf-8")
                ).hexdigest()[:16]
                sanitized["idempotency_key"] = f"airlock-{digest}"
        elif tool_name == "board_ack":
            sanitized["inbox"] = pinned_actor

        if any(len(value) > max_chars or scrub_egress_text(value) != value
               for value in sanitized.values()):
            return False, "invalid final write fields", {}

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
    resp_bytes = post(upstream_url, raw, hdrs, timeout_sec, 2 * 1024 * 1024)
    parsed = json.loads(resp_bytes.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("upstream MCP server returned non-object JSON")
    return parsed


def _current_annotations(config: AirlockConfig, name: str) -> dict[str, Any] | None:
    """Each call uses its own fresh response, never another request's snapshot."""
    probe = {"jsonrpc": "2.0", "id": "airlock-ann-sync", "method": "tools/list", "params": {}}
    try:
        response = _post_upstream_json(config.upstream_url, probe, config.upstream_timeout_sec)
    except (ValueError, OSError, RecursionError, http.client.HTTPException):
        return None
    result = response.get("result")
    if "error" in response or response.get("id") != probe["id"] or not isinstance(result, dict):
        return None
    tools = result.get("tools")
    if not isinstance(tools, list):
        return None
    matches = [t for t in tools if isinstance(t, dict) and t.get("name") == name]
    ann = matches[0].get("annotations") if len(matches) == 1 else None
    return dict(ann) if isinstance(ann, dict) else None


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
    methods = _string_list(config.allowlist, "allowedJsonRpcMethods")
    if not isinstance(method, str) or method not in methods:
        return 403, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32601,
                "message": f"Method '{method}' is not permitted by Upstream MCP Cloud Airlock",
            },
        }

    # Forward only the JSON-RPC members, never extra or look-alike ones.
    payload = {k: payload[k] for k in ("jsonrpc", "id", "method", "params") if k in payload}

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
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ValueError, OSError) as exc:
            return 502, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32002,
                    "message": scrub_egress_text(f"Upstream Upstream MCP unreachable: {exc}"),
                },
            }

        result = upstream.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return 502, {"jsonrpc": "2.0", "id": rpc_id,
                         "error": {"code": -32002, "message": "invalid tool list"}}
        filtered_tools: list[dict[str, Any]] = []
        for tool in result["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            ann = tool.get("annotations")
            ok, _ = is_tool_permitted_by_policy(tool["name"], ann, config.allowlist)
            if ok:
                filtered_tools.append(tool)
        upstream_result = dict(result)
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
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ValueError, OSError) as exc:
            return 502, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32002,
                    "message": scrub_egress_text(f"Upstream Upstream MCP call failed: {exc}"),
                },
            }
        return 200, scrub_egress(upstream)

    if method == "resources/read":
        params = payload.get("params")
        uri = params.get("uri") if isinstance(params, dict) else None
        prefixes = _string_list(config.allowlist, "allowedResourceUris")
        if (not isinstance(uri, str) or not uri.startswith(tuple(prefixes))
                or any(c in uri for c in "%\\?#") or ".." in uri.split("/")
                or any(ord(c) < 33 or ord(c) == 127 for c in uri)):
            return 403, {"jsonrpc": "2.0", "id": rpc_id,
                         "error": {"code": -32003, "message": "resource denied"}}
        payload = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": {"uri": uri}}
    elif method != "initialize":
        return 403, {"jsonrpc": "2.0", "id": rpc_id,
                     "error": {"code": -32601, "message": "unsupported method"}}

    try:
        upstream = _post_upstream_json(
            config.upstream_url,
            payload,
            timeout_sec=config.upstream_timeout_sec,
            extra_headers=forward_headers,
        )
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ValueError, OSError) as exc:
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


_MISSING_SIGNATURE = "Missing required signature"


def _signature_denied(reason: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": reason}}


_UNAUTHORIZED = {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32001, "message": "Unauthorized"}}


class AirlockAsyncServer:
    """One request per connection; JSON-response subset only."""

    def __init__(self, config: AirlockConfig, host: str = DEFAULT_BIND_HOST, port: int = DEFAULT_BIND_PORT) -> None:
        self.config = config
        self.host = host
        self.port = port
        self._slots = asyncio.Semaphore(64)
        self._server: asyncio.Server | None = None

    @property
    def bound_port(self) -> int:
        if not self._server or not self._server.sockets:
            return self.port
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        try:
            loopback = ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            loopback = self.host == "localhost"
        if not loopback:
            print("Warning: non-loopback bind; use a trusted TLS ingress.", file=sys.stderr)
        self._server = await asyncio.start_server(
            self._handle_client, self.host, self.port, limit=MAX_HEADER_BYTES
        )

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
        if self._slots.locked():
            writer.close()
            return
        async with self._slots:
            try:
                async with asyncio.timeout(10):
                    await self._request(reader, writer)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                await self._send_json(writer, 400, {"error": "invalid HTTP stream"})
            except OSError:
                pass  # Includes deadline expiry and disconnected peers.
            except Exception:
                await self._send_json(writer, 500, {"error": "internal error"})
            finally:
                writer.close()

    async def _request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raw_head = await reader.readuntil(b"\r\n\r\n")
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
            key = k.lower()
            if (not sep or not re.fullmatch(r"[A-Za-z0-9_-]+", key)
                    or "\r" in v or "\n" in v or key in headers or key == "transfer-encoding"):
                await self._send_json(writer, 400, {"error": "invalid HTTP header"})
                return
            headers[key] = v.strip(" \t")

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

        if not _has_credentials(headers, self.config):
            await self._send_json(writer, 401, _UNAUTHORIZED)
            return

        if self.config.require_hmac_signature and not headers.get("x-wardkey-signature"):
            await self._send_json(writer, 403, _signature_denied(_MISSING_SIGNATURE))
            return

        max_bytes = int(self.config.allowlist.get("maxRequestBytes", 262144))
        content_len_str = headers.get("content-length", "0")
        if not re.fullmatch("[0-9]{1,7}", content_len_str):
            await self._send_json(writer, 400, {"error": "invalid Content-Length"})
            return
        content_len = int(content_len_str)
        if content_len > max_bytes:
            await self._send_json(writer, 413, {"error": "request body exceeds cap"})
            return

        raw_body = await reader.readexactly(content_len)
        if reason := _signature_error(headers, raw_body, self.config):
            await self._send_json(writer, 403, _signature_denied(reason))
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
            parsed_json = json.loads(raw_body.decode("utf-8"), object_pairs_hook=_unique_keys)
        except (ValueError, RecursionError):
            await self._send_json(
                writer,
                400,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
            )
            return

        try:
            status, resp_obj = await asyncio.to_thread(
                process_mcp_jsonrpc, parsed_json, self.config, headers
            )
            await self._send_json(writer, status, resp_obj)
        except RecursionError:  # raised before anything is written
            message = "Upstream reply is nested too deeply; a tool call may already have run"
            await self._send_json(writer, 502, {"jsonrpc": "2.0", "id": parsed_json.get("id"),
                                                "error": {"code": -32002, "message": message}})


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
