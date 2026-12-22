#!/usr/bin/env python3
"""Validate Antigravity MCP tool names against the 64-char regex cliff.

In Antigravity CLI (`mcp_client_session_instance.go:231`, reported by Dave in
`google-antigravity/antigravity-cli#1740`), plugin MCP tool names are built as:

    mcp_<pluginName>_<serverKey>_<toolName>

Every constructed name must match `^[a-zA-Z0-9_-]{1,64}$` or Antigravity drops
the tool at session startup (`encountered invalid tool ... violates ^[a-zA-Z0-9_-]{1,64}$`).

By keeping a plugin slug short (e.g. `wk`, 2 chars) and server keys compact
(`srv` / `srv2`, 3-4 chars), the prefix `mcp_wk_srv_` uses only 11 characters,
leaving 53 characters for `<toolName>`.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import stat
import sys
import urllib.error
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from wardkey._http import post

AGY_TOOL_REGEX = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
AGY_MAX_TOOL_LEN = 64
MAX_JSON_BYTES = 1024 * 1024  # 1 MiB fail-closed cap (Ponytail O_NOFOLLOW standard)

# Default sample MCP tool catalog for 64-char registration checks
DEFAULT_SAMPLE_TOOLS: tuple[str, ...] = (
    "workspace_orient",
    "workflow_load",
    "policy_read",
    "host_posture",
    "service_health",
    "network_summary",
    "logs_tail",
    "board_read",
    "board_post",
    "board_ack",
    "board_actors",
    "agent_list",
    "agent_status",
    "job_submit",
    "goal_status",
    "goal_doctor",
    "digest_read",
    "library_search",
    "library_get",
    "build_status",
    "upload_inspect",
    "preflight_status",
)

# Official regression vector from google-antigravity/antigravity-cli#1740
ISSUE_1740_TOOLS: tuple[str, ...] = (
    "search_documents",
    "answer_query",
    "get_documents",
)


@dataclass(frozen=True)
class ToolNameFinding:
    plugin_name: str
    server_key: str
    tool_name: str
    constructed_name: str
    length: int
    headroom: int
    valid: bool
    reason: str
    suggested_server_key: str | None = None
    suggested_plugin_name: str | None = None


def _printable(text: str) -> str:
    """Show control and other non-printing characters as escapes, not to the terminal."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def read_json_nofollow(path: Path) -> dict[str, Any]:
    """Read a JSON object safely without following symlinks and within 1 MiB."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"refusing non-regular file: {path}")
        if st.st_size > MAX_JSON_BYTES:
            raise ValueError(f"file exceeds {MAX_JSON_BYTES} bytes: {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_JSON_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw) > MAX_JSON_BYTES:
        raise ValueError(f"file exceeds {MAX_JSON_BYTES} bytes: {path}")
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError(f"expected JSON object in {path}")
    return parsed


def construct_agy_mcp_name(
    plugin_name: str | None,
    server_key: str,
    tool_name: str,
) -> str:
    """Construct the exact identifier Antigravity registers for an MCP tool.

    Plugin-scoped MCP configs register `mcp_<pluginName>_<serverKey>_<toolName>`.
    Workspace-scoped `.agents/mcp_config.json` (no plugin wrapper) registers
    `mcp_<serverKey>_<toolName>`.
    """
    if plugin_name:
        return f"mcp_{plugin_name}_{server_key}_{tool_name}"
    return f"mcp_{server_key}_{tool_name}"


def shorten_slug(identifier: str, existing: set[str] | None = None) -> str:
    """Derive a deterministic 2-4 char ASCII slug (`google-developer-knowledge` -> `gdk`)."""
    tokens = [tok for tok in re.split(r"[^a-zA-Z0-9]+", identifier.strip().lower()) if tok]
    if not tokens:
        base = "s"
    elif len(tokens) >= 2:
        base = "".join(tok[0] for tok in tokens[:4])
    else:
        word = tokens[0]
        consonants = [ch for ch in word[1:] if ch not in "aeiou"]
        base = (word[0] + "".join(consonants[:2])) if consonants else word[:3]

    base = re.sub(r"[^a-z0-9]", "", base)[:4] or "mcp"
    if existing is None or base not in existing:
        return base

    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:2]
    candidate = f"{base[:2]}{digest}"
    return candidate


def validate_tool_name(
    plugin_name: str | None,
    server_key: str,
    tool_name: str,
) -> ToolNameFinding:
    """Check one `(plugin_name, server_key, tool_name)` tuple against AGY's 64-char rule."""
    effective_plugin = plugin_name or ""
    if not server_key or not tool_name:
        constructed = construct_agy_mcp_name(plugin_name, server_key, tool_name)
        return ToolNameFinding(
            plugin_name=effective_plugin,
            server_key=server_key,
            tool_name=tool_name,
            constructed_name=constructed,
            length=len(constructed),
            headroom=AGY_MAX_TOOL_LEN - len(constructed),
            valid=False,
            reason="empty server_key or tool_name",
        )

    for label, part in (
        ("plugin_name", plugin_name),
        ("server_key", server_key),
        ("tool_name", tool_name),
    ):
        if part is not None and not re.match(r"^[a-zA-Z0-9_-]+$", part):
            constructed = construct_agy_mcp_name(plugin_name, server_key, tool_name)
            return ToolNameFinding(
                plugin_name=effective_plugin,
                server_key=server_key,
                tool_name=tool_name,
                constructed_name=constructed,
                length=len(constructed),
                headroom=AGY_MAX_TOOL_LEN - len(constructed),
                valid=False,
                reason=f"{label} contains characters outside [a-zA-Z0-9_-]",
            )

    constructed = construct_agy_mcp_name(plugin_name, server_key, tool_name)
    length = len(constructed)
    headroom = AGY_MAX_TOOL_LEN - length
    if AGY_TOOL_REGEX.fullmatch(constructed):
        return ToolNameFinding(
            plugin_name=effective_plugin,
            server_key=server_key,
            tool_name=tool_name,
            constructed_name=constructed,
            length=length,
            headroom=headroom,
            valid=True,
            reason="ok",
        )

    short_server = shorten_slug(server_key)
    short_plugin = shorten_slug(plugin_name) if plugin_name else None
    server_only_try = construct_agy_mcp_name(plugin_name, short_server, tool_name)
    if AGY_TOOL_REGEX.fullmatch(server_only_try):
        suggested_plugin = plugin_name
    else:
        suggested_plugin = short_plugin

    reason = (
        f"length {length} exceeds {AGY_MAX_TOOL_LEN}-char limit"
        if length > AGY_MAX_TOOL_LEN
        else "violates ^[a-zA-Z0-9_-]{1,64}$"
    )
    return ToolNameFinding(
        plugin_name=effective_plugin,
        server_key=server_key,
        tool_name=tool_name,
        constructed_name=constructed,
        length=length,
        headroom=headroom,
        valid=False,
        reason=reason,
        suggested_server_key=short_server,
        suggested_plugin_name=suggested_plugin,
    )


def probe_live_mcp_tools(
    server_url: str,
    headers: Mapping[str, str] | None = None,
    timeout_sec: float = 3.0,
) -> list[str]:
    """Query a Streamable-HTTP MCP server's `tools/list` endpoint for live tool names."""
    payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": "agy-64char-probe",
            "method": "tools/list",
            "params": {},
        }
    ).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if headers:
        for k, v in headers.items():
            if not v.startswith("$"):
                req_headers[k] = v

    body = post(server_url, payload, req_headers, timeout_sec, MAX_JSON_BYTES).decode("utf-8")

    # Handle plain JSON or SSE `data: {...}` framing
    json_text = body.strip()
    if "data:" in json_text and not json_text.startswith("{"):
        for line in json_text.splitlines():
            if line.startswith("data:"):
                candidate = line[len("data:") :].strip()
                if candidate.startswith("{"):
                    json_text = candidate
                    break

    parsed = json.loads(json_text)
    tools = parsed.get("result", {}).get("tools", [])
    names: list[str] = []
    if isinstance(tools, list):
        for item in tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.append(item["name"])
    return names


def resolve_plugin_name(plugin_dir: Path) -> str | None:
    """Locate `.antigravity-plugin/plugin.json` or `plugin.json` and return `name`."""
    candidates = (
        plugin_dir / ".antigravity-plugin" / "plugin.json",
        plugin_dir / "plugin.json",
    )
    for candidate in candidates:
        if candidate.exists():
            manifest = read_json_nofollow(candidate)
            name = manifest.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"missing non-empty 'name' in {candidate}")
            return name.strip()
    return None


def validate_plugin_or_mcp_config(
    target_path: Path,
    tool_catalog: Sequence[str] = DEFAULT_SAMPLE_TOOLS,
    probe_live: bool = False,
) -> list[ToolNameFinding]:
    """Validate an Antigravity plugin directory or standalone `mcp_config.json`."""
    if target_path.is_dir():
        plugin_name = resolve_plugin_name(target_path)
        mcp_path = target_path / "mcp_config.json"
        if not mcp_path.exists():
            mcp_path = target_path / ".agents" / "mcp_config.json"
            plugin_name = None
    else:
        mcp_path = target_path
        plugin_name = resolve_plugin_name(target_path.parent)

    if not mcp_path.exists():
        raise FileNotFoundError(f"mcp_config.json not found at {mcp_path}")

    mcp_cfg = read_json_nofollow(mcp_path)
    servers = mcp_cfg.get("mcpServers", {})
    if not isinstance(servers, dict) or not servers:
        raise ValueError(f"no 'mcpServers' object found in {mcp_path}")

    findings: list[ToolNameFinding] = []
    for server_key, server_spec in servers.items():
        if not isinstance(server_spec, dict):
            continue
        if server_spec.get("disabled") is True:
            continue

        tools_to_check: list[str] = list(tool_catalog)
        explicit_tools = server_spec.get("expectedTools")
        if isinstance(explicit_tools, list) and explicit_tools:
            tools_to_check = [str(t) for t in explicit_tools]

        if probe_live and isinstance(server_spec.get("serverUrl"), str):
            try:
                raw_headers = server_spec.get("headers")
                hdrs = raw_headers if isinstance(raw_headers, dict) else None
                live_tools = probe_live_mcp_tools(server_spec["serverUrl"], headers=hdrs)
                if live_tools:
                    tools_to_check = sorted(set(tools_to_check) | set(live_tools))
            except (urllib.error.URLError, http.client.HTTPException, AttributeError,
                    TimeoutError, ValueError, OSError, RecursionError):
                # Keep static catalog enforcement fail-closed even when listener is offline
                pass

        for tool_name in tools_to_check:
            findings.append(validate_tool_name(plugin_name, str(server_key), tool_name))

    return findings


def scan_plugins_root(
    plugins_root: Path,
    probe_live: bool = False,
) -> list[ToolNameFinding]:
    """Scan every plugin subdirectory under `~/.gemini/config/plugins/`."""
    findings: list[ToolNameFinding] = []
    if not plugins_root.exists():
        return findings
    for child in sorted(plugins_root.iterdir()):
        if not child.is_dir() or child.is_symlink():
            continue
        mcp_file = child / "mcp_config.json"
        if not mcp_file.exists():
            continue
        catalog = (
            ISSUE_1740_TOOLS
            if "developer-knowledge" in child.name
            else DEFAULT_SAMPLE_TOOLS
        )
        findings.extend(
            validate_plugin_or_mcp_config(child, tool_catalog=catalog, probe_live=probe_live)
        )
    return findings


def summarize_findings(findings: Sequence[ToolNameFinding]) -> dict[str, Any]:
    violations = [f for f in findings if not f.valid]
    max_len = max((f.length for f in findings), default=0)
    min_headroom = min((f.headroom for f in findings), default=AGY_MAX_TOOL_LEN)
    return {
        "ok": len(violations) == 0 and len(findings) > 0,
        "checked_count": len(findings),
        "violation_count": len(violations),
        "max_constructed_length": max_len,
        "min_headroom_chars": min_headroom,
        "limit_chars": AGY_MAX_TOOL_LEN,
        "regex": AGY_TOOL_REGEX.pattern,
        "violations": [asdict(v) for v in violations],
        "findings": [asdict(f) for f in findings],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Antigravity MCP tool names against the 64-char regex limit (antigravity-cli#1740)."
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Path to plugin directory or mcp_config.json",
    )
    parser.add_argument(
        "--scan-plugins-dir",
        type=Path,
        help="Scan all plugin subdirectories under e.g. ~/.gemini/config/plugins",
    )
    parser.add_argument(
        "--probe-live",
        action="store_true",
        help="Also query live Streamable-HTTP serverUrl `tools/list` when reachable",
    )
    parser.add_argument(
        "--tool",
        action="append",
        dest="extra_tools",
        default=[],
        help="Additional tool name(s) to validate",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )
    args = parser.parse_args(argv)

    findings: list[ToolNameFinding] = []
    if args.scan_plugins_dir is None and args.target is None:
        parser.error("provide either a target path or --scan-plugins-dir")

    try:
        if args.scan_plugins_dir is not None:
            findings.extend(scan_plugins_root(args.scan_plugins_dir, probe_live=args.probe_live))
        if args.target is not None:
            catalog = list(DEFAULT_SAMPLE_TOOLS) + list(args.extra_tools)
            findings.extend(
                validate_plugin_or_mcp_config(
                    Path(args.target),
                    tool_catalog=catalog,
                    probe_live=args.probe_live,
                )
            )
    except (OSError, ValueError, RecursionError) as exc:
        print(f"[agy-64char-doctor] ERROR: {_printable(str(exc))}", file=sys.stderr)
        return 1

    report = summarize_findings(findings)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"[agy-64char-doctor] {status}: checked={report['checked_count']} "
            f"violations={report['violation_count']} max_len={report['max_constructed_length']}/64 "
            f"(min_headroom={report['min_headroom_chars']} chars)"
        )
        for v in report["violations"]:
            fix = ""
            if v["suggested_server_key"]:
                fix = (
                    f" -> fix: set serverKey='{v['suggested_server_key']}'"
                    + (
                        f", plugin='{v['suggested_plugin_name']}'"
                        if v["suggested_plugin_name"]
                        and v["suggested_plugin_name"] != v["plugin_name"]
                        else ""
                    )
                )
            line = f"  VIOLATION: {v['constructed_name']} ({v['length']} chars): {v['reason']}{fix}"
            print(_printable(line))

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
