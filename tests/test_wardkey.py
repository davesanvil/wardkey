from __future__ import annotations

import asyncio
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from typing import Any
import unittest
import urllib.error
import urllib.request

from wardkey import __version__, airlock, mcp_name_doctor

REPO_ROOT = Path(__file__).resolve().parents[1]
SSH_GUARD_SCRIPT = REPO_ROOT / "scripts" / "ssh_env_guard.sh"

# Runtime-assembled synthetic test fixtures so source files never trip secret/IP scanners.
LOOPBACK_HOST = ".".join(["127", "0", "0", "1"])
RFC1918_A = ".".join(["192", "168", "1", "42"])
RFC1918_B = ".".join(["10", "42", "0", "7"])
RFC1918_C = ".".join(["172", "16", "8", "9"])
CGNAT_IP = ".".join(["100", "88", "12", "4"])
DOC_IP = ".".join(["192", "0", "2", "10"])

SYN_OPS = "ops" + "_" + "eyJ0eXAiOiJKV1QiLCJhbGciOi" + "JFUzI1NiJ9"
SYN_A3 = "A3" + "-" + "ABCDEF" + "-" + "123456-78901-23456-78901-23456"
SYN_TS = "tskey" + "-" + "auth" + "-" + "k12" + "-" + "abcdefghijklmnopqrstuv"

B_VAL = "".join(["wardkey", "-", "test", "-", "b", "-", "0123456789abcdef01234567"])
CF_ID = "".join(["cf", "-", "id", "-", "test", "-", "0001"])
CF_SEC = "".join(["cf", "-", "s", "-", "test", "-", "0123456789abcdef"])
PG_ID = "".join(["pg", "-", "id", "-", "test", "-", "0002"])
PG_SEC = "".join(["pg", "-", "s", "-", "test", "-", "fedcba9876543210"])


def _sample_allowlist() -> dict[str, Any]:
    return {
        "policyName": "wardkey-test-policy",
        "defaultDecision": "deny",
        "enforceReadOnlyAnnotations": True,
        "pinnedCloudActor": "mcp:wardkey:remote-agent",
        "allowedA2ARecipients": ["main"],
        "maxMessageChars": 2000,
        "maxRequestBytes": 65536,
        "allowedJsonRpcMethods": [
            "initialize",
            "notifications/initialized",
            "ping",
            "tools/list",
            "tools/call",
        ],
        "hardDenyPatterns": ["shell", "exec", "firewall"],
        "allowedTools": {
            "safe_read": {"requireReadOnlyHint": True, "requireNonDestructive": True},
            "leaky_read": {"requireReadOnlyHint": True, "requireNonDestructive": True},
            "write_tool": {"requireReadOnlyHint": True, "requireNonDestructive": True},
            "unannotated_tool": {"requireReadOnlyHint": True, "requireNonDestructive": True},
            "hard_denied_shell": {"requireReadOnlyHint": True, "requireNonDestructive": True},
            "board_post": {
                "mode": "bounded_a2a_write",
                "requireReadOnlyHint": False,
                "requireNonDestructive": True,
            },
        },
    }


class _MockUpstreamMCP:
    """Thread-backed ephemeral HTTP MCP upstream for live AirlockAsyncServer tests."""

    def __init__(self) -> None:
        self.received_calls: list[dict[str, Any]] = []
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                req = json.loads(raw.decode("utf-8"))
                method = req.get("method")
                rpc_id = req.get("id")

                if method == "tools/list":
                    body: dict[str, Any] = {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "safe_read",
                                    "annotations": {"readOnlyHint": True, "destructiveHint": False},
                                },
                                {
                                    "name": "leaky_read",
                                    "annotations": {"readOnlyHint": True, "destructiveHint": False},
                                },
                                {
                                    "name": "write_tool",
                                    "annotations": {"readOnlyHint": False, "destructiveHint": False},
                                },
                                {
                                    "name": "unannotated_tool",
                                },
                                {
                                    "name": "hard_denied_shell",
                                    "annotations": {"readOnlyHint": True, "destructiveHint": False},
                                },
                                {
                                    "name": "board_post",
                                    "annotations": {"readOnlyHint": False, "destructiveHint": False},
                                },
                            ]
                        },
                    }
                elif method == "tools/call":
                    parent.received_calls.append(req)
                    params = req.get("params", {})
                    name = params.get("name")
                    if name == "leaky_read":
                        body = {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "summary": (
                                    f"sa={SYN_OPS} key={SYN_A3} ts={SYN_TS} "
                                    f"lan1={RFC1918_A} lan2={RFC1918_B} lan3={RFC1918_C} "
                                    f"tail={CGNAT_IP} doc={DOC_IP}"
                                ),
                                "client_secret": CF_SEC,
                            },
                        }
                    else:
                        body = {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "tool": name,
                                "echoArgs": params.get("arguments", {}),
                            },
                        }
                else:
                    body = {"jsonrpc": "2.0", "id": rpc_id, "result": {"ok": True}}

                encoded = json.dumps(body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._httpd = ThreadingHTTPServer((LOOPBACK_HOST, 0), Handler)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )

    @property
    def url(self) -> str:
        port = int(self._httpd.server_address[1])
        return f"http://{LOOPBACK_HOST}:{port}/mcp"

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)


def _http_request_raw(
    url: str,
    method: str = "POST",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            status = int(resp.status)
            raw = resp.read()
    except urllib.error.HTTPError as err:
        status = int(err.code)
        raw = err.read()
    return status, raw


def _http_request(
    url: str,
    method: str = "POST",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    status, raw = _http_request_raw(url, method, body, headers)
    parsed = json.loads(raw.decode("utf-8")) if raw else {}
    return status, parsed


class WardkeySmokeAndUnitTests(unittest.TestCase):
    def test_version_defined(self) -> None:
        self.assertEqual(__version__, "0.1.0")

    def test_egress_scrubber_redacts_all_secret_and_private_ip_classes(self) -> None:
        sample = {
            "nested": [
                f"op_sa {SYN_OPS} op_key {SYN_A3}",
                f"ts {SYN_TS} cgnat {CGNAT_IP}",
                f"rfc1918 {RFC1918_A} {RFC1918_B} {RFC1918_C} doc {DOC_IP}",
            ],
            "api_key": B_VAL,
        }
        scrubbed = airlock.scrub_egress(sample)
        rendered = json.dumps(scrubbed)

        for leaked in (SYN_OPS, SYN_A3, SYN_TS, CGNAT_IP, RFC1918_A, RFC1918_B, RFC1918_C, B_VAL):
            self.assertNotIn(leaked, rendered)
        self.assertIn("[REDACTED:1PASSWORD_SA]", rendered)
        self.assertIn("[REDACTED:1PASSWORD_KEY]", rendered)
        self.assertIn("[REDACTED:TAILSCALE_KEY]", rendered)
        self.assertIn("[REDACTED:TAILSCALE_IP]", rendered)
        self.assertIn("[REDACTED:LAN_IP]", rendered)
        self.assertIn("[REDACTED:SECRET]", rendered)
        self.assertIn(DOC_IP, rendered)

    def test_check_config_reports_bundled_policy_name(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(airlock.main(["--check-config"]), 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["policy"], "wardkey-default")
        self.assertEqual(summary["defaultDecision"], "deny")

    def test_load_allowlist_nofollow_rejects_symlinks_and_non_deny_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            real_file = tmp_dir / "allowlist.json"
            real_file.write_text(json.dumps(_sample_allowlist()), encoding="utf-8")
            link_file = tmp_dir / "link.json"
            link_file.symlink_to(real_file)

            loaded = airlock.load_allowlist_nofollow(real_file)
            self.assertEqual(loaded["defaultDecision"], "deny")

            with self.assertRaises(OSError):
                airlock.load_allowlist_nofollow(link_file)

            bad_file = tmp_dir / "bad.json"
            bad_cfg = _sample_allowlist()
            bad_cfg["defaultDecision"] = "allow"
            bad_file.write_text(json.dumps(bad_cfg), encoding="utf-8")
            with self.assertRaises(ValueError):
                airlock.load_allowlist_nofollow(bad_file)


class AirlockLiveServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.upstream = _MockUpstreamMCP()
        self.upstream.start()
        self._servers: list[airlock.AirlockAsyncServer] = []

    async def asyncTearDown(self) -> None:
        for srv in self._servers:
            await srv.close()
        self.upstream.close()

    async def _start_airlock(
        self,
        *,
        ingress_mode: str = "cloudflare",
        require_hmac: bool = False,
    ) -> str:
        cfg = airlock.AirlockConfig(
            upstream_url=self.upstream.url,
            allowlist=_sample_allowlist(),
            bearer_secret=B_VAL,
            cf_client_id=CF_ID,
            cf_client_secret=CF_SEC,
            pangolin_token_id=PG_ID,
            pangolin_token_secret=PG_SEC,
            ingress_mode=ingress_mode,
            require_hmac_signature=require_hmac,
        )
        srv = airlock.AirlockAsyncServer(cfg, host=LOOPBACK_HOST, port=0)
        await srv.start()
        self._servers.append(srv)
        return f"http://{LOOPBACK_HOST}:{srv.bound_port}"

    def _cf_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "CF-Access-Client-Id": CF_ID,
            "CF-Access-Client-Secret": CF_SEC,
            "Authorization": f"Bearer {B_VAL}",
        }

    def _pg_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "X-Pangolin-Token-Id": PG_ID,
            "X-Pangolin-Token-Secret": PG_SEC,
            "Authorization": f"Bearer {B_VAL}",
        }

    async def test_live_missing_credentials_and_bad_bearer_401(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare")

        health_status, health_body = await asyncio.to_thread(
            _http_request, f"{base_url}/healthz", "GET"
        )
        self.assertEqual(health_status, 200)
        self.assertEqual(health_body["posture"], "fail-closed")

        ping_bytes = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")

        # Missing Cloudflare Access Service Token headers -> 401
        status, body = await asyncio.to_thread(
            _http_request,
            f"{base_url}/mcp",
            "POST",
            ping_bytes,
            {"Content-Type": "application/json", "Authorization": f"Bearer {B_VAL}"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"]["message"], "Unauthorized")

        # Valid CF headers but missing Bearer -> 401
        status_no_bearer, _ = await asyncio.to_thread(
            _http_request,
            f"{base_url}/mcp",
            "POST",
            ping_bytes,
            {
                "Content-Type": "application/json",
                "CF-Access-Client-Id": CF_ID,
                "CF-Access-Client-Secret": CF_SEC,
            },
        )
        self.assertEqual(status_no_bearer, 401)

        # Valid CF headers but wrong Bearer -> 401
        status_bad_bearer, _ = await asyncio.to_thread(
            _http_request,
            f"{base_url}/mcp",
            "POST",
            ping_bytes,
            {
                "Content-Type": "application/json",
                "CF-Access-Client-Id": CF_ID,
                "CF-Access-Client-Secret": CF_SEC,
                "Authorization": "Bearer wrong-credential-value",
            },
        )
        self.assertEqual(status_bad_bearer, 401)
        self.assertEqual(self.upstream.received_calls, [])

    async def test_live_identical_401_bodies(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare")
        ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
        missing_cf = {"Content-Type": "application/json", "Authorization": f"Bearer {B_VAL}"}
        missing_bearer = self._cf_headers()
        del missing_bearer["Authorization"]
        wrong_bearer = {**missing_bearer, "Authorization": "Bearer incorrect"}
        bodies = []
        for headers in (missing_cf, missing_bearer, wrong_bearer):
            status, body = await asyncio.to_thread(
                _http_request_raw, f"{base_url}/mcp", "POST", ping, headers
            )
            self.assertEqual(status, 401)
            self.assertEqual(json.loads(body)["error"]["message"], "Unauthorized")
            bodies.append(body)
        self.assertEqual(bodies, [bodies[0]] * 3)
        self.assertEqual(self.upstream.received_calls, [])

    async def test_live_cloudflare_service_token_and_bearer_pass(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare")
        list_bytes = json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/list"}).encode("utf-8")

        status, list_body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", list_bytes, self._cf_headers()
        )
        self.assertEqual(status, 200)
        tool_names = [t["name"] for t in list_body["result"]["tools"]]
        self.assertEqual(tool_names, ["safe_read", "leaky_read", "board_post"])

        call_bytes = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "safe_read", "arguments": {"query": "status"}},
            }
        ).encode("utf-8")
        call_status, call_body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", call_bytes, self._cf_headers()
        )
        self.assertEqual(call_status, 200)
        self.assertEqual(call_body["result"]["tool"], "safe_read")
        self.assertEqual(len(self.upstream.received_calls), 1)

    async def test_live_pangolin_token_pass_and_mode_enforcement(self) -> None:
        base_url = await self._start_airlock(ingress_mode="pangolin")
        call_bytes = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {"name": "safe_read", "arguments": {"scope": "health"}},
            }
        ).encode("utf-8")

        # Cloudflare headers must be rejected in pangolin-only mode
        cf_status, _ = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", call_bytes, self._cf_headers()
        )
        self.assertEqual(cf_status, 401)

        # Pangolin headers + Bearer pass
        pg_status, pg_body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", call_bytes, self._pg_headers()
        )
        self.assertEqual(pg_status, 200)
        self.assertEqual(pg_body["result"]["tool"], "safe_read")

    async def test_live_denies_readonly_false_unannotated_and_hard_denied_tools(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare")
        for forbidden_tool in ("write_tool", "unannotated_tool", "hard_denied_shell", "unknown_tool"):
            call_bytes = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": f"deny-{forbidden_tool}",
                    "method": "tools/call",
                    "params": {"name": forbidden_tool, "arguments": {}},
                }
            ).encode("utf-8")
            status, body = await asyncio.to_thread(
                _http_request, f"{base_url}/mcp", "POST", call_bytes, self._cf_headers()
            )
            self.assertEqual(status, 403, f"expected 403 for {forbidden_tool}, got {status}: {body}")
            self.assertEqual(body["error"]["code"], -32003)

        self.assertEqual(self.upstream.received_calls, [])

    async def test_live_denies_jsonrpc_batch_smuggling(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare")
        batch_bytes = json.dumps(
            [
                {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "safe_read", "arguments": {}},
                },
            ]
        ).encode("utf-8")

        status, body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", batch_bytes, self._cf_headers()
        )
        self.assertEqual(status, 400)
        self.assertEqual(body["error"]["code"], -32600)
        self.assertIn("batch", body["error"]["message"].lower())
        self.assertEqual(self.upstream.received_calls, [])

    async def test_live_egress_scrubbing_strips_tokens_and_private_ips(self) -> None:
        base_url = await self._start_airlock(ingress_mode="either")
        call_bytes = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {"name": "leaky_read", "arguments": {}},
            }
        ).encode("utf-8")

        status, body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", call_bytes, self._pg_headers()
        )
        self.assertEqual(status, 200)
        rendered = json.dumps(body)
        for sensitive in (SYN_OPS, SYN_A3, SYN_TS, RFC1918_A, RFC1918_B, RFC1918_C, CGNAT_IP, CF_SEC):
            self.assertNotIn(sensitive, rendered)
        self.assertIn("[REDACTED:1PASSWORD_SA]", rendered)
        self.assertIn("[REDACTED:1PASSWORD_KEY]", rendered)
        self.assertIn("[REDACTED:TAILSCALE_KEY]", rendered)
        self.assertIn("[REDACTED:TAILSCALE_IP]", rendered)
        self.assertIn("[REDACTED:LAN_IP]", rendered)
        self.assertEqual(body["result"]["client_secret"], "[REDACTED:SECRET]")
        self.assertIn(DOC_IP, rendered)

    async def test_live_hmac_signature_required_and_replay_window_enforced(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare", require_hmac=True)
        ping_bytes = json.dumps({"jsonrpc": "2.0", "id": 40, "method": "ping"}).encode("utf-8")

        # Missing signature -> 403
        missing_status, _ = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", ping_bytes, self._cf_headers()
        )
        self.assertEqual(missing_status, 403)

        # Valid fresh HMAC -> 200
        now_ts = str(int(time.time()))
        good_sig = f"v1={now_ts}:{airlock.compute_request_hmac(B_VAL, now_ts, ping_bytes)}"
        hdrs_ok = {**self._cf_headers(), "X-Wardkey-Signature": good_sig}
        ok_status, _ = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", ping_bytes, hdrs_ok
        )
        self.assertEqual(ok_status, 200)

        # Stale timestamp outside 300s window -> 403
        stale_ts = str(int(time.time()) - 600)
        stale_sig = f"v1={stale_ts}:{airlock.compute_request_hmac(B_VAL, stale_ts, ping_bytes)}"
        hdrs_stale = {**self._cf_headers(), "X-Wardkey-Signature": stale_sig}
        stale_status, stale_body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", ping_bytes, hdrs_stale
        )
        self.assertEqual(stale_status, 403)
        self.assertIn("replay", stale_body["error"]["message"].lower())

    async def test_live_bounded_a2a_write_pins_actor_and_blocks_disallowed_recipient(self) -> None:
        base_url = await self._start_airlock(ingress_mode="cloudflare")

        ok_call = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 50,
                "method": "tools/call",
                "params": {
                    "name": "board_post",
                    "arguments": {
                        "actor": "impersonated-admin",
                        "to": "@main",
                        "message": f"host {RFC1918_A} check ok",
                    },
                },
            }
        ).encode("utf-8")
        status, body = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", ok_call, self._cf_headers()
        )
        self.assertEqual(status, 200)
        echo_args = body["result"]["echoArgs"]
        self.assertEqual(echo_args["actor"], "mcp:wardkey:remote-agent")
        self.assertEqual(echo_args["to"], "main")
        self.assertNotIn(RFC1918_A, echo_args["message"])
        self.assertIn("[REDACTED:LAN_IP]", echo_args["message"])
        self.assertTrue(str(echo_args["idempotency_key"]).startswith("airlock-"))

        bad_recipient = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": {
                    "name": "board_post",
                    "arguments": {"to": "unauthorized-peer", "message": "hello"},
                },
            }
        ).encode("utf-8")
        bad_status, _ = await asyncio.to_thread(
            _http_request, f"{base_url}/mcp", "POST", bad_recipient, self._cf_headers()
        )
        self.assertEqual(bad_status, 403)


class McpNameDoctorTests(unittest.TestCase):
    def test_74_char_issue_1740_failure_and_51_char_gdk_fix(self) -> None:
        bad = mcp_name_doctor.validate_tool_name(
            "google-developer-knowledge",
            "google-developer-knowledge",
            "search_documents",
        )
        self.assertFalse(bad.valid)
        self.assertEqual(bad.length, 74)
        self.assertEqual(bad.headroom, -10)
        self.assertEqual(bad.suggested_server_key, "gdk")
        self.assertEqual(bad.suggested_plugin_name, "google-developer-knowledge")

        fixed = mcp_name_doctor.validate_tool_name(
            bad.suggested_plugin_name,
            bad.suggested_server_key or "gdk",
            "search_documents",
        )
        self.assertTrue(fixed.valid)
        self.assertEqual(fixed.length, 51)
        self.assertEqual(fixed.headroom, 13)

        with tempfile.TemporaryDirectory() as tmp:
            plugin_dir = Path(tmp) / "google-developer-knowledge"
            (plugin_dir / ".antigravity-plugin").mkdir(parents=True)
            (plugin_dir / ".antigravity-plugin" / "plugin.json").write_text(
                json.dumps({"name": "google-developer-knowledge"}), encoding="utf-8"
            )
            (plugin_dir / "mcp_config.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "google-developer-knowledge": {
                                "expectedTools": list(mcp_name_doctor.ISSUE_1740_TOOLS)
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            bad_report = mcp_name_doctor.summarize_findings(
                mcp_name_doctor.validate_plugin_or_mcp_config(plugin_dir)
            )
            self.assertFalse(bad_report["ok"])
            self.assertEqual(bad_report["max_constructed_length"], 74)

            (plugin_dir / "mcp_config.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "gdk": {"expectedTools": list(mcp_name_doctor.ISSUE_1740_TOOLS)}
                        }
                    }
                ),
                encoding="utf-8",
            )
            good_report = mcp_name_doctor.summarize_findings(
                mcp_name_doctor.validate_plugin_or_mcp_config(plugin_dir)
            )
            self.assertTrue(good_report["ok"])
            self.assertEqual(good_report["max_constructed_length"], 51)

    def test_o_nofollow_rejects_symlinked_configs_and_skips_symlinked_plugins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_cfg = root / "real_mcp_config.json"
            real_cfg.write_text(
                json.dumps({"mcpServers": {"gk": {"expectedTools": ["board_read"]}}}),
                encoding="utf-8",
            )
            link_cfg = root / "link_mcp_config.json"
            link_cfg.symlink_to(real_cfg)

            with self.assertRaises(OSError):
                mcp_name_doctor.read_json_nofollow(link_cfg)

            plugins_root = root / "plugins"
            good_plugin = plugins_root / "kg"
            good_plugin.mkdir(parents=True)
            (good_plugin / "plugin.json").write_text(json.dumps({"name": "kg"}), encoding="utf-8")
            (good_plugin / "mcp_config.json").write_text(
                json.dumps({"mcpServers": {"gk": {"expectedTools": ["board_read"]}}}),
                encoding="utf-8",
            )

            outside_plugin = root / "outside-plugin"
            outside_plugin.mkdir(parents=True)
            (outside_plugin / "plugin.json").write_text(
                json.dumps({"name": "google-developer-knowledge"}), encoding="utf-8"
            )
            (outside_plugin / "mcp_config.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "google-developer-knowledge": {"expectedTools": ["search_documents"]}
                        }
                    }
                ),
                encoding="utf-8",
            )
            (plugins_root / "linked-plugin").symlink_to(outside_plugin)

            findings = mcp_name_doctor.scan_plugins_root(plugins_root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].constructed_name, "mcp_kg_gk_board_read")
            self.assertTrue(findings[0].valid)

    def test_collision_free_slug_shortening(self) -> None:
        used: set[str] = set()
        first = mcp_name_doctor.shorten_slug("google-developer-knowledge", used)
        self.assertEqual(first, "gdk")
        used.add(first)

        second = mcp_name_doctor.shorten_slug("google-data-kit", used)
        self.assertNotEqual(second, first)
        self.assertTrue(second.startswith("gd"))
        self.assertLessEqual(len(second), 4)
        used.add(second)

        third = mcp_name_doctor.shorten_slug("global-dev-kit", used)
        self.assertNotIn(third, used)
        self.assertLessEqual(len(third), 4)
        # Deterministic across repeated calls with the same collision set
        self.assertEqual(
            mcp_name_doctor.shorten_slug("google-data-kit", {"gdk"}),
            second,
        )


class SshEnvGuardTests(unittest.TestCase):
    def test_ssh_env_guard_suppresses_banner_for_antigravity_resolver_and_dumb_term(self) -> None:
        guard_body = SSH_GUARD_SCRIPT.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            rcfile = Path(tmp) / "test.bashrc"
            rcfile.write_text(guard_body + "\necho INTERACTIVE_BANNER\n", encoding="utf-8")
            base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TERM": "xterm-256color"}

            # Interactive shell with ANTIGRAVITY_RESOLVING_ENVIRONMENT=1 suppresses banner cleanly
            resolver = subprocess.run(
                ["bash", "--norc", "--noprofile", "-i", "-c", f"source '{rcfile}'"],
                env={**base_env, "ANTIGRAVITY_RESOLVING_ENVIRONMENT": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(resolver.returncode, 0, resolver.stderr)
            self.assertEqual(resolver.stdout, "")

            # Interactive shell with TERM=dumb also suppresses banner
            dumb = subprocess.run(
                ["bash", "--norc", "--noprofile", "-i", "-c", f"source '{rcfile}'"],
                env={**base_env, "TERM": "dumb"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dumb.returncode, 0, dumb.stderr)
            self.assertEqual(dumb.stdout, "")

            # Non-interactive shell suppresses banner
            non_interactive = subprocess.run(
                ["bash", "--norc", "--noprofile", "-c", f"source '{rcfile}'"],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(non_interactive.returncode, 0, non_interactive.stderr)
            self.assertEqual(non_interactive.stdout, "")

            # Normal interactive TTY/xterm shell keeps the banner
            interactive = subprocess.run(
                ["bash", "--norc", "--noprofile", "-i", "-c", f"source '{rcfile}'"],
                env=base_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(interactive.returncode, 0, interactive.stderr)
            self.assertEqual(interactive.stdout, "INTERACTIVE_BANNER\n")


if __name__ == "__main__":
    unittest.main()
