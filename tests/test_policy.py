"""Synthetic regression tests for the JSON airlock policy."""

import asyncio
import json
import random
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wardkey import airlock, mcp_name_doctor
from tests.test_wardkey import B_VAL, CF_ID, CF_SEC, LOOPBACK_HOST, RFC1918_A, _sample_allowlist


def config() -> airlock.AirlockConfig:
    return airlock.AirlockConfig("http://localhost", _sample_allowlist(), B_VAL, CF_ID, CF_SEC)


def catalog(name: str, destructive: bool = False) -> dict[str, Any]:
    hints = {"readOnlyHint": True, "destructiveHint": destructive}
    return {"jsonrpc": "2.0", "id": "airlock-ann-sync",
            "result": {"tools": [{"name": name, "annotations": hints}]}}


class Policy(unittest.TestCase):
    def test_redaction(self) -> None:
        for key in ("password", "token", "secret", "access_token", "apiKey",
                    "private-key", "credential", "passwd", "SECRET_KEY"):
            self.assertEqual(airlock.scrub_egress({key: ["x"]})[key], "[REDACTED:SECRET]")
            for value in ("tiny", '"several words"', "'short text'"):
                self.assertNotIn(value, airlock.scrub_egress_text(key + "=" + value))
        for value in ("ghp" + "_" + "X" * 32, "AKIA" + "X" * 16,
                      "xoxb" + "-example", ".".join(("eyJtest", "abc", "def"))):
            self.assertNotIn(value, airlock.scrub_egress_text("TOKEN_" + value))
        key = " RSA PRIVATE KEY-----"
        pem = "-----BEGIN" + key + "\nexample\n-----END" + key
        self.assertEqual(airlock.scrub_egress_text(pem + " ok"), "[REDACTED:PEM] ok")

    def test_ip_boundaries(self) -> None:
        rng = random.Random(7)
        addresses = [RFC1918_A, LOOPBACK_HOST, ".".join(["169", "254", "169", "254"]),
                     "fd00::1", "fe80::2", "::1", "::ffff:" + RFC1918_A]
        for _ in range(1200):
            ip = rng.choice(addresses)
            prefix, suffix = rng.choice(["", " ", "[", "ip="]), rng.choice(["", ".", "]", ",", " "])
            self.assertEqual(airlock.scrub_egress_text(prefix + ip + suffix),
                             prefix + "[REDACTED:LAN_IP]" + suffix)
        extra = RFC1918_A + ".2"
        self.assertEqual(airlock.scrub_egress_text(extra), extra)

    def test_fresh_annotations(self) -> None:
        cfg = config()
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "safe_read"}}
        with patch.object(airlock, "_post_upstream_json", side_effect=[
            catalog("safe_read"), {"result": {}}, catalog("safe_read", True), OSError(), {},
        ]) as send:
            self.assertEqual([airlock.process_mcp_jsonrpc(req, cfg)[0] for _ in range(4)],
                             [200, 403, 403, 403])
            self.assertEqual([c.args[1]["method"] for c in send.call_args_list].count("tools/call"), 1)

    def test_malformed_tool_list(self) -> None:
        with patch.object(airlock, "_post_upstream_json", return_value={"result": None}):
            self.assertEqual(airlock.process_mcp_jsonrpc(
                {"jsonrpc": "2.0", "method": "tools/list", "id": 2}, config())[0], 502)

    def test_methods(self) -> None:
        cfg = config()
        cfg.allowlist = airlock.load_allowlist_nofollow(
            Path(airlock.__file__).with_name("mcp_allowlist.json"))
        def status(method: str, uri: str = "") -> int:
            return airlock.process_mcp_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"uri": uri}}, cfg)[0]

        with patch.object(airlock, "_post_upstream_json", return_value={"result": {}}) as send:
            self.assertEqual(status("ping"), 200)
            self.assertEqual(status("initialize"), 200)
            self.assertEqual(status("resources/read", "docs://public/a"), 403)
            cfg.allowlist["allowedJsonRpcMethods"].extend(["resources/read", "other"])
            self.assertEqual(status("other"), 403)
            self.assertEqual(status("resources/read", "docs://public/a"), 403)
            cfg.allowlist["allowedResourceUris"] = ["docs://public/"]
            self.assertEqual(status("resources/read", "docs://private/a"), 403)
            self.assertEqual(status("resources/read", "docs://public/a"), 200)
            self.assertEqual(send.call_count, 2)

    def test_bounded_args(self) -> None:
        cfg = config()
        cfg.allowlist["allowedTools"]["board_post"]["allowedArgs"] = ["message", "label"]
        with patch.object(airlock, "_post_upstream_json", return_value=catalog("board_post")):
            for extra in ({"other": "x"}, {"label": "x" * 2001}, {"label": ["x"]}):
                self.assertFalse(airlock.sanitize_and_validate_tool_call(
                    "board_post", {"message": "ok", **extra}, 1, cfg)[0])
            ok, _, args = airlock.sanitize_and_validate_tool_call(
                "board_post", {"message": "ok", "label": RFC1918_A}, 1, cfg)
            self.assertTrue(ok)
            self.assertNotIn(RFC1918_A, args["label"])

            cfg.allowlist["maxMessageChars"] = 16
            cfg.allowlist["pinnedCloudActor"] = "example"
            self.assertFalse(airlock.sanitize_and_validate_tool_call(
                "board_post", {"message": "ok"}, 1, cfg)[0])
            cfg.allowlist["maxMessageChars"] = 64
            cfg.allowlist["pinnedCloudActor"] = "a" * 65
            self.assertFalse(airlock.sanitize_and_validate_tool_call(
                "board_post", {"message": "ok"}, 1, cfg)[0])

    def test_direct_transport(self) -> None:
        with patch("urllib.request.build_opener") as build:
            with self.assertRaises(ValueError):
                mcp_name_doctor.probe_live_mcp_tools("file:///example")
            with self.assertRaises(ValueError):
                airlock._post_upstream_json("https://example.invalid", {}, 1, {"X": "a\nb"})
            build.assert_not_called()
            build.return_value.open.return_value.__enter__.return_value.read.return_value = b"{}"
            mcp_name_doctor.probe_live_mcp_tools("https://example.invalid")
            airlock._post_upstream_json("https://example.invalid", {}, 1)
            self.assertEqual(build.call_count, 2)
            for call in build.call_args_list:
                proxy, redirects = call.args
                self.assertIsInstance(proxy, urllib.request.ProxyHandler)
                self.assertEqual(proxy.proxies, {})
                self.assertIsNone(redirects.redirect_request(None, None, 302, "", {}, ""))


class Http(unittest.IsolatedAsyncioTestCase):
    async def test_header_auth_and_limits(self) -> None:
        cfg = config()
        server = airlock.AirlockAsyncServer(cfg, port=0)
        await server.start()
        self.addAsyncCleanup(server.close)
        async def exchange(headers: str, body: bytes = b"") -> bytes:
            reader, writer = await asyncio.open_connection(LOOPBACK_HOST, server.bound_port)
            try:
                writer.write(("POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\n"
                              + headers + "\r\n\r\n").encode("latin-1") + body)
                return await asyncio.wait_for(reader.read(), timeout=2)
            finally:
                writer.close()
                await writer.wait_closed()

        creds = (f"CF-Access-Client-Id: {CF_ID}\r\nCF-Access-Client-Secret: {CF_SEC}\r\n"
                 f"Authorization: Bearer {B_VAL}\r\n")
        denied = await exchange("Content-Length: 100")
        self.assertTrue(denied.startswith(b"HTTP/1.1 401"))
        self.assertEqual(json.loads(denied.split(b"\r\n\r\n")[1])["error"]["message"], "Unauthorized")
        self.assertEqual(await exchange(creds.replace(B_VAL, "bad") + "Content-Length: 100"), denied)
        for header in ("Content-Length: ²", "X-Test: a\nb", "X-Test: a\rb"):
            self.assertTrue((await exchange(creds + header)).startswith(b"HTTP/1.1 400"))
        deep = b"[" * 1500 + b"]" * 1500
        self.assertTrue((await exchange(creds + f"Content-Length: {len(deep)}", deep)).startswith(b"HTTP/1.1 400"))
        cfg.require_hmac_signature = True
        signature_denied = await exchange(creds + "Content-Length: 100")
        self.assertTrue(signature_denied.startswith(b"HTTP/1.1 403"))
        stale = airlock.compute_request_hmac(B_VAL, "1", b"{}")
        stale_denied = await exchange(creds + "X-Wardkey-Signature: v1=1:" + stale
                                      + "\r\nContent-Length: 2", b"{}")
        self.assertTrue(stale_denied.startswith(b"HTTP/1.1 403"))
        self.assertIn(b"clock skew", stale_denied)
