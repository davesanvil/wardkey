"""Request shape, egress redaction boundaries and terminal output."""

import asyncio
import base64
import http.client
import io
import json
import random
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wardkey import airlock, mcp_name_doctor
from tests.test_policy import config
from tests.test_wardkey import B_VAL, CF_ID, CF_SEC, LOOPBACK_HOST, RFC1918_A

# Runtime-assembled synthetic values so scanners stay quiet.
GH = "ghp" + "_" + "Q" * 32
AWS_LONG = "AKIA" + "Q" * 16
AWS_TEMP = "ASIA" + "Q" * 16
GOOGLE = "AIza" + "Q" * 35
SLACK = "xoxp" + "-1111-2222-" + "Q" * 20
SCIM = "tskey" + "-scim-" + "kQ11CNTRL-" + "Q" * 24
PASSWORD = "Zq9" + "-hunter-value"


def clean(text: str) -> str:
    return airlock.scrub_egress_text(text)


class RequestShape(unittest.IsolatedAsyncioTestCase):
    async def test_ambiguous_keys_are_refused(self) -> None:
        server = airlock.AirlockAsyncServer(config(), port=0)
        await server.start()
        self.addAsyncCleanup(server.close)

        async def status(body: str) -> int:
            reader, writer = await asyncio.open_connection(LOOPBACK_HOST, server.bound_port)
            try:
                raw = body.encode("utf-8")
                writer.write((
                    "POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\n"
                    f"CF-Access-Client-Id: {CF_ID}\r\nCF-Access-Client-Secret: {CF_SEC}\r\n"
                    f"Authorization: Bearer {B_VAL}\r\nContent-Length: {len(raw)}\r\n\r\n"
                ).encode("latin-1") + raw)
                return int((await asyncio.wait_for(reader.read(), timeout=2)).split()[1])
            finally:
                writer.close()
                await writer.wait_closed()

        head = '{"jsonrpc":"2.0","id":1,'
        call = head + '"method":"tools/call","params":'
        bodies = (
            head + '"method":"initialize","Method":"tools/call"}',
            head + '"method":"tools/list","method":"tools/list"}',
            head + '"method":"initialize","params":{},"Params":{}}',
            head + '"method":"initialize","param\\u017f":{},"params":{}}',
            call + '{"name":"safe_read","Name":"other"}}',
            call + '{"name":"safe_read","arguments":{},"Arguments":{}}}',
            call + '{"name":"safe_read","arguments":{"q":1,"q":2}}}',
            call + '{"name":"safe_read","arguments":{"a":[{"k":1,"K":2}]}}}',
            "[" + head + '"method":"ping","Method":"ping"}]',
            head + '"method":"ping","method\\u0000":1}',
            call + '{"name":"safe_read","arguments":{"a\\ud800":1}}}',
        )
        with patch.object(airlock, "_post_upstream_json", return_value={"result": {}}) as send:
            for body in bodies:
                self.assertEqual(await status(body), 400, body)
            send.assert_not_called()
            self.assertEqual(await status(head + '"method":"initialize","params":{"a":{"k":1},"b":{"K":2}}}'), 200)

    async def test_deeply_nested_upstream_reply(self) -> None:
        server = airlock.AirlockAsyncServer(config(), port=0)
        await server.start()
        self.addAsyncCleanup(server.close)
        nested = [(b"[", b"]", depth) for depth in (3000, 100000)]
        nested += [(b'{"a":', b"}", depth) for depth in (*range(975, 1000), 3000)]
        for opening, closing, depth in nested:
            reply = b'{"result":' + opening * depth + b"1" + closing * depth + b"}"
            body = b'{"jsonrpc":"2.0","id":7,"method":"initialize"}'
            with patch.object(airlock, "post", return_value=reply):
                reader, writer = await asyncio.open_connection(LOOPBACK_HOST, server.bound_port)
                writer.write((
                    "POST /mcp HTTP/1.1\r\nContent-Type: application/json\r\n"
                    f"CF-Access-Client-Id: {CF_ID}\r\nCF-Access-Client-Secret: {CF_SEC}\r\n"
                    f"Authorization: Bearer {B_VAL}\r\nContent-Length: {len(body)}\r\n\r\n"
                ).encode("latin-1") + body)
                answer = await asyncio.wait_for(reader.read(), timeout=5)
                writer.close()
                await writer.wait_closed()
            self.assertIn(answer.split()[1], (b"200", b"502") if depth < 1000 else (b"502",))
            if depth >= 1000:
                self.assertEqual(json.loads(answer.split(b"\r\n\r\n", 1)[1])["id"], 7)

    def test_malformed_upstream_reply(self) -> None:
        for method, params in (("initialize", {}), ("tools/list", {}), ("tools/call", {"name": "safe_read"})):
            with patch.object(airlock, "_post_upstream_json", side_effect=http.client.BadStatusLine("x")):
                status, _ = airlock.process_mcp_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, config())
            self.assertIn(status, (403, 502))

    def test_forwarded_envelope_is_rebuilt(self) -> None:
        for method in ("initialize", "tools/list"):
            with patch.object(airlock, "_post_upstream_json",
                              return_value={"result": {"tools": []}}) as send:
                airlock.process_mcp_jsonrpc(
                    {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"x": 1},
                     "Method": "tools/call", "extra": True}, config())
            self.assertEqual(send.call_args.args[1],
                             {"jsonrpc": "2.0", "id": 1, "method": method, "params": {"x": 1}})


class Redaction(unittest.TestCase):
    def gone(self, secret: str, text: str) -> None:
        once = clean(text)
        self.assertNotIn(secret, once, text)
        self.assertEqual(clean(once), once, text)

    def test_token_after_escape_sequence(self) -> None:
        values = (GH, AWS_LONG, "sk" + "-" + "Q" * 24, "xai" + "-" + "Q" * 24,
                  "github_pat" + "_" + "Q" * 30, "ops" + "_" + "Q" * 40, SCIM,
                  ".".join(("eyJ" + "Q" * 8, "Q" * 8, "Q" * 8)), RFC1918_A, "fd00::1")
        for value in values:
            for escape in ("\\n", "\\r", "\\t", "\\b", "\\f", "\\u000a", "\\u0000", "\\x0a",
                           "\x1b[32m", "\x1b[0;1m", "\\u001b[m", "%3D"):
                self.gone(value, json.dumps({"log": "line"})[:-2] + escape + value + '"}')
        self.gone(PASSWORD, "line\\npassword=" + PASSWORD)
        self.gone(PASSWORD, "line\\npassword:\\t" + PASSWORD)
        self.gone("Q" * 24, "x\\nBearer\\t" + "Q" * 24)

    def test_serialized_json_fields(self) -> None:
        for key in ("password", "api_key", "private_key", "auth_token", "client_secret"):
            for value in (PASSWORD, 'a"' + PASSWORD, "a\\" + '"' + PASSWORD, PASSWORD + "\\"):
                text = json.dumps({key: value, "keep": "visible"})
                for depth in range(4):
                    once = clean(text)
                    self.assertNotIn(PASSWORD, once, f"depth {depth}: {text}")
                    self.assertIn("visible", once, f"depth {depth}: {text}")
                    self.assertEqual(clean(once), once)
                    text = json.dumps(text)

    def test_random_nesting(self) -> None:
        rng = random.Random(11)
        secrets = (GH, AWS_TEMP, GOOGLE, SLACK, SCIM, RFC1918_A)
        for _ in range(1500):
            secret = rng.choice(secrets)
            text = rng.choice(["", "a\n", "a\t", "see: ", "v=", "ip."]) + secret + rng.choice(["", ".", "\nz", '"'])
            for _ in range(rng.randrange(4)):
                text = json.dumps({"k": text}) if rng.random() < 0.5 else json.dumps(text)
            self.gone(secret, text)

    def test_scheme_word_after_a_key(self) -> None:
        token = "Qq7" * 8
        for key in ("token", "apiToken", "authToken", "sessionToken", "accessToken",
                    "clientSecret", "dbPassword", "aws_secret_access_key"):
            for scheme in ("Bearer", "Basic"):
                self.gone(token, f"{key}: {scheme} {token}")
                self.gone(token, json.dumps(f"{key}={scheme} {token}"))

    def test_more_escapes_and_spellings(self) -> None:
        for prefix in ("\x1b[01;31m\x1b[K", "\u001b[01;31m\u001b[K", "\x1b[38;5;196m", "\x1b[2K",
                       "\x1b[H", "\x1b[1G", "\a", "\v", "\012", "\U0000000a"):
            for value in (GH, RFC1918_A):
                self.gone(value, prefix + value)
        for text in ("{\\u0022password\\u0022:\\u0022" + PASSWORD + "\\u0022}",
                     "password%3D" + PASSWORD, "DBPassword=" + PASSWORD, "PGPASSWORD=" + PASSWORD,
                     "APIToken=" + PASSWORD):
            self.gone(PASSWORD, text)
        self.gone("Q" * 24, "Bearer%20" + "Q" * 24)

    def test_repeated_token_prefix_is_fast(self) -> None:
        start = time.perf_counter()
        clean("-eyJ" * 40000)
        self.assertLess(time.perf_counter() - start, 2)

    def test_more_token_formats(self) -> None:
        for value in (AWS_TEMP, GOOGLE, SLACK, SCIM, "xapp" + "-1-" + "Q" * 30):
            self.gone(value, f"key {value} end")
        for name in ("aws_secret_access_key", "SecretAccessKey", "dbPassword", "refreshToken"):
            self.gone(PASSWORD, f"{name}={PASSWORD}")
        basic = base64.b64encode(("user:" + PASSWORD).encode()).decode()
        self.gone(basic, "Authorization: Basic " + basic)
        self.gone(basic, json.dumps(json.dumps({"Authorization": "Basic " + basic})))
        self.gone(basic, "header was Basic " + basic)
        self.assertNotIn(basic, json.dumps(airlock.scrub_egress({"Authorization": "Basic " + basic})))
        for url in ("https://user:" + PASSWORD + "@host.invalid/x",
                    "postgres://:" + PASSWORD + "@db/x",
                    "https://user:a@" + PASSWORD + "@host.invalid",
                    "https:\\/\\/user:" + PASSWORD + "@host.invalid"):
            self.gone(PASSWORD, url)

    def test_more_address_forms(self) -> None:
        octets = RFC1918_A.split(".")
        padded = ".".join(o.zfill(3) for o in octets)
        for value, text in (
            (RFC1918_A, "ip." + RFC1918_A), (padded, "at " + padded),
            ("fd00::1", "addr:fd00::1"), ("fd00::1", "peer:fd00::1: refused"),
            ("fe80::2", "face.addr:fe80::2"), ("::1", "host:::1"),
        ):
            self.gone(value, text)

    def test_camel_case_secret_names(self) -> None:
        for name in ("githubToken", "idToken", "myAccessToken", "ApiToken", "appSecret", "webhookSecret",
                     "awsSecretAccessKey", "AWSSecretAccessKey", "myAPIKey", "oauth2Token", "userCredential"):
            self.gone(PASSWORD, f"{name}={PASSWORD}")
            text = json.dumps({name: PASSWORD, "keep": "visible"})
            for _ in range(3):
                self.gone(PASSWORD, text)
                self.assertIn("visible", clean(text))
                text = json.dumps(text)

    def test_only_a_whole_flag_stays(self) -> None:
        for flag in ("true", "False", "null"):
            for text in (f"isPassword: {flag}", f'{{"hasSecret":{flag}}}', f"f(isPassword={flag})"):
                self.assertEqual(clean(text), text)
            for mark in ("-", "!", "/", "@", ".", '"', "'", ")", "\\n", "\\", "=", ":"):
                self.gone(PASSWORD, f"userPassword={flag}{mark}{PASSWORD}")

    def test_url_credentials(self) -> None:
        for middle in ("\\t", "\\n", "\\\\r", "'", "80\\x", ":", "%40"):
            self.gone(PASSWORD, f"https://user:pa{middle}{PASSWORD}@host.invalid/x")
        token = "Qq7" * 8
        for user in (token, "glpat-" + token):
            self.gone(token, f"https://{user}@host.invalid/x")

    def test_terminal_codes(self) -> None:
        rng = random.Random(12)
        for _ in range(1500):
            params = "".join(rng.choice("0123456789;:?") for _ in range(rng.randrange(12))) + rng.choice("0123456789")
            code = rng.choice((f"[{params}{rng.choice('mKHJhlABCD')}", "[0 q", "(B", "(0", "[K", "[m"))
            code = rng.choice(("\x1b", "\\x1b", "\\u001b", "\\033", "\\e")) + code
            if code[0] == "\x1b" and rng.random() < 0.5:
                code = code.replace("\x1b", "%1B").replace("[", "%5B").replace("(", "%28").replace(";", "%3B")
            for text in (GH, "password=" + PASSWORD, RFC1918_A):
                self.gone(text.removeprefix("password="), code + text)
        self.gone(GH, "\x9b31m" + GH)
        self.assertEqual(clean("gh\ufdd0" + GH[2:]), "gh\ufffd" + GH[2:])  # never joined back together
        self.assertEqual(clean("\x1b[31mred\x1b[0m \x1b(B"), "\x1b[31mred\x1b[0m \x1b(B")

    def test_address_after_a_hex_label(self) -> None:
        for label in ("db", "cafe", "facade", "a:db", "node-a"):
            for value in ("fd00::1", "fe80::2", "::1", RFC1918_A):
                self.assertEqual(clean(f"{label}:{value}"), f"{label}:[REDACTED:LAN_IP]")

    def test_ordinary_text_is_unchanged(self) -> None:
        for text in (
            "Basic configuration and Basic troubleshooting", "git ssh://git@host.invalid/repo",
            "https://host.invalid:8443/a@b", "mail user@host.invalid", "ASIAPACIFICREGIONSUMMARY2026",
            "risk-assessment\\nnext", "version 1.2.3.4.5", "std::vector at 12:30:45", "a: b",
            '{"note": "line\\nnext", "count": 2}',
            "nextPageToken: abc123", "?pageToken=abc&y=1", "hasSecret: false",
            "http://h.invalid:80\\nops@example.invalid", "'http://h.invalid:80','ops@example.invalid'",
            "ssh://deploy-user-production-01@host.invalid", "isPassword: false", '{"hasSecret":true}',
            "nextToken=abc", "continuationToken: abc", "maxTokens: 4096", "tokenCount: 5",
            "[ask-me-anything-about-things-2026]", "[0 ask-me-anything-about-things]",
            "2001:db8:fd00::1", "2a02:fd00::1", "cafe::1", "ff02::1", "de:ad:be:ef:00:01",
        ):
            self.assertEqual(clean(text), text)


class DoctorOutput(unittest.TestCase):
    def test_probe_survives_malformed_replies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mcp_config.json"
            path.write_text(json.dumps({"mcpServers": {"s": {"serverUrl": "http://localhost"}}}))
            for fault in (http.client.BadStatusLine("\x1b[2J"), http.client.IncompleteRead(b"")):
                with patch.object(mcp_name_doctor, "post", side_effect=fault):
                    self.assertTrue(mcp_name_doctor.validate_plugin_or_mcp_config(path, probe_live=True))
            for reply in (b"[]", b"[" * 100000):
                with patch.object(mcp_name_doctor, "post", return_value=reply):
                    self.assertTrue(mcp_name_doctor.validate_plugin_or_mcp_config(path, probe_live=True))
            path.write_text("[" * 100000)
            with redirect_stderr(io.StringIO()):
                self.assertEqual(mcp_name_doctor.main([str(path)]), 1)

    def test_terminal_controls_are_escaped(self) -> None:
        bad = "s\x1b]52;c;QQ\x07\x1b[2K\r\u202e\u009b\ud800"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mcp_config.json"
            (Path(tmp) / "plugin.json").write_text(json.dumps({"name": "p" * 70 + bad}))
            for content in ({"mcpServers": {bad: {"expectedTools": [bad]}}}, {}):
                path.write_text(json.dumps(content))
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(mcp_name_doctor.main([str(path)]), 1)
                printed = out.getvalue() + err.getvalue()
                self.assertTrue(printed)
                self.assertEqual([c for c in printed if c != "\n" and not c.isprintable()], [])


if __name__ == "__main__":
    unittest.main()
