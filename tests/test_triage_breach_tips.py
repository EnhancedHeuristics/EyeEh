import io
import json
import os
import ssl
import sys
import unittest
import urllib.error
import urllib.request
import urllib.response
from email.message import Message
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import triage_breach_tips as cli  # noqa: E402


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self._buf = io.BytesIO(payload)

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class _MockOpener:
    def __init__(self, responder) -> None:
        self.requests: list[urllib.request.Request] = []
        self._responder = responder

    def open(self, req: urllib.request.Request, timeout: int = 15):
        self.requests.append(req)
        return self._responder(req, timeout)


class TriageBreachTipsTests(unittest.TestCase):
    def test_check_origin_rejects_bad_origins(self) -> None:
        self.assertEqual(cli._check_origin("https://intake.eyeeh.ca/"), "https://intake.eyeeh.ca")
        self.assertEqual(cli._check_origin("https://intake.eyeeh.ca:443"), "https://intake.eyeeh.ca")

        bad_origins = [
            "http://intake.eyeeh.ca",
            "https://user:pass@intake.eyeeh.ca",
            "https://127.0.0.1",
            "https://[::1]",
            "https://2130706433",
            "https://0x7f000001",
            "https://0177.0.0.1",
            "https://intranet",
            "https://localhost",
            "https://sub.localhost",
            "https://intake.local",
            "https://intake.eyeeh.ca:8443",
            "https://intake.eyeeh.ca/v1",
            "https://intake.eyeeh.ca?x=1",
            "https://intake.eyeeh.ca#frag",
            "https://intake.eyeeh.ca\nevil",
            "https://intake.eyeeh.ca\\evil",
            "https://intake.eyeeh.ca\tevil",
        ]
        for origin in bad_origins:
            with self.subTest(origin=origin):
                with self.assertRaises(ValueError):
                    cli._check_origin(origin)

    def test_https_opener_blocks_http_redirects_and_enforces_tls13(self) -> None:
        opener = cli._build_https_opener()
        http_req = urllib.request.Request("http://intake.eyeeh.ca/v1/admin/stats")
        with self.assertRaises(urllib.error.URLError):
            opener.open(http_req, timeout=5)

        https_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        self.assertEqual(len(https_handlers), 1)
        self.assertEqual(https_handlers[0]._context.minimum_version, ssl.TLSVersion.TLSv1_3)

        redirect_handler = cli._NoRedirectHandler()
        self.assertFalse(any(type(h) is urllib.request.HTTPHandler for h in opener.handlers))
        req = urllib.request.Request(
            "https://intake.eyeeh.ca/v1/admin/stats",
            headers={"Authorization": "Bearer secret-token-value"},
        )
        self.assertIsNone(
            redirect_handler.redirect_request(
                req,
                io.BytesIO(b""),
                302,
                "Found",
                {},
                "https://evil.example/steal",
            )
        )
        for code, msg, hdrs, body in (
            (302, "Found", {"Location": "https://evil.example/steal"}, b""),
            (401, "Unauthorized", {}, b'{"error":"unauthorized"}'),
        ):
            headers = Message()
            for hk, hv in hdrs.items():
                headers[hk] = hv

            def make_http_resp(_self, _req, _code=code, _msg=msg, _hdrs=headers, _body=body):
                resp = urllib.response.addinfourl(
                    io.BytesIO(_body),
                    _hdrs,
                    "https://intake.eyeeh.ca/v1/admin/stats",
                    code=_code,
                )
                resp.msg = _msg  # type: ignore[attr-defined]
                return resp

            with mock.patch.object(urllib.request.HTTPSHandler, "https_open", make_http_resp):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(req, timeout=5)
                self.assertEqual(ctx.exception.code, code)

    def test_request_caps_reads_at_1mib_sanitizes_and_truncates_http_errors(self) -> None:
        oversized = b'{"ok":true}' + b"a" * (cli.MAX_RESPONSE_BYTES + 10)
        opener = _MockOpener(lambda _r, _t: _FakeResponse(oversized))
        with self.assertRaisesRegex(RuntimeError, "1048576 byte limit"):
            cli._request("https://intake.eyeeh.ca", "GET", "/v1/admin/stats", "x" * 24, opener=opener)

        bad_json_opener = _MockOpener(lambda _r, _t: _FakeResponse(b"<html>502 Bad Gateway</html>"))
        with self.assertRaisesRegex(RuntimeError, "Invalid JSON"):
            cli._request("https://intake.eyeeh.ca", "GET", "/v1/admin/stats", "x" * 24, opener=bad_json_opener)

        huge_err = io.BytesIO(
            b"\x1b]52;c;evil\x07\x1b[31m" + b"E" * (cli.MAX_ERROR_DETAIL_CHARS + 500)
        )

        def raise_http_err(req, _t):
            raise urllib.error.HTTPError(req.full_url, 502, "Bad Gateway", {}, huge_err)

        with self.assertRaises(RuntimeError) as ctx:
            cli._request(
                "https://intake.eyeeh.ca",
                "GET",
                "/v1/admin/stats",
                "x" * 24,
                opener=_MockOpener(raise_http_err),
            )
        msg = str(ctx.exception)
        self.assertTrue(msg.startswith("HTTP 502: "))
        self.assertNotIn("\x1b", msg)
        self.assertNotIn("evil", msg)
        self.assertTrue(msg.endswith("...(truncated)"))
        self.assertLessEqual(
            len(msg),
            len("HTTP 502: ") + cli.MAX_ERROR_DETAIL_CHARS + len("...(truncated)"),
        )

    def test_cli_validates_tip_id_clamps_limit_supports_delete_and_guards_custom_origin(self) -> None:
        env = {"EYEEH_INTAKE_ADMIN_TOKEN": "a" * 32}
        with mock.patch.dict(os.environ, env, clear=False):
            for cmd in (
                ["show", "   "],
                ["update", "", "--status", "verified"],
                ["show", ".."],
                ["show", "."],
                ["delete", "invalid_id"],
            ):
                stderr = io.StringIO()
                with mock.patch("sys.stderr", stderr):
                    code = cli.main(cmd)
                self.assertEqual(code, 1)

            # Custom origin blocked unless --allow-custom-origin is explicitly passed
            stderr = io.StringIO()
            with mock.patch("sys.stderr", stderr):
                code = cli.main(["--origin", "https://attacker.example", "stats"])
            self.assertEqual(code, 1)
            self.assertIn("--allow-custom-origin", stderr.getvalue())

            seen_calls: list[tuple[str, str, str]] = []

            def fake_request(origin, method, path, token, body=None, timeout=15, opener=None):
                seen_calls.append((origin, method, path))
                return {"ok": True}

            sample_tip_32 = "tip_" + "0123456789abcdef" * 2
            with mock.patch.object(cli, "_request", side_effect=fake_request):
                stdout = io.StringIO()
                with mock.patch("sys.stdout", stdout):
                    self.assertEqual(cli.main(["list", "--limit", "0"]), 0)
                    self.assertEqual(cli.main(["list", "--limit", "9999"]), 0)
                    self.assertEqual(
                        cli.main(["show", "tip_0123456789abcdef"]),
                        0,
                    )
                    self.assertEqual(
                        cli.main(["delete", sample_tip_32]),
                        0,
                    )
                    self.assertEqual(
                        cli.main(
                            [
                                "--origin",
                                "https://staging.eyeeh.ca",
                                "--allow-custom-origin",
                                "stats",
                            ]
                        ),
                        0,
                    )

            self.assertEqual(
                seen_calls,
                [
                    ("https://intake.eyeeh.ca", "GET", "/v1/admin/tips?limit=1"),
                    ("https://intake.eyeeh.ca", "GET", "/v1/admin/tips?limit=100"),
                    ("https://intake.eyeeh.ca", "GET", "/v1/admin/tips/tip_0123456789abcdef"),
                    (
                        "https://intake.eyeeh.ca",
                        "DELETE",
                        f"/v1/admin/tips/{sample_tip_32}",
                    ),
                    ("https://staging.eyeeh.ca", "GET", "/v1/admin/stats"),
                ],
            )

    def test_cli_sanitizes_c1_bidi_handles_cp1252_stdout_and_catches_timeouts(self) -> None:
        env = {"EYEEH_INTAKE_ADMIN_TOKEN": "a" * 32}
        with mock.patch.dict(os.environ, env, clear=False):
            # Simulate Windows CP1252 console stream that cannot encode CJK/emoji/Arabic directly
            raw_buf = io.BytesIO()
            cp1252_stdout = io.TextIOWrapper(raw_buf, encoding="cp1252", errors="strict")
            # Prevent reconfigure from switching mock stream to utf-8 so fallback path is tested
            cp1252_stdout.reconfigure = None  # type: ignore[method-assign]

            payload = {
                "entity_name": "株式会社テスト 🔒 \x9b31m\u202espoofed\x1b[0m",
                "summary": "Safe \x1b]52;c;ZXZpbA==\x07\x1b]0;pwn\x1b\\\x9d0;c1osc\u2066text",
                "corroborations_list": [
                    {"summary_note": "\x1b[2J\x1b[Hمرحبا \u202dclean"}
                ],
            }
            with mock.patch.object(cli, "_request", return_value=payload):
                with mock.patch("sys.stdout", cp1252_stdout):
                    code = cli.main(["stats"])
            self.assertEqual(code, 0)
            cp1252_stdout.flush()
            decoded = raw_buf.getvalue().decode("cp1252")
            parsed = json.loads(decoded)
            self.assertNotIn("\x9b", parsed["entity_name"])
            self.assertNotIn("\u202e", parsed["entity_name"])
            self.assertNotIn("\x1b", parsed["entity_name"])
            self.assertNotIn("ZXZpbA==", parsed["summary"])
            self.assertNotIn("pwn", parsed["summary"])
            self.assertNotIn("\x9d", parsed["summary"])
            self.assertNotIn("\u2066", parsed["summary"])
            self.assertNotIn("\x1b", parsed["corroborations_list"][0]["summary_note"])
            self.assertNotIn("\u202d", parsed["corroborations_list"][0]["summary_note"])
            self.assertIn("株式会社テスト", parsed["entity_name"])
            self.assertIn("مرحبا", parsed["corroborations_list"][0]["summary_note"])

            # ReDoS check on 32 KB pathological ANSI sequences (< 50 ms)
            import time

            for raw_ansi in ("\x1b]" * 16_000, "\x1b[" + "0" * 32_000):
                t0 = time.perf_counter()
                cleaned = cli._sanitize_terminal_text(raw_ansi)
                self.assertLess((time.perf_counter() - t0) * 1000.0, 50.0)
                self.assertNotIn("\x1b", cleaned)

            # Invalid --sector / --jurisdiction rejected by argparse choices
            for bad_args in (["list", "--sector", "bogus"], ["list", "--jurisdiction", "ZZ"]):
                with mock.patch("sys.stderr", io.StringIO()):
                    with self.assertRaises(SystemExit) as sys_exit:
                        cli.main(bad_args)
                    self.assertEqual(sys_exit.exception.code, 2)

            # TimeoutError is caught cleanly with exit code 1
            stderr = io.StringIO()
            with mock.patch.object(cli, "_request", side_effect=TimeoutError("timed out")):
                with mock.patch("sys.stderr", stderr):
                    code = cli.main(["stats"])
            self.assertEqual(code, 1)
            self.assertIn("timed out", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
