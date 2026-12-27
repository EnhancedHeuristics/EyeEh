import io
import json
import os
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

    def test_https_opener_blocks_http_and_redirects(self) -> None:
        opener = cli._build_https_opener()
        http_req = urllib.request.Request("http://intake.eyeeh.ca/v1/admin/stats")
        with self.assertRaises(urllib.error.URLError):
            opener.open(http_req, timeout=5)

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

    def test_request_caps_reads_at_1mib_and_handles_http_errors(self) -> None:
        oversized = b'{"ok":true}' + b"a" * (cli.MAX_RESPONSE_BYTES + 10)
        opener = _MockOpener(lambda _r, _t: _FakeResponse(oversized))
        with self.assertRaisesRegex(RuntimeError, "1048576 byte limit"):
            cli._request("https://intake.eyeeh.ca", "GET", "/v1/admin/stats", "x" * 24, opener=opener)

        bad_json_opener = _MockOpener(lambda _r, _t: _FakeResponse(b"<html>502 Bad Gateway</html>"))
        with self.assertRaisesRegex(RuntimeError, "Invalid JSON"):
            cli._request("https://intake.eyeeh.ca", "GET", "/v1/admin/stats", "x" * 24, opener=bad_json_opener)

        huge_err = io.BytesIO(b"E" * (cli.MAX_RESPONSE_BYTES + 500))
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
        self.assertLessEqual(len(msg), len("HTTP 502: ") + cli.MAX_RESPONSE_BYTES)

    def test_cli_rejects_empty_tip_id_and_clamps_limit(self) -> None:
        env = {"EYEEH_INTAKE_ADMIN_TOKEN": "a" * 32}
        with mock.patch.dict(os.environ, env, clear=False):
            for cmd in (["show", "   "], ["update", "", "--status", "verified"]):
                stderr = io.StringIO()
                with mock.patch("sys.stderr", stderr):
                    code = cli.main(cmd)
                self.assertEqual(code, 1)
                self.assertIn("tip_id must not be empty", stderr.getvalue())

            seen_urls: list[str] = []

            def fake_request(origin, method, path, token, body=None, timeout=15, opener=None):
                seen_urls.append(path)
                return {"items": []}

            with mock.patch.object(cli, "_request", side_effect=fake_request):
                stdout = io.StringIO()
                with mock.patch("sys.stdout", stdout):
                    self.assertEqual(cli.main(["list", "--limit", "0"]), 0)
                    self.assertEqual(cli.main(["list", "--limit", "9999"]), 0)

            self.assertEqual(seen_urls, ["/v1/admin/tips?limit=1", "/v1/admin/tips?limit=200"])


if __name__ == "__main__":
    unittest.main()
