#!/usr/bin/env python3
"""Zero-dependency maintainer triage CLI for EyeEh Public Breach Intake (intake.eyeeh.ca).

Reads EYEEH_INTAKE_ADMIN_TOKEN from the environment (never written to disk).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ORIGIN = "https://intake.eyeeh.ca"
MAX_RESPONSE_BYTES = 1_048_576
MIN_LIST_LIMIT = 1
MAX_LIST_LIMIT = 200
VALID_STATUSES = ("staged", "reviewing", "verified", "duplicate", "rejected", "published")
PUBLIC_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
CONTROL_OR_WS_OR_BSLASH_RE = re.compile(r"[\x00-\x20\x7f\\]")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so Authorization: Bearer never leaks off-origin or over HTTP."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _build_https_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def _check_origin(origin: str) -> str:
    raw = str(origin or "").strip()
    if not raw or CONTROL_OR_WS_OR_BSLASH_RE.search(raw):
        raise ValueError(f"Intake origin contains invalid characters: {origin!r}")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"Intake origin must be an HTTPS URL without credentials: {origin!r}")
    if (parsed.path and parsed.path != "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError(f"Intake origin must not include path, query, or fragment: {origin!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Intake origin has an invalid port: {origin!r}") from exc
    if port is not None and port != 443:
        raise ValueError(f"Intake origin must use default HTTPS port 443: {origin!r}")
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname or hostname == "localhost" or hostname.endswith((".localhost", ".local")):
        raise ValueError(f"Intake origin must be a public hostname: {origin!r}")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ValueError(f"Intake origin must not be an IP literal: {origin!r}")
    if not PUBLIC_HOSTNAME_RE.match(hostname):
        raise ValueError(f"Intake origin must be a valid FQDN hostname: {origin!r}")
    return f"https://{hostname}"


def _read_bounded(stream: object, max_bytes: int = MAX_RESPONSE_BYTES, *, fail_on_overflow: bool = True) -> bytes:
    raw = stream.read(max_bytes + 1)  # type: ignore[attr-defined]
    if len(raw) > max_bytes:
        if fail_on_overflow:
            raise RuntimeError(f"Response exceeded {max_bytes} byte limit")
        return raw[:max_bytes]
    return raw


def _request(
    origin: str,
    method: str,
    path: str,
    token: str,
    body: dict | None = None,
    timeout: int = 15,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict:
    url = f"{_check_origin(origin)}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "User-Agent": "EyeEh-BreachTriage/1.0",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
    )
    client = opener if opener is not None else _build_https_opener()
    try:
        with client.open(req, timeout=timeout) as resp:
            raw = _read_bounded(resp, MAX_RESPONSE_BYTES, fail_on_overflow=True)
            try:
                return json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RuntimeError("Invalid JSON response from intake API") from exc
    except urllib.error.HTTPError as exc:
        detail = _read_bounded(exc, MAX_RESPONSE_BYTES, fail_on_overflow=False).decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Triage quarantined EyeEh public breach tips.")
    parser.add_argument("--origin", default=os.environ.get("EYEEH_INTAKE_ORIGIN", DEFAULT_ORIGIN))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("stats", help="Show aggregate tip counts by status, channel, sector, and PT.")

    list_p = sub.add_parser("list", help="List quarantined breach tips.")
    list_p.add_argument("--channel", choices=("private_triage", "private_sensitive"))
    list_p.add_argument("--status", choices=VALID_STATUSES)
    list_p.add_argument("--sector")
    list_p.add_argument("--jurisdiction")
    list_p.add_argument("--limit", type=int, default=25)

    show_p = sub.add_parser("show", help="Show full details and corroborations for a tip ID.")
    show_p.add_argument("tip_id")

    upd_p = sub.add_parser("update", help="Update triage status for a tip ID.")
    upd_p.add_argument("tip_id")
    upd_p.add_argument("--status", required=True, choices=VALID_STATUSES)

    args = parser.parse_args(argv)
    token = os.environ.get("EYEEH_INTAKE_ADMIN_TOKEN", "").strip()
    if len(token) < 24:
        print(
            "ERROR: Set EYEEH_INTAKE_ADMIN_TOKEN (>= 24 chars) in the environment.",
            file=sys.stderr,
        )
        return 1

    try:
        if args.command == "stats":
            res = _request(args.origin, "GET", "/v1/admin/stats", token)
        elif args.command == "list":
            clamped_limit = max(MIN_LIST_LIMIT, min(MAX_LIST_LIMIT, int(args.limit)))
            params = {
                k: v
                for k, v in {
                    "channel": args.channel,
                    "status": args.status,
                    "sector": args.sector,
                    "jurisdiction": args.jurisdiction,
                    "limit": str(clamped_limit),
                }.items()
                if v is not None
            }
            qs = urllib.parse.urlencode(params)
            res = _request(args.origin, "GET", f"/v1/admin/tips?{qs}", token)
        elif args.command == "show":
            clean_tip_id = str(args.tip_id or "").strip()
            if not clean_tip_id:
                raise ValueError("tip_id must not be empty.")
            tip_id = urllib.parse.quote(clean_tip_id, safe="")
            res = _request(args.origin, "GET", f"/v1/admin/tips/{tip_id}", token)
        else:
            clean_tip_id = str(args.tip_id or "").strip()
            if not clean_tip_id:
                raise ValueError("tip_id must not be empty.")
            tip_id = urllib.parse.quote(clean_tip_id, safe="")
            res = _request(
                args.origin,
                "PATCH",
                f"/v1/admin/tips/{tip_id}",
                token,
                body={"status": args.status},
            )
    except (ValueError, RuntimeError, urllib.error.URLError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
