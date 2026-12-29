#!/usr/bin/env python3
"""Zero-dependency maintainer triage CLI for EyeEh Public Breach Intake (intake.eyeeh.ca).

Reads EYEEH_INTAKE_ADMIN_TOKEN from the environment (never written to disk).
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_ORIGIN = "https://intake.eyeeh.ca"
MAX_RESPONSE_BYTES = 1_048_576
MAX_ERROR_DETAIL_CHARS = 1_024
MIN_LIST_LIMIT = 1
MAX_LIST_LIMIT = 100
VALID_STATUSES = ("staged", "reviewing", "verified", "duplicate", "rejected", "published")
VALID_SECTORS = (
    "financial-services",
    "healthcare",
    "retail-hospitality",
    "public-sector",
    "logistics-supply-chain",
    "professional-services",
    "telecom-msp",
    "education-research",
    "energy-utilities",
    "saas-digital-commerce",
    "other",
)
VALID_JURISDICTIONS = (
    "CA",
    "BC",
    "AB",
    "SK",
    "MB",
    "ON",
    "QC",
    "NB",
    "NS",
    "PE",
    "NL",
    "YT",
    "NT",
    "NU",
)
TIP_ID_RE = re.compile(r"^tip_[0-9a-f]{16}(?:[0-9a-f]{16})?$")
PUBLIC_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
CONTROL_OR_WS_OR_BSLASH_RE = re.compile(r"[\x00-\x20\x7f\\]")
ANSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-_]"
)
UNSAFE_TERMINAL_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]"
)


def _sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences, C0/C1 control chars, and Unicode Bidi overrides."""
    cleaned = ANSI_ESCAPE_RE.sub("", text)
    return UNSAFE_TERMINAL_CHARS_RE.sub("", cleaned)


def _sanitize_json_value(value: Any) -> Any:
    if isinstance(value, str):
        return _sanitize_terminal_text(value)
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {_sanitize_terminal_text(str(k)): _sanitize_json_value(v) for k, v in value.items()}
    return value


def _configure_utf8_streams() -> None:
    """Ensure Windows consoles/pipes default safely to UTF-8 without CP1252 crashes."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


def _stdout_supports_utf8() -> bool:
    enc = getattr(sys.stdout, "encoding", None) or ""
    return enc.lower().replace("_", "-") in ("utf-8", "utf8", "utf-8-sig")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all HTTP redirects so Authorization: Bearer never leaks off-origin or over HTTP."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _build_https_opener() -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.UnknownHandler())
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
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


def _validate_tip_id(raw_tip_id: str) -> str:
    clean_tip_id = str(raw_tip_id or "").strip()
    if not clean_tip_id:
        raise ValueError("tip_id must not be empty.")
    if not TIP_ID_RE.fullmatch(clean_tip_id):
        raise ValueError(
            f"Invalid tip_id format (expected tip_<16 or 32 lowercase hex chars>): {clean_tip_id!r}"
        )
    return clean_tip_id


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
        raw_detail = _read_bounded(exc, MAX_RESPONSE_BYTES, fail_on_overflow=False).decode(
            "utf-8", errors="replace"
        )
        safe_detail = _sanitize_terminal_text(raw_detail)
        if len(safe_detail) > MAX_ERROR_DETAIL_CHARS:
            safe_detail = safe_detail[:MAX_ERROR_DETAIL_CHARS] + "...(truncated)"
        raise RuntimeError(f"HTTP {exc.code}: {safe_detail}") from exc


def main(argv: list[str] | None = None) -> int:
    _configure_utf8_streams()

    parser = argparse.ArgumentParser(description="Triage quarantined EyeEh public breach tips.")
    parser.add_argument("--origin", default=os.environ.get("EYEEH_INTAKE_ORIGIN", DEFAULT_ORIGIN))
    parser.add_argument(
        "--allow-custom-origin",
        action="store_true",
        help="Explicitly allow sending EYEEH_INTAKE_ADMIN_TOKEN to a non-default origin.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("stats", help="Show aggregate tip counts by status, channel, sector, and PT.")

    list_p = sub.add_parser("list", help="List quarantined breach tips.")
    list_p.add_argument("--channel", choices=("private_triage", "private_sensitive"))
    list_p.add_argument("--status", choices=VALID_STATUSES)
    list_p.add_argument("--sector", choices=VALID_SECTORS)
    list_p.add_argument("--jurisdiction", choices=VALID_JURISDICTIONS)
    list_p.add_argument("--limit", type=int, default=25)

    show_p = sub.add_parser(
        "show",
        help="Show full details and corroborations for a tip ID or corroboration receipt ID.",
    )
    show_p.add_argument("tip_id")

    upd_p = sub.add_parser("update", help="Update triage status for a tip ID.")
    upd_p.add_argument("tip_id")
    upd_p.add_argument("--status", required=True, choices=VALID_STATUSES)

    del_p = sub.add_parser(
        "delete",
        help="Delete a staged tip or individual corroboration by receipt ID (PIPEDA/Law 25).",
    )
    del_p.add_argument("tip_id")

    args = parser.parse_args(argv)
    token = os.environ.get("EYEEH_INTAKE_ADMIN_TOKEN", "").strip()
    if len(token) < 24:
        print(
            "ERROR: Set EYEEH_INTAKE_ADMIN_TOKEN (>= 24 chars) in the environment.",
            file=sys.stderr,
        )
        return 1

    try:
        checked_origin = _check_origin(args.origin)
        if checked_origin != DEFAULT_ORIGIN and not args.allow_custom_origin:
            raise ValueError(
                f"Refusing to send admin token to custom origin {checked_origin!r} without --allow-custom-origin."
            )

        if args.command == "stats":
            res = _request(checked_origin, "GET", "/v1/admin/stats", token)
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
            res = _request(checked_origin, "GET", f"/v1/admin/tips?{qs}", token)
        elif args.command == "show":
            tip_id = urllib.parse.quote(_validate_tip_id(args.tip_id), safe="")
            res = _request(checked_origin, "GET", f"/v1/admin/tips/{tip_id}", token)
        elif args.command == "update":
            tip_id = urllib.parse.quote(_validate_tip_id(args.tip_id), safe="")
            res = _request(
                checked_origin,
                "PATCH",
                f"/v1/admin/tips/{tip_id}",
                token,
                body={"status": args.status},
            )
        else:
            tip_id = urllib.parse.quote(_validate_tip_id(args.tip_id), safe="")
            res = _request(checked_origin, "DELETE", f"/v1/admin/tips/{tip_id}", token)
    except (
        ValueError,
        RuntimeError,
        urllib.error.URLError,
        TimeoutError,
        http.client.HTTPException,
        OSError,
    ) as exc:
        print(f"ERROR: {_sanitize_terminal_text(str(exc))}", file=sys.stderr)
        return 1

    sanitized = _sanitize_json_value(res)
    use_ascii = not _stdout_supports_utf8()
    try:
        print(json.dumps(sanitized, indent=2, ensure_ascii=use_ascii))
    except UnicodeEncodeError:
        print(json.dumps(sanitized, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
