#!/usr/bin/env python3
"""Zero-dependency NORAD GP/TLE spacecraft catalog builder for EyeEh Atlas.

Fetches real orbital elements from CelesTrak (2 polite HTTP GETs max per run:
satcat.csv + GROUP=active&FORMAT=tle) or falls back to tle.ivanstanojevic.me
(--fallback-tle-api) to seed the initial real baseline without exceeding
CelesTrak's 2-hour cooldown.

Writes:
  - site/assets/data/satellites-tle.json (compact columnar catalog)
  - site/assets/data/tle/canadian-sovereign.tle
  - site/assets/data/tle/canadian-business-core.tle
  - site/assets/data/tle/starlink.tle
  - site/assets/data/tle/all-canadian-ops.tle

Zero fabricated orbital elements. BOM-free UTF-8 + LF only.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import ipaddress
import json
import math
import os
import re
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ATLAS_CONFIG = REPO_ROOT / "config" / "atlas.json"
DEFAULT_JSON_OUT = REPO_ROOT / "site" / "assets" / "data" / "satellites-tle.json"
DEFAULT_TLE_DIR = REPO_ROOT / "site" / "assets" / "data" / "tle"

USER_AGENT = "EyeEh-AtlasTLE/1.0 (+https://eyeeh.ca/atlas/; security@enhancedheuristics.ca)"
SATCAT_URL = "https://celestrak.org/pub/satcat.csv"
ACTIVE_TLE_URL = "https://celestrak.org/NORAD/elements/gp.php?GROUP=active&FORMAT=tle"
TLE_API_BASE = "https://tle.ivanstanojevic.me/api/tle/"
ALLOWED_TLE_HOSTS = frozenset({"celestrak.org", "tle.ivanstanojevic.me"})
MAX_HTTP_REDIRECTS = 3
MAX_SATCAT_TLE_BYTES = 32 * 1024 * 1024
MAX_FALLBACK_JSON_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_EPOCH_AGE_DAYS = 45

MU_EARTH = 398600.4418  # km^3 / s^2
R_EARTH = 6378.137  # km

FIELDS = [
    "norad_id",
    "intl_des",
    "name",
    "program_id",
    "owner",
    "ownership",
    "orbit",
    "epoch",
    "inc_deg",
    "period_min",
    "apogee_km",
    "perigee_km",
    "tle1",
    "tle2",
]

BUNDLE_FILENAMES = (
    ("canadian-sovereign", "canadian-sovereign.tle", "Canadian Sovereign & Licensed Spacecraft"),
    ("canadian-business-core", "canadian-business-core.tle", "Canadian Sovereign + Core Business & PNT/Weather"),
    ("starlink", "starlink.tle", "SpaceX Starlink Active Fleet"),
    ("all-canadian-ops", "all-canadian-ops.tle", "All Operational Spacecraft Utilized in Canada"),
)

OWNERSHIP_SORT_RANK = {
    "canadian_sovereign": 0,
    "shared_public_utility": 1,
    "foreign_ised_approved": 2,
}

NON_PAYLOAD_RE = re.compile(r"\b(?:DEB|R/B|AKM|FAIRING|ADAPTER|COOLANT|SHROUD|TANK)\b", re.IGNORECASE)
DEBRIS_PREFIX_RE = re.compile(r"^OBJECT\s+[A-Z0-9]+$", re.IGNORECASE)
NON_OPERATIONAL_MARKER_RE = re.compile(r"\[\s*-\s*\]")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
FORBIDDEN_TITLE_RE = re.compile(
    r"\b(?:" + "eng" + r"ineer\w*|ing[e\u00e9]nieur\w*|ing[e\u00e9]nierie\w*)",
    re.IGNORECASE,
)

# Exact classification table mapped to config/atlas.json program IDs.
PROGRAM_RULES: list[tuple[re.Pattern[str], str, str, str]] = [
    # Telesat GEO fleet
    (re.compile(r"^ANIK\s+F1R\b", re.I), "sat-telesat-anik-f1r", "canadian_sovereign", "Telesat"),
    (re.compile(r"^ANIK\s+F2\b", re.I), "sat-telesat-anik-f2", "canadian_sovereign", "Telesat"),
    (re.compile(r"^ANIK\s+F3\b", re.I), "sat-telesat-anik-f3", "canadian_sovereign", "Telesat"),
    (re.compile(r"^ANIK\s+G1\b", re.I), "sat-telesat-anik-g1", "canadian_sovereign", "Telesat"),
    (re.compile(r"^ANIK\b", re.I), "sat-telesat-geo", "canadian_sovereign", "Telesat"),
    (re.compile(r"^NIMIQ\s+4\b", re.I), "sat-telesat-nimiq-4", "canadian_sovereign", "Telesat"),
    (re.compile(r"^NIMIQ\s+5\b", re.I), "sat-telesat-nimiq-5", "canadian_sovereign", "Telesat"),
    (re.compile(r"^NIMIQ\s+6\b", re.I), "sat-telesat-nimiq-6", "canadian_sovereign", "Telesat"),
    (re.compile(r"^NIMIQ\b", re.I), "sat-telesat-geo", "canadian_sovereign", "Telesat"),
    (re.compile(r"^TELSTAR\s+11N\b", re.I), "sat-telesat-telstar-11n", "canadian_sovereign", "Telesat"),
    (re.compile(r"^TELSTAR\s+12V\b|^TELSTAR\s+12\s+VANTAGE\b", re.I), "sat-telesat-telstar-12v", "canadian_sovereign", "Telesat"),
    (re.compile(r"^TELSTAR\s+18V\b|^TELSTAR\s+18\s+VANTAGE\b", re.I), "sat-telesat-telstar-18v", "canadian_sovereign", "Telesat"),
    (re.compile(r"^TELSTAR\s+19V\b|^TELSTAR\s+19\s+VANTAGE\b", re.I), "sat-telesat-telstar-19v", "canadian_sovereign", "Telesat"),
    (re.compile(r"^TELSTAR\b", re.I), "sat-telesat-geo", "canadian_sovereign", "Telesat"),
    # Other Canadian sovereign / licensed
    (re.compile(r"^CIEL[\s-]*2\b", re.I), "sat-ciel-2", "canadian_sovereign", "Ciel Satellite / Telesat"),
    (re.compile(r"^TERRESTAR\b|^ECHOSTAR\s+T1\b", re.I), "sat-terrestar-t1", "canadian_sovereign", "TerreStar Solutions / EchoStar"),
    (re.compile(r"^RADARSAT[\s-]*2\b", re.I), "sat-mda-radarsat2", "canadian_sovereign", "MDA Space"),
    (re.compile(r"^RCM[\s-]*[123]\b", re.I), "sat-csa-rcm", "canadian_sovereign", "Canadian Space Agency"),
    (re.compile(r"^(?:SCISAT|NEOSSAT)\b", re.I), "sat-csa-scisat-neossat", "canadian_sovereign", "Canadian Space Agency"),
    (re.compile(r"^GHGSAT\b", re.I), "sat-ghgsat", "canadian_sovereign", "GHGSat"),
    (re.compile(r"^KEPLER\b", re.I), "sat-kepler-leo", "canadian_sovereign", "Kepler Communications"),
    (re.compile(r"^WYVERN\b", re.I), "sat-wyvern-dragonette", "canadian_sovereign", "Wyvern"),
    (re.compile(r"^(?:NORTHSTAR|SKYLARK)\b", re.I), "sat-northstar-ssa", "canadian_sovereign", "NorthStar Earth & Space"),
    # Shared global PNT & meteorological utilities
    (re.compile(r"^GPS\s+", re.I), "sat-gps-waas", "shared_public_utility", "U.S. Space Force (GPS / WAAS)"),
    (re.compile(r"^(?:GSAT\d|GALILEO)", re.I), "sat-galileo", "shared_public_utility", "EU Space Programme (Galileo)"),
    (re.compile(r"^GOES[\s-]", re.I), "sat-goes-east-west", "shared_public_utility", "NOAA / ECCC"),
    # Foreign ISED-approved fleets & business-utilized constellations
    (re.compile(r"^STARLINK\b", re.I), "sat-starlink", "foreign_ised_approved", "SpaceX Starlink"),
    (re.compile(r"^ONEWEB\b", re.I), "sat-oneweb", "foreign_ised_approved", "Eutelsat OneWeb"),
    (re.compile(r"^KUIPER\b", re.I), "sat-amazon-kuiper", "foreign_ised_approved", "Amazon Project Kuiper"),
    (re.compile(r"^O3B\b", re.I), "sat-ses-o3b", "foreign_ised_approved", "SES"),
    (re.compile(r"^(?:VIASAT|INMARSAT|GX[\s-]?\d)\b", re.I), "sat-viasat-inmarsat", "foreign_ised_approved", "Viasat / Inmarsat"),
    (re.compile(r"^(?:JUPITER|ECHOSTAR[\s-]*(?:19|XIX|24|XXIV))\b", re.I), "sat-hughes-jupiter3", "foreign_ised_approved", "Hughes / EchoStar"),
    (re.compile(r"^(?:ECHOSTAR|SPACEWAY)\b", re.I), "sat-echostar-fleet", "foreign_ised_approved", "Hughes / EchoStar"),
    (re.compile(r"^(?:INTELSAT|GALAXY)\b", re.I), "sat-intelsat-fleet", "foreign_ised_approved", "Intelsat"),
    (re.compile(r"^IRIDIUM\b", re.I), "sat-iridium-next", "foreign_ised_approved", "Iridium"),
    (re.compile(r"^GLOBALSTAR\b", re.I), "sat-globalstar", "foreign_ised_approved", "Globalstar"),
    (re.compile(r"^ORBCOMM\b", re.I), "sat-orbcomm", "foreign_ised_approved", "Orbcomm"),
    (re.compile(r"^(?:LEMUR|SPIRE|EXACTEARTH)\b", re.I), "sat-spire-exactearth", "foreign_ised_approved", "Spire Global / exactEarth"),
    (re.compile(r"^(?:BLUEBIRD|BLUEWALKER)\b", re.I), "sat-ast-spacemobile", "foreign_ised_approved", "AST SpaceMobile"),
]

# Active search terms used strictly by --fallback-tle-api for the initial compact seed.
FALLBACK_SEARCH_TERMS: list[tuple[str, int]] = [
    ("ANIK", 30),
    ("NIMIQ", 20),
    ("TELSTAR", 20),
    ("CIEL 2", 10),
    ("TERRESTAR", 10),
    ("RADARSAT", 15),
    ("RCM-", 10),
    ("SCISAT", 10),
    ("NEOSSAT", 10),
    ("GHGSAT", 30),
    ("KEPLER", 30),
    ("WYVERN", 15),
    ("NORTHSTAR", 15),
    ("SKYLARK", 15),
    ("CASSIOPE", 5),
    ("M3MSAT", 5),
    ("SAPPHIRE", 5),
    ("ONEWEB", 100),
    ("IRIDIUM", 100),
    ("GLOBALSTAR", 40),
    ("ORBCOMM", 40),
    ("LEMUR", 60),
    ("O3B", 40),
    ("VIASAT", 20),
    ("INMARSAT", 30),
    ("ECHOSTAR", 30),
    ("INTELSAT", 50),
    ("GALAXY", 40),
    ("BLUEBIRD", 20),
    ("GPS ", 40),
    ("GSAT", 40),
    ("GOES ", 20),
    ("STARLINK", 100),
]


def clean_name(raw: str) -> str:
    text = CTRL_RE.sub(" ", str(raw or "")).strip()
    if text.startswith("0 "):
        text = text[2:].strip()
    text = re.sub(r"\s+", " ", text)[:80]
    if FORBIDDEN_TITLE_RE.search(text):
        text = FORBIDDEN_TITLE_RE.sub("", text).strip()
    return text


def verify_tle_checksum(line: str) -> bool:
    """Validates exact 69-char NORAD TLE Line 1 or Line 2 modulo-10 checksum."""
    if not isinstance(line, str) or len(line) != 69:
        return False
    if line[0] not in ("1", "2") or line[1] != " ":
        return False
    check_char = line[68]
    if not check_char.isdigit():
        return False
    total = 0
    for ch in line[:68]:
        if ch.isdigit():
            total += int(ch)
        elif ch == "-":
            total += 1
    return (total % 10) == int(check_char)


def parse_tle_epoch(tle1: str) -> str:
    """Converts TLE Line 1 epoch (YYDDD.DDDDDDDD) to ISO-8601 UTC string."""
    yy_str = tle1[18:20].strip()
    doy_str = tle1[20:32].strip()
    if not yy_str.isdigit():
        raise ValueError(f"Invalid TLE epoch year: {yy_str!r}")
    yy = int(yy_str)
    year = 1900 + yy if yy >= 57 else 2000 + yy
    doy_float = float(doy_str)
    if not math.isfinite(doy_float) or doy_float < 1.0 or doy_float >= 367.0:
        raise ValueError(f"Invalid TLE epoch day-of-year: {doy_str!r}")
    base = dt.datetime(year, 1, 1, tzinfo=dt.timezone.utc)
    ts = base + dt.timedelta(days=doy_float - 1.0)
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_intl_designator(tle1: str) -> str:
    """Converts TLE Line 1 columns 10-17 (e.g. '19033A  ') into COSPAR ('2019-033A')."""
    raw = tle1[9:17].strip()
    if len(raw) < 5 or not raw[:5].isdigit():
        return ""
    yy = int(raw[:2])
    year = 1900 + yy if yy >= 57 else 2000 + yy
    return f"{year}-{raw[2:]}"


def compute_keplerian_elements(tle2: str) -> dict[str, object]:
    """Derives orbital inclination, period, apogee, perigee, and regime from TLE Line 2."""
    inc_deg = float(tle2[8:16].strip())
    ecc = float("0." + tle2[26:33].strip())
    mean_motion = float(tle2[52:63].strip())
    if mean_motion <= 0.0:
        raise ValueError("Mean motion must be positive")
    n_rad_s = mean_motion * 2.0 * math.pi / 86400.0
    semi_major_km = (MU_EARTH / (n_rad_s * n_rad_s)) ** (1.0 / 3.0)
    apogee_km = semi_major_km * (1.0 + ecc) - R_EARTH
    perigee_km = semi_major_km * (1.0 - ecc) - R_EARTH
    period_min = 1440.0 / mean_motion

    if 0.9 <= mean_motion <= 1.1 and ecc < 0.05:
        orbit = "GEO"
    elif 1.1 < mean_motion < 11.25 and ecc < 0.25:
        orbit = "MEO"
    elif mean_motion >= 11.25 and ecc < 0.25:
        orbit = "LEO"
    else:
        orbit = "HEO"

    return {
        "inc_deg": round(inc_deg, 2),
        "eccentricity": round(ecc, 6),
        "mean_motion": round(mean_motion, 5),
        "period_min": round(period_min, 1),
        "apogee_km": round(apogee_km, 1),
        "perigee_km": round(perigee_km, 1),
        "orbit": orbit,
    }


def classify_spacecraft(
    name: str,
    norad_id: int,
    satcat_row: dict[str, str] | None,
) -> dict[str, str] | None:
    """Classifies an active payload spacecraft against EyeEh's Canadian operational catalog."""
    cleaned = clean_name(name)
    if not cleaned:
        return None
    if (
        NON_PAYLOAD_RE.search(cleaned)
        or DEBRIS_PREFIX_RE.fullmatch(cleaned)
        or NON_OPERATIONAL_MARKER_RE.search(cleaned)
    ):
        return None
    if satcat_row is not None:
        ops = (satcat_row.get("OPS_STATUS_CODE") or "").strip().upper()
        obj_type = (satcat_row.get("OBJECT_TYPE") or "").strip().upper()
        if ops == "D":
            return None
        if obj_type and obj_type != "PAY":
            return None

    owner_code = (satcat_row.get("OWNER") or "").strip().upper() if satcat_row else ""

    for pat, program_id, ownership, operator in PROGRAM_RULES:
        if pat.search(cleaned):
            resolved_owner = owner_code or ("CA" if ownership == "canadian_sovereign" else "")
            return {
                "program_id": program_id,
                "owner": resolved_owner,
                "ownership": ownership,
                "operator": operator,
            }

    if owner_code == "CA":
        return {
            "program_id": "sat-ca-other",
            "owner": "CA",
            "ownership": "canadian_sovereign",
            "operator": "Canadian Licensed / CSA",
        }

    return None


def parse_tle_text(text: str) -> list[tuple[int, str, str, str]]:
    """Parses standard 3-line NORAD TLE text into (norad_id, name, tle1, tle2) tuples."""
    lines = [ln.rstrip("\r\n") for ln in text.splitlines() if ln.strip()]
    out: list[tuple[int, str, str, str]] = []
    i = 0
    while i < len(lines) - 2:
        name = lines[i].strip()
        l1 = lines[i + 1].rstrip()
        l2 = lines[i + 2].rstrip()
        if l1.startswith("1 ") and l2.startswith("2 "):
            if verify_tle_checksum(l1) and verify_tle_checksum(l2):
                nid_str = l1[2:7].strip()
                if nid_str.isdigit():
                    out.append((int(nid_str), clean_name(name), l1, l2))
            i += 3
        else:
            i += 1
    return out


def parse_satcat_csv(text: str) -> dict[str, dict[str, str]]:
    """Indexes CelesTrak satcat.csv rows by NORAD catalog ID string."""
    by_id: dict[str, dict[str, str]] = {}
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        nid = (row.get("NORAD_CAT_ID") or "").strip().lstrip("0")
        if nid:
            by_id[nid] = row
    return by_id


def render_tle_bundle(rows: list[list[object]]) -> str:
    """Renders compact standard 3-line LF-only NORAD TLE text for a list of spacecraft tuples."""
    parts: list[str] = []
    for row in rows:
        name = str(row[2])
        tle1 = str(row[12])
        tle2 = str(row[13])
        parts.append(f"{name}\n{tle1}\n{tle2}\n")
    return "".join(parts)


def _parse_iso_utc(value: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def build_tle_catalog(
    tle_records: list[tuple[int, str, str, str]],
    satcat_by_id: dict[str, dict[str, str]],
    atlas_cfg: dict | None,
    generated_at: str,
    source_label: str,
    source_url: str,
    *,
    max_epoch_age_days: int | None = DEFAULT_MAX_EPOCH_AGE_DAYS,
) -> tuple[dict, dict[str, str]]:
    """Builds compact columnar satellites-tle.json dict + 4 standard .tle bundles."""
    seen: set[int] = set()
    rows: list[list[object]] = []
    ref_dt = _parse_iso_utc(generated_at) or dt.datetime.now(dt.timezone.utc)
    enforce_epoch_cutoff = (
        not satcat_by_id and max_epoch_age_days is not None and max_epoch_age_days > 0
    )
    max_age_sec = int(max_epoch_age_days) * 86400 if enforce_epoch_cutoff and max_epoch_age_days else 0
    counts_by_ownership: dict[str, int] = {
        "canadian_sovereign": 0,
        "shared_public_utility": 0,
        "foreign_ised_approved": 0,
    }
    counts_by_orbit: dict[str, int] = {"LEO": 0, "MEO": 0, "GEO": 0, "HEO": 0}
    program_labels: dict[str, str] = {
        "sat-telesat-geo": "Telesat Anik / Nimiq / Telstar GEO",
        "sat-ca-other": "Other Canadian-Owned / CSA Payloads",
        "sat-echostar-fleet": "Hughes / EchoStar Legacy & Spaceway GEO Fleet",
    }
    if atlas_cfg and isinstance(atlas_cfg.get("satellites"), list):
        for s in atlas_cfg["satellites"]:
            if isinstance(s, dict) and s.get("id") and s.get("name"):
                program_labels[str(s["id"])] = str(s["name"])

    for norad_id, name, tle1, tle2 in tle_records:
        if norad_id in seen:
            continue
        if not verify_tle_checksum(tle1) or not verify_tle_checksum(tle2):
            continue
        satcat_row = satcat_by_id.get(str(norad_id))
        info = classify_spacecraft(name, norad_id, satcat_row)
        if info is None:
            continue
        try:
            kep = compute_keplerian_elements(tle2)
            epoch = parse_tle_epoch(tle1)
            intl_des = parse_intl_designator(tle1)
        except (ValueError, IndexError):
            continue
        if enforce_epoch_cutoff:
            ep_dt = _parse_iso_utc(epoch)
            if ep_dt is None or (ref_dt - ep_dt).total_seconds() > max_age_sec:
                continue

        seen.add(norad_id)
        ownership = info["ownership"]
        orbit = str(kep["orbit"])
        counts_by_ownership[ownership] = counts_by_ownership.get(ownership, 0) + 1
        counts_by_orbit[orbit] = counts_by_orbit.get(orbit, 0) + 1

        rows.append([
            norad_id,
            intl_des,
            name,
            info["program_id"],
            info["owner"],
            ownership,
            orbit,
            epoch,
            kep["inc_deg"],
            kep["period_min"],
            kep["apogee_km"],
            kep["perigee_km"],
            tle1,
            tle2,
        ])

    # Deterministic order: Canadian sovereign -> shared utilities -> non-Starlink foreign -> Starlink.
    def sort_key(row: list[object]) -> tuple[int, int, str, int]:
        program_id = str(row[3])
        ownership = str(row[5])
        is_starlink = 1 if program_id == "sat-starlink" else 0
        return (OWNERSHIP_SORT_RANK.get(ownership, 9), is_starlink, str(row[2]).upper(), int(row[0]))

    rows.sort(key=sort_key)

    sovereign_rows = [r for r in rows if r[5] == "canadian_sovereign"]
    core_rows = [r for r in rows if r[3] != "sat-starlink"]
    starlink_rows = [r for r in rows if r[3] == "sat-starlink"]

    bundles_map = {
        "canadian-sovereign.tle": render_tle_bundle(sovereign_rows),
        "canadian-business-core.tle": render_tle_bundle(core_rows),
        "starlink.tle": render_tle_bundle(starlink_rows),
        "all-canadian-ops.tle": render_tle_bundle(rows),
    }

    bundles_meta = [
        {
            "id": bid,
            "filename": fname,
            "label": label,
            "path": f"/assets/data/tle/{fname}",
            "count": (
                len(sovereign_rows)
                if bid == "canadian-sovereign"
                else len(core_rows)
                if bid == "canadian-business-core"
                else len(starlink_rows)
                if bid == "starlink"
                else len(rows)
            ),
        }
        for bid, fname, label in BUNDLE_FILENAMES
    ]

    used_programs = sorted({str(r[3]) for r in rows})
    programs_out = {pid: program_labels.get(pid, pid) for pid in used_programs}

    catalog = {
        "schema_version": 1,
        "generated_at": generated_at,
        "source": source_label,
        "source_url": source_url,
        "fields": FIELDS,
        "counts": {
            "total": len(rows),
            "canadian_sovereign": counts_by_ownership.get("canadian_sovereign", 0),
            "shared_public_utility": counts_by_ownership.get("shared_public_utility", 0),
            "foreign_ised_approved": counts_by_ownership.get("foreign_ised_approved", 0),
            "starlink": len(starlink_rows),
            "by_orbit": counts_by_orbit,
        },
        "programs": programs_out,
        "bundles": bundles_meta,
        "spacecraft": rows,
    }
    return catalog, bundles_map


def _resolve_and_verify_global_ips(hostname: str) -> None:
    """Resolves DNS for hostname and verifies every returned IP is globally routable."""
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for host {hostname!r}") from exc
    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for host {hostname!r}")
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(f"Invalid resolved IP for host {hostname!r}") from exc
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Rejected non-global resolved IP for host {hostname!r}")


def _validate_allowed_https_url(
    url: str,
    allowed_hosts: frozenset[str] = ALLOWED_TLE_HOSTS,
) -> str:
    raw = str(url or "").strip()
    if not raw or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() or ch == "\\" for ch in raw):
        raise ValueError(f"Rejected URL with control, whitespace, or backslash characters: {url!r}")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Rejected non-HTTPS or credentialed URL: {url!r}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Rejected non-443 port in URL: {url!r}")
    host = (parsed.hostname or "").lower()
    if host not in allowed_hosts:
        raise ValueError(f"Rejected host outside TLE allowlist: {host!r}")
    return parsed.geturl()


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforces HTTPS:443, host allowlist, global DNS IP check, and hop cap across HTTP redirects."""

    def __init__(
        self,
        max_redirects: int = MAX_HTTP_REDIRECTS,
        allowed_hosts: frozenset[str] = ALLOWED_TLE_HOSTS,
        verify_dns: bool = True,
    ) -> None:
        super().__init__()
        self.max_redirects = max(0, int(max_redirects))
        self.allowed_hosts = allowed_hosts
        self.verify_dns = verify_dns

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request:
        hops = int(getattr(req, "_eyeeh_redirect_hops", 0)) + 1
        if hops > self.max_redirects:
            raise urllib.error.URLError(f"Exceeded max redirects ({self.max_redirects})")
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            safe_target = _validate_allowed_https_url(resolved, self.allowed_hosts)
            if self.verify_dns:
                target_host = (urllib.parse.urlparse(safe_target).hostname or "").lower()
                _resolve_and_verify_global_ips(target_host)
        except ValueError as exc:
            raise urllib.error.URLError(str(exc)) from exc
        next_req = super().redirect_request(req, fp, code, msg, headers, safe_target)
        if next_req is None:
            raise urllib.error.URLError("Unable to construct redirect request")
        setattr(next_req, "_eyeeh_redirect_hops", hops)
        return next_req


def _build_safe_https_opener(
    allowed_hosts: frozenset[str] = ALLOWED_TLE_HOSTS,
    max_redirects: int = MAX_HTTP_REDIRECTS,
    verify_dns: bool = True,
) -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(
        _SafeHttpsRedirectHandler(
            max_redirects=max_redirects,
            allowed_hosts=allowed_hosts,
            verify_dns=verify_dns,
        )
    )
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _http_get_text(
    url: str,
    timeout: int = 30,
    max_bytes: int = MAX_SATCAT_TLE_BYTES,
    allowed_hosts: frozenset[str] = ALLOWED_TLE_HOSTS,
    verify_dns: bool = True,
) -> str:
    safe_url = _validate_allowed_https_url(url, allowed_hosts)
    if verify_dns:
        host = (urllib.parse.urlparse(safe_url).hostname or "").lower()
        _resolve_and_verify_global_ips(host)
    req = urllib.request.Request(safe_url, headers={"User-Agent": USER_AGENT})
    opener = _build_safe_https_opener(allowed_hosts=allowed_hosts, verify_dns=verify_dns)
    with opener.open(req, timeout=timeout) as resp:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = resp.read(min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Response exceeded {max_bytes} byte cap for {safe_url}")
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")


def fetch_celestrak() -> tuple[list[tuple[int, str, str, str]], dict[str, dict[str, str]], str, str]:
    satcat_text = _http_get_text(SATCAT_URL, timeout=45, max_bytes=MAX_SATCAT_TLE_BYTES)
    tle_text = _http_get_text(ACTIVE_TLE_URL, timeout=45, max_bytes=MAX_SATCAT_TLE_BYTES)
    return (
        parse_tle_text(tle_text),
        parse_satcat_csv(satcat_text),
        "CelesTrak NORAD GP (GROUP=active) + SATCAT",
        "https://celestrak.org/NORAD/elements/",
    )


def fetch_fallback_tle_api() -> tuple[list[tuple[int, str, str, str]], dict[str, dict[str, str]], str, str]:
    records: list[tuple[int, str, str, str]] = []
    seen_ids: set[int] = set()
    for term, cap in FALLBACK_SEARCH_TERMS:
        page = 1
        collected = 0
        while collected < cap:
            page_size = min(100, cap - collected)
            q = urllib.parse.urlencode({"search": term, "page-size": page_size, "page": page})
            url = f"{TLE_API_BASE}?{q}"
            try:
                raw = _http_get_text(url, timeout=15, max_bytes=MAX_FALLBACK_JSON_BYTES)
                payload = json.loads(raw)
            except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
                print(f"warn: fallback query {term!r} failed: {exc}", file=sys.stderr)
                break
            members = payload.get("member") or []
            if not members:
                break
            for m in members:
                nid = m.get("satelliteId")
                name = clean_name(m.get("name") or "")
                l1 = str(m.get("line1") or "").rstrip("\r\n")
                l2 = str(m.get("line2") or "").rstrip("\r\n")
                if (
                    isinstance(nid, int)
                    and nid not in seen_ids
                    and verify_tle_checksum(l1)
                    and verify_tle_checksum(l2)
                ):
                    seen_ids.add(nid)
                    records.append((nid, name, l1, l2))
                    collected += 1
            if len(members) < page_size:
                break
            page += 1
        time.sleep(0.12)
    return (
        records,
        {},
        "NORAD GP TLE via tle.ivanstanojevic.me (seeded baseline; refreshed by CelesTrak in CI)",
        "https://tle.ivanstanojevic.me/",
    )


def write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(normalized)
            handle.flush()
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def check_outputs(
    json_path: Path,
    tle_dir: Path,
    atlas_config_path: Path = DEFAULT_ATLAS_CONFIG,
) -> None:
    if not json_path.is_file():
        raise AssertionError(f"Missing {json_path}")
    raw = json_path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
        raise AssertionError(f"{json_path} must be BOM-free UTF-8 with LF endings")
    text = raw.decode("utf-8")
    if FORBIDDEN_TITLE_RE.search(text):
        raise AssertionError(f"Forbidden title word in {json_path}")
    doc = json.loads(text)
    if doc.get("schema_version") != 1 or doc.get("fields") != FIELDS:
        raise AssertionError(f"{json_path} schema/fields mismatch")
    rows = doc.get("spacecraft")
    if not isinstance(rows, list) or not rows:
        raise AssertionError(f"{json_path} spacecraft list must be non-empty")

    if not atlas_config_path.is_file():
        raise AssertionError(f"Missing atlas config for program_id integrity check: {atlas_config_path}")
    atlas_cfg = json.loads(atlas_config_path.read_text(encoding="utf-8"))
    atlas_sat_ids = {
        str(s["id"])
        for s in (atlas_cfg.get("satellites") or [])
        if isinstance(s, dict) and s.get("id")
    }
    if not atlas_sat_ids:
        raise AssertionError(f"No satellites[].id found in {atlas_config_path}")

    seen: set[int] = set()
    used_program_ids: set[str] = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != len(FIELDS):
            raise AssertionError("Malformed spacecraft tuple")
        nid = row[0]
        if not isinstance(nid, int) or nid in seen:
            raise AssertionError(f"Invalid or duplicate NORAD ID: {nid!r}")
        seen.add(nid)
        pid = str(row[3] or "")
        if pid not in atlas_sat_ids:
            raise AssertionError(f"Orphan program_id {pid!r} for NORAD {nid} missing from {atlas_config_path}")
        used_program_ids.add(pid)
        if not verify_tle_checksum(str(row[12])) or not verify_tle_checksum(str(row[13])):
            raise AssertionError(f"Bad TLE checksum for NORAD {nid}")
    if doc.get("counts", {}).get("total") != len(rows):
        raise AssertionError("counts.total does not match spacecraft length")
    doc_programs = doc.get("programs") or {}
    if not isinstance(doc_programs, dict):
        raise AssertionError("programs must be a JSON object")
    orphan_prog_keys = sorted(set(doc_programs.keys()) - atlas_sat_ids)
    if orphan_prog_keys:
        raise AssertionError(f"Orphan programs keys missing from {atlas_config_path}: {orphan_prog_keys}")
    missing_prog_keys = sorted(used_program_ids - set(doc_programs.keys()))
    if missing_prog_keys:
        raise AssertionError(f"programs object missing used IDs: {missing_prog_keys}")

    for bid, fname, _label in BUNDLE_FILENAMES:
        bpath = tle_dir / fname
        if not bpath.is_file():
            raise AssertionError(f"Missing TLE bundle: {bpath}")
        braw = bpath.read_bytes()
        if braw.startswith(b"\xef\xbb\xbf") or b"\r" in braw:
            raise AssertionError(f"{bpath} must be BOM-free UTF-8 with LF endings")
        parsed = parse_tle_text(braw.decode("utf-8"))
        bmeta = next((b for b in doc.get("bundles", []) if b.get("id") == bid), None)
        if not bmeta or bmeta.get("count") != len(parsed):
            raise AssertionError(f"Bundle count mismatch for {fname}: expected {bmeta}, got {len(parsed)}")
    print(f"sync_satellites_tle --check OK: {len(rows)} spacecraft, 4 TLE bundles verified.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync EyeEh NORAD GP/TLE spacecraft catalog.")
    parser.add_argument("--atlas-config", type=Path, default=DEFAULT_ATLAS_CONFIG)
    parser.add_argument("--json-out", type=Path, default=DEFAULT_JSON_OUT)
    parser.add_argument("--tle-dir", type=Path, default=DEFAULT_TLE_DIR)
    parser.add_argument("--satcat-file", type=Path, default=None)
    parser.add_argument("--tle-file", type=Path, default=None)
    parser.add_argument("--fallback-tle-api", action="store_true")
    parser.add_argument(
        "--max-epoch-age-days",
        type=int,
        default=DEFAULT_MAX_EPOCH_AGE_DAYS,
        help="Drop TLEs older than N days when SATCAT status is absent (0 disables cutoff).",
    )
    parser.add_argument("--best-effort", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    if args.check:
        check_outputs(args.json_out, args.tle_dir, args.atlas_config)
        return 0

    atlas_cfg = None
    if args.atlas_config.is_file():
        atlas_cfg = json.loads(args.atlas_config.read_text(encoding="utf-8"))

    try:
        if args.tle_file is not None:
            tle_records = parse_tle_text(args.tle_file.read_text(encoding="utf-8"))
            satcat_by_id = (
                parse_satcat_csv(args.satcat_file.read_text(encoding="utf-8"))
                if args.satcat_file is not None and args.satcat_file.is_file()
                else {}
            )
            source_label = "Offline NORAD GP TLE"
            source_url = "https://celestrak.org/NORAD/elements/"
        elif args.fallback_tle_api:
            tle_records, satcat_by_id, source_label, source_url = fetch_fallback_tle_api()
        else:
            tle_records, satcat_by_id, source_label, source_url = fetch_celestrak()
    except Exception as exc:
        if args.best_effort and args.json_out.is_file():
            print(f"warn: TLE refresh skipped (keeping existing snapshot): {exc}", file=sys.stderr)
            return 0
        print(f"error: failed to fetch TLE data: {exc}", file=sys.stderr)
        return 1

    if not tle_records:
        if args.best_effort and args.json_out.is_file():
            print("warn: empty TLE response (keeping existing snapshot)", file=sys.stderr)
            return 0
        print("error: zero valid TLE records parsed", file=sys.stderr)
        return 1

    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    catalog, bundles_map = build_tle_catalog(
        tle_records,
        satcat_by_id,
        atlas_cfg,
        generated_at,
        source_label,
        source_url,
        max_epoch_age_days=args.max_epoch_age_days,
    )

    if catalog["counts"]["total"] == 0:
        if args.best_effort and args.json_out.is_file():
            print("warn: zero matched Canadian/business spacecraft (keeping existing snapshot)", file=sys.stderr)
            return 0
        print("error: zero spacecraft matched Canadian/business catalog", file=sys.stderr)
        return 1

    # Compact JSON (single-line arrays keep size tight for Cloudflare Pages static serving).
    json_text = json.dumps(catalog, ensure_ascii=False, separators=(",", ":")) + "\n"
    write_utf8_lf(args.json_out, json_text)
    for fname, body in bundles_map.items():
        write_utf8_lf(args.tle_dir / fname, body)

    print(
        f"sync_satellites_tle OK: {catalog['counts']['total']} spacecraft "
        f"(sovereign={catalog['counts']['canadian_sovereign']}, "
        f"utility={catalog['counts']['shared_public_utility']}, "
        f"foreign={catalog['counts']['foreign_ised_approved']}, "
        f"starlink={catalog['counts']['starlink']}), "
        f"json={len(json_text.encode('utf-8'))}B"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
