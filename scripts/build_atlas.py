#!/usr/bin/env python3
"""Zero-dependency deterministic static generator for EyeEh Physical Infrastructure Atlas.

Reads config/atlas.json, validates schema/URL/hygiene invariants, mirrors it byte-for-byte
to site/assets/data/atlas.json, and generates pure-static site/atlas/index.html (zero inline
scripts or styles, WCAG 2.2 AA, noscript fallback). Supports --check mode.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent

CANONICAL_PT_CODES = frozenset(
    {"BC", "AB", "SK", "MB", "ON", "QC", "NB", "NS", "PE", "NL", "YT", "NT", "NU"}
)
ALLOWED_FAC_CATEGORIES = frozenset(
    {
        "carrier_hotel",
        "colocation",
        "wholesale_hyperscale",
        "ai_hpc",
        "cloud_region",
        "enterprise_carrier",
    }
)
ALLOWED_FAC_STATUSES = frozenset(
    {"operating", "expanding", "available_lease", "development"}
)
ALLOWED_FAC_ORIGINS = frozenset(
    {"archived_operator_site", "directory_verified", "cloud_provider_docs"}
)
ALLOWED_NET_CATEGORIES = frozenset(
    {
        "submarine_cable",
        "terrestrial_backbone",
        "research_education",
        "satellite_gateway",
        "carrier_hotel_ixp",
    }
)
ALLOWED_NET_STATUSES = frozenset({"operating", "expanding", "planned"})
ALLOWED_RES_CATEGORIES = frozenset(
    {
        "subsea_fibre_maps",
        "peering_routing_telemetry",
        "datacentre_directories",
        "grid_satellite_policy",
    }
)
ALLOWED_SAT_OWNERSHIP = frozenset(
    {"canadian_sovereign", "foreign_ised_approved", "shared_public_utility"}
)
ALLOWED_SAT_ORBITS = frozenset({"LEO", "MEO", "GEO"})
ALLOWED_SAT_MISSIONS = frozenset(
    {
        "broadband_backhaul",
        "broadcast_dth",
        "mobile_iot_d2d",
        "earth_observation",
        "pnt_weather_ssa",
    }
)
ALLOWED_SAT_ISED = frozenset(
    {
        "canadian_licensed",
        "ised_approved_foreign",
        "regulatory_pipeline",
        "open_global_signal",
    }
)
ALLOWED_SAT_STATUSES = frozenset({"operating", "expanding", "development"})
CANONICAL_SECTOR_SLUGS = frozenset(
    {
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
    }
)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,79}$")
FORBIDDEN_TITLE_RE = re.compile(
    r"\b(?:" + "eng" + r"ineer\w*|ing[e\u00e9]nieur\w*|ing[e\u00e9]nierie\w*)",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
IPV4_LABEL_RE = re.compile(r"^(?:\d+|0x[0-9a-f]+)$", re.IGNORECASE)
DISALLOWED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")

EYEEH_CSS_HREF = "/assets/css/eyeeh.css?v=16"
EDITIONS_CSS_HREF = "/assets/css/editions.css?v=4"
KNOWLEDGE_CSS_HREF = "/assets/css/knowledge.css?v=4"
ATLAS_CSS_HREF = "/assets/css/atlas.css?v=4"
ATLAS_JS_SRC = "/assets/js/atlas.js?v=5"

BRAND_SVG = """          <svg class="brand-mark" width="44" height="28" viewBox="0 0 44 28" aria-hidden="true" focusable="false">
            <path class="brand-eye-sclera" d="M2 14C8.2 2.6 35.8 2.6 42 14C35.8 25.4 8.2 25.4 2 14Z"/>
            <circle class="brand-eye-iris" cx="22" cy="14" r="6.9"/>
            <g transform="translate(22 13.9) scale(0.96)">
              <path class="brand-eye-leaf" d="M0-5.1L1.1-3.1L2.3-3.6L1.8-1.1L3.4-2.1L3.7-1.1L5.3-0.8L4.7 0.3L5.2 0.9L2.6 2.1L2.9 2.9L0.4 2.5L0.5 5.1H-0.5L-0.4 2.5L-2.9 2.9L-2.6 2.1L-5.2 0.9L-4.7 0.3L-5.3-0.8L-3.7-1.1L-3.4-2.1L-1.8-1.1L-2.3-3.6L-1.1-3.1Z"/>
            </g>
            <circle class="brand-eye-glint" cx="25.8" cy="10.2" r="1.05"/>
          </svg>"""


def esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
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
            handle.write(data)
            handle.flush()
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _atomic_write_text_lf(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def _check_https_url(url: str, ctx: str) -> None:
    if not isinstance(url, str) or not url:
        raise ValueError(f"Unsafe URL in {ctx}: {url!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() or ch == "\\" for ch in url):
        raise ValueError(f"Control/whitespace/backslash char in URL at {ctx}: {url!r}")
    parsed = urlparse(url)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port not in (None, 443)
    ):
        raise ValueError(f"Unsafe URL in {ctx}: {url!r}")
    host = (parsed.hostname or "").lower()
    if (
        not host
        or "." not in host
        or host.endswith(".")
        or "%" in host
        or "[" in host
        or "]" in host
        or ":" in host
        or host == "localhost"
        or any(host.endswith(sfx) for sfx in DISALLOWED_HOST_SUFFIXES)
    ):
        raise ValueError(f"Blocked host in {ctx}: {url!r}")
    labels = host.split(".")
    if any(not lbl for lbl in labels) or all(IPV4_LABEL_RE.match(lbl) for lbl in labels):
        raise ValueError(f"IP literal or malformed host not allowed in {ctx}: {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literal not allowed in {ctx}: {url!r}")
    try:
        ipaddress.ip_network(host, strict=False)
    except ValueError:
        pass
    else:
        raise ValueError(f"CIDR literal not allowed in {ctx}: {url!r}")


def _check_link_url(url: str, internal: bool, ctx: str) -> None:
    if internal:
        if not isinstance(url, str) or not url.startswith("/") or url.startswith("//"):
            raise ValueError(f"Invalid internal link in {ctx}: {url!r}")
        return
    if not isinstance(url, str):
        raise ValueError(f"Non-string URL in {ctx}")
    _check_https_url(url, ctx)


def _require_nonempty_str(obj: dict, key: str, ctx: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{ctx}.{key} must be a non-empty string")
    return val


def validate_atlas_config(cfg: dict, raw_text: str) -> None:
    if cfg.get("schema_version") != 1:
        raise ValueError(f"atlas.json expected schema_version=1, got {cfg.get('schema_version')!r}")
    if cfg.get("country") != "CA":
        raise ValueError(f"atlas.json expected country='CA', got {cfg.get('country')!r}")
    _require_nonempty_str(cfg, "snapshot_date", "atlas")

    if FORBIDDEN_TITLE_RE.search(raw_text):
        raise ValueError("Forbidden title match found in atlas.json")
    if UUID_RE.search(raw_text):
        raise ValueError("Raw UUID found in atlas.json")
    if HEX32_RE.search(raw_text):
        raise ValueError("Raw 32-hex identifier found in atlas.json")
    for bad in ("archives/", "blog-20261226", "C:\\", "/Users/"):
        if bad in raw_text:
            raise ValueError(f"Local workstation path marker {bad!r} found in atlas.json")

    facilities = cfg.get("facilities")
    networks = cfg.get("physical_networks")
    satellites = cfg.get("satellites")
    grids = cfg.get("grid_profiles")
    corridors = cfg.get("corridors")
    resources = cfg.get("external_resources")

    for name, val in (
        ("facilities", facilities),
        ("physical_networks", networks),
        ("satellites", satellites),
        ("grid_profiles", grids),
        ("corridors", corridors),
        ("external_resources", resources),
    ):
        if not isinstance(val, list) or not val:
            raise ValueError(f"atlas.json.{name} must be a non-empty list")

    # Facilities
    seen_fac_ids: set[str] = set()
    fac_provs: set[str] = set()
    for i, f in enumerate(facilities):
        ctx = f"facilities[{i}]"
        if not isinstance(f, dict):
            raise ValueError(f"{ctx} must be an object")
        fid = _require_nonempty_str(f, "id", ctx)
        if not ID_RE.fullmatch(fid) or fid in seen_fac_ids:
            raise ValueError(f"Invalid or duplicate facility id {fid!r}")
        seen_fac_ids.add(fid)
        for k in ("operator", "name", "metro", "city", "address", "power_note", "cooling_energy", "highlights_en", "highlights_fr"):
            _require_nonempty_str(f, k, ctx)
        prov = f.get("province")
        if prov not in CANONICAL_PT_CODES:
            raise ValueError(f"{ctx}.province invalid: {prov!r}")
        fac_provs.add(prov)
        if f.get("category") not in ALLOWED_FAC_CATEGORIES:
            raise ValueError(f"{ctx}.category invalid: {f.get('category')!r}")
        if f.get("status") not in ALLOWED_FAC_STATUSES:
            raise ValueError(f"{ctx}.status invalid: {f.get('status')!r}")
        if f.get("source_origin") not in ALLOWED_FAC_ORIGINS:
            raise ValueError(f"{ctx}.source_origin invalid: {f.get('source_origin')!r}")
        if not isinstance(f.get("canadian_owned"), bool):
            raise ValueError(f"{ctx}.canadian_owned must be boolean")
        pmw = f.get("power_mw")
        if pmw is not None and (not isinstance(pmw, (int, float)) or isinstance(pmw, bool) or pmw < 0):
            raise ValueError(f"{ctx}.power_mw invalid: {pmw!r}")
        area = f.get("area_sqft")
        if area is not None and (not isinstance(area, int) or isinstance(area, bool) or area < 0):
            raise ValueError(f"{ctx}.area_sqft invalid: {area!r}")
        for lkey in ("ixps", "certifications"):
            lv = f.get(lkey)
            if not isinstance(lv, list) or not all(isinstance(x, str) and x for x in lv):
                raise ValueError(f"{ctx}.{lkey} must be a list of non-empty strings")
        _check_https_url(_require_nonempty_str(f, "official_url", ctx), f"{ctx}.official_url")

    # Physical networks
    seen_net_ids: set[str] = set()
    for i, n in enumerate(networks):
        ctx = f"physical_networks[{i}]"
        if not isinstance(n, dict):
            raise ValueError(f"{ctx} must be an object")
        nid = _require_nonempty_str(n, "id", ctx)
        if not ID_RE.fullmatch(nid) or nid in seen_net_ids:
            raise ValueError(f"Invalid or duplicate network id {nid!r}")
        seen_net_ids.add(nid)
        for k in ("name", "operator", "route_or_endpoints_en", "route_or_endpoints_fr", "capacity_or_scale", "resilience_role_en", "resilience_role_fr"):
            _require_nonempty_str(n, k, ctx)
        if n.get("category") not in ALLOWED_NET_CATEGORIES:
            raise ValueError(f"{ctx}.category invalid: {n.get('category')!r}")
        if n.get("status") not in ALLOWED_NET_STATUSES:
            raise ValueError(f"{ctx}.status invalid: {n.get('status')!r}")
        provs = n.get("provinces")
        if not isinstance(provs, list) or not provs or not all(p in CANONICAL_PT_CODES for p in provs):
            raise ValueError(f"{ctx}.provinces invalid: {provs!r}")
        asns = n.get("asns")
        if not isinstance(asns, list) or not all(isinstance(a, int) and not isinstance(a, bool) and a > 0 for a in asns):
            raise ValueError(f"{ctx}.asns invalid: {asns!r}")
        _check_https_url(_require_nonempty_str(n, "official_url", ctx), f"{ctx}.official_url")

    # Satellites
    seen_sat_ids: set[str] = set()
    for i, s in enumerate(satellites):
        ctx = f"satellites[{i}]"
        if not isinstance(s, dict):
            raise ValueError(f"{ctx} must be an object")
        sid = _require_nonempty_str(s, "id", ctx)
        if not ID_RE.fullmatch(sid) or sid in seen_sat_ids:
            raise ValueError(f"Invalid or duplicate satellite id {sid!r}")
        seen_sat_ids.add(sid)
        for k in ("name", "operator", "orbit_detail", "business_use_en", "business_use_fr"):
            _require_nonempty_str(s, k, ctx)
        if s.get("ownership") not in ALLOWED_SAT_OWNERSHIP:
            raise ValueError(f"{ctx}.ownership invalid: {s.get('ownership')!r}")
        if s.get("orbit") not in ALLOWED_SAT_ORBITS:
            raise ValueError(f"{ctx}.orbit invalid: {s.get('orbit')!r}")
        if s.get("mission_category") not in ALLOWED_SAT_MISSIONS:
            raise ValueError(f"{ctx}.mission_category invalid: {s.get('mission_category')!r}")
        if s.get("ised_status") not in ALLOWED_SAT_ISED:
            raise ValueError(f"{ctx}.ised_status invalid: {s.get('ised_status')!r}")
        if s.get("status") not in ALLOWED_SAT_STATUSES:
            raise ValueError(f"{ctx}.status invalid: {s.get('status')!r}")
        if not isinstance(s.get("arctic_capable"), bool):
            raise ValueError(f"{ctx}.arctic_capable must be boolean")
        bands = s.get("frequency_bands")
        if not isinstance(bands, list) or not bands or not all(isinstance(b, str) and b.strip() for b in bands):
            raise ValueError(f"{ctx}.frequency_bands must be a non-empty list of strings")
        cov = s.get("coverage_regions")
        if not isinstance(cov, list) or not cov or not all(p in CANONICAL_PT_CODES for p in cov):
            raise ValueError(f"{ctx}.coverage_regions invalid: {cov!r}")
        secs = s.get("canadian_sectors")
        if not isinstance(secs, list) or not secs or not all(sc in CANONICAL_SECTOR_SLUGS for sc in secs):
            raise ValueError(f"{ctx}.canadian_sectors invalid: {secs!r}")
        partners = s.get("canadian_partners")
        if not isinstance(partners, list) or not all(isinstance(p, str) and p.strip() for p in partners):
            raise ValueError(f"{ctx}.canadian_partners must be a list of strings")
        _check_https_url(_require_nonempty_str(s, "official_url", ctx), f"{ctx}.official_url")

    # Grid profiles (all 13 PT)
    seen_grid_pts: set[str] = set()
    for i, g in enumerate(grids):
        ctx = f"grid_profiles[{i}]"
        if not isinstance(g, dict):
            raise ValueError(f"{ctx} must be an object")
        pt = g.get("province")
        if pt not in CANONICAL_PT_CODES or pt in seen_grid_pts:
            raise ValueError(f"{ctx}.province invalid or duplicate: {pt!r}")
        seen_grid_pts.add(pt)
        for k in ("name_en", "name_fr", "grid_operator", "clean_share_label", "generation_mix_en", "generation_mix_fr", "cooling_advantage_en", "cooling_advantage_fr", "policy_notes_en", "policy_notes_fr"):
            _require_nonempty_str(g, k, ctx)
        _check_https_url(_require_nonempty_str(g, "grid_url", ctx), f"{ctx}.grid_url")
    if seen_grid_pts != CANONICAL_PT_CODES:
        raise ValueError(f"grid_profiles missing jurisdictions: {sorted(CANONICAL_PT_CODES - seen_grid_pts)}")

    # Corridors
    seen_cor_ids: set[str] = set()
    for i, c in enumerate(corridors):
        ctx = f"corridors[{i}]"
        if not isinstance(c, dict):
            raise ValueError(f"{ctx} must be an object")
        cid = _require_nonempty_str(c, "id", ctx)
        if not ID_RE.fullmatch(cid) or cid in seen_cor_ids:
            raise ValueError(f"Invalid or duplicate corridor id {cid!r}")
        seen_cor_ids.add(cid)
        for k in ("title_en", "title_fr", "summary_en", "summary_fr"):
            _require_nonempty_str(c, k, ctx)
        provs = c.get("provinces")
        if not isinstance(provs, list) or not provs or not all(p in CANONICAL_PT_CODES for p in provs):
            raise ValueError(f"{ctx}.provinces invalid: {provs!r}")
        metrics = c.get("metrics")
        if not isinstance(metrics, list) or not metrics:
            raise ValueError(f"{ctx}.metrics must be non-empty")
        for j, m in enumerate(metrics):
            if not isinstance(m, dict):
                raise ValueError(f"{ctx}.metrics[{j}] must be an object")
            for mk in ("label_en", "label_fr", "value"):
                _require_nonempty_str(m, mk, f"{ctx}.metrics[{j}]")
        links = c.get("key_links")
        if not isinstance(links, list) or not links:
            raise ValueError(f"{ctx}.key_links must be non-empty")
        for j, lk in enumerate(links):
            if not isinstance(lk, dict) or not isinstance(lk.get("internal"), bool):
                raise ValueError(f"{ctx}.key_links[{j}] invalid")
            _require_nonempty_str(lk, "label_en", f"{ctx}.key_links[{j}]")
            _require_nonempty_str(lk, "label_fr", f"{ctx}.key_links[{j}]")
            _check_link_url(lk.get("url"), lk["internal"], f"{ctx}.key_links[{j}].url")

    # External resources
    seen_res_ids: set[str] = set()
    for i, r in enumerate(resources):
        ctx = f"external_resources[{i}]"
        if not isinstance(r, dict):
            raise ValueError(f"{ctx} must be an object")
        rid = _require_nonempty_str(r, "id", ctx)
        if not ID_RE.fullmatch(rid) or rid in seen_res_ids:
            raise ValueError(f"Invalid or duplicate resource id {rid!r}")
        seen_res_ids.add(rid)
        if r.get("category") not in ALLOWED_RES_CATEGORIES:
            raise ValueError(f"{ctx}.category invalid: {r.get('category')!r}")
        for k in ("name", "organization", "description_en", "description_fr", "data_format"):
            _require_nonempty_str(r, k, ctx)
        _check_https_url(_require_nonempty_str(r, "url", ctx), f"{ctx}.url")

    # Summary consistency
    expected_summary = {
        "facilities_total": len(facilities),
        "provinces_covered": len(fac_provs),
        "physical_networks_total": len(networks),
        "satellites_total": len(satellites),
        "grid_profiles_total": len(grids),
        "corridors_total": len(corridors),
        "external_resources_total": len(resources),
    }
    if cfg.get("summary") != expected_summary:
        raise ValueError(f"atlas.json summary mismatch: got {cfg.get('summary')!r}, expected {expected_summary!r}")


def render_page(cfg: dict, data_rev: str = "", tle_rev: str = "1") -> str:
    summary = cfg["summary"]
    snap_date = str(cfg["snapshot_date"])
    data_attr = f"/assets/data/atlas.json?v={esc(data_rev)}" if data_rev else "/assets/data/atlas.json"
    tle_attr = f"/assets/data/satellites-tle.json?v={esc(tle_rev)}" if tle_rev else "/assets/data/satellites-tle.json"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>EyeEh — Canadian Physical Digital Infrastructure Atlas</title>
  <meta name="description" content="Pan-Canadian atlas of data centres, carrier hotels, submarine cables, terrestrial and Arctic fibre backbones, NREN optical networks, Canadian and ISED-approved satellites, satellite ground stations, provincial power grids, and open mapping resources.">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="canonical" href="https://eyeeh.ca/atlas/">
  <meta property="og:site_name" content="EyeEh">
  <meta property="og:title" content="EyeEh — Canadian Physical Digital Infrastructure Atlas">
  <meta property="og:description" content="Explore Canadian data centres, carrier hotels, subsea cables, long-haul/Arctic fibre, NREN networks, satellite stations, and power grids.">
  <meta property="og:type" content="website">
  <meta property="og:url" content="https://eyeeh.ca/atlas/">
  <meta property="og:locale" content="en_CA">
  <meta property="og:locale:alternate" content="fr_CA">
  <meta name="twitter:card" content="summary">
  <meta name="twitter:title" content="EyeEh — Canadian Physical Digital Infrastructure Atlas">
  <meta name="twitter:description" content="Directory of Canadian data centres, physical fibre and subsea networks, satellite gateways, power grids, and open data sources.">
  <link rel="alternate" type="application/rss+xml" title="EyeEh Canadian Network &amp; BGP Health RSS 2.0" href="https://data.eyeeh.ca/network.xml">
  <link rel="alternate" type="application/rss+xml" title="EyeEh Service Status RSS 2.0" href="https://data.eyeeh.ca/rss.xml">
  <link rel="stylesheet" href="{EYEEH_CSS_HREF}">
  <link rel="stylesheet" href="{EDITIONS_CSS_HREF}">
  <link rel="stylesheet" href="{KNOWLEDGE_CSS_HREF}">
  <link rel="stylesheet" href="{ATLAS_CSS_HREF}">
  <script src="{ATLAS_JS_SRC}" defer></script>
</head>
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

  <header class="site-header">
    <div class="container header-inner">
      <div class="brand">
        <a class="brand-link" href="/">
{BRAND_SVG}
          <span class="brand-wordmark">Eye<span class="brand-wordmark-eh">Eh</span></span>
        </a>
        <p class="tagline" data-i18n="tagline">Canadian Infrastructure Atlas</p>
      </div>

      <nav id="primary-nav" class="site-nav" aria-label="Primary" data-i18n-aria="nav_primary">
        <button type="button" id="nav-menu-btn" class="nav-menu-btn" popovertarget="nav-menu" aria-controls="nav-menu">
          <span id="nav-menu-label" data-i18n="nav_menu">Menu</span>
        </button>
        <ul id="nav-menu" class="nav-list" popover="auto">
          <li><a id="nav-status" href="/" class="nav-link" data-i18n="nav_status">Status</a></li>
          <li><a id="nav-sectors" href="/sectors/" class="nav-link" data-i18n="nav_sectors">Sectors</a></li>
          <li><a id="nav-network" href="/network/" class="nav-link" data-i18n="nav_network">Network (CA)</a></li>
          <li><a id="nav-atlas" href="/atlas/" class="nav-link" data-i18n="nav_atlas" aria-current="page">Atlas</a></li>
          <li><a id="nav-breaches" href="/breaches/" class="nav-link" data-i18n="nav_breaches">Breaches</a></li>
          <li><a id="nav-knowledge" href="/knowledge/" class="nav-link" data-i18n="nav_knowledge">Knowledge</a></li>
          <li><a id="nav-intelligence" href="/intelligence/" class="nav-link" data-i18n="nav_intelligence">Intelligence</a></li>
          <li><a id="nav-builder" href="/builder/" class="nav-link" data-i18n="nav_builder">Custom Builder</a></li>
        </ul>
      </nav>

      <div class="header-actions">
        <div class="segmented lang-switch" role="group" aria-label="Language" data-i18n-aria="lang_group">
          <button type="button" class="lang-btn" data-lang-choice="en" aria-pressed="true">EN</button>
          <button type="button" class="lang-btn" data-lang-choice="fr" aria-pressed="false">FR</button>
        </div>
        <div class="theme-switch segmented" role="group" aria-label="Color theme" data-i18n-aria="theme_group">
          <button type="button" class="theme-btn" data-theme-choice="system" aria-pressed="true" data-i18n="theme_system">System</button>
          <button type="button" class="theme-btn" data-theme-choice="light" aria-pressed="false" data-i18n="theme_light">Light</button>
          <button type="button" class="theme-btn" data-theme-choice="dark" aria-pressed="false" data-i18n="theme_dark">Dark</button>
        </div>
      </div>
    </div>
  </header>

  <main id="main-content" class="container main-content" tabindex="-1" data-atlas-data="{data_attr}" data-satellites-tle="{tle_attr}">
    <nav class="breadcrumb" aria-label="Breadcrumb" data-i18n-aria="bc_nav">
      <ol>
        <li><a href="/">EyeEh</a></li>
        <li><a href="/atlas/" aria-current="page" data-i18n="nav_atlas">Atlas</a></li>
      </ol>
    </nav>

    <section class="kb-hero" aria-labelledby="page-title">
      <div class="kb-hero-top">
        <h1 id="page-title" class="page-heading" data-i18n="page_heading">Canadian Physical Digital Infrastructure Atlas</h1>
        <div class="kb-hero-actions">
          <a class="btn btn-small btn-secondary" href="/network/" data-i18n="btn_live_network">Live BGP &amp; DNS Health</a>
          <a class="btn btn-small btn-secondary" href="/knowledge/telecom-msp/" data-i18n="btn_telecom_kb">Telecom &amp; MSP Guide</a>
        </div>
      </div>
      <p class="sector-tagline" data-i18n="page_tagline">Structured inventory of Canadian data centres, carrier hotels, hyperscale campuses, submarine cables, terrestrial and Arctic fibre backbones, NREN optical networks, Canadian and ISED-approved satellites, satellite ground stations, provincial power grids, and open mapping sources.</p>
      <p class="kb-disclaimer-banner" data-i18n="atlas_disclaimer">Informational reference only. Capacities reflect disclosed operator specs, archived public sites, and official mapping portals; critical IT/UPS load is distinguished from raw utility feeds wherever disclosed. Verify live availability directly with operators and utilities.</p>
    </section>

    <div class="kb-kpi-grid" aria-label="Atlas summary" data-i18n-aria="kpi_aria">
      <article class="kb-stat-card">
        <p id="atlas-kpi-facilities" class="kb-stat-value">{int(summary["facilities_total"]):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_facilities">Facilities &amp; Cloud Regions</p>
        <p class="kb-stat-detail" data-i18n="kpi_facilities_note">Carrier hotels, colocation, AI/HPC campuses &amp; public cloud regions across Canada</p>
      </article>
      <article class="kb-stat-card">
        <p id="atlas-kpi-networks" class="kb-stat-value">{int(summary["physical_networks_total"]):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_networks">Physical Networks &amp; Cables</p>
        <p class="kb-stat-detail" data-i18n="kpi_networks_note">Subsea trunks, long-haul/Arctic fibre, NREN optical rings, satellite gateways &amp; IXPs</p>
      </article>
      <article class="kb-stat-card">
        <p id="atlas-kpi-satellites" class="kb-stat-value">{int(summary["satellites_total"]):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_satellites">Satellites &amp; Constellations</p>
        <p class="kb-stat-detail" data-i18n="kpi_satellites_note">Canadian sovereign, ISED-approved foreign &amp; PNT/weather systems</p>
      </article>
      <article class="kb-stat-card">
        <p id="atlas-kpi-grids" class="kb-stat-value">{int(summary["grid_profiles_total"]):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_grids">Jurisdictions &amp; Power Grids</p>
        <p class="kb-stat-detail" data-i18n="kpi_grids_note">All 13 provinces &amp; territories with clean-energy share, cooling &amp; 2026 policy context</p>
      </article>
      <article class="kb-stat-card">
        <p id="atlas-kpi-resources" class="kb-stat-value">{int(summary["external_resources_total"]):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_resources">External Data Sources</p>
        <p class="kb-stat-detail" data-i18n="kpi_resources_note">Open cable maps, PeeringDB, ISED/CRTC GIS portals, grid dashboards &amp; operators</p>
      </article>
    </div>

    <section class="atlas-cartogram-section" aria-labelledby="atlas-cartogram-heading">
      <div class="section-heading-row">
        <h2 id="atlas-cartogram-heading" data-i18n="cartogram_heading">Filter by Province or Territory</h2>
        <div class="atlas-cartogram-meta">
          <span id="atlas-active-pt-label" class="results-count" aria-live="polite" data-i18n="pt_all_selected">All Canada selected</span>
          <button type="button" id="atlas-clear-pt-btn" class="btn btn-small btn-secondary" hidden data-i18n="btn_all_canada">All Canada</button>
        </div>
      </div>
      <div id="atlas-cartogram" class="atlas-cartogram-grid" role="group" aria-label="Canadian provinces and territories filter" data-i18n-aria="cartogram_aria"></div>
    </section>

    <div class="atlas-tabs-wrap">
      <div id="atlas-tablist" class="atlas-tablist" role="tablist" aria-label="Atlas sections" data-i18n-aria="tabs_aria">
        <button type="button" id="tab-facilities" class="atlas-tab" role="tab" aria-selected="true" aria-controls="panel-facilities" data-tab="facilities" data-i18n="tab_facilities">Facilities Directory</button>
        <button type="button" id="tab-networks" class="atlas-tab" role="tab" aria-selected="false" aria-controls="panel-networks" data-tab="networks" tabindex="-1" data-i18n="tab_networks">Physical Networks</button>
        <button type="button" id="tab-satellites" class="atlas-tab" role="tab" aria-selected="false" aria-controls="panel-satellites" data-tab="satellites" tabindex="-1" data-i18n="tab_satellites">Satellites</button>
        <button type="button" id="tab-energy_grid" class="atlas-tab" role="tab" aria-selected="false" aria-controls="panel-energy_grid" data-tab="energy_grid" tabindex="-1" data-i18n="tab_energy_grid">Power Grids &amp; Policy</button>
        <button type="button" id="tab-corridors" class="atlas-tab" role="tab" aria-selected="false" aria-controls="panel-corridors" data-tab="corridors" tabindex="-1" data-i18n="tab_corridors">Regional Corridors</button>
        <button type="button" id="tab-resources" class="atlas-tab" role="tab" aria-selected="false" aria-controls="panel-resources" data-tab="resources" tabindex="-1" data-i18n="tab_resources">External Resources</button>
      </div>
    </div>

    <div id="atlas-error" class="banner banner-stale" role="alert" hidden>
      <p class="banner-title" data-i18n="err_load">Unable to load the static infrastructure atlas dataset right now. Try refreshing or inspect atlas.json directly below.</p>
    </div>

    <section id="panel-facilities" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-facilities" tabindex="0">
      <div id="panel-facilities-inner" class="atlas-tabpanel-inner"></div>
    </section>
    <section id="panel-networks" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-networks" tabindex="0" hidden="until-found">
      <div id="panel-networks-inner" class="atlas-tabpanel-inner"></div>
    </section>
    <section id="panel-satellites" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-satellites" tabindex="0" hidden="until-found">
      <div id="panel-satellites-inner" class="atlas-tabpanel-inner"></div>
    </section>
    <section id="panel-energy_grid" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-energy_grid" tabindex="0" hidden="until-found">
      <div id="panel-energy_grid-inner" class="atlas-tabpanel-inner"></div>
    </section>
    <section id="panel-corridors" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-corridors" tabindex="0" hidden="until-found">
      <div id="panel-corridors-inner" class="atlas-tabpanel-inner"></div>
    </section>
    <section id="panel-resources" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-resources" tabindex="0" hidden="until-found">
      <div id="panel-resources-inner" class="atlas-tabpanel-inner"></div>
    </section>

    <dialog id="atlas-detail-dialog" class="atlas-dialog" closedby="any" aria-labelledby="atlas-dialog-title">
      <div class="atlas-dialog-card">
        <div class="atlas-dialog-head">
          <h2 id="atlas-dialog-title" class="atlas-dialog-title" data-i18n="dialog_default_title">Infrastructure Details</h2>
          <button type="button" id="atlas-dialog-close" class="btn btn-small btn-secondary" data-i18n="btn_close">Close</button>
        </div>
        <div id="atlas-dialog-body" class="atlas-dialog-body"></div>
      </div>
    </dialog>

    <noscript>
      <div class="card noscript-card">
        <h2>JavaScript Disabled / <span lang="fr">JavaScript d&eacute;sactiv&eacute;</span></h2>
        <p>Download the machine-readable Canadian Physical Digital Infrastructure Atlas JSON directly or view live BGP health:</p>
        <ul>
          <li><a href="/assets/data/atlas.json">Canadian Physical Digital Infrastructure Atlas JSON</a></li>
          <li><a href="/assets/data/satellites-tle.json">Individual Spacecraft &amp; NORAD TLE JSON</a></li>
          <li><a href="/assets/data/tle/canadian-sovereign.tle">Canadian Sovereign Spacecraft TLE Bundle (.tle)</a></li>
          <li><a href="/network/">Canadian Network &amp; BGP Health</a></li>
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <div class="footer-meta">
        <p><strong data-i18n="footer_updated">Atlas snapshot:</strong> <time id="atlas-updated">{esc(snap_date)}</time></p>
        <p class="footer-note">
          <a href="/assets/data/atlas.json">atlas.json</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/assets/data/satellites-tle.json">satellites-tle.json</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/assets/data/tle/canadian-sovereign.tle">canadian-sovereign.tle</a>
          <span aria-hidden="true">&middot;</span>
          <a href="https://data.eyeeh.ca/v1/network-ca.json" rel="noopener noreferrer">network-ca.json</a>
        </p>
      </div>
      <div class="footer-disclosures">
        <p id="footer-non-affiliation">
          <strong>Non-affiliation:</strong> EyeEh is an independent status and Canadian digital infrastructure aggregator operated by Enhanced Heuristics and is not affiliated with, endorsed by, or sponsored by any listed data-centre operator, carrier, satellite operator, power utility, or regulator. Trademarks belong to their respective owners.
        </p>
        <p id="footer-privacy"><strong data-i18n="footer_privacy_label">Privacy:</strong> <span data-i18n="footer_privacy">This dashboard uses cookieless Cloudflare Web Analytics. Static atlas data runs with zero Worker invocations; external mapping portals are linked directly and attributed.</span></p>
        <p class="footer-links">
          <a href="/" data-i18n="nav_status">Status</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/sectors/" data-i18n="nav_sectors">Sectors</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/network/" data-i18n="nav_network">Network (CA)</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/atlas/" data-i18n="nav_atlas">Atlas</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/breaches/" data-i18n="nav_breaches">Breaches</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/knowledge/" data-i18n="nav_knowledge">Knowledge</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/intelligence/" data-i18n="nav_intelligence">Intelligence</a>
          <span aria-hidden="true">&middot;</span>
          <a id="footer-govdata-link" href="https://govdata.eyeeh.ca" rel="noopener noreferrer">GovData (CA)</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/builder/" data-i18n="nav_builder">Custom Builder</a>
          <span aria-hidden="true">&middot;</span>
          <a href="mailto:security@enhancedheuristics.ca">security@enhancedheuristics.ca</a>
          <span aria-hidden="true">&middot;</span>
          <span>+1 (437) 332-1211 (<a href="https://t.me/TitanHoldCA" rel="noopener noreferrer">Telegram TitanHoldCA</a> / Signal)</span>
          <span aria-hidden="true">&middot;</span>
          <a href="https://github.com/EnhancedHeuristics/EyeEh" rel="noopener noreferrer">GitHub Repository</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/privacy/">Privacy Policy</a>
          <span aria-hidden="true">&middot;</span>
          <a href="https://github.com/EnhancedHeuristics/EyeEh/blob/main/SECURITY.md" rel="noopener noreferrer">Security Policy</a>
          <span aria-hidden="true">&middot;</span>
          <span>Apache-2.0 License &copy; 2026 Andrew Paolucci</span>
        </p>
      </div>
    </div>
  </footer>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build site/atlas/index.html and mirror config/atlas.json.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if generated outputs drift.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    cfg_path = repo_root / "config" / "atlas.json"
    out_json = repo_root / "site" / "assets" / "data" / "atlas.json"
    out_tle_json = repo_root / "site" / "assets" / "data" / "satellites-tle.json"
    out_html = repo_root / "site" / "atlas" / "index.html"

    if not cfg_path.is_file():
        print(f"MISSING: {cfg_path}", file=sys.stderr)
        return 1

    raw_bytes = cfg_path.read_bytes()
    if raw_bytes.startswith(b"\xef\xbb\xbf") or b"\r" in raw_bytes:
        print(f"HYGIENE ERROR: {cfg_path} must be BOM-free UTF-8 with LF line endings", file=sys.stderr)
        return 1
    raw_text = raw_bytes.decode("utf-8")
    cfg = json.loads(raw_text)
    validate_atlas_config(cfg, raw_text)
    data_rev = hashlib.sha256(raw_bytes).hexdigest()[:8]
    tle_rev = (
        hashlib.sha256(out_tle_json.read_bytes()).hexdigest()[:8]
        if out_tle_json.is_file()
        else "1"
    )
    rendered_html = render_page(cfg, data_rev=data_rev, tle_rev=tle_rev)

    if args.check:
        if not out_json.is_file():
            print(f"MISSING: {out_json}", file=sys.stderr)
            return 1
        if out_json.read_bytes() != raw_bytes:
            print(f"DRIFT: {out_json} differs from {cfg_path}. Run python3 scripts/build_atlas.py", file=sys.stderr)
            return 1
        if not out_html.is_file():
            print(f"MISSING: {out_html}", file=sys.stderr)
            return 1
        if out_html.read_text(encoding="utf-8") != rendered_html:
            print(f"DRIFT: {out_html} is out of date. Run python3 scripts/build_atlas.py", file=sys.stderr)
            return 1
        print("OK: site/atlas/index.html and site/assets/data/atlas.json are up to date.")
        return 0

    _atomic_write_bytes(out_json, raw_bytes)
    _atomic_write_text_lf(out_html, rendered_html)
    print(f"Generated {out_json.relative_to(repo_root)} and {out_html.relative_to(repo_root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
