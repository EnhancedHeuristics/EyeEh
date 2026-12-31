#!/usr/bin/env python3
"""Zero-dependency repository and wiki invariant verifier for EyeEh."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

REQUIRED_VENDOR_SLUGS = {
    "microsoft-365",
    "microsoft-azure",
    "google-workspace",
    "google-cloud",
    "ubiquiti",
    "synology",
    "ring",
    "clover",
}

REQUIRED_D1_TABLES = {
    "service_state",
    "incidents",
    "state_transitions",
    "hourly_rollups",
    "daily_rollups",
    "artifact_digests",
    "quota_ledger",
}

CANONICAL_SECTOR_SLUGS = (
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
)

CANONICAL_PROVINCE_CODES = (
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

SECTOR_HTML_REL_PATHS = frozenset(
    {
        "sectors/index.html",
        "sectors/custom/index.html",
        *(f"sectors/{slug}/index.html" for slug in CANONICAL_SECTOR_SLUGS),
    }
)

KNOWLEDGE_HTML_REL_PATHS = frozenset(
    {
        "knowledge/index.html",
        "knowledge/registries/index.html",
        "knowledge/funding/index.html",
        "knowledge/medical-it/index.html",
        "knowledge/financial-services/index.html",
        "knowledge/public-sector/index.html",
        "knowledge/legal-accounting/index.html",
        "knowledge/energy-utilities/index.html",
        "knowledge/telecom-msp/index.html",
        "knowledge/education-research/index.html",
    }
)

REQUIRED_SITE_FILES = {
    "index.html",
    "breaches/index.html",
    "breaches/report/index.html",
    "network/index.html",
    "atlas/index.html",
    "builder/index.html",
    "privacy/index.html",
    *SECTOR_HTML_REL_PATHS,
    *KNOWLEDGE_HTML_REL_PATHS,
    "intelligence/index.html",
    "region-unavailable/index.html",
    "404.html",
    "assets/css/eyeeh.css",
    "assets/css/editions.css",
    "assets/css/knowledge.css",
    "assets/css/atlas.css",
    "assets/js/eyeeh.js",
    "assets/js/breaches.js",
    "assets/js/breach-report.js",
    "assets/js/network.js",
    "assets/js/atlas.js",
    "assets/js/sector.js",
    "assets/js/builder.js",
    "assets/js/knowledge.js",
    "assets/js/intelligence.js",
    "assets/data/catalog-fallback.json",
    "assets/data/sectors.json",
    "assets/data/regions-ca.json",
    "assets/data/atlas.json",
    "assets/data/satellites-tle.json",
    "assets/data/tle/canadian-sovereign.tle",
    "assets/data/tle/canadian-business-core.tle",
    "assets/data/tle/starlink.tle",
    "assets/data/tle/all-canadian-ops.tle",
    "assets/data/knowledgebase.json",
    "assets/data/kb-registries.json",
    "assets/data/kb-funding.json",
    "assets/data/kb-medical-it.json",
    "assets/data/kb-financial-services.json",
    "assets/data/kb-public-sector.json",
    "assets/data/kb-legal-accounting.json",
    "assets/data/kb-energy-utilities.json",
    "assets/data/kb-telecom-msp.json",
    "assets/data/kb-education-research.json",
    "assets/data/entities-index.json",
    "assets/data/litigation-feed.json",
    "sitemap.xml",
    "_headers",
    "robots.txt",
    "llms.txt",
    ".well-known/security.txt",
    ".well-known/assetlinks.json",
}

ALLOWED_INDEX_SCRIPT_TAG = '<script src="/assets/js/eyeeh.js" defer></script>'
ALLOWED_INDEX_SCRIPT_SRC_RE = re.compile(r"^/assets/js/eyeeh\.js(?:\?v=\d+)?$")
ALLOWED_BREACHES_SCRIPT_SRC_RE = re.compile(r"^/assets/js/breaches\.js(?:\?v=\d+)?$")
ALLOWED_BREACH_REPORT_SCRIPT_SRC_RE = re.compile(r"^/assets/js/breach-report\.js(?:\?v=\d+)?$")
ALLOWED_NETWORK_SCRIPT_SRC_RE = re.compile(r"^/assets/js/network\.js(?:\?v=\d+)?$")
ALLOWED_ATLAS_SCRIPT_SRC_RE = re.compile(r"^/assets/js/atlas\.js(?:\?v=\d+)?$")
ALLOWED_SECTOR_SCRIPT_SRC_RE = re.compile(r"^/assets/js/sector\.js(?:\?v=\d+)?$")
ALLOWED_BUILDER_SCRIPT_SRC_RE = re.compile(r"^/assets/js/builder\.js(?:\?v=\d+)?$")
ALLOWED_KNOWLEDGE_SCRIPT_SRC_RE = re.compile(r"^/assets/js/knowledge\.js(?:\?v=\d+)?$")
ALLOWED_INTELLIGENCE_SCRIPT_SRC_RE = re.compile(r"^/assets/js/intelligence\.js(?:\?v=\d+)?$")
CATALOG_INTERNAL_FIELDS = frozenset(
    {"shard", "allowed_hosts", "probe_config", "advisory_config", "notes"}
)
CATALOG_PUBLIC_FIELDS = frozenset(
    {
        "adapter",
        "ca_cloud_regions",
        "canadian_focus",
        "category",
        "display_name",
        "has_vendor_advisory_feed",
        "network",
        "official_status_url",
        "probe_docs_url",
        "probe_endpoint",
        "probe_type",
        "region_filters",
        "sector_tags",
        "slug",
    }
)
class _ScriptTagCollector(HTMLParser):
    """Collects <script> elements via stdlib HTMLParser without regex tag filtering."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[tuple[str, list[tuple[str, str | None]], str, bool]] = []
        self.unmatched_end_tags = 0
        self._in_script = False
        self._start_text = ""
        self._attrs: list[tuple[str, str | None]] = []
        self._body_parts: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag.lower() == "script":
            if self._in_script:
                self.scripts.append(
                    (self._start_text, self._attrs, "".join(self._body_parts), False)
                )
            self._in_script = True
            self._start_text = self.get_starttag_text() or ""
            self._attrs = list(attrs)
            self._body_parts = []

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag.lower() == "script":
            self.scripts.append(
                (self.get_starttag_text() or "", list(attrs), "", False)
            )

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._body_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            if self._in_script:
                self.scripts.append(
                    (self._start_text, self._attrs, "".join(self._body_parts), True)
                )
                self._in_script = False
                self._start_text = ""
                self._attrs = []
                self._body_parts = []
            else:
                self.unmatched_end_tags += 1

    def close(self) -> None:
        super().close()
        if self._in_script:
            self.scripts.append(
                (self._start_text, self._attrs, "".join(self._body_parts), False)
            )
            self._in_script = False


def _has_single_allowed_script(
    html: str, allowed_src_re: re.Pattern[str]
) -> bool:
    lower = html.lower()
    if lower.count("<script") != 1 or lower.count("</script") != 1:
        return False
    parser = _ScriptTagCollector()
    parser.feed(html)
    parser.close()
    if parser.unmatched_end_tags != 0 or len(parser.scripts) != 1:
        return False
    start_text, attrs, body, closed = parser.scripts[0]
    if not closed or body != "" or len(attrs) != 2:
        return False
    (k0, v0), (k1, v1) = attrs
    if k0 != "src" or v0 is None or not allowed_src_re.fullmatch(v0):
        return False
    if k1 != "defer" or v1 is not None:
        return False
    expected_start = f'<script src="{v0}" defer>'
    return start_text == expected_start and f"{expected_start}</script>" in html


INLINE_STYLE_TAG_RE = re.compile(r"<style(?:\s|>|/)", re.IGNORECASE)
INLINE_STYLE_ATTR_RE = re.compile(r"<[a-zA-Z][^>]*\s+style\s*=", re.IGNORECASE)
INLINE_EVENT_ATTR_RE = re.compile(r"<[a-zA-Z][^>]*\s+on[a-zA-Z]+\s*=", re.IGNORECASE)
UNSAFE_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write")
EVAL_CALL_RE = re.compile(r"\beval\s*\(")
NEW_FUNCTION_RE = re.compile(r"\bnew\s+Function\b")
NON_SITEMAP_HTML_REL_PATHS = frozenset(
    {
        "404.html",
        "region-unavailable/index.html",
        "sectors/custom/index.html",
    }
)
NON_PRIMARY_FOOTER_HTML_REL_PATHS = frozenset(
    {
        "404.html",
        "region-unavailable/index.html",
    }
)
EYEEH_CSS_LINK_RE = re.compile(
    r'<link\b[^>]*\bhref\s*=\s*"(/assets/css/eyeeh\.css(?:\?[^"]*)?)"',
    re.IGNORECASE,
)
EYEEH_CSS_VERSION_RE = re.compile(r"^/assets/css/eyeeh\.css\?v=(\d+)$")
MIN_EYEEH_CSS_VERSION = 16
SITE_ASSET_REF_RE = re.compile(
    r"""(?:href|src)\s*=\s*["'](/assets/(?:css|js)/[^"'?#]+(?:\?[^"']*)?)["']""",
    re.IGNORECASE,
)
BREACH_INTAKE_E8_ALLOWED_ROUTES = frozenset(
    {
        "/",
        "/v1",
        "/health",
        "/v1/schema",
        "/v1/challenge",
        "/v1/tips",
        "/v1/tips/",
        "/mcp",
        "/v1/admin/stats",
        "/v1/admin/tips",
        "/v1/admin/tips/",
    }
)
BREACH_INTAKE_E8_REQUIRED_ROUTES = frozenset(
    {
        "/health",
        "/v1/schema",
        "/v1/challenge",
        "/v1/tips",
        "/v1/tips/",
        "/mcp",
        "/v1/admin/stats",
        "/v1/admin/tips",
        "/v1/admin/tips/",
    }
)
BREACH_INTAKE_ROUTE_EXPR_RE = re.compile(
    r"""\bpath\s*(?:===\s*["']([^"']+)["']|\.startsWith\(\s*["']([^"']+)["']\s*\))"""
)
PUBLIC_FQDN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
WORKFLOW_USES_RE = re.compile(r"^\s*(?:-\s*)?uses\s*:\s*(.+?)\s*$")
WORKFLOW_FULL_SHA_RE = re.compile(r"^[^@\s]+@(?:[0-9a-f]{40}|[0-9a-f]{64})$")

REQUIRED_WIKI_FILES = (
    "Home.md",
    "Architecture-and-Quota-Design.md",
    "UI-and-Data-Contracts.md",
    "Security-and-Edge-Hardening.md",
    "Canadian-Service-Catalog.md",
    "Implementation-Roadmap-and-Runbook.md",
    "Architecture-Decision-Records-and-Audits.md",
    "_Sidebar.md",
    "_Footer.md",
)

DEEP_WIKI_PAGES = (
    "Architecture-and-Quota-Design.md",
    "UI-and-Data-Contracts.md",
    "Security-and-Edge-Hardening.md",
    "Canadian-Service-Catalog.md",
    "Implementation-Roadmap-and-Runbook.md",
    "Architecture-Decision-Records-and-Audits.md",
)

ALLOWED_ADAPTERS = {"platform_probe", "official_link_only"}
ALLOWED_ADVISORY_ADAPTERS = {
    "statuspage_incidents",
    "statuspage_status",
    "rss_atom",
    "slack_json",
    "stripe_json",
}
ALLOWED_PROBE_TYPES = {
    "oidc_discovery",
    "jwks_keys",
    "api_health",
    "api_auth_gateway",
    "service_ping",
    "auth_portal",
    "http_head",
    "cors_preflight",
    "bgp_as_overview",
}
ALLOWED_PROBE_METHODS = {"GET", "HEAD", "OPTIONS"}
ALLOWED_ASN_ROLES = {"origin", "edge", "backbone", "dns", "byoip_origin"}
STATUS_PAGE_HOST_SUBSTRINGS = (
    "statuspage.io",
    "status.io",
    "cloudflarestatus.com",
    "githubstatus.com",
    "slack-status.com",
    "statusgator",
    "instatus",
    "betterstack",
    "zoomstatus.com",
    "shopifystatus.com",
    "issquareup.com",
)
MAX_EXTERNAL_FETCHES_PER_SHARD = 30
MAX_WORST_CASE_SHARD_FETCHES = 40
MIN_DEEP_WIKI_LINES = 100

BINARY_EXTENSIONS = {".png", ".ico", ".jpg", ".jpeg", ".gif", ".webp", ".woff2", ".pdf"}
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".wrangler",
    ".cf",
    "dist",
    "output",
}
SKIP_ROOT_FILES = {"wrangler.deploy.jsonc"}

FORBIDDEN_PHONE_1 = "416" + "-" + "276" + "-" + "2021"
FORBIDDEN_PHONE_2 = "416" + "276" + "2021"
FORBIDDEN_TITLE_RE = re.compile(
    r"\b(?:"
    + "eng"
    + r"ineer\w*|ing"
    + r"[e\u00e9]nieur\w*|ing"
    + r"[e\u00e9]nierie\w*)",
    re.IGNORECASE,
)
STALE_TERM_1 = "official_link_and_" + "reachability"
STALE_TERM_2 = "azurecomcdn." + "azureedge.net"
STALE_TERMS = (STALE_TERM_1, STALE_TERM_2)
FORBIDDEN_PRIVATE_RE = re.compile(
    r"(?:"
    + r"titanhold" + r"-intel"
    + r"|guap" + r"-ai"
    + r"|neon_execution_" + r"handoff"
    + r"|titanhold-cloudflare-" + r"agy"
    + r"|antigravity-" + r"cloudflare"
    + r"|agy-" + r"ssh\.titanhold\.ca"
    + r"|/home/" + r"ubuntu\b"
    + r"|c:\\users\\" + r"andre\b"
    + r")",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
S_MAXAGE_RE = re.compile(r"\bs-maxage=\d+", re.IGNORECASE)


def _count_preceding_backslashes(line: str, index: int) -> int:
    count = 0
    pos = index - 1
    while pos >= 0 and line[pos] == "\\":
        count += 1
        pos -= 1
    return count


def find_unescaped_currency(text: str) -> list[tuple[int, str]]:
    """Return (1-based line, snippet) pairs for unescaped $<digit> outside Markdown code."""
    hits: list[tuple[int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    inline_tick_len = 0

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip(" ")
        leading_spaces = len(line) - len(stripped)

        if fence_char is not None:
            if leading_spaces <= 3:
                marker_len = len(stripped) - len(stripped.lstrip(fence_char))
                if marker_len >= fence_len and stripped[marker_len:].strip() == "":
                    fence_char = None
                    fence_len = 0
            continue

        if leading_spaces <= 3 and stripped:
            first = stripped[0]
            if first in ("`", "~"):
                marker_len = len(stripped) - len(stripped.lstrip(first))
                if marker_len >= 3 and (
                    first == "~" or "`" not in stripped[marker_len:]
                ):
                    fence_char = first
                    fence_len = marker_len
                    inline_tick_len = 0
                    continue

        if stripped.strip() == "":
            inline_tick_len = 0
            continue

        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                run_len = j - i
                if inline_tick_len == 0:
                    if _count_preceding_backslashes(line, i) % 2 == 0:
                        inline_tick_len = run_len
                elif run_len == inline_tick_len:
                    inline_tick_len = 0
                i = j
                continue

            if (
                inline_tick_len == 0
                and ch == "$"
                and i + 1 < n
                and line[i + 1].isdigit()
            ):
                if _count_preceding_backslashes(line, i) % 2 == 0:
                    start = max(0, i - 10)
                    end = min(n, i + 12)
                    hits.append((line_no, line[start:end].strip()))
            i += 1

    return hits


def build_ceh_waf_1_expression(config: dict) -> str:
    """Build the 44-path ceh_waf_1 expression for data.eyeeh.ca (GET/HEAD/OPTIONS per E8)."""
    artifacts = list(config["published_artifacts"])
    badges = [f"/badges/{svc['slug']}.svg" for svc in config["services"]]
    all_paths = artifacts + badges
    if len(all_paths) != 44:
        raise AssertionError(f"Expected 44 allowlisted paths, got {len(all_paths)}")
    quoted = " ".join(f'"{p}"' for p in all_paths)
    return (
        '(http.host eq "data.eyeeh.ca" and '
        '(not (http.request.method in {"GET" "HEAD" "OPTIONS"}) or '
        f"not (http.request.uri.path in {{{quoted}}})"
        "))"
    )


def _validate_public_https_url(url: object, label: str) -> None:
    if not isinstance(url, str) or not url.strip():
        raise AssertionError(f"{label} must be a non-empty https:// URL, got {url!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() or ch == "\\" for ch in url):
        raise AssertionError(f"{label} contains control/whitespace/backslash chars: {url!r}")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise AssertionError(f"{label} must use https://, got {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise AssertionError(f"{label} must not contain URL credentials: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AssertionError(f"{label} has invalid port: {url!r}") from exc
    if port not in (None, 443):
        raise AssertionError(f"{label} must use port 443, got {port!r} in {url!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise AssertionError(f"{label} missing hostname: {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise AssertionError(f"{label} must not use IP literal: {url!r}")
    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or not PUBLIC_FQDN_RE.fullmatch(host)
    ):
        raise AssertionError(f"{label} must use a public FQDN hostname, got {host!r}")


def _validate_https_url(url: str, allowed_hosts: list[str], label: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise AssertionError(f"{label} must use https://, got {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise AssertionError(f"{label} must not contain URL credentials: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AssertionError(f"{label} has invalid port: {url!r}") from exc
    if port not in (None, 443):
        raise AssertionError(f"{label} must use port 443, got {port!r} in {url!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise AssertionError(f"{label} missing hostname: {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise AssertionError(f"{label} must not use IP literal: {url!r}")
    if host not in [h.lower() for h in allowed_hosts]:
        raise AssertionError(
            f"{label} host {host!r} not in allowed_hosts {allowed_hosts!r}"
        )


def _validate_probe_url(
    url: str, official_url: str, allowed_hosts: list[str], label: str
) -> None:
    _validate_https_url(url, allowed_hosts, label)
    if url == official_url:
        raise AssertionError(f"{label} must not equal official_status_url: {url!r}")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host.startswith("status.") or any(
        s in host for s in STATUS_PAGE_HOST_SUBSTRINGS
    ):
        raise AssertionError(f"{label} must not target a status-page host: {host!r}")
    if host.startswith("www.") and parsed.path in ("", "/"):
        raise AssertionError(
            f"{label} must not target a bare www. marketing homepage: {url!r}"
        )


def _validate_network_metadata(network: object, slug: str) -> None:
    if not isinstance(network, dict):
        raise AssertionError(f"{slug}.network must be an object")
    for field in (
        "service_hosts",
        "observed_prefixes",
        "authoritative_ns",
        "dns_cert_targets",
    ):
        vals = network.get(field)
        if (
            not isinstance(vals, list)
            or not vals
            or not all(isinstance(v, str) and v for v in vals)
        ):
            raise AssertionError(
                f"{slug}.network.{field} must be a non-empty list of strings"
            )
    for prefix in network["observed_prefixes"]:
        try:
            ipaddress.ip_network(prefix, strict=True)
        except ValueError as exc:
            raise AssertionError(f"{slug}.network invalid CIDR {prefix!r}") from exc
    asns = network.get("asns")
    if not isinstance(asns, list) or not asns:
        raise AssertionError(f"{slug}.network.asns must be a non-empty list")
    for entry in asns:
        if not isinstance(entry, dict):
            raise AssertionError(f"{slug}.network.asns entry must be an object")
        asn = entry.get("asn")
        if not isinstance(asn, int) or isinstance(asn, bool) or asn <= 0:
            raise AssertionError(f"{slug}.network.asns invalid ASN {asn!r}")
        if not isinstance(entry.get("holder"), str) or not entry["holder"]:
            raise AssertionError(f"{slug}.network AS{asn} missing holder")
        if entry.get("role") not in ALLOWED_ASN_ROLES:
            raise AssertionError(
                f"{slug}.network AS{asn} invalid role {entry.get('role')!r}"
            )
    if not isinstance(network.get("bgp_monitor_ready"), bool):
        raise AssertionError(f"{slug}.network.bgp_monitor_ready must be boolean")
    for url_field in ("ip_ranges_url", "ip_ranges_docs_url"):
        val = network.get(url_field)
        if val is not None:
            parsed = urlparse(val) if isinstance(val, str) else None
            if parsed is None or parsed.scheme != "https" or not parsed.hostname:
                raise AssertionError(
                    f"{slug}.network.{url_field} must be null or https:// URL, got {val!r}"
                )


def verify_services_config(repo_root: Path) -> tuple[dict, str]:
    config_path = repo_root / "config" / "services.json"
    if not config_path.is_file():
        raise AssertionError("Missing config/services.json")
    config = json.loads(config_path.read_text(encoding="utf-8"))

    if config.get("schema_version") != 4:
        raise AssertionError(
            f"Expected schema_version == 4, got {config.get('schema_version')!r}"
        )

    services = config.get("services", [])
    if len(services) != 33:
        raise AssertionError(f"Expected 33 services, got {len(services)}")

    slugs = [s["slug"] for s in services]
    if len(set(slugs)) != 33:
        raise AssertionError("Duplicate slugs found in config/services.json")

    missing_required = REQUIRED_VENDOR_SLUGS - set(slugs)
    if missing_required:
        raise AssertionError(
            f"Missing required vendor slugs: {sorted(missing_required)}"
        )

    shard_counts = {0: 0, 1: 0, 2: 0}
    shard_fetches = {0: 0, 1: 0, 2: 0}
    shard_confirm_fetches = {0: 0, 1: 0, 2: 0}
    for svc in services:
        slug = svc["slug"]
        shard = svc.get("shard")
        if shard not in shard_counts:
            raise AssertionError(f"Invalid shard {shard!r} for {slug}")
        shard_counts[shard] += 1
        adapter = svc.get("adapter")
        if adapter not in ALLOWED_ADAPTERS:
            raise AssertionError(f"Unknown adapter {adapter!r} for {slug}")
        if adapter != "platform_probe":
            raise AssertionError(
                f"{slug} must use platform_probe in canonical catalog (E10), got {adapter!r}"
            )
        allowed_hosts = svc.get("allowed_hosts", [])
        official_url = svc["official_status_url"]
        _validate_https_url(official_url, allowed_hosts, f"{slug}.official_status_url")
        probe_config = svc.get("probe_config")
        if adapter == "official_link_only":
            if (
                probe_config is not None
                or svc.get("probe_endpoint") is not None
                or svc.get("probe_type") is not None
            ):
                raise AssertionError(
                    f"{slug} is official_link_only and must have null probe fields"
                )
        else:
            if svc.get("probe_type") not in ALLOWED_PROBE_TYPES:
                raise AssertionError(
                    f"{slug} has invalid probe_type {svc.get('probe_type')!r}"
                )
            if not isinstance(probe_config, dict):
                raise AssertionError(
                    f"{slug} uses {adapter} and must define probe_config"
                )
            probe_url = probe_config.get("url")
            if not isinstance(probe_url, str) or svc.get("probe_endpoint") != probe_url:
                raise AssertionError(
                    f"{slug}.probe_endpoint must match probe_config.url"
                )
            _validate_probe_url(
                probe_url, official_url, allowed_hosts, f"{slug}.probe_config.url"
            )
            shard_fetches[shard] += 1
            secondary_url = probe_config.get("secondary_url")
            if secondary_url is not None:
                _validate_probe_url(
                    secondary_url,
                    official_url,
                    allowed_hosts,
                    f"{slug}.probe_config.secondary_url",
                )
                shard_fetches[shard] += 1
            method = probe_config.get("method")
            if method not in ALLOWED_PROBE_METHODS:
                raise AssertionError(
                    f"{slug}.probe_config.method must be one of {sorted(ALLOWED_PROBE_METHODS)}, got {method!r}"
                )
            if method == "HEAD" and any(
                probe_config.get(k) is not None
                for k in (
                    "expect_body_contains",
                    "expect_json_keys",
                    "expect_json_nonempty",
                    "expect_json_equals",
                )
            ):
                raise AssertionError(
                    f"{slug}.probe_config HEAD method must not define body or JSON assertions"
                )
            expect_status = probe_config.get("expect_status")
            if not isinstance(expect_status, list) or not expect_status:
                raise AssertionError(
                    f"{slug}.probe_config.expect_status must be non-empty"
                )
            expect_headers = probe_config.get("expect_headers")
            if expect_headers is not None and (
                not isinstance(expect_headers, dict)
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in expect_headers.items())
            ):
                raise AssertionError(f"{slug}.probe_config.expect_headers must be string map")
            if any(st in (401, 403) for st in expect_status):
                if (
                    not probe_config.get("expect_content_type")
                    and not probe_config.get("expect_body_contains")
                    and not expect_headers
                ):
                    raise AssertionError(
                        f"{slug}.probe_config accepting 401/403 must set expect_content_type, expect_body_contains, or expect_headers"
                    )
            confirm = probe_config.get("confirm")
            if confirm is not None:
                if not isinstance(confirm, dict):
                    raise AssertionError(f"{slug}.probe_config.confirm must be an object")
                shard_confirm_fetches[shard] += 1
                confirm_url = confirm.get("url")
                if not isinstance(confirm_url, str) or not confirm_url:
                    raise AssertionError(f"{slug}.probe_config.confirm.url must be a non-empty string")
                _validate_probe_url(
                    confirm_url,
                    official_url,
                    allowed_hosts,
                    f"{slug}.probe_config.confirm.url",
                )
                confirm_method = confirm.get("method")
                if confirm_method not in ALLOWED_PROBE_METHODS:
                    raise AssertionError(
                        f"{slug}.probe_config.confirm.method must be one of {sorted(ALLOWED_PROBE_METHODS)}, got {confirm_method!r}"
                    )
                if confirm_method == "HEAD" and any(
                    confirm.get(k) is not None
                    for k in (
                        "expect_body_contains",
                        "expect_json_keys",
                        "expect_json_nonempty",
                        "expect_json_equals",
                    )
                ):
                    raise AssertionError(
                        f"{slug}.probe_config.confirm HEAD method must not define body or JSON assertions"
                    )
                confirm_status = confirm.get("expect_status")
                if not isinstance(confirm_status, list) or not confirm_status:
                    raise AssertionError(
                        f"{slug}.probe_config.confirm.expect_status must be non-empty"
                    )
                confirm_headers = confirm.get("expect_headers")
                if confirm_headers is not None and (
                    not isinstance(confirm_headers, dict)
                    or not all(isinstance(k, str) and isinstance(v, str) for k, v in confirm_headers.items())
                ):
                    raise AssertionError(f"{slug}.probe_config.confirm.expect_headers must be string map")
                if any(st in (401, 403) for st in confirm_status):
                    if (
                        not confirm.get("expect_content_type")
                        and not confirm.get("expect_body_contains")
                        and not confirm_headers
                    ):
                        raise AssertionError(
                            f"{slug}.probe_config.confirm accepting 401/403 must set expect_content_type, expect_body_contains, or expect_headers"
                        )
        _validate_network_metadata(svc.get("network"), slug)
        adv = svc.get("advisory_config")
        if adv is not None:
            if not isinstance(adv, dict):
                raise AssertionError(f"{slug}.advisory_config must be object or null")
            if adv.get("adapter") not in ALLOWED_ADVISORY_ADAPTERS:
                raise AssertionError(
                    f"{slug}.advisory_config invalid adapter {adv.get('adapter')!r}"
                )
            adv_url = adv.get("url")
            if not isinstance(adv_url, str):
                raise AssertionError(f"{slug}.advisory_config.url must be string")
            _validate_https_url(adv_url, allowed_hosts, f"{slug}.advisory_config.url")
            shard_fetches[shard] += 2  # up to 1 redirect hop

    if shard_counts != {0: 11, 1: 11, 2: 11}:
        raise AssertionError(
            f"Expected shard counts {{0: 11, 1: 11, 2: 11}}, got {shard_counts}"
        )
    for shard, fetches in shard_fetches.items():
        if fetches > MAX_EXTERNAL_FETCHES_PER_SHARD:
            raise AssertionError(
                f"Shard {shard} baseline scheduled subrequests {fetches} exceed {MAX_EXTERNAL_FETCHES_PER_SHARD}"
            )
        worst_case = fetches + shard_confirm_fetches[shard]
        if worst_case > MAX_WORST_CASE_SHARD_FETCHES:
            raise AssertionError(
                f"Shard {shard} worst-case subrequests (incl. confirm probes) {worst_case} exceed {MAX_WORST_CASE_SHARD_FETCHES}"
            )

    expr = build_ceh_waf_1_expression(config)
    if len(expr) >= 1500:
        raise AssertionError(f"ceh_waf_1 expression length {len(expr)} >= 1500")

    return config, expr


def verify_worker_configs(repo_root: Path) -> None:
    wrangler_path = repo_root / "wrangler.jsonc"
    if not wrangler_path.is_file():
        raise AssertionError("Missing wrangler.jsonc")
    wrangler = json.loads(wrangler_path.read_text(encoding="utf-8"))
    if wrangler.get("workers_dev") is not False:
        raise AssertionError("wrangler.jsonc workers_dev must be false")
    if wrangler.get("preview_urls") is not False:
        raise AssertionError("wrangler.jsonc preview_urls must be false")
    if "routes" in wrangler or "route" in wrangler:
        raise AssertionError("wrangler.jsonc must not define routes")
    crons = wrangler.get("triggers", {}).get("crons", [])
    if len(crons) > 1:
        raise AssertionError(
            f"wrangler.jsonc must have <= 1 cron trigger, got {len(crons)}"
        )
    d1_dbs = wrangler.get("d1_databases", [])
    if not d1_dbs or d1_dbs[0].get("database_id") != "<D1_DATABASE_ID>":
        raise AssertionError("wrangler.jsonc must use <D1_DATABASE_ID> placeholder")

    cf_config_path = repo_root / "cloudflare.config.ts"
    if not cf_config_path.is_file():
        raise AssertionError("Missing cloudflare.config.ts")
    cf_text = cf_config_path.read_text(encoding="utf-8")
    if "workersDev: false" not in cf_text or "previewUrls: false" not in cf_text:
        raise AssertionError(
            "cloudflare.config.ts must set workersDev: false and previewUrls: false"
        )
    if "domains:" in cf_text or "routes:" in cf_text:
        raise AssertionError("cloudflare.config.ts must not define domains or routes")

    gitignore_path = repo_root / ".gitignore"
    if not gitignore_path.is_file():
        raise AssertionError("Missing .gitignore")
    ignored = {
        line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()
    }
    for local_file in SKIP_ROOT_FILES:
        if local_file not in ignored:
            raise AssertionError(
                f".gitignore must exclude local deploy overlay {local_file}"
            )
        if (repo_root / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "ls-files", "--", local_file],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise AssertionError(
                    f"git ls-files failed for {local_file}: {proc.stderr.strip()}"
                )
            if proc.stdout.strip():
                raise AssertionError(
                    f"Local deploy overlay {local_file} must not be tracked in Git"
                )


def verify_breach_intake_worker_configs(repo_root: Path) -> None:
    worker_dir = repo_root / "workers" / "breach-intake"
    wrangler_path = worker_dir / "wrangler.jsonc"
    if not wrangler_path.is_file():
        raise AssertionError("Missing workers/breach-intake/wrangler.jsonc")
    wrangler = json.loads(wrangler_path.read_text(encoding="utf-8"))
    if wrangler.get("workers_dev") is not False:
        raise AssertionError("breach-intake wrangler.jsonc workers_dev must be false")
    if wrangler.get("preview_urls") is not False:
        raise AssertionError("breach-intake wrangler.jsonc preview_urls must be false")
    crons = wrangler.get("triggers", {}).get("crons", [])
    if crons:
        raise AssertionError(
            f"breach-intake wrangler.jsonc must define 0 cron triggers, got {len(crons)}"
        )
    d1_dbs = wrangler.get("d1_databases", [])
    if not d1_dbs or d1_dbs[0].get("database_id") != "<D1_DATABASE_ID>":
        raise AssertionError("breach-intake wrangler.jsonc must use <D1_DATABASE_ID> placeholder")
    cf_cfg_path = worker_dir / "cloudflare.config.ts"
    if not cf_cfg_path.is_file():
        raise AssertionError("Missing workers/breach-intake/cloudflare.config.ts")
    cf_cfg_text = cf_cfg_path.read_text(encoding="utf-8")
    for required_token in (
        'name: "eyeeh-breach-intake"',
        "workersDev: false",
        "previewUrls: false",
        'domains: ["intake.eyeeh.ca"]',
    ):
        if required_token not in cf_cfg_text:
            raise AssertionError(
                f"workers/breach-intake/cloudflare.config.ts missing {required_token!r}"
            )
    if "triggers:" in cf_cfg_text or "scheduled(" in cf_cfg_text:
        raise AssertionError(
            "workers/breach-intake/cloudflare.config.ts must define 0 cron triggers (E1)"
        )
    mig_path = worker_dir / "migrations" / "0001_init.sql"
    if not mig_path.is_file():
        raise AssertionError("Missing workers/breach-intake/migrations/0001_init.sql")
    mig_sql = mig_path.read_text(encoding="utf-8")
    for tbl in ("breach_tips", "tip_corroborations", "used_nonces"):
        if f"CREATE TABLE IF NOT EXISTS {tbl}" not in mig_sql:
            raise AssertionError(f"Missing table {tbl} in breach-intake 0001_init.sql")
    mig2_path = worker_dir / "migrations" / "0002_quota_ledger.sql"
    if not mig2_path.is_file():
        raise AssertionError("Missing workers/breach-intake/migrations/0002_quota_ledger.sql")
    mig2_sql = mig2_path.read_text(encoding="utf-8")
    for token in (
        "CREATE TABLE IF NOT EXISTS intake_quota_ledger",
        "submissions",
        "d1_writes",
    ):
        if token not in mig2_sql:
            raise AssertionError(
                f"Missing token {token!r} in breach-intake 0002_quota_ledger.sql"
            )
    mig3_path = worker_dir / "migrations" / "0003_receipt_privacy.sql"
    if not mig3_path.is_file():
        raise AssertionError("Missing workers/breach-intake/migrations/0003_receipt_privacy.sql")
    mig3_sql = mig3_path.read_text(encoding="utf-8")
    for token in (
        "ALTER TABLE tip_corroborations ADD COLUMN receipt_id",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_tip_corroborations_receipt_id",
    ):
        if token not in mig3_sql:
            raise AssertionError(
                f"Missing token {token!r} in breach-intake 0003_receipt_privacy.sql"
            )
    mig4_path = (
        worker_dir / "migrations" / "0004_receipt_oracle_and_triage_hardening.sql"
    )
    if not mig4_path.is_file():
        raise AssertionError(
            "Missing workers/breach-intake/migrations/0004_receipt_oracle_and_triage_hardening.sql"
        )
    mig4_sql = mig4_path.read_text(encoding="utf-8")
    for token in (
        "status_updated_at TEXT NOT NULL",
        "idx_breach_tips_active_fingerprint",
        "WHERE status IN ('staged', 'reviewing', 'verified')",
    ):
        if token not in mig4_sql:
            raise AssertionError(
                f"Missing token {token!r} in breach-intake 0004_receipt_oracle_and_triage_hardening.sql"
            )

    index_path = worker_dir / "src" / "index.ts"
    if not index_path.is_file():
        raise AssertionError("Missing workers/breach-intake/src/index.ts")
    index_text = index_path.read_text(encoding="utf-8")

    # Declarative E8 alignment check: baseHeaders() must emit defense-in-depth CSP/CORP/HSTS
    # matching ceh_hdr_4, and handled paths must match ceh_waf_5 allowlist.
    base_hdr_match = re.search(
        r"function\s+baseHeaders\b[\s\S]*?\n\}",
        index_text,
    )
    if not base_hdr_match:
        raise AssertionError(
            "workers/breach-intake/src/index.ts missing baseHeaders() helper"
        )
    base_hdr_block = base_hdr_match.group(0)
    required_header_patterns = (
        (
            "Content-Security-Policy (default-src 'none'; frame-ancestors 'none')",
            r"""["']Content-Security-Policy["']\s*[:,]\s*["'][^"']*default-src 'none'[^"']*frame-ancestors 'none'[^"']*["']""",
        ),
        (
            "Cross-Origin-Resource-Policy: cross-origin",
            r"""["']Cross-Origin-Resource-Policy["']\s*[:,]\s*["']cross-origin["']""",
        ),
        (
            "Strict-Transport-Security (max-age + includeSubDomains)",
            r"""["']Strict-Transport-Security["']\s*[:,]\s*["'][^"']*max-age=\d{8,}[^"']*includeSubDomains[^"']*["']""",
        ),
        (
            "X-Content-Type-Options: nosniff",
            r"""["']X-Content-Type-Options["']\s*[:,]\s*["']nosniff["']""",
        ),
        (
            "X-Frame-Options: DENY",
            r"""["']X-Frame-Options["']\s*[:,]\s*["']DENY["']""",
        ),
        (
            "Referrer-Policy: no-referrer",
            r"""["']Referrer-Policy["']\s*[:,]\s*["']no-referrer["']""",
        ),
    )
    for label, pattern in required_header_patterns:
        if not re.search(pattern, base_hdr_block, re.IGNORECASE):
            raise AssertionError(
                f"workers/breach-intake/src/index.ts baseHeaders() missing E8 header {label}"
            )

    declared_routes: set[str] = set()
    for match in BREACH_INTAKE_ROUTE_EXPR_RE.finditer(index_text):
        route = match.group(1) or match.group(2)
        if route:
            declared_routes.add(route)
    unexpected_routes = sorted(declared_routes - BREACH_INTAKE_E8_ALLOWED_ROUTES)
    if unexpected_routes:
        raise AssertionError(
            f"workers/breach-intake/src/index.ts defines routes outside E8 ceh_waf_5 allowlist: {unexpected_routes}"
        )
    missing_routes = sorted(BREACH_INTAKE_E8_REQUIRED_ROUTES - declared_routes)
    if missing_routes:
        raise AssertionError(
            f"workers/breach-intake/src/index.ts missing expected E8 routes: {missing_routes}"
        )


def verify_d1_migration(repo_root: Path) -> None:
    sql_path = repo_root / "migrations" / "d1" / "0001_init.sql"
    if not sql_path.is_file():
        raise AssertionError("Missing migrations/d1/0001_init.sql")
    sql = sql_path.read_text(encoding="utf-8")
    for table in REQUIRED_D1_TABLES:
        if f"CREATE TABLE IF NOT EXISTS {table}" not in sql:
            raise AssertionError(f"Missing D1 table {table} in 0001_init.sql")
    for limit in ("25000", "500000", "5000"):
        if limit not in sql:
            raise AssertionError(f"Missing quota_ledger limit {limit} in 0001_init.sql")
    mig2_path = repo_root / "migrations" / "d1" / "0002_probe_metrics.sql"
    if not mig2_path.is_file():
        raise AssertionError("Missing migrations/d1/0002_probe_metrics.sql")
    mig2 = mig2_path.read_text(encoding="utf-8")
    for col in ("last_latency_ms", "last_http_status"):
        if col not in mig2:
            raise AssertionError(f"Missing column {col} in 0002_probe_metrics.sql")
    mig3_path = repo_root / "migrations" / "d1" / "0003_advisories_ai_breaches.sql"
    if not mig3_path.is_file():
        raise AssertionError("Missing migrations/d1/0003_advisories_ai_breaches.sql")
    mig3 = mig3_path.read_text(encoding="utf-8")
    for token in (
        "ai_analysis_json",
        "ai_calls",
        "CREATE TABLE IF NOT EXISTS breaches",
        "CREATE TABLE IF NOT EXISTS feed_sync_state",
    ):
        if token not in mig3:
            raise AssertionError(
                f"Missing token {token!r} in 0003_advisories_ai_breaches.sql"
            )
    mig4_path = repo_root / "migrations" / "d1" / "0004_breach_sources.sql"
    if not mig4_path.is_file():
        raise AssertionError("Missing migrations/d1/0004_breach_sources.sql")
    mig4 = mig4_path.read_text(encoding="utf-8")
    for token in ("ransomware_live", "cisa_kev", "verification", "is_canadian"):
        if token not in mig4:
            raise AssertionError(f"Missing token {token!r} in 0004_breach_sources.sql")
    mig5_path = repo_root / "migrations" / "d1" / "0005_leak_ransom_feeds.sql"
    if not mig5_path.is_file():
        raise AssertionError("Missing migrations/d1/0005_leak_ransom_feeds.sql")
    mig5 = mig5_path.read_text(encoding="utf-8")
    for token in ("ransomfeed", "xposedornot", "ransomlook_leaks"):
        if token not in mig5:
            raise AssertionError(
                f"Missing token {token!r} in 0005_leak_ransom_feeds.sql"
            )
    mig6_path = repo_root / "migrations" / "d1" / "0006_network_health.sql"
    if not mig6_path.is_file():
        raise AssertionError("Missing migrations/d1/0006_network_health.sql")
    mig6 = mig6_path.read_text(encoding="utf-8")
    for token in (
        "network_isp_state",
        "network_dns_state",
        "network_events",
        "network_meta",
    ):
        if token not in mig6:
            raise AssertionError(f"Missing token {token!r} in 0006_network_health.sql")
    mig7_path = repo_root / "migrations" / "d1" / "0007_audit_optimizations.sql"
    if not mig7_path.is_file():
        raise AssertionError("Missing migrations/d1/0007_audit_optimizations.sql")
    mig7 = mig7_path.read_text(encoding="utf-8")
    for token in ("poll_cache", "idx_incidents_updated"):
        if token not in mig7:
            raise AssertionError(f"Missing token {token!r} in 0007_audit_optimizations.sql")
    mig8_path = repo_root / "migrations" / "d1" / "0008_audit_indexes.sql"
    if not mig8_path.is_file():
        raise AssertionError("Missing migrations/d1/0008_audit_indexes.sql")
    mig8 = mig8_path.read_text(encoding="utf-8")
    for token in (
        "idx_transitions_observed",
        "idx_breaches_source_reported",
        "trg_quota_ledger_ai_cap_update",
    ):
        if token not in mig8:
            raise AssertionError(f"Missing token {token!r} in 0008_audit_indexes.sql")
    mig9_path = repo_root / "migrations" / "d1" / "0009_accuracy_engine.sql"
    if not mig9_path.is_file():
        raise AssertionError("Missing migrations/d1/0009_accuracy_engine.sql")
    mig9 = mig9_path.read_text(encoding="utf-8")
    for token in (
        "lat_ewma_mu",
        "probe_phase",
        "hr_bucket_ms",
        "checks_flap",
        "confidence_level",
        "confidence_score",
    ):
        if token not in mig9:
            raise AssertionError(f"Missing token {token!r} in 0009_accuracy_engine.sql")
    mig9_sql_lines = [
        line.strip().upper()
        for line in mig9.splitlines()
        if line.strip() and not line.strip().startswith("--")
    ]
    for stmt_line in mig9_sql_lines:
        if "CREATE TABLE" in stmt_line or "CREATE INDEX" in stmt_line:
            raise AssertionError(
                "0009_accuracy_engine.sql must be additive ALTER TABLE ADD COLUMN only"
            )
    mig10_path = repo_root / "migrations" / "d1" / "0010_ai_quota_guard.sql"
    if not mig10_path.is_file():
        raise AssertionError("Missing migrations/d1/0010_ai_quota_guard.sql")
    mig10 = mig10_path.read_text(encoding="utf-8")
    for token in (
        "trg_quota_ledger_ai_calls_insert",
        "trg_quota_ledger_ai_calls_update",
        "NEW.ai_calls > 25",
    ):
        if token not in mig10:
            raise AssertionError(
                f"Missing token {token!r} in 0010_ai_quota_guard.sql"
            )
    mig11_path = repo_root / "migrations" / "d1" / "0011_canadian_breach_news_feeds.sql"
    if not mig11_path.is_file():
        raise AssertionError("Missing migrations/d1/0011_canadian_breach_news_feeds.sql")
    mig11 = mig11_path.read_text(encoding="utf-8")
    for token in (
        "globalnews_ca",
        "ctvnews_ca",
        "mobilesyrup",
        "opc_ca",
        "idx_breaches_reported",
        "idx_breaches_source_reported",
    ):
        if token not in mig11:
            raise AssertionError(
                f"Missing token {token!r} in 0011_canadian_breach_news_feeds.sql"
            )
    mig12_path = repo_root / "migrations" / "d1" / "0012_drop_duplicate_ai_triggers.sql"
    if not mig12_path.is_file():
        raise AssertionError("Missing migrations/d1/0012_drop_duplicate_ai_triggers.sql")
    mig12 = mig12_path.read_text(encoding="utf-8")
    for token in (
        "DROP TRIGGER IF EXISTS trg_quota_ledger_ai_cap_insert",
        "DROP TRIGGER IF EXISTS trg_quota_ledger_ai_cap_update",
    ):
        if token not in mig12:
            raise AssertionError(
                f"Missing token {token!r} in 0012_drop_duplicate_ai_triggers.sql"
            )
    mig12_active_lines = [
        line.strip()
        for line in mig12.splitlines()
        if line.strip() and not line.strip().startswith("--")
    ]
    if any("trg_quota_ledger_ai_calls_" in line for line in mig12_active_lines):
        raise AssertionError(
            "0012_drop_duplicate_ai_triggers.sql must not drop 0010 trg_quota_ledger_ai_calls_* triggers"
        )
    mig13_path = repo_root / "migrations" / "d1" / "0013_audit_breach_index_and_verification.sql"
    if not mig13_path.is_file():
        raise AssertionError(
            "Missing migrations/d1/0013_audit_breach_index_and_verification.sql"
        )
    mig13 = mig13_path.read_text(encoding="utf-8")
    for token in (
        "idx_breaches_reported_id",
        "verification = 'news_report'",
    ):
        if token not in mig13:
            raise AssertionError(
                f"Missing token {token!r} in 0013_audit_breach_index_and_verification.sql"
            )

    ent1_path = repo_root / "migrations" / "entities" / "0001_init.sql"
    if not ent1_path.is_file():
        raise AssertionError("Missing migrations/entities/0001_init.sql")
    ent1 = ent1_path.read_text(encoding="utf-8")
    for tbl in (
        "entities",
        "entity_identifiers",
        "entity_impacts",
        "legal_cases",
        "legal_sources_state",
    ):
        if f"CREATE TABLE IF NOT EXISTS {tbl}" not in ent1:
            raise AssertionError(
                f"Missing table {tbl} in migrations/entities/0001_init.sql"
            )
    ent2_path = (
        repo_root / "migrations" / "entities" / "0002_entity_identifiers_index.sql"
    )
    if not ent2_path.is_file():
        raise AssertionError(
            "Missing migrations/entities/0002_entity_identifiers_index.sql"
        )
    ent2 = ent2_path.read_text(encoding="utf-8")
    if "CREATE INDEX IF NOT EXISTS idx_entity_identifiers_entity" not in ent2:
        raise AssertionError(
            "Missing idx_entity_identifiers_entity in migrations/entities/0002_entity_identifiers_index.sql"
        )
    ent3_path = (
        repo_root
        / "migrations"
        / "entities"
        / "0003_entity_identifiers_composite_pk.sql"
    )
    if not ent3_path.is_file():
        raise AssertionError(
            "Missing migrations/entities/0003_entity_identifiers_composite_pk.sql"
        )
    ent3 = ent3_path.read_text(encoding="utf-8")
    for token in (
        "PRIMARY KEY (entity_id, id_type, id_value)",
        "idx_entity_identifiers_type_value",
    ):
        if token not in ent3:
            raise AssertionError(
                f"Missing token {token!r} in migrations/entities/0003_entity_identifiers_composite_pk.sql"
            )


def verify_canadian_networks_config(repo_root: Path) -> dict:
    cfg_path = repo_root / "config" / "canadian-networks.json"
    if not cfg_path.is_file():
        raise AssertionError("Missing config/canadian-networks.json")
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    if cfg.get("schema_version") != 1 or cfg.get("country") != "CA":
        raise AssertionError(
            "canadian-networks.json must have schema_version=1 and country=CA"
        )
    networks = cfg.get("networks")
    if not isinstance(networks, list) or len(networks) < 15 or len(networks) > 40:
        raise AssertionError(
            f"canadian-networks.json must define 15..40 networks, got {len(networks) if isinstance(networks, list) else 'non-list'}"
        )
    seen_asns: set[int] = set()
    seen_slugs: set[str] = set()
    allowed_tiers = {"national", "regional", "independent", "satellite_infra"}
    allowed_provinces = set(CANONICAL_PROVINCE_CODES)
    for entry in networks:
        asn = entry.get("asn")
        if (
            not isinstance(asn, int)
            or isinstance(asn, bool)
            or asn <= 0
            or asn in seen_asns
        ):
            raise AssertionError(
                f"Invalid or duplicate ASN in canadian-networks.json: {asn!r}"
            )
        seen_asns.add(asn)
        slug = entry.get("slug")
        if not isinstance(slug, str) or not slug or slug in seen_slugs:
            raise AssertionError(f"Invalid or duplicate slug for AS{asn}")
        seen_slugs.add(slug)
        if entry.get("tier") not in allowed_tiers:
            raise AssertionError(f"Invalid tier for AS{asn}: {entry.get('tier')!r}")
        provs = entry.get("provinces")
        if (
            not isinstance(provs, list)
            or not provs
            or len(set(provs)) != len(provs)
            or not all(isinstance(p, str) and p in allowed_provinces for p in provs)
        ):
            raise AssertionError(
                f"Invalid or missing provinces list for AS{asn}: {provs!r}"
            )
    resolvers = cfg.get("dns_resolvers")
    if not isinstance(resolvers, list) or not resolvers or len(resolvers) > 4:
        raise AssertionError(
            f"canadian-networks.json must define 1..4 dns_resolvers, got {len(resolvers) if isinstance(resolvers, list) else 'non-list'}"
        )
    seen_res_keys: set[str] = set()
    for r in resolvers:
        rkey = r.get("key")
        if not isinstance(rkey, str) or not rkey or rkey in seen_res_keys:
            raise AssertionError(f"Invalid or duplicate DoH resolver key {rkey!r}")
        seen_res_keys.add(rkey)
        _validate_https_url(
            r["endpoint_url"], r["allowed_hosts"], f"dns_resolvers.{rkey}"
        )
        if r.get("protocol") not in {"doh_json", "doh_wire"}:
            raise AssertionError(f"Invalid DoH protocol for {rkey!r}")
    return cfg


def verify_intelligence_sources_config(repo_root: Path) -> None:
    intel_path = repo_root / "config" / "intelligence-sources.json"
    if not intel_path.is_file():
        raise AssertionError("Missing config/intelligence-sources.json")
    cfg = json.loads(intel_path.read_text(encoding="utf-8"))
    if cfg.get("schema_version") != 1:
        raise AssertionError(
            "config/intelligence-sources.json must have schema_version == 1"
        )
    entity_sources = cfg.get("entity_sources")
    if not isinstance(entity_sources, list) or not entity_sources:
        raise AssertionError(
            "config/intelligence-sources.json entity_sources must be non-empty list"
        )
    seen_entity_keys: set[str] = set()
    url_fields = (
        "url",
        "ckan_search_url",
        "verification_url",
        "incidents_url",
        "breaches_url",
        "base_url",
    )
    for src in entity_sources:
        if not isinstance(src, dict):
            raise AssertionError("entity_sources entry must be an object")
        key = src.get("key")
        if not isinstance(key, str) or not key or key in seen_entity_keys:
            raise AssertionError(f"Invalid or duplicate entity_sources key: {key!r}")
        seen_entity_keys.add(key)
        present_urls = 0
        for ufield in url_fields:
            if ufield in src and src[ufield] is not None:
                _validate_public_https_url(
                    src[ufield], f"entity_sources.{key}.{ufield}"
                )
                present_urls += 1
        if present_urls == 0:
            raise AssertionError(f"entity_sources.{key} must define at least one HTTPS URL")

    legal_sources = cfg.get("legal_sources")
    if not isinstance(legal_sources, list) or not legal_sources:
        raise AssertionError(
            "config/intelligence-sources.json legal_sources must be non-empty list"
        )
    seen_legal_keys: set[str] = set()
    for lsrc in legal_sources:
        if not isinstance(lsrc, dict):
            raise AssertionError("legal_sources entry must be an object")
        lkey = lsrc.get("key")
        if not isinstance(lkey, str) or not lkey or lkey in seen_legal_keys:
            raise AssertionError(f"Invalid or duplicate legal_sources key: {lkey!r}")
        seen_legal_keys.add(lkey)
        _validate_public_https_url(lsrc.get("url"), f"legal_sources.{lkey}.url")

    canlii_api = cfg.get("canlii_api")
    if not isinstance(canlii_api, dict) or canlii_api.get("mode") != "metadata_only":
        raise AssertionError(
            "config/intelligence-sources.json canlii_api.mode must be 'metadata_only'"
        )
    _validate_public_https_url(
        canlii_api.get("base_url"), "canlii_api.base_url"
    )


def verify_supply_chain_and_git_format(
    repo_root: Path, require_git_sha256: bool = True
) -> None:
    workflows_dir = repo_root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        raise AssertionError("Missing .github/workflows directory")
    workflow_files = sorted(
        list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
    )
    if not workflow_files:
        raise AssertionError("No GitHub Actions workflow files found in .github/workflows")

    uses_count = 0
    for wf in workflow_files:
        for line_no, raw_line in enumerate(
            wf.read_text(encoding="utf-8").splitlines(), start=1
        ):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = WORKFLOW_USES_RE.match(raw_line)
            if not match:
                continue
            ref = match.group(1).split("#", 1)[0].strip().strip("'\"")
            uses_count += 1
            if not WORKFLOW_FULL_SHA_RE.fullmatch(ref):
                raise AssertionError(
                    f"{wf.name}:{line_no} GitHub Action/workflow uses: must be pinned to full 40/64-hex SHA (E11), got {ref!r}"
                )
    if uses_count == 0:
        raise AssertionError("Expected >= 1 uses: step across .github/workflows")

    git_entry = repo_root / ".git"
    git_config_path: Path | None = None
    if git_entry.is_dir():
        git_config_path = git_entry / "config"
    elif git_entry.is_file():
        pointer = git_entry.read_text(encoding="utf-8").strip()
        if pointer.lower().startswith("gitdir:"):
            git_dir = (repo_root / pointer.split(":", 1)[1].strip()).resolve()
            if (git_dir / "config").is_file():
                git_config_path = git_dir / "config"
            elif (git_dir.parent.parent / "config").is_file():
                git_config_path = git_dir.parent.parent / "config"

    if git_config_path is not None and git_config_path.is_file():
        cfg_text = git_config_path.read_text(encoding="utf-8")
        has_sha256 = bool(
            re.search(
                r"^\s*objectformat\s*=\s*sha256\s*$",
                cfg_text,
                re.MULTILINE | re.IGNORECASE,
            )
        )
        if not has_sha256:
            msg = f"{git_config_path} missing extensions.objectformat = sha256 (E11)"
            if require_git_sha256:
                raise AssertionError(msg)
            print(f"warn: {msg}", file=sys.stderr)
    elif require_git_sha256:
        print(
            "warn: .git/config not present; skipping local objectformat = sha256 check",
            file=sys.stderr,
        )


def verify_sectors_and_regions_config(
    repo_root: Path, services_config: dict, networks_config: dict
) -> None:
    sectors_path = repo_root / "config" / "sectors.json"
    regions_path = repo_root / "config" / "regions-ca.json"
    if not sectors_path.is_file():
        raise AssertionError("Missing config/sectors.json")
    if not regions_path.is_file():
        raise AssertionError("Missing config/regions-ca.json")

    sectors_cfg = json.loads(sectors_path.read_text(encoding="utf-8"))
    regions_cfg = json.loads(regions_path.read_text(encoding="utf-8"))
    if sectors_cfg.get("schema_version") != 1:
        raise AssertionError("config/sectors.json must have schema_version == 1")
    if regions_cfg.get("schema_version") != 1 or regions_cfg.get("country") != "CA":
        raise AssertionError(
            "config/regions-ca.json must have schema_version == 1 and country == 'CA'"
        )

    service_slugs = {svc["slug"] for svc in services_config.get("services", [])}
    network_asns = {n["asn"] for n in networks_config.get("networks", [])}
    resolver_keys = {r["key"] for r in networks_config.get("dns_resolvers", [])}
    allowed_sectors = set(CANONICAL_SECTOR_SLUGS)
    allowed_provinces = set(CANONICAL_PROVINCE_CODES)

    for svc in services_config.get("services", []):
        stags = svc.get("sector_tags")
        if (
            not isinstance(stags, list)
            or not stags
            or not all(isinstance(t, str) and t in allowed_sectors for t in stags)
        ):
            raise AssertionError(
                f"{svc['slug']}.sector_tags must be a non-empty list of canonical sector slugs"
            )
        cregs = svc.get("ca_cloud_regions")
        if not isinstance(cregs, list) or not all(
            isinstance(r, str) and r for r in cregs
        ):
            raise AssertionError(
                f"{svc['slug']}.ca_cloud_regions must be a list of strings"
            )

    sectors = sectors_cfg.get("sectors")
    if not isinstance(sectors, list) or len(sectors) != len(CANONICAL_SECTOR_SLUGS):
        raise AssertionError(
            f"Expected {len(CANONICAL_SECTOR_SLUGS)} canonical sectors in config/sectors.json"
        )

    seen_sector_slugs: set[str] = set()
    seen_codes: set[str] = set()
    covered_services: set[str] = set()
    total_byos_presets = 0

    for sec in sectors:
        slug = sec.get("slug")
        if slug not in allowed_sectors or slug in seen_sector_slugs:
            raise AssertionError(f"Invalid or duplicate sector slug: {slug!r}")
        seen_sector_slugs.add(slug)
        code = sec.get("code")
        if (
            not isinstance(code, str)
            or not re.match(r"^[A-Z]{2}$", code)
            or code in seen_codes
        ):
            raise AssertionError(f"Invalid or duplicate 2-letter sector code for {slug}: {code!r}")
        seen_codes.add(code)

        for text_key in (
            "name_en",
            "name_fr",
            "tagline_en",
            "tagline_fr",
            "description_en",
            "description_fr",
        ):
            val = sec.get(text_key)
            if not isinstance(val, str) or not val.strip():
                raise AssertionError(f"Sector {slug} missing bilingual field {text_key}")

        reg = sec.get("regulatory")
        if not isinstance(reg, dict):
            raise AssertionError(f"Sector {slug} missing regulatory object")
        for rkey in ("summary_en", "summary_fr"):
            if not isinstance(reg.get(rkey), str) or not reg[rkey].strip():
                raise AssertionError(f"Sector {slug}.regulatory missing {rkey}")
        sla = reg.get("sla_target_pct")
        lat_budget = reg.get("latency_budget_ms")
        if not isinstance(sla, (int, float)) or isinstance(sla, bool) or not (0 < sla <= 100):
            raise AssertionError(f"Sector {slug} invalid sla_target_pct {sla!r}")
        if not isinstance(lat_budget, int) or isinstance(lat_budget, bool) or lat_budget <= 0:
            raise AssertionError(f"Sector {slug} invalid latency_budget_ms {lat_budget!r}")
        frameworks = reg.get("frameworks")
        if not isinstance(frameworks, list) or not frameworks:
            raise AssertionError(f"Sector {slug}.regulatory.frameworks must be non-empty")
        for fw in frameworks:
            if not isinstance(fw, dict):
                raise AssertionError(f"Sector {slug} framework must be object")
            for fkey in ("code", "name_en", "name_fr", "url"):
                if not isinstance(fw.get(fkey), str) or not fw[fkey].strip():
                    raise AssertionError(f"Sector {slug} framework missing {fkey}")
            fw_hosts = fw.get("allowed_hosts")
            if not isinstance(fw_hosts, list) or not fw_hosts:
                raise AssertionError(f"Sector {slug} framework missing allowed_hosts")
            _validate_https_url(fw["url"], fw_hosts, f"sectors.{slug}.framework")

        tiers = sec.get("service_tiers")
        if not isinstance(tiers, dict):
            raise AssertionError(f"Sector {slug} missing service_tiers")
        sector_svcs: list[str] = []
        for tier_key in ("critical", "high", "supporting"):
            tlist = tiers.get(tier_key)
            if not isinstance(tlist, list):
                raise AssertionError(f"Sector {slug}.service_tiers.{tier_key} must be list")
            for s_slug in tlist:
                if s_slug not in service_slugs:
                    raise AssertionError(
                        f"Sector {slug} references unknown service slug {s_slug!r}"
                    )
                sector_svcs.append(s_slug)
        if not tiers.get("critical"):
            raise AssertionError(f"Sector {slug} must have >= 1 critical service")
        if len(sector_svcs) != len(set(sector_svcs)):
            raise AssertionError(f"Sector {slug} has duplicate service across service_tiers")
        covered_services.update(sector_svcs)

        provs = sec.get("provinces")
        if (
            not isinstance(provs, list)
            or not provs
            or not all(isinstance(p, str) and p in allowed_provinces for p in provs)
        ):
            raise AssertionError(f"Sector {slug} invalid provinces {provs!r}")

        p_asns = sec.get("priority_asns")
        if (
            not isinstance(p_asns, list)
            or not p_asns
            or not all(isinstance(a, int) and a in network_asns for a in p_asns)
        ):
            raise AssertionError(
                f"Sector {slug}.priority_asns must reference canadian-networks.json ASNs"
            )

        wb = sec.get("wallboard_preset")
        if (
            not isinstance(wb, dict)
            or not isinstance(wb.get("refreshSec"), int)
            or wb["refreshSec"] < 60
        ):
            raise AssertionError(f"Sector {slug}.wallboard_preset.refreshSec must be >= 60 (E9)")

        presets = sec.get("byos_presets", [])
        if not isinstance(presets, list):
            raise AssertionError(f"Sector {slug}.byos_presets must be list")
        for preset in presets:
            total_byos_presets += 1
            pslug = preset.get("slug")
            if not isinstance(pslug, str) or not pslug:
                raise AssertionError(f"Sector {slug} BYOS preset missing slug")
            padapter = preset.get("adapter")
            if padapter not in ALLOWED_ADAPTERS:
                raise AssertionError(f"BYOS preset {pslug} invalid adapter {padapter!r}")
            phosts = preset.get("allowed_hosts")
            if not isinstance(phosts, list) or not phosts:
                raise AssertionError(f"BYOS preset {pslug} missing allowed_hosts")
            pofficial = preset.get("official_status_url")
            if not isinstance(pofficial, str):
                raise AssertionError(f"BYOS preset {pslug} missing official_status_url")
            _validate_https_url(pofficial, phosts, f"byos.{pslug}.official_status_url")
            pconfig = preset.get("probe_config")
            if padapter == "official_link_only":
                if (
                    pconfig is not None
                    or preset.get("probe_endpoint") is not None
                    or preset.get("probe_type") is not None
                ):
                    raise AssertionError(
                        f"BYOS preset {pslug} is official_link_only and must have null probe fields"
                    )
            else:
                if preset.get("probe_type") not in ALLOWED_PROBE_TYPES:
                    raise AssertionError(
                        f"BYOS preset {pslug} invalid probe_type {preset.get('probe_type')!r}"
                    )
                if not isinstance(pconfig, dict):
                    raise AssertionError(f"BYOS preset {pslug} missing probe_config")
                purl = pconfig.get("url")
                if not isinstance(purl, str) or preset.get("probe_endpoint") != purl:
                    raise AssertionError(
                        f"BYOS preset {pslug}.probe_endpoint must match probe_config.url"
                    )
                _validate_probe_url(purl, pofficial, phosts, f"byos.{pslug}.probe_config.url")
                pmethod = pconfig.get("method")
                if pmethod not in ALLOWED_PROBE_METHODS:
                    raise AssertionError(
                        f"BYOS preset {pslug} invalid method {pmethod!r}"
                    )
                if pmethod == "HEAD" and any(
                    pconfig.get(k) is not None
                    for k in (
                        "expect_body_contains",
                        "expect_json_keys",
                        "expect_json_nonempty",
                        "expect_json_equals",
                    )
                ):
                    raise AssertionError(
                        f"BYOS preset {pslug} HEAD probe must not define body/JSON assertions"
                    )
                pstatus = pconfig.get("expect_status")
                if not isinstance(pstatus, list) or not pstatus:
                    raise AssertionError(
                        f"BYOS preset {pslug} expect_status must be non-empty"
                    )
                if any(st in (401, 403) for st in pstatus):
                    if (
                        not pconfig.get("expect_content_type")
                        and not pconfig.get("expect_body_contains")
                        and not pconfig.get("expect_headers")
                    ):
                        raise AssertionError(
                            f"BYOS preset {pslug} accepting 401/403 must set structured content/body/header expectation"
                        )

    if covered_services != service_slugs:
        raise AssertionError(
            f"Orphan services omitted from config/sectors.json tiers: {sorted(service_slugs - covered_services)}"
        )
    if total_byos_presets < 21:
        raise AssertionError(
            f"Expected >= 21 BYOS presets across config/sectors.json, got {total_byos_presets}"
        )

    regions = regions_cfg.get("regions")
    if not isinstance(regions, list) or len(regions) != 13:
        raise AssertionError("config/regions-ca.json must define all 13 provinces and territories")
    seen_region_codes: set[str] = set()
    territories = {"YT", "NT", "NU"}
    for reg_entry in regions:
        rcode = reg_entry.get("code")
        if rcode not in allowed_provinces or rcode in seen_region_codes:
            raise AssertionError(f"Invalid or duplicate region code in regions-ca.json: {rcode!r}")
        seen_region_codes.add(rcode)
        expected_kind = "territory" if rcode in territories else "province"
        if reg_entry.get("kind") != expected_kind:
            raise AssertionError(
                f"Region {rcode} expected kind={expected_kind!r}, got {reg_entry.get('kind')!r}"
            )
        for rname in ("name_en", "name_fr"):
            if not isinstance(reg_entry.get(rname), str) or not reg_entry[rname].strip():
                raise AssertionError(f"Region {rcode} missing {rname}")
        p_asns = reg_entry.get("primary_asns")
        ren_asns = reg_entry.get("ren_asns")
        if not isinstance(p_asns, list) or not p_asns or not (set(p_asns) <= network_asns):
            raise AssertionError(f"Region {rcode}.primary_asns invalid or unknown ASN")
        if not isinstance(ren_asns, list) or not (set(ren_asns) <= network_asns):
            raise AssertionError(f"Region {rcode}.ren_asns contains unknown ASN")
        d_res = reg_entry.get("dns_resolvers")
        if not isinstance(d_res, list) or not d_res or not (set(d_res) <= resolver_keys):
            raise AssertionError(f"Region {rcode}.dns_resolvers invalid")
        r_svcs = reg_entry.get("service_slugs")
        if not isinstance(r_svcs, list) or not r_svcs or not (set(r_svcs) <= service_slugs):
            raise AssertionError(f"Region {rcode}.service_slugs contains unknown service slug")
        for st_key in ("statutes_en", "statutes_fr"):
            st_list = reg_entry.get(st_key)
            if not isinstance(st_list, list) or not st_list:
                raise AssertionError(f"Region {rcode}.{st_key} must be non-empty list")

    for mirror_name in ("sectors.json", "regions-ca.json"):
        src_file = repo_root / "config" / mirror_name
        dst_file = repo_root / "site" / "assets" / "data" / mirror_name
        if not dst_file.is_file():
            raise AssertionError(f"Missing static data mirror site/assets/data/{mirror_name}")
        if src_file.read_bytes() != dst_file.read_bytes():
            raise AssertionError(
                f"Static data mirror site/assets/data/{mirror_name} drifted from config/{mirror_name}"
            )

    builder_script = repo_root / "scripts" / "build_sector_editions.py"
    if builder_script.is_file():
        proc = subprocess.run(
            [
                sys.executable,
                str(builder_script),
                "--check",
                "--repo-root",
                str(repo_root),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AssertionError(f"build_sector_editions.py --check failed: {detail}")

    kb_script = repo_root / "scripts" / "build_knowledgebase.py"
    if kb_script.is_file():
        proc = subprocess.run(
            [
                sys.executable,
                str(kb_script),
                "--check",
                "--repo-root",
                str(repo_root),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AssertionError(f"build_knowledgebase.py --check failed: {detail}")

    atlas_script = repo_root / "scripts" / "build_atlas.py"
    if atlas_script.is_file():
        proc = subprocess.run(
            [
                sys.executable,
                str(atlas_script),
                "--check",
                "--repo-root",
                str(repo_root),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AssertionError(f"build_atlas.py --check failed: {detail}")

    if (repo_root / "config" / "intelligence-sources.json").is_file():
        verify_intelligence_sources_config(repo_root)

    intel_script = repo_root / "scripts" / "build_intelligence.py"
    if intel_script.is_file():
        proc = subprocess.run(
            [
                sys.executable,
                str(intel_script),
                "--check",
                "--repo-root",
                str(repo_root),
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AssertionError(f"build_intelligence.py --check failed: {detail}")

    tle_script = repo_root / "scripts" / "sync_satellites_tle.py"
    if tle_script.is_file():
        proc = subprocess.run(
            [
                sys.executable,
                str(tle_script),
                "--check",
                "--atlas-config",
                str(repo_root / "config" / "atlas.json"),
                "--json-out",
                str(repo_root / "site" / "assets" / "data" / "satellites-tle.json"),
                "--tle-dir",
                str(repo_root / "site" / "assets" / "data" / "tle"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AssertionError(f"sync_satellites_tle.py --check failed: {detail}")


def verify_site(repo_root: Path, services_config: dict | None = None) -> None:
    site_dir = repo_root / "site"
    if not site_dir.is_dir():
        raise AssertionError("Missing site/ directory")
    if (site_dir / "_worker.js").exists() or (site_dir / "functions").exists():
        raise AssertionError("site/ must be pure-static (no _worker.js or functions/)")
    for rel in REQUIRED_SITE_FILES:
        if not (site_dir / rel).is_file():
            raise AssertionError(f"Missing required static file site/{rel}")
    for path in site_dir.rglob("*"):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix not in {".html", ".js"}:
            continue
        rel_posix = path.relative_to(site_dir).as_posix()
        text = path.read_text(encoding="utf-8")
        lower = text.lower()
        if rel_posix == "index.html":
            if not _has_single_allowed_script(text, ALLOWED_INDEX_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only {ALLOWED_INDEX_SCRIPT_TAG} (or ?v=<n>, no inline or extra <script>)"
                )
        elif rel_posix == "breaches/index.html":
            if not _has_single_allowed_script(text, ALLOWED_BREACHES_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred breaches.js (no inline or extra <script>)"
                )
        elif rel_posix == "breaches/report/index.html":
            if not _has_single_allowed_script(text, ALLOWED_BREACH_REPORT_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred breach-report.js (no inline or extra <script>)"
                )
        elif rel_posix == "network/index.html":
            if not _has_single_allowed_script(text, ALLOWED_NETWORK_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred network.js (no inline or extra <script>)"
                )
        elif rel_posix == "atlas/index.html":
            if not _has_single_allowed_script(text, ALLOWED_ATLAS_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred atlas.js (no inline or extra <script>)"
                )
        elif rel_posix in SECTOR_HTML_REL_PATHS:
            if not _has_single_allowed_script(text, ALLOWED_SECTOR_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred sector.js (no inline or extra <script>)"
                )
        elif rel_posix == "builder/index.html":
            if not _has_single_allowed_script(text, ALLOWED_BUILDER_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred builder.js (no inline or extra <script>)"
                )
        elif rel_posix in KNOWLEDGE_HTML_REL_PATHS:
            if not _has_single_allowed_script(text, ALLOWED_KNOWLEDGE_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred knowledge.js (no inline or extra <script>)"
                )
        elif rel_posix == "intelligence/index.html":
            if not _has_single_allowed_script(text, ALLOWED_INTELLIGENCE_SCRIPT_SRC_RE):
                raise AssertionError(
                    f"{path} must contain only external deferred intelligence.js (no inline or extra <script>)"
                )
        elif "<script" in lower:
            raise AssertionError(f"Inline/external <script> not allowed in {path}")
        if suffix == ".html":
            if INLINE_STYLE_TAG_RE.search(text):
                raise AssertionError(f"Inline <style> element not allowed in {path}")
            if INLINE_STYLE_ATTR_RE.search(text):
                raise AssertionError(f"Inline style attribute not allowed in {path}")
            if INLINE_EVENT_ATTR_RE.search(text):
                raise AssertionError(
                    f"Inline event handler attribute not allowed in {path}"
                )
        for sink in UNSAFE_SINKS:
            if sink in text:
                raise AssertionError(f"Unsafe DOM sink {sink!r} found in {path}")
        if EVAL_CALL_RE.search(text):
            raise AssertionError(f"Unsafe eval() call found in {path}")
        if NEW_FUNCTION_RE.search(text):
            raise AssertionError(f"Unsafe new Function call found in {path}")

    # Verify unified eyeeh.css cache-buster version (>= v16), uniform ?v= across EVERY
    # /assets/{css,js}/* file referenced in site/**/*.html, and GovData (CA) / Privacy footer parity.
    eyeeh_css_hrefs: dict[str, list[str]] = {}
    asset_versions_by_path: dict[str, dict[str, list[str]]] = {}
    missing_govdata_pages: list[str] = []
    missing_privacy_pages: list[str] = []
    for html_path in sorted(site_dir.rglob("*.html")):
        rel_html = html_path.relative_to(site_dir).as_posix()
        html_text = html_path.read_text(encoding="utf-8")
        css_matches = EYEEH_CSS_LINK_RE.findall(html_text)
        if not css_matches:
            raise AssertionError(f"Missing eyeeh.css stylesheet link in site/{rel_html}")
        for href in css_matches:
            eyeeh_css_hrefs.setdefault(href, []).append(rel_html)
        for full_ref in SITE_ASSET_REF_RE.findall(html_text):
            base_path = full_ref.split("?", 1)[0]
            asset_versions_by_path.setdefault(base_path, {}).setdefault(
                full_ref, []
            ).append(rel_html)
        if rel_html not in NON_PRIMARY_FOOTER_HTML_REL_PATHS:
            if "https://govdata.eyeeh.ca" not in html_text:
                missing_govdata_pages.append(rel_html)
            if "/privacy/" not in html_text:
                missing_privacy_pages.append(rel_html)
    if len(eyeeh_css_hrefs) != 1:
        summary = {k: len(v) for k, v in sorted(eyeeh_css_hrefs.items())}
        raise AssertionError(
            f"Inconsistent eyeeh.css stylesheet versions across site/**/*.html: {summary}"
        )
    sole_css_href = next(iter(eyeeh_css_hrefs))
    css_ver_match = EYEEH_CSS_VERSION_RE.fullmatch(sole_css_href)
    if not css_ver_match or int(css_ver_match.group(1)) < MIN_EYEEH_CSS_VERSION:
        raise AssertionError(
            f"eyeeh.css href must be versioned >= ?v={MIN_EYEEH_CSS_VERSION}, got {sole_css_href!r}"
        )
    split_assets = {
        base: {ref: len(pages) for ref, pages in sorted(variants.items())}
        for base, variants in sorted(asset_versions_by_path.items())
        if len(variants) > 1
    }
    if split_assets:
        raise AssertionError(
            f"Inconsistent asset cache-buster versions across site/**/*.html: {split_assets}"
        )
    if missing_govdata_pages:
        raise AssertionError(
            f"Primary HTML pages missing https://govdata.eyeeh.ca footer link: {missing_govdata_pages}"
        )
    if missing_privacy_pages:
        raise AssertionError(
            f"Primary HTML pages missing /privacy/ link: {missing_privacy_pages}"
        )

    if services_config is None:
        services_config = json.loads(
            (repo_root / "config" / "services.json").read_text(encoding="utf-8")
        )
    fallback_path = site_dir / "assets" / "data" / "catalog-fallback.json"
    fallback = json.loads(fallback_path.read_text(encoding="utf-8"))
    if fallback.get("schema_version") != 4:
        raise AssertionError(
            f"catalog-fallback.json expected schema_version == 4, got {fallback.get('schema_version')!r}"
        )
    fallback_services = fallback.get("services")
    if not isinstance(fallback_services, list) or len(fallback_services) != 33:
        raise AssertionError("catalog-fallback.json must contain 33 services")
    expected_services = services_config.get("services", [])
    expected_slugs = [svc["slug"] for svc in expected_services]
    actual_slugs = [
        svc.get("slug") for svc in fallback_services if isinstance(svc, dict)
    ]
    if actual_slugs != expected_slugs:
        raise AssertionError(
            "catalog-fallback.json slugs do not match config/services.json (exact order)"
        )
    for idx, svc in enumerate(fallback_services):
        leaked = sorted(CATALOG_INTERNAL_FIELDS & set(svc.keys()))
        if leaked:
            raise AssertionError(
                f"catalog-fallback.json leaks internal field(s) {leaked} for {svc.get('slug')!r}"
            )
        if set(svc.keys()) != CATALOG_PUBLIC_FIELDS:
            raise AssertionError(
                f"catalog-fallback.json key mismatch for {svc.get('slug')!r}: {sorted(svc.keys())}"
            )
        expected_svc = expected_services[idx]
        for pub_key in CATALOG_PUBLIC_FIELDS:
            expected_val = (
                expected_svc.get("advisory_config") is not None
                if pub_key == "has_vendor_advisory_feed"
                else expected_svc.get(pub_key)
            )
            if svc.get(pub_key) != expected_val:
                raise AssertionError(
                    f"catalog-fallback.json value mismatch on {svc.get('slug')!r}.{pub_key}"
                )
        _validate_network_metadata(svc.get("network"), str(svc.get("slug")))

    # Verify site/sitemap.xml covers every active indexable HTML route without utility/error routes.
    expected_sitemap_urls: set[str] = set()
    for html_file in site_dir.rglob("*.html"):
        rel_html = html_file.relative_to(site_dir).as_posix()
        if rel_html in NON_SITEMAP_HTML_REL_PATHS:
            continue
        if rel_html == "index.html":
            expected_sitemap_urls.add("https://eyeeh.ca/")
        elif rel_html.endswith("/index.html"):
            route_prefix = rel_html[: -len("/index.html")]
            expected_sitemap_urls.add(f"https://eyeeh.ca/{route_prefix}/")
        else:
            expected_sitemap_urls.add(f"https://eyeeh.ca/{rel_html}")

    sitemap_path = site_dir / "sitemap.xml"
    try:
        sitemap_root = ET.fromstring(sitemap_path.read_text(encoding="utf-8"))
    except ET.ParseError as exc:
        raise AssertionError(f"Invalid XML in site/sitemap.xml: {exc}") from exc
    sitemap_locs = [
        (elem.text or "").strip()
        for elem in sitemap_root.iter()
        if elem.tag.endswith("loc")
    ]
    if len(sitemap_locs) != len(set(sitemap_locs)):
        raise AssertionError("Duplicate <loc> entries found in site/sitemap.xml")
    actual_sitemap_urls = set(sitemap_locs)
    missing_from_sitemap = sorted(expected_sitemap_urls - actual_sitemap_urls)
    unexpected_in_sitemap = sorted(actual_sitemap_urls - expected_sitemap_urls)
    if missing_from_sitemap or unexpected_in_sitemap:
        raise AssertionError(
            f"site/sitemap.xml route mismatch (missing={missing_from_sitemap}, unexpected={unexpected_in_sitemap})"
        )

    # Verify RFC 9116 site/.well-known/security.txt carries a valid future Expires: timestamp.
    sec_txt_path = site_dir / ".well-known" / "security.txt"
    sec_txt_lines = [
        line.strip()
        for line in sec_txt_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    expires_values = [
        line.split(":", 1)[1].strip()
        for line in sec_txt_lines
        if line.lower().startswith("expires:")
    ]
    if len(expires_values) != 1 or not expires_values[0]:
        raise AssertionError(
            "site/.well-known/security.txt must contain exactly one non-empty Expires: field"
        )
    raw_expires = expires_values[0]
    try:
        expires_dt = datetime.fromisoformat(
            raw_expires[:-1] + "+00:00" if raw_expires.endswith("Z") else raw_expires
        )
    except ValueError as exc:
        raise AssertionError(
            f"Invalid ISO-8601 Expires timestamp in security.txt: {raw_expires!r}"
        ) from exc
    if expires_dt.tzinfo is None:
        raise AssertionError(
            f"security.txt Expires must include an explicit UTC/timezone offset: {raw_expires!r}"
        )
    if expires_dt <= datetime.now(timezone.utc):
        raise AssertionError(
            f"site/.well-known/security.txt Expires timestamp is in the past: {raw_expires!r}"
        )
    if not any(line == "Contact: mailto:security@enhancedheuristics.ca" for line in sec_txt_lines):
        raise AssertionError(
            "site/.well-known/security.txt missing Contact: mailto:security@enhancedheuristics.ca"
        )
    if not any(
        line == "Canonical: https://eyeeh.ca/.well-known/security.txt"
        for line in sec_txt_lines
    ):
        raise AssertionError(
            "site/.well-known/security.txt missing Canonical: https://eyeeh.ca/.well-known/security.txt"
        )

    robots_lines = [
        line.strip()
        for line in (site_dir / "robots.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if "Disallow: /region-unavailable/" not in robots_lines:
        raise AssertionError(
            "site/robots.txt must include Disallow: /region-unavailable/"
        )
    if "Sitemap: https://eyeeh.ca/sitemap.xml" not in robots_lines:
        raise AssertionError(
            "site/robots.txt must include Sitemap: https://eyeeh.ca/sitemap.xml"
        )

    # Verify Android Digital Asset Links (site/.well-known/assetlinks.json) for ca.eyeeh.app.
    assetlinks_path = site_dir / ".well-known" / "assetlinks.json"
    assetlinks = json.loads(assetlinks_path.read_text(encoding="utf-8"))
    if not isinstance(assetlinks, list) or not assetlinks:
        raise AssertionError("site/.well-known/assetlinks.json must be a non-empty JSON array")
    sha256_fp_re = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")
    matched_app = False
    for stmt in assetlinks:
        if not isinstance(stmt, dict):
            continue
        relations = stmt.get("relation", [])
        target = stmt.get("target", {})
        if (
            isinstance(relations, list)
            and "delegate_permission/common.handle_all_urls" in relations
            and isinstance(target, dict)
            and target.get("namespace") == "android_app"
            and target.get("package_name") == "ca.eyeeh.app"
        ):
            fps = target.get("sha256_cert_fingerprints", [])
            if not isinstance(fps, list) or not fps or not all(
                isinstance(fp, str) and sha256_fp_re.match(fp) for fp in fps
            ):
                raise AssertionError(
                    "site/.well-known/assetlinks.json must declare valid colon-delimited uppercase SHA-256 certificate fingerprints"
                )
            matched_app = True
    if not matched_app:
        raise AssertionError(
            "site/.well-known/assetlinks.json missing android_app statement for ca.eyeeh.app"
        )


def verify_wiki_completeness(wiki_root: Path, services_config: dict) -> None:
    """Verify wiki page presence, minimum technical page depth, and full slug coverage."""
    if not wiki_root.is_dir():
        raise AssertionError(f"Wiki directory not found: {wiki_root}")

    missing_files = [
        name for name in REQUIRED_WIKI_FILES if not (wiki_root / name).is_file()
    ]
    if missing_files:
        raise AssertionError(f"Missing required wiki files: {missing_files}")

    for page in DEEP_WIKI_PAGES:
        page_path = wiki_root / page
        line_count = len(page_path.read_text(encoding="utf-8").splitlines())
        if line_count < MIN_DEEP_WIKI_LINES:
            raise AssertionError(
                f"Wiki page {page} has {line_count} lines; expected >= {MIN_DEEP_WIKI_LINES}"
            )

    catalog_path = wiki_root / "Canadian-Service-Catalog.md"
    catalog_text = catalog_path.read_text(encoding="utf-8")
    missing_slugs: list[str] = []
    for svc in services_config.get("services", []):
        slug = svc["slug"]
        pattern = re.compile(rf"(?<![a-z0-9-]){re.escape(slug)}(?![a-z0-9-])")
        if not pattern.search(catalog_text):
            missing_slugs.append(slug)
    if missing_slugs:
        raise AssertionError(
            f"Service slugs missing from Canadian-Service-Catalog.md: {missing_slugs}"
        )


def scan_text_hygiene(
    root: Path,
    skip_wiki_dir: bool = True,
    is_wiki_root: bool = False,
) -> int:
    checked = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if len(rel_parts) == 1 and rel_parts[0] in SKIP_ROOT_FILES:
            continue
        if skip_wiki_dir and ".wiki-work" in rel_parts:
            continue
        if path.suffix.lower() in BINARY_EXTENSIONS:
            continue

        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise AssertionError(f"UTF-8 BOM found in {path}")
        if b"\r" in raw:
            raise AssertionError(f"CRLF or bare CR line endings found in {path}")
        text = raw.decode("utf-8")
        if FORBIDDEN_PHONE_1 in text or FORBIDDEN_PHONE_2 in text:
            raise AssertionError(f"Forbidden phone number found in {path}")
        if FORBIDDEN_TITLE_RE.search(text):
            raise AssertionError(f"Forbidden title match found in {path}")
        if UUID_RE.search(text):
            raise AssertionError(f"Raw UUID found in {path}")
        if HEX32_RE.search(text):
            raise AssertionError(f"Raw 32-hex identifier found in {path}")
        for stale in STALE_TERMS:
            if stale in text:
                raise AssertionError(f"Stale reference {stale!r} found in {path}")
        if FORBIDDEN_PRIVATE_RE.search(text):
            raise AssertionError(f"Forbidden private/internal reference found in {path}")
        if path.suffix.lower() == ".md":
            currency_hits = find_unescaped_currency(text)
            if currency_hits:
                line_no, snippet = currency_hits[0]
                raise AssertionError(
                    f"Unescaped currency found in {path}:{line_no}: {snippet!r}"
                )
        is_wiki_md = path.suffix.lower() == ".md" and (
            is_wiki_root or ".wiki-work" in rel_parts
        )
        if (
            path.name == "AGENTS.md"
            or path.name == "_headers"
            or "src" in rel_parts
            or "site" in rel_parts
            or is_wiki_md
        ):
            if S_MAXAGE_RE.search(text):
                raise AssertionError(f"RFC 9111 s-maxage directive found in {path}")
        checked += 1
    return checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify EyeEh repository invariants.")
    parser.add_argument(
        "--repo-root", type=Path, default=Path(__file__).resolve().parent.parent
    )
    parser.add_argument("--check-wiki", type=Path, default=None)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    config, expr = verify_services_config(repo_root)
    networks_config = verify_canadian_networks_config(repo_root)
    verify_sectors_and_regions_config(repo_root, config, networks_config)
    verify_intelligence_sources_config(repo_root)
    verify_worker_configs(repo_root)
    verify_breach_intake_worker_configs(repo_root)
    verify_d1_migration(repo_root)
    verify_site(repo_root, services_config=config)
    verify_supply_chain_and_git_format(repo_root)
    repo_files = scan_text_hygiene(repo_root, skip_wiki_dir=True)

    wiki_files = 0
    if args.check_wiki is not None:
        wiki_root = args.check_wiki.resolve()
        verify_wiki_completeness(wiki_root, config)
        wiki_files = scan_text_hygiene(
            wiki_root, skip_wiki_dir=False, is_wiki_root=True
        )

    print(
        f"verify_repo OK: 33 services (11/11/11 shards), 10 sectors, 13 regions, "
        f"{len(networks_config['networks'])} CA ASNs, ceh_waf_1={len(expr)} chars, "
        f"{repo_files} repo files, {wiki_files} wiki files checked."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
