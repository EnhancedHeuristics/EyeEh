#!/usr/bin/env python3
"""Zero-dependency ETL pipeline for EyeEh's Centralized Canadian Entity Impact
Database and Canadian Cyber/Privacy Legal & Litigation Monitor.

Sources (all public HTTPS port-443, metadata-only for CanLII):
  - Local seeds: config/services.json, config/canadian-networks.json,
    config/knowledgebase/registries.json
  - OSFI Federally Regulated Financial Institutions CSV (via Open Canada CKAN)
  - Bank of Canada RPAA Payment Service Providers Registry JSON API
  - Opt-in (--enrich-cbca): Corporations Canada active CBCA CSV (via CKAN)
  - EyeEh live feeds: data.eyeeh.ca/v1/breaches.json & /v1/incidents.json
  - 16 zero-key official Canadian court, privacy tribunal, and CanLII RSS feeds
  - Optional CanLII REST API v1 metadata-only adapter (when CANLII_API_KEY is set)

Enforces E1-E12: zero raw UUIDs/32-hex tokens in committed outputs, zero E12
protected title terms, DTD/ENTITY rejection on XML, strict HTTPS port-443 URL
validation, and zero full-text judgment mirroring.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import email.utils
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "config"
SOURCES_PATH = CONFIG_DIR / "intelligence-sources.json"
MIGRATIONS_DIR = REPO_ROOT / "migrations" / "entities"
MIGRATION_PATH = MIGRATIONS_DIR / "0001_init.sql"
SITE_DATA_DIR = REPO_ROOT / "site" / "assets" / "data"
ENTITIES_OUT = SITE_DATA_DIR / "entities-index.json"
LITIGATION_OUT = SITE_DATA_DIR / "litigation-feed.json"

USER_AGENT = "EyeEh-Intelligence/1.0 (+https://eyeeh.ca; security@enhancedheuristics.ca)"
HTTP_TIMEOUT = 12
MAX_FEED_BYTES = 1_572_864
MAX_CSV_BYTES = 4_194_304
MAX_CBCA_BYTES = 134_217_728
MAX_EDGAR_BYTES = 2_097_152
MAX_HTTP_REDIRECTS = 3
MAX_CANLII_RESULTS = 25
MAX_STATIC_ENTITIES = 600
MAX_STATIC_IMPACTS_PER_ENTITY = 12
MAX_STATIC_CASES = 250
MAX_EPSS_RESULTS = 30

VALID_CA_PTS = frozenset(
    {"BC", "AB", "SK", "MB", "ON", "QC", "NB", "NS", "PE", "NL", "YT", "NT", "NU", "CA"}
)
CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
LEGIS_TOPIC_RE = re.compile(
    r"\b(cyber\s*security|cybersecurity|interoperability|health\s+information|critical\s+cyber|telecommunications\s+act|data\s+blocking|privacy|artificial\s+intelligence|online\s+harm\w*|personal\s+information|digital\s+identity|payment\s+service|open\s+banking)\b",
    re.IGNORECASE,
)

# E11 / E12 hygiene guards
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
FORBIDDEN_TITLE_RE = re.compile(
    r"\b(?:" + "eng" + r"ineer\w*|ing[e\u00e9]nieur\w*|ing[e\u00e9]nierie\w*)",
    re.IGNORECASE,
)
HTML_TAG_RE = re.compile(r"<[^>]*>")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
WS_RE = re.compile(r"\s+")
CORP_SUFFIX_RE = re.compile(
    r"\b(inc|incorporated|ltd|limited|corp|corporation|co|company|llc|llp|lp|ulc|ltee|lt[e\u00e9]e|s\.?e\.?n\.?c\.?|canada|canadian|the|les|la|le)\b\.?",
    re.IGNORECASE,
)
NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
CITATION_RE = re.compile(
    r"\b(20\d{2}\s+(?:SCC|CSC|FCA|CAF|FC|CF|ONCA|ONSC|ONCJ|BCCA|BCSC|ABCA|ABKB|ABQB|QCCA|QCCS|SKCA|MBCA|NSCA|NBCA|NLCA|PECA|YKCA|NTCA|NUCA|TCC|CCI|QCCAI|PCC)\s+\d+|PHIPA\s+Decision\s+\d+|PO-\d+|MO-\d+|FOIP\s+Order\s+[A-Z0-9-]+|Order\s+[PF]\d{2}-\d+|20\d{2}\s+CanLII\s+\d+)\b",
    re.IGNORECASE,
)

TOPIC_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "data_breach",
        re.compile(
            r"\b(data\s+breach|privacy\s+breach|security\s+breach|unauthorized\s+access|exfiltrat\w*|credential\w*\s+compromis\w*|personal\s+information\s+exposed|data\s+leak|cyber\s*attack|cybersecurity\s+incident|atteinte\s+à\s+la\s+vie\s+privée|incident\s+de\s+confidentialité|fuite\s+de\s+données)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ransomware_extortion",
        re.compile(
            r"\b(ransomware|rançongiciel|extortion|threat\s+actor|malware|phishing|business\s+email\s+compromise|bec\s+fraud|network\s+intrusion)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "privacy_statute",
        re.compile(
            r"\b(pipeda|phipa|fippa|mfippa|pipa|law\s*25|loi\s*25|bill\s*64|privacy\s+act|privacy\s+commissioner|oipc|ipc\s+ontario|cai\s+québec|renseignements\s+personnels|vie\s+privée|snooping|safeguard\w*|lock[-\s]?box|breach\s+notification)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "class_action",
        re.compile(
            r"\b(class\s+(?:action|proceeding)|recours\s+collectif|action\s+collective|intrusion\s+upon\s+seclusion|certification\s+motion|privacy\s+tort|jones\s+v\.?\s+tsige)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "telecom_network_casl",
        re.compile(
            r"\b(crtc|casl|anti-spam|spam|telecommunications\s+act|telecom\s+outage|9-1-1\s+outage|sim\s*swap\w*|bgp|dnssec)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "financial_payments",
        re.compile(
            r"\b(osfi|rpaa|fintrac|bank\s+act|payment\s+service\s+provider|electronic\s+fund|wire\s+fraud|account\s+takeover|open\s+banking|interac|pci\s+dss)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ai_automated_decision",
        re.compile(
            r"\b(artificial\s+intelligence|intelligence\s+artificielle|automated\s+decision|algorithmic|facial\s+recognition|biometric\w*|ai\s+scribe|generative\s+ai|clearview|aida)\b",
            re.IGNORECASE,
        ),
    ),
)

GENERIC_ENTITY_NAMES = frozenset(
    {
        "canadian centre for cyber security",
        "oipc alberta",
        "oipc british columbia",
        "ipc ontario",
        "office of the privacy commissioner of canada",
        "opc canada (privacy commissioner)",
        "databreaches.net",
        "the record (recorded future news)",
        "the record",
        "global news",
        "global news canada",
        "ctv news",
        "ctv news canada",
        "mobilesyrup",
        "cisa known exploited vulnerabilities",
        "have i been pwned",
        "ransomfeed",
        "ransomware.live",
        "unknown",
        "canada",
        "multiple",
        "various",
    }
)

STOPWORD_ALIASES = frozenset(
    {
        "access",
        "active",
        "action",
        "canada",
        "canadian",
        "central",
        "cloud",
        "digital",
        "first",
        "global",
        "group",
        "health",
        "national",
        "north",
        "ontario",
        "pacific",
        "royal",
        "security",
        "service",
        "services",
        "square",
        "trust",
        "united",
        "western",
    }
)

SECTOR_FROM_TAG = {
    "financial-services": "financial-services",
    "healthcare": "healthcare",
    "retail-hospitality": "retail-hospitality",
    "public-sector": "public-sector",
    "logistics-supply-chain": "logistics-supply-chain",
    "professional-services": "professional-services",
    "telecom-msp": "telecom-msp",
    "education-research": "education-research",
    "energy-utilities": "energy-utilities",
    "saas-digital-commerce": "saas-digital-commerce",
}

ENTITY_TYPE_RANK = {
    "vendor_operator": 3,
    "telecom_isp": 3,
    "approved_operator": 2,
    "regulated_fi": 2,
    "rpaa_psp": 2,
    "dual_listed_issuer": 2,
    "cra_charity": 1,
    "breach_impacted": 1,
    "qc_rena_ineligible": 0,
}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sanitize_hygiene(text: str) -> str:
    text = UUID_RE.sub("[id-omitted]", text)
    text = HEX32_RE.sub("[hash-omitted]", text)
    text = FORBIDDEN_TITLE_RE.sub(lambda m: "specialist" if m.group(0)[0].islower() else "Specialist", text)
    return text


def clean_text(raw: Any, max_len: int = 320) -> str:
    if raw is None:
        return ""
    s = str(raw)
    # Unescape HTML before stripping tags (up to 2 passes for double-encoded payloads)
    for _ in range(2):
        unescaped = html.unescape(s)
        if unescaped == s:
            break
        s = unescaped
    s = HTML_TAG_RE.sub(" ", s)
    s = s.replace("<", " ").replace(">", " ")
    s = CTRL_RE.sub(" ", s)
    s = WS_RE.sub(" ", s).strip()
    s = sanitize_hygiene(s)
    if len(s) > max_len:
        s = s[: max_len - 1].rsplit(" ", 1)[0].rstrip(" ,;:-") + "\u2026"
    return s


SHORT_OR_OCTAL_IPV4_RE = re.compile(
    r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$",
    re.IGNORECASE,
)
DISALLOWED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
MULTI_LABEL_TLDS = frozenset(
    {
        "gc.ca",
        "gov.ca",
        "ab.ca",
        "bc.ca",
        "mb.ca",
        "nb.ca",
        "nf.ca",
        "nl.ca",
        "ns.ca",
        "nt.ca",
        "nu.ca",
        "on.ca",
        "pe.ca",
        "qc.ca",
        "sk.ca",
        "yk.ca",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "gov.au",
        "co.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.mx",
        "com.cn",
        "co.in",
    }
)
OPEN_CANADA_ALLOWED_HOSTS = frozenset(
    {"open.canada.ca", "opencanada.blob.core.windows.net", ".canada.ca", ".gc.ca"}
)
DONNEES_QC_ALLOWED_HOSTS = frozenset(
    {"www.donneesquebec.ca", "donneesquebec.ca", ".donneesquebec.ca", ".gouv.qc.ca"}
)
LEGAL_LINK_ALLOWED_HOSTS = frozenset(
    {
        "canlii.org",
        ".canlii.org",
        "norma.lexum.com",
        ".gc.ca",
        ".canada.ca",
        ".ontariocourts.ca",
        ".ipc.on.ca",
        ".oipc.bc.ca",
        ".oipc.ab.ca",
        ".scc-csc.ca",
        ".parl.ca",
        ".gouv.qc.ca",
    }
)


def redact_url(raw: Any) -> str:
    """Strips URL credentials and query strings before logging or raising errors."""
    text = str(raw or "").strip()
    if not text:
        return "<empty-url>"
    try:
        parsed = urllib.parse.urlparse(text)
    except ValueError:
        return "<invalid-url>"
    host = (parsed.hostname or "").lower()
    netloc = host
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in (80, 443):
        netloc = f"{host}:{port}"
    query = "<redacted>" if parsed.query else ""
    return urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, "", query, ""))


def _host_matches_allowlist(
    hostname: str,
    allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None,
) -> bool:
    if allowed_hosts is None:
        return True
    h = hostname.lower().strip()
    if not h:
        return False
    for raw_pat in allowed_hosts:
        pat = str(raw_pat).lower().strip()
        if not pat:
            continue
        if pat.startswith("."):
            if h.endswith(pat) and len(h) > len(pat):
                return True
        elif h == pat:
            return True
    return False


def _resolve_and_verify_global_ips(hostname: str) -> None:
    """Resolves DNS for hostname and verifies every returned IP is globally routable."""
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for host {hostname!r}") from exc
    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for host {hostname!r}")
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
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


def _atomic_write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(text)
            handle.flush()
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def validate_https_url(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    u = raw.strip()
    if not u or len(u) > 2048 or "\\" in u or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in u):
        return None
    try:
        parsed = urllib.parse.urlparse(u)
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.username or parsed.password:
        return None
    if port not in (None, 443):
        return None
    raw_host = (parsed.hostname or "").lower()
    if not raw_host or raw_host.endswith(".") or "%" in raw_host or "." not in raw_host:
        return None
    if raw_host == "localhost" or any(raw_host.endswith(sfx) for sfx in DISALLOWED_HOST_SUFFIXES):
        return None
    if SHORT_OR_OCTAL_IPV4_RE.fullmatch(raw_host):
        return None
    try:
        ipaddress.ip_address(raw_host)
        return None
    except ValueError:
        pass
    return urllib.parse.urlunparse(("https", raw_host, parsed.path, parsed.params, parsed.query, parsed.fragment))


def normalize_name(name: str) -> str:
    s = name.lower().strip()
    s = s.replace("&", " and ")
    s = CORP_SUFFIX_RE.sub(" ", s)
    s = NON_ALNUM_RE.sub(" ", s)
    return WS_RE.sub(" ", s).strip()


def slugify_id(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    norm = re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")[:28]
    return f"{prefix}_{norm}_{digest}" if norm else f"{prefix}_{digest}"


def normalize_domain(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s:
        return None
    s = re.sub(r"^https?://", "", s)
    s = re.split(r"[/?#:]", s, maxsplit=1)[0]
    s = re.sub(r"^www\.", "", s).strip(".")
    if len(s) < 4 or len(s) > 253 or "." not in s:
        return None
    if not re.match(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", s):
        return None
    return s


def extract_registrable_domain(raw: Any) -> str | None:
    """Extracts the registrable eTLD+1 domain (handling .gc.ca and common multi-label TLDs)."""
    host = normalize_domain(raw)
    if not host:
        return None
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = f"{labels[-2]}.{labels[-1]}"
    if last_two in MULTI_LABEL_TLDS:
        return ".".join(labels[-3:]) if len(labels) >= 3 else host
    return last_two


def parse_date_iso(raw: Any, fallback: str) -> str:
    if not raw:
        return fallback
    s = str(raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return s
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]", s):
        return s[:10]
    try:
        parsed_dt = email.utils.parsedate_to_datetime(s)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
        return parsed_dt.astimezone(dt.timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        return fallback


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforces HTTPS port-443, host allowlist, optional DNS global-IP, and hop caps on redirects."""

    def __init__(
        self,
        max_redirects: int = MAX_HTTP_REDIRECTS,
        allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
        verify_dns: bool = False,
    ) -> None:
        super().__init__()
        self.max_redirects = max(0, int(max_redirects))
        self.allowed_hosts = allowed_hosts
        self.verify_dns = bool(verify_dns)

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> urllib.request.Request:
        hops = int(getattr(req, "_eyeeh_redirect_hops", 0)) + 1
        if hops > self.max_redirects:
            raise ValueError(f"Exceeded max redirects ({self.max_redirects}) for {redact_url(req.full_url)!r}")
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        safe_target = validate_https_url(resolved)
        if not safe_target:
            raise ValueError(f"Rejected unsafe redirect target: {redact_url(resolved)!r}")
        target_host = (urllib.parse.urlparse(safe_target).hostname or "").lower()
        if self.allowed_hosts is not None:
            if not _host_matches_allowlist(target_host, self.allowed_hosts):
                raise ValueError(
                    f"Rejected redirect to host outside allowlist: {target_host!r}"
                )
        else:
            origin_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
            if origin_host and extract_registrable_domain(target_host) != extract_registrable_domain(origin_host):
                raise ValueError(
                    f"Rejected cross-domain redirect from {origin_host!r} to {target_host!r}"
                )
        if self.verify_dns:
            _resolve_and_verify_global_ips(target_host)
        next_req = super().redirect_request(req, fp, code, msg, headers, safe_target)
        if next_req is None:
            raise ValueError(f"Unable to construct redirect request for {redact_url(safe_target)!r}")
        setattr(next_req, "_eyeeh_redirect_hops", hops)
        return next_req


def _build_safe_https_opener(
    max_redirects: int = MAX_HTTP_REDIRECTS,
    allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    verify_dns: bool = False,
) -> urllib.request.OpenerDirector:
    """Builds an HTTPS-only opener (no HTTP, file://, or FTP handlers) with safe redirects."""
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


def http_get_bytes(
    url: str,
    max_bytes: int = MAX_FEED_BYTES,
    timeout: int = HTTP_TIMEOUT,
    max_redirects: int = MAX_HTTP_REDIRECTS,
    allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = None,
    accept: str = "*/*",
    verify_dns: bool = True,
) -> tuple[int, bytes]:
    safe_url = validate_https_url(url)
    if not safe_url:
        raise ValueError(f"Rejected unsafe URL: {redact_url(url)!r}")
    host = (urllib.parse.urlparse(safe_url).hostname or "").lower()
    if allowed_hosts is not None and not _host_matches_allowlist(host, allowed_hosts):
        raise ValueError(f"Rejected URL host outside allowlist: {host!r}")
    if verify_dns:
        _resolve_and_verify_global_ips(host)
    req = urllib.request.Request(safe_url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    opener = _build_safe_https_opener(
        max_redirects=max_redirects,
        allowed_hosts=allowed_hosts,
        verify_dns=verify_dns,
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError(f"Response exceeded {max_bytes} bytes from {redact_url(safe_url)}")
            return int(resp.status), data
    except urllib.error.HTTPError as exc:
        return int(exc.code), b""


def classify_topics(title: str, summary: str) -> list[str]:
    corpus = f"{title} {summary}"
    tags: list[str] = []
    for tag, pattern in TOPIC_RULES:
        if pattern.search(corpus):
            tags.append(tag)
    return tags


def extract_citation(title: str, summary: str) -> str | None:
    m = CITATION_RE.search(f"{title} {summary}")
    return clean_text(m.group(1), 60) if m else None


def make_canlii_search_url(title: str, citation: str | None) -> str:
    q = citation if citation else re.sub(r"\s+", " ", title)[:80]
    return "https://www.canlii.org/en/#search/text=" + urllib.parse.quote(q)


def parse_rss_or_atom_xml(xml_bytes: bytes, source: dict[str, Any], synced_at: str) -> tuple[list[dict[str, Any]], int]:
    """Parses RSS 2.0 or Atom XML safely (rejects DTD/ENTITY declarations)."""
    text = xml_bytes.decode("utf-8-sig", errors="replace")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        raise ValueError(f"Rejected XML with DTD/ENTITY from {source['key']}")
    root = ET.fromstring(text)

    def local(tag: str) -> str:
        return tag.split("}", 1)[-1].lower()

    entries: list[dict[str, Any]] = []
    raw_items: list[ET.Element] = []
    for elem in root.iter():
        if local(elem.tag) in ("item", "entry"):
            raw_items.append(elem)

    total_seen = len(raw_items)
    require_topic = bool(source.get("require_topic_match", True))
    today = synced_at[:10]

    for elem in raw_items[:40]:
        title = ""
        link = ""
        summary = ""
        pub_raw = ""
        guid = ""
        for child in elem:
            ctag = local(child.tag)
            if ctag == "title" and not title:
                title = clean_text(child.text or "", 200)
            elif ctag == "link":
                href = child.attrib.get("href") or (child.text or "").strip()
                if href and not link:
                    link = href
            elif ctag in ("description", "summary", "content") and not summary:
                summary = clean_text("".join(child.itertext()), 360)
            elif ctag in ("pubdate", "published", "updated", "date") and not pub_raw:
                pub_raw = (child.text or "").strip()
            elif ctag in ("guid", "id") and not guid:
                guid = (child.text or "").strip()

        if not title:
            continue
        topics = classify_topics(title, summary)
        if require_topic and not topics:
            continue

        safe_source_url = validate_https_url(source.get("url"))
        source_host = (urllib.parse.urlparse(safe_source_url).hostname or "").lower() if safe_source_url else ""
        link_allowlist: set[str] = set(LEGAL_LINK_ALLOWED_HOSTS)
        if source_host:
            link_allowlist.add(source_host)
            root_dom = extract_registrable_domain(source_host)
            if root_dom:
                link_allowlist.add(root_dom)
                link_allowlist.add(f".{root_dom}")
        for ah in source.get("allowed_hosts") or []:
            if isinstance(ah, str) and ah.strip():
                link_allowlist.add(ah.strip().lower())

        candidate_link = validate_https_url(link)
        if candidate_link:
            cand_host = (urllib.parse.urlparse(candidate_link).hostname or "").lower()
            if not _host_matches_allowlist(cand_host, link_allowlist):
                candidate_link = None
        safe_link = candidate_link or safe_source_url
        if not safe_link:
            continue
        citation = extract_citation(title, summary)
        parsed_host = (urllib.parse.urlparse(safe_link).hostname or "").lower()
        is_canlii_host = parsed_host == "canlii.org" or parsed_host.endswith(".canlii.org")
        canlii_url = safe_link if is_canlii_host else make_canlii_search_url(title, citation)
        pub_date = parse_date_iso(pub_raw, today)
        case_key = f"{source['key']}|{guid or candidate_link or title}"
        entries.append(
            {
                "case_id": slugify_id("case", case_key),
                "source_key": source["key"],
                "court_code": source["court_code"],
                "court_name": source["name"],
                "jurisdiction": source["jurisdiction"],
                "citation": citation,
                "title": title,
                "summary": summary or f"Decision metadata indexed from {source['name']}.",
                "decision_date": pub_date if citation else None,
                "published_at": pub_date,
                "topic_tags": topics if topics else ["privacy_statute"],
                "matched_entity_ids": [],
                "source_url": safe_link,
                "canlii_url": canlii_url,
                "attribution": source["attribution"],
                "updated_at": synced_at,
            }
        )
    return entries, total_seen


def parse_osfi_frfi_csv(csv_text: str, sector_slug: str, jurisdiction: str, verification_url: str, synced_at: str) -> list[dict[str, Any]]:
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    out: list[dict[str, Any]] = []
    for row in rows:
        legal = clean_text(row.get("Company Name") or "", 160)
        trade = clean_text(row.get("Canadian Trade Company Name") or "", 160)
        name = trade or legal
        if not name or len(name) < 2:
            continue
        fi_group = clean_text(row.get("FI Group Name") or "", 80)
        fi_ind = clean_text(row.get("FI Industry Name") or "", 100)
        aliases = [a for a in (legal, trade) if a and a != name]
        norm = normalize_name(name)
        if not norm:
            continue
        eid = slugify_id("ent", f"osfi|{norm}")
        out.append(
            {
                "entity_id": eid,
                "canonical_name": name,
                "legal_name": legal or name,
                "aliases": aliases,
                "entity_type": "regulated_fi",
                "sector_slug": sector_slug,
                "jurisdiction": jurisdiction,
                "jurisdictions": [jurisdiction],
                "primary_domain": None,
                "asns": [],
                "registry_source": "osfi_frfi",
                "registry_id": fi_ind or fi_group or None,
                "standing": "active",
                "verification_url": verification_url,
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )
    return out


def parse_boc_rpaa_json(raw_json: str, sector_slug: str, jurisdiction: str, verification_url: str, synced_at: str) -> list[dict[str, Any]]:
    doc = json.loads(raw_json)
    accounts = doc.get("accounts") if isinstance(doc, dict) else {}
    if not isinstance(accounts, dict):
        return []
    out: list[dict[str, Any]] = []
    for bucket, standing in (
        ("registered", "registered"),
        ("in_review", "in_review"),
        ("revoked", "revoked"),
        ("refused", "refused"),
    ):
        items = accounts.get(bucket) or []
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            trade = clean_text(item.get("main_trade_name") or "", 160)
            en_legal = clean_text(item.get("en_legal_name") or "", 160)
            fr_legal = clean_text(item.get("fr_legal_name") or "", 160)
            name = trade or en_legal or fr_legal
            if not name or len(name) < 2:
                continue
            norm = normalize_name(name)
            if not norm:
                continue
            aliases = sorted({a for a in (trade, en_legal, fr_legal) if a and a != name})
            domain = extract_registrable_domain(item.get("website") or item.get("url"))
            reg_id = clean_text(item.get("cif_id") or item.get("registration_number") or "", 40) or None
            out.append(
                {
                    "entity_id": slugify_id("ent", f"rpaa|{norm}"),
                    "canonical_name": name,
                    "legal_name": en_legal or fr_legal or name,
                    "aliases": aliases,
                    "entity_type": "rpaa_psp",
                    "sector_slug": sector_slug,
                    "jurisdiction": jurisdiction,
                    "jurisdictions": [jurisdiction],
                    "primary_domain": domain,
                    "asns": [],
                    "registry_source": "boc_rpaa",
                    "registry_id": reg_id,
                    "standing": standing,
                    "verification_url": verification_url,
                    "first_seen_at": synced_at,
                    "updated_at": synced_at,
                }
            )
    return out


def parse_donnees_qc_rena_json(
    doc: dict[str, Any],
    sector_slug: str,
    jurisdiction: str,
    verification_url: str,
    synced_at: str,
    max_items: int = 250,
) -> list[dict[str, Any]]:
    """Parses AMP Québec RENA JSON strictly corporate-only (zero natural persons or addresses)."""
    rena = doc.get("rena") if isinstance(doc, dict) else {}
    inscriptions = rena.get("inscription") if isinstance(rena, dict) else []
    if not isinstance(inscriptions, list):
        return []
    out: list[dict[str, Any]] = []
    seen_norms: set[str] = set()
    for item in inscriptions:
        if len(out) >= max_items or not isinstance(item, dict):
            continue
        # Strictly skip natural-person entries; never read personal names or street addresses.
        corp_name = clean_text(item.get("Nom_entreprise") or "", 160)
        if not corp_name or len(corp_name) < 2:
            continue
        norm = normalize_name(corp_name)
        if not norm or norm in seen_norms:
            continue
        seen_norms.add(norm)
        raw_neq = re.sub(r"\D+", "", str(item.get("NEQ") or ""))
        reg_id = f"NEQ:{raw_neq}" if len(raw_neq) >= 8 else None
        out.append(
            {
                "entity_id": slugify_id("ent", f"rena|{raw_neq or norm}"),
                "canonical_name": corp_name,
                "legal_name": corp_name,
                "aliases": [],
                "entity_type": "qc_rena_ineligible",
                "sector_slug": sector_slug,
                "jurisdiction": jurisdiction,
                "jurisdictions": [jurisdiction],
                "primary_domain": None,
                "asns": [],
                "registry_source": "qc_rena",
                "registry_id": reg_id,
                "standing": "ineligible_public_contracts",
                "verification_url": verification_url,
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )
    return out


def parse_cra_charities_records(
    records: list[dict[str, Any]],
    sector_slug: str,
    verification_url: str,
    synced_at: str,
) -> list[dict[str, Any]]:
    """Parses Open Canada CRA Charities datastore records (organizations only)."""
    out: list[dict[str, Any]] = []
    seen_bn: set[str] = set()
    for row in records:
        if not isinstance(row, dict):
            continue
        legal = clean_text(row.get("Legal Name") or row.get("Account Name") or "", 160)
        acct = clean_text(row.get("Account Name") or "", 160)
        name = legal or acct
        if not name or len(name) < 3:
            continue
        raw_bn = re.sub(r"[^A-Z0-9]", "", str(row.get("BN") or "").upper())[:20]
        if raw_bn and raw_bn in seen_bn:
            continue
        if raw_bn:
            seen_bn.add(raw_bn)
        prov = str(row.get("Province") or "").strip().upper()
        pt = prov if prov in VALID_CA_PTS else "CA"
        aliases = [acct] if acct and acct != name else []
        norm = normalize_name(name)
        if not norm:
            continue
        out.append(
            {
                "entity_id": slugify_id("ent", f"cra|{raw_bn or norm}"),
                "canonical_name": name,
                "legal_name": legal or name,
                "aliases": aliases,
                "entity_type": "cra_charity",
                "sector_slug": sector_slug,
                "jurisdiction": pt,
                "jurisdictions": [pt],
                "primary_domain": None,
                "asns": [],
                "registry_source": "cra_charities",
                "registry_id": f"BN:{raw_bn}" if raw_bn else None,
                "standing": "registered",
                "verification_url": verification_url,
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )
    return out


def parse_sec_edgar_submissions(
    doc: dict[str, Any],
    issuer_cfg: dict[str, Any],
    synced_at: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Builds canonical dual-listed Canadian issuer record + Item 1.05 cyber disclosures."""
    raw_cik = re.sub(r"\D+", "", str(issuer_cfg.get("cik") or doc.get("cik") or "")).zfill(10)
    name = clean_text(issuer_cfg.get("name") or doc.get("name") or "", 160)
    legal_name = clean_text(doc.get("name") or name, 160)
    tickers = [
        clean_text(t, 12).upper()
        for t in (doc.get("tickers") or [])
        if isinstance(t, str) and re.match(r"^[A-Za-z0-9.-]{1,12}$", t.strip())
    ][:4]
    pt = str(issuer_cfg.get("jurisdiction") or "CA").upper()
    if pt not in VALID_CA_PTS:
        pt = "CA"
    aliases = [a for a in (legal_name, *tickers) if a and a != name]
    entity = {
        "entity_id": slugify_id("ent", f"sec|{raw_cik}"),
        "canonical_name": name,
        "legal_name": legal_name or name,
        "aliases": sorted(set(aliases)),
        "entity_type": "dual_listed_issuer",
        "sector_slug": str(issuer_cfg.get("sector_slug") or "other"),
        "jurisdiction": pt,
        "jurisdictions": [pt] if pt == "CA" else ["CA", pt],
        "primary_domain": normalize_domain(doc.get("website") or ""),
        "asns": [],
        "registry_source": "sec_edgar_ca",
        "registry_id": f"CIK:{raw_cik}",
        "standing": "listed",
        "verification_url": f"https://www.sec.gov/edgar/browse/?CIK={raw_cik}",
        "sec_cik": raw_cik,
        "tickers": tickers,
        "first_seen_at": synced_at,
        "updated_at": synced_at,
    }

    cases: list[dict[str, Any]] = []
    recent = ((doc.get("filings") or {}).get("recent")) or {}
    forms = recent.get("form") or []
    dates = recent.get("filingDate") or []
    items_list = recent.get("items") or []
    acc_list = recent.get("accessionNumber") or []
    pdoc_list = recent.get("primaryDocument") or []
    cik_int = str(int(raw_cik)) if raw_cik.isdigit() else raw_cik

    for idx_i, form in enumerate(forms[:150]):
        if form not in ("8-K", "8-K/A"):
            continue
        raw_items = items_list[idx_i] if idx_i < len(items_list) else []
        items_str = " ".join(str(x) for x in raw_items) if isinstance(raw_items, list) else str(raw_items or "")
        if "1.05" not in items_str:
            continue
        fdate = parse_date_iso(dates[idx_i] if idx_i < len(dates) else None, synced_at[:10])
        acc = str(acc_list[idx_i] if idx_i < len(acc_list) else "").strip()
        pdoc = str(pdoc_list[idx_i] if idx_i < len(pdoc_list) else "").strip()
        acc_nodash = re.sub(r"\D+", "", acc)
        filing_url = (
            f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{urllib.parse.quote(pdoc)}"
            if acc_nodash and pdoc
            else f"https://www.sec.gov/edgar/browse/?CIK={raw_cik}"
        )
        safe_url = validate_https_url(filing_url) or f"https://www.sec.gov/edgar/browse/?CIK={raw_cik}"
        cases.append(
            {
                "case_id": slugify_id("case", f"sec_edgar|{raw_cik}|{acc or fdate}"),
                "source_key": "sec_edgar_ca",
                "court_code": "sec-edgar",
                "court_name": "U.S. SEC EDGAR (Item 1.05)",
                "jurisdiction": pt,
                "citation": f"Form {form} Item 1.05",
                "title": clean_text(f"{name} — SEC Form {form} Material Cybersecurity Incident Disclosure", 200),
                "summary": clean_text(
                    f"Dual-listed Canadian issuer {name} (CIK {raw_cik}) filed Form {form} referencing Item 1.05 (Material Cybersecurity Incidents) on {fdate}.",
                    320,
                ),
                "decision_date": fdate,
                "published_at": fdate,
                "topic_tags": ["data_breach", "sec_cyber_disclosure"],
                "matched_entity_ids": [],
                "source_url": safe_url,
                "canlii_url": None,
                "attribution": "U.S. SEC EDGAR Public Filings (sec.gov)",
                "updated_at": synced_at,
            }
        )
    return entity, cases


def parse_gleif_match(doc: dict[str, Any], target_norm_name: str) -> tuple[str, str | None] | None:
    """Returns (lei_id, region_pt) only when GLEIF legalName matches target exactly."""
    if not isinstance(doc, dict) or not target_norm_name:
        return None
    for rec in doc.get("data") or []:
        if not isinstance(rec, dict):
            continue
        lei = str(rec.get("id") or "").strip().upper()
        if not re.match(r"^[A-Z0-9]{20}$", lei):
            continue
        ent = ((rec.get("attributes") or {}).get("entity")) or {}
        lname = str(((ent.get("legalName") or {}).get("name")) or "")
        if normalize_name(lname) != target_norm_name:
            continue
        region = str(((ent.get("legalAddress") or {}).get("region")) or "").upper()
        pt = region.split("-", 1)[1] if region.startswith("CA-") else None
        if pt and pt not in VALID_CA_PTS:
            pt = None
        return lei, pt
    return None


def parse_bc_orgbook_match(doc: dict[str, Any], target_norm_name: str) -> str | None:
    """Returns BC OrgBook source_id only on exact normalized name match."""
    if not isinstance(doc, dict) or not target_norm_name:
        return None
    for rec in doc.get("results") or []:
        if not isinstance(rec, dict):
            continue
        sid = clean_text(rec.get("source_id") or "", 40)
        if not sid:
            continue
        for nobj in rec.get("names") or []:
            txt = nobj.get("text") if isinstance(nobj, dict) else ""
            if txt and normalize_name(str(txt)) == target_norm_name:
                return sid
    return None


def parse_arin_rdap(doc: dict[str, Any]) -> str | None:
    if not isinstance(doc, dict):
        return None
    handle = clean_text(doc.get("name") or doc.get("handle") or "", 64)
    return handle or None


def parse_cira_rdap(doc: dict[str, Any]) -> tuple[bool | None, list[str]]:
    if not isinstance(doc, dict):
        return None, []
    sec = doc.get("secureDNS")
    signed = bool(sec.get("delegationSigned")) if isinstance(sec, dict) and "delegationSigned" in sec else None
    statuses = [clean_text(s, 48) for s in (doc.get("status") or []) if isinstance(s, str)][:6]
    return signed, statuses


def parse_legisinfo_bills_json(
    bills: list[dict[str, Any]],
    src_cfg: dict[str, Any],
    synced_at: str,
) -> tuple[list[dict[str, Any]], int]:
    """Filters Parliament of Canada LEGISinfo JSON bills for cyber/privacy/telecom/AI topics."""
    if not isinstance(bills, list):
        return [], 0
    total_seen = len(bills)
    out: list[dict[str, Any]] = []
    today = synced_at[:10]
    for b in bills:
        if not isinstance(b, dict):
            continue
        num_code = clean_text(b.get("NumberCode") or "", 20)
        short_en = clean_text(b.get("ShortTitleEn") or "", 160)
        long_en = clean_text(b.get("LongTitleEn") or "", 280)
        status_en = clean_text(b.get("StatusNameEn") or "", 120)
        corpus = f"{short_en} {long_en}"
        topics = classify_topics(short_en, long_en)
        if not topics and not LEGIS_TOPIC_RE.search(corpus):
            continue
        parl = str(b.get("ParliamentNumber") or "").strip()
        sess = str(b.get("SessionNumber") or "").strip()
        if not num_code:
            continue
        bill_url = (
            f"https://www.parl.ca/legisinfo/en/bill/{urllib.parse.quote(parl)}-{urllib.parse.quote(sess)}/{urllib.parse.quote(num_code.lower())}"
            if parl.isdigit() and sess.isdigit()
            else "https://www.parl.ca/legisinfo/en/bills"
        )
        safe_url = validate_https_url(bill_url) or "https://www.parl.ca/legisinfo/en/bills"
        citation = f"Bill {num_code} ({parl}-{sess})" if parl.isdigit() and sess.isdigit() else f"Bill {num_code}"
        title = short_en or long_en or citation
        summary = clean_text(f"{long_en or title} — Status: {status_en or 'Active'}", 340)
        pub_date = parse_date_iso(b.get("LatestActivityDateTime"), today)
        all_topics = sorted(set(topics + ["legislation"]))
        out.append(
            {
                "case_id": slugify_id("case", f"legisinfo|{parl}|{sess}|{num_code}"),
                "source_key": str(src_cfg.get("key") or "parl_legisinfo"),
                "court_code": str(src_cfg.get("court_code") or "parl-ca"),
                "court_name": str(src_cfg.get("name") or "Parliament of Canada (LEGISinfo Bills)"),
                "jurisdiction": "CA",
                "citation": citation,
                "title": clean_text(f"{num_code}: {title}", 200),
                "summary": summary,
                "decision_date": None,
                "published_at": pub_date,
                "topic_tags": all_topics,
                "matched_entity_ids": [],
                "source_url": safe_url,
                "canlii_url": None,
                "attribution": str(src_cfg.get("attribution") or "Parliament of Canada — LEGISinfo (parl.ca)"),
                "updated_at": synced_at,
            }
        )
    return out, total_seen


def parse_first_epss_json(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Extracts sorted FIRST EPSS 30-day exploitation probability records."""
    rows = doc.get("data") if isinstance(doc, dict) else []
    if not isinstance(rows, list):
        return []
    out: list[dict[str, Any]] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        cve = str(r.get("cve") or "").strip().upper()
        if not CVE_RE.fullmatch(cve):
            continue
        try:
            epss = round(float(r.get("epss", 0.0)), 5)
            pct = round(float(r.get("percentile", 0.0)), 4)
        except (TypeError, ValueError):
            continue
        out.append(
            {
                "cve": cve,
                "epss": epss,
                "percentile": pct,
                "date": parse_date_iso(r.get("date"), ""),
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            }
        )
    out.sort(key=lambda x: (-x["epss"], x["cve"]))
    return out[:MAX_EPSS_RESULTS]


def parse_canlii_api_cases(payload: dict[str, Any], db_id: str, lang: str, synced_at: str) -> list[dict[str, Any]]:
    """Metadata-only parser for api.canlii.org/v1/caseBrowse/{lang}/{db}/."""
    raw_cases = payload.get("cases") or []
    if not isinstance(raw_cases, list):
        return []
    out: list[dict[str, Any]] = []
    today = synced_at[:10]
    for c in raw_cases[:MAX_CANLII_RESULTS]:
        if not isinstance(c, dict):
            continue
        title = clean_text(c.get("title") or "", 200)
        if not title:
            continue
        citation = clean_text(c.get("citation") or "", 80) or None
        cid_obj = c.get("caseId")
        cid = ""
        if isinstance(cid_obj, dict):
            cid = str(cid_obj.get(lang) or cid_obj.get("en") or cid_obj.get("fr") or "").strip()
        elif isinstance(cid_obj, str):
            cid = cid_obj.strip()
        keywords = clean_text(c.get("keywords") or "", 300)
        topics = classify_topics(title, keywords)
        if db_id not in ("onipc", "bcipc", "abipc", "qccai", "pcc") and not topics:
            continue
        canlii_url = validate_https_url(c.get("url") or "")
        if not canlii_url:
            canlii_url = make_canlii_search_url(title, citation)
        pub_date = parse_date_iso(c.get("publishedDate") or c.get("decisionDate"), today)
        pt = "CA"
        for prefix, code in (("on", "ON"), ("bc", "BC"), ("ab", "AB"), ("qc", "QC")):
            if db_id.startswith(prefix):
                pt = code
                break
        case_key = f"canlii_api|{db_id}|{cid or citation or title}"
        out.append(
            {
                "case_id": slugify_id("case", case_key),
                "source_key": f"canlii_api_{db_id}",
                "court_code": db_id,
                "court_name": f"CanLII ({db_id.upper()})",
                "jurisdiction": pt,
                "citation": citation,
                "title": title,
                "summary": keywords or f"Metadata indexed from CanLII REST API v1 ({db_id}).",
                "decision_date": parse_date_iso(c.get("decisionDate"), "") or None,
                "published_at": pub_date,
                "topic_tags": topics if topics else ["privacy_statute"],
                "matched_entity_ids": [],
                "source_url": canlii_url,
                "canlii_url": canlii_url,
                "attribution": "CanLII REST API v1 metadata & link (canlii.org)",
                "updated_at": synced_at,
            }
        )
    return out


class EntityIndex:
    """Deterministic in-memory entity registry with domain & normalized-name deduplication."""

    def __init__(self) -> None:
        self.by_id: dict[str, dict[str, Any]] = {}
        self.by_norm: dict[str, str] = {}
        self.by_domain: dict[str, str] = {}
        self.impacts: dict[str, dict[str, Any]] = {}

    def upsert(self, candidate: dict[str, Any]) -> str:
        norm = normalize_name(candidate["canonical_name"])
        domain = extract_registrable_domain(candidate.get("primary_domain"))
        target_id = None
        if domain and domain in self.by_domain:
            target_id = self.by_domain[domain]
        elif norm and norm in self.by_norm:
            target_id = self.by_norm[norm]
        elif candidate["entity_id"] in self.by_id:
            target_id = candidate["entity_id"]

        if target_id is None:
            eid = candidate["entity_id"]
            rec = {
                "entity_id": eid,
                "canonical_name": clean_text(candidate["canonical_name"], 160),
                "legal_name": clean_text(candidate.get("legal_name") or candidate["canonical_name"], 160),
                "aliases": sorted({clean_text(a, 140) for a in candidate.get("aliases", []) if clean_text(a, 140)}),
                "entity_type": candidate["entity_type"],
                "sector_slug": candidate["sector_slug"],
                "jurisdiction": candidate["jurisdiction"],
                "jurisdictions": sorted(set(candidate.get("jurisdictions") or [candidate["jurisdiction"]])),
                "primary_domain": domain,
                "asns": sorted({int(a) for a in candidate.get("asns", []) if isinstance(a, int) and a > 0}),
                "registry_source": candidate["registry_source"],
                "registry_id": candidate.get("registry_id"),
                "standing": candidate.get("standing", "active"),
                "verification_url": validate_https_url(candidate.get("verification_url")),
                "lei": candidate.get("lei"),
                "bc_orgbook_id": candidate.get("bc_orgbook_id"),
                "sec_cik": candidate.get("sec_cik"),
                "tickers": sorted(set(candidate.get("tickers") or []))[:4],
                "arin_handle": candidate.get("arin_handle"),
                "dnssec_signed": candidate.get("dnssec_signed"),
                "federal_contracts_count": int(candidate.get("federal_contracts_count") or 0),
                "breach_count": 0,
                "advisory_count": 0,
                "litigation_count": 0,
                "impact_score": 0,
                "first_seen_at": candidate["first_seen_at"],
                "updated_at": candidate["updated_at"],
            }
            self.by_id[eid] = rec
            if norm:
                self.by_norm[norm] = eid
            if domain:
                self.by_domain[domain] = eid
            for alias in rec["aliases"]:
                an = normalize_name(alias)
                if an and an not in self.by_norm:
                    self.by_norm[an] = eid
            return eid

        cur = self.by_id[target_id]
        if ENTITY_TYPE_RANK.get(candidate["entity_type"], 0) > ENTITY_TYPE_RANK.get(cur["entity_type"], 0):
            cur["entity_type"] = candidate["entity_type"]
            cur["sector_slug"] = candidate["sector_slug"]
        if not cur["primary_domain"] and domain:
            cur["primary_domain"] = domain
            self.by_domain[domain] = target_id
        if not cur["verification_url"]:
            cur["verification_url"] = validate_https_url(candidate.get("verification_url"))
        if not cur["registry_id"] and candidate.get("registry_id"):
            cur["registry_id"] = candidate["registry_id"]
        for opt_k in ("lei", "bc_orgbook_id", "sec_cik", "arin_handle"):
            if not cur.get(opt_k) and candidate.get(opt_k):
                cur[opt_k] = candidate[opt_k]
        if cur.get("dnssec_signed") is None and candidate.get("dnssec_signed") is not None:
            cur["dnssec_signed"] = bool(candidate["dnssec_signed"])
        if candidate.get("tickers"):
            cur["tickers"] = sorted(set(cur.get("tickers") or []) | set(candidate["tickers"]))[:4]
        if candidate.get("federal_contracts_count"):
            cur["federal_contracts_count"] = int(cur.get("federal_contracts_count") or 0) + int(candidate["federal_contracts_count"])
        cur["jurisdictions"] = sorted(set(cur["jurisdictions"]) | set(candidate.get("jurisdictions") or [candidate["jurisdiction"]]))
        cur["asns"] = sorted(set(cur["asns"]) | {int(a) for a in candidate.get("asns", []) if isinstance(a, int) and a > 0})
        new_aliases = {clean_text(a, 140) for a in candidate.get("aliases", []) if clean_text(a, 140)}
        new_aliases.add(clean_text(candidate["canonical_name"], 140))
        new_aliases.discard(cur["canonical_name"])
        cur["aliases"] = sorted(set(cur["aliases"]) | new_aliases)
        for alias in new_aliases:
            an = normalize_name(alias)
            if an and an not in self.by_norm:
                self.by_norm[an] = target_id
        return target_id

    def match_text(self, text: str, domain: str | None = None) -> list[str]:
        matched: list[str] = []
        norm_dom = extract_registrable_domain(domain)
        if norm_dom and norm_dom in self.by_domain:
            matched.append(self.by_domain[norm_dom])
        low = text.lower()
        norm_corpus = f" {normalize_name(text)} "
        for eid, rec in self.by_id.items():
            if eid in matched:
                continue
            dom = rec.get("primary_domain")
            if dom and len(dom) >= 6 and re.search(rf"(?<![a-z0-9-]){re.escape(dom)}(?![a-z0-9-])", low):
                matched.append(eid)
                continue
            labels = [rec["canonical_name"], rec.get("legal_name") or "", *(rec.get("aliases") or [])]
            seen_norms: set[str] = set()
            for label in labels:
                if not isinstance(label, str) or not label.strip():
                    continue
                nlabel = normalize_name(label)
                if not nlabel or nlabel in seen_norms or len(nlabel) < 6 or nlabel in STOPWORD_ALIASES:
                    continue
                seen_norms.add(nlabel)
                if f" {nlabel} " in norm_corpus or re.search(
                    rf"(?<![a-z0-9]){re.escape(label.lower().strip())}(?![a-z0-9])", low
                ):
                    matched.append(eid)
                    break
        return sorted(matched)[:8]

    def add_impact(self, impact: dict[str, Any]) -> None:
        self.impacts[impact["impact_id"]] = impact

    def recompute_scores(self) -> None:
        for rec in self.by_id.values():
            rec["breach_count"] = 0
            rec["advisory_count"] = 0
            rec["litigation_count"] = 0
        for imp in self.impacts.values():
            rec = self.by_id.get(imp["entity_id"])
            if not rec:
                continue
            if imp["impact_type"] in ("breach", "ransomware_claim", "regulator_notice"):
                rec["breach_count"] += 1
            elif imp["impact_type"] == "service_advisory":
                rec["advisory_count"] += 1
            elif imp["impact_type"] == "litigation":
                rec["litigation_count"] += 1
        for rec in self.by_id.values():
            score = min(
                100,
                rec["breach_count"] * 22 + rec["litigation_count"] * 18 + rec["advisory_count"] * 8,
            )
            rec["impact_score"] = score


def seed_local_entities(idx: EntityIndex, synced_at: str) -> None:
    services_doc = json.loads((CONFIG_DIR / "services.json").read_text(encoding="utf-8"))
    for svc in services_doc.get("services", []):
        tags = svc.get("sector_tags") or []
        sector = SECTOR_FROM_TAG.get(tags[0], "saas-digital-commerce") if tags else "saas-digital-commerce"
        hosts = ((svc.get("network") or {}).get("service_hosts")) or []
        domain = extract_registrable_domain(hosts[0]) if hosts else None
        asns = [a.get("asn") for a in ((svc.get("network") or {}).get("asns") or []) if isinstance(a.get("asn"), int)]
        idx.upsert(
            {
                "entity_id": slugify_id("ent", f"svc|{svc['slug']}"),
                "canonical_name": svc["display_name"],
                "legal_name": svc["display_name"],
                "aliases": [svc["slug"]],
                "entity_type": "vendor_operator",
                "sector_slug": sector,
                "jurisdiction": "CA",
                "jurisdictions": ["CA"],
                "primary_domain": domain,
                "asns": asns,
                "registry_source": "eyeeh_services",
                "registry_id": svc["slug"],
                "standing": "active",
                "verification_url": validate_https_url(svc.get("official_status_url")),
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )

    nets_doc = json.loads((CONFIG_DIR / "canadian-networks.json").read_text(encoding="utf-8"))
    for net in nets_doc.get("networks", []):
        provs = net.get("provinces") or ["CA"]
        pt = provs[0] if len(provs) == 1 else "CA"
        asn = net.get("asn")
        idx.upsert(
            {
                "entity_id": slugify_id("ent", f"asn|{asn}"),
                "canonical_name": net["name"],
                "legal_name": net["name"],
                "aliases": [f"AS{asn}"],
                "entity_type": "telecom_isp",
                "sector_slug": "telecom-msp",
                "jurisdiction": pt,
                "jurisdictions": provs,
                "primary_domain": None,
                "asns": [asn] if isinstance(asn, int) else [],
                "registry_source": "eyeeh_networks",
                "registry_id": f"AS{asn}" if asn else None,
                "standing": "active",
                "verification_url": f"https://stat.ripe.net/app/launchpad/AS{asn}" if asn else None,
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )

    regs_doc = json.loads((CONFIG_DIR / "knowledgebase" / "registries.json").read_text(encoding="utf-8"))
    for op in regs_doc.get("approved_operators", []):
        jlist = op.get("jurisdictions") or ["CA"]
        pt = jlist[0] if len(jlist) == 1 else "CA"
        idx.upsert(
            {
                "entity_id": slugify_id("ent", f"reg|{op['name']}"),
                "canonical_name": op["name"],
                "legal_name": op.get("parent_or_operator") or op["name"],
                "aliases": [op.get("parent_or_operator")] if op.get("parent_or_operator") and op.get("parent_or_operator") != op["name"] else [],
                "entity_type": "approved_operator",
                "sector_slug": op["sector_slug"],
                "jurisdiction": pt,
                "jurisdictions": jlist,
                "primary_domain": None,
                "asns": [],
                "registry_source": "kb_registries",
                "registry_id": clean_text(op.get("approval_program") or "", 80) or None,
                "standing": "approved",
                "verification_url": validate_https_url(op.get("verification_url")),
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )


def discover_ckan_datastore_resource_id(
    search_url: str,
    resource_match: str = "",
    exclude_word: str = "nothing",
    allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = OPEN_CANADA_ALLOWED_HOSTS,
) -> str | None:
    """Dynamically discovers an active Open Canada CKAN datastore resource_id at runtime."""
    status, body = http_get_bytes(search_url, max_bytes=262_144, allowed_hosts=allowed_hosts)
    if status != 200:
        return None
    doc = json.loads(body.decode("utf-8", errors="replace"))
    for pkg in (doc.get("result") or {}).get("results") or []:
        for res in pkg.get("resources") or []:
            if not res.get("datastore_active"):
                continue
            rname = str(res.get("name") or "").lower()
            rurl = str(res.get("url") or "").lower()
            if exclude_word and exclude_word in rname:
                continue
            if resource_match and (resource_match.lower() not in rurl and resource_match.lower() not in rname):
                continue
            rid = str(res.get("id") or "").strip()
            if rid:
                return rid
    return None


def discover_ckan_json_url(
    search_url: str,
    base_origin: str = "https://www.donneesquebec.ca",
    allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = DONNEES_QC_ALLOWED_HOSTS,
) -> str | None:
    status, body = http_get_bytes(search_url, max_bytes=262_144, allowed_hosts=allowed_hosts)
    if status != 200:
        return None
    doc = json.loads(body.decode("utf-8", errors="replace"))
    for pkg in (doc.get("result") or {}).get("results") or []:
        for res in pkg.get("resources") or []:
            if str(res.get("format") or "").upper() != "JSON":
                continue
            rurl = str(res.get("url") or "").strip()
            if rurl.startswith("/"):
                rurl = urllib.parse.urljoin(base_origin, rurl)
            safe = validate_https_url(rurl)
            if safe:
                host = (urllib.parse.urlparse(safe).hostname or "").lower()
                if _host_matches_allowlist(host, allowed_hosts):
                    return safe
    return None


def enrich_open_canada_contracts(idx: EntityIndex, search_url: str, limit: int = 100) -> tuple[int, int]:
    """Links recent Open Canada Proactive Disclosure contracts to existing entities.

    Note: Intentionally omits `q=` on datastore_search because Open Canada returns 409 CONFLICT
    for full-text search on the Contracts table.
    """
    rid = discover_ckan_datastore_resource_id(
        search_url,
        resource_match="contracts",
        exclude_word="nothing",
        allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS,
    )
    if not rid:
        return 0, 0
    ds_url = (
        "https://open.canada.ca/data/api/3/action/datastore_search?"
        + urllib.parse.urlencode({"resource_id": rid, "limit": str(max(1, min(limit, 250)))})
    )
    st, raw = http_get_bytes(
        ds_url,
        max_bytes=MAX_FEED_BYTES,
        timeout=20,
        allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS,
    )
    if st != 200:
        return 0, 0
    doc = json.loads(raw.decode("utf-8", errors="replace"))
    records = ((doc.get("result") or {}).get("records")) or []
    matched = 0
    for row in records:
        if not isinstance(row, dict):
            continue
        vname = clean_text(row.get("vendor_name") or "", 160)
        if not vname:
            continue
        eid = idx.by_norm.get(normalize_name(vname))
        if eid and eid in idx.by_id:
            idx.by_id[eid]["federal_contracts_count"] = int(idx.by_id[eid].get("federal_contracts_count") or 0) + 1
            matched += 1
    return len(records), matched


def discover_ckan_csv_url(
    search_url: str,
    resource_match: str,
    allowed_hosts: frozenset[str] | set[str] | tuple[str, ...] | None = OPEN_CANADA_ALLOWED_HOSTS,
) -> str | None:
    status, body = http_get_bytes(search_url, max_bytes=262_144, allowed_hosts=allowed_hosts)
    if status != 200:
        return None
    doc = json.loads(body.decode("utf-8", errors="replace"))
    for pkg in (doc.get("result") or {}).get("results") or []:
        for res in pkg.get("resources") or []:
            rurl = str(res.get("url") or "").strip()
            if resource_match in rurl:
                if rurl.startswith("/"):
                    rurl = urllib.parse.urljoin("https://open.canada.ca", rurl)
                safe = validate_https_url(rurl)
                if safe:
                    host = (urllib.parse.urlparse(safe).hostname or "").lower()
                    if _host_matches_allowlist(host, allowed_hosts):
                        return safe
    return None


def _ingest_breach_items(
    idx: EntityIndex,
    items: list[dict[str, Any]],
    synced_at: str,
) -> int:
    count = 0
    for item in items:
        if not isinstance(item, dict):
            continue
        ent_name = clean_text(item.get("entity_name") or "", 140)
        dom = extract_registrable_domain(item.get("domain"))
        is_ca = bool(item.get("is_canadian"))
        ver = str(item.get("verification") or "suspected")
        if not ent_name or ent_name.lower() in GENERIC_ENTITY_NAMES:
            continue
        if ver in ("exploited_cve", "cyber_advisory"):
            continue
        matched = idx.match_text(f"{ent_name} {item.get('title', '')}", dom)
        if not matched and is_ca:
            eid = idx.upsert(
                {
                    "entity_id": slugify_id("ent", f"breach|{dom or ent_name}"),
                    "canonical_name": ent_name,
                    "legal_name": ent_name,
                    "aliases": [],
                    "entity_type": "breach_impacted",
                    "sector_slug": "other",
                    "jurisdiction": "CA",
                    "jurisdictions": ["CA"],
                    "primary_domain": dom,
                    "asns": [],
                    "registry_source": str(item.get("source") or "eyeeh_breaches"),
                    "registry_id": None,
                    "standing": "active",
                    "verification_url": validate_https_url(item.get("reference_url")),
                    "first_seen_at": synced_at,
                    "updated_at": synced_at,
                }
            )
            matched = [eid]
        imp_type = (
            "ransomware_claim"
            if ver == "ransomware_claim"
            else "regulator_notice"
            if ver == "regulator_notice"
            else "breach"
        )
        for eid in matched:
            idx.add_impact(
                {
                    "impact_id": slugify_id("imp", f"{eid}|{item.get('breach_id')}"),
                    "entity_id": eid,
                    "impact_type": imp_type,
                    "external_ref_id": clean_text(item.get("breach_id") or "", 80),
                    "source": clean_text(item.get("source") or "", 40),
                    "title": clean_text(item.get("title") or ent_name, 160),
                    "severity": clean_text(item.get("severity") or "medium", 20),
                    "verification": clean_text(ver, 40),
                    "occurred_at": parse_date_iso(item.get("breach_date") or item.get("reported_at"), synced_at[:10]),
                    "reference_url": validate_https_url(item.get("reference_url")),
                    "updated_at": synced_at,
                }
            )
            count += 1
    return count


def _ingest_incident_items(
    idx: EntityIndex,
    incidents: list[dict[str, Any]],
    synced_at: str,
) -> int:
    count = 0
    for inc in incidents:
        if not isinstance(inc, dict):
            continue
        slug = str(inc.get("slug") or "")
        eid = idx.by_norm.get(normalize_name(slug)) or slugify_id("ent", f"svc|{slug}")
        if eid not in idx.by_id:
            continue
        idx.add_impact(
            {
                "impact_id": slugify_id("imp", f"{eid}|{inc.get('incident_id')}"),
                "entity_id": eid,
                "impact_type": "service_advisory",
                "external_ref_id": clean_text(inc.get("incident_id") or "", 80),
                "source": clean_text(inc.get("source") or "service_monitor", 40),
                "title": clean_text(inc.get("title") or slug, 160),
                "severity": clean_text(inc.get("impact") or "degraded", 24),
                "verification": clean_text(inc.get("status") or "resolved", 24),
                "occurred_at": parse_date_iso(inc.get("started_at"), synced_at[:10]),
                "reference_url": validate_https_url(inc.get("vendor_url")),
                "updated_at": synced_at,
            }
        )
        count += 1
    return count


def _parse_cf_d1_query_rows(stdout: str) -> list[dict[str, Any]]:
    arr_idx = stdout.find("[")
    obj_idx = stdout.find("{")
    start_idx = arr_idx if (arr_idx >= 0 and (obj_idx < 0 or arr_idx < obj_idx)) else obj_idx
    if start_idx < 0:
        return []
    parsed = json.loads(stdout[start_idx:])
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        if isinstance(parsed[0].get("results"), list):
            return [r for r in parsed[0]["results"] if isinstance(r, dict)]
        return [r for r in parsed if isinstance(r, dict)]
    if isinstance(parsed, dict):
        res = parsed.get("result")
        if isinstance(res, list) and res and isinstance(res[0], dict) and isinstance(res[0].get("results"), list):
            return [r for r in res[0]["results"] if isinstance(r, dict)]
        if isinstance(parsed.get("results"), list):
            return [r for r in parsed["results"] if isinstance(r, dict)]
    return []


def _fetch_eyeeh_live_from_d1() -> tuple[list[dict[str, Any]], list[dict[str, Any]]] | None:
    """Optional D1 fallback reading breaches & incidents directly from EYEEH_DB when data.eyeeh.ca returns 403."""
    db_id = (os.environ.get("EYEEH_D1_DATABASE_ID") or os.environ.get("D1_DATABASE_ID") or "").strip()
    has_token = bool(os.environ.get("CLOUDFLARE_API_TOKEN", "").strip())
    if not db_id and not has_token:
        return None
    try:
        cf_bin = _resolve_cf_bin()
    except RuntimeError:
        return None
    try:
        if not db_id:
            out = subprocess.check_output([cf_bin, "d1", "list", "-q"], text=True)
            arr_idx = out.find("[")
            obj_idx = out.find("{")
            start_idx = arr_idx if (arr_idx >= 0 and (obj_idx < 0 or arr_idx < obj_idx)) else obj_idx
            if start_idx < 0:
                return None
            parsed = json.loads(out[start_idx:])
            items = parsed if isinstance(parsed, list) else parsed.get("result", [])
            match = next((d for d in items if isinstance(d, dict) and d.get("name") == "eyeeh-db"), None)
            if not match or not match.get("uuid"):
                return None
            db_id = str(match["uuid"])

        breaches_sql = (
            "SELECT breach_id, source, entity_name, domain, title, summary, breach_date, "
            "reported_at_ms, severity, verification, is_canadian, reference_url "
            "FROM breaches ORDER BY reported_at_ms DESC LIMIT 200;"
        )
        incidents_sql = (
            "SELECT incident_id, slug, title, impact, status, source, vendor_url, started_at_ms "
            "FROM incidents ORDER BY updated_at_ms DESC LIMIT 100;"
        )
        p_b = subprocess.run(
            [cf_bin, "d1", "query", db_id, "-q", "--sql", breaches_sql],
            capture_output=True,
            text=True,
            check=False,
        )
        p_i = subprocess.run(
            [cf_bin, "d1", "query", db_id, "-q", "--sql", incidents_sql],
            capture_output=True,
            text=True,
            check=False,
        )
        if p_b.returncode != 0 and p_i.returncode != 0:
            return None
        b_rows = _parse_cf_d1_query_rows(p_b.stdout) if p_b.returncode == 0 else []
        i_rows = _parse_cf_d1_query_rows(p_i.stdout) if p_i.returncode == 0 else []
        for row in b_rows:
            if "reported_at" not in row and isinstance(row.get("reported_at_ms"), (int, float)):
                row["reported_at"] = dt.datetime.fromtimestamp(
                    float(row["reported_at_ms"]) / 1000.0, tz=dt.timezone.utc
                ).strftime("%Y-%m-%d")
        for row in i_rows:
            if "started_at" not in row and isinstance(row.get("started_at_ms"), (int, float)):
                row["started_at"] = dt.datetime.fromtimestamp(
                    float(row["started_at_ms"]) / 1000.0, tz=dt.timezone.utc
                ).strftime("%Y-%m-%d")
        return b_rows, i_rows
    except Exception:
        return None


def _is_transient_upstream_failure(status: int) -> bool:
    return status == 0 or status == 403 or status == 429 or status >= 500


def _restore_prior_breach_impacts(
    idx: EntityIndex,
    prior_entities_doc: dict[str, Any] | None,
    synced_at: str,
) -> int:
    """Preserves prior snapshot breach/advisory impacts when live data.eyeeh.ca is geo-blocked (HTTP 403)."""
    if not isinstance(prior_entities_doc, dict):
        return 0
    restored = 0
    for ent in prior_entities_doc.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        impacts = [
            imp
            for imp in (ent.get("impacts") or [])
            if isinstance(imp, dict)
            and (imp.get("type") or imp.get("impact_type"))
            in ("breach", "ransomware_claim", "regulator_notice", "service_advisory")
        ]
        if not impacts:
            continue
        raw_eid = ent.get("id") or ent.get("entity_id")
        ent_name = clean_text(ent.get("name") or ent.get("canonical_name") or "", 160)
        if isinstance(raw_eid, str) and raw_eid in idx.by_id:
            eid = raw_eid
        else:
            if not ent_name:
                continue
            legal_name = clean_text(ent.get("legal_name") or ent_name, 160) or ent_name
            eid = idx.upsert(
                {
                    "entity_id": str(raw_eid or slugify_id("ent", f"prior|{ent_name}")),
                    "canonical_name": ent_name,
                    "legal_name": legal_name,
                    "aliases": [],
                    "entity_type": str(ent.get("type") or ent.get("entity_type") or "breach_impacted"),
                    "sector_slug": str(ent.get("sector") or ent.get("sector_slug") or "other"),
                    "jurisdiction": str(ent.get("jurisdiction") or "CA"),
                    "jurisdictions": list(ent.get("jurisdictions") or [ent.get("jurisdiction") or "CA"]),
                    "primary_domain": ent.get("domain") or ent.get("primary_domain"),
                    "asns": list(ent.get("asns") or []),
                    "registry_source": str(ent.get("registry_source") or "eyeeh_breaches"),
                    "registry_id": ent.get("registry_id"),
                    "standing": str(ent.get("standing") or "active"),
                    "verification_url": ent.get("verification_url"),
                    "first_seen_at": synced_at,
                    "updated_at": synced_at,
                }
            )
        fallback_title = ent_name or idx.by_id[eid]["canonical_name"]
        for imp in impacts:
            imp_type = str(imp.get("type") or imp.get("impact_type") or "breach")
            imp_id = str(imp.get("id") or imp.get("impact_id") or slugify_id("imp", f"{eid}|{imp.get('title', '')}"))
            idx.add_impact(
                {
                    "impact_id": imp_id,
                    "entity_id": eid,
                    "impact_type": imp_type,
                    "external_ref_id": imp_id,
                    "source": clean_text(imp.get("source") or "eyeeh_breaches", 40),
                    "title": clean_text(imp.get("title") or fallback_title, 160),
                    "severity": clean_text(imp.get("severity") or "medium", 20),
                    "verification": clean_text(imp.get("verification") or "confirmed", 40),
                    "occurred_at": parse_date_iso(imp.get("occurred_at"), synced_at[:10]),
                    "reference_url": validate_https_url(imp.get("url") or imp.get("reference_url")),
                    "updated_at": synced_at,
                }
            )
            restored += 1
    return restored


def _restore_prior_entities_for_source(
    idx: EntityIndex,
    prior_entities_doc: dict[str, Any] | None,
    registry_sources: set[str],
    synced_at: str,
) -> int:
    """Preserves prior snapshot entities for a registry source when its live fetch fails transiently."""
    if not isinstance(prior_entities_doc, dict) or not registry_sources:
        return 0
    restored = 0
    for ent in prior_entities_doc.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        reg_src = str(ent.get("registry_source") or "")
        if reg_src not in registry_sources:
            continue
        name = clean_text(ent.get("name") or ent.get("canonical_name") or "", 160)
        if not name:
            continue
        raw_eid = ent.get("id") or ent.get("entity_id")
        legal_name = clean_text(ent.get("legal_name") or name, 160) or name
        candidate: dict[str, Any] = {
            "entity_id": str(raw_eid or slugify_id("ent", f"prior|{reg_src}|{name}")),
            "canonical_name": name,
            "legal_name": legal_name,
            "aliases": [],
            "entity_type": str(ent.get("type") or ent.get("entity_type") or "other"),
            "sector_slug": str(ent.get("sector") or ent.get("sector_slug") or "other"),
            "jurisdiction": str(ent.get("jurisdiction") or "CA"),
            "jurisdictions": list(ent.get("jurisdictions") or [ent.get("jurisdiction") or "CA"]),
            "primary_domain": ent.get("domain") or ent.get("primary_domain"),
            "asns": [int(a) for a in (ent.get("asns") or []) if isinstance(a, int) and a > 0],
            "registry_source": reg_src,
            "registry_id": ent.get("registry_id"),
            "standing": str(ent.get("standing") or "active"),
            "verification_url": ent.get("verification_url"),
            "lei": ent.get("lei"),
            "bc_orgbook_id": ent.get("bc_orgbook_id"),
            "sec_cik": ent.get("sec_cik"),
            "tickers": list(ent.get("tickers") or []),
            "arin_handle": ent.get("arin_handle"),
            "dnssec_signed": ent.get("dnssec_signed"),
            "federal_contracts_count": int(ent.get("federal_contracts_count") or 0),
            "first_seen_at": synced_at,
            "updated_at": synced_at,
        }
        idx.upsert(candidate)
        restored += 1
    return restored


def _restore_prior_cases_for_source(
    cases_by_id: dict[str, dict[str, Any]],
    prior_litigation_doc: dict[str, Any] | None,
    source_keys: set[str],
    synced_at: str,
) -> int:
    """Preserves prior snapshot legal cases for a source when its live fetch fails transiently."""
    if not isinstance(prior_litigation_doc, dict) or not source_keys:
        return 0
    restored = 0
    for c in prior_litigation_doc.get("cases") or []:
        if not isinstance(c, dict):
            continue
        skey = str(c.get("source_key") or "")
        if skey not in source_keys:
            continue
        case_id = str(c.get("id") or c.get("case_id") or "").strip()
        title = clean_text(c.get("title") or "", 200)
        source_url = validate_https_url(c.get("source_url"))
        if not case_id or not title or not source_url:
            continue
        if case_id in cases_by_id:
            continue
        canlii_url = validate_https_url(c.get("canlii_url"))
        topics = [str(t) for t in (c.get("topic_tags") or []) if isinstance(t, str) and t.strip()]
        cases_by_id[case_id] = {
            "case_id": case_id,
            "source_key": skey,
            "court_code": clean_text(c.get("court_code") or skey, 40),
            "court_name": clean_text(c.get("court_name") or skey, 120),
            "jurisdiction": str(c.get("jurisdiction") or "CA") if str(c.get("jurisdiction") or "CA") in VALID_CA_PTS else "CA",
            "citation": clean_text(c.get("citation") or "", 80) or None,
            "title": title,
            "summary": clean_text(c.get("summary") or "", 360),
            "decision_date": parse_date_iso(c.get("decision_date"), "") or None,
            "published_at": parse_date_iso(c.get("published_at"), synced_at[:10]),
            "topic_tags": topics if topics else ["privacy_statute"],
            "matched_entity_ids": [],
            "source_url": source_url,
            "canlii_url": canlii_url,
            "attribution": clean_text(c.get("attribution") or "", 200),
            "updated_at": synced_at,
        }
        restored += 1
    return restored


def ingest_eyeeh_breaches(
    idx: EntityIndex,
    breaches_url: str,
    incidents_url: str,
    synced_at: str,
    prior_entities_doc: dict[str, Any] | None = None,
) -> tuple[int, int, list[dict[str, Any]]]:
    """Ingests live EyeEh breaches/incidents with D1 EYEEH_DB and prior-snapshot fallback on 403/error."""
    count = 0
    breach_items: list[dict[str, Any]] = []
    breach_status = 0
    incident_status = 0
    b_host = (urllib.parse.urlparse(breaches_url).hostname or "").lower()
    i_host = (urllib.parse.urlparse(incidents_url).hostname or "").lower()
    allowed = frozenset({h for h in (b_host, i_host) if h})

    try:
        st, body = http_get_bytes(breaches_url, max_bytes=MAX_FEED_BYTES, allowed_hosts=allowed)
        breach_status = st
        if st == 200:
            doc = json.loads(body.decode("utf-8", errors="replace"))
            raw_items = doc.get("items") or doc.get("breaches") or []
            if isinstance(raw_items, list):
                breach_items = [x for x in raw_items if isinstance(x, dict)]
            count += _ingest_breach_items(idx, breach_items, synced_at)
    except Exception:
        breach_status = 0

    try:
        st, body = http_get_bytes(incidents_url, max_bytes=MAX_FEED_BYTES, allowed_hosts=allowed)
        incident_status = st
        if st == 200:
            doc = json.loads(body.decode("utf-8", errors="replace"))
            raw_incs = doc.get("incidents") or []
            if isinstance(raw_incs, list):
                count += _ingest_incident_items(idx, raw_incs, synced_at)
    except Exception:
        incident_status = 0

    if breach_status != 200 or incident_status != 200:
        d1_fallback = _fetch_eyeeh_live_from_d1()
        breach_ok = breach_status == 200
        incident_ok = incident_status == 200
        if d1_fallback is not None:
            d1_breaches, d1_incidents = d1_fallback
            if breach_status != 200:
                breach_items = d1_breaches
                count += _ingest_breach_items(idx, d1_breaches, synced_at)
                breach_ok = bool(d1_breaches)
            if incident_status != 200:
                count += _ingest_incident_items(idx, d1_incidents, synced_at)
                incident_ok = bool(d1_incidents)
            if breach_status != 200 and not d1_breaches:
                count += _restore_prior_breach_impacts(idx, prior_entities_doc, synced_at)
            return count, 200 if (breach_ok or incident_ok) else breach_status, breach_items
        if breach_status != 200:
            count += _restore_prior_breach_impacts(idx, prior_entities_doc, synced_at)
        return count, 200 if incident_ok else breach_status, breach_items

    return count, 200, breach_items


def _iter_bounded_utf8_lines(stream: Any, max_bytes: int, chunk_size: int = 65_536) -> Iterator[str]:
    """Streams complete UTF-8 lines from a byte stream with O(1) memory, never yielding a truncated final line."""
    bytes_read = 0
    buf = b""
    first_chunk = True
    while True:
        remaining = max_bytes - bytes_read
        if remaining <= 0:
            # Cap reached; discard any incomplete trailing row so we never slice mid-CSV-row
            break
        chunk = stream.read(min(chunk_size, remaining))
        if not chunk:
            if buf:
                yield buf.decode("utf-8", errors="replace")
            break
        bytes_read += len(chunk)
        if first_chunk:
            first_chunk = False
            if chunk.startswith(b"\xef\xbb\xbf"):
                chunk = chunk[3:]
        buf += chunk
        while True:
            nl = buf.find(b"\n")
            if nl < 0:
                break
            line_bytes = buf[: nl + 1]
            buf = buf[nl + 1 :]
            yield line_bytes.decode("utf-8", errors="replace")


def enrich_from_cbca(idx: EntityIndex, search_url: str, resource_match: str) -> int:
    csv_url = discover_ckan_csv_url(search_url, resource_match, allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS)
    if not csv_url:
        return 0
    csv_host = (urllib.parse.urlparse(csv_url).hostname or "").lower()
    if not _host_matches_allowlist(csv_host, OPEN_CANADA_ALLOWED_HOSTS):
        return 0
    try:
        _resolve_and_verify_global_ips(csv_host)
    except ValueError:
        return 0
    matched = 0
    req = urllib.request.Request(csv_url, headers={"User-Agent": USER_AGENT})
    opener = _build_safe_https_opener(allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS, verify_dns=True)
    try:
        with opener.open(req, timeout=25) as resp:
            reader = csv.DictReader(_iter_bounded_utf8_lines(resp, MAX_CBCA_BYTES))
            for row in reader:
                cname = clean_text(row.get("CorporationName") or row.get("corporation_name") or "", 160)
                if not cname:
                    continue
                norm = normalize_name(cname)
                eid = idx.by_norm.get(norm)
                if not eid:
                    continue
                corp_num = clean_text(row.get("CorporationNumber") or row.get("corporation_number") or "", 32)
                if corp_num and not idx.by_id[eid].get("registry_id"):
                    idx.by_id[eid]["registry_id"] = f"CBCA:{corp_num}"
                    matched += 1
    except Exception:
        return matched
    return matched


NON_UNIQUE_REGISTRY_ID_SOURCES = frozenset({"osfi_frfi", "kb_registries"})


def _iter_entity_identifiers(rec: dict[str, Any]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if rec.get("primary_domain"):
        pairs.append(("domain", str(rec["primary_domain"])))
    for asn in rec.get("asns") or []:
        pairs.append(("asn", str(asn)))
    reg_source = str(rec.get("registry_source") or "")
    if rec.get("registry_id") and reg_source not in NON_UNIQUE_REGISTRY_ID_SOURCES:
        pairs.append((reg_source, str(rec["registry_id"])))
    for id_type, field in (
        ("gleif_lei", "lei"),
        ("bc_orgbook", "bc_orgbook_id"),
        ("sec_cik", "sec_cik"),
        ("arin_handle", "arin_handle"),
    ):
        if rec.get(field):
            pairs.append((id_type, str(rec[field])))
    return pairs


def write_sqlite(db_path: Path, idx: EntityIndex, cases: list[dict[str, Any]], source_states: list[dict[str, Any]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        migration_files = sorted(MIGRATIONS_DIR.glob("*.sql")) if MIGRATIONS_DIR.is_dir() else [MIGRATION_PATH]
        for mig_path in migration_files:
            conn.executescript(mig_path.read_text(encoding="utf-8"))
        for rec in sorted(idx.by_id.values(), key=lambda r: r["entity_id"]):
            conn.execute(
                """INSERT INTO entities (
                    entity_id, canonical_name, legal_name, aliases_json, entity_type,
                    sector_slug, jurisdiction, jurisdictions_json, primary_domain, asns_json,
                    registry_source, registry_id, standing, verification_url,
                    impact_score, breach_count, advisory_count, litigation_count,
                    first_seen_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(entity_id) DO UPDATE SET
                    canonical_name = excluded.canonical_name,
                    legal_name = excluded.legal_name,
                    aliases_json = excluded.aliases_json,
                    entity_type = excluded.entity_type,
                    sector_slug = excluded.sector_slug,
                    jurisdiction = excluded.jurisdiction,
                    jurisdictions_json = excluded.jurisdictions_json,
                    primary_domain = excluded.primary_domain,
                    asns_json = excluded.asns_json,
                    registry_source = excluded.registry_source,
                    registry_id = excluded.registry_id,
                    standing = excluded.standing,
                    verification_url = excluded.verification_url,
                    impact_score = excluded.impact_score,
                    breach_count = excluded.breach_count,
                    advisory_count = excluded.advisory_count,
                    litigation_count = excluded.litigation_count,
                    updated_at = excluded.updated_at""",
                (
                    rec["entity_id"],
                    rec["canonical_name"],
                    rec["legal_name"],
                    json.dumps(rec["aliases"], ensure_ascii=False),
                    rec["entity_type"],
                    rec["sector_slug"],
                    rec["jurisdiction"],
                    json.dumps(rec["jurisdictions"]),
                    rec["primary_domain"],
                    json.dumps(rec["asns"]),
                    rec["registry_source"],
                    rec["registry_id"],
                    rec["standing"],
                    rec["verification_url"],
                    rec["impact_score"],
                    rec["breach_count"],
                    rec["advisory_count"],
                    rec["litigation_count"],
                    rec["first_seen_at"],
                    rec["updated_at"],
                ),
            )
            for id_type, id_value in _iter_entity_identifiers(rec):
                conn.execute(
                    "INSERT OR REPLACE INTO entity_identifiers (entity_id, id_type, id_value) VALUES (?, ?, ?)",
                    (rec["entity_id"], id_type, id_value),
                )
        for imp in sorted(idx.impacts.values(), key=lambda r: r["impact_id"]):
            conn.execute(
                """INSERT OR REPLACE INTO entity_impacts (
                    impact_id, entity_id, impact_type, external_ref_id, source,
                    title, severity, verification, occurred_at, reference_url, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    imp["impact_id"],
                    imp["entity_id"],
                    imp["impact_type"],
                    imp["external_ref_id"],
                    imp["source"],
                    imp["title"],
                    imp["severity"],
                    imp["verification"],
                    imp["occurred_at"],
                    imp["reference_url"],
                    imp["updated_at"],
                ),
            )
        for case in sorted(cases, key=lambda c: c["case_id"]):
            conn.execute(
                """INSERT OR REPLACE INTO legal_cases (
                    case_id, source_key, court_code, court_name, jurisdiction,
                    citation, title, summary, decision_date, published_at,
                    topic_tags_json, matched_entity_ids_json, source_url, canlii_url,
                    attribution, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    case["case_id"],
                    case["source_key"],
                    case["court_code"],
                    case["court_name"],
                    case["jurisdiction"],
                    case["citation"],
                    case["title"],
                    case["summary"],
                    case["decision_date"],
                    case["published_at"],
                    json.dumps(case["topic_tags"]),
                    json.dumps(case["matched_entity_ids"]),
                    case["source_url"],
                    case["canlii_url"],
                    case["attribution"],
                    case["updated_at"],
                ),
            )
        for st in sorted(source_states, key=lambda s: s["source_key"]):
            conn.execute(
                """INSERT OR REPLACE INTO legal_sources_state (
                    source_key, name, kind, last_synced_at, last_status,
                    item_count, matched_count, attribution
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    st["source_key"],
                    st["name"],
                    st["kind"],
                    st["last_synced_at"],
                    st["last_status"],
                    st["item_count"],
                    st["matched_count"],
                    st["attribution"],
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _sql_lit(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (int, float)):
        return str(int(val))
    s = str(val).replace("\x00", "").replace("'", "''")
    return f"'{s}'"


def _resolve_cf_bin() -> str:
    """Resolves Cloudflare CLI binary from local node_modules/.bin first, then PATH."""
    bin_dir = REPO_ROOT / "node_modules" / ".bin"
    candidates = ("cf.exe", "cf.cmd", "cf") if os.name == "nt" else ("cf",)
    for name in candidates:
        local_cf = bin_dir / name
        if local_cf.is_file():
            return str(local_cf)
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    raise RuntimeError("Cloudflare CLI 'cf' not found in node_modules/.bin or PATH.")


def _build_d1_sync_statements(
    idx: EntityIndex,
    cases: list[dict[str, Any]],
    source_states: list[dict[str, Any]],
    max_entities: int = MAX_STATIC_ENTITIES,
) -> list[str]:
    stmts: list[str] = []
    # Prioritize impacted + core catalog entities in D1 sync to stay conservative on D1 Free write limits.
    sorted_entities = sorted(
        idx.by_id.values(),
        key=lambda r: (-r["impact_score"], -ENTITY_TYPE_RANK.get(r["entity_type"], 0), r["canonical_name"].lower()),
    )[:max_entities]
    synced_entity_ids = {rec["entity_id"] for rec in sorted_entities}
    for rec in sorted_entities:
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                rec["entity_id"],
                rec["canonical_name"],
                rec["legal_name"],
                json.dumps(rec["aliases"], ensure_ascii=False),
                rec["entity_type"],
                rec["sector_slug"],
                rec["jurisdiction"],
                json.dumps(rec["jurisdictions"]),
                rec["primary_domain"],
                json.dumps(rec["asns"]),
                rec["registry_source"],
                rec["registry_id"],
                rec["standing"],
                rec["verification_url"],
                rec["impact_score"],
                rec["breach_count"],
                rec["advisory_count"],
                rec["litigation_count"],
                rec["first_seen_at"],
                rec["updated_at"],
            )
        )
        # Use ON CONFLICT DO UPDATE (never INSERT OR REPLACE) so PRAGMA foreign_keys=ON in D1
        # never triggers ON DELETE CASCADE on entity_impacts / entity_identifiers or clobbers first_seen_at.
        stmts.append(
            "INSERT INTO entities (entity_id,canonical_name,legal_name,aliases_json,entity_type,sector_slug,jurisdiction,jurisdictions_json,primary_domain,asns_json,registry_source,registry_id,standing,verification_url,impact_score,breach_count,advisory_count,litigation_count,first_seen_at,updated_at) "
            f"VALUES ({vals}) "
            "ON CONFLICT(entity_id) DO UPDATE SET "
            "canonical_name=excluded.canonical_name,legal_name=excluded.legal_name,aliases_json=excluded.aliases_json,"
            "entity_type=excluded.entity_type,sector_slug=excluded.sector_slug,jurisdiction=excluded.jurisdiction,"
            "jurisdictions_json=excluded.jurisdictions_json,primary_domain=excluded.primary_domain,asns_json=excluded.asns_json,"
            "registry_source=excluded.registry_source,registry_id=excluded.registry_id,standing=excluded.standing,"
            "verification_url=excluded.verification_url,impact_score=excluded.impact_score,breach_count=excluded.breach_count,"
            "advisory_count=excluded.advisory_count,litigation_count=excluded.litigation_count,updated_at=excluded.updated_at;"
        )
        for id_type, id_value in _iter_entity_identifiers(rec):
            id_vals = ", ".join(_sql_lit(v) for v in (rec["entity_id"], id_type, id_value))
            stmts.append(
                f"INSERT OR REPLACE INTO entity_identifiers (entity_id,id_type,id_value) VALUES ({id_vals});"
            )
    for imp in sorted(idx.impacts.values(), key=lambda r: r["impact_id"]):
        if imp["entity_id"] not in synced_entity_ids:
            continue
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                imp["impact_id"],
                imp["entity_id"],
                imp["impact_type"],
                imp["external_ref_id"],
                imp["source"],
                imp["title"],
                imp["severity"],
                imp["verification"],
                imp["occurred_at"],
                imp["reference_url"],
                imp["updated_at"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO entity_impacts (impact_id,entity_id,impact_type,external_ref_id,source,title,severity,verification,occurred_at,reference_url,updated_at) VALUES ({vals});"
        )
    for case in sorted(cases, key=lambda c: c["case_id"]):
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                case["case_id"],
                case["source_key"],
                case["court_code"],
                case["court_name"],
                case["jurisdiction"],
                case["citation"],
                case["title"],
                case["summary"],
                case["decision_date"],
                case["published_at"],
                json.dumps(case["topic_tags"]),
                json.dumps(case["matched_entity_ids"]),
                case["source_url"],
                case["canlii_url"],
                case["attribution"],
                case["updated_at"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO legal_cases (case_id,source_key,court_code,court_name,jurisdiction,citation,title,summary,decision_date,published_at,topic_tags_json,matched_entity_ids_json,source_url,canlii_url,attribution,updated_at) VALUES ({vals});"
        )
    for st in sorted(source_states, key=lambda s: s["source_key"]):
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                st["source_key"],
                st["name"],
                st["kind"],
                st["last_synced_at"],
                st["last_status"],
                st["item_count"],
                st["matched_count"],
                st["attribution"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO legal_sources_state (source_key,name,kind,last_synced_at,last_status,item_count,matched_count,attribution) VALUES ({vals});"
        )
    return stmts


def sync_to_cloudflare_d1(idx: EntityIndex, cases: list[dict[str, Any]], source_states: list[dict[str, Any]]) -> None:
    cf_bin = _resolve_cf_bin()
    db_id = os.environ.get("ENTITIES_D1_DATABASE_ID", "").strip()
    if not db_id:
        out = subprocess.check_output([cf_bin, "d1", "list", "-q"], text=True)
        arr_idx = out.find("[")
        obj_idx = out.find("{")
        start_idx = arr_idx if (arr_idx >= 0 and (obj_idx < 0 or arr_idx < obj_idx)) else obj_idx
        if start_idx < 0:
            raise RuntimeError(f"Unexpected output from cf d1 list (no JSON found): {out[:200]}")
        parsed = json.loads(out[start_idx:])
        items = parsed if isinstance(parsed, list) else parsed.get("result", [])
        match = next((d for d in items if isinstance(d, dict) and d.get("name") == "eyeeh-entities"), None)
        if not match or not match.get("uuid"):
            raise RuntimeError("Cloudflare D1 database 'eyeeh-entities' not found.")
        db_id = str(match["uuid"])

    stmts = _build_d1_sync_statements(idx, cases, source_states)
    max_chunk_stmts = 150
    max_chunk_chars = 24_000  # Stay safely under Windows 32 KiB CreateProcess argv limit.
    batches: list[list[str]] = []
    current: list[str] = []
    current_chars = 0
    for stmt in stmts:
        stmt_len = len(stmt) + 1
        if current and (len(current) >= max_chunk_stmts or current_chars + stmt_len > max_chunk_chars):
            batches.append(current)
            current = []
            current_chars = 0
        current.append(stmt)
        current_chars += stmt_len
    if current:
        batches.append(current)

    for idx_batch, batch_stmts in enumerate(batches, start=1):
        batch_sql = "\n".join(batch_stmts)
        proc = subprocess.run(
            [cf_bin, "d1", "query", db_id, "-q", "--sql", batch_sql],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.replace(db_id, "<D1_DATABASE_ID>")
            raise RuntimeError(f"D1 batch {idx_batch} failed: {err[:400]}")


def build_static_payloads(
    idx: EntityIndex,
    cases: list[dict[str, Any]],
    source_states: list[dict[str, Any]],
    synced_date: str,
    cve_epss: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    impacts_by_entity: dict[str, list[dict[str, Any]]] = {}
    for imp in sorted(idx.impacts.values(), key=lambda r: (r["occurred_at"], r["impact_id"]), reverse=True):
        impacts_by_entity.setdefault(imp["entity_id"], []).append(
            {
                "id": imp["impact_id"],
                "type": imp["impact_type"],
                "source": imp["source"],
                "title": imp["title"],
                "severity": imp["severity"],
                "verification": imp["verification"],
                "occurred_at": imp["occurred_at"],
                "url": imp["reference_url"],
            }
        )

    ranked_entities = sorted(
        idx.by_id.values(),
        key=lambda r: (
            -r["impact_score"],
            -ENTITY_TYPE_RANK.get(r["entity_type"], 0),
            r["canonical_name"].lower(),
        ),
    )

    by_source: dict[str, int] = {}
    by_sector: dict[str, int] = {}
    for rec in idx.by_id.values():
        by_source[rec["registry_source"]] = by_source.get(rec["registry_source"], 0) + 1
        by_sector[rec["sector_slug"]] = by_sector.get(rec["sector_slug"], 0) + 1

    static_entities = []
    for rec in ranked_entities[:MAX_STATIC_ENTITIES]:
        item_out: dict[str, Any] = {
            "id": rec["entity_id"],
            "name": rec["canonical_name"],
            "legal_name": rec["legal_name"],
            "type": rec["entity_type"],
            "sector": rec["sector_slug"],
            "jurisdiction": rec["jurisdiction"],
            "jurisdictions": rec["jurisdictions"],
            "domain": rec["primary_domain"],
            "asns": rec["asns"],
            "registry_source": rec["registry_source"],
            "registry_id": rec["registry_id"],
            "standing": rec["standing"],
            "verification_url": rec["verification_url"],
            "impact_score": rec["impact_score"],
            "breach_count": rec["breach_count"],
            "advisory_count": rec["advisory_count"],
            "litigation_count": rec["litigation_count"],
            "impacts": impacts_by_entity.get(rec["entity_id"], [])[:MAX_STATIC_IMPACTS_PER_ENTITY],
        }
        if rec.get("lei"):
            item_out["lei"] = rec["lei"]
        if rec.get("bc_orgbook_id"):
            item_out["bc_orgbook_id"] = rec["bc_orgbook_id"]
        if rec.get("sec_cik"):
            item_out["sec_cik"] = rec["sec_cik"]
        if rec.get("tickers"):
            item_out["tickers"] = rec["tickers"]
        if rec.get("arin_handle"):
            item_out["arin_handle"] = rec["arin_handle"]
        if rec.get("dnssec_signed") is not None:
            item_out["dnssec_signed"] = bool(rec["dnssec_signed"])
        if rec.get("federal_contracts_count"):
            item_out["federal_contracts_count"] = int(rec["federal_contracts_count"])
        static_entities.append(item_out)

    entities_payload = {
        "schema_version": 1,
        "snapshot_date": synced_date,
        "summary": {
            "total_entities": len(idx.by_id),
            "published_entities": len(static_entities),
            "impacted_entities": sum(1 for r in idx.by_id.values() if r["impact_score"] > 0),
            "total_impacts": len(idx.impacts),
            "by_source": dict(sorted(by_source.items())),
            "by_sector": dict(sorted(by_sector.items())),
        },
        "entities": static_entities,
    }

    sorted_cases = sorted(cases, key=lambda c: (c["published_at"], c["case_id"]), reverse=True)[:MAX_STATIC_CASES]
    by_topic: dict[str, int] = {}
    by_court: dict[str, int] = {}
    for c in sorted_cases:
        by_court[c["court_code"]] = by_court.get(c["court_code"], 0) + 1
        for tag in c["topic_tags"]:
            by_topic[tag] = by_topic.get(tag, 0) + 1

    name_map = {eid: rec["canonical_name"] for eid, rec in idx.by_id.items()}
    litigation_payload = {
        "schema_version": 1,
        "snapshot_date": synced_date,
        "canlii_api_enabled": bool(os.environ.get("CANLII_API_KEY", "").strip()),
        "compliance_note": "Metadata and official source/CanLII links only. EyeEh never scrapes or mirrors full-text court or tribunal judgments.",
        "summary": {
            "total_cases": len(sorted_cases),
            "matched_cases": sum(1 for c in sorted_cases if c["matched_entity_ids"]),
            "sources_active": sum(1 for s in source_states if s["last_status"] == 200),
            "sources_total": len(source_states),
            "by_topic": dict(sorted(by_topic.items())),
            "by_court": dict(sorted(by_court.items())),
        },
        "sources": sorted(source_states, key=lambda s: s["source_key"]),
        "cve_epss": list(cve_epss or []),
        "cases": [
            {
                "id": c["case_id"],
                "source_key": c["source_key"],
                "court_code": c["court_code"],
                "court_name": c["court_name"],
                "jurisdiction": c["jurisdiction"],
                "citation": c["citation"],
                "title": c["title"],
                "summary": c["summary"],
                "decision_date": c["decision_date"],
                "published_at": c["published_at"],
                "topic_tags": c["topic_tags"],
                "matched_entities": [
                    {"id": eid, "name": name_map.get(eid, eid)}
                    for eid in c["matched_entity_ids"]
                ],
                "source_url": c["source_url"],
                "canlii_url": c["canlii_url"],
                "attribution": c["attribution"],
            }
            for c in sorted_cases
        ],
    }
    return entities_payload, litigation_payload


def _load_prior_snapshot(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _normalize_for_diff(doc: dict[str, Any]) -> dict[str, Any]:
    """Returns a deep copy of a snapshot payload with volatile sync dates stripped."""
    cloned = json.loads(json.dumps(doc))
    cloned.pop("snapshot_date", None)
    if isinstance(cloned.get("sources"), list):
        for src in cloned["sources"]:
            if isinstance(src, dict):
                src.pop("last_synced_at", None)
    return cloned


def _is_degraded_snapshot(
    entities_payload: dict[str, Any],
    litigation_payload: dict[str, Any],
    prior_entities: dict[str, Any] | None,
    prior_litigation: dict[str, Any] | None,
    *,
    offline: bool = False,
) -> str | None:
    """Detects degraded upstream runs that would clobber committed static snapshots."""
    if offline:
        return None
    ent_sum = entities_payload.get("summary") or {}
    lit_sum = litigation_payload.get("summary") or {}
    if isinstance(prior_entities, dict):
        p_ent_sum = prior_entities.get("summary") or {}
        prev_total = int(p_ent_sum.get("total_entities") or 0)
        new_total = int(ent_sum.get("total_entities") or 0)
        if prev_total >= 100 and new_total < max(50, int(prev_total * 0.5)):
            return f"degraded entity count ({new_total} < 50% of prior {prev_total})"
        prev_impacts = int(p_ent_sum.get("total_impacts") or 0)
        new_impacts = int(ent_sum.get("total_impacts") or 0)
        if prev_impacts >= 5 and new_impacts == 0:
            return f"degraded impacts count (0 vs prior {prev_impacts})"
    if isinstance(prior_litigation, dict):
        p_lit_sum = prior_litigation.get("summary") or {}
        prev_cases = int(p_lit_sum.get("total_cases") or 0)
        new_cases = int(lit_sum.get("total_cases") or 0)
        if prev_cases >= 10 and new_cases == 0:
            return f"degraded legal cases count (0 vs prior {prev_cases})"
        prev_active = int(p_lit_sum.get("sources_active") or 0)
        new_active = int(lit_sum.get("sources_active") or 0)
        if prev_active >= 5 and new_active == 0:
            return f"all upstream sources inactive (0 vs prior {prev_active})"
    return None


def _host_allowlist_from_url(url: str, extra: tuple[str, ...] = ()) -> frozenset[str]:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    items = {h for h in extra if h}
    if host:
        items.add(host)
        root = extract_registrable_domain(host)
        if root:
            items.add(root)
            items.add(f".{root}")
    return frozenset(items)


def run_sync(
    *,
    offline: bool = False,
    enrich_cbca: bool = False,
    write_static: bool = False,
    sync_d1: bool = False,
    sqlite_out: Path | None = None,
    entities_out: Path | None = None,
    litigation_out: Path | None = None,
    allow_degraded_write: bool = False,
) -> dict[str, Any]:
    cfg = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    synced_at = utc_now_iso()
    synced_date = synced_at[:10]
    ent_path = entities_out or ENTITIES_OUT
    lit_path = litigation_out or LITIGATION_OUT
    prior_entities_doc = _load_prior_snapshot(ent_path)
    prior_litigation_doc = _load_prior_snapshot(lit_path)

    idx = EntityIndex()
    cases_by_id: dict[str, dict[str, Any]] = {}
    source_states: list[dict[str, Any]] = []
    cve_epss: list[dict[str, Any]] = []
    cached_breach_items: list[dict[str, Any]] = []

    seed_local_entities(idx, synced_at)

    if not offline:
        for es in cfg.get("entity_sources", []):
            key = es["key"]
            kind = es["kind"]
            try:
                if kind == "ckan_csv":
                    st = 0
                    csv_url = discover_ckan_csv_url(
                        es["ckan_search_url"],
                        es["resource_match"],
                        allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS,
                    )
                    if csv_url:
                        st, raw = http_get_bytes(
                            csv_url,
                            max_bytes=MAX_CSV_BYTES,
                            timeout=20,
                            allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS,
                        )
                        if st == 200:
                            recs = parse_osfi_frfi_csv(
                                raw.decode("utf-8-sig", errors="replace"),
                                es["sector_slug"],
                                es["jurisdiction"],
                                es["verification_url"],
                                synced_at,
                            )
                            for r in recs:
                                idx.upsert(r)
                            source_states.append(
                                {
                                    "source_key": key,
                                    "name": es["name"],
                                    "kind": "entity_registry",
                                    "last_synced_at": synced_date,
                                    "last_status": st,
                                    "item_count": len(recs),
                                    "matched_count": len(recs),
                                    "attribution": es["license"],
                                }
                            )
                            continue
                    if _is_transient_upstream_failure(st):
                        _restore_prior_entities_for_source(idx, prior_entities_doc, {key}, synced_at)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": st,
                            "item_count": 0,
                            "matched_count": 0,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "json_api":
                    st, raw = http_get_bytes(
                        es["url"],
                        max_bytes=MAX_CSV_BYTES,
                        timeout=20,
                        allowed_hosts=_host_allowlist_from_url(es["url"]),
                    )
                    if st == 200:
                        recs = parse_boc_rpaa_json(
                            raw.decode("utf-8", errors="replace"),
                            es["sector_slug"],
                            es["jurisdiction"],
                            es["verification_url"],
                            synced_at,
                        )
                        for r in recs:
                            idx.upsert(r)
                    else:
                        recs = []
                        if _is_transient_upstream_failure(st):
                            _restore_prior_entities_for_source(idx, prior_entities_doc, {key}, synced_at)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": st,
                            "item_count": len(recs),
                            "matched_count": len(recs),
                            "attribution": es["license"],
                        }
                    )
                elif kind == "eyeeh_json":
                    imp_cnt, eyeeh_st, breach_items = ingest_eyeeh_breaches(
                        idx,
                        es["url"],
                        es["incidents_url"],
                        synced_at,
                        prior_entities_doc=prior_entities_doc,
                    )
                    if breach_items:
                        cached_breach_items = breach_items
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "impact_feed",
                            "last_synced_at": synced_date,
                            "last_status": eyeeh_st,
                            "item_count": imp_cnt,
                            "matched_count": imp_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "donnees_qc_rena":
                    st = 0
                    jurl = discover_ckan_json_url(
                        es["ckan_search_url"],
                        "https://www.donneesquebec.ca",
                        allowed_hosts=DONNEES_QC_ALLOWED_HOSTS,
                    )
                    recs = []
                    if jurl:
                        st, raw = http_get_bytes(
                            jurl,
                            max_bytes=MAX_CSV_BYTES,
                            timeout=20,
                            allowed_hosts=DONNEES_QC_ALLOWED_HOSTS,
                        )
                        if st == 200:
                            recs = parse_donnees_qc_rena_json(
                                json.loads(raw.decode("utf-8", errors="replace")),
                                es["sector_slug"],
                                es["jurisdiction"],
                                es["verification_url"],
                                synced_at,
                                int(es.get("max_items", 250)),
                            )
                            for r in recs:
                                idx.upsert(r)
                    if st != 200 and _is_transient_upstream_failure(st):
                        _restore_prior_entities_for_source(idx, prior_entities_doc, {"qc_rena", key}, synced_at)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": st,
                            "item_count": len(recs),
                            "matched_count": len(recs),
                            "attribution": es["license"],
                        }
                    )
                elif kind == "open_canada_cra_datastore":
                    rid = discover_ckan_datastore_resource_id(
                        es["ckan_search_url"],
                        resource_match=str(es.get("resource_match") or "ident_"),
                        exclude_word="",
                        allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS,
                    )
                    total_recs = 0
                    any_ok = False
                    if rid:
                        for qobj in es.get("queries") or []:
                            q_term = str(qobj.get("q") or "").strip()
                            q_lim = max(1, min(int(qobj.get("limit", 80)), 100))
                            ds_url = (
                                "https://open.canada.ca/data/api/3/action/datastore_search?"
                                + urllib.parse.urlencode({"resource_id": rid, "q": q_term, "limit": str(q_lim)})
                            )
                            st, raw = http_get_bytes(
                                ds_url,
                                max_bytes=MAX_FEED_BYTES,
                                timeout=18,
                                allowed_hosts=OPEN_CANADA_ALLOWED_HOSTS,
                            )
                            if st == 200:
                                any_ok = True
                                ds_doc = json.loads(raw.decode("utf-8", errors="replace"))
                                recs = parse_cra_charities_records(
                                    ((ds_doc.get("result") or {}).get("records")) or [],
                                    str(qobj.get("sector_slug") or "other"),
                                    es["verification_url"],
                                    synced_at,
                                )
                                for r in recs:
                                    idx.upsert(r)
                                total_recs += len(recs)
                            time.sleep(0.15)
                    if not any_ok:
                        _restore_prior_entities_for_source(idx, prior_entities_doc, {key}, synced_at)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": 200 if any_ok else 0,
                            "item_count": total_recs,
                            "matched_count": total_recs,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "open_canada_contracts_datastore":
                    seen_c, matched_c = enrich_open_canada_contracts(
                        idx, es["ckan_search_url"], int(es.get("limit", 100))
                    )
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200 if seen_c > 0 else 0,
                            "item_count": seen_c,
                            "matched_count": matched_c,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "sec_edgar_ca":
                    base = str(es["base_url"]).rstrip("/")
                    edgar_hosts = _host_allowlist_from_url(base)
                    delay = max(0.12, float(es.get("delay_sec", 0.15)))
                    ok_cnt = 0
                    disc_cnt = 0
                    for issuer in es.get("issuers") or []:
                        cik = re.sub(r"\D+", "", str(issuer.get("cik") or "")).zfill(10)
                        if not cik:
                            continue
                        try:
                            st, raw = http_get_bytes(
                                f"{base}/CIK{cik}.json",
                                max_bytes=MAX_EDGAR_BYTES,
                                timeout=15,
                                allowed_hosts=edgar_hosts,
                            )
                            if st == 200:
                                ed_doc = json.loads(raw.decode("utf-8", errors="replace"))
                                ent_rec, ed_cases = parse_sec_edgar_submissions(ed_doc, issuer, synced_at)
                                idx.upsert(ent_rec)
                                for ec in ed_cases:
                                    cases_by_id[ec["case_id"]] = ec
                                ok_cnt += 1
                                disc_cnt += len(ed_cases)
                        except Exception:
                            pass
                        time.sleep(delay)
                    if ok_cnt == 0:
                        _restore_prior_entities_for_source(idx, prior_entities_doc, {key}, synced_at)
                        _restore_prior_cases_for_source(cases_by_id, prior_litigation_doc, {key}, synced_at)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": 200 if ok_cnt > 0 else 0,
                            "item_count": ok_cnt,
                            "matched_count": disc_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "gleif_lei_enrich":
                    base = str(es["base_url"]).rstrip("/")
                    gleif_hosts = _host_allowlist_from_url(base)
                    max_l = int(es.get("max_lookups", 25))
                    delay = max(0.15, float(es.get("delay_sec", 0.2)))
                    targets = sorted(
                        (
                            r for r in idx.by_id.values()
                            if not r.get("lei")
                            and r["entity_type"] in ("dual_listed_issuer", "regulated_fi", "telecom_isp", "vendor_operator")
                        ),
                        key=lambda r: (-ENTITY_TYPE_RANK.get(r["entity_type"], 0), r["canonical_name"].lower()),
                    )[:max_l]
                    matched_cnt = 0
                    any_ok = False
                    for rec in targets:
                        q_str = urllib.parse.urlencode(
                            {
                                "filter[entity.legalAddress.country]": "CA",
                                "filter[entity.legalName]": rec["legal_name"],
                                "page[size]": "3",
                            }
                        )
                        try:
                            st, raw = http_get_bytes(
                                f"{base}?{q_str}",
                                max_bytes=262_144,
                                timeout=12,
                                allowed_hosts=gleif_hosts,
                            )
                            if st == 200:
                                any_ok = True
                                m = parse_gleif_match(
                                    json.loads(raw.decode("utf-8", errors="replace")),
                                    normalize_name(rec["legal_name"]),
                                )
                                if m:
                                    rec["lei"] = m[0]
                                    if m[1] and m[1] not in rec["jurisdictions"]:
                                        rec["jurisdictions"] = sorted(set(rec["jurisdictions"]) | {m[1]})
                                    matched_cnt += 1
                        except Exception:
                            pass
                        time.sleep(delay)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200 if any_ok else 0,
                            "item_count": len(targets),
                            "matched_count": matched_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "bc_orgbook_enrich":
                    base = str(es["base_url"]).rstrip("/")
                    orgbook_hosts = _host_allowlist_from_url(base)
                    max_l = int(es.get("max_lookups", 15))
                    delay = max(0.15, float(es.get("delay_sec", 0.2)))
                    targets = sorted(
                        (
                            r for r in idx.by_id.values()
                            if not r.get("bc_orgbook_id")
                            and (
                                "BC" in r.get("jurisdictions", [])
                                or r["entity_type"] in ("dual_listed_issuer", "telecom_isp")
                            )
                        ),
                        key=lambda r: (-ENTITY_TYPE_RANK.get(r["entity_type"], 0), r["canonical_name"].lower()),
                    )[:max_l]
                    matched_cnt = 0
                    any_ok = False
                    for rec in targets:
                        q_str = urllib.parse.urlencode(
                            {"q": rec["canonical_name"], "inactive": "false", "revoked": "false", "page_size": "5"}
                        )
                        try:
                            st, raw = http_get_bytes(
                                f"{base}?{q_str}",
                                max_bytes=262_144,
                                timeout=12,
                                allowed_hosts=orgbook_hosts,
                            )
                            if st == 200:
                                any_ok = True
                                sid = parse_bc_orgbook_match(
                                    json.loads(raw.decode("utf-8", errors="replace")),
                                    normalize_name(rec["canonical_name"]),
                                )
                                if not sid and rec.get("legal_name") and rec["legal_name"] != rec["canonical_name"]:
                                    sid = parse_bc_orgbook_match(
                                        json.loads(raw.decode("utf-8", errors="replace")),
                                        normalize_name(rec["legal_name"]),
                                    )
                                if sid:
                                    rec["bc_orgbook_id"] = sid
                                    matched_cnt += 1
                        except Exception:
                            pass
                        time.sleep(delay)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200 if any_ok else 0,
                            "item_count": len(targets),
                            "matched_count": matched_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "arin_rdap_enrich":
                    base = str(es["base_url"]).rstrip("/")
                    arin_hosts = _host_allowlist_from_url(base)
                    max_l = int(es.get("max_lookups", 12))
                    delay = max(0.12, float(es.get("delay_sec", 0.15)))
                    targets = [
                        r for r in idx.by_id.values()
                        if r.get("entity_type") == "telecom_isp" and r.get("asns") and not r.get("arin_handle")
                    ][:max_l]
                    matched_cnt = 0
                    any_ok = False
                    for rec in targets:
                        asn = rec["asns"][0]
                        try:
                            st, raw = http_get_bytes(
                                f"{base}/{asn}",
                                max_bytes=262_144,
                                timeout=12,
                                allowed_hosts=arin_hosts,
                                accept="application/rdap+json",
                            )
                            if st == 200:
                                any_ok = True
                                handle = parse_arin_rdap(json.loads(raw.decode("utf-8", errors="replace")))
                                if handle:
                                    rec["arin_handle"] = handle
                                    matched_cnt += 1
                        except Exception:
                            pass
                        time.sleep(delay)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200 if any_ok else 0,
                            "item_count": len(targets),
                            "matched_count": matched_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "cira_rdap_enrich":
                    base = str(es["base_url"]).rstrip("/")
                    cira_hosts = _host_allowlist_from_url(base)
                    max_l = int(es.get("max_lookups", 15))
                    delay = max(0.12, float(es.get("delay_sec", 0.15)))
                    targets = [
                        r for r in idx.by_id.values()
                        if r.get("primary_domain") and str(r["primary_domain"]).endswith(".ca") and r.get("dnssec_signed") is None
                    ][:max_l]
                    matched_cnt = 0
                    any_ok = False
                    for rec in targets:
                        dom = str(rec["primary_domain"])
                        try:
                            st, raw = http_get_bytes(
                                f"{base}/{urllib.parse.quote(dom)}",
                                max_bytes=262_144,
                                timeout=12,
                                allowed_hosts=cira_hosts,
                                accept="application/rdap+json",
                            )
                            if st == 200:
                                any_ok = True
                                signed, _statuses = parse_cira_rdap(json.loads(raw.decode("utf-8", errors="replace")))
                                if signed is not None:
                                    rec["dnssec_signed"] = signed
                                    matched_cnt += 1
                        except Exception:
                            pass
                        time.sleep(delay)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200 if any_ok else 0,
                            "item_count": len(targets),
                            "matched_count": matched_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "first_epss":
                    cves: set[str] = set()
                    epss_breach_items = list(cached_breach_items)
                    if not epss_breach_items:
                        st_b, raw_b = http_get_bytes(
                            es["breaches_url"],
                            max_bytes=MAX_FEED_BYTES,
                            timeout=15,
                            allowed_hosts=_host_allowlist_from_url(es["breaches_url"]),
                        )
                        if st_b == 200:
                            bdoc = json.loads(raw_b.decode("utf-8", errors="replace"))
                            epss_breach_items = [
                                x for x in (bdoc.get("items") or bdoc.get("breaches") or []) if isinstance(x, dict)
                            ]
                    for item in epss_breach_items:
                        blob = f"{item.get('title', '')} {item.get('summary', '')} {item.get('breach_id', '')}"
                        for m in CVE_RE.findall(blob):
                            cves.add(m.upper())
                    for imp in idx.impacts.values():
                        blob = f"{imp.get('title', '')} {imp.get('external_ref_id', '')}"
                        for m in CVE_RE.findall(blob):
                            cves.add(m.upper())
                    sorted_cves = sorted(cves)[:50]
                    epss_status = 0
                    if sorted_cves:
                        ep_url = f"{es['url']}?" + urllib.parse.urlencode({"cve": ",".join(sorted_cves)})
                        st_e, raw_e = http_get_bytes(
                            ep_url,
                            max_bytes=524_288,
                            timeout=15,
                            allowed_hosts=_host_allowlist_from_url(es["url"]),
                        )
                        epss_status = st_e
                        if st_e == 200:
                            cve_epss = parse_first_epss_json(json.loads(raw_e.decode("utf-8", errors="replace")))
                    if not cve_epss and isinstance(prior_litigation_doc, dict):
                        prior_epss = prior_litigation_doc.get("cve_epss")
                        if isinstance(prior_epss, list) and prior_epss:
                            cve_epss = list(prior_epss)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "threat_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": epss_status,
                            "item_count": len(sorted_cves),
                            "matched_count": len(cve_epss),
                            "attribution": es["license"],
                        }
                    )
                elif kind == "ckan_csv_enrich" and enrich_cbca:
                    matched_cnt = enrich_from_cbca(idx, es["ckan_search_url"], es["resource_match"])
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200,
                            "item_count": matched_cnt,
                            "matched_count": matched_cnt,
                            "attribution": es["license"],
                        }
                    )
            except Exception:
                if kind == "donnees_qc_rena":
                    _restore_prior_entities_for_source(idx, prior_entities_doc, {"qc_rena", key}, synced_at)
                elif kind in ("ckan_csv", "json_api", "open_canada_cra_datastore", "sec_edgar_ca"):
                    _restore_prior_entities_for_source(idx, prior_entities_doc, {key}, synced_at)
                    if kind == "sec_edgar_ca":
                        _restore_prior_cases_for_source(cases_by_id, prior_litigation_doc, {key}, synced_at)
                elif kind == "eyeeh_json":
                    _restore_prior_breach_impacts(idx, prior_entities_doc, synced_at)
                elif kind == "first_epss" and not cve_epss and isinstance(prior_litigation_doc, dict):
                    prior_epss = prior_litigation_doc.get("cve_epss")
                    if isinstance(prior_epss, list) and prior_epss:
                        cve_epss = list(prior_epss)
                err_state_kind = (
                    "threat_enrichment"
                    if kind == "first_epss"
                    else "impact_feed"
                    if kind == "eyeeh_json"
                    else "entity_enrichment"
                    if kind in ("open_canada_contracts_datastore", "gleif_lei_enrich", "bc_orgbook_enrich", "arin_rdap_enrich", "cira_rdap_enrich", "ckan_csv_enrich")
                    else "entity_registry"
                )
                source_states.append(
                    {
                        "source_key": key,
                        "name": es["name"],
                        "kind": err_state_kind,
                        "last_synced_at": synced_date,
                        "last_status": 0,
                        "item_count": 0,
                        "matched_count": 0,
                        "attribution": es.get("license", ""),
                    }
                )

        for ls in cfg.get("legal_sources", []):
            ls_kind = str(ls.get("kind") or "rss")
            state_kind = "legislation_api" if ls_kind == "legisinfo_json" else "legal_rss"
            try:
                st, raw = http_get_bytes(
                    ls["url"],
                    max_bytes=MAX_FEED_BYTES,
                    timeout=15,
                    allowed_hosts=_host_allowlist_from_url(ls["url"]),
                )
                if st == 200:
                    if ls_kind == "legisinfo_json":
                        parsed_cases, seen_total = parse_legisinfo_bills_json(
                            json.loads(raw.decode("utf-8", errors="replace")), ls, synced_at
                        )
                    else:
                        parsed_cases, seen_total = parse_rss_or_atom_xml(raw, ls, synced_at)
                    for c in parsed_cases:
                        cases_by_id[c["case_id"]] = c
                    source_states.append(
                        {
                            "source_key": ls["key"],
                            "name": ls["name"],
                            "kind": state_kind,
                            "last_synced_at": synced_date,
                            "last_status": 200,
                            "item_count": seen_total,
                            "matched_count": len(parsed_cases),
                            "attribution": ls["attribution"],
                        }
                    )
                else:
                    if _is_transient_upstream_failure(st):
                        _restore_prior_cases_for_source(
                            cases_by_id, prior_litigation_doc, {ls["key"]}, synced_at
                        )
                    source_states.append(
                        {
                            "source_key": ls["key"],
                            "name": ls["name"],
                            "kind": state_kind,
                            "last_synced_at": synced_date,
                            "last_status": st,
                            "item_count": 0,
                            "matched_count": 0,
                            "attribution": ls["attribution"],
                        }
                    )
            except Exception:
                _restore_prior_cases_for_source(
                    cases_by_id, prior_litigation_doc, {ls["key"]}, synced_at
                )
                source_states.append(
                    {
                        "source_key": ls["key"],
                        "name": ls["name"],
                        "kind": state_kind,
                        "last_synced_at": synced_date,
                        "last_status": 0,
                        "item_count": 0,
                        "matched_count": 0,
                        "attribution": ls["attribution"],
                    }
                )

        canlii_key = os.environ.get("CANLII_API_KEY", "").strip()
        api_cfg = cfg.get("canlii_api") or {}
        if canlii_key and api_cfg.get("base_url"):
            base = api_cfg["base_url"].rstrip("/")
            canlii_hosts = frozenset({(urllib.parse.urlparse(base).hostname or "").lower()})
            lookback = int(api_cfg.get("lookback_days", 30))
            after_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=lookback)).strftime("%Y-%m-%d")
            fr_dbs = set(api_cfg.get("french_databases") or [])
            delay = max(0.5, float(api_cfg.get("min_delay_sec", 0.6)))
            api_total = 0
            api_ok = False
            for db_id in api_cfg.get("databases") or []:
                lang = "fr" if db_id in fr_dbs else "en"
                url = (
                    f"{base}/caseBrowse/{lang}/{db_id}/?"
                    + urllib.parse.urlencode(
                        {
                            "offset": "0",
                            "resultCount": str(int(api_cfg.get("max_results_per_db", 25))),
                            "publishedAfter": after_date,
                            "api_key": canlii_key,
                        }
                    )
                )
                try:
                    st, raw = http_get_bytes(
                        url,
                        max_bytes=262_144,
                        timeout=12,
                        max_redirects=0,
                        allowed_hosts=canlii_hosts,
                    )
                    if st == 200:
                        api_ok = True
                        parsed_api = parse_canlii_api_cases(json.loads(raw.decode("utf-8")), db_id, lang, synced_at)
                        for c in parsed_api:
                            cases_by_id[c["case_id"]] = c
                        api_total += len(parsed_api)
                    elif _is_transient_upstream_failure(st):
                        _restore_prior_cases_for_source(
                            cases_by_id, prior_litigation_doc, {f"canlii_api_{db_id}"}, synced_at
                        )
                except Exception:
                    _restore_prior_cases_for_source(
                        cases_by_id, prior_litigation_doc, {f"canlii_api_{db_id}"}, synced_at
                    )
                time.sleep(delay)
            source_states.append(
                {
                    "source_key": "canlii_api_v1",
                    "name": "CanLII REST API v1 (metadata-only)",
                    "kind": "legal_api",
                    "last_synced_at": synced_date,
                    "last_status": 200 if api_ok else 0,
                    "item_count": api_total,
                    "matched_count": api_total,
                    "attribution": "CanLII REST API v1 metadata & link (canlii.org)",
                }
            )
        else:
            source_states.append(
                {
                    "source_key": "canlii_api_v1",
                    "name": "CanLII REST API v1 (metadata-only, optional)",
                    "kind": "legal_api",
                    "last_synced_at": synced_date,
                    "last_status": 0,
                    "item_count": 0,
                    "matched_count": 0,
                    "attribution": "Activates automatically when CANLII_API_KEY is configured (metadata & link only).",
                }
            )

    # Link legal cases to canonical entities
    cases = list(cases_by_id.values())
    for c in cases:
        matched_eids = idx.match_text(f"{c['title']} {c['summary']}")
        c["matched_entity_ids"] = matched_eids
        for eid in matched_eids:
            idx.add_impact(
                {
                    "impact_id": slugify_id("imp", f"{eid}|{c['case_id']}"),
                    "entity_id": eid,
                    "impact_type": "litigation",
                    "external_ref_id": c["case_id"],
                    "source": c["source_key"],
                    "title": c["title"],
                    "severity": "high" if "class_action" in c["topic_tags"] or "data_breach" in c["topic_tags"] else "medium",
                    "verification": "legal_record",
                    "occurred_at": c["published_at"],
                    "reference_url": c["canlii_url"] or c["source_url"],
                    "updated_at": synced_at,
                }
            )

    idx.recompute_scores()

    if sqlite_out is not None:
        write_sqlite(sqlite_out, idx, cases, source_states)
    if sync_d1:
        sync_to_cloudflare_d1(idx, cases, source_states)

    entities_payload, litigation_payload = build_static_payloads(
        idx, cases, source_states, synced_date, cve_epss=cve_epss
    )
    write_skipped_reason: str | None = None
    entities_written = False
    litigation_written = False

    if write_static:
        degraded = _is_degraded_snapshot(
            entities_payload,
            litigation_payload,
            prior_entities_doc,
            prior_litigation_doc,
            offline=offline,
        )
        if degraded and not allow_degraded_write:
            write_skipped_reason = degraded
            print(f"WARN: Refusing to clobber static intelligence snapshots: {degraded}", file=sys.stderr)
        else:
            ent_changed = (
                prior_entities_doc is None
                or _normalize_for_diff(prior_entities_doc) != _normalize_for_diff(entities_payload)
            )
            if ent_changed:
                _atomic_write_text_lf(
                    ent_path,
                    json.dumps(entities_payload, indent=2, ensure_ascii=False) + "\n",
                )
                entities_written = True

            lit_changed = (
                prior_litigation_doc is None
                or _normalize_for_diff(prior_litigation_doc) != _normalize_for_diff(litigation_payload)
            )
            if lit_changed:
                _atomic_write_text_lf(
                    lit_path,
                    json.dumps(litigation_payload, indent=2, ensure_ascii=False) + "\n",
                )
                litigation_written = True

    summary_out: dict[str, Any] = {
        "entities_total": len(idx.by_id),
        "entities_published": len(entities_payload["entities"]),
        "impacts_total": len(idx.impacts),
        "cases_total": len(cases),
        "sources_total": len(source_states),
        "sources_ok": sum(1 for s in source_states if s["last_status"] == 200),
        "entities_written": entities_written,
        "litigation_written": litigation_written,
    }
    if write_skipped_reason:
        summary_out["write_skipped_reason"] = write_skipped_reason
    return summary_out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync EyeEh entity impact DB and legal litigation monitor.")
    parser.add_argument("--offline", action="store_true", help="Seed local configs only (zero network I/O).")
    parser.add_argument("--enrich-cbca", action="store_true", help="Stream Corporations Canada CBCA CSV to enrich matching entities.")
    parser.add_argument("--write-static", action="store_true", help="Write site/assets/data/entities-index.json and litigation-feed.json.")
    parser.add_argument("--sync-d1", action="store_true", help="Sync records to Cloudflare D1 eyeeh-entities.")
    parser.add_argument("--sqlite-out", type=Path, help="Optional local SQLite output path.")
    args = parser.parse_args(argv)

    summary = run_sync(
        offline=args.offline,
        enrich_cbca=args.enrich_cbca,
        write_static=args.write_static,
        sync_d1=args.sync_d1,
        sqlite_out=args.sqlite_out,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
