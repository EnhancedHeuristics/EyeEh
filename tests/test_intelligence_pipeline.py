#!/usr/bin/env python3
"""Unit tests for EyeEh Entity Impact DB & Legal Litigation Monitor."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import build_intelligence as bi  # noqa: E402
import sync_intelligence as si  # noqa: E402


class TestIntelligencePipeline(unittest.TestCase):
    def test_osfi_boc_rss_and_canlii_parsers(self) -> None:
        synced = "2026-12-23T12:00:00Z"

        # OSFI FRFI CSV
        osfi_csv = (
            "Company Name,FI Group Name,FI Industry Name,Canadian Trade Company Name\n"
            "Example Bank of Canada,Banks,Domestic Banks,Example Bank\n"
        )
        osfi = si.parse_osfi_frfi_csv(
            osfi_csv, "financial-services", "CA", "https://www.osfi-bsif.gc.ca/", synced
        )
        self.assertEqual(len(osfi), 1)
        self.assertEqual(osfi[0]["canonical_name"], "Example Bank")
        self.assertEqual(osfi[0]["registry_source"], "osfi_frfi")

        # Bank of Canada RPAA JSON
        boc_json = json.dumps(
            {
                "accounts": {
                    "registered": [
                        {
                            "main_trade_name": "MaplePay Canada Inc.",
                            "en_legal_name": "MaplePay Canada Inc.",
                            "cif_id": "RPAA-1234",
                            "website": "https://maplepay.ca",
                        }
                    ],
                    "revoked": [],
                }
            }
        )
        rpaa = si.parse_boc_rpaa_json(
            boc_json, "financial-services", "CA", "https://www.bankofcanada.ca/", synced
        )
        self.assertEqual(len(rpaa), 1)
        self.assertEqual(rpaa[0]["primary_domain"], "maplepay.ca")
        self.assertEqual(rpaa[0]["standing"], "registered")

        # Reject DTD/ENTITY XML
        with self.assertRaises(ValueError):
            si.parse_rss_or_atom_xml(
                b'<!DOCTYPE foo [<!ENTITY xxe "bad">]><rss></rss>',
                {"key": "test", "court_code": "t", "jurisdiction": "CA", "name": "Test", "attribution": "Test"},
                synced,
            )

        # RSS court decision topic filtering & CanLII fallback search link
        rss_xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>Smith v. Example Bank, 2026 ONCA 123</title>
            <link>https://www.ontariocourts.ca/decisions/2026onca123.html</link>
            <description>Proposed class action alleging a data breach and PIPEDA safeguards failure.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Unrelated Boundary Dispute, 2026 ONCA 124</title>
            <link>https://www.ontariocourts.ca/decisions/2026onca124.html</link>
            <description>Fence easement dispute between neighbours.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        cases, seen = si.parse_rss_or_atom_xml(
            rss_xml,
            {
                "key": "canlii_onca",
                "court_code": "onca",
                "jurisdiction": "ON",
                "name": "ONCA",
                "url": "https://www.canlii.org/en/on/onca/rss_new.xml",
                "require_topic_match": True,
                "attribution": "ONCA",
            },
            synced,
        )
        self.assertEqual(seen, 2)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["citation"], "2026 ONCA 123")
        self.assertIn("data_breach", cases[0]["topic_tags"])
        self.assertIn("class_action", cases[0]["topic_tags"])
        self.assertTrue(cases[0]["canlii_url"].startswith("https://www.canlii.org/"))

        # CanLII API v1 metadata-only parser
        api_cases = si.parse_canlii_api_cases(
            {
                "cases": [
                    {
                        "caseId": {"en": "2026fc55"},
                        "title": "Privacy Commissioner v. MaplePay",
                        "citation": "2026 FC 55",
                        "keywords": "PIPEDA — data breach — judicial review",
                        "url": "https://www.canlii.org/en/ca/fct/doc/2026/2026fc55/2026fc55.html",
                        "publishedDate": "2026-12-20",
                    }
                ]
            },
            "fc",
            "en",
            synced,
        )
        self.assertEqual(len(api_cases), 1)
        self.assertEqual(api_cases[0]["jurisdiction"], "CA")

    def test_hygiene_and_offline_sqlite_sync(self) -> None:
        fake_uuid = "-".join(("123e4567", "e89b", "12d3", "a456", "426614174000"))
        cleaned = si.clean_text(f"Sample {fake_uuid} " + "eng" + "ineer team")
        self.assertNotIn("123e4567", cleaned)
        self.assertIsNone(si.validate_https_url("https://127.0.0.1/bad"))
        self.assertIsNone(si.validate_https_url("http://example.ca/bad"))

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "entities.sqlite"
            summary = si.run_sync(offline=True, sqlite_out=db_path)
            self.assertGreaterEqual(summary["entities_total"], 100)
            conn = sqlite3.connect(str(db_path))
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                self.assertEqual(cnt, summary["entities_total"])
            finally:
                conn.close()

    def test_zero_key_wave_parsers(self) -> None:
        synced = "2026-12-23T12:00:00Z"

        # Québec RENA: corporate-only, zero personal PII / address leakage
        rena_doc = {
            "rena": {
                "inscription": [
                    {
                        "NEQ": "1172411358",
                        "Nom_entreprise": "Example Construction Inc.",
                        "Adresse": "123 Secret Street, Montreal QC",
                        "Nom_personne_physique": "",
                        "Nom_personne_liee": "Private Person",
                    },
                    {
                        "NEQ": "2222222222",
                        "Nom_entreprise": "",
                        "Nom_personne_physique": "John Doe",
                    },
                ]
            }
        }
        rena = si.parse_donnees_qc_rena_json(
            rena_doc, "public-sector", "QC", "https://www.amp.gouv.qc.ca/rena/", synced
        )
        self.assertEqual(len(rena), 1)
        self.assertEqual(rena[0]["registry_id"], "NEQ:1172411358")
        self.assertEqual(rena[0]["standing"], "ineligible_public_contracts")
        serialized_rena = json.dumps(rena)
        self.assertNotIn("Private Person", serialized_rena)
        self.assertNotIn("123 Secret Street", serialized_rena)
        self.assertNotIn("John Doe", serialized_rena)

        # CRA Charities
        cra = si.parse_cra_charities_records(
            [
                {
                    "BN": "886972991RR0001",
                    "Legal Name": "Example General Hospital",
                    "Account Name": "Example General Hospital",
                    "Province": "ON",
                }
            ],
            "healthcare",
            "https://apps.cra-arc.gc.ca/ebci/hacc/srch/pub/dsplyBscSrch",
            synced,
        )
        self.assertEqual(len(cra), 1)
        self.assertEqual(cra[0]["registry_id"], "BN:886972991RR0001")
        self.assertEqual(cra[0]["jurisdiction"], "ON")
        self.assertEqual(cra[0]["sector_slug"], "healthcare")

        # SEC EDGAR dual-listed Canadian issuer + Item 1.05 disclosure
        ed_ent, ed_cases = si.parse_sec_edgar_submissions(
            {
                "cik": "0001594805",
                "name": "SHOPIFY INC.",
                "tickers": ["SHOP"],
                "filings": {
                    "recent": {
                        "form": ["8-K", "10-Q"],
                        "filingDate": ["2026-12-01", "2026-11-01"],
                        "items": [["1.05"], []],
                        "accessionNumber": ["0001594805-26-000010", "0001594805-26-000009"],
                        "primaryDocument": ["form8k.htm", "form10q.htm"],
                    }
                },
            },
            {"name": "Shopify Inc.", "cik": "0001594805", "sector_slug": "saas-digital-commerce", "jurisdiction": "ON"},
            synced,
        )
        self.assertEqual(ed_ent["sec_cik"], "0001594805")
        self.assertEqual(ed_ent["tickers"], ["SHOP"])
        self.assertEqual(len(ed_cases), 1)
        self.assertIn("sec_cyber_disclosure", ed_cases[0]["topic_tags"])

        # GLEIF LEI exact match rejects non-matching ETF
        gleif_doc = {
            "data": [
                {
                    "id": "25490082DZVFY78WQS93",
                    "attributes": {"entity": {"legalName": {"name": "SavvyLong Shopify ETF"}, "legalAddress": {"region": "CA-ON"}}},
                },
                {
                    "id": "549300HGQ43STJLLP808",
                    "attributes": {"entity": {"legalName": {"name": "SHOPIFY INC."}, "legalAddress": {"region": "CA-ON"}}},
                },
            ]
        }
        self.assertEqual(si.parse_gleif_match(gleif_doc, si.normalize_name("Shopify Inc.")), ("549300HGQ43STJLLP808", "ON"))
        self.assertIsNone(si.parse_gleif_match(gleif_doc, si.normalize_name("Unrelated Corp")))

        # BC OrgBook exact match
        orgbook_doc = {
            "results": [
                {"source_id": "BC1234567", "names": [{"text": "TELUS CORPORATION"}]},
                {"source_id": "BC9999999", "names": [{"text": "TELUS PENSION TRUST"}]},
            ]
        }
        self.assertEqual(si.parse_bc_orgbook_match(orgbook_doc, si.normalize_name("TELUS Corporation")), "BC1234567")
        self.assertIsNone(si.parse_bc_orgbook_match(orgbook_doc, si.normalize_name("Other Corp")))

        # ARIN & CIRA RDAP
        self.assertEqual(si.parse_arin_rdap({"name": "ROGERS-COMMUNICATIONS", "handle": "AS812"}), "ROGERS-COMMUNICATIONS")
        self.assertEqual(
            si.parse_cira_rdap({"secureDNS": {"delegationSigned": True}, "status": ["active"]}),
            (True, ["active"]),
        )

        # LEGISinfo bills
        bills_cases, seen_bills = si.parse_legisinfo_bills_json(
            [
                {
                    "NumberCode": "C-8",
                    "ShortTitleEn": "",
                    "LongTitleEn": "An Act respecting cyber security, amending the Telecommunications Act",
                    "StatusNameEn": "Royal assent received",
                    "ParliamentNumber": 45,
                    "SessionNumber": 1,
                },
                {
                    "NumberCode": "S-1",
                    "ShortTitleEn": "Railways Act",
                    "LongTitleEn": "An Act relating to railways",
                    "StatusNameEn": "First reading",
                    "ParliamentNumber": 45,
                    "SessionNumber": 1,
                },
            ],
            {"key": "parl_legisinfo", "court_code": "parl-ca", "name": "LEGISinfo", "attribution": "parl.ca"},
            synced,
        )
        self.assertEqual(seen_bills, 2)
        self.assertEqual(len(bills_cases), 1)
        self.assertIn("legislation", bills_cases[0]["topic_tags"])
        self.assertEqual(bills_cases[0]["citation"], "Bill C-8 (45-1)")

        # FIRST EPSS sorted descending
        epss = si.parse_first_epss_json(
            {
                "data": [
                    {"cve": "CVE-2026-0001", "epss": "0.01234", "percentile": "0.5000", "date": "2026-12-23"},
                    {"cve": "CVE-2024-3400", "epss": "0.99999", "percentile": "0.9999", "date": "2026-12-23"},
                ]
            }
        )
        self.assertEqual([x["cve"] for x in epss], ["CVE-2024-3400", "CVE-2026-0001"])
        self.assertEqual(epss[0]["nvd_url"], "https://nvd.nist.gov/vuln/detail/CVE-2024-3400")

    def test_url_redirect_hardening_and_d1_sync_fk_preservation(self) -> None:
        import urllib.request

        # Reject octal/shorthand IPv4, IPv6, internal suffixes, trailing dot, and non-443 ports
        for bad_url in (
            "https://0177.0.0.1/secret",
            "https://127.1/secret",
            "https://0x7f.0.0.1/secret",
            "https://[::1]/secret",
            "https://metadata.internal/latest",
            "https://app.localhost/test",
            "https://router.home.arpa/",
            "https://example.ca./path",
            "https://example.ca:8443/path",
            "file:///etc/passwd",
        ):
            self.assertIsNone(si.validate_https_url(bad_url), f"Expected rejection for {bad_url}")

        # Safe redirect handler enforces HTTPS validation and hop cap
        handler = si._SafeHttpsRedirectHandler(max_redirects=2)
        base_req = urllib.request.Request("https://example.ca/feed.xml")
        for unsafe_target in (
            "http://example.ca/downgrade",
            "https://169.254.169.254/latest/meta-data/",
            "https://0177.0.0.1/admin",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError):
                handler.redirect_request(base_req, None, 302, "Found", {}, unsafe_target)

        hop1 = handler.redirect_request(base_req, None, 302, "Found", {}, "https://www.example.ca/v2/feed.xml")
        self.assertEqual(hop1.full_url, "https://www.example.ca/v2/feed.xml")
        hop2 = handler.redirect_request(hop1, None, 302, "Found", {}, "/v3/feed.xml")
        self.assertEqual(hop2.full_url, "https://www.example.ca/v3/feed.xml")
        with self.assertRaises(ValueError):
            handler.redirect_request(hop2, None, 302, "Found", {}, "/v4/feed.xml")

        # OpenerDirector exposes HTTPS only (no HTTP or file:// handlers)
        opener = si._build_safe_https_opener()
        self.assertNotIn("http", opener.handle_open)
        self.assertNotIn("file", opener.handle_open)
        self.assertIn("https", opener.handle_open)

        # D1 sync SQL preserves historical impacts, identifiers, and first_seen_at under PRAGMA foreign_keys=ON
        idx = si.EntityIndex()
        e1 = idx.upsert(
            {
                "entity_id": "ent_alpha_111111111111",
                "canonical_name": "Alpha Bank Canada",
                "legal_name": "Alpha Bank Canada",
                "aliases": [],
                "entity_type": "regulated_fi",
                "sector_slug": "financial-services",
                "jurisdiction": "CA",
                "jurisdictions": ["CA"],
                "primary_domain": "alphabank.ca",
                "asns": [],
                "registry_source": "osfi_frfi",
                "registry_id": "Banks",
                "standing": "active",
                "verification_url": "https://www.osfi-bsif.gc.ca/",
                "first_seen_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        e2 = idx.upsert(
            {
                "entity_id": "ent_beta_222222222222",
                "canonical_name": "Beta Charity",
                "legal_name": "Beta Charity",
                "aliases": [],
                "entity_type": "cra_charity",
                "sector_slug": "healthcare",
                "jurisdiction": "ON",
                "jurisdictions": ["ON"],
                "primary_domain": None,
                "asns": [],
                "registry_source": "cra_charities",
                "registry_id": None,
                "standing": "registered",
                "verification_url": "https://apps.cra-arc.gc.ca/",
                "first_seen_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        idx.add_impact(
            {
                "impact_id": "imp_hist_111111111111",
                "entity_id": e1,
                "impact_type": "breach",
                "external_ref_id": "hibp:alpha",
                "source": "hibp",
                "title": "Historical Alpha Incident",
                "severity": "high",
                "verification": "confirmed",
                "occurred_at": "2026-01-01",
                "reference_url": "https://haveibeenpwned.com/",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        idx.recompute_scores()

        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(si.MIGRATION_PATH.read_text(encoding="utf-8"))
            for stmt in si._build_d1_sync_statements(idx, [], []):
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO entity_identifiers (entity_id, id_type, id_value) VALUES (?, 'custom_hist', 'alpha-legacy-01')",
                (e1,),
            )

            # Second sync: historical impact rolled off live feed, e2 also has impact but max_entities=1 slices e2 out
            idx2 = si.EntityIndex()
            idx2.upsert({**idx.by_id[e1], "first_seen_at": "2026-12-23T12:00:00Z", "updated_at": "2026-12-23T12:00:00Z"})
            idx2.upsert({**idx.by_id[e2], "first_seen_at": "2026-12-23T12:00:00Z", "updated_at": "2026-12-23T12:00:00Z"})
            idx2.add_impact(
                {
                    "impact_id": "imp_e2_orphan",
                    "entity_id": e2,
                    "impact_type": "service_advisory",
                    "external_ref_id": "adv:beta",
                    "source": "service_monitor",
                    "title": "Beta Advisory",
                    "severity": "low",
                    "verification": "resolved",
                    "occurred_at": "2026-12-23",
                    "reference_url": "https://eyeeh.ca/",
                    "updated_at": "2026-12-23T12:00:00Z",
                }
            )
            idx2.recompute_scores()
            # Keep e1 above e2 so max_entities=1 selects only e1
            idx2.by_id[e1]["impact_score"] = 50
            for stmt in si._build_d1_sync_statements(idx2, [], [], max_entities=1):
                conn.execute(stmt)

            # Historical impact, identifier, and original first_seen_at MUST survive re-sync
            hist_imp_cnt = conn.execute(
                "SELECT COUNT(*) FROM entity_impacts WHERE impact_id = 'imp_hist_111111111111'"
            ).fetchone()[0]
            self.assertEqual(hist_imp_cnt, 1)
            hist_ident_cnt = conn.execute(
                "SELECT COUNT(*) FROM entity_identifiers WHERE entity_id = ? AND id_type = 'custom_hist'",
                (e1,),
            ).fetchone()[0]
            self.assertEqual(hist_ident_cnt, 1)
            dom_ident_cnt = conn.execute(
                "SELECT COUNT(*) FROM entity_identifiers WHERE entity_id = ? AND id_type = 'domain' AND id_value = 'alphabank.ca'",
                (e1,),
            ).fetchone()[0]
            self.assertEqual(dom_ident_cnt, 1)
            first_seen, updated = conn.execute(
                "SELECT first_seen_at, updated_at FROM entities WHERE entity_id = ?", (e1,)
            ).fetchone()
            self.assertEqual(first_seen, "2026-01-01T00:00:00Z")
            self.assertEqual(updated, "2026-12-23T12:00:00Z")
        finally:
            conn.close()

        # _resolve_cf_bin prefers local node_modules/.bin/cf{,.exe,.cmd} when installed
        cf_bin = si._resolve_cf_bin()
        expected_names = {"cf.exe", "cf.cmd", "cf"} if os.name == "nt" else {"cf"}
        self.assertIn(Path(cf_bin).name.lower(), expected_names)

        # Cross-platform candidate selection: Windows prefers cf.exe > cf.cmd > cf (never cf.bunx); POSIX checks cf only.
        with tempfile.TemporaryDirectory() as td:
            fake_root = Path(td)
            bin_dir = fake_root / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            with mock.patch.object(si, "REPO_ROOT", fake_root), mock.patch.object(si.shutil, "which", return_value=None):
                (bin_dir / "cf.bunx").write_text("", encoding="utf-8")
                with mock.patch.object(si.os, "name", "nt"):
                    with self.assertRaises(RuntimeError):
                        si._resolve_cf_bin()
                (bin_dir / "cf.cmd").write_text("", encoding="utf-8")
                with mock.patch.object(si.os, "name", "nt"):
                    self.assertEqual(Path(si._resolve_cf_bin()).name, "cf.cmd")
                with mock.patch.object(si.os, "name", "posix"):
                    with self.assertRaises(RuntimeError):
                        si._resolve_cf_bin()
                (bin_dir / "cf.exe").write_text("", encoding="utf-8")
                with mock.patch.object(si.os, "name", "nt"):
                    self.assertEqual(Path(si._resolve_cf_bin()).name, "cf.exe")
                (bin_dir / "cf").write_text("", encoding="utf-8")
                with mock.patch.object(si.os, "name", "posix"):
                    posix_resolved = si._resolve_cf_bin()
                self.assertEqual(Path(posix_resolved).name, "cf")

    def test_canlii_url_strict_hostname_validation(self) -> None:
        synced = "2026-12-23T12:00:00Z"
        source = {
            "key": "canlii_test",
            "court_code": "onca",
            "jurisdiction": "ON",
            "name": "ONCA",
            "url": "https://www.ontariocourts.ca/rss.xml",
            "require_topic_match": False,
            "attribution": "ONCA",
        }
        rss_xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>Spoof Query Case, 2026 ONCA 1</title>
            <link>https://evil.example/?ref=canlii.org</link>
            <description>Data breach litigation.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Spoof Subdomain Case, 2026 ONCA 2</title>
            <link>https://canlii.org.evil.example/en/</link>
            <description>Data breach litigation.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Legit CanLII Case, 2026 ONCA 3</title>
            <link>https://www.canlii.org/en/on/onca/doc/2026/2026onca3/2026onca3.html</link>
            <description>Data breach litigation.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        cases, _ = si.parse_rss_or_atom_xml(rss_xml, source, synced)
        self.assertEqual(len(cases), 3)
        by_cit = {c["citation"]: c for c in cases}
        self.assertNotIn("evil.example", by_cit["2026 ONCA 1"]["canlii_url"])
        self.assertTrue(by_cit["2026 ONCA 1"]["canlii_url"].startswith("https://www.canlii.org/"))
        self.assertNotIn("evil.example", by_cit["2026 ONCA 2"]["canlii_url"])
        self.assertTrue(by_cit["2026 ONCA 2"]["canlii_url"].startswith("https://www.canlii.org/"))
        self.assertEqual(
            by_cit["2026 ONCA 3"]["canlii_url"],
            "https://www.canlii.org/en/on/onca/doc/2026/2026onca3/2026onca3.html",
        )

    def test_build_intelligence_check(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "build_intelligence.py"), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_etld_plus_1_domains_and_alias_matching(self) -> None:
        cases = {
            "my.1password.ca": "1password.ca",
            "auth.bell.ca": "bell.ca",
            "soa-gw.canadapost.ca": "canadapost.ca",
            "api.meraki.ca": "meraki.ca",
            "ams-sga.cra-arc.gc.ca": "cra-arc.gc.ca",
            "gateway.hub-verify.interac-id.ca": "interac-id.ca",
            "https://www.maplepay.ca/status": "maplepay.ca",
        }
        for raw, expected in cases.items():
            self.assertEqual(si.extract_registrable_domain(raw), expected, raw)

        idx = si.EntityIndex()
        si.seed_local_entities(idx, "2026-12-27T00:00:00Z")
        seeded_domains = {rec["primary_domain"] for rec in idx.by_id.values() if rec.get("primary_domain")}
        for sub in (
            "my.1password.ca",
            "auth.bell.ca",
            "soa-gw.canadapost.ca",
            "api.meraki.ca",
            "ams-sga.cra-arc.gc.ca",
            "gateway.hub-verify.interac-id.ca",
        ):
            self.assertNotIn(sub, seeded_domains)
        for root in ("1password.ca", "bell.ca", "canadapost.ca", "meraki.ca", "cra-arc.gc.ca", "interac-id.ca"):
            self.assertIn(root, seeded_domains)

        # Normalized corporate name + non-stopword alias + subdomain matching
        eid = idx.upsert(
            {
                "entity_id": "ent_northstar_111111111111",
                "canonical_name": "Northstar Financial Corp.",
                "legal_name": "Northstar Holdings Limited",
                "aliases": ["Northstar Trust", "Global", "Canada"],
                "entity_type": "regulated_fi",
                "sector_slug": "financial-services",
                "jurisdiction": "ON",
                "jurisdictions": ["ON"],
                "primary_domain": "portal.northstarbank.ca",
                "asns": [],
                "registry_source": "osfi_frfi",
                "registry_id": "Banks",
                "standing": "active",
                "verification_url": "https://www.osfi-bsif.gc.ca/",
                "first_seen_at": "2026-12-27T00:00:00Z",
                "updated_at": "2026-12-27T00:00:00Z",
            }
        )
        self.assertEqual(idx.by_id[eid]["primary_domain"], "northstarbank.ca")
        self.assertIn(eid, idx.match_text("Class action against Northstar Financial over breach"))
        self.assertIn(eid, idx.match_text("Privacy order naming Northstar Trust"))
        self.assertIn(eid, idx.match_text("Incident report", domain="login.northstarbank.ca"))
        # Stopword alias 'Global' must not match arbitrary text
        self.assertNotIn(eid, idx.match_text("Global cyber advisory published today"))

    def test_clean_text_ssrf_allowlist_dns_redaction_and_cbca_streaming(self) -> None:
        # Unbounded tag > 400 chars & double-encoded HTML tags must be stripped
        long_attr = "a" * 500
        dirty = f"<div data-x='{long_attr}'>Hello</div> &amp;lt;script&amp;gt;alert(1)&amp;lt;/script&amp;gt; <img src=x"
        cleaned = si.clean_text(dirty, max_len=200)
        self.assertNotIn("<", cleaned)
        self.assertNotIn(">", cleaned)
        self.assertNotIn("script", cleaned.lower())
        self.assertIn("Hello", cleaned)

        # Redact URL query strings and credentials
        redacted = si.redact_url("https://api.canlii.org/v1/caseBrowse/en/onca/?api_key=SECRET123&offset=0")
        self.assertNotIn("SECRET123", redacted)
        self.assertIn("<redacted>", redacted)

        # Redirect handler blocks cross-domain and disallowed-host redirects
        import urllib.request

        handler = si._SafeHttpsRedirectHandler(max_redirects=2, allowed_hosts=frozenset({"open.canada.ca"}))
        req = urllib.request.Request("https://open.canada.ca/data/api")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/payload")
        # Redirect handler redacts api_key on max_redirects=0
        no_redir = si._SafeHttpsRedirectHandler(max_redirects=0)
        canlii_req = urllib.request.Request("https://api.canlii.org/v1/caseBrowse/en/fc/?api_key=TOPSECRET99")
        with self.assertRaises(ValueError) as ctx:
            no_redir.redirect_request(canlii_req, None, 302, "Found", {}, "https://api.canlii.org/v1/other")
        self.assertNotIn("TOPSECRET99", str(ctx.exception))

        # DNS global-IP verifier rejects private, loopback, link-local, and ULA IPs
        for bad_ip in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "fd00::1"):
            with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", (bad_ip, 443))]):
                with self.assertRaises(ValueError):
                    si._resolve_and_verify_global_ips("rebind.example.ca")
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            si._resolve_and_verify_global_ips("public.example.ca")

        # CKAN discovery rejects external non-allowlisted hosts
        ckan_doc = json.dumps(
            {
                "result": {
                    "results": [
                        {
                            "resources": [
                                {"format": "CSV", "url": "https://evil.example/who_we_regulate_fi_eng.csv"},
                                {"format": "JSON", "url": "https://evil.example/rena.json"},
                            ]
                        }
                    ]
                }
            }
        ).encode("utf-8")
        with mock.patch.object(si, "http_get_bytes", return_value=(200, ckan_doc)):
            self.assertIsNone(
                si.discover_ckan_csv_url("https://open.canada.ca/api", "who_we_regulate_fi_eng.csv")
            )
            self.assertIsNone(
                si.discover_ckan_json_url("https://www.donneesquebec.ca/api")
            )

        # RSS parser rejects external evil <link> host and falls back to source URL
        source = {
            "key": "canlii_test",
            "court_code": "onca",
            "jurisdiction": "ON",
            "name": "ONCA",
            "url": "https://www.ontariocourts.ca/rss.xml",
            "require_topic_match": False,
            "attribution": "ONCA",
        }
        rss_evil = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel><item>
          <title>Spoof Link Case, 2026 ONCA 9</title>
          <link>https://evil.example/phish</link>
          <description>Data breach claim.</description>
        </item></channel></rss>"""
        parsed, _ = si.parse_rss_or_atom_xml(rss_evil, source, "2026-12-27T00:00:00Z")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["source_url"], "https://www.ontariocourts.ca/rss.xml")

        # Streaming CBCA reader never buffers whole file or yields truncated mid-row lines on cap
        csv_bytes = (
            b"\xef\xbb\xbfCorporationName,CorporationNumber\n"
            b"Alpha Bank Canada,123456\n"
            b"Truncated Corp Name,999999\n"
        )
        lines = list(si._iter_bounded_utf8_lines(io.BytesIO(csv_bytes), max_bytes=len(csv_bytes) - 10, chunk_size=16))
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0], "CorporationName,CorporationNumber\n")
        self.assertEqual(lines[1], "Alpha Bank Canada,123456\n")

    def test_d1_entity_identifiers_sync_and_403_preservation_and_noop_churn(self) -> None:
        # 1. D1 statements include entity_identifiers matching 0001_init.sql + 0002_entity_identifiers_index.sql
        idx = si.EntityIndex()
        eid = idx.upsert(
            {
                "entity_id": "ent_bell_111111111111",
                "canonical_name": "Bell Canada",
                "legal_name": "BCE Inc.",
                "aliases": ["Bell"],
                "entity_type": "telecom_isp",
                "sector_slug": "telecom-msp",
                "jurisdiction": "CA",
                "jurisdictions": ["CA", "ON", "QC"],
                "primary_domain": "auth.bell.ca",
                "asns": [577],
                "registry_source": "eyeeh_networks",
                "registry_id": "AS577",
                "standing": "active",
                "verification_url": "https://stat.ripe.net/app/launchpad/AS577",
                "lei": "549300TESTLEI0000001",
                "sec_cik": "0000718940",
                "arin_handle": "BELL-CANADA",
                "first_seen_at": "2026-12-27T00:00:00Z",
                "updated_at": "2026-12-27T00:00:00Z",
            }
        )
        stmts = si._build_d1_sync_statements(idx, [], [])
        ident_stmts = [s for s in stmts if "INTO entity_identifiers" in s]
        self.assertGreaterEqual(len(ident_stmts), 5)

        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(si.MIGRATION_PATH.read_text(encoding="utf-8"))
            mig2 = REPO_ROOT / "migrations" / "entities" / "0002_entity_identifiers_index.sql"
            conn.executescript(mig2.read_text(encoding="utf-8"))
            for stmt in stmts:
                conn.execute(stmt)
            rows = set(
                conn.execute(
                    "SELECT id_type, id_value FROM entity_identifiers WHERE entity_id = ?", (eid,)
                ).fetchall()
            )
            self.assertIn(("domain", "bell.ca"), rows)
            self.assertIn(("asn", "577"), rows)
            self.assertIn(("gleif_lei", "549300TESTLEI0000001"), rows)
            self.assertIn(("sec_cik", "0000718940"), rows)
            self.assertIn(("arin_handle", "BELL-CANADA"), rows)
        finally:
            conn.close()

        # 2. HTTP 403 on data.eyeeh.ca preserves prior breach impacts when D1 fallback is absent
        prior_ent = {
            "schema_version": 1,
            "snapshot_date": "2026-12-25",
            "summary": {"total_entities": 200, "published_entities": 200, "impacted_entities": 1, "total_impacts": 1},
            "entities": [
                {
                    "id": "ent_breach_prev_1",
                    "name": "Maple Clinic Inc.",
                    "legal_name": "Maple Clinic Inc.",
                    "type": "breach_impacted",
                    "sector": "healthcare",
                    "jurisdiction": "ON",
                    "jurisdictions": ["ON"],
                    "domain": "mapleclinic.ca",
                    "asns": [],
                    "registry_source": "oipc_ab",
                    "registry_id": None,
                    "standing": "active",
                    "verification_url": "https://oipc.ab.ca/",
                    "impacts": [
                        {
                            "id": "imp_prev_1",
                            "type": "breach",
                            "source": "oipc_ab",
                            "title": "Maple Clinic privacy breach",
                            "severity": "high",
                            "verification": "regulator_notice",
                            "occurred_at": "2026-12-20",
                            "url": "https://oipc.ab.ca/",
                        }
                    ],
                }
            ],
        }
        idx_403 = si.EntityIndex()
        with (
            mock.patch.object(si, "http_get_bytes", return_value=(403, b"")),
            mock.patch.object(si, "_fetch_eyeeh_live_from_d1", return_value=None),
        ):
            cnt, status, _items = si.ingest_eyeeh_breaches(
                idx_403,
                "https://data.eyeeh.ca/v1/breaches.json",
                "https://data.eyeeh.ca/v1/incidents.json",
                "2026-12-27T00:00:00Z",
                prior_entities_doc=prior_ent,
            )
            self.assertEqual(status, 403)
            self.assertEqual(cnt, 1)
            self.assertIn("imp_prev_1", idx_403.impacts)

        # 3. Degraded snapshot guard refuses to clobber committed static snapshots
        degraded_reason = si._is_degraded_snapshot(
            {"summary": {"total_entities": 300, "total_impacts": 0}},
            {"summary": {"total_cases": 0, "sources_active": 0}},
            {"summary": {"total_entities": 300, "total_impacts": 10}},
            {"summary": {"total_cases": 150, "sources_active": 20}},
            offline=False,
        )
        self.assertIsNotNone(degraded_reason)

        # 4. Atomic LF write + no-op timestamp churn guard
        with tempfile.TemporaryDirectory() as tmp:
            ent_out = Path(tmp) / "entities-index.json"
            lit_out = Path(tmp) / "litigation-feed.json"
            with mock.patch.object(si, "utc_now_iso", return_value="2026-12-20T00:00:00Z"):
                s1 = si.run_sync(offline=True, write_static=True, entities_out=ent_out, litigation_out=lit_out)
            self.assertTrue(s1["entities_written"])
            self.assertTrue(s1["litigation_written"])
            raw_ent = ent_out.read_bytes()
            self.assertFalse(raw_ent.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", raw_ent)
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

            # Re-run on a later date with identical offline data -> must skip rewriting & keep snapshot_date
            with mock.patch.object(si, "utc_now_iso", return_value="2026-12-27T00:00:00Z"):
                s2 = si.run_sync(offline=True, write_static=True, entities_out=ent_out, litigation_out=lit_out)
            self.assertFalse(s2["entities_written"])
            self.assertFalse(s2["litigation_written"])
            self.assertEqual(json.loads(ent_out.read_text(encoding="utf-8"))["snapshot_date"], "2026-12-20")

    def test_rdap_accept_header_and_canlii_no_redirects(self) -> None:
        calls: list[tuple[str, dict[str, object]]] = []

        def fake_get(url: str, **kwargs: object) -> tuple[int, bytes]:
            calls.append((url, kwargs))
            host = (urllib.parse.urlparse(url).hostname or "").lower()
            if host == "rdap.ca.fury.ca":
                return 200, json.dumps({"secureDNS": {"delegationSigned": True}, "status": ["active"]}).encode("utf-8")
            if host == "rdap.arin.net":
                return 200, json.dumps({"name": "TEST-ASN", "handle": "AS577"}).encode("utf-8")
            if host == "api.canlii.org":
                return 200, json.dumps({"cases": []}).encode("utf-8")
            return 403, b""

        with (
            mock.patch.object(si, "http_get_bytes", side_effect=fake_get),
            mock.patch.object(si, "_fetch_eyeeh_live_from_d1", return_value=None),
            mock.patch.object(si.time, "sleep", return_value=None),
            mock.patch.dict("os.environ", {"CANLII_API_KEY": "dummy-key-for-test"}, clear=False),
        ):
            si.run_sync(offline=False, write_static=False)

        cira_calls = [(u, kw) for u, kw in calls if (urllib.parse.urlparse(u).hostname or "").lower() == "rdap.ca.fury.ca"]
        arin_calls = [(u, kw) for u, kw in calls if (urllib.parse.urlparse(u).hostname or "").lower() == "rdap.arin.net"]
        canlii_calls = [(u, kw) for u, kw in calls if (urllib.parse.urlparse(u).hostname or "").lower() == "api.canlii.org"]
        self.assertGreater(len(cira_calls), 0)
        self.assertGreater(len(arin_calls), 0)
        self.assertGreater(len(canlii_calls), 0)
        for _u, kw in cira_calls + arin_calls:
            self.assertEqual(kw.get("accept"), "application/rdap+json")
        for _u, kw in canlii_calls:
            self.assertEqual(kw.get("max_redirects"), 0)

    def test_build_intelligence_repo_root_cache_bust_and_e10_footer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "site" / "assets" / "data"
            data_dir.mkdir(parents=True, exist_ok=True)
            ent_bytes = (json.dumps({"snapshot_date": "2026-12-27", "summary": {"total_entities": 5, "impacted_entities": 2}}) + "\n").encode("utf-8")
            lit_bytes = (json.dumps({"snapshot_date": "2026-12-27", "summary": {"total_cases": 3, "sources_active": 4, "sources_total": 5}}) + "\n").encode("utf-8")
            (data_dir / "entities-index.json").write_bytes(ent_bytes)
            (data_dir / "litigation-feed.json").write_bytes(lit_bytes)

            rc_build = bi.main(["--repo-root", str(root)])
            self.assertEqual(rc_build, 0)
            rc_check = bi.main(["--repo-root", str(root), "--check"])
            self.assertEqual(rc_check, 0)

            out_html = root / "site" / "intelligence" / "index.html"
            raw = out_html.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", raw)
            self.assertEqual(list(out_html.parent.glob("*.tmp")), [])

            text = raw.decode("utf-8")
            ent_h = hashlib.sha256(ent_bytes).hexdigest()[:8]
            lit_h = hashlib.sha256(lit_bytes).hexdigest()[:8]
            self.assertIn(f'data-entities-url="/assets/data/entities-index.json?v={ent_h}"', text)
            self.assertIn(f'data-litigation-url="/assets/data/litigation-feed.json?v={lit_h}"', text)
            self.assertIn('id="footer-non-affiliation"', text)
            self.assertIn("https://github.com/EnhancedHeuristics/EyeEh/blob/main/SECURITY.md", text)

    def test_ingest_eyeeh_breaches_restores_prior_impacts_on_partial_403(self) -> None:
        idx = si.EntityIndex()
        eid = idx.upsert(
            {
                "entity_id": "ent_partial_111111111111",
                "canonical_name": "Acme Canada Corp",
                "legal_name": "Acme Canada Corp",
                "aliases": [],
                "entity_type": "monitored_vendor",
                "sector_slug": "saas-digital-commerce",
                "jurisdiction": "CA",
                "jurisdictions": ["CA"],
                "primary_domain": "acme.ca",
                "asns": [],
                "registry_source": "eyeeh_services",
                "registry_id": "acme",
                "standing": "active",
                "verification_url": "https://acme.ca/",
                "first_seen_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        prior_doc = {
            "entities": [
                {
                    "id": eid,
                    "name": "Acme Canada Corp",
                    "impacts": [
                        {
                            "id": "imp_prior_breach_1",
                            "type": "breach",
                            "source": "hibp",
                            "title": "Prior Acme Breach",
                            "severity": "high",
                            "verification": "confirmed",
                            "occurred_at": "2026-05-01",
                            "url": "https://haveibeenpwned.com/",
                        }
                    ],
                }
            ]
        }

        def fake_get(url: str, **_kw: object) -> tuple[int, bytes]:
            path = urllib.parse.urlparse(url).path
            if path.endswith("/breaches.json"):
                return 403, b"Forbidden"
            if path.endswith("/incidents.json"):
                return 200, json.dumps({"incidents": []}).encode("utf-8")
            return 404, b""

        with (
            mock.patch.object(si, "http_get_bytes", side_effect=fake_get),
            mock.patch.object(si, "_fetch_eyeeh_live_from_d1", return_value=None),
        ):
            count, status, breach_items = si.ingest_eyeeh_breaches(
                idx,
                "https://data.eyeeh.ca/v1/breaches.json",
                "https://data.eyeeh.ca/v1/incidents.json",
                "2026-12-27T08:00:00Z",
                prior_entities_doc=prior_doc,
            )

        self.assertEqual(status, 200)
        self.assertEqual(count, 1)
        self.assertEqual(breach_items, [])
        self.assertEqual(len(idx.by_id), 1)
        self.assertEqual(len(idx.impacts), 1)
        only_impact = next(iter(idx.impacts.values()))
        self.assertEqual(only_impact["entity_id"], eid)
        self.assertEqual(only_impact["title"], "Prior Acme Breach")

    def test_wave2_composite_pk_windows_cf_d1_json_partial_resilience_and_html(self) -> None:
        # 1. Composite PK migration 0003 preserves shared ASNs across entities and skips category IDs
        idx = si.EntityIndex()
        e1 = idx.upsert(
            {
                "entity_id": "ent_shared_asn_1",
                "canonical_name": "Alpha Cloud Canada",
                "legal_name": "Alpha Cloud Canada",
                "aliases": [],
                "entity_type": "vendor_operator",
                "sector_slug": "saas-digital-commerce",
                "jurisdiction": "CA",
                "jurisdictions": ["CA"],
                "primary_domain": "alpha.ca",
                "asns": [16509],
                "registry_source": "osfi_frfi",
                "registry_id": "Domestic Banks",
                "standing": "active",
                "verification_url": "https://alpha.ca/",
                "first_seen_at": "2026-12-27T00:00:00Z",
                "updated_at": "2026-12-27T00:00:00Z",
            }
        )
        e2 = idx.upsert(
            {
                "entity_id": "ent_shared_asn_2",
                "canonical_name": "Beta Cloud Canada",
                "legal_name": "Beta Cloud Canada",
                "aliases": [],
                "entity_type": "approved_operator",
                "sector_slug": "healthcare",
                "jurisdiction": "ON",
                "jurisdictions": ["ON"],
                "primary_domain": "beta.ca",
                "asns": [16509],
                "registry_source": "kb_registries",
                "registry_id": "OntarioMD Certified EMR",
                "standing": "approved",
                "verification_url": "https://beta.ca/",
                "first_seen_at": "2026-12-27T00:00:00Z",
                "updated_at": "2026-12-27T00:00:00Z",
            }
        )
        self.assertNotIn(("osfi_frfi", "Domestic Banks"), si._iter_entity_identifiers(idx.by_id[e1]))
        self.assertNotIn(("kb_registries", "OntarioMD Certified EMR"), si._iter_entity_identifiers(idx.by_id[e2]))

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "entities.sqlite"
            si.write_sqlite(db_path, idx, [], [])
            conn = sqlite3.connect(str(db_path))
            try:
                asn_holders = {
                    row[0]
                    for row in conn.execute(
                        "SELECT entity_id FROM entity_identifiers WHERE id_type = 'asn' AND id_value = '16509'"
                    ).fetchall()
                }
                self.assertEqual(asn_holders, {e1, e2})
                idx_names = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'entity_identifiers'"
                    ).fetchall()
                }
                self.assertIn("idx_entity_identifiers_entity", idx_names)
                self.assertIn("idx_entity_identifiers_type_value", idx_names)
            finally:
                conn.close()

        # 2. _resolve_cf_bin prefers cf.cmd on Windows (os.name == 'nt')
        with tempfile.TemporaryDirectory() as tmp:
            fake_root = Path(tmp)
            bin_dir = fake_root / "node_modules" / ".bin"
            bin_dir.mkdir(parents=True)
            (bin_dir / "cf").write_text("#!/bin/sh\n", encoding="utf-8")
            (bin_dir / "cf.cmd").write_text("@echo off\r\n", encoding="utf-8")
            with (
                mock.patch.object(si, "REPO_ROOT", fake_root),
                mock.patch.object(si.os, "name", "nt"),
            ):
                self.assertEqual(Path(si._resolve_cf_bin()).name, "cf.cmd")

        # 3. sync_to_cloudflare_d1 parses object-wrapped {"result": [...]} JSON from cf d1 list
        d1_list_out = json.dumps(
            {"result": [{"name": "eyeeh-entities", "uuid": "placeholder-db-id"}]}
        )
        run_calls: list[list[str]] = []

        def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            run_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

        with (
            mock.patch.object(si, "_resolve_cf_bin", return_value="cf.cmd"),
            mock.patch.dict("os.environ", {"ENTITIES_D1_DATABASE_ID": ""}, clear=False),
            mock.patch.object(si.subprocess, "check_output", return_value=d1_list_out),
            mock.patch.object(si.subprocess, "run", side_effect=fake_run),
        ):
            si.sync_to_cloudflare_d1(idx, [], [])
        self.assertGreater(len(run_calls), 0)
        self.assertEqual(run_calls[0][3], "placeholder-db-id")

        # 4. _restore_prior_breach_impacts skips unindexed empty-name entries (no phantom entity)
        empty_idx = si.EntityIndex()
        restored_empty = si._restore_prior_breach_impacts(
            empty_idx,
            {
                "entities": [
                    {
                        "id": "ent_ghost_0001",
                        "name": "",
                        "impacts": [{"id": "imp_ghost_1", "type": "breach", "title": "Ghost"}],
                    }
                ]
            },
            "2026-12-27T00:00:00Z",
        )
        self.assertEqual(restored_empty, 0)
        self.assertEqual(len(empty_idx.by_id), 0)

        # 5. parse_canlii_api_cases skips empty titles
        canlii_res = si.parse_canlii_api_cases(
            {
                "cases": [
                    {"title": "   ", "citation": "2026 ONIPC 1", "caseId": {"en": "empty1"}},
                    {
                        "title": "Valid Privacy Decision",
                        "citation": "2026 ONIPC 2",
                        "caseId": {"en": "valid2"},
                        "url": "https://www.canlii.org/en/on/onipc/doc/2026/2026canlii2/2026canlii2.html",
                    },
                ]
            },
            "onipc",
            "en",
            "2026-12-27T00:00:00Z",
        )
        self.assertEqual(len(canlii_res), 1)
        self.assertEqual(canlii_res[0]["title"], "Valid Privacy Decision")

        # 6. Partial upstream failures preserve prior entities and legal cases
        with tempfile.TemporaryDirectory() as tmp:
            ent_out = Path(tmp) / "entities-index.json"
            lit_out = Path(tmp) / "litigation-feed.json"
            prior_ent_doc = {
                "schema_version": 1,
                "snapshot_date": "2026-12-26",
                "summary": {"total_entities": 250, "published_entities": 250, "impacted_entities": 1, "total_impacts": 1},
                "entities": [
                    {
                        "id": "ent_osfi_prior_1",
                        "name": "Northern Trust Bank Canada",
                        "legal_name": "Northern Trust Bank Canada",
                        "type": "regulated_fi",
                        "sector": "financial-services",
                        "jurisdiction": "CA",
                        "jurisdictions": ["CA"],
                        "domain": None,
                        "asns": [],
                        "registry_source": "osfi_frfi",
                        "registry_id": "Domestic Banks",
                        "standing": "active",
                        "verification_url": "https://www.osfi-bsif.gc.ca/",
                        "impacts": [],
                    }
                ],
            }
            prior_lit_doc = {
                "schema_version": 1,
                "snapshot_date": "2026-12-26",
                "summary": {"total_cases": 1, "sources_active": 1, "sources_total": 1},
                "cases": [
                    {
                        "id": "case_prior_phipa_1",
                        "source_key": "ipc_on_phipa",
                        "court_code": "onipc-phipa",
                        "court_name": "IPC Ontario (PHIPA Decisions)",
                        "jurisdiction": "ON",
                        "citation": "PHIPA Decision 999",
                        "title": "Prior PHIPA Breach Order",
                        "summary": "Prior PHIPA summary.",
                        "decision_date": "2026-12-20",
                        "published_at": "2026-12-20",
                        "topic_tags": ["data_breach"],
                        "matched_entities": [],
                        "source_url": "https://decisions.ipc.on.ca/ipc-cipvp/phipa/en/item/999/index.do",
                        "canlii_url": "https://www.canlii.org/en/#search/text=PHIPA",
                        "attribution": "IPC Ontario",
                    }
                ],
            }
            ent_out.write_text(json.dumps(prior_ent_doc) + "\n", encoding="utf-8", newline="\n")
            lit_out.write_text(json.dumps(prior_lit_doc) + "\n", encoding="utf-8", newline="\n")

            def partial_fail_get(url: str, **_kw: object) -> tuple[int, bytes]:
                parsed = urllib.parse.urlparse(url)
                host = (parsed.hostname or "").lower()
                if host == "open.canada.ca":
                    return 503, b"Service Unavailable"
                if host == "decisions.ipc.on.ca":
                    return 403, b"Forbidden"
                if host == "www.bankofcanada.ca":
                    return 200, json.dumps({"accounts": {"registered": []}}).encode("utf-8")
                return 404, b""

            with (
                mock.patch.object(si, "http_get_bytes", side_effect=partial_fail_get),
                mock.patch.object(si, "_fetch_eyeeh_live_from_d1", return_value=None),
                mock.patch.object(si.time, "sleep", return_value=None),
            ):
                si.run_sync(
                    offline=False,
                    write_static=True,
                    allow_degraded_write=True,
                    entities_out=ent_out,
                    litigation_out=lit_out,
                )

            merged_ent = json.loads(ent_out.read_text(encoding="utf-8"))
            merged_lit = json.loads(lit_out.read_text(encoding="utf-8"))
            self.assertIn("ent_osfi_prior_1", {e["id"] for e in merged_ent["entities"]})
            self.assertIn("case_prior_phipa_1", {c["id"] for c in merged_lit["cases"]})

        # 7. build_intelligence.py emits ?v=16, bumped CSS/JS, GovData (CA), split #footer-privacy, alternate feeds, and enforces E11/E12
        intel_html = (REPO_ROOT / "site" / "intelligence" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="/assets/css/eyeeh.css?v=16"', intel_html)
        self.assertIn('href="/assets/css/editions.css?v=4"', intel_html)
        self.assertIn('href="/assets/css/knowledge.css?v=4"', intel_html)
        self.assertIn('src="/assets/js/intelligence.js?v=3"', intel_html)
        self.assertIn('id="footer-govdata-link" href="https://govdata.eyeeh.ca"', intel_html)
        self.assertIn('<strong data-i18n="footer_privacy_label">Privacy:</strong> <span data-i18n="footer_privacy">', intel_html)
        self.assertIn('rel="alternate" type="application/atom+xml"', intel_html)
        self.assertIn('rel="alternate" type="application/rss+xml"', intel_html)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "site" / "assets" / "data"
            data_dir.mkdir(parents=True)
            (data_dir / "entities-index.json").write_bytes(b'{"snapshot_date":"2026-12-27"}\r\n')
            with self.assertRaises(ValueError):
                bi.render_page(root)
        with self.assertRaises(ValueError):
            bi._validate_rendered_html("Lead " + "Eng" + "ineer")
        with self.assertRaises(ValueError):
            bi._validate_rendered_html("11111111" + "-2222-3333-4444-" + "555555555555")

        # 8. Wave 3 live fixes: Open Canada Azure CDN allowlist, Lexum link + unique fallback case_key, and 2048-char EPSS URL
        self.assertTrue(
            si._host_matches_allowlist("opencanada.blob.core.windows.net", si.OPEN_CANADA_ALLOWED_HOSTS)
        )
        self.assertFalse(
            si._host_matches_allowlist("evil.blob.core.windows.net", si.OPEN_CANADA_ALLOWED_HOSTS)
        )
        self.assertTrue(
            si._host_matches_allowlist("norma.lexum.com", si.LEGAL_LINK_ALLOWED_HOSTS)
        )

        ipc_source = {
            "key": "ipc_on_phipa",
            "court_code": "onipc-phipa",
            "jurisdiction": "ON",
            "name": "IPC Ontario (PHIPA Decisions)",
            "url": "https://decisions.ipc.on.ca/ipc-cipvp/phipa/en/rss.do",
            "require_topic_match": False,
            "attribution": "IPC Ontario",
        }
        ipc_xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>PHIPA DECISION 358 - 2026-11-27</title>
            <link>https://norma.lexum.com/ipc-cipvp/phipa/en/item/522592/index.do</link>
            <description>Decision - PHIPA</description>
          </item>
          <item>
            <title>PHIPA DECISION 356 - 2026-11-20</title>
            <link>https://untrusted.example/item/1</link>
            <description>Decision - PHIPA</description>
          </item>
          <item>
            <title>PHIPA DECISION 357 - 2026-11-23</title>
            <link>https://untrusted.example/item/2</link>
            <description>Decision - PHIPA</description>
          </item>
        </channel></rss>"""
        ipc_cases, _ = si.parse_rss_or_atom_xml(ipc_xml, ipc_source, "2026-12-29T00:00:00Z")
        self.assertEqual(len(ipc_cases), 3)
        self.assertEqual(len({c["case_id"] for c in ipc_cases}), 3)
        self.assertEqual(ipc_cases[0]["source_url"], "https://norma.lexum.com/ipc-cipvp/phipa/en/item/522592/index.do")
        self.assertEqual(ipc_cases[1]["source_url"], ipc_source["url"])
        self.assertEqual(ipc_cases[2]["source_url"], ipc_source["url"])

        long_cves = ",".join(f"CVE-2026-{10000 + i}" for i in range(45))
        epss_url = f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(long_cves, safe='')}"
        self.assertGreater(len(epss_url), 512)
        self.assertEqual(si.validate_https_url(epss_url), epss_url)
        self.assertIsNone(si.validate_https_url("https://api.first.org/data/v1/epss?cve=" + "A" * 2048))
        self.assertIsNone(si.validate_https_url("https://api.first.org/data/v1/epss?cve=CVE-2026-10000 bad"))


if __name__ == "__main__":
    unittest.main()
