import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import build_sector_editions, generate_edition, verify_repo

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_base_services() -> dict:
    return json.loads((REPO_ROOT / "config" / "services.json").read_text(encoding="utf-8"))


def _load_base_networks() -> dict:
    return json.loads(
        (REPO_ROOT / "config" / "canadian-networks.json").read_text(encoding="utf-8")
    )


class TestGenerateEditionCli(unittest.TestCase):
    def test_generate_full_byos_bundle_and_hygiene(self) -> None:
        base_services = _load_base_services()
        base_networks = _load_base_networks()

        custom_eps = [
            {
                "slug": "acme-auth-gateway",
                "display_name": "=CMD|Acme Auth Gateway",
                "category": "Customer Auth",
                "probe_type": "api_auth_gateway",
                "probe_endpoint": "https://auth.acme.example.ca/v1/token?api-version=2026-01-01",
                "method": "GET",
                "expect_status": [401],
                "expect_content_type": "application/json",
                "expect_json_keys": ["error"],
                "tier": "critical",
            },
            {
                "slug": "acme-edge-head",
                "display_name": "Acme Edge CDN",
                "category": "Edge Infrastructure",
                "probe_type": "http_head",
                "probe_endpoint": "https://cdn.acme.example.ca/health.txt",
                "method": "HEAD",
                "expect_status": [200, 204],
                "expect_headers": {"strict-transport-security": "max-age="},
                "tier": "high",
            },
            {
                "slug": "acme-vendor-portal",
                "display_name": "Acme Legacy Portal",
                "adapter": "official_link_only",
                "official_status_url": "https://portal.acme.example.ca/status",
                "tier": "supporting",
            },
        ]

        profile = {
            "title": "Acme Canada Operations",
            "provinces": ["ON", "QC", "BC"],
            "asns": [577, 812, 852],
            "sla_target_pct": 99.95,
            "latency_budget_ms": 1800,
            "services": [
                {"slug": "microsoft-365", "tier": "critical"},
                {"slug": "cloudflare", "tier": "critical"},
                {"slug": "interac", "tier": "high"},
            ],
        }

        bundle = generate_edition.generate_edition_bundle(
            base_services_cfg=base_services,
            base_networks_cfg=base_networks,
            profile=profile,
            custom_endpoints=custom_eps,
            site_origin="https://status.acme.example.ca",
            data_origin="https://data.acme.example.ca",
        )

        services = bundle["services_json"]["services"]
        self.assertEqual(len(services), 6)
        self.assertLess(len(bundle["waf_expr"]), 4096)
        self.assertIn('http.host eq "data.acme.example.ca"', bundle["waf_expr"])
        self.assertIn('"/badges/acme-auth-gateway.svg"', bundle["waf_expr"])
        self.assertIn("https://status.acme.example.ca", bundle["status_md"])
        self.assertIn("https://status.acme.example.ca", bundle["readme_deploy"])
        self.assertIn("https://data.acme.example.ca", bundle["headers_txt"])

        # CSV formula injection neutralization for "=CMD|Acme Auth Gateway"
        self.assertIn('"\'=CMD|Acme Auth Gateway"', bundle["services_csv"])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "acme-bundle"
            written = generate_edition.write_edition_bundle(out_dir, bundle)
            self.assertEqual(len(written), 14)

            # Every generated file must pass repo text hygiene (LF, no BOM, no UUID/32-hex, no s-maxage, escaped $)
            checked = verify_repo.scan_text_hygiene(out_dir, skip_wiki_dir=False)
            self.assertEqual(checked, 14)

            fallback = json.loads(
                (out_dir / "site" / "assets" / "data" / "catalog-fallback.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(len(fallback["services"]), 6)
            for svc in fallback["services"]:
                leaked = verify_repo.CATALOG_INTERNAL_FIELDS & set(svc.keys())
                self.assertEqual(leaked, set())

            wrangler = json.loads((out_dir / "wrangler.jsonc").read_text(encoding="utf-8"))
            self.assertFalse(wrangler["workers_dev"])
            self.assertFalse(wrangler["preview_urls"])
            self.assertEqual(wrangler["d1_databases"][0]["database_id"], "<D1_DATABASE_ID>")
            self.assertEqual(wrangler["triggers"]["crons"], ["*/2 * * * *"])

            # Re-import generated eyeeh-profile.json cleanly
            reloaded_profile = json.loads(
                (out_dir / "eyeeh-profile.json").read_text(encoding="utf-8")
            )
            re_bundle = generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                base_networks_cfg=base_networks,
                profile=reloaded_profile,
            )
            self.assertEqual(len(re_bundle["services_json"]["services"]), 3)

    def test_sector_preset_generation_supports_schema_variants(self) -> None:
        base_services = _load_base_services()
        base_networks = _load_base_networks()
        sample_sectors = {
            "schema_version": 1,
            "sectors": [
                {
                    "slug": "financial-services",
                    "name": {"en": "Financial Services & Banking", "fr": "Services financiers"},
                    "regulatory": {"sla_target_pct": 99.99, "latency_budget_ms": 1500},
                    "services": [
                        {"slug": "interac", "tier": "critical"},
                        {"slug": "moneris", "tier": "critical"},
                        {"slug": "aws", "tier": "high"},
                    ],
                    "focus_regions": ["ON", "QC"],
                    "priority_asns": [577, 812],
                    "byos_presets": [
                        {
                            "slug": "bank-of-canada",
                            "display_name": "Bank of Canada Valet",
                            "category": "Canadian Banking",
                            "probe_type": "api_health",
                            "probe_endpoint": "https://www.bankofcanada.ca/valet/observations/FXUSDCAD/json?recent=1",
                            "official_status_url": "https://www.bankofcanada.ca/",
                            "allowed_hosts": ["www.bankofcanada.ca"],
                            "expect_status": [200],
                            "expect_json_keys": ["terms.url"],
                            "tier": "high",
                        }
                    ],
                }
            ],
        }

        bundle = generate_edition.generate_edition_bundle(
            base_services_cfg=base_services,
            base_networks_cfg=base_networks,
            sectors_cfg=sample_sectors,
            sector_slug="financial-services",
            include_sector_byos_presets=True,
        )
        slugs = [s["slug"] for s in bundle["services_json"]["services"]]
        self.assertEqual(slugs, ["interac", "moneris", "aws", "bank-of-canada"])
        self.assertEqual(bundle["edition_profile"]["sla_target_pct"], 99.99)
        self.assertEqual(bundle["edition_profile"]["latency_budget_ms"], 1500)
        self.assertEqual([n["asn"] for n in bundle["networks_json"]["networks"]], [577, 812])

    def test_rejects_adversarial_e6_e10_e11_e12_inputs(self) -> None:
        base_services = _load_base_services()

        bad_endpoints = [
            ("non-https", {"slug": "bad-http", "probe_endpoint": "http://api.example.ca/health"}),
            ("non-443", {"slug": "bad-port", "probe_endpoint": "https://api.example.ca:8443/health"}),
            ("userinfo", {"slug": "bad-auth", "probe_endpoint": "https://user:pass@api.example.ca/health"}),
            ("ipv4-literal", {"slug": "bad-ip", "probe_endpoint": "https://127.0.0.1/health"}),
            ("rfc1918", {"slug": "bad-priv", "probe_endpoint": "https://10.20.30.40/health"}),
            ("ipv6-literal", {"slug": "bad-v6", "probe_endpoint": "https://[::1]/health"}),
            ("hex-ip", {"slug": "bad-hex", "probe_endpoint": "https://0x7f000001/health"}),
            ("local-host", {"slug": "bad-local", "probe_endpoint": "https://api.local/health"}),
            ("secret-qs-token", {"slug": "bad-tok", "probe_endpoint": "https://api.example.ca/health?token=secret123"}),
            ("secret-qs-key", {"slug": "bad-key", "probe_endpoint": "https://api.example.ca/health?api_key=xyz"}),
            ("status-page", {"slug": "bad-status", "probe_endpoint": "https://status.example.ca/api/v2/status.json"}),
            ("statuspage-io", {"slug": "bad-spio", "probe_endpoint": "https://acme.statuspage.io/api/v2/status.json"}),
            ("bare-www", {"slug": "bad-www", "probe_endpoint": "https://www.example.ca/"}),
            (
                "same-official-url",
                {
                    "slug": "bad-same",
                    "probe_endpoint": "https://api.example.ca/health",
                    "official_status_url": "https://api.example.ca/health",
                },
            ),
            (
                "naked-403",
                {
                    "slug": "bad-403",
                    "probe_endpoint": "https://api.example.ca/health",
                    "expect_status": [403],
                },
            ),
            (
                "head-with-body",
                {
                    "slug": "bad-head",
                    "probe_type": "http_head",
                    "method": "HEAD",
                    "probe_endpoint": "https://api.example.ca/health",
                    "expect_body_contains": "ok",
                },
            ),
            (
                "e12-fr-title",
                {
                    "slug": "bad-fr",
                    "display_name": "Services d'" + "ing" + "\u00e9nierie",
                    "probe_endpoint": "https://api.example.ca/health",
                },
            ),
        ]

        for label, ep in bad_endpoints:
            with self.subTest(case=label):
                with self.assertRaises(generate_edition.EditionValidationError):
                    generate_edition.generate_edition_bundle(
                        base_services_cfg=base_services,
                        custom_endpoints=[ep],
                    )

        # Reject > 45 services
        too_many = [
            {
                "slug": f"svc-{idx}",
                "display_name": f"Service {idx}",
                "probe_endpoint": f"https://api{idx}.example.ca/health",
            }
            for idx in range(46)
        ]
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                custom_endpoints=too_many,
            )

        # Reject E12 / raw UUID / 32-hex / invalid province
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                title="Platform " + "Eng" + "ineer Team",
            )
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                title="11111111" + "-2222-3333-4444-" + "555555555555",
            )
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                provinces=["ZZ"],
            )

    def test_cli_main_validate_only_emit_waf_and_error_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "cli-out"
            rc_ok = generate_edition.main(
                [
                    "--title",
                    "Canadian Retail Stack",
                    "--provinces",
                    "ON,QC,BC",
                    "--asns",
                    "812,577",
                    "--out-dir",
                    str(out_dir),
                    "--emit-waf",
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue((out_dir / "services.custom.json").is_file())
            self.assertTrue((out_dir / "deploy" / "waf-allowlist.txt").is_file())

            bad_ep_path = Path(tmp) / "bad.json"
            bad_ep_path.write_text(
                json.dumps([{"slug": "bad", "probe_endpoint": "https://127.0.0.1/health"}]),
                encoding="utf-8",
            )
            rc_bad = generate_edition.main(
                ["--custom-endpoints", str(bad_ep_path), "--validate-only"]
            )
            self.assertEqual(rc_bad, 1)

    def test_live_sectors_config_and_builder_when_present(self) -> None:
        sectors_path = REPO_ROOT / "config" / "sectors.json"
        if sectors_path.is_file():
            sectors_cfg = json.loads(sectors_path.read_text(encoding="utf-8"))
            base_services = _load_base_services()
            base_networks = _load_base_networks()
            for sec in sectors_cfg.get("sectors", []):
                bundle = generate_edition.generate_edition_bundle(
                    base_services_cfg=base_services,
                    base_networks_cfg=base_networks,
                    sectors_cfg=sectors_cfg,
                    sector_slug=sec["slug"],
                    include_sector_byos_presets=True,
                )
                self.assertGreaterEqual(len(bundle["services_json"]["services"]), 1)

        builder_script = REPO_ROOT / "scripts" / "build_sector_editions.py"
        if builder_script.is_file():
            proc = subprocess.run(
                [sys.executable, str(builder_script), "--check"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_preserves_confirm_sector_tags_and_ca_cloud_regions(self) -> None:
        base_services = _load_base_services()
        base_networks = _load_base_networks()
        bundle = generate_edition.generate_edition_bundle(
            base_services_cfg=base_services,
            base_networks_cfg=base_networks,
        )

        orig_by_slug = {s["slug"]: s for s in base_services["services"]}
        gen_by_slug = {s["slug"]: s for s in bundle["services_json"]["services"]}
        fb_by_slug = {s["slug"]: s for s in bundle["fallback_json"]["services"]}

        confirm_count = 0
        for slug, orig in orig_by_slug.items():
            gen = gen_by_slug[slug]
            fb = fb_by_slug[slug]
            self.assertEqual(gen.get("sector_tags"), orig.get("sector_tags"), slug)
            self.assertEqual(gen.get("ca_cloud_regions"), orig.get("ca_cloud_regions"), slug)
            self.assertEqual(fb.get("sector_tags"), orig.get("sector_tags"), slug)
            self.assertEqual(fb.get("ca_cloud_regions"), orig.get("ca_cloud_regions"), slug)

            orig_confirm = (orig.get("probe_config") or {}).get("confirm")
            gen_confirm = (gen.get("probe_config") or {}).get("confirm")
            if orig_confirm is not None:
                confirm_count += 1
                self.assertEqual(gen_confirm, orig_confirm, f"confirm drifted for {slug}")
        self.assertEqual(confirm_count, 11)

        # Reject invalid confirm probes (naked 403, HEAD with body assertion)
        bad_confirm_403 = {
            "slug": "bad-confirm-403",
            "probe_endpoint": "https://api.example.ca/health",
            "allowed_hosts": ["api.example.ca"],
            "probe_config": {
                "url": "https://api.example.ca/health",
                "method": "GET",
                "expect_status": [200],
                "confirm": {
                    "url": "https://api.example.ca/confirm",
                    "method": "GET",
                    "expect_status": [403],
                },
            },
        }
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.validate_and_normalize_service(bad_confirm_403)

        bad_confirm_head = {
            "slug": "bad-confirm-head",
            "probe_endpoint": "https://api.example.ca/health",
            "allowed_hosts": ["api.example.ca"],
            "probe_config": {
                "url": "https://api.example.ca/health",
                "method": "GET",
                "expect_status": [200],
                "confirm": {
                    "url": "https://api.example.ca/confirm",
                    "method": "HEAD",
                    "expect_status": [200],
                    "expect_body_contains": "ok",
                },
            },
        }
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.validate_and_normalize_service(bad_confirm_head)

    def test_all_37_byos_presets_preserve_descriptions_notes_and_asns(self) -> None:
        sectors_cfg = json.loads((REPO_ROOT / "config" / "sectors.json").read_text(encoding="utf-8"))
        total_presets = 0
        nonempty_asn_presets = 0
        for sec in sectors_cfg["sectors"]:
            for preset in sec.get("byos_presets", []):
                total_presets += 1
                normalized = generate_edition.validate_and_normalize_service(preset)
                self.assertEqual(
                    normalized["canadian_focus"],
                    preset["canadian_focus_en"],
                    f"canadian_focus placeholder regression on {preset['slug']}",
                )
                self.assertEqual(
                    normalized["notes"],
                    preset["notes_en"],
                    f"notes placeholder regression on {preset['slug']}",
                )
                self.assertNotEqual(normalized["canadian_focus"], "Custom monitored endpoint")
                self.assertFalse(normalized["notes"].startswith("Custom EyeEh probe for "))
                if preset.get("asns"):
                    nonempty_asn_presets += 1
                    self.assertEqual(
                        normalized["network"]["asns"],
                        preset["asns"],
                        f"network.asns missing for {preset['slug']}",
                    )
                else:
                    self.assertEqual(normalized["adapter"], "official_link_only")
                    self.assertEqual(normalized["network"]["asns"], [])
        self.assertEqual(total_presets, 37)
        self.assertEqual(nonempty_asn_presets, 32)

    def test_estimate_subrequests_and_confirm_worst_case_budget(self) -> None:
        svc_with_confirm = {
            "slug": "confirm-heavy",
            "adapter": "platform_probe",
            "probe_config": {
                "url": "https://api.example.ca/v1/health",
                "secondary_url": "https://api.example.ca/v1/ready",
                "confirm": {
                    "url": "https://api.example.ca/v1/confirm",
                    "method": "HEAD",
                    "expect_status": [200],
                },
            },
            "advisory_config": {
                "adapter": "rss_atom",
                "url": "https://api.example.ca/feed.xml",
            },
        }
        self.assertEqual(generate_edition._estimate_subrequests(svc_with_confirm), 4)
        self.assertEqual(
            generate_edition._estimate_subrequests(svc_with_confirm, include_confirm=True),
            5,
        )

        # Single-shard packing with 9 confirm-heavy services: baseline=36 (>30) -> rejected
        over_baseline = [dict(svc_with_confirm, slug=f"s-{i}") for i in range(9)]
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.assign_balanced_shards(over_baseline, shard_count=1)

        # Verify worst-case > 40 guard directly when confirm pushes worst-case over cap
        old_base_cap = generate_edition.MAX_EXTERNAL_FETCHES_PER_SHARD
        try:
            generate_edition.MAX_EXTERNAL_FETCHES_PER_SHARD = 40
            over_worst = [dict(svc_with_confirm, slug=f"w-{i}") for i in range(9)]
            with self.assertRaises(generate_edition.EditionValidationError):
                generate_edition.assign_balanced_shards(over_worst, shard_count=1)
        finally:
            generate_edition.MAX_EXTERNAL_FETCHES_PER_SHARD = old_base_cap

    def test_atomic_writes_leave_no_temp_files_and_preserve_lf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_txt = root / "sub" / "sample.txt"
            generate_edition._write_lf(target_txt, "line1\nline2\n")
            raw_txt = target_txt.read_bytes()
            self.assertEqual(raw_txt, b"line1\nline2\n")
            self.assertFalse(raw_txt.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(list(target_txt.parent.glob("*.tmp")), [])

            target_bin = root / "sub" / "page.html"
            build_sector_editions._atomic_write_bytes(target_bin, b"<!DOCTYPE html>\n")
            self.assertEqual(target_bin.read_bytes(), b"<!DOCTYPE html>\n")
            self.assertEqual(list(target_bin.parent.glob("*.tmp")), [])

    def test_regions_ca_alignment_and_sector_priority_sources(self) -> None:
        regions_cfg = json.loads((REPO_ROOT / "config" / "regions-ca.json").read_text(encoding="utf-8"))
        regions_by_code = {r["code"]: r for r in regions_cfg["regions"]}
        for code, reg in regions_by_code.items():
            for cr in reg.get("cloud_regions", []):
                self.assertNotIn(
                    cr["region_code"],
                    ("Canada Central", "Canada East"),
                    f"Uncanonical Azure region_code casing in {code}",
                )
                self.assertEqual(cr["region_code"], cr["region_code"].lower())
                self.assertNotIn(" ", cr["region_code"])

        for atlantic in ("NB", "NS", "PE", "NL"):
            pairs = {
                (cr["provider_slug"], cr["region_code"])
                for cr in regions_by_code[atlantic]["cloud_regions"]
            }
            self.assertIn(
                ("google-cloud", "northamerica-northeast1"),
                pairs,
                f"Atlantic province {atlantic} missing GCP northamerica-northeast1",
            )
            self.assertIn(("microsoft-azure", "canadaeast"), pairs)

        sectors_cfg = json.loads((REPO_ROOT / "config" / "sectors.json").read_text(encoding="utf-8"))
        all_priority = {
            src
            for sec in sectors_cfg["sectors"]
            for src in sec["breach_profile"]["priority_sources"]
        }
        for feed in ("opc_ca", "globalnews_ca", "ctvnews_ca", "mobilesyrup", "ransomlook_leaks"):
            self.assertIn(feed, all_priority, f"Missing Canadian breach source {feed} in sectors.json")

    def test_sector_edition_generator_e12_regex_footer_and_custom_aria_current(self) -> None:
        for regex in (build_sector_editions.FORBIDDEN_TITLE_RE, generate_edition.FORBIDDEN_TITLE_RE):
            self.assertIsNotNone(regex.search("Lead " + "Eng" + "ineer"))
            self.assertIsNotNone(regex.search("Ordre des ing" + "\u00e9nieurs du Qu\u00e9bec"))
            self.assertIsNotNone(regex.search("Services d'ing" + "\u00e9nieries"))
            self.assertIsNone(regex.search("bringing"))

        custom_html = (REPO_ROOT / "site" / "sectors" / "custom" / "index.html").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            '<a id="nav-sectors" href="/sectors/" class="nav-link" data-i18n="nav_sectors" aria-current="true">Sectors</a>',
            custom_html,
        )
        self.assertIn(
            '<a id="nav-builder" href="/builder/" class="nav-link" data-i18n="nav_builder">Custom Builder</a>',
            custom_html,
        )
        self.assertEqual(
            custom_html.count('aria-current="page"'),
            2,
            "site/sectors/custom/index.html must mark breadcrumb and Custom Edition chip with aria-current='page'",
        )
        self.assertIn(
            '<a id="bc-sector" href="/sectors/custom/" aria-current="page">Custom Canadian Edition</a>',
            custom_html,
        )
        self.assertIn(
            '<a class="edition-chip" href="/sectors/custom/" aria-current="page" data-i18n="bc_custom">Custom Edition</a>',
            custom_html,
        )
        self.assertIn(
            '<a href="/intelligence/" data-i18n="nav_intelligence">Intelligence</a>',
            custom_html,
        )
        self.assertIn(
            '<a id="footer-govdata-link" href="https://govdata.eyeeh.ca" rel="noopener noreferrer">GovData (CA)</a>',
            custom_html,
        )
        self.assertIn('href="/assets/css/eyeeh.css?v=16"', custom_html)
        self.assertIn('href="/assets/css/editions.css?v=4"', custom_html)
        self.assertIn('src="/assets/js/sector.js?v=3"', custom_html)
        self.assertNotIn('aria-labelledby="callout-heading"', custom_html)
        self.assertNotIn('aria-labelledby="region-detail-title"', custom_html)
        self.assertIn('data-i18n-aria="callout_impact_heading"', custom_html)
        self.assertIn('data-i18n-aria="region_detail_aria"', custom_html)

        hub_html = (REPO_ROOT / "site" / "sectors" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(hub_html.count('aria-labelledby="page-title"'), 1)
        self.assertIn('<h2 id="sector-grid-heading" class="visually-hidden" data-i18n="hub_grid_heading">', hub_html)
        self.assertIn('id="footer-govdata-link"', hub_html)
        self.assertIn('href="/assets/css/eyeeh.css?v=16"', hub_html)

        hc_html = (REPO_ROOT / "site" / "sectors" / "healthcare" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="sector-kb-cta-heading" data-label-en="', hc_html)
        self.assertIn('data-label-fr="', hc_html)
        self.assertIn('id="sector-kb-cta-primary"', hc_html)
        self.assertIn('data-i18n="kb_cta_registries"', hc_html)
        self.assertIn('data-i18n="kb_cta_funding"', hc_html)

        retail_html = (REPO_ROOT / "site" / "sectors" / "retail-hospitality" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="sector-kb-cta-heading" data-label-en="', retail_html)
        self.assertIn('data-label-fr="', retail_html)
        self.assertIn('data-i18n="kb_cta_registries"', retail_html)
        self.assertIn('data-i18n="kb_cta_funding"', retail_html)

    def test_wave2_byos_hardening_and_regions_asn_symmetry(self) -> None:
        base_services = _load_base_services()
        base_networks = _load_base_networks()
        sectors_cfg = json.loads((REPO_ROOT / "config" / "sectors.json").read_text(encoding="utf-8"))

        # Builder exported based_on placeholders ("", "blank", "all", "custom") succeed cleanly
        for base_val in ("", "blank", "all", "custom"):
            with self.subTest(based_on=base_val):
                bundle = generate_edition.generate_edition_bundle(
                    base_services_cfg=base_services,
                    base_networks_cfg=base_networks,
                    sectors_cfg=sectors_cfg,
                    profile={
                        "title": "Builder Export Test",
                        "based_on": base_val,
                        "services": [{"slug": "cloudflare", "tier": "critical"}],
                    },
                )
                self.assertIsNone(bundle["edition_profile"]["based_on"])
                self.assertEqual([s["slug"] for s in bundle["services_json"]["services"]], ["cloudflare"])
                self.assertIn(
                    "Content-Security-Policy-Report-Only: require-trusted-types-for 'script'; trusted-types 'none'",
                    bundle["headers_txt"],
                )
                self.assertIn(
                    "/assets/css/*\n  ! Cache-Control\n  Cache-Control: public, max-age=300, stale-while-revalidate=3600, stale-if-error=86400",
                    bundle["headers_txt"],
                )
                self.assertIn(
                    "/assets/js/*\n  ! Cache-Control\n  Cache-Control: public, max-age=300, stale-while-revalidate=3600, stale-if-error=86400",
                    bundle["headers_txt"],
                )

        # Unknown sector slug still rejected
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                sectors_cfg=sectors_cfg,
                profile={"based_on": "not-a-real-sector"},
            )

        # Reject single-label hosts, embedded whitespace, and non-origin site/data origins
        for bad_url in (
            "https://intranet/health",
            "https://metadata/computeMetadata/v1/",
            "https://api.example.ca/health bad",
            "https://api.example.ca/health\tnow",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(generate_edition.EditionValidationError):
                    generate_edition.validate_https_url(bad_url, None, "test_url")

        for bad_origin in (
            "https://data.example.ca/subpath",
            "https://data.example.ca/?foo=bar",
            "https://data.example.ca/#frag",
            "https://intranet",
        ):
            with self.subTest(bad_origin=bad_origin):
                with self.assertRaises(generate_edition.EditionValidationError):
                    generate_edition.generate_edition_bundle(
                        base_services_cfg=base_services,
                        data_origin=bad_origin,
                    )

        # Verify 0 ASN<->Province asymmetries between canadian-networks.json and regions-ca.json
        regions_cfg = json.loads((REPO_ROOT / "config" / "regions-ca.json").read_text(encoding="utf-8"))
        region_asns = {
            r["code"]: set(r.get("primary_asns", [])) | set(r.get("ren_asns", []))
            for r in regions_cfg["regions"]
        }
        missing = []
        for net in base_networks["networks"]:
            asn = net["asn"]
            for pt in net["provinces"]:
                if asn not in region_asns[pt]:
                    missing.append((pt, asn, net["slug"]))
        self.assertEqual(missing, [], f"ASN<->Province asymmetries found: {missing}")


class TestPrimaryNavShell(unittest.TestCase):
    def test_nav_shell_parity_and_static_discovery_files(self) -> None:
        import re

        pages = {
            "site/index.html": 'id="nav-status" href="/" class="nav-link" data-i18n="nav_status" aria-current="page"',
            "site/network/index.html": 'id="nav-network" href="/network/" class="nav-link" data-i18n="nav_network" aria-current="page"',
            "site/atlas/index.html": 'id="nav-atlas" href="/atlas/" class="nav-link" data-i18n="nav_atlas" aria-current="page"',
            "site/breaches/index.html": 'id="nav-breaches" href="/breaches/" class="nav-link" data-i18n="nav_breaches" aria-current="page"',
            "site/intelligence/index.html": 'id="nav-intelligence" href="/intelligence/" class="nav-link" data-i18n="nav_intelligence" aria-current="page"',
        }
        normalized_navs = []
        nav_re = re.compile(r'<nav id="primary-nav"[\s\S]*?</nav>')
        for rel, active_marker in pages.items():
            html = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(active_marker, html)
            match = nav_re.search(html)
            self.assertIsNotNone(match, f"Missing #primary-nav in {rel}")
            cleaned = match.group(0).replace(' aria-current="page"', "")  # type: ignore[union-attr]
            normalized_navs.append(cleaned)
        self.assertEqual(len(set(normalized_navs)), 1, "Primary nav markup drifted across pages")

        for js_rel in ("site/assets/js/eyeeh.js", "site/assets/js/network.js", "site/assets/js/breaches.js"):
            js_text = (REPO_ROOT / js_rel).read_text(encoding="utf-8")
            for token in ("Sectors", "Secteurs", "Custom Builder", "Concepteur"):
                self.assertIn(token, js_text, f"Missing {token!r} in {js_rel}")

        sitemap = (REPO_ROOT / "site" / "sitemap.xml").read_text(encoding="utf-8")
        locs = re.findall(r"<loc>([^<]+)</loc>", sitemap)
        self.assertEqual(len(locs), 29)
        self.assertNotIn("https://eyeeh.ca/sectors/custom/", locs)
        self.assertNotIn("https://eyeeh.ca/region-unavailable/", locs)
        self.assertIn("https://eyeeh.ca/atlas/", locs)
        self.assertIn("https://eyeeh.ca/privacy/", locs)
        self.assertIn("https://eyeeh.ca/sectors/", locs)
        self.assertIn("https://eyeeh.ca/breaches/report/", locs)
        self.assertIn("https://eyeeh.ca/knowledge/", locs)
        for kb_slug in (
            "registries",
            "funding",
            "medical-it",
            "financial-services",
            "public-sector",
            "legal-accounting",
            "energy-utilities",
            "telecom-msp",
            "education-research",
        ):
            self.assertIn(f"https://eyeeh.ca/knowledge/{kb_slug}/", locs)
        self.assertIn("https://eyeeh.ca/builder/", locs)

        headers = (REPO_ROOT / "site" / "_headers").read_text(encoding="utf-8")
        for path_rule in ("/breaches/*", "/sectors/", "/sectors/*", "/knowledge/", "/knowledge/*", "/builder/", "/builder/index.html"):
            self.assertIn(path_rule, headers)
        self.assertNotIn("s-maxage", headers.lower())

        llms = (REPO_ROOT / "site" / "llms.txt").read_text(encoding="utf-8")
        for url in (
            "https://eyeeh.ca/sectors/",
            "https://eyeeh.ca/breaches/report/",
            "https://eyeeh.ca/knowledge/",
            "https://eyeeh.ca/knowledge/registries/",
            "https://eyeeh.ca/knowledge/funding/",
            "https://eyeeh.ca/knowledge/medical-it/",
            "https://eyeeh.ca/knowledge/financial-services/",
            "https://eyeeh.ca/knowledge/public-sector/",
            "https://eyeeh.ca/knowledge/legal-accounting/",
            "https://eyeeh.ca/knowledge/energy-utilities/",
            "https://eyeeh.ca/knowledge/telecom-msp/",
            "https://eyeeh.ca/knowledge/education-research/",
            "https://eyeeh.ca/builder/",
            "https://intake.eyeeh.ca/",
            "https://data.eyeeh.ca/v1/status.json",
        ):
            self.assertIn(url, llms)


if __name__ == "__main__":
    unittest.main()

