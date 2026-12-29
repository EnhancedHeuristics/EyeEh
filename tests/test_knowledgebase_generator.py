#!/usr/bin/env python3
"""Unit tests for the regulated-industry knowledgebase config, generator, and mirrors."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import build_knowledgebase

REPO_ROOT = Path(__file__).resolve().parent.parent


ACTIVE_SLUGS = [
    "registries",
    "funding",
    "medical-it",
    "financial-services",
    "public-sector",
    "legal-accounting",
    "energy-utilities",
    "telecom-msp",
    "education-research",
]

PLAYBOOK_SLUGS = [
    "financial-services",
    "public-sector",
    "legal-accounting",
    "energy-utilities",
    "telecom-msp",
    "education-research",
]

SECTOR_LINKS = {
    "healthcare": "/knowledge/medical-it/",
    "financial-services": "/knowledge/financial-services/",
    "public-sector": "/knowledge/public-sector/",
    "professional-services": "/knowledge/legal-accounting/",
    "energy-utilities": "/knowledge/energy-utilities/",
    "telecom-msp": "/knowledge/telecom-msp/",
    "education-research": "/knowledge/education-research/",
}


class TestKnowledgebaseGenerator(unittest.TestCase):
    def test_check_mode_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "build_knowledgebase.py"), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_registry_and_roadmap_structure(self) -> None:
        cfg = json.loads((REPO_ROOT / "config" / "knowledgebase.json").read_text(encoding="utf-8"))
        mirror = json.loads(
            (REPO_ROOT / "site" / "assets" / "data" / "knowledgebase.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cfg, mirror)
        self.assertEqual(cfg["schema_version"], 1)
        self.assertEqual(len(cfg["module_blueprint"]), 10)
        active = [i for i in cfg["industries"] if i["status"] == "active"]
        planned = [i for i in cfg["industries"] if i["status"] == "planned"]
        self.assertEqual([i["slug"] for i in active], ACTIVE_SLUGS)
        self.assertEqual(len(planned), 0)

    def test_medical_it_bundle_integrity(self) -> None:
        data = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "medical-it.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(data["core_modules"]), 8)
        self.assertEqual(len(data["translator"]), 6)
        self.assertEqual(len(data["self_assessment"]["questions"]), 10)
        self.assertEqual(len(data["vendor_audit"]["infrastructure_items"]), 9)
        self.assertEqual(len(data["vendor_audit"]["roles"]), 3)
        self.assertEqual(len(data["breach_playbook"]["steps"]), 4)
        self.assertEqual(len(data["templates"]), 6)
        self.assertEqual(len(data["legal_matrix"]), 12)
        self.assertEqual(len(data["decisions"]), 7)
        self.assertGreaterEqual(len(data["sources"]), 14)

        funding = data["funding"]
        self.assertEqual(funding["summary"]["verified_awards"], 139)
        self.assertEqual(funding["summary"]["verified_cad_total"], 307_935_281)
        self.assertEqual(len(funding["awards"]), 139)
        self.assertEqual(
            sum(a["amount_cad"] for a in funding["awards"]),
            307_935_281,
        )
        self.assertEqual(len(funding["policies"]), 4)
        self.assertEqual(len(funding["opportunities"]), 8)
        self.assertEqual(len(funding["provinces"]), 13)
        self.assertEqual(len(funding["programs"]), 18)
        self.assertEqual(len(funding["provincial_pathways"]), 13)
        self.assertEqual(len(data["approved_health_vendors"]["ontariomd_emrs"]), 10)

    def test_registries_and_funding_bundles(self) -> None:
        reg = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "registries.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(reg["corporate_registries"]), 15)
        self.assertEqual(len({r["sector_slug"] for r in reg["sector_registers"]}), 10)
        self.assertEqual(len(reg["approved_operators"]), 64)
        self.assertEqual(len(reg["due_diligence_checklist"]["steps"]), 8)

        fund = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "funding.json").read_text(encoding="utf-8")
        )
        fed = [p for p in fund["programs"] if p["level"] == "federal"]
        prov = [p for p in fund["programs"] if p["level"] == "provincial"]
        self.assertEqual(len(fed), 23)
        self.assertEqual(len(prov), 30)
        self.assertEqual(len({j for p in prov for j in p["jurisdictions"]}), 13)
        self.assertEqual(len(fund["tax_credits_comparison"]), 14)
        self.assertEqual(len(fund["readiness_checklist"]["items"]), 8)

    def test_program_mode_bundles_integrity(self) -> None:
        for slug in PLAYBOOK_SLUGS:
            with self.subTest(slug=slug):
                src = REPO_ROOT / "config" / "knowledgebase" / f"{slug}.json"
                mirror = REPO_ROOT / "site" / "assets" / "data" / f"kb-{slug}.json"
                self.assertEqual(src.read_bytes().replace(b"\r\n", b"\n"), mirror.read_bytes())
                data = json.loads(src.read_text(encoding="utf-8"))
                self.assertEqual(data["slug"], slug)
                self.assertEqual(len(data["core_modules"]), 8)
                self.assertEqual(len(data["translator"]), 6)
                self.assertEqual(len(data["self_assessment"]["tiers"]), 3)
                self.assertEqual(
                    [q["id"] for q in data["self_assessment"]["questions"]],
                    [f"q{i}" for i in range(1, 11)],
                )
                self.assertEqual(len(data["vendor_audit"]["infrastructure_items"]), 9)
                self.assertEqual(len(data["vendor_audit"]["roles"]), 3)
                self.assertEqual(len(data["vendor_audit"]["contract_clauses"]), 6)
                self.assertEqual(len(data["vendor_audit"]["vendor_register"]), 7)
                self.assertEqual(len(data["breach_playbook"]["steps"]), 4)
                self.assertGreaterEqual(len(data["templates"]), 4)
                self.assertGreaterEqual(len(data["legal_matrix"]), 10)
                self.assertGreaterEqual(len(data["decisions"]), 4)
                self.assertGreaterEqual(len(data["sources"]), 12)
                self.assertIsInstance(data.get("labels"), dict)
                funding = data["funding"]
                self.assertEqual(funding["mode"], "programs")
                self.assertEqual(funding["awards"], [])
                self.assertEqual(funding["provinces"], [])
                self.assertGreaterEqual(len(funding["programs"]), 5)
                fsum = funding["summary"]
                self.assertEqual(fsum["programs_total"], len(funding["programs"]))
                self.assertEqual(fsum["policies_count"], len(funding["policies"]))
                self.assertEqual(fsum["opportunities_count"], len(funding["opportunities"]))
                self.assertEqual(fsum["sources_count"], len(data["sources"]))

    def test_sector_cross_links(self) -> None:
        for sector_slug, kb_url in SECTOR_LINKS.items():
            with self.subTest(sector=sector_slug):
                html = (REPO_ROOT / "site" / "sectors" / sector_slug / "index.html").read_text(
                    encoding="utf-8"
                )
                self.assertIn(f'href="{kb_url}"', html)
                self.assertIn(f'href="/knowledge/registries/#sector={sector_slug}"', html)
                self.assertIn(f'href="/knowledge/funding/#sector={sector_slug}"', html)
        hc_html = (REPO_ROOT / "site" / "sectors" / "healthcare" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Medical IT, PHIPA", hc_html)

    def test_generated_pages_have_noscript_and_no_inline_code(self) -> None:
        rels = ["site/knowledge/index.html"] + [f"site/knowledge/{s}/index.html" for s in ACTIVE_SLUGS]
        for rel in rels:
            with self.subTest(page=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn("<noscript>", text)
                self.assertIn('<script src="/assets/js/knowledge.js?v=5" defer></script>', text)
                self.assertNotIn("style=", text)
                if rel != "site/knowledge/index.html":
                    self.assertIn("data-kb-title=", text)
                if rel not in ("site/knowledge/index.html", "site/knowledge/medical-it/index.html"):
                    self.assertNotIn("0 matching award(s)", text)
                    self.assertNotIn("btn_live_sector", text)

    def test_cycle9_validation_aria_current_footer_and_atomic_writes(self) -> None:
        # 1. Hub meta description no longer claims published playbooks are "planned editions", and footer includes /intelligence/.
        hub_html = (REPO_ROOT / "site" / "knowledge" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("planned editions", hub_html.lower())
        self.assertIn('id="nav-knowledge" href="/knowledge/" class="nav-link" data-i18n="nav_knowledge" aria-current="page"', hub_html)
        self.assertIn('<a href="/intelligence/" data-i18n="nav_intelligence">Intelligence</a>', hub_html)

        # 2. All 9 child pages have exactly ONE aria-current="page" (on #bc-kb-current), aria-current="true" on #nav-knowledge and #kb-bar chip, and /intelligence/ in footer.
        for slug in ACTIVE_SLUGS:
            with self.subTest(child=slug):
                child_html = (REPO_ROOT / "site" / "knowledge" / slug / "index.html").read_text(encoding="utf-8")
                self.assertEqual(child_html.count('aria-current="page"'), 1)
                self.assertIn('id="bc-kb-current"', child_html)
                self.assertIn(f'href="/knowledge/{slug}/" aria-current="page"', child_html)
                self.assertIn(
                    'id="nav-knowledge" href="/knowledge/" class="nav-link" data-i18n="nav_knowledge" aria-current="true"',
                    child_html,
                )
                self.assertIn(f'class="edition-chip" href="/knowledge/{slug}/" aria-current="true"', child_html)
                self.assertIn('<a href="/intelligence/" data-i18n="nav_intelligence">Intelligence</a>', child_html)

        # 3. _validate_guide_bundle rejects malformed playbook bundles (missing core_modules, bad funding.summary counts).
        med = json.loads((REPO_ROOT / "config" / "knowledgebase" / "medical-it.json").read_text(encoding="utf-8"))
        build_knowledgebase._validate_guide_bundle(med, "medical-it")
        bad_mods = json.loads(json.dumps(med))
        bad_mods["core_modules"] = bad_mods["core_modules"][:3]
        with self.assertRaises(ValueError) as ctx_mod:
            build_knowledgebase._validate_guide_bundle(bad_mods, "medical-it")
        self.assertIn("core_modules", str(ctx_mod.exception))

        fin = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "financial-services.json").read_text(encoding="utf-8")
        )
        build_knowledgebase._validate_guide_bundle(fin, "financial-services")
        bad_sum = json.loads(json.dumps(fin))
        bad_sum["funding"]["summary"]["programs_total"] = 999
        with self.assertRaises(ValueError) as ctx_sum:
            build_knowledgebase._validate_guide_bundle(bad_sum, "financial-services")
        self.assertIn("programs_total", str(ctx_sum.exception))

        # 4. kb_cfg URL & sector_url validation rejects http:// / IP URLs and mismatched sector_url.
        kb_cfg = json.loads((REPO_ROOT / "config" / "knowledgebase.json").read_text(encoding="utf-8"))
        bad_url_cfg = json.loads(json.dumps(kb_cfg))
        bad_url_cfg["url"] = "http://insecure.example/kb"
        with self.assertRaises(ValueError) as ctx_url:
            build_knowledgebase.validate_configs(bad_url_cfg, REPO_ROOT)
        self.assertIn("Unsafe URL", str(ctx_url.exception))

        bad_sec_cfg = json.loads(json.dumps(kb_cfg))
        bad_sec_cfg["industries"][2]["sector_url"] = "/sectors/financial-services/"
        with self.assertRaises(ValueError) as ctx_sec:
            build_knowledgebase.validate_configs(bad_sec_cfg, REPO_ROOT)
        self.assertIn("sector_url", str(ctx_sec.exception))

        # 5. CRLF rejection in source JSON configs (E11) and sitemap.xml active route verification.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crlf_path = root / "config" / "knowledgebase.json"
            crlf_path.parent.mkdir(parents=True, exist_ok=True)
            crlf_path.write_bytes(b'{\r\n  "schema_version": 1\r\n}\r\n')
            with self.assertRaises(ValueError) as ctx_crlf:
                build_knowledgebase.build_outputs(root)
            self.assertIn("CRLF", str(ctx_crlf.exception))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config" / "knowledgebase").mkdir(parents=True, exist_ok=True)
            (root / "config" / "knowledgebase.json").write_bytes(
                (REPO_ROOT / "config" / "knowledgebase.json").read_bytes()
            )
            for bfile in (REPO_ROOT / "config" / "knowledgebase").glob("*.json"):
                (root / "config" / "knowledgebase" / bfile.name).write_bytes(bfile.read_bytes())
            sm_text = (REPO_ROOT / "site" / "sitemap.xml").read_text(encoding="utf-8")
            missing_fin_sm = sm_text.replace("https://eyeeh.ca/knowledge/financial-services/", "https://eyeeh.ca/other/")
            build_knowledgebase._atomic_write_bytes(
                root / "site" / "sitemap.xml", missing_fin_sm.encode("utf-8")
            )
            with self.assertRaises(ValueError) as ctx_sm:
                build_knowledgebase.validate_configs(kb_cfg, root)
            self.assertIn("sitemap.xml", str(ctx_sm.exception))

            # Atomic write leaves zero leftover .tmp files in parent directory.
            target_out = root / "site" / "knowledge" / "index.html"
            build_knowledgebase._atomic_write_bytes(target_out, b"<!DOCTYPE html>\n")
            self.assertEqual(target_out.read_bytes(), b"<!DOCTYPE html>\n")
            leftovers = list(target_out.parent.glob("*.tmp"))
            self.assertEqual(leftovers, [])

    def test_wave2_updated_at_parity_govdata_footer_and_registries_copy(self) -> None:
        kb_cfg = json.loads((REPO_ROOT / "config" / "knowledgebase.json").read_text(encoding="utf-8"))
        bad_date_cfg = json.loads(json.dumps(kb_cfg))
        bad_date_cfg["industries"][2]["updated_at"] = "2026-01-01"
        with self.assertRaises(ValueError) as ctx_dt:
            build_knowledgebase.validate_configs(bad_date_cfg, REPO_ROOT)
        self.assertIn("updated_at mismatch", str(ctx_dt.exception))

        rels = ["site/knowledge/index.html"] + [f"site/knowledge/{s}/index.html" for s in ACTIVE_SLUGS]
        for rel in rels:
            with self.subTest(page=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn('href="/assets/css/eyeeh.css?v=16"', text)
                self.assertIn('href="/assets/css/editions.css?v=4"', text)
                self.assertIn('href="/assets/css/knowledge.css?v=4"', text)
                self.assertIn('id="footer-govdata-link" href="https://govdata.eyeeh.ca"', text)

        reg_html = (REPO_ROOT / "site" / "knowledge" / "registries" / "index.html").read_text(encoding="utf-8")
        self.assertIn("2 official federal and 13 provincial/territorial corporate registries (15 total)", reg_html)
        self.assertIn("Corporate Registries (2 Fed + 13 PT)", reg_html)


if __name__ == "__main__":
    unittest.main()
