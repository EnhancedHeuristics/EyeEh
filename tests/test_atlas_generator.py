import json
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import build_atlas

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestAtlasGenerator(unittest.TestCase):
    def test_atlas_config_counts_and_invariants(self) -> None:
        cfg_path = REPO_ROOT / "config" / "atlas.json"
        self.assertTrue(cfg_path.is_file())
        raw_bytes = cfg_path.read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r\n", raw_bytes)

        raw_text = raw_bytes.decode("utf-8")
        cfg = json.loads(raw_text)
        build_atlas.validate_atlas_config(cfg, raw_text)

        self.assertGreaterEqual(len(cfg["facilities"]), 120)
        self.assertGreaterEqual(len(cfg["physical_networks"]), 48)
        self.assertGreaterEqual(len(cfg["satellites"]), 40)
        self.assertEqual(len(cfg["grid_profiles"]), 13)
        self.assertGreaterEqual(len(cfg["corridors"]), 6)
        self.assertGreaterEqual(len(cfg["external_resources"]), 48)

        # Ensure satellite ownership groups, orbits, and key Canadian/business systems exist
        sats = cfg["satellites"]
        self.assertEqual(
            {s["ownership"] for s in sats},
            {"canadian_sovereign", "foreign_ised_approved", "shared_public_utility"},
        )
        self.assertEqual({s["orbit"] for s in sats}, {"LEO", "MEO", "GEO"})
        sat_by_id = {s["id"]: s for s in sats}
        self.assertIn("225", sat_by_id["sat-telesat-lightspeed"]["name"])
        self.assertIn("sat-csa-rcm", sat_by_id)
        self.assertIn("sat-starlink", sat_by_id)
        self.assertIn("sat-oneweb", sat_by_id)
        self.assertIn("sat-gps-waas", sat_by_id)
        self.assertIn("sat-telesat-geo", sat_by_id)
        self.assertIn("sat-ca-other", sat_by_id)
        self.assertIn("sat-echostar-fleet", sat_by_id)
        res_by_id = {r["id"]: r for r in cfg["external_resources"]}
        self.assertIn("res-ised-ca-satellites", res_by_id)
        self.assertIn("res-ised-foreign-fss", res_by_id)
        self.assertIn("res-ised-sms-search", res_by_id)

        # Ensure audited Richmond Hill / Markham / Toronto DC7 / Gatineau OT1 facts are accurate
        by_id = {f["id"]: f for f in cfg["facilities"]}
        self.assertEqual(by_id["on-urbacon-data-centre-solutions-toronto-dc7"]["city"], "Toronto")
        self.assertEqual(by_id["on-centersquare-markham-yyz2"]["power_mw"], 4.3)
        self.assertEqual(by_id["on-centersquare-mississauga-yyz1"]["power_mw"], 3.2)
        self.assertEqual(by_id["qc-equinix-ot1"]["province"], "QC")
        self.assertIn("Gatineau", by_id["qc-equinix-ot1"]["city"])

    def test_build_atlas_check_and_drift_detection(self) -> None:
        self.assertEqual(build_atlas.main(["--check", "--repo-root", str(REPO_ROOT)]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "config" / "atlas.json", root / "config" / "atlas.json")
            self.assertEqual(build_atlas.main(["--repo-root", str(root)]), 0)
            self.assertEqual(build_atlas.main(["--check", "--repo-root", str(root)]), 0)

            # Mutating HTML triggers drift failure
            html_path = root / "site" / "atlas" / "index.html"
            html_path.write_text(html_path.read_text(encoding="utf-8") + "<!-- drift -->\n", encoding="utf-8", newline="\n")
            self.assertNotEqual(build_atlas.main(["--check", "--repo-root", str(root)]), 0)

            # Restore HTML and mutate mirrored JSON -> drift failure
            self.assertEqual(build_atlas.main(["--repo-root", str(root)]), 0)
            json_path = root / "site" / "assets" / "data" / "atlas.json"
            json_path.write_text(json_path.read_text(encoding="utf-8") + " ", encoding="utf-8", newline="\n")
            self.assertNotEqual(build_atlas.main(["--check", "--repo-root", str(root)]), 0)


    def test_e10_footer_atomic_write_and_workflow_guards(self) -> None:
        html_text = (REPO_ROOT / "site" / "atlas" / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="footer-non-affiliation"', html_text)
        self.assertIn("https://github.com/EnhancedHeuristics/EyeEh/blob/main/SECURITY.md", html_text)

        build_src = (REPO_ROOT / "scripts" / "build_atlas.py").read_text(encoding="utf-8")
        self.assertIn("os.replace", build_src)

        wf_text = (REPO_ROOT / ".github" / "workflows" / "tle-sync.yml").read_text(encoding="utf-8")
        self.assertIn("group: pages-deploy-eyeeh-${{ github.ref }}", wf_text)
        self.assertIn("sync_satellites_tle.py --best-effort", wf_text)
        self.assertIn("build_atlas.py --check", wf_text)
        self.assertIn("CLOUDFLARE_API_TOKEN", wf_text)

    def test_wave2_a11y_footer_url_and_cr_hardening(self) -> None:
        html_text = (REPO_ROOT / "site" / "atlas" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="/assets/css/eyeeh.css?v=16"', html_text)
        self.assertIn('href="/assets/css/editions.css?v=4"', html_text)
        self.assertIn('href="/assets/css/knowledge.css?v=4"', html_text)
        self.assertIn('href="/assets/css/atlas.css?v=4"', html_text)
        self.assertIn('src="/assets/js/atlas.js?v=5"', html_text)
        self.assertIn('id="footer-govdata-link" href="https://govdata.eyeeh.ca"', html_text)
        self.assertIn(
            '<strong data-i18n="footer_privacy_label">Privacy:</strong> <span data-i18n="footer_privacy">',
            html_text,
        )
        for tab in ("facilities", "networks", "satellites", "energy_grid", "corridors", "resources"):
            self.assertIn(f'id="tab-{tab}"', html_text)
            self.assertIn(f'aria-controls="panel-{tab}"', html_text)
            self.assertIn(f'id="panel-{tab}" class="atlas-tabpanel" role="tabpanel" aria-labelledby="tab-{tab}" tabindex="0"', html_text)
        self.assertIn('<dialog id="atlas-detail-dialog" class="atlas-dialog" closedby="any"', html_text)

        for bad_url in (
            "https://example.ca/path with space",
            "https://example.ca/path\ninjected",
            "https://example.ca\\path",
            "https://intranet/path",
            "https://foo.localhost/path",
            "https://foo.internal/path",
            "https://foo.home.arpa/path",
            "https://example.ca./path",
            "https://127.1/path",
            "https://0x7f000001/path",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    build_atlas._check_https_url(bad_url, "test")

        build_atlas._check_https_url("https://www.peeringdb.com/fac/1", "test")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir(parents=True)
            raw = (REPO_ROOT / "config" / "atlas.json").read_bytes()
            (root / "config" / "atlas.json").write_bytes(raw.replace(b"\n", b"\r", 1))
            self.assertNotEqual(build_atlas.main(["--check", "--repo-root", str(root)]), 0)


if __name__ == "__main__":
    unittest.main()
