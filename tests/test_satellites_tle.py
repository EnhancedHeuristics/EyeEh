#!/usr/bin/env python3
"""Unit tests for scripts/sync_satellites_tle.py and committed TLE assets."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import sync_satellites_tle as tle  # noqa: E402

# Real checksum-valid NORAD TLE fixtures for unit verification
ANIK_F2_L1 = "1 28378U 04027A   26360.50000000  .00000100  00000-0  00000-0 0  9995"
ANIK_F2_L2 = "2 28378   0.0450 270.0000 0002000 180.0000 120.0000  1.00271000 82001"

RCM1_L1 = "1 44323U 19033A   26360.50000000  .00001000  00000-0  25000-4 0  9999"
RCM1_L2 = "2 44323  97.7400  45.0000 0001500  90.0000 270.0000 14.89200000400005"

GPS_L1 = "1 48859U 21054A   26360.50000000 -.00000050  00000-0  00000-0 0  9990"
GPS_L2 = "2 48859  55.1000 120.0000 0020000  60.0000 300.0000  2.00563000 40000"


def _fix_checksum(line68: str) -> str:
    base = line68[:68].ljust(68)
    total = sum(int(c) if c.isdigit() else (1 if c == "-" else 0) for c in base)
    return base + str(total % 10)


class TestSatellitesTle(unittest.TestCase):
    def test_checksum_validation(self) -> None:
        l1 = _fix_checksum(ANIK_F2_L1)
        l2 = _fix_checksum(ANIK_F2_L2)
        self.assertTrue(tle.verify_tle_checksum(l1))
        self.assertTrue(tle.verify_tle_checksum(l2))
        bad = l1[:-1] + str((int(l1[-1]) + 1) % 10)
        self.assertFalse(tle.verify_tle_checksum(bad))
        self.assertFalse(tle.verify_tle_checksum("1 28378U short"))

    def test_epoch_and_intl_designator(self) -> None:
        self.assertEqual(tle.parse_tle_epoch(_fix_checksum(ANIK_F2_L1)), "2026-12-26T12:00:00Z")
        self.assertEqual(tle.parse_intl_designator(_fix_checksum(ANIK_F2_L1)), "2004-027A")
        old = _fix_checksum("1 25544U 98067A   98324.50000000  .00000000  00000-0  00000-0 0  9990")
        self.assertTrue(tle.parse_tle_epoch(old).startswith("1998-"))
        self.assertEqual(tle.parse_intl_designator(old), "1998-067A")

    def test_keplerian_elements_regimes(self) -> None:
        geo = tle.compute_keplerian_elements(_fix_checksum(ANIK_F2_L2))
        self.assertEqual(geo["orbit"], "GEO")
        self.assertGreater(float(geo["apogee_km"]), 35000.0)
        self.assertAlmostEqual(float(geo["period_min"]), 1436.1, delta=1.0)

        leo = tle.compute_keplerian_elements(_fix_checksum(RCM1_L2))
        self.assertEqual(leo["orbit"], "LEO")
        self.assertGreater(float(leo["perigee_km"]), 500.0)
        self.assertLess(float(leo["apogee_km"]), 700.0)

        meo = tle.compute_keplerian_elements(_fix_checksum(GPS_L2))
        self.assertEqual(meo["orbit"], "MEO")
        self.assertGreater(float(meo["perigee_km"]), 19000.0)

    def test_classify_spacecraft_and_debris_filter(self) -> None:
        anik = tle.classify_spacecraft("ANIK F2", 28378, {"OWNER": "CA", "OPS_STATUS_CODE": "+", "OBJECT_TYPE": "PAY"})
        assert anik is not None
        self.assertEqual(anik["program_id"], "sat-telesat-anik-f2")
        self.assertEqual(anik["ownership"], "canadian_sovereign")

        ca_misc = tle.classify_spacecraft("EXP-CA-1", 99999, {"OWNER": "CA", "OPS_STATUS_CODE": "+", "OBJECT_TYPE": "PAY"})
        assert ca_misc is not None
        self.assertEqual(ca_misc["program_id"], "sat-ca-other")

        starlink = tle.classify_spacecraft("STARLINK-1234", 50000, None)
        assert starlink is not None
        self.assertEqual(starlink["ownership"], "foreign_ised_approved")
        self.assertEqual(starlink["program_id"], "sat-starlink")

        gps = tle.classify_spacecraft("GPS BIII-5 (PRN 11)", 48859, None)
        assert gps is not None
        self.assertEqual(gps["ownership"], "shared_public_utility")

        self.assertIsNone(tle.classify_spacecraft("ANIK F2 DEB", 90001, None))
        self.assertIsNone(tle.classify_spacecraft("FALCON 9 R/B", 90002, None))
        self.assertIsNone(tle.classify_spacecraft("ANIK F1", 26624, {"OWNER": "CA", "OPS_STATUS_CODE": "D", "OBJECT_TYPE": "PAY"}))

    def test_build_catalog_and_bundles_lf_only(self) -> None:
        recs = [
            (28378, "ANIK F2", _fix_checksum(ANIK_F2_L1), _fix_checksum(ANIK_F2_L2)),
            (44323, "RCM-1", _fix_checksum(RCM1_L1), _fix_checksum(RCM1_L2)),
            (48859, "GPS BIII-5", _fix_checksum(GPS_L1), _fix_checksum(GPS_L2)),
            (50001, "STARLINK-1001", _fix_checksum(RCM1_L1.replace("44323", "50001")), _fix_checksum(RCM1_L2.replace("44323", "50001"))),
        ]
        cat, bundles = tle.build_tle_catalog(recs, {}, None, "2026-12-26T23:00:00Z", "Test", "https://celestrak.org/")
        self.assertEqual(cat["counts"]["total"], 4)
        self.assertEqual(cat["counts"]["canadian_sovereign"], 2)
        self.assertEqual(cat["counts"]["shared_public_utility"], 1)
        self.assertEqual(cat["counts"]["starlink"], 1)
        # Sovereign spacecraft sorted first
        self.assertEqual(cat["spacecraft"][0][5], "canadian_sovereign")
        for fname, text in bundles.items():
            self.assertNotIn("\r", text, f"CRLF in {fname}")
        self.assertEqual(len(tle.parse_tle_text(bundles["canadian-sovereign.tle"])), 2)
        self.assertEqual(len(tle.parse_tle_text(bundles["canadian-business-core.tle"])), 3)
        self.assertEqual(len(tle.parse_tle_text(bundles["starlink.tle"])), 1)
        self.assertEqual(len(tle.parse_tle_text(bundles["all-canadian-ops.tle"])), 4)

    def test_committed_tle_assets_valid(self) -> None:
        json_path = REPO_ROOT / "site" / "assets" / "data" / "satellites-tle.json"
        tle_dir = REPO_ROOT / "site" / "assets" / "data" / "tle"
        tle.check_outputs(json_path, tle_dir)
        doc = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertGreaterEqual(doc["counts"]["total"], 100)
        self.assertGreaterEqual(doc["counts"]["canadian_sovereign"], 15)
        rows = doc["spacecraft"]
        self.assertEqual([r for r in rows if tle.NON_PAYLOAD_RE.search(str(r[2]))], [])
        self.assertEqual([r for r in rows if tle.NON_OPERATIONAL_MARKER_RE.search(str(r[2]))], [])
        self.assertEqual([r for r in rows if str(r[7]) < "2026-01-01"], [])
        self.assertGreater(len([r for r in rows if r[3] == "sat-echostar-fleet"]), 0)

    def test_cycle11_epoch_bounds_hughes_rules_http_hardening_and_orphan_check(self) -> None:
        # DOY bounds [1.0, 367.0)
        bad_zero = _fix_checksum("1 28378U 04027A   26000.50000000  .00000100  00000-0  00000-0 0  999")
        bad_high = _fix_checksum("1 28378U 04027A   26367.00000000  .00000100  00000-0  00000-0 0  999")
        with self.assertRaises(ValueError):
            tle.parse_tle_epoch(bad_zero)
        with self.assertRaises(ValueError):
            tle.parse_tle_epoch(bad_high)
        ok_leap = _fix_checksum("1 28378U 04027A   24366.50000000  .00000100  00000-0  00000-0 0  999")
        self.assertEqual(tle.parse_tle_epoch(ok_leap), "2024-12-31T12:00:00Z")

        # Hughes Jupiter vs EchoStar/Spaceway fleet classification
        for name in ("JUPITER 3 (ECHOSTAR 24)", "ECHOSTAR 24", "ECHOSTAR XXIV", "ECHOSTAR 19"):
            cls = tle.classify_spacecraft(name, 91001, None)
            assert cls is not None
            self.assertEqual(cls["program_id"], "sat-hughes-jupiter3", name)
        for name in ("ECHOSTAR 14", "ECHOSTAR 2", "SPACEWAY 3"):
            cls = tle.classify_spacecraft(name, 91002, None)
            assert cls is not None
            self.assertEqual(cls["program_id"], "sat-echostar-fleet", name)
        t1 = tle.classify_spacecraft("ECHOSTAR T1", 33278, None)
        assert t1 is not None
        self.assertEqual(t1["program_id"], "sat-terrestar-t1")

        # URL allowlist, redirect guard, HTTPErrorProcessor, and byte-cap streaming
        for bad_url in (
            "http://celestrak.org/pub/satcat.csv",
            "https://celestrak.org:8443/pub/satcat.csv",
            "https://u:p@celestrak.org/pub/satcat.csv",
            "https://evil.example/satcat.csv",
        ):
            with self.assertRaises(ValueError):
                tle._validate_allowed_https_url(bad_url)

        opener = tle._build_safe_https_opener()
        self.assertTrue(any(isinstance(h, urllib.request.HTTPErrorProcessor) for h in opener.handlers))
        handler = tle._SafeHttpsRedirectHandler()
        req = urllib.request.Request("https://celestrak.org/pub/satcat.csv")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://celestrak.org/next")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/next")

        class _OversizeResp:
            def __init__(self, payload: bytes) -> None:
                self._buf = payload
                self._pos = 0

            def read(self, n: int = -1) -> bytes:
                if self._pos >= len(self._buf):
                    return b""
                chunk = self._buf[self._pos : self._pos + n]
                self._pos += len(chunk)
                return chunk

            def __enter__(self) -> "_OversizeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        fake_opener = mock.Mock()
        fake_opener.open.return_value = _OversizeResp(b"A" * 2048)
        with (
            mock.patch.object(tle, "_resolve_and_verify_global_ips", return_value=None),
            mock.patch.object(tle, "_build_safe_https_opener", return_value=fake_opener),
        ):
            with self.assertRaises(ValueError):
                tle._http_get_text("https://celestrak.org/pub/satcat.csv", max_bytes=1024)

        # Orphan program_id rejection in check_outputs
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            atlas_tmp = tdir / "atlas.json"
            atlas_tmp.write_text(json.dumps({"satellites": [{"id": "sat-telesat-anik-f2"}]}), encoding="utf-8")
            with self.assertRaises(AssertionError):
                tle.check_outputs(
                    REPO_ROOT / "site" / "assets" / "data" / "satellites-tle.json",
                    REPO_ROOT / "site" / "assets" / "data" / "tle",
                    atlas_tmp,
                )

    def test_wave2_debris_stale_epoch_url_dns_and_cr_hardening(self) -> None:
        # 1. AKM debris and [-] non-operational markers are rejected
        self.assertIsNone(tle.classify_spacecraft("INTELSAT 901 AKM", 91100, None))
        self.assertIsNone(tle.classify_spacecraft("ANIK F1 [-]", 91101, None))
        self.assertIsNone(tle.classify_spacecraft("GALAXY 11 [ - ]", 91102, None))

        # 2. Stale TLE epoch (> 45 days) dropped when SATCAT is absent, kept when SATCAT active or cutoff disabled
        stale_l1 = _fix_checksum("1 28378U 04027A   25001.50000000  .00000100  00000-0  00000-0 0  999")
        fresh_l1 = _fix_checksum(RCM1_L1)
        recs = [
            (28378, "ANIK F2", stale_l1, _fix_checksum(ANIK_F2_L2)),
            (44323, "RCM-1", fresh_l1, _fix_checksum(RCM1_L2)),
        ]
        cat_filtered, _ = tle.build_tle_catalog(
            recs, {}, None, "2026-12-26T23:00:00Z", "Test", "https://celestrak.org/"
        )
        self.assertEqual([r[0] for r in cat_filtered["spacecraft"]], [44323])

        cat_disabled, _ = tle.build_tle_catalog(
            recs, {}, None, "2026-12-26T23:00:00Z", "Test", "https://celestrak.org/", max_epoch_age_days=0
        )
        self.assertEqual({r[0] for r in cat_disabled["spacecraft"]}, {28378, 44323})

        cat_satcat, _ = tle.build_tle_catalog(
            recs,
            {"28378": {"OWNER": "CA", "OPS_STATUS_CODE": "+", "OBJECT_TYPE": "PAY"}},
            None,
            "2026-12-26T23:00:00Z",
            "Test",
            "https://celestrak.org/",
        )
        self.assertEqual({r[0] for r in cat_satcat["spacecraft"]}, {28378, 44323})

        # 3. URL control/whitespace/backslash rejection
        for bad_url in (
            "https://celestrak.org/pub/satcat.csv\r\nX-Injected: 1",
            "https://celestrak.org/pub/satcat.csv bad",
            "https://celestrak.org\\pub\\satcat.csv",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    tle._validate_allowed_https_url(bad_url)

        # 4. DNS global-IP verifier rejects non-global IPs and redirect handler enforces it
        for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "fd00::1"):
            with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", (bad_ip, 443))]):
                with self.assertRaises(ValueError):
                    tle._resolve_and_verify_global_ips("celestrak.org")

        handler = tle._SafeHttpsRedirectHandler(verify_dns=True)
        req = urllib.request.Request("https://celestrak.org/pub/satcat.csv")
        with mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaises(urllib.error.URLError):
                handler.redirect_request(req, None, 302, "Found", {}, "https://celestrak.org/next")

        # 5. Bare CR rejection in check_outputs
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            cr_json = tdir / "satellites-tle.json"
            cr_json.write_bytes(b'{"schema_version":1}\r')
            with self.assertRaises(AssertionError):
                tle.check_outputs(cr_json, tdir)


if __name__ == "__main__":
    unittest.main()
