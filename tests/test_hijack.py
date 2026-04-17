"""
tests/test_hijack.py — Unit tests for modules/hijack.py

Tests cover:
  - MOAS (Multiple Origin AS) detection
  - Sub-prefix hijack detection
  - RIPE RIS whois response parsing
  - RouteViews origin parsing
  - Edge cases: empty data, single ASN, expected ASN present
"""

import sys
import os
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.hijack import HijackModule


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _module(prefix="8.8.8.0/24", asn=15169):
    return HijackModule({"prefix": prefix, "asn": asn}, timeout=5, verbose=False)


# ---------------------------------------------------------------------------
# _fetch_all_origins  parsing
# ---------------------------------------------------------------------------

RIS_EXACT_MATCH = """\
% RIPE RIS data
*  8.8.8.0/24          15169
*  8.8.8.0/24          15169
"""

RIS_MOAS = """\
% RIPE RIS data
*  8.8.8.0/24          15169
*  8.8.8.0/24          64512
"""

RIS_SUBPREFIX = """\
% RIPE RIS data
*  8.8.8.0/24          15169
*  8.8.8.0/25          64512
"""


class TestFetchAllOrigins(unittest.TestCase):

    @patch.object(HijackModule, "_riswhois_routes", return_value=RIS_EXACT_MATCH)
    def test_single_asn_returned(self, _mock):
        mod     = _module()
        origins = mod._fetch_all_origins("8.8.8.0/24")
        asns    = [o["asn"] for o in origins]
        self.assertEqual(len(set(asns)), 1)
        self.assertIn(15169, asns)

    @patch.object(HijackModule, "_riswhois_routes", return_value=RIS_MOAS)
    def test_moas_two_asns_returned(self, _mock):
        mod     = _module()
        origins = mod._fetch_all_origins("8.8.8.0/24")
        asns    = set(o["asn"] for o in origins)
        self.assertIn(15169, asns)
        self.assertIn(64512, asns)

    @patch.object(HijackModule, "_riswhois_routes", return_value="% no data\n")
    def test_empty_response_returns_empty(self, _mock):
        mod     = _module()
        origins = mod._fetch_all_origins("8.8.8.0/24")
        self.assertEqual(origins, [])

    @patch.object(HijackModule, "_riswhois_routes", side_effect=Exception("timeout"))
    def test_exception_propagates(self, _mock):
        mod = _module()
        with self.assertRaises(Exception):
            mod._fetch_all_origins("8.8.8.0/24")


# ---------------------------------------------------------------------------
# _check_moas
# ---------------------------------------------------------------------------

class TestCheckMOAS(unittest.TestCase):

    @patch.object(HijackModule, "_fetch_all_origins",
                  return_value=[{"prefix": "8.8.8.0/24", "asn": 15169}])
    def test_no_moas_is_info(self, _mock):
        mod      = _module()
        findings = mod._check_moas("8.8.8.0/24", 15169)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "INFO")

    @patch.object(HijackModule, "_fetch_all_origins", return_value=[])
    def test_no_data_is_info(self, _mock):
        mod      = _module()
        findings = mod._check_moas("8.8.8.0/24", 15169)
        self.assertEqual(findings[0]["severity"], "INFO")

    @patch.object(HijackModule, "_fetch_all_origins",
                  return_value=[
                      {"prefix": "8.8.8.0/24", "asn": 15169},
                      {"prefix": "8.8.8.0/24", "asn": 64512},
                  ])
    def test_moas_with_rogue_is_critical(self, _mock):
        mod      = _module()
        findings = mod._check_moas("8.8.8.0/24", 15169)
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertIn("64512", str(findings[0]["evidence"]["unexpected_asns"]))

    @patch.object(HijackModule, "_fetch_all_origins",
                  return_value=[
                      {"prefix": "8.8.8.0/24", "asn": 15169},
                      {"prefix": "8.8.8.0/24", "asn": 15170},
                  ])
    def test_moas_multiple_unknown_asns_critical(self, _mock):
        mod      = _module()
        findings = mod._check_moas("8.8.8.0/24", 15169)
        self.assertEqual(findings[0]["severity"], "CRITICAL")


# ---------------------------------------------------------------------------
# _check_subprefix
# ---------------------------------------------------------------------------

class TestCheckSubprefix(unittest.TestCase):

    @patch.object(HijackModule, "_fetch_all_routes_in_block",
                  return_value=[{"prefix": "8.8.8.0/24", "asn": 15169}])
    def test_no_subprefix_is_info(self, _mock):
        mod      = _module()
        findings = mod._check_subprefix("8.8.8.0/24", 15169)
        self.assertEqual(findings[0]["severity"], "INFO")

    @patch.object(HijackModule, "_fetch_all_routes_in_block",
                  return_value=[
                      {"prefix": "8.8.8.0/24", "asn": 15169},
                      {"prefix": "8.8.8.0/25", "asn": 64512},   # rogue sub-prefix
                  ])
    def test_rogue_subprefix_is_critical(self, _mock):
        mod      = _module()
        findings = mod._check_subprefix("8.8.8.0/24", 15169)
        severities = [f["severity"] for f in findings]
        self.assertIn("CRITICAL", severities)

    @patch.object(HijackModule, "_fetch_all_routes_in_block",
                  return_value=[
                      {"prefix": "8.8.8.0/24", "asn": 15169},
                      {"prefix": "8.8.8.128/25", "asn": 15169},  # same ASN — legitimate
                  ])
    def test_same_asn_subprefix_not_flagged(self, _mock):
        mod      = _module()
        findings = mod._check_subprefix("8.8.8.0/24", 15169)
        # Only INFO expected — same ASN sub-prefix is not suspicious
        self.assertEqual(findings[0]["severity"], "INFO")

    @patch.object(HijackModule, "_fetch_all_routes_in_block",
                  side_effect=Exception("whois error"))
    def test_exception_returns_empty(self, _mock):
        mod      = _module()
        findings = mod._check_subprefix("8.8.8.0/24", 15169)
        self.assertEqual(findings, [])


# ---------------------------------------------------------------------------
# _parse_routeviews_origins
# ---------------------------------------------------------------------------

RV_OUTPUT = """\
BGP routing table entry for 8.8.8.0/24, version 99
   15169 15169
BGP routing table entry for 8.8.4.0/24, version 100
   15169
"""


class TestParseRouteviewsOrigins(unittest.TestCase):

    def test_parses_origin_asn(self):
        mod     = _module()
        results = mod._parse_routeviews_origins(RV_OUTPUT, "8.8.8.0/24")
        asns    = [r["asn"] for r in results]
        self.assertIn(15169, asns)

    def test_last_asn_in_path_is_origin(self):
        raw = "BGP routing table entry for 1.2.3.0/24, version 1\n   7018 3356 1234\n"
        mod     = _module()
        results = mod._parse_routeviews_origins(raw, "1.2.3.0/24")
        # Last token is origin
        self.assertEqual(results[0]["asn"], 1234)

    def test_empty_output(self):
        mod     = _module()
        results = mod._parse_routeviews_origins("", "8.8.8.0/24")
        self.assertEqual(results, [])


# ---------------------------------------------------------------------------
# run() — no prefix guard
# ---------------------------------------------------------------------------

class TestRun(unittest.TestCase):

    def test_no_prefix_returns_empty(self):
        mod = HijackModule({"prefix": None, "asn": None})
        self.assertEqual(mod.run(), [])

    @patch.object(HijackModule, "_fetch_all_origins",
                  return_value=[{"prefix": "8.8.8.0/24", "asn": 15169}])
    @patch.object(HijackModule, "_fetch_all_routes_in_block",
                  return_value=[{"prefix": "8.8.8.0/24", "asn": 15169}])
    def test_run_returns_findings_list(self, _mock1, _mock2):
        mod      = _module()
        findings = mod.run()
        self.assertIsInstance(findings, list)
        self.assertGreater(len(findings), 0)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)