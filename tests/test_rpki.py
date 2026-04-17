"""
tests/test_rpki.py — Unit tests for modules/rpki.py

Tests cover:
  - IRR route object parsing
  - ASN match / mismatch logic
  - rpki-client JSON result processing
  - RPKI validity derivation (valid / invalid / not-found)
  - Finding severity mapping
"""

import sys
import os
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.rpki import RPKIModule


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _module(prefix="8.8.8.0/24", asn=15169):
    target = {"prefix": prefix, "asn": asn}
    return RPKIModule(target, timeout=5, verbose=False)


# ---------------------------------------------------------------------------
# _parse_route_objects
# ---------------------------------------------------------------------------

WHOIS_ROUTE_OBJECT = """\
route:          8.8.8.0/24
origin:         AS15169
descr:          Google LLC
source:         ARIN

route:          8.8.4.0/24
origin:         AS15169
descr:          Google LLC - secondary
source:         ARIN
"""

WHOIS_WRONG_ORIGIN = """\
route:          8.8.8.0/24
origin:         AS64512
descr:          Hijacker Inc
source:         RIPE
"""


class TestParseRouteObjects(unittest.TestCase):

    def test_parses_valid_object(self):
        mod     = _module()
        objects = mod._parse_route_objects(WHOIS_ROUTE_OBJECT)
        self.assertEqual(len(objects), 2)
        self.assertEqual(objects[0]["origin"], "15169")
        self.assertEqual(objects[0]["prefix"], "8.8.8.0/24")

    def test_strips_AS_prefix_from_origin(self):
        raw = "route: 1.2.3.0/24\norigin: AS12345\nsource: RIPE\n\n"
        mod = _module()
        objs = mod._parse_route_objects(raw)
        self.assertEqual(objs[0]["origin"], "12345")

    def test_empty_input(self):
        mod = _module()
        self.assertEqual(mod._parse_route_objects(""), [])

    def test_comments_ignored(self):
        raw = "% This is a comment\nroute: 1.0.0.0/8\norigin: AS1\nsource: ARIN\n\n"
        mod = _module()
        objs = mod._parse_route_objects(raw)
        self.assertEqual(len(objs), 1)


# ---------------------------------------------------------------------------
# _derive_status_from_roas (rpki-client path)
# ---------------------------------------------------------------------------

class TestDeriveStatusFromRoas(unittest.TestCase):

    def _roa(self, asn, prefix, max_len):
        return {"asn": str(asn), "prefix": prefix, "maxLength": max_len}

    def test_valid_exact_match(self):
        mod  = _module("8.8.8.0/24", 15169)
        roas = [self._roa(15169, "8.8.8.0/24", 24)]
        self.assertEqual(mod._derive_status_from_roas(roas, 15169, "8.8.8.0/24"), "valid")

    def test_valid_covering_roa(self):
        # ROA covers /20, maxLength 24 — a /24 sub-prefix should match
        mod  = _module("8.8.8.0/24", 15169)
        roas = [self._roa(15169, "8.8.0.0/20", 24)]
        self.assertEqual(mod._derive_status_from_roas(roas, 15169, "8.8.8.0/24"), "valid")

    def test_invalid_wrong_asn(self):
        mod  = _module("8.8.8.0/24", 15169)
        roas = [self._roa(64512, "8.8.8.0/24", 24)]
        self.assertEqual(mod._derive_status_from_roas(roas, 15169, "8.8.8.0/24"), "invalid")

    def test_not_found_empty_roas(self):
        mod = _module()
        self.assertEqual(mod._derive_status_from_roas([], 15169, "8.8.8.0/24"), "not-found")

    def test_not_found_no_covering_roa(self):
        mod  = _module()
        roas = [self._roa(15169, "1.2.3.0/24", 24)]  # completely different prefix
        self.assertEqual(mod._derive_status_from_roas(roas, 15169, "8.8.8.0/24"), "not-found")

    def test_prefix_too_specific_exceeds_max_length(self):
        # ROA covers /20 with maxLength 24, but we query a /25
        mod  = _module("8.8.8.0/25", 15169)
        roas = [self._roa(15169, "8.8.0.0/20", 24)]
        self.assertEqual(mod._derive_status_from_roas(roas, 15169, "8.8.8.0/25"), "not-found")


# ---------------------------------------------------------------------------
# _check_via_irr_whois  — high-level finding logic
# ---------------------------------------------------------------------------

class TestCheckViaIRRWhois(unittest.TestCase):

    @patch.object(RPKIModule, "_fetch_irr_route_objects", return_value=[])
    def test_no_irr_objects_is_high(self, _mock):
        mod     = _module()
        finding = mod._check_via_irr_whois("8.8.8.0/24", 15169)
        self.assertEqual(finding["severity"], "HIGH")
        self.assertIn("No ROA", finding["title"])

    @patch.object(RPKIModule, "_fetch_irr_route_objects",
                  return_value=[{"prefix": "8.8.8.0/24", "origin": "64512",
                                 "description": "", "source": "RIPE"}])
    def test_wrong_origin_is_critical(self, _mock):
        mod     = _module()
        finding = mod._check_via_irr_whois("8.8.8.0/24", 15169)
        self.assertEqual(finding["severity"], "CRITICAL")

    @patch.object(RPKIModule, "_fetch_irr_route_objects",
                  return_value=[{"prefix": "8.8.8.0/24", "origin": "15169",
                                 "description": "Google", "source": "ARIN"}])
    def test_matching_origin_is_info(self, _mock):
        mod     = _module()
        finding = mod._check_via_irr_whois("8.8.8.0/24", 15169)
        self.assertEqual(finding["severity"], "INFO")


# ---------------------------------------------------------------------------
# _build_finding  — rpki-client path severity mapping
# ---------------------------------------------------------------------------

class TestBuildFinding(unittest.TestCase):

    def test_not_found_severity(self):
        mod = _module()
        f   = mod._build_finding("not-found", "8.8.8.0/24", 15169, [], "rpki-client")
        self.assertEqual(f["severity"], "HIGH")

    def test_invalid_severity(self):
        mod = _module()
        f   = mod._build_finding("invalid", "8.8.8.0/24", 15169, [], "rpki-client")
        self.assertEqual(f["severity"], "CRITICAL")

    def test_valid_severity(self):
        mod = _module()
        f   = mod._build_finding("valid", "8.8.8.0/24", 15169, [], "rpki-client")
        self.assertEqual(f["severity"], "INFO")


# ---------------------------------------------------------------------------
# run() — missing prefix/asn guard
# ---------------------------------------------------------------------------

class TestRun(unittest.TestCase):

    def test_no_prefix_returns_empty(self):
        mod = RPKIModule({"prefix": None, "asn": None})
        self.assertEqual(mod.run(), [])

    @patch.object(RPKIModule, "_try_rpki_client", return_value=None)
    @patch.object(RPKIModule, "_fetch_irr_route_objects",
                  return_value=[{"prefix": "8.8.8.0/24", "origin": "15169",
                                 "description": "", "source": "ARIN"}])
    def test_run_returns_findings(self, _mock_irr, _mock_rpki):
        mod      = _module()
        findings = mod.run()
        self.assertGreater(len(findings), 0)
        for f in findings:
            self.assertIn("severity", f)
            self.assertIn("title",    f)


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)