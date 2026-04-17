"""
tests/test_resolver.py — Unit tests for resolver.py

Tests cover:
  - IP validation
  - Domain resolution (mocked)
  - Cymru whois response parsing
  - RADB prefix list parsing
  - resolve_target dispatch logic
"""

import sys
import os
import unittest
from unittest.mock import patch, MagicMock
import ipaddress

# Make sure the project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from bgp_scanner.resolver import (
    resolve_domain_to_ip,
    resolve_ip_to_prefix_asn,
    resolve_asn_to_prefixes,
    resolve_target,
    ResolverError,
    _validate_ip,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_args(**kwargs):
    """Build a minimal mock args namespace."""
    args = MagicMock()
    args.target = kwargs.get("target", None)
    args.prefix = kwargs.get("prefix", None)
    args.asn    = kwargs.get("asn",    None)
    return args


# ---------------------------------------------------------------------------
# _validate_ip
# ---------------------------------------------------------------------------

class TestValidateIP(unittest.TestCase):

    def test_valid_ipv4(self):
        _validate_ip("8.8.8.8")   # should not raise

    def test_valid_ipv6(self):
        _validate_ip("2001:4860:4860::8888")

    def test_invalid_string(self):
        with self.assertRaises(ResolverError):
            _validate_ip("not-an-ip")

    def test_empty_string(self):
        with self.assertRaises(ResolverError):
            _validate_ip("")


# ---------------------------------------------------------------------------
# resolve_domain_to_ip
# ---------------------------------------------------------------------------

class TestResolveDomainToIP(unittest.TestCase):

    @patch("bgp_scanner.resolver.socket.getaddrinfo")
    def test_returns_first_ipv4(self, mock_gai):
        mock_gai.return_value = [
            (None, None, None, None, ("8.8.8.8", 0)),
            (None, None, None, None, ("8.8.4.4", 0)),
        ]
        ip = resolve_domain_to_ip("dns.google")
        self.assertEqual(ip, "8.8.8.8")

    @patch("bgp_scanner.resolver.socket.getaddrinfo")
    def test_empty_results_raises(self, mock_gai):
        mock_gai.return_value = []
        with self.assertRaises(ResolverError):
            resolve_domain_to_ip("empty.example")

    @patch("bgp_scanner.resolver.socket.getaddrinfo")
    def test_dns_failure_raises(self, mock_gai):
        import socket
        mock_gai.side_effect = socket.gaierror("Name or service not known")
        with self.assertRaises(ResolverError):
            resolve_domain_to_ip("nonexistent.invalid")


# ---------------------------------------------------------------------------
# resolve_ip_to_prefix_asn  (Cymru whois parsing)
# ---------------------------------------------------------------------------

CYMRU_RESPONSE = """\
Bulk mode; whois.cymru.com
AS    | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name
15169 | 8.8.8.8          | 8.8.8.0/24          | US | arin     | 2023-12-01 | GOOGLE, US
"""


class TestResolveIPToPrefixASN(unittest.TestCase):

    @patch("bgp_scanner.resolver._whois", return_value=CYMRU_RESPONSE)
    def test_parses_cymru_response(self, _mock):
        result = resolve_ip_to_prefix_asn("8.8.8.8")
        self.assertEqual(result["asn"],     15169)
        self.assertEqual(result["prefix"],  "8.8.8.0/24")
        self.assertEqual(result["country"], "US")
        self.assertEqual(result["rir"],     "arin")
        self.assertIn("GOOGLE", result["as_name"])

    @patch("bgp_scanner.resolver._whois", return_value="")
    def test_empty_response_raises(self, _mock):
        with self.assertRaises(ResolverError):
            resolve_ip_to_prefix_asn("1.2.3.4")

    @patch("bgp_scanner.resolver._whois")
    def test_socket_error_raises(self, mock_whois):
        mock_whois.side_effect = ResolverError("connection refused")
        with self.assertRaises(ResolverError):
            resolve_ip_to_prefix_asn("8.8.8.8")

    def test_invalid_ip_raises(self):
        with self.assertRaises(ResolverError):
            resolve_ip_to_prefix_asn("not-an-ip")


# ---------------------------------------------------------------------------
# resolve_asn_to_prefixes  (RADB !g query parsing)
# ---------------------------------------------------------------------------

RADB_RESPONSE = """\
A72
8.8.8.0/24 8.8.4.0/24 8.35.192.0/20 8.34.208.0/20
C
"""


class TestResolveASNToPrefixes(unittest.TestCase):

    @patch("bgp_scanner.resolver._whois", return_value=RADB_RESPONSE)
    def test_parses_prefixes(self, _mock):
        prefixes = resolve_asn_to_prefixes(15169)
        cidrs = [p["prefix"] for p in prefixes]
        self.assertIn("8.8.8.0/24", cidrs)
        self.assertIn("8.8.4.0/24", cidrs)

    @patch("bgp_scanner.resolver._whois", return_value=RADB_RESPONSE)
    def test_deduplicates(self, _mock):
        prefixes = resolve_asn_to_prefixes(15169)
        cidrs = [p["prefix"] for p in prefixes]
        self.assertEqual(len(cidrs), len(set(cidrs)))

    @patch("bgp_scanner.resolver._whois", return_value="C\n")
    def test_empty_returns_list(self, _mock):
        prefixes = resolve_asn_to_prefixes(99999)
        self.assertIsInstance(prefixes, list)
        self.assertEqual(len(prefixes), 0)

    @patch("bgp_scanner.resolver._whois", return_value=RADB_RESPONSE)
    def test_each_prefix_is_valid_cidr(self, _mock):
        prefixes = resolve_asn_to_prefixes(15169)
        for p in prefixes:
            ipaddress.ip_network(p["prefix"], strict=False)   # must not raise


# ---------------------------------------------------------------------------
# resolve_target dispatch
# ---------------------------------------------------------------------------

class TestResolveTarget(unittest.TestCase):

    @patch("bgp_scanner.resolver.resolve_asn_to_prefixes",
           return_value=[{"prefix": "8.8.8.0/24", "ip_version": 4, "name": "", "country": ""}])
    def test_asn_input(self, _mock):
        args   = _make_args(asn=15169)
        result = resolve_target(args)
        self.assertEqual(result["input_type"], "asn")
        self.assertEqual(result["asn"],        15169)
        self.assertEqual(result["prefix"],     "8.8.8.0/24")

    @patch("bgp_scanner.resolver.resolve_ip_to_prefix_asn",
           return_value={"ip": "8.8.8.0", "prefix": "8.8.8.0/24",
                         "asn": 15169, "as_name": "GOOGLE", "country": "US", "rir": "arin"})
    def test_prefix_input(self, _mock):
        args   = _make_args(prefix="8.8.8.0/24")
        result = resolve_target(args)
        self.assertEqual(result["input_type"], "prefix")
        self.assertEqual(result["prefix"],     "8.8.8.0/24")

    @patch("bgp_scanner.resolver.resolve_ip_to_prefix_asn",
           return_value={"ip": "8.8.8.8", "prefix": "8.8.8.0/24",
                         "asn": 15169, "as_name": "GOOGLE", "country": "US", "rir": "arin"})
    def test_ip_input(self, _mock):
        args   = _make_args(target="8.8.8.8")
        result = resolve_target(args)
        self.assertEqual(result["input_type"], "ip")
        self.assertEqual(result["ip"],         "8.8.8.8")

    @patch("bgp_scanner.resolver.resolve_domain_to_ip", return_value="142.250.180.46")
    @patch("bgp_scanner.resolver.resolve_ip_to_prefix_asn",
           return_value={"ip": "142.250.180.46", "prefix": "142.250.0.0/15",
                         "asn": 15169, "as_name": "GOOGLE", "country": "US", "rir": "arin"})
    def test_domain_input(self, _mock_asn, _mock_dns):
        args   = _make_args(target="google.com")
        result = resolve_target(args)
        self.assertEqual(result["input_type"], "domain")
        self.assertEqual(result["domain"],     "google.com")
        self.assertEqual(result["ip"],         "142.250.180.46")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main(verbosity=2)