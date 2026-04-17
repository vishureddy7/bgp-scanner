"""
bogon.py — Bogon / Reserved Prefix Detection Module

Detects if the target prefix is a private, reserved, or documentation range
being announced in the public BGP routing table — a clear misconfiguration.
All checks are performed locally against known bogon ranges. No network calls
are made by this module.

References:
  RFC 1918 — Private IPv4 ranges
  RFC 6890 — Special-purpose address registry
  RFC 5737 — IPv4 address blocks reserved for documentation
"""

import ipaddress
from modules.base import BaseModule


# Bogon ranges with descriptions
BOGON_RANGES = [
    # RFC 1918 — Private
    ("10.0.0.0/8",         "RFC 1918 private range"),
    ("172.16.0.0/12",      "RFC 1918 private range"),
    ("192.168.0.0/16",     "RFC 1918 private range"),
    # Loopback
    ("127.0.0.0/8",        "Loopback range (RFC 5735)"),
    # Link-local
    ("169.254.0.0/16",     "Link-local range (RFC 3927)"),
    # Documentation
    ("192.0.2.0/24",       "TEST-NET-1 documentation range (RFC 5737)"),
    ("198.51.100.0/24",    "TEST-NET-2 documentation range (RFC 5737)"),
    ("203.0.113.0/24",     "TEST-NET-3 documentation range (RFC 5737)"),
    # Multicast
    ("224.0.0.0/4",        "Multicast range (RFC 5771)"),
    # Reserved / broadcast
    ("240.0.0.0/4",        "Reserved range (RFC 1112)"),
    ("255.255.255.255/32", "Broadcast address"),
    # IANA special
    ("0.0.0.0/8",          "IANA special-purpose (RFC 1122)"),
    ("100.64.0.0/10",      "Shared address space (RFC 6598)"),
    ("192.0.0.0/24",       "IETF Protocol Assignments (RFC 6890)"),
    ("198.18.0.0/15",      "Network devices benchmarking (RFC 2544)"),
    ("192.88.99.0/24",     "6to4 relay anycast deprecated (RFC 7526)"),
]

# Pre-compute network objects for fast local lookup
_BOGON_NETS = [(ipaddress.ip_network(cidr), desc) for cidr, desc in BOGON_RANGES]


class BogonModule(BaseModule):

    name = "bogon"

    def run(self) -> list[dict]:
        findings = []
        for prefix in self._collect_prefixes():
            result = self._check_bogon(prefix)
            if result:
                findings.append(result)
        return findings

    def _collect_prefixes(self) -> list[str]:
        """Gather all prefixes to check from the resolved target."""
        prefixes = []
        if self.target.get("prefix"):
            prefixes.append(self.target["prefix"])
        for p in self.target.get("all_prefixes", []):
            if p.get("prefix") and p["prefix"] not in prefixes:
                prefixes.append(p["prefix"])
        return prefixes

    def _check_bogon(self, prefix: str) -> dict | None:
        """Return a finding if the prefix overlaps a bogon range, else None."""
        try:
            target_net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return None

        for bogon_net, desc in _BOGON_NETS:
            if target_net.overlaps(bogon_net):
                return self._finding(
                    severity    = "HIGH",
                    title       = f"Bogon prefix announced publicly: {prefix}",
                    description = (
                        f"The prefix {prefix} overlaps with a reserved or private address range "
                        f"({bogon_net} — {desc}). This prefix should never appear in the global "
                        f"BGP routing table. Its presence indicates a serious routing misconfiguration "
                        f"or route leak."
                    ),
                    remediation = (
                        f"Remove the announcement of {prefix} from your BGP configuration immediately. "
                        f"Apply bogon filters on all BGP peers using a current bogon list "
                        f"(e.g. from Team Cymru or ARIN). Ensure upstream peers also apply "
                        f"inbound bogon filtering."
                    ),
                    evidence = {
                        "announced_prefix":  prefix,
                        "bogon_range":       str(bogon_net),
                        "bogon_description": desc,
                    },
                    prefix = prefix,
                )

        return None