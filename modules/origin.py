"""
origin.py — Route Origin Validation Module

Cross-checks the announcing ASN against IRR (Internet Routing Registry)
database records using standard WHOIS protocol.

Whois sources used:
  whois.radb.net:43   — RADB (mirrors RIPE, ARIN, APNIC, and others)
  riswhois.ripe.net:43 — RIPE RIS (live routing state from 20+ vantage points)
  whois.ripe.net:43   — RIPE NCC whois database
"""

from modules.base import BaseModule


class OriginModule(BaseModule):

    name = "origin"

    def run(self) -> list[dict]:
        findings = []
        prefix = self.target.get("prefix")
        asn    = self.target.get("asn")

        if not prefix or not asn:
            return findings

        finding = self._check_origin(prefix, asn)
        if finding:
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------ #
    # Core check                                                           #
    # ------------------------------------------------------------------ #

    def _check_origin(self, prefix: str, asn: int) -> dict | None:

        # --- Step 1: Get currently observed origins from RIPE RIS whois ---
        observed_origins = self._get_observed_origins(prefix)

        if observed_origins is None:
            return self._finding(
                severity    = "INFO",
                title       = f"Origin check failed for {prefix}",
                description = "Could not connect to RIPE RIS whois service (riswhois.ripe.net).",
                evidence    = {"prefix": prefix, "asn": asn},
            )

        if not observed_origins:
            return self._finding(
                severity    = "MEDIUM",
                title       = f"No routing origin data found for {prefix}",
                description = (
                    f"RIPE RIS returned no routing data for {prefix}. "
                    f"The prefix may not be globally visible or may have been recently withdrawn."
                ),
                remediation = "Verify the prefix is correctly announced and visible in global routing tables.",
                evidence    = {"prefix": prefix, "asn": asn},
            )

        # --- Step 2: Cross-check with IRR route objects via RADB whois ---
        irr_objects = self._get_irr_objects(prefix)
        irr_asns    = [int(o["origin"]) for o in irr_objects if o.get("origin", "").isdigit()]

        # --- Step 3: Evaluate ---
        if asn not in observed_origins:
            return self._finding(
                severity    = "HIGH",
                title       = f"Origin mismatch — AS{asn} not in observed routing origins for {prefix}",
                description = (
                    f"AS{asn} is not among the ASNs currently observed originating {prefix}. "
                    f"Observed origins: {observed_origins}. "
                    f"This may indicate a BGP hijack, route leak, or stale DNS/BGP data."
                ),
                remediation = (
                    f"Verify that AS{asn} is the legitimate originator of {prefix}. "
                    "Check IRR records at your RIR and ensure route objects are up to date. "
                    "If this AS should not originate this prefix, investigate for a potential hijack."
                ),
                evidence = {
                    "prefix":           prefix,
                    "expected_asn":     asn,
                    "observed_origins": observed_origins,
                    "irr_asns":         irr_asns,
                },
            )

        # Prefix not found in any IRR records — soft warning
        if not irr_objects:
            return self._finding(
                severity    = "LOW",
                title       = f"No IRR route object found for {prefix} / AS{asn}",
                description = (
                    f"AS{asn} is correctly originating {prefix} in the live BGP table, "
                    f"but no route object was found in RADB for this prefix. "
                    f"Missing IRR records allow upstream providers to filter your routes."
                ),
                remediation = (
                    "Register a route object for this prefix in the appropriate IRR database "
                    "(RIPE, ARIN, RADB, etc.). Keeping IRR records accurate helps upstream providers "
                    "apply correct filters and reduces hijack risk."
                ),
                evidence = {
                    "prefix":          prefix,
                    "asn":             asn,
                    "observed_asns":   observed_origins,
                    "irr_objects":     [],
                },
            )

        # ASN found in observed but not registered in IRR — another soft warning
        if irr_asns and asn not in irr_asns:
            return self._finding(
                severity    = "LOW",
                title       = f"IRR mismatch — AS{asn} announces {prefix} but is not in IRR records",
                description = (
                    f"AS{asn} is announcing {prefix} in the live routing table, "
                    f"but IRR records for this prefix authorise different ASNs: {irr_asns}. "
                    f"Inconsistent IRR records weaken route filtering by upstream providers."
                ),
                remediation = (
                    "Update IRR route objects so the authorised origin ASN matches your actual "
                    "BGP announcement. Contact your RIR to create or update the route object."
                ),
                evidence = {
                    "prefix":          prefix,
                    "announcing_asn":  asn,
                    "irr_origin_asns": irr_asns,
                    "observed_origins": observed_origins,
                },
            )

        # All good
        return self._finding(
            severity    = "INFO",
            title       = f"Origin valid — AS{asn} is the observed origin for {prefix}",
            description = (
                f"AS{asn} is observed originating {prefix} and matches IRR route object records."
            ),
            evidence = {
                "prefix":          prefix,
                "asn":             asn,
                "observed_origins": observed_origins,
                "irr_objects":     irr_objects,
            },
        )

    # ------------------------------------------------------------------ #
    # Data fetchers                                                        #
    # ------------------------------------------------------------------ #

    def _get_observed_origins(self, prefix: str) -> list[int] | None:
        """
        Fetch currently observed origin ASNs for a prefix from RIPE RIS whois.
        Returns a list of ASNs, an empty list if none found, or None on error.
        """
        try:
            raw  = self._riswhois_routes(prefix)
            seen = set()
            import ipaddress
            target_net = ipaddress.ip_network(prefix, strict=False)

            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("%"):
                    continue
                parts = line.split()
                if len(parts) < 3:
                    continue
                try:
                    route_net = ipaddress.ip_network(parts[1], strict=False)
                    # Accept exact match or covering prefix
                    if route_net.overlaps(target_net):
                        asn = int(parts[-1].lstrip("AS"))
                        seen.add(asn)
                except (ValueError, IndexError):
                    continue

            return sorted(seen)

        except Exception:
            return None

    def _get_irr_objects(self, prefix: str) -> list[dict]:
        """Fetch IRR route objects for a prefix from RADB."""
        return self._radb_route_objects(prefix)