"""
hijack.py — BGP Hijack Detection Module

Detects two primary hijack patterns without any REST API:
  1. Multiple-origin (MOAS) hijack — same prefix from >1 ASN
  2. Sub-prefix hijack            — more-specific from a different ASN

Whois sources used:
  riswhois.ripe.net:43          — RIPE RIS routing state (20+ global vantage points)
  route-views.routeviews.org:43 — RouteViews looking glass
"""

import ipaddress
from modules.base import BaseModule


class HijackModule(BaseModule):

    name = "hijack"

    def run(self) -> list[dict]:
        findings = []
        prefix   = self.target.get("prefix")
        asn      = self.target.get("asn")

        if not prefix:
            return findings

        findings.extend(self._check_moas(prefix, asn))
        findings.extend(self._check_subprefix(prefix, asn))
        return findings

    # ------------------------------------------------------------------ #
    # Check 1: MOAS — Multiple Origin AS                                  #
    # ------------------------------------------------------------------ #

    def _check_moas(self, prefix: str, asn: int) -> list[dict]:
        """Detect if multiple ASNs are currently originating the same prefix."""
        try:
            origins = self._fetch_all_origins(prefix)
        except Exception as e:
            return [self._finding(
                severity    = "INFO",
                title       = f"MOAS check could not complete for {prefix}",
                description = f"Whois query failed: {e}",
                evidence    = {"error": str(e), "prefix": prefix},
            )]

        if not origins:
            return [self._finding(
                severity    = "INFO",
                title       = f"No routing data available for MOAS check on {prefix}",
                description = "RIPE RIS returned no route data for this prefix.",
                evidence    = {"prefix": prefix},
            )]

        unique_asns = sorted(set(o["asn"] for o in origins))

        if len(unique_asns) <= 1:
            return [self._finding(
                severity    = "INFO",
                title       = f"No MOAS conflict detected for {prefix}",
                description = f"Only one ASN ({unique_asns}) is originating {prefix}.",
                evidence    = {"prefix": prefix, "origins": unique_asns},
            )]

        rogue    = [a for a in unique_asns if a != asn]
        severity = "CRITICAL" if rogue else "MEDIUM"

        return [self._finding(
            severity    = severity,
            title       = f"MOAS conflict — {len(unique_asns)} ASNs announcing {prefix}",
            description = (
                f"Multiple ASNs are currently originating prefix {prefix}: {unique_asns}. "
                f"Expected origin: AS{asn}. Unexpected additional origins: {rogue}. "
                f"A MOAS (Multiple Origin AS) conflict may indicate a BGP hijack, route leak, "
                f"or multi-homing without coordinated route policy."
            ),
            remediation = (
                "Verify whether each origin ASN is legitimately authorized to announce this prefix. "
                "If unexpected ASNs are present, contact those ASNs and your upstream providers. "
                "Implement RPKI ROAs and IRR filters to prevent unauthorized origination."
            ),
            evidence = {
                "prefix":          prefix,
                "expected_asn":    asn,
                "all_origins":     unique_asns,
                "unexpected_asns": rogue,
                "raw_routes":      origins,
            },
        )]

    # ------------------------------------------------------------------ #
    # Check 2: Sub-prefix hijack                                          #
    # ------------------------------------------------------------------ #

    def _check_subprefix(self, prefix: str, asn: int) -> list[dict]:
        """
        Detect more-specific sub-prefixes announced by a different ASN.
        A rogue /24 beats a legitimate /20 in BGP best-path selection.
        """
        try:
            all_routes = self._fetch_all_routes_in_block(prefix)
        except Exception:
            return []

        try:
            target_net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return []

        suspicious = []
        for route in all_routes:
            try:
                route_net = ipaddress.ip_network(route["prefix"], strict=False)
                route_asn = route["asn"]
            except (ValueError, KeyError):
                continue

            is_subprefix     = route_net.subnet_of(target_net) and route_net != target_net
            is_different_asn = route_asn != asn

            if is_subprefix and is_different_asn:
                suspicious.append({
                    "sub_prefix": route["prefix"],
                    "origin_asn": route_asn,
                })

        if not suspicious:
            return [self._finding(
                severity    = "INFO",
                title       = f"No sub-prefix hijack pattern detected for {prefix}",
                description = f"No unexpected more-specific prefixes found under {prefix}.",
                evidence    = {"prefix": prefix, "routes_checked": len(all_routes)},
            )]

        findings = []
        for hit in suspicious:
            findings.append(self._finding(
                severity    = "CRITICAL",
                title       = f"Sub-prefix hijack pattern: {hit['sub_prefix']} by AS{hit['origin_asn']}",
                description = (
                    f"A more-specific prefix {hit['sub_prefix']} is being announced by "
                    f"AS{hit['origin_asn']}, different from the expected origin AS{asn} "
                    f"of the covering prefix {prefix}. BGP routers prefer the more-specific "
                    f"route, diverting traffic to AS{hit['origin_asn']}. "
                    f"This is a classic sub-prefix hijack pattern."
                ),
                remediation = (
                    f"Investigate whether AS{hit['origin_asn']} has legitimate authority over "
                    f"{hit['sub_prefix']}. If not, notify the originating network and your upstream "
                    f"providers. Register RPKI ROAs for all sub-prefixes you legitimately own. "
                    f"Consider announcing your own more-specific prefixes to compete with the hijacker."
                ),
                evidence = {
                    "covering_prefix": prefix,
                    "covering_asn":    asn,
                    "hijack_prefix":   hit["sub_prefix"],
                    "hijack_asn":      hit["origin_asn"],
                },
            ))
        return findings

    # ------------------------------------------------------------------ #
    # Data fetchers                                                        #
    # ------------------------------------------------------------------ #

    def _fetch_all_origins(self, prefix: str) -> list[dict]:
        """
        Get all currently observed (prefix, asn) pairs from RIPE RIS whois.
        Returns only exact matches for the queried prefix.
        """
        raw    = self._riswhois_routes(prefix)
        result = []
        import ipaddress as _ip

        try:
            target_net = _ip.ip_network(prefix, strict=False)
        except ValueError:
            return result

        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                route_net = _ip.ip_network(parts[1], strict=False)
                if route_net == target_net:          # exact match only for MOAS
                    asn = int(parts[-1].lstrip("AS"))
                    result.append({"prefix": parts[1], "asn": asn})
            except (ValueError, IndexError):
                continue
        return result

    def _fetch_all_routes_in_block(self, prefix: str) -> list[dict]:
        """
        Get all routes (including sub-prefixes) visible inside a block.
        Uses both RIPE RIS and RouteViews for wider coverage.
        """
        routes = []
        seen   = set()

        # Source 1: RIPE RIS (covers the full prefix block with -M flag)
        try:
            raw = self._riswhois_routes(prefix)
            for entry in self._parse_origins_from_riswhois(raw):
                key = (entry["prefix"], entry["asn"])
                if key not in seen:
                    seen.add(key)
                    routes.append(entry)
        except Exception:
            pass

        # Source 2: RouteViews looking glass
        try:
            raw   = self._routeviews_bgp(prefix)
            paths = self._parse_routeviews_origins(raw, prefix)
            for entry in paths:
                key = (entry["prefix"], entry["asn"])
                if key not in seen:
                    seen.add(key)
                    routes.append(entry)
        except Exception:
            pass

        return routes

    def _parse_routeviews_origins(self, raw: str, queried_prefix: str) -> list[dict]:
        """
        Extract (prefix, origin_asn) pairs from RouteViews whois output.
        RouteViews returns IOS-style 'show ip bgp' text.
        """
        import ipaddress as _ip
        result = []
        current_prefix = None

        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("%"):
                continue

            # Lines like: "BGP routing table entry for 8.8.8.0/24, version 99"
            if "BGP routing table entry for" in stripped:
                part = stripped.split("for")[-1].strip()
                # Strip trailing ", version N" or any non-CIDR suffix
                part = part.split(",")[0].strip()
                try:
                    _ip.ip_network(part, strict=False)
                    current_prefix = part
                except ValueError:
                    current_prefix = None
                continue

            # AS path lines: sequences of integers (last = origin)
            tokens = stripped.split()
            if current_prefix and len(tokens) >= 1 and all(t.isdigit() for t in tokens):
                try:
                    origin_asn = int(tokens[-1])
                    result.append({"prefix": current_prefix, "asn": origin_asn})
                except (ValueError, IndexError):
                    pass

        return result