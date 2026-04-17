"""
history.py — Routing Stability & Origin Consistency Module

Without a REST API, true time-series BGP history (e.g. 90-day origin changes)
is not available from standard whois services.

This module instead performs a multi-vantage-point consistency check:
  - Queries RIPE RIS, RouteViews, and RADB simultaneously
  - Flags discrepancies between vantage points (sign of instability / hijack)
  - Checks IRR registration consistency (outdated records = historical change indicator)
  - Detects MOAS across vantage points as a proxy for recent hijack activity

Whois sources used:
  riswhois.ripe.net:43          — RIPE RIS (20+ global vantage points)
  route-views.routeviews.org:43 — RouteViews BGP looking glass
  whois.radb.net:43             — RADB IRR (registered origin)
"""

import ipaddress
from modules.base import BaseModule


class HistoryModule(BaseModule):

    name = "history"

    def run(self) -> list[dict]:
        findings = []
        prefix   = self.target.get("prefix")
        asn      = self.target.get("asn")

        if not prefix:
            return findings

        finding = self._check_consistency(prefix, asn)
        if finding:
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------ #
    # Core check                                                           #
    # ------------------------------------------------------------------ #

    def _check_consistency(self, prefix: str, asn: int) -> dict:
        """
        Multi-vantage-point consistency check as a proxy for routing stability.
        """
        results = {}

        # --- Collect from RIPE RIS ---
        try:
            raw_ris     = self._riswhois_routes(prefix)
            ris_origins = self._parse_origins(raw_ris, prefix)
            results["ripe_ris"] = ris_origins
        except Exception as e:
            results["ripe_ris"] = []
            if self.verbose:
                print(f"    [history] RIS whois failed: {e}")

        # --- Collect from RouteViews ---
        try:
            raw_rv     = self._routeviews_bgp(prefix)
            rv_origins = self._parse_routeviews_origins(raw_rv, prefix)
            results["routeviews"] = rv_origins
        except Exception as e:
            results["routeviews"] = []
            if self.verbose:
                print(f"    [history] RouteViews whois failed: {e}")

        # --- Collect registered origin from RADB IRR ---
        try:
            irr_objects  = self._radb_route_objects(prefix)
            irr_asns     = sorted(set(
                int(o["origin"]) for o in irr_objects
                if o.get("origin", "").isdigit()
            ))
            results["irr_radb"] = irr_asns
        except Exception:
            irr_asns         = []
            results["irr_radb"] = []

        # --- Evaluate consistency ---
        all_observed = set(results.get("ripe_ris", [])) | set(results.get("routeviews", []))

        if not all_observed:
            return self._finding(
                severity    = "INFO",
                title       = f"No routing data available for {prefix}",
                description = (
                    f"Neither RIPE RIS nor RouteViews returned routing data for {prefix}. "
                    f"The prefix may not be globally visible or may be withdrawn."
                ),
                evidence    = {"prefix": prefix, "sources": results},
            )

        issues = []

        # Issue 1: Multiple ASNs currently originating the prefix across vantage points
        if len(all_observed) > 1:
            rogue = sorted(a for a in all_observed if a != asn)
            issues.append(f"Multiple origin ASNs seen across vantage points: {sorted(all_observed)} "
                          f"(unexpected: {rogue})")

        # Issue 2: Currently observed origin differs from IRR-registered origin
        if irr_asns and not all_observed.intersection(set(irr_asns)):
            issues.append(
                f"Observed origin ASNs {sorted(all_observed)} do not match "
                f"IRR-registered origins {irr_asns}. "
                f"This may indicate a recent unauthorized origin change."
            )

        # Issue 3: Expected ASN not observed at all
        if asn and asn not in all_observed:
            issues.append(
                f"Expected origin AS{asn} is not currently observed from any vantage point. "
                f"Only these ASNs are observed: {sorted(all_observed)}."
            )

        # Issue 4: Vantage point disagreement (RIS sees different ASN than RouteViews)
        ris_set = set(results.get("ripe_ris", []))
        rv_set  = set(results.get("routeviews", []))
        if ris_set and rv_set and ris_set != rv_set:
            issues.append(
                f"Vantage point disagreement: RIPE RIS sees AS{ris_set}, "
                f"RouteViews sees AS{rv_set}. "
                f"Inconsistency between vantage points can indicate route instability."
            )

        if not issues:
            return self._finding(
                severity    = "INFO",
                title       = f"Routing appears stable and consistent for {prefix}",
                description = (
                    f"All checked vantage points agree: {prefix} is originated by "
                    f"AS{sorted(all_observed)} and matches IRR records. "
                    f"Note: for time-series history (e.g. 90-day origin changes), "
                    f"consult https://stat.ripe.net or BGPlay manually."
                ),
                evidence    = {"prefix": prefix, "sources": results, "observed_asns": sorted(all_observed)},
            )

        severity = "HIGH" if len(all_observed) > 1 or (asn and asn not in all_observed) else "MEDIUM"

        return self._finding(
            severity    = severity,
            title       = f"Routing inconsistency detected for {prefix} — {len(issues)} issue(s)",
            description = (
                f"Routing consistency check found {len(issues)} issue(s) for {prefix}:\n"
                + "\n".join(f"  [{i+1}] {iss}" for i, iss in enumerate(issues))
                + "\n\nNote: for full 90-day origin-change history, "
                + "consult https://stat.ripe.net or BGPlay manually."
            ),
            remediation = (
                "Verify the current BGP announcements for this prefix at your routers. "
                "Ensure all vantage points see the correct origin ASN. "
                "Update IRR route objects if they differ from actual announcements. "
                "Deploy RPKI ROAs to enforce the correct origin cryptographically."
            ),
            evidence = {
                "prefix":        prefix,
                "expected_asn":  asn,
                "observed_asns": sorted(all_observed),
                "issues":        issues,
                "sources":       {k: sorted(v) if isinstance(v, (list, set)) else v
                                  for k, v in results.items()},
            },
        )

    # ------------------------------------------------------------------ #
    # Parsers                                                              #
    # ------------------------------------------------------------------ #

    def _parse_origins(self, raw: str, prefix: str) -> list[int]:
        """
        Parse origin ASNs from RIPE RIS whois output (-F -M format).
        Returns ASNs that are observed for the queried prefix or its sub-prefixes.
        """
        origins = set()
        try:
            target_net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return []

        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                route_net = ipaddress.ip_network(parts[1], strict=False)
                if route_net.overlaps(target_net):
                    asn = int(parts[-1].lstrip("AS"))
                    origins.add(asn)
            except (ValueError, IndexError):
                continue

        return sorted(origins)

    def _parse_routeviews_origins(self, raw: str, prefix: str) -> list[int]:
        """Extract origin ASNs from RouteViews IOS-style looking glass output."""
        origins      = set()
        in_entry     = False

        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("%"):
                continue

            if "BGP routing table entry for" in stripped:
                in_entry = True
                continue

            if in_entry:
                tokens = stripped.split()
                # AS path lines are sequences of digits
                if tokens and all(t.isdigit() for t in tokens):
                    try:
                        origins.add(int(tokens[-1]))   # last ASN = origin
                    except (ValueError, IndexError):
                        pass

        return sorted(origins)