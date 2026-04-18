"""
rpki.py — RPKI / ROA Validation Module

Checks Route Origin Authorization (ROA) status without any REST API.

Strategy (in order of preference):
  1. rpki-client -j  — if installed, gives authoritative local RPKI view
  2. RADB whois      — checks IRR route objects as a proxy for ROA registration
  3. RIR whois       — checks RIPE / ARIN whois for route-origin-authorisation objects

Note: IRR route objects ≠ RPKI ROAs, but missing IRR records are a strong
indicator that RPKI ROAs are also absent. When rpki-client is available
the result is fully authoritative.

Whois sources used:
  whois.radb.net:43   — RADB route object queries
  whois.ripe.net:43   — RIPE NCC (includes route-origin-authorisation for RIPE space)
  whois.arin.net:43   — ARIN (for ARIN-managed space)
"""

import subprocess
import json
import ipaddress
import re

from modules.base import BaseModule


# RIR whois servers — tried in order until a route object is found
RIR_WHOIS_SERVERS = [
    "whois.radb.net",
    "whois.ripe.net",
    "whois.arin.net",
    "whois.apnic.net",
    "whois.afrinic.net",
    "whois.lacnic.net",
]


class RPKIModule(BaseModule):

    name = "rpki"

    def run(self) -> list[dict]:
        findings = []
        prefix   = self.target.get("prefix")
        asn      = self.target.get("asn")

        if not prefix or not asn:
            return findings

        targets = self.target.get("all_prefixes") or [{"prefix": prefix, "asn": asn}]

        for entry in targets:
            p = entry.get("prefix", prefix)
            a = entry.get("asn", asn) if "asn" in entry else asn
            res = self._check_rpki(p, a)
            if res:
                findings.append(res)

        return findings

    # ------------------------------------------------------------------ #
    # Core check                                                           #
    # ------------------------------------------------------------------ #

    def _check_rpki(self, prefix: str, asn: int) -> dict | None:

        # --- Method 1: rpki-client (authoritative, local RPKI validator) ---
        rpki_result = self._try_rpki_client(prefix, asn)
        if rpki_result is not None:
            return rpki_result

        # --- Method 2: IRR route objects via whois (proxy measure) ---
        return self._check_via_irr_whois(prefix, asn)

    # ------------------------------------------------------------------ #
    # Method 1: rpki-client                                               #
    # ------------------------------------------------------------------ #

    def _try_rpki_client(self, prefix: str, asn: int) -> dict | None:
        """
        Try to validate using the system rpki-client tool.
        Returns a finding dict, or None if rpki-client is not installed.
        """
        try:
            # rpki-client -j outputs JSON; -r <prefix> filters to a prefix
            result = subprocess.run(
                ["rpki-client", "-j", "-r", prefix],
                capture_output=True, text=True,
                timeout=30,
            )
            if result.returncode != 0 and not result.stdout:
                return None

            try:
                data   = json.loads(result.stdout)
                roas   = data.get("roas", [])
            except json.JSONDecodeError:
                return None

            status = self._derive_status_from_roas(roas, asn, prefix)
            return self._build_finding(status, prefix, asn, roas, source="rpki-client")

        except FileNotFoundError:
            # rpki-client not installed — fall through to whois method
            return None
        except subprocess.TimeoutExpired:
            return None

    # ------------------------------------------------------------------ #
    # Method 2: IRR whois                                                 #
    # ------------------------------------------------------------------ #

    def _check_via_irr_whois(self, prefix: str, asn: int) -> dict | None:
        """
        Check IRR route objects via whois as a proxy for RPKI ROA existence.

        If no route object is registered in any RIR/IRR for this prefix+ASN,
        it is very likely that no RPKI ROA exists either.
        """
        route_objects = self._fetch_irr_route_objects(prefix)

        if not route_objects:
            return self._finding(
                severity    = "HIGH",
                title       = f"No ROA / IRR route object found for {prefix} — likely RPKI not-found",
                description = (
                    f"No route object was found in any IRR database (RADB, RIPE, ARIN, APNIC) "
                    f"for prefix {prefix}. The absence of IRR route objects strongly suggests "
                    f"that no RPKI ROA has been created either, leaving this prefix fully "
                    f"vulnerable to BGP prefix hijacking. "
                    f"Note: install 'rpki-client' for authoritative RPKI validation."
                ),
                remediation = (
                    f"1. Create a ROA for this prefix at your RIR portal (ARIN, RIPE NCC, APNIC, etc.) "
                    f"authorizing AS{asn} as the origin. "
                    "2. Register a route object in the appropriate IRR database. "
                    "3. Enable RPKI origin validation on your routers and set invalid routes to reject."
                ),
                evidence = {
                    "prefix":          prefix,
                    "asn":             asn,
                    "irr_objects":     [],
                    "validation_method": "irr-whois-proxy",
                },
                prefix = prefix,
                asn    = asn,
            )

        # Check if our ASN is among registered origins
        registered_asns = []
        for obj in route_objects:
            try:
                registered_asns.append(int(obj.get("origin", "0")))
            except ValueError:
                pass

        if asn not in registered_asns:
            return self._finding(
                severity    = "CRITICAL",
                title       = f"Origin mismatch — AS{asn} not in IRR records for {prefix} (potential RPKI INVALID)",
                description = (
                    f"Prefix {prefix} has IRR route objects, but they authorise different origin ASNs: "
                    f"{registered_asns}. AS{asn} is NOT among them. "
                    f"This indicates either a misconfiguration or a potential BGP hijack. "
                    f"If RPKI ROAs mirror these IRR records, AS{asn} would be RPKI-INVALID. "
                    f"Install 'rpki-client' for authoritative RPKI validation."
                ),
                remediation = (
                    f"Verify whether AS{asn} is the legitimate origin for {prefix}. "
                    f"Update IRR route objects and RPKI ROAs to reflect the correct origin ASN. "
                    f"If the mismatch is unexpected, investigate for a possible hijack."
                ),
                evidence = {
                    "prefix":            prefix,
                    "announcing_asn":    asn,
                    "irr_origin_asns":   registered_asns,
                    "irr_objects":       route_objects,
                    "validation_method": "irr-whois-proxy",
                },
                prefix = prefix,
                asn    = asn,
            )

        # Route object found and ASN matches — likely RPKI valid
        return self._finding(
            severity    = "INFO",
            title       = f"IRR route object valid for {prefix} — AS{asn} (RPKI likely OK)",
            description = (
                f"A route object authorising AS{asn} for {prefix} was found in IRR databases. "
                f"This is a positive indicator that RPKI ROA may also be correctly configured. "
                f"Install 'rpki-client' for definitive RPKI ROA validation."
            ),
            remediation = "",
            evidence = {
                "prefix":            prefix,
                "asn":               asn,
                "irr_objects":       route_objects,
                "validation_method": "irr-whois-proxy",
            },
            prefix = prefix,
            asn    = asn,
        )

    # ------------------------------------------------------------------ #
    # IRR whois helpers                                                    #
    # ------------------------------------------------------------------ #

    def _fetch_irr_route_objects(self, prefix: str) -> list[dict]:
        """Try each RIR whois server and collect all route objects for a prefix."""
        all_objects = []
        seen_origins = set()

        for server in RIR_WHOIS_SERVERS:
            try:
                raw     = self._whois(server, prefix)
                objects = self._parse_route_objects(raw)
                for obj in objects:
                    origin = obj.get("origin", "")
                    key    = (obj.get("prefix", ""), origin)
                    if key not in seen_origins:
                        seen_origins.add(key)
                        obj["irr_source"] = server
                        all_objects.append(obj)
            except Exception:
                continue

        return all_objects

    def _parse_route_objects(self, raw: str) -> list[dict]:
        """Parse whois output into a list of route object dicts."""
        objects  = []
        current  = {}
        for line in raw.splitlines():
            line = line.rstrip()
            if line.startswith("%") or line.startswith("#"):
                continue
            if line == "":
                if "route" in current or "origin" in current:
                    objects.append(current)
                current = {}
                continue
            if ":" in line:
                key, _, val = line.partition(":")
                key = key.strip().lower()
                val = val.strip()
                if key in ("route", "origin", "descr", "source", "mnt-by",
                           "route-origin-authorisation"):
                    current[key] = val
        if "route" in current or "origin" in current:
            objects.append(current)

        result = []
        for obj in objects:
            if "route" in obj:
                origin = obj.get("origin", "").lstrip("AS")
                result.append({
                    "prefix":      obj.get("route", ""),
                    "origin":      origin,
                    "description": obj.get("descr", ""),
                    "source":      obj.get("source", ""),
                })
        return result

    # ------------------------------------------------------------------ #
    # rpki-client result helpers                                           #
    # ------------------------------------------------------------------ #

    def _derive_status_from_roas(self, roas: list, origin_asn: int, prefix: str) -> str:
        """Derive RPKI validity from rpki-client ROA list."""
        if not roas:
            return "not-found"
        try:
            target_net    = ipaddress.ip_network(prefix, strict=False)
            target_length = target_net.prefixlen
        except ValueError:
            return "not-found"

        for roa in roas:
            roa_asn     = str(roa.get("asn", "")).lstrip("AS")
            roa_prefix  = roa.get("prefix", "")
            roa_max_len = roa.get("maxLength", 0)
            try:
                roa_net = ipaddress.ip_network(roa_prefix, strict=False)
            except ValueError:
                continue
            if target_net.subnet_of(roa_net) and target_length <= roa_max_len:
                if str(origin_asn) == str(roa_asn):
                    return "valid"
                else:
                    return "invalid"
        return "not-found"

    def _build_finding(self, status: str, prefix: str, asn: int,
                       roas: list, source: str) -> dict:
        if status == "not-found":
            return self._finding(
                severity    = "HIGH",
                title       = f"No ROA found for {prefix} — RPKI not-found",
                description = (
                    f"The prefix {prefix} has no Route Origin Authorization (ROA) registered. "
                    f"Any AS can announce this prefix without cryptographic challenge, "
                    f"leaving it fully vulnerable to BGP prefix hijacking. "
                    f"(Validated by: {source})"
                ),
                remediation = (
                    "Create a ROA for this prefix via your RIR portal (ARIN, RIPE NCC, APNIC, etc.) "
                    "authorizing the correct origin ASN. Enable RPKI on your routers and set "
                    "invalid routes to reject."
                ),
                evidence = {"status": "not-found", "prefix": prefix, "asn": asn,
                            "roas": roas, "source": source},
                prefix = prefix, asn = asn,
            )
        if status == "invalid":
            return self._finding(
                severity    = "CRITICAL",
                title       = f"RPKI INVALID — {prefix} announced by wrong ASN (AS{asn})",
                description = (
                    f"The prefix {prefix} has a ROA, but it does NOT authorize AS{asn} "
                    f"to announce it. This indicates either a misconfiguration or an active "
                    f"BGP hijack. (Validated by: {source})"
                ),
                remediation = (
                    f"Verify the correct origin ASN for {prefix} and update the ROA. "
                    f"If AS{asn} should not announce this prefix, investigate for an active hijack."
                ),
                evidence = {"status": "invalid", "prefix": prefix, "asn": asn,
                            "roas": roas, "source": source},
                prefix = prefix, asn = asn,
            )
        # valid
        return self._finding(
            severity    = "INFO",
            title       = f"RPKI valid for {prefix} — AS{asn}",
            description = (
                f"A valid ROA exists authorizing AS{asn} to announce {prefix}. "
                f"(Validated by: {source})"
            ),
            remediation = "",
            evidence = {"status": "valid", "prefix": prefix, "asn": asn,
                        "roas": roas, "source": source},
            prefix = prefix, asn = asn,
        )