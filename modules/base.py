"""
base.py — Base class for all BGP Scanner modules

All inter-module communication uses standard WHOIS protocol (RFC 3912)
via raw sockets. No third-party REST APIs are used.

Data sources (all standard whois / BGP looking-glass services):
  - whois.cymru.com:43      — Team Cymru IP-to-ASN mapping
  - whois.radb.net:43       — RADB/IRR route objects
  - route-views.routeviews.org:43  — RouteViews BGP looking glass
  - riswhois.ripe.net:43    — RIPE RIS routing state
  - whois.ripe.net:43       — RIPE NCC whois (prefix/ASN objects)
  - whois.arin.net:43       — ARIN whois
"""

import socket
import subprocess
import re
from typing import Optional


class BaseModule:
    name = "base"

    def __init__(self, target: dict, timeout: int = 10, verbose: bool = False):
        self.target  = target
        self.timeout = timeout
        self.verbose = verbose

    def run(self) -> list[dict]:
        raise NotImplementedError

    # ------------------------------------------------------------------ #
    # Whois socket helpers                                                 #
    # ------------------------------------------------------------------ #

    def _whois(self, host: str, query: str, port: int = 43) -> str:
        """
        Send a raw whois query (RFC 3912) and return the full response.
        Raises RuntimeError on connection failure.
        """
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect((host, port))
            s.sendall((query + "\r\n").encode("utf-8"))
            chunks = []
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            s.close()
            return b"".join(chunks).decode("utf-8", errors="ignore")
        except socket.timeout:
            raise RuntimeError(f"Whois timeout connecting to {host}")
        except OSError as e:
            raise RuntimeError(f"Whois socket error ({host}): {e}")

    def _cymru_ip_to_asn(self, ip: str) -> dict:
        """
        Resolve IP → ASN/prefix/RIR using Team Cymru whois service.
        Protocol: whois.cymru.com:43  (standard whois)

        Returns dict with: asn, prefix, country, rir, as_name
        """
        raw = self._whois("whois.cymru.com", f"begin\nverbose\n{ip}\nend")
        for line in raw.splitlines():
            line = line.strip()
            if "|" not in line:
                continue
            # Skip header / comment lines
            if line.startswith("AS") or line.startswith("Bulk") or "Queried" in line:
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 7:
                continue
            try:
                asn_raw = parts[0].lstrip("AS").strip()
                if not asn_raw or asn_raw == "NA":
                    continue
                return {
                    "asn":     int(asn_raw),
                    "ip":      parts[1],
                    "prefix":  parts[2] if parts[2] and parts[2] != "NA" else f"{ip}/32",
                    "country": parts[3],
                    "rir":     parts[4],
                    "as_name": parts[6] if len(parts) > 6 else "Unknown",
                }
            except (ValueError, IndexError):
                continue
        raise RuntimeError(f"Team Cymru returned no usable data for IP: {ip}")

    def _cymru_asn_info(self, asn: int) -> str:
        """Return AS name string from Team Cymru for a given ASN."""
        try:
            raw = self._whois("whois.cymru.com", f"begin\nverbose\nAS{asn}\nend")
            for line in raw.splitlines():
                if "|" in line and not line.startswith("AS") and not line.startswith("Bulk"):
                    parts = [p.strip() for p in line.split("|")]
                    if len(parts) >= 3:
                        return parts[-1]
        except Exception:
            pass
        return "Unknown"

    def _radb_prefixes_for_asn(self, asn: int) -> list[str]:
        """
        Get prefixes registered for an ASN in RADB using !gAS<asn> query.
        Returns a list of CIDR prefix strings.
        """
        try:
            raw = self._whois("whois.radb.net", f"!gAS{asn}")
        except RuntimeError:
            return []

        prefixes = []
        import ipaddress
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("%") or line.startswith("A"):
                continue
            for token in line.split():
                try:
                    ipaddress.ip_network(token, strict=False)
                    prefixes.append(token)
                except ValueError:
                    pass
        return prefixes

    def _radb_route_objects(self, prefix: str) -> list[dict]:
        """
        Fetch route objects for a prefix from RADB.
        Returns list of dicts with keys: origin, prefix, source, description.
        """
        try:
            raw = self._whois("whois.radb.net", prefix)
        except RuntimeError:
            return []

        objects  = []
        current  = {}
        for line in raw.splitlines():
            line = line.rstrip()
            if line.startswith("%") or line.startswith("#"):
                continue
            if line == "":
                if current:
                    objects.append(current)
                    current = {}
                continue
            if ":" in line:
                key, _, val = line.partition(":")
                key = key.strip().lower()
                val = val.strip()
                if key in ("route", "origin", "descr", "source", "mnt-by"):
                    current[key] = val

        if current:
            objects.append(current)

        result = []
        for obj in objects:
            if "route" in obj or "origin" in obj:
                result.append({
                    "prefix":      obj.get("route", ""),
                    "origin":      obj.get("origin", "").lstrip("AS"),
                    "source":      obj.get("source", ""),
                    "description": obj.get("descr", ""),
                })
        return result

    def _routeviews_bgp(self, prefix: str) -> str:
        """
        Query RouteViews looking glass for BGP table entries.
        Protocol: route-views.routeviews.org:43 (whois-like interface)
        """
        return self._whois("route-views.routeviews.org", prefix)

    def _riswhois_routes(self, prefix: str) -> str:
        """
        Query RIPE RIS whois for current routing state of a prefix.
        Protocol: riswhois.ripe.net:43
        """
        return self._whois("riswhois.ripe.net", f"-F -M {prefix}")

    def _ripe_whois(self, query: str) -> str:
        """Query RIPE NCC whois database."""
        return self._whois("whois.ripe.net", query)

    def _arin_whois(self, query: str) -> str:
        """Query ARIN whois database."""
        return self._whois("whois.arin.net", query)

    def _sys_whois(self, query: str) -> str:
        """
        Fall back to the system 'whois' binary.
        Used when socket-level control is not needed.
        """
        try:
            result = subprocess.run(
                ["whois", query],
                capture_output=True, text=True,
                timeout=self.timeout,
            )
            return result.stdout
        except FileNotFoundError:
            raise RuntimeError("System 'whois' command not found. Install whois package.")
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"System whois timed out for query: {query}")

    # ------------------------------------------------------------------ #
    # AS path parsing helpers                                              #
    # ------------------------------------------------------------------ #

    def _parse_as_paths_from_routeviews(self, raw: str) -> list[list[int]]:
        """
        Parse AS path lines from RouteViews whois output.
        Lines that look like space-separated integers are AS paths.
        """
        paths = []
        for line in raw.splitlines():
            line = line.strip()
            # RouteViews path lines: indented sequence of integers
            if not line:
                continue
            tokens = line.split()
            if all(t.isdigit() for t in tokens) and len(tokens) >= 1:
                paths.append([int(t) for t in tokens])
        return paths

    def _parse_origins_from_riswhois(self, raw: str) -> list[dict]:
        """
        Parse origin ASN + prefix pairs from RIPE RIS whois (-F -M) output.
        Format per line:  *  <prefix>  <origin_asn>
        """
        origins = []
        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            parts = line.split()
            if len(parts) >= 3:
                try:
                    import ipaddress
                    ipaddress.ip_network(parts[1], strict=False)
                    asn = int(parts[-1].lstrip("AS"))
                    origins.append({"prefix": parts[1], "asn": asn})
                except (ValueError, IndexError):
                    pass
        return origins

    # ------------------------------------------------------------------ #
    # Finding builder                                                      #
    # ------------------------------------------------------------------ #

    def _finding(
        self,
        severity:    str,
        title:       str,
        description: str,
        evidence:    dict = None,
        remediation: str = "",
        prefix:      str = None,
        asn:         int = None,
    ) -> dict:
        return {
            "module":      self.name,
            "severity":    severity,
            "title":       title,
            "description": description,
            "remediation": remediation,
            "evidence":    evidence or {},
            "prefix":      prefix or self.target.get("prefix", ""),
            "asn":         asn    or self.target.get("asn", ""),
        }