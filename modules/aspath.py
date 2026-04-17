"""
aspath.py — AS Path Anomaly Analysis Module

Analyzes AS paths observed in the global routing table without any REST API.

Whois sources used:
  route-views.routeviews.org:43 — RouteViews BGP looking glass (whois interface)
  riswhois.ripe.net:43          — RIPE RIS (additional AS path data)

Detects:
  - Unusually long paths (possible route manipulation / excessive prepending)
  - Private ASN leaks (RFC 6996: 64512–65534, 4200000000–4294967294)
  - Reserved ASN leaks (AS0, AS65535, AS4294967295)
  - Excessive AS path prepending (same ASN repeated >3 times)
"""

from modules.base import BaseModule


# RFC 6996 — Private AS ranges
PRIVATE_AS_RANGES = [
    (64512,      65534),
    (4200000000, 4294967294),
]

RESERVED_AS_RANGES = [
    (0,          0),
    (65535,      65535),
    (4294967295, 4294967295),
]

SUSPICIOUS_PATH_LENGTH = 8   # Flag paths longer than this


class ASPathModule(BaseModule):

    name = "aspath"

    def run(self) -> list[dict]:
        findings = []
        prefix   = self.target.get("prefix")

        if not prefix:
            return findings

        paths = self._fetch_paths(prefix)

        if not paths:
            findings.append(self._finding(
                severity    = "INFO",
                title       = f"No AS path data available for {prefix}",
                description = (
                    "RouteViews and RIPE RIS returned no path data for this prefix. "
                    "The prefix may not be globally visible."
                ),
                evidence    = {"prefix": prefix},
            ))
            return findings

        findings.extend(self._analyse_paths(paths, prefix))
        return findings

    # ------------------------------------------------------------------ #
    # Data collection                                                      #
    # ------------------------------------------------------------------ #

    def _fetch_paths(self, prefix: str) -> list[list[int]]:
        """
        Fetch observed AS paths from RouteViews and RIPE RIS whois.
        Returns a deduplicated list of AS path lists.
        """
        paths = []
        seen  = set()

        # Source 1: RouteViews looking glass (whois.routeviews.org:43)
        try:
            raw  = self._routeviews_bgp(prefix)
            rvis = self._parse_routeviews_paths(raw)
            for p in rvis:
                key = tuple(p)
                if key not in seen:
                    seen.add(key)
                    paths.append(p)
        except Exception as e:
            if self.verbose:
                print(f"    [aspath] RouteViews query failed: {e}")

        # Source 2: RIPE RIS whois (riswhois.ripe.net:43) — gives AS paths in -F mode
        try:
            raw  = self._riswhois_routes(prefix)
            rris = self._parse_riswhois_paths(raw)
            for p in rris:
                key = tuple(p)
                if key not in seen:
                    seen.add(key)
                    paths.append(p)
        except Exception as e:
            if self.verbose:
                print(f"    [aspath] RIPE RIS query failed: {e}")

        return paths

    # ------------------------------------------------------------------ #
    # Parsing                                                             #
    # ------------------------------------------------------------------ #

    def _parse_routeviews_paths(self, raw: str) -> list[list[int]]:
        """
        Parse AS paths from RouteViews IOS-style looking glass output.

        RouteViews returns multi-line BGP table entries. AS paths appear as
        indented lines of space-separated integers after "Paths:" or just
        as sequences of digits in path entries.
        """
        paths     = []
        in_paths  = False

        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("%"):
                continue

            if "Paths:" in stripped:
                in_paths = True
                continue

            if in_paths:
                # AS path lines: sequences of space-separated integers
                tokens = stripped.split()
                if tokens and all(t.isdigit() for t in tokens):
                    path = [int(t) for t in tokens]
                    if path:
                        paths.append(path)
                elif stripped and not stripped[0].isdigit():
                    # Non-digit line resets context
                    in_paths = False

        return paths

    def _parse_riswhois_paths(self, raw: str) -> list[list[int]]:
        """
        Extract AS paths from RIPE RIS whois -F output.
        Format: * <prefix> <as_path_space_sep>
        The AS path is all fields after the prefix field.
        """
        paths = []
        import ipaddress

        for line in raw.splitlines():
            line = line.strip()
            if not line or line.startswith("%"):
                continue
            parts = line.split()
            if len(parts) < 3:
                continue
            # parts[0] is route flag (* / >), parts[1] is prefix, rest is AS path
            try:
                ipaddress.ip_network(parts[1], strict=False)
                path_tokens = parts[2:]
                path = []
                for t in path_tokens:
                    try:
                        path.append(int(t))
                    except ValueError:
                        pass
                if path:
                    paths.append(path)
            except (ValueError, IndexError):
                continue

        return paths

    # ------------------------------------------------------------------ #
    # Analysis                                                            #
    # ------------------------------------------------------------------ #

    def _analyse_paths(self, paths: list, prefix: str) -> list[dict]:
        findings     = []
        path_lengths = [len(p) for p in paths]
        max_len      = max(path_lengths) if path_lengths else 0
        avg_len      = round(sum(path_lengths) / len(path_lengths), 1) if path_lengths else 0

        # --- 1. Long path detection ---
        long_paths = [p for p in paths if len(p) > SUSPICIOUS_PATH_LENGTH]
        if long_paths:
            worst = max(long_paths, key=len)
            findings.append(self._finding(
                severity    = "MEDIUM",
                title       = f"Unusually long AS path for {prefix} (max length: {max_len})",
                description = (
                    f"Some observed AS paths to {prefix} exceed {SUSPICIOUS_PATH_LENGTH} hops. "
                    f"Max observed: {max_len}. Average: {avg_len}. "
                    f"Longest path: {worst}. "
                    f"Excessively long paths can indicate AS path prepending abuse, "
                    f"route manipulation, or traffic engineering misconfigurations."
                ),
                remediation = (
                    "Review your BGP communities and route policies. Limit outbound AS path "
                    "prepending to 3 repetitions maximum. If this prepending was not configured "
                    "by you, investigate upstream providers for unauthorized manipulation."
                ),
                evidence = {
                    "max_path_length": max_len,
                    "avg_path_length": avg_len,
                    "longest_path":    worst,
                    "long_path_count": len(long_paths),
                    "paths_analysed":  len(paths),
                },
            ))

        # --- 2. Private ASN leaks ---
        private_leaks  = set()
        reserved_leaks = set()

        for path in paths:
            for a in path:
                if self._is_private_asn(a):
                    private_leaks.add(a)
                if self._is_reserved_asn(a):
                    reserved_leaks.add(a)

        if private_leaks:
            findings.append(self._finding(
                severity    = "HIGH",
                title       = f"Private ASN(s) leaked into public BGP path for {prefix}",
                description = (
                    f"Private ASN(s) {sorted(private_leaks)} found in observed AS paths for {prefix}. "
                    f"Private ASNs (RFC 6996: 64512–65534, 4200000000–4294967294) must never appear "
                    f"in public BGP routing tables. Their presence indicates a misconfigured BGP "
                    f"policy or route leak."
                ),
                remediation = (
                    "Configure 'remove-private-as' on all eBGP sessions facing the public internet. "
                    "Ensure private ASNs are stripped before routes are advertised to upstream providers."
                ),
                evidence = {"private_asns_found": sorted(private_leaks), "prefix": prefix},
            ))

        if reserved_leaks:
            findings.append(self._finding(
                severity    = "HIGH",
                title       = f"Reserved ASN(s) in AS path for {prefix}",
                description = (
                    f"Reserved ASN(s) {sorted(reserved_leaks)} appeared in paths for {prefix}. "
                    f"Reserved ASNs (AS0, AS65535, AS4294967295) must never appear in "
                    f"production BGP routing."
                ),
                remediation = "Check upstream provider configurations and file a report if needed.",
                evidence    = {"reserved_asns": sorted(reserved_leaks), "prefix": prefix},
            ))

        # --- 3. Excessive prepending ---
        prepend_finding = self._detect_prepending(paths, prefix)
        if prepend_finding:
            findings.append(prepend_finding)

        # --- All clear ---
        if not findings:
            findings.append(self._finding(
                severity    = "INFO",
                title       = f"AS path looks normal for {prefix}",
                description = (
                    f"Analysed {len(paths)} path(s). "
                    f"Max length: {max_len}, avg: {avg_len}. No anomalies detected."
                ),
                evidence    = {"paths_analysed": len(paths), "max_len": max_len, "avg_len": avg_len},
            ))

        return findings

    def _detect_prepending(self, paths: list, prefix: str) -> dict | None:
        """Flag a path where any single ASN appears more than 3 *consecutive* times."""
        for path in paths:
            if not path:
                continue
            # Count maximum consecutive run length for each ASN
            max_consecutive: dict[int, int] = {}
            run_asn   = path[0]
            run_count = 1
            for asn in path[1:]:
                if asn == run_asn:
                    run_count += 1
                else:
                    if max_consecutive.get(run_asn, 0) < run_count:
                        max_consecutive[run_asn] = run_count
                    run_asn   = asn
                    run_count = 1
            # Flush the last run
            if max_consecutive.get(run_asn, 0) < run_count:
                max_consecutive[run_asn] = run_count

            abusers = {a: c for a, c in max_consecutive.items() if c > 3}
            if abusers:
                return self._finding(
                    severity    = "LOW",
                    title       = f"Excessive AS prepending in path for {prefix}",
                    description = (
                        f"An AS path for {prefix} contains excessive repetition: {abusers}. "
                        f"Full path: {path}. "
                        f"Prepending more than 3× is poor practice and can make paths unpredictable."
                    ),
                    remediation = (
                        "Limit AS prepending to a maximum of 3 repetitions per BGP best-practice guidelines."
                    ),
                    evidence = {"path": path, "repeated_asns": abusers},
                )
        return None

    # ------------------------------------------------------------------ #
    # ASN classification                                                   #
    # ------------------------------------------------------------------ #

    def _is_private_asn(self, asn: int) -> bool:
        return any(lo <= asn <= hi for lo, hi in PRIVATE_AS_RANGES)

    def _is_reserved_asn(self, asn: int) -> bool:
        return any(lo <= asn <= hi for lo, hi in RESERVED_AS_RANGES)