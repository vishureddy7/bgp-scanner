"""
scanner.py — Main orchestrator. Runs all modules and collects findings.

Data sources: all WHOIS protocol (RFC 3912) — no REST APIs, no Docker required.
  - whois.cymru.com:43          Team Cymru IP-to-ASN
  - whois.radb.net:43           RADB IRR route objects
  - riswhois.ripe.net:43        RIPE RIS routing state
  - route-views.routeviews.org:43  RouteViews BGP looking glass
  - RIR whois servers           RIPE, ARIN, APNIC, AFRINIC, LACNIC
"""

import os
import sys
import time
from datetime import datetime

from bgp_scanner.resolver import resolve_target, ResolverError
from bgp_scanner.reporter import Reporter

# --- Import all check modules ---
from modules.rpki    import RPKIModule
from modules.bogon   import BogonModule
from modules.origin  import OriginModule
from modules.hijack  import HijackModule
from modules.history import HistoryModule
from modules.aspath  import ASPathModule


ALL_MODULES = {
    "rpki":    RPKIModule,
    "bogon":   BogonModule,
    "origin":  OriginModule,
    "hijack":  HijackModule,
    "history": HistoryModule,
    "aspath":  ASPathModule,
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class BGPScanner:
    def __init__(self, args):
        self.args     = args
        self.verbose  = args.verbose
        self.timeout  = args.timeout
        self.findings = []
        self.target   = {}
        self.start_ts = None

    def run(self):
        self.start_ts = time.time()
        self._banner()

        # 1 — Resolve target
        self._print("Resolving target (via Team Cymru whois + RADB)...")
        try:
            self.target = resolve_target(self.args, timeout=self.timeout)
        except ResolverError as e:
            self._error(f"Resolution failed: {e}")
            sys.exit(1)

        self._print_target_info()

        # 2 — Select modules
        modules_to_run = self._select_modules()

        # 3 — Run each module
        for name, ModuleClass in modules_to_run.items():
            self._print(f"\n[*] Running module: {name.upper()}")
            try:
                mod     = ModuleClass(self.target, timeout=self.timeout, verbose=self.verbose)
                results = mod.run()
                self.findings.extend(results)
                self._print_findings(results)
            except Exception as e:
                self._warn(f"Module '{name}' failed: {e}")

        # 4 — Sort findings by severity
        self.findings.sort(
            key=lambda f: SEVERITY_ORDER.get(f.get("severity", "INFO"), 99)
        )

        elapsed = round(time.time() - self.start_ts, 2)
        self._print(f"\n{'─' * 60}")
        self._print(f"Scan complete in {elapsed}s — {len(self.findings)} finding(s)")

        # 5 — Summary
        self._print_summary()

        # 6 — Output reports
        if not self.args.no_report:
            os.makedirs("results", exist_ok=True)
            reporter = Reporter(self.target, self.findings, elapsed)
            reporter.html(self.args.output)
            reporter.json(self.args.json)
            self._print(f"\n[+] HTML report → {self.args.output}")
            self._print(f"[+] JSON report  → {self.args.json}")

    # ------------------------------------------------------------------ #
    # Internal helpers                                                     #
    # ------------------------------------------------------------------ #

    def _select_modules(self) -> dict:
        if self.args.only:
            return {k: v for k, v in ALL_MODULES.items() if k in self.args.only}
        if self.args.skip:
            return {k: v for k, v in ALL_MODULES.items() if k not in self.args.skip}
        return ALL_MODULES

    def _banner(self):
        print("""
 ╔══════════════════════════════════════════╗
 ║        BGP Vulnerability Scanner        ║
 ║          SwiftSafe Security Research    ║
 ╚══════════════════════════════════════════╝
 Data: WHOIS protocol only — no 3rd-party APIs
""")

    def _print_target_info(self):
        t = self.target
        label = (t.get("domain") or t.get("ip") or
                 t.get("prefix") or f'AS{t.get("asn")}')
        print(f"  Target    : {label}")
        if t.get("ip"):      print(f"  IP        : {t['ip']}")
        if t.get("prefix"):  print(f"  Prefix    : {t['prefix']}")
        if t.get("asn"):     print(f"  ASN       : AS{t['asn']} ({t.get('as_name', '')})")
        if t.get("country"): print(f"  Country   : {t['country']}")
        if t.get("rir"):     print(f"  RIR       : {t['rir']}")
        print(f"  Timestamp : {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC")
        print()

    def _print_findings(self, findings: list):
        if not findings:
            print("    No issues found.")
            return
        for f in findings:
            sev = f.get("severity", "INFO")
            tag = self._sev_tag(sev)
            print(f"    {tag} {f.get('title', '')}")
            if self.verbose:
                print(f"         {f.get('description', '')}")

    def _print_summary(self):
        counts = {}
        for f in self.findings:
            s = f.get("severity", "INFO")
            counts[s] = counts.get(s, 0) + 1

        print("\nSeverity Summary:")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            n   = counts.get(sev, 0)
            tag = self._sev_tag(sev)
            print(f"  {tag}  {n}")

    def _sev_tag(self, severity: str) -> str:
        colors = {
            "CRITICAL": "\033[91m",
            "HIGH":     "\033[91m",
            "MEDIUM":   "\033[93m",
            "LOW":      "\033[94m",
            "INFO":     "\033[96m",
        }
        reset = "\033[0m"
        c     = colors.get(severity, "")
        return f"{c}[{severity:<8}]{reset}"

    def _print(self, msg: str):
        print(msg)

    def _warn(self, msg: str):
        print(f"\033[93m[WARN] {msg}\033[0m")

    def _error(self, msg: str):
        print(f"\033[91m[ERROR] {msg}\033[0m")