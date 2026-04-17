# BGP Vulnerability Scanner

A command-line BGP security analysis tool that detects routing vulnerabilities including RPKI misconfigurations, route hijacks, bogon announcements, and AS path anomalies — **using only the standard WHOIS protocol (RFC 3912)**. No third-party REST APIs, no Docker, no external services beyond public WHOIS servers.

---

## Table of Contents

- [Overview](#overview)
- [Requirements](#requirements)
- [Installation](#installation)
- [File Structure](#file-structure)
- [Usage](#usage)
- [Modules](#modules)
- [Data Sources](#data-sources)
- [Output](#output)
- [Running Tests](#running-tests)
- [Bug Fixes (Changelog)](#bug-fixes-changelog)
- [Severity Levels](#severity-levels)

---

## Overview

BGP (Border Gateway Protocol) is the routing protocol that directs internet traffic between autonomous systems (ASes). Misconfigurations and malicious actors can exploit BGP to redirect, intercept, or drop traffic — a technique known as BGP hijacking.

This tool automates the detection of common BGP vulnerabilities by querying publicly available WHOIS services:

| Threat                  | Module    | Detection Method                              |
|-------------------------|-----------|-----------------------------------------------|
| No RPKI ROA / invalid   | `rpki`    | IRR route objects + optional `rpki-client`    |
| Bogon prefix leaking    | `bogon`   | Local RFC table comparison                    |
| Origin ASN mismatch     | `origin`  | RIPE RIS live routing vs IRR records          |
| BGP hijack (MOAS)       | `hijack`  | Multi-origin detection via RIPE RIS           |
| Sub-prefix hijack       | `hijack`  | More-specific prefix from foreign ASN         |
| Routing instability     | `history` | Multi-vantage-point consistency check         |
| AS path anomalies       | `aspath`  | Path length, private/reserved ASN leaks, prepending |

---

## Requirements

- **Python 3.10+** (uses `X | Y` union type hints and lowercase `list[x]` generics)
- **No pip packages required** — the entire tool uses the Python standard library
- Internet access to reach WHOIS servers on port 43

### Optional system tools (install via OS package manager)

```bash
# whois binary — fallback for some queries
sudo apt install whois          # Ubuntu/Debian
brew install whois              # macOS

# rpki-client — authoritative RPKI validation (greatly improves rpki module)
sudo apt install rpki-client    # Ubuntu/Debian
pkg install rpki-client         # FreeBSD
# (built-in on OpenBSD)
```

---

## Installation

```bash
git clone https://github.com/your-org/bgp-scanner.git
cd bgp-scanner
python scan.py --help
```

No `pip install` step is required.

---

## File Structure

```
bgp-scanner/
│
├── scan.py                     # Entry point — run this
│
├── bgp_scanner/                # Core package
│   ├── __init__.py             # Version metadata
│   ├── cli.py                  # Argument parser (argparse)
│   ├── scanner.py              # Main orchestrator — runs all modules
│   ├── resolver.py             # Domain / IP → prefix → ASN resolution
│   └── reporter.py             # HTML + JSON report generator
│
├── modules/                    # Vulnerability check modules
│   ├── __init__.py             # Package marker
│   ├── base.py                 # BaseModule — shared WHOIS helpers
│   ├── rpki.py                 # RPKI / ROA validation
│   ├── bogon.py                # Bogon / reserved prefix detection
│   ├── origin.py               # Route origin vs IRR validation
│   ├── hijack.py               # BGP hijack detection (MOAS + sub-prefix)
│   ├── history.py              # Routing stability / consistency check
│   └── aspath.py               # AS path anomaly analysis
│
├── tests/                      # Unit test suite
│   ├── test_rpki.py            # Tests for rpki.py
│   ├── test_hijack.py          # Tests for hijack.py
│   └── test_resolver.py        # Tests for resolver.py
│
├── results/                    # Auto-created on first scan
│   ├── bgp_report.html         # Dark-mode HTML report (default output)
│   └── bgp_results.json        # Machine-readable JSON findings
│
├── rules.json                  # Severity thresholds & module definitions
└── requirements.txt            # No pip packages required (stdlib only)
```

### Module responsibilities

| File | Responsibility |
|------|---------------|
| `scan.py` | CLI entry point; initialises `BGPScanner` and calls `.run()` |
| `bgp_scanner/cli.py` | Defines and validates all CLI arguments via `argparse` |
| `bgp_scanner/resolver.py` | Resolves domain → IP → BGP prefix → ASN using Team Cymru + RADB WHOIS |
| `bgp_scanner/scanner.py` | Orchestrates module execution, collects findings, generates reports |
| `bgp_scanner/reporter.py` | Renders dark-mode HTML report and structured JSON output |
| `modules/base.py` | Shared socket-based WHOIS helpers used by all modules |
| `modules/rpki.py` | Checks ROA existence and validity via IRR records and optional `rpki-client` |
| `modules/bogon.py` | Detects bogon/private/reserved prefixes in public routing (local check, no network) |
| `modules/origin.py` | Cross-checks announcing ASN against IRR route objects and RIPE RIS live data |
| `modules/hijack.py` | Detects MOAS conflicts and sub-prefix hijack patterns |
| `modules/history.py` | Multi-vantage-point consistency check as a proxy for routing stability |
| `modules/aspath.py` | Analyses AS paths for anomalies: length, private/reserved ASNs, excessive prepending |

---

## Usage

### Basic scan

```bash
# Scan by domain name (auto-resolves to IP → prefix → ASN)
python scan.py --target google.com

# Scan by IP address
python scan.py --target 8.8.8.8

# Scan a specific prefix
python scan.py --prefix 8.8.8.0/24

# Scan all prefixes of an ASN
python scan.py --asn 15169
```

### Output options

```bash
# Custom HTML report path
python scan.py --target cloudflare.com --output results/cf_report.html

# Custom JSON output path
python scan.py --target cloudflare.com --json results/cf_findings.json

# Print findings only, skip HTML/JSON report generation
python scan.py --target 1.1.1.1 --no-report

# Verbose output (shows finding descriptions in terminal)
python scan.py --target 1.1.1.1 --verbose
```

### Module control

```bash
# Skip specific modules
python scan.py --target 8.8.8.8 --skip history aspath

# Run only specific modules
python scan.py --prefix 8.8.8.0/24 --only rpki hijack

# Available module names: rpki, bogon, origin, hijack, history, aspath
```

### Timeout

```bash
# Set WHOIS request timeout in seconds (default: 10)
python scan.py --target slow-host.example.com --timeout 30
```

### Full help

```bash
python scan.py --help
```

---

## Modules

### `rpki` — RPKI / ROA Validation

Checks whether a Route Origin Authorization (ROA) exists for the prefix and whether the announcing ASN is authorised by it.

**Strategy (in order):**
1. If `rpki-client` is installed — runs `rpki-client -j -r <prefix>` for fully authoritative local RPKI validation
2. Falls back to querying IRR route objects via WHOIS across all major RIR databases (RADB, RIPE, ARIN, APNIC, AFRINIC, LACNIC) as a proxy measure

**Findings emitted:**
| Severity | Condition |
|----------|-----------|
| `CRITICAL` | Prefix has a ROA, but the announcing ASN is NOT authorised (RPKI INVALID) |
| `HIGH` | No ROA or IRR route object found (RPKI not-found — prefix unprotected) |
| `INFO` | Valid IRR route object found matching the announcing ASN |

---

### `bogon` — Bogon / Reserved Prefix Detection

Detects if the target prefix overlaps with any IANA-reserved, private, or documentation range that should never appear in public BGP. All checks are performed **locally** with no network calls.

**Ranges checked:** RFC 1918 private (10/8, 172.16/12, 192.168/16), loopback (127/8), link-local (169.254/16), documentation (192.0.2/24, 198.51.100/24, 203.0.113/24), multicast (224/4), reserved (240/4), shared address space (100.64/10), and others per RFC 6890.

**Findings emitted:**
| Severity | Condition |
|----------|-----------|
| `HIGH` | Prefix overlaps a bogon/reserved range |

---

### `origin` — Route Origin Validation

Cross-checks the announcing ASN against IRR route objects and compares with live routing data from RIPE RIS.

**Steps:**
1. Queries RIPE RIS (`riswhois.ripe.net:43`) for currently observed origin ASNs
2. Queries RADB (`whois.radb.net:43`) for registered IRR route objects
3. Compares observed vs registered origins

**Findings emitted:**
| Severity | Condition |
|----------|-----------|
| `HIGH` | Expected ASN not among observed routing origins |
| `LOW` | No IRR route object registered for this prefix |
| `LOW` | IRR records authorise a different ASN than the one currently announcing |
| `INFO` | Origin valid and matches IRR records |

---

### `hijack` — BGP Hijack Detection

Detects two primary hijack patterns by querying RIPE RIS and RouteViews looking glass.

**Check 1 — MOAS (Multiple Origin AS):** Detects if multiple different ASNs are simultaneously originating the same prefix. Any unexpected additional origin is flagged as a potential hijack.

**Check 2 — Sub-prefix hijack:** Detects more-specific prefixes (e.g. a `/25` under your `/24`) being announced by a foreign ASN. BGP always prefers the more-specific route, so this silently diverts traffic.

**Findings emitted:**
| Severity | Condition |
|----------|-----------|
| `CRITICAL` | MOAS — unexpected foreign ASN originating the prefix |
| `CRITICAL` | Sub-prefix announced by a different ASN |
| `MEDIUM` | MOAS involving only known ASNs (multi-homing without rogue party) |
| `INFO` | No hijack patterns detected |

---

### `history` — Routing Stability / Consistency

Without a REST API, long-term BGP history (e.g. 90-day origin changes) is not available from standard WHOIS. This module instead performs a **multi-vantage-point consistency check** as a proxy for stability.

**Sources queried simultaneously:**
- RIPE RIS (`riswhois.ripe.net:43`) — 20+ global vantage points
- RouteViews looking glass (`route-views.routeviews.org:43`)
- RADB IRR (`whois.radb.net:43`) — registered origin

**Inconsistencies detected:**
- Multiple ASNs observed across vantage points (sign of ongoing hijack or instability)
- Observed origin does not match IRR-registered origin (possible recent unauthorised change)
- Expected ASN not visible from any vantage point
- RIPE RIS and RouteViews disagree on the origin ASN

> **Note:** For full 90-day BGP history, use [RIPE STAT](https://stat.ripe.net) or [BGPlay](https://stat.ripe.net/widget/bgplay) manually.

**Findings emitted:**
| Severity | Condition |
|----------|-----------|
| `HIGH` | Multiple origins or expected ASN invisible |
| `MEDIUM` | IRR/observed mismatch or vantage-point disagreement |
| `INFO` | All sources consistent |

---

### `aspath` — AS Path Anomaly Analysis

Analyses AS paths visible in the global routing table for several anomaly types.

**Sources:** RouteViews (`route-views.routeviews.org:43`) and RIPE RIS (`riswhois.ripe.net:43`).

**Checks performed:**

| Check | Threshold | Severity |
|-------|-----------|----------|
| Unusually long AS path | > 8 hops | `MEDIUM` |
| Private ASN leaked into public path | RFC 6996 ranges | `HIGH` |
| Reserved ASN in path | AS0, AS65535, AS4294967295 | `HIGH` |
| Excessive AS prepending (consecutive) | > 3 repetitions | `LOW` |

**Private AS ranges (RFC 6996):** 64512–65534 and 4200000000–4294967294

---

## Data Sources

All data is retrieved using **raw TCP sockets on port 43** (standard WHOIS protocol, RFC 3912). No HTTP REST APIs are used.

| Server | Protocol | Used By |
|--------|----------|---------|
| `whois.cymru.com:43` | WHOIS (Team Cymru bulk) | resolver, base |
| `whois.radb.net:43` | WHOIS (RADB/IRR) | resolver, rpki, origin, history, base |
| `riswhois.ripe.net:43` | WHOIS (RIPE RIS) | hijack, origin, history, aspath |
| `route-views.routeviews.org:43` | WHOIS (BGP looking glass) | hijack, history, aspath |
| `whois.ripe.net:43` | WHOIS (RIPE NCC) | rpki |
| `whois.arin.net:43` | WHOIS (ARIN) | rpki |
| `whois.apnic.net:43` | WHOIS (APNIC) | rpki |
| `whois.afrinic.net:43` | WHOIS (AFRINIC) | rpki |
| `whois.lacnic.net:43` | WHOIS (LACNIC) | rpki |

---

## Output

### Terminal output

The scanner prints a live summary to stdout with colour-coded severity tags:

```
 ╔══════════════════════════════════════════╗
 ║        BGP Vulnerability Scanner        ║
 ║          SwiftSafe Security Research    ║
 ╚══════════════════════════════════════════╝

  Target    : google.com
  IP        : 142.250.180.46
  Prefix    : 142.250.0.0/15
  ASN       : AS15169 (GOOGLE, US)
  Country   : US
  RIR       : arin

[*] Running module: RPKI
    [INFO    ] IRR route object valid for 142.250.0.0/15 — AS15169 (RPKI likely OK)
...

Severity Summary:
  [CRITICAL]  0
  [HIGH    ]  0
  [MEDIUM  ]  1
  [LOW     ]  0
  [INFO    ]  5

[+] HTML report → results/bgp_report.html
[+] JSON report  → results/bgp_results.json
```

### HTML report (`results/bgp_report.html`)

Dark-mode interactive report with:
- Summary badge row (per-severity counts)
- Target details card (domain, IP, prefix, ASN, country, RIR)
- Expandable finding cards (click to reveal description, remediation, evidence JSON)
- Findings sorted by severity (CRITICAL → INFO)

### JSON report (`results/bgp_results.json`)

Structured output suitable for integration with SIEM or ticketing systems:

```json
{
  "meta": {
    "tool": "BGP Vulnerability Scanner",
    "version": "1.0.0",
    "timestamp": "2025-01-01 12:00:00 UTC",
    "elapsed_s": 4.32,
    "target": { "domain": "google.com", "asn": 15169, ... }
  },
  "summary": { "INFO": 5, "MEDIUM": 1 },
  "findings": [
    {
      "module": "hijack",
      "severity": "MEDIUM",
      "title": "...",
      "description": "...",
      "remediation": "...",
      "evidence": { ... },
      "prefix": "142.250.0.0/15",
      "asn": 15169
    }
  ]
}
```

---

## Running Tests

The test suite uses only `unittest` from the Python standard library. All network calls are mocked.

```bash
# Run all tests
python -m pytest tests/ -v

# Or with unittest directly
python -m unittest discover -s tests -v

# Run individual test files
python tests/test_rpki.py
python tests/test_hijack.py
python tests/test_resolver.py
```

Tests cover:
- `test_resolver.py` — IP validation, DNS resolution, Cymru WHOIS parsing, RADB prefix parsing, target dispatch logic
- `test_hijack.py` — MOAS detection, sub-prefix detection, RouteViews/RIPE RIS parsing, edge cases
- `test_rpki.py` — IRR route object parsing, RPKI validity derivation (valid/invalid/not-found), severity mapping

---

## Bug Fixes (Changelog)

### v1.0.1

| File | Bug | Fix |
|------|-----|-----|
| `modules/__init__.py` | **Missing** — `modules/` was not a valid Python package, causing `ImportError` on all module imports | Created `modules/__init__.py` |
| `modules/rpki.py` (line 137) | **f-string missing `f` prefix** — remediation text printed the literal string `AS{asn}` instead of substituting the ASN value | Added `f` prefix to the string literal |
| `modules/aspath.py` (`_detect_prepending`) | **Logic bug** — counted total occurrences of each ASN across the entire path instead of consecutive runs. A path like `[1,2,1,2,1,2,1,2]` (no prepending) would wrongly flag ASNs 1 and 2 | Replaced with a sliding-window run-length algorithm that tracks the maximum consecutive run per ASN |
| `requirements.txt` | Listed `rich>=13.0.0` as a dependency but `rich` is never imported anywhere in the codebase | Removed; added Python 3.10+ version requirement note |

---

## Severity Levels

| Level | Score | Meaning |
|-------|-------|---------|
| `CRITICAL` | 9.0–10.0 | Active hijack confirmed or imminent. Immediate action required. |
| `HIGH` | 7.0–8.9 | No RPKI/IRR protection, or strong misconfiguration leaving prefix exposed. |
| `MEDIUM` | 4.0–6.9 | Suspicious patterns or routing policy violations. |
| `LOW` | 1.0–3.9 | Best practice violations or IRR record inconsistencies. |
| `INFO` | 0.0–0.9 | Informational — no actionable issue found. |

---

## Legal & Ethical Use

This tool queries publicly available WHOIS services using the standard WHOIS protocol. All queried servers (`whois.cymru.com`, `riswhois.ripe.net`, `route-views.routeviews.org`, RIR WHOIS servers) provide free, public access for legitimate security research.

Use this tool only to analyse prefixes and ASNs you own or have explicit authorisation to test.