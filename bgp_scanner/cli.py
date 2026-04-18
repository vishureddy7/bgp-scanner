"""
cli.py — Argument parser for BGP Scanner
"""

import argparse
import sys


def parse_args():
    parser = argparse.ArgumentParser(
        prog="bgp-scanner",
        description="BGP Vulnerability Detection Tool — SwiftSafe",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scan.py --target google.com
  python scan.py --target 8.8.8.8
  python scan.py --prefix 8.8.8.0/24
  python scan.py --asn 15169
  python scan.py --target cloudflare.com --output results/cf_report.html
        """,
    )

    # --- Input (mutually exclusive) ---
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        "--target", "-t",
        metavar="DOMAIN_OR_IP",
        help="Domain name or IP address to scan (auto-resolves to prefix + ASN)",
    )
    input_group.add_argument(
        "--prefix", "-p",
        metavar="CIDR",
        help="IP prefix in CIDR notation, e.g. 8.8.8.0/24",
    )
    input_group.add_argument(
        "--asn", "-a",
        metavar="ASN",
        type=int,
        help="Autonomous System Number, e.g. 15169",
    )

    # --- Output ---
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        default="results/bgp_report.html",
        help="Output report path (default: results/bgp_report.html)",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        default="results/bgp_results.json",
        help="JSON findings output path (default: results/bgp_results.json)",
    )

    # --- Module control ---
    parser.add_argument(
        "--skip",
        nargs="+",
        metavar="MODULE",
        choices=["rpki", "bogon", "origin", "hijack", "history", "aspath"],
        default=[],
        help="Skip specific modules",
    )
    parser.add_argument(
        "--only",
        nargs="+",
        metavar="MODULE",
        choices=["rpki", "bogon", "origin", "hijack", "history", "aspath"],
        default=[],
        help="Run only specified modules",
    )

    # --- Misc ---
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Verbose output",
    )
    parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip HTML report generation (print findings only)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        metavar="SECONDS",
        help="WHOIS socket timeout in seconds (default: 10)",
    )

    args = parser.parse_args()

    # Validate prefix format if given
    if args.prefix:
        import ipaddress
        try:
            ipaddress.ip_network(args.prefix, strict=False)
        except ValueError:
            parser.error(f"Invalid CIDR prefix: {args.prefix}")

    return args