#!/usr/bin/env python3
"""
BGP Vulnerability Scanner — Main Entry Point
Usage:
    python scan.py --target google.com
    python scan.py --target 8.8.8.8
    python scan.py --prefix 8.8.8.0/24
    python scan.py --asn 15169
"""

from bgp_scanner.cli import parse_args
from bgp_scanner.scanner import BGPScanner


def main():
    args = parse_args()
    scanner = BGPScanner(args)
    scanner.run()


if __name__ == "__main__":
    main()