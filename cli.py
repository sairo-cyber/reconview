"""reconview — scan a domain, get clear answers."""

from __future__ import annotations

import argparse
import re
import sys

from engine import run_scan
from report.formatter_json import format_report as format_json
from report.formatter_terminal import format_report as format_terminal


DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$",
    re.IGNORECASE,
)


def _validate_domain(domain: str) -> str:
    """Check if domain looks real with basic sanity check"""
    domain = domain.strip().lower().rstrip(".")
    if not domain or not DOMAIN_PATTERN.match(domain):
        raise SystemExit(f"Invalid domain: {domain!r}")
    return domain


def _build_parser() -> argparse.ArgumentParser:
    """Set up command-line arguments — reconview takes a domain and optional flags."""
    parser = argparse.ArgumentParser(
        prog="reconview",
        description="Scan a domain — DNS, WHOIS, ports, fingerprint.",
        usage="reconview scan <domain> [-v] [--json]",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Scan a domain")
    scan_parser.add_argument("domain", help="e.g. example.com")
    scan_parser.add_argument("-v", "--verbose", action="store_true", help="Show scan progress")
    scan_parser.add_argument("--json", action="store_true", help="Full JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        parser.print_help()
        return 1

    domain = _validate_domain(args.domain)
    scan = run_scan(domain, verbose=args.verbose)

    if args.json:
        print(format_json(scan), end="")
    else:
        print(format_terminal(scan), end="")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
