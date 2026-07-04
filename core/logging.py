"""Verbose logs to stderr — keeps your normal output clean."""

from __future__ import annotations

import sys
from typing import TextIO

_verbose = False
_stream: TextIO = sys.stderr

MODULE_LABEL = {
    "dns": "DNS",
    "whois": "WHOIS",
    "portscan": "PORTS",
    "fingerprint": "FINGERPRINT",
}

START_MESSAGES = {
    "dns": "looking up records...",
    "whois": "checking owner info...",
    "portscan": "testing for open ports...",
    "fingerprint": "checking server headers...",
}


def set_verbose(enabled: bool) -> None:
    global _verbose
    _verbose = enabled


def is_verbose() -> bool:
    return _verbose


def log(message: str) -> None:
    if _verbose:
        print(message, file=_stream)


def start_scan(domain: str) -> None:
    """Print scan start message to verbose output."""
    if _verbose:
        print(f"→ starting scan on {domain}...", file=_stream)
        blank()


def step(module: str, message: str | None = None) -> None:
    """Show what module is running now."""
    if not _verbose:
        return
    label = MODULE_LABEL.get(module, module.upper())
    text = message or START_MESSAGES.get(module, "running...")
    print(f"[{label}] {text}", file=_stream)


def done(message: str) -> None:
    """Module finished successfully."""
    if _verbose:
        print(f"✔ {message}", file=_stream)


def warn(message: str) -> None:
    """Something went wrong but we're continuing."""
    if _verbose:
        print(f"✘ {message}", file=_stream)


def blank() -> None:
    if _verbose:
        print(file=_stream)


def finish(message: str = "analysis complete") -> None:
    """Print final message when scan is done."""
    if _verbose:
        blank()
        print(f"[FINISH] {message}", file=_stream)


def module_summary(name: str, result: dict) -> str:
    """Human one-liner after each module — for verbose mode only."""
    status = result.get("status", "unknown")
    data = result.get("data", {})
    evidence = result.get("evidence", [])

    if name == "dns":
        if status == "success":
            return f"found {len(evidence)} records"
        return "no records found"

    if name == "whois":
        if status == "success":
            registrar = data.get("registrar", {})
            source = registrar.get("source", "unknown") if isinstance(registrar, dict) else "unknown"
            return f"{source} source used"
        return "ownership data unavailable"

    if name == "portscan":
        open_ports = data.get("open_ports", [])
        if open_ports:
            return f"{len(open_ports)} open ports detected"
        if status == "success":
            return "no open ports detected"
        return "scan incomplete"

    if name == "fingerprint":
        probe = data.get("http_probe")
        if probe:
            return f"HTTP {probe.get('status_code')} on port {probe.get('port')}"
        tls = data.get("tls", {})
        if any(tls.values()):
            return "TLS detected, no HTTP headers"
        return "no HTTP/TLS signals"

    return status
