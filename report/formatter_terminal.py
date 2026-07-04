"""Terminal output — clean and quick, fits on one screen."""

from __future__ import annotations

from typing import Any

from engine import get_module_result


def _icon(status: str) -> str:
    if status == "success":
        return "✔"
    if status in ("unknown", "timeout"):
        return "~"
    return "✘"


def _join(values: list[str], limit: int = 3) -> str:
    if not values:
        return "none"
    if len(values) <= limit:
        return ", ".join(values)
    rest = len(values) - limit
    return ", ".join(values[:limit]) + f" (+{rest} more)"


def _field(field: Any) -> str:
    if isinstance(field, dict):
        val = field.get("value", "UNKNOWN")
        src = field.get("source", "none")
        if val == "UNKNOWN":
            return "unknown"
        return f"{val} [{src}]"
    return str(field)


def _risk_label(scan: dict[str, Any]) -> str:
    level = scan.get("risk", {}).get("level", "none")
    return {"none": "LOW", "low": "LOW", "medium": "MEDIUM", "high": "HIGH"}.get(
        level, level.upper()
    )


def format_report(scan: dict[str, Any]) -> str:
    domain = scan.get("domain", "UNKNOWN")
    summary = scan.get("summary", {})
    dns = get_module_result(scan, "dns")
    whois = get_module_result(scan, "whois")
    portscan = get_module_result(scan, "portscan")
    fingerprint = get_module_result(scan, "fingerprint")

    modules = [
        ("DNS", dns),
        ("WHOIS", whois),
        ("PORTS", portscan),
        ("FINGERPRINT", fingerprint),
    ]

    lines = [
        f"TARGET: {domain}",
        "",
    ]
    for label, mod in modules:
        lines.append(f"{label}: {_icon(mod['status'])}")
    lines.extend(
        [
            "",
            f"RISK: {_risk_label(scan)}",
            f"CONFIDENCE: {summary.get('average_confidence', 0.0)}",
            "",
            "—" * 40,
            "",
        ]
    )

    d = dns["data"]
    lines.extend(
        [
            "DNS",
            f"  A:     {_join(d.get('A', []))}",
            f"  NS:    {_join(d.get('NS', []))}",
            f"  MX:    {_join(d.get('MX', []))}",
            "",
        ]
    )

    w = whois["data"]
    lines.extend(
        [
            "WHOIS",
            f"  Registrar: {_field(w.get('registrar'))}",
            f"  Created:   {_field(w.get('created'))}",
            f"  Expires:   {_field(w.get('expires'))}",
            "",
        ]
    )

    ports = portscan["data"].get("open_ports", [])
    lines.append("PORTS")
    if ports:
        for entry in ports[:8]:
            lines.append(f"  {entry.get('port')}/{entry.get('service', '?')}")
        if len(ports) > 8:
            lines.append(f"  (+{len(ports) - 8} more)")
    else:
        lines.append("  none open")
    lines.append("")

    fp = fingerprint["data"]
    probe = fp.get("http_probe")
    lines.append("FINGERPRINT")
    tls = fp.get("tls", {})
    tls_ok = any(tls.values()) if tls else False
    lines.append(f"  TLS:    {'yes' if tls_ok else 'no'}")
    if probe:
        lines.append(
            f"  HTTP:   {probe.get('status_code')} "
            f"({probe.get('scheme')}://{probe.get('host')}:{probe.get('port')})"
        )
    server = fp.get("headers", {}).get("server")
    if server:
        lines.append(f"  Server: {server}")

    inferences = fingerprint.get("inference", [])
    if inferences:
        lines.append("  Notes:")
        for inf in inferences[:3]:
            if isinstance(inf, dict):
                lines.append(f"    • {inf.get('claim', '?')}")

    errors = [
        (label, mod)
        for label, mod in modules
        if mod.get("error")
    ]
    if errors:
        lines.extend(["", "ISSUES"])
        for label, mod in errors:
            lines.append(f"  {label}: {mod['error']}")

    return "\n".join(lines) + "\n"
