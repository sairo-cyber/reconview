"""Markdown report — facts vs guesses vs risk, clearly separated."""

from __future__ import annotations

from typing import Any

from engine import get_module_result
from report.risk import compute_risk


def _join(values: list[str]) -> str:
    return ", ".join(values) if values else "none"


def _field_value(field: Any) -> str:
    if isinstance(field, dict):
        val = field.get("value", "UNKNOWN")
        src = field.get("source", "none")
        return f"{val} (source={src})"
    return str(field)


def _format_evidence(evidence: list[Any]) -> list[str]:
    lines = []
    for ev in evidence:
        if not isinstance(ev, dict):
            continue
        etype = ev.get("type", "?")
        source = ev.get("source", "?")
        value = ev.get("value", "")
        raw = ev.get("raw")
        if raw:
            lines.append(f"- [{etype}] {source}: {value} (raw: {raw})")
        else:
            lines.append(f"- [{etype}] {source}: {value}")
    return lines or ["- none"]


def _format_inference(inferences: list[Any]) -> list[str]:
    lines = []
    for inf in inferences:
        if not isinstance(inf, dict):
            continue
        claim = inf.get("claim", "?")
        basis = inf.get("basis", [])
        certainty = inf.get("certainty", "?")
        basis_str = "; ".join(basis) if basis else "no basis"
        lines.append(f"- [{certainty}] {claim} — basis: {basis_str}")
    return lines or ["- none"]


def format_report(scan: dict[str, Any]) -> str:
    domain = scan.get("domain", "UNKNOWN")
    dns = get_module_result(scan, "dns")
    whois = get_module_result(scan, "whois")
    portscan = get_module_result(scan, "portscan")
    fingerprint = get_module_result(scan, "fingerprint")
    risk = compute_risk(scan)

    dns_data = dns["data"]
    whois_data = whois["data"]
    ports_data = portscan["data"]
    fp_data = fingerprint["data"]
    scan_info = ports_data.get("scan", {})

    lines = [
        f"TARGET: {domain}",
        "",
        "=== FACTS (evidence-backed) ===",
        "",
        f"DNS [confidence={dns['confidence']}, status={dns['status']}]:",
        f"  A: {_join(dns_data.get('A', []))}",
        f"  AAAA: {_join(dns_data.get('AAAA', []))}",
        f"  MX: {_join(dns_data.get('MX', []))}",
        f"  NS: {_join(dns_data.get('NS', []))}",
        f"  TXT: {_join(dns_data.get('TXT', []))}",
        "",
        f"WHOIS/RDAP [confidence={whois['confidence']}, status={whois['status']}]:",
        f"  Registrar: {_field_value(whois_data.get('registrar'))}",
        f"  Created: {_field_value(whois_data.get('created'))}",
        f"  Expires: {_field_value(whois_data.get('expires'))}",
        f"  Organization: {_field_value(whois_data.get('organization'))}",
        "",
        f"PORTS [confidence={portscan['confidence']}, status={portscan['status']}]:",
        f"  Target: {scan_info.get('target_host', 'UNKNOWN')}",
        f"  Probed: {len(scan_info.get('probed_ports', []))} ports",
    ]

    open_ports = ports_data.get("open_ports", [])
    if open_ports:
        for entry in open_ports:
            lines.append(f"  {entry.get('port')}/tcp open ({entry.get('service', 'unknown')})")
    else:
        lines.append("  none open (verified)")

    http_probe = fp_data.get("http_probe")
    lines.extend([
        "",
        f"HTTP/TLS [confidence={fingerprint['confidence']}, status={fingerprint['status']}]:",
    ])
    if http_probe:
        lines.append(
            f"  Probe: {http_probe.get('scheme')}://{http_probe.get('host')}:"
            f"{http_probe.get('port')} → HTTP {http_probe.get('status_code')}"
        )
    headers = fp_data.get("headers", {})
    if headers:
        lines.append("  Headers:")
        for name, value in sorted(headers.items()):
            lines.append(f"    {name}: {value}")
    tls_map = fp_data.get("tls", {})
    if tls_map:
        for port, ok in sorted(tls_map.items()):
            lines.append(f"  TLS {port}: {'handshake ok' if ok else 'no handshake'}")

    lines.extend([
        "",
        "=== INFERENCE (interpretations, not facts) ===",
        "",
        "DNS:",
        *_format_inference(dns.get("inference", [])),
        "",
        "WHOIS:",
        *_format_inference(whois.get("inference", [])),
        "",
        "PORTS:",
        *_format_inference(portscan.get("inference", [])),
        "",
        "HTTP/TLS:",
        *_format_inference(fingerprint.get("inference", [])),
        "",
        "=== EVIDENCE (audit trail) ===",
        "",
        "DNS:",
        *_format_evidence(dns.get("evidence", [])),
        "",
        "WHOIS:",
        *_format_evidence(whois.get("evidence", [])),
        "",
        "PORTS:",
        *_format_evidence(
            [e for e in portscan.get("evidence", []) if e.get("type") == "tcp_connection"]
        ),
        "",
        "HTTP/TLS:",
        *_format_evidence(fingerprint.get("evidence", [])),
        "",
        "=== RISK (evidence-only) ===",
        "",
        f"Score: {risk['score']} ({risk['level']})",
        f"Method: {risk['method']}",
    ])

    if risk.get("factors"):
        lines.append("Factors:")
        for factor in risk["factors"]:
            lines.append(
                f"  - {factor['factor']} (+{factor['weight']}) source={factor['source']}"
            )
    else:
        lines.append("Factors: none")

    errors = [
        (name, get_module_result(scan, name))
        for name in ("dns", "whois", "portscan", "fingerprint")
        if get_module_result(scan, name).get("error")
    ]
    if errors:
        lines.extend(["", "=== ERRORS ==="])
        for name, mod in errors:
            lines.append(f"{name}: {mod['error']}")

    return "\n".join(lines) + "\n"
