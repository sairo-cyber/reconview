"""Risk score from evidence only — no guessing."""

from __future__ import annotations

from typing import Any

SENSITIVE_PORTS = {21, 22, 23, 25, 135, 139, 445, 1433, 3306, 3389, 5900, 8080}


def compute_risk(scan: dict[str, Any]) -> dict[str, Any]:
    """Calculate risk from what we found — no made-up assumptions."""
    modules = scan.get("modules", {})
    factors: list[dict[str, Any]] = []
    score = 0

    portscan = modules.get("portscan", {})
    for ev in portscan.get("evidence", []):
        if ev.get("type") != "tcp_connection":
            continue
        source = str(ev.get("source", ""))
        port_str = source.rsplit(":", 1)[-1]
        try:
            port = int(port_str)
        except ValueError:
            continue
        if port in SENSITIVE_PORTS:
            factors.append(
                {
                    "factor": f"sensitive_port_open:{port}",
                    "source": source,
                    "weight": 10,
                }
            )
            score += 10

    fingerprint = modules.get("fingerprint", {})
    tls_evidence = [
        e for e in fingerprint.get("evidence", []) if e.get("type") == "tls_handshake"
    ]
    http_evidence = [
        e for e in fingerprint.get("evidence", []) if e.get("type") == "http_response"
    ]
    if http_evidence and not tls_evidence:
        factors.append(
            {
                "factor": "http_without_tls_handshake",
                "source": http_evidence[0].get("source", ""),
                "weight": 5,
            }
        )
        score += 5

    dns = modules.get("dns", {})
    txt_records = [e for e in dns.get("evidence", []) if "TXT" in e.get("source", "")]
    for ev in txt_records:
        value = str(ev.get("value", "")).lower()
        if "v=spf1" in value and "-all" not in value and "~all" not in value:
            factors.append(
                {
                    "factor": "spf_permissive_or_neutral",
                    "source": ev.get("source", ""),
                    "weight": 3,
                }
            )
            score += 3
            break

    return {
        "score": score,
        "level": _level(score),
        "factors": factors,
        "method": "evidence_only",
    }


def _level(score: int) -> str:
    if score == 0:
        return "none"
    if score <= 10:
        return "low"
    if score <= 25:
        return "medium"
    return "high"
