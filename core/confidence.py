"""Traceable confidence scoring — derived only from evidence quality."""

from __future__ import annotations

from core.types import EvidenceItem, InferenceItem

UNKNOWN = "UNKNOWN"


def _count_type(evidence: list[EvidenceItem], type_: str) -> int:
    return sum(1 for e in evidence if e.get("type") == type_)


def dns_confidence(evidence: list[EvidenceItem]) -> float:
    """DNS: 0.9–1.0 when record types are present; formula = 0.85 + 0.03 * types."""
    types = _count_type(evidence, "dns_record")
    if types == 0:
        return 0.0
    has_a = any(e.get("source", "").startswith("dns:A") for e in evidence)
    has_ns = any(e.get("source", "").startswith("dns:NS") for e in evidence)
    score = 0.85 + types * 0.03
    if has_a and has_ns:
        score = min(1.0, score + 0.05)
    return round(min(1.0, max(0.9, score)) if types >= 2 else min(0.89, score), 2)


def whois_confidence(evidence: list[EvidenceItem]) -> float:
    """WHOIS/RDAP: 0.7–0.9 based on sourced field count."""
    rdap = _count_type(evidence, "rdap_field")
    whois = _count_type(evidence, "whois_field")
    fields = rdap + whois
    if fields == 0:
        return 0.0
    if rdap >= 4:
        return 0.9
    if rdap >= 2:
        return 0.8
    if rdap == 1:
        return 0.7
    if whois >= 2:
        return 0.65
    return 0.7


def portscan_confidence(evidence: list[EvidenceItem], probed: int) -> float:
    """Port scan: based on verified connection evidence vs probe completeness."""
    opens = _count_type(evidence, "tcp_connection")
    probes = _count_type(evidence, "tcp_probe_complete")
    if probed == 0:
        return 0.0
    if opens == 0 and probes >= probed:
        return 0.5
    if opens > 0:
        return round(min(0.7, 0.45 + opens * 0.05), 2)
    return 0.3


def fingerprint_confidence(
    evidence: list[EvidenceItem],
    inference_list: list[InferenceItem],
) -> float:
    """HTTP fingerprint: 0.3–0.7 max from headers/TLS; inference-only capped at 0.4."""
    headers = _count_type(evidence, "http_header")
    tls = _count_type(evidence, "tls_handshake")
    http_resp = _count_type(evidence, "http_response")

    if headers == 0 and tls == 0 and http_resp == 0:
        return 0.0

    score = 0.0
    if http_resp > 0:
        score += 0.25
    if headers > 0:
        score += min(0.35, 0.15 + headers * 0.04)
    if tls > 0:
        score += min(0.15, tls * 0.075)

    score = min(0.7, score)

    if inference_list and headers == 0 and tls == 0:
        return min(0.4, score)
    if inference_list and not headers:
        return min(0.4, score)

    return round(max(0.3, score) if score > 0 else 0.0, 2)
