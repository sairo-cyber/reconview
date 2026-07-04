"""DNS — just the records, nothing made up."""

from __future__ import annotations

import socket
from typing import Any

import dns.exception
import dns.resolver

from core.confidence import dns_confidence
from core.types import DNS_DEFAULT, ModuleResult, ScanContext, error_result, evidence, success, unknown

RESOLVER_TIMEOUT = 5.0


def _configure_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = RESOLVER_TIMEOUT
    return resolver


def _resolve_records(
    resolver: dns.resolver.Resolver,
    domain: str,
    rdtype: str,
) -> list[str]:
    try:
        answers = resolver.resolve(domain, rdtype)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.NoMetaqueries,
    ):
        return []
    except dns.exception.Timeout:
        raise
    except dns.exception.DNSException:
        return []

    records: list[str] = []
    for rdata in answers:
        if rdtype == "MX":
            records.append(f"{rdata.preference} {rdata.exchange}".strip())
        elif rdtype == "TXT":
            records.append(rdata.to_text().strip('"'))
        else:
            records.append(str(rdata).rstrip("."))
    return sorted(set(records))


def _resolve_a_aaaa(domain: str) -> tuple[list[str], list[str]]:
    a_records: list[str] = []
    aaaa_records: list[str] = []

    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(
            domain, None, type=socket.SOCK_STREAM
        ):
            if family == socket.AF_INET:
                a_records.append(sockaddr[0])
            elif family == socket.AF_INET6:
                aaaa_records.append(sockaddr[0])
    except socket.gaierror:
        pass

    return sorted(set(a_records)), sorted(set(aaaa_records))


def _build_evidence(data: dict[str, Any]) -> list:
    ev = []
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        for record in data.get(rtype, []):
            ev.append(
                evidence(
                    "dns_record",
                    f"dns:{rtype}",
                    record,
                    raw=f"{rtype} {record}",
                )
            )
    return ev


def run(domain: str, context: ScanContext) -> ModuleResult:
    del context
    data: dict[str, Any] = {k: list(v) for k, v in DNS_DEFAULT.items()}

    try:
        resolver = _configure_resolver()
        data["MX"] = _resolve_records(resolver, domain, "MX")
        data["NS"] = _resolve_records(resolver, domain, "NS")
        data["TXT"] = _resolve_records(resolver, domain, "TXT")
        data["A"], data["AAAA"] = _resolve_a_aaaa(domain)

        ev = _build_evidence(data)
        confidence = dns_confidence(ev)

        if confidence == 0.0:
            return unknown(data, "No DNS records found", evidence_list=ev, confidence=0.0)

        return success(data, ev, confidence=confidence)
    except dns.exception.Timeout:
        return error_result(
            data, "DNS resolution timed out", status="timeout", confidence=0.0
        )
    except Exception as exc:
        return error_result(data, str(exc), confidence=0.0)
