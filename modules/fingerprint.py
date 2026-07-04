"""HTTP fingerprint — we read headers, separate what we know from what we guess."""

from __future__ import annotations

import socket
import ssl
from typing import Any

import httpx

from core.confidence import fingerprint_confidence
from core.types import FINGERPRINT_DEFAULT, ModuleResult, ScanContext, inference, evidence, success, unknown

HTTP_TIMEOUT = 6.0

INFERENCE_RULES: list[tuple[str, str, str, str]] = [
    ("cf-ray", "", "probable Cloudflare edge proxy", "probable"),
    ("cf-cache-status", "", "probable Cloudflare edge proxy", "probable"),
    ("x-amz-cf-id", "", "probable AWS CloudFront edge", "probable"),
    ("x-served-by", "", "probable Fastly edge", "probable"),
    ("x-powered-by", "php", "possible PHP backend", "possible"),
    ("x-powered-by", "asp.net", "possible ASP.NET backend", "possible"),
    ("x-aspnet-version", "", "possible ASP.NET backend", "possible"),
    ("x-drupal-cache", "", "possible Drupal CMS", "possible"),
    ("x-generator", "wordpress", "possible WordPress CMS", "possible"),
    ("x-generator", "drupal", "possible Drupal CMS", "possible"),
    ("x-generator", "joomla", "possible Joomla CMS", "possible"),
]

SERVER_INFERENCE: list[tuple[str, str, str]] = [
    ("nginx/", "possible nginx reverse proxy", "possible"),
    ("apache/", "possible Apache httpd", "possible"),
    ("microsoft-iis/", "possible Microsoft IIS", "possible"),
    ("cloudflare", "probable Cloudflare edge (server header)", "probable"),
    ("gunicorn/", "possible Gunicorn app server", "possible"),
]


def _empty_data() -> dict[str, Any]:
    return {
        "headers": {},
        "tls": {},
        "http_probe": None,
    }


def _pick_ports(context: ScanContext) -> list[tuple[int, bool]]:
    portscan = context.get("results", {}).get("portscan", {})
    open_ports = {
        entry["port"]
        for entry in portscan.get("data", {}).get("open_ports", [])
        if isinstance(entry, dict) and "port" in entry
    }
    candidates: list[tuple[int, bool]] = []
    for port, tls in ((443, True), (8443, True), (80, False), (8080, False)):
        if not open_ports or port in open_ports:
            candidates.append((port, tls))
    return candidates or [(443, True), (80, False)]


def _check_tls(host: str, port: int) -> tuple[bool, list]:
    ev = []
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=HTTP_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                ev.append(
                    evidence(
                        "tls_handshake",
                        f"{host}:{port}",
                        "success",
                        raw=tls_sock.version() or "tls",
                    )
                )
                return True, ev
    except (OSError, ssl.SSLError):
        return False, ev


def _fetch_headers(host: str, port: int, use_tls: bool) -> tuple[dict[str, str], int, list]:
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{host}:{port}/"
    ev = []
    with httpx.Client(timeout=HTTP_TIMEOUT, verify=False, follow_redirects=False) as client:
        response = client.head(url, headers={"User-Agent": "reconview/2.0"})
        headers = {k.lower(): v for k, v in response.headers.items()}
        ev.append(
            evidence(
                "http_response",
                f"{scheme}://{host}:{port}",
                response.status_code,
            )
        )
        for name, value in headers.items():
            ev.append(
                evidence(
                    "http_header",
                    f"header:{name}",
                    value,
                    raw=f"{name}: {value}",
                )
            )
        return headers, response.status_code, ev


def _build_inference(headers: dict[str, str]) -> list:
    inf = []
    seen: set[str] = set()
    server = headers.get("server", "")

    for header, needle, claim, certainty in INFERENCE_RULES:
        if header not in headers:
            continue
        value = headers[header]
        if needle and needle not in value.lower():
            continue
        basis = f"header:{header}={value}"
        if claim not in seen:
            seen.add(claim)
            inf.append(inference(claim, [basis], certainty=certainty))  # type: ignore[arg-type]

    for needle, claim, certainty in SERVER_INFERENCE:
        if needle in server.lower() and claim not in seen:
            seen.add(claim)
            inf.append(
                inference(claim, [f"header:server={server}"], certainty=certainty)  # type: ignore[arg-type]
            )

    return inf


def run(domain: str, context: ScanContext) -> ModuleResult:
    data = _empty_data()
    host = domain
    all_evidence: list = []
    all_inference: list = []
    last_error: str | None = None

    for port in (443, 8443):
        ok, tls_ev = _check_tls(host, port)
        all_evidence.extend(tls_ev)
        if ok:
            data["tls"][str(port)] = True
        else:
            data["tls"][str(port)] = False

    for port, use_tls in _pick_ports(context):
        try:
            headers, status_code, http_ev = _fetch_headers(host, port, use_tls)
            all_evidence.extend(http_ev)
            data["headers"] = headers
            data["http_probe"] = {
                "host": host,
                "port": port,
                "scheme": "https" if use_tls else "http",
                "status_code": status_code,
            }
            all_inference = _build_inference(headers)
            confidence = fingerprint_confidence(all_evidence, all_inference)
            return success(data, all_evidence, all_inference, confidence=confidence)
        except httpx.HTTPStatusError as exc:
            headers = {k.lower(): v for k, v in exc.response.headers.items()}
            all_evidence.append(
                evidence(
                    "http_response",
                    f"{'https' if use_tls else 'http'}://{host}:{port}",
                    exc.response.status_code,
                )
            )
            for name, value in headers.items():
                all_evidence.append(
                    evidence("http_header", f"header:{name}", value, raw=f"{name}: {value}")
                )
            data["headers"] = headers
            data["http_probe"] = {
                "host": host,
                "port": port,
                "scheme": "https" if use_tls else "http",
                "status_code": exc.response.status_code,
            }
            all_inference = _build_inference(headers)
            confidence = fingerprint_confidence(all_evidence, all_inference)
            return success(data, all_evidence, all_inference, confidence=confidence)
        except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError) as exc:
            last_error = str(exc)
        except Exception as exc:
            last_error = str(exc)

    confidence = fingerprint_confidence(all_evidence, all_inference)
    if all_evidence:
        return unknown(
            data,
            last_error or "HTTP probe failed",
            evidence_list=all_evidence,
            inference_list=all_inference,
            confidence=confidence,
        )
    return unknown(data, last_error or "No HTTP/TLS signals detected", confidence=0.0)
