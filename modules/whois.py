"""WHOIS — tries RDAP first, falls back if needed."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import httpx

from core.confidence import whois_confidence
from core.types import WHOIS_DEFAULT, ModuleResult, ScanContext, error_result, evidence, success, unknown

RDAP_TIMEOUT = 12.0
UNKNOWN = "UNKNOWN"
RDAP_URL = "https://rdap.org/domain/{domain}"


def _empty_data() -> dict[str, Any]:
    import copy

    return copy.deepcopy(WHOIS_DEFAULT)


def _field(value: str, source: str) -> dict[str, str]:
    return {"value": value, "source": source}


def _normalize_date(raw: str | None) -> str:
    if not raw or raw == UNKNOWN:
        return UNKNOWN
    cleaned = str(raw).split(".")[0].replace("Z", "")
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y"):
        try:
            return datetime.strptime(cleaned, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return str(raw)[:10] if len(str(raw)) >= 10 else str(raw)


def _vcard_name(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return str(item[3]).strip()
    return None


def _entity_by_role(entities: list[dict[str, Any]], role: str) -> dict[str, Any] | None:
    for entity in entities:
        if role in (entity.get("roles") or []):
            return entity
        found = _entity_by_role(entity.get("entities") or [], role)
        if found:
            return found
    return None


def _parse_rdap(payload: dict[str, Any]) -> tuple[dict[str, Any], list]:
    data = _empty_data()
    ev = []

    registrar_entity = _entity_by_role(payload.get("entities") or [], "registrar")
    if registrar_entity:
        name = _vcard_name(registrar_entity) or UNKNOWN
        data["registrar"] = _field(name, "rdap")
        if name != UNKNOWN:
            ev.append(evidence("rdap_field", "rdap:entities/registrar", name))

    registrant = _entity_by_role(payload.get("entities") or [], "registrant")
    if registrant:
        org = _vcard_name(registrant) or UNKNOWN
        data["organization"] = _field(org, "rdap")
        if org != UNKNOWN:
            ev.append(evidence("rdap_field", "rdap:entities/registrant", org))

    for event in payload.get("events") or []:
        action = (event.get("eventAction") or "").lower()
        date = event.get("eventDate")
        if action == "registration" and data["created"]["value"] == UNKNOWN:
            val = _normalize_date(date)
            data["created"] = _field(val, "rdap")
            if val != UNKNOWN:
                ev.append(evidence("rdap_field", "rdap:events/registration", val, raw=str(date)))
        elif action in ("expiration", "registrar expiration") and data["expires"]["value"] == UNKNOWN:
            val = _normalize_date(date)
            data["expires"] = _field(val, "rdap")
            if val != UNKNOWN:
                ev.append(evidence("rdap_field", "rdap:events/expiration", val, raw=str(date)))

    return data, ev


def _query_rdap(domain: str) -> dict[str, Any]:
    url = RDAP_URL.format(domain=domain)
    with httpx.Client(timeout=RDAP_TIMEOUT, follow_redirects=True) as client:
        response = client.get(url, headers={"Accept": "application/rdap+json"})
        if response.status_code == 404:
            raise LookupError("Domain not found in RDAP")
        if response.status_code == 429:
            raise RuntimeError("RDAP rate limit reached")
        response.raise_for_status()
        return response.json()


def _query_python_whois(domain: str) -> tuple[dict[str, Any], list]:
    import whois as python_whois

    data = _empty_data()
    ev = []
    record = python_whois.whois(domain)
    if record is None:
        raise LookupError("Empty WHOIS response")

    def _pick(key: str) -> str:
        val = record.get(key)
        if isinstance(val, list):
            val = val[0] if val else None
        return str(val).strip() if val else UNKNOWN

    registrar = _pick("registrar")
    data["registrar"] = _field(registrar, "whois")
    if registrar != UNKNOWN:
        ev.append(evidence("whois_field", "whois:registrar", registrar))

    org = _pick("org") if record.get("org") else _pick("organization")
    data["organization"] = _field(org, "whois")
    if org != UNKNOWN:
        ev.append(evidence("whois_field", "whois:organization", org))

    created = record.get("creation_date")
    if isinstance(created, list):
        created = created[0] if created else None
    created_val = _normalize_date(str(created) if created else None)
    data["created"] = _field(created_val, "whois")
    if created_val != UNKNOWN:
        ev.append(evidence("whois_field", "whois:creation_date", created_val, raw=str(created)))

    expires = record.get("expiration_date")
    if isinstance(expires, list):
        expires = expires[0] if expires else None
    expires_val = _normalize_date(str(expires) if expires else None)
    data["expires"] = _field(expires_val, "whois")
    if expires_val != UNKNOWN:
        ev.append(evidence("whois_field", "whois:expiration_date", expires_val, raw=str(expires)))

    return data, ev


def _has_any_field(data: dict[str, Any]) -> bool:
    return any(data[k]["value"] != UNKNOWN for k in ("registrar", "created", "expires", "organization"))


def run(domain: str, context: ScanContext) -> ModuleResult:
    del context
    data = _empty_data()
    errors: list[str] = []

    try:
        payload = _query_rdap(domain)
        data, ev = _parse_rdap(payload)
        if not _has_any_field(data):
            raise LookupError("RDAP response contained no usable fields")
        return success(data, ev, confidence=whois_confidence(ev))
    except httpx.TimeoutException:
        errors.append("RDAP timeout")
    except httpx.HTTPStatusError as exc:
        errors.append(f"RDAP HTTP {exc.response.status_code}")
    except Exception as exc:
        errors.append(f"RDAP: {exc}")

    try:
        data, ev = _query_python_whois(domain)
        if not _has_any_field(data):
            return unknown(data, "; ".join(errors) or "No WHOIS data parsed", confidence=0.0)
        return success(data, ev, confidence=whois_confidence(ev))
    except Exception as exc:
        errors.append(f"whois: {exc}")

    msg = "; ".join(errors) if errors else "All WHOIS sources failed"
    if any("rate limit" in e.lower() for e in errors):
        return unknown(data, msg, confidence=0.0)
    return error_result(data, msg, confidence=0.0)
