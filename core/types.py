"""Data structure — facts vs inference, kept separate."""

from __future__ import annotations

import copy
from typing import Any, Literal, TypedDict

Status = Literal["success", "error", "timeout", "unknown"]


class EvidenceItem(TypedDict, total=False):
    type: str
    source: str
    value: Any
    raw: str


class InferenceItem(TypedDict, total=False):
    claim: str
    basis: list[str]
    certainty: Literal["possible", "probable"]


class ModuleResult(TypedDict):
    status: Status
    data: dict[str, Any]
    error: str | None
    evidence: list[EvidenceItem]
    inference: list[InferenceItem]
    confidence: float


def _clamp_confidence(value: float) -> float:
    return max(0.0, min(1.0, round(float(value), 2)))


def evidence(
    type_: str,
    source: str,
    value: Any,
    raw: str | None = None,
) -> EvidenceItem:
    item: EvidenceItem = {"type": type_, "source": source, "value": value}
    if raw is not None:
        item["raw"] = raw
    return item


def inference(
    claim: str,
    basis: list[str],
    certainty: Literal["possible", "probable"] = "possible",
) -> InferenceItem:
    return {"claim": claim, "basis": basis, "certainty": certainty}


def make_result(
    status: Status,
    data: dict[str, Any],
    error: str | None = None,
    evidence_list: list[EvidenceItem] | None = None,
    inference_list: list[InferenceItem] | None = None,
    confidence: float = 0.0,
) -> ModuleResult:
    return {
        "status": status,
        "data": data,
        "error": error,
        "evidence": evidence_list or [],
        "inference": inference_list or [],
        "confidence": _clamp_confidence(confidence),
    }


def success(
    data: dict[str, Any],
    evidence_list: list[EvidenceItem],
    inference_list: list[InferenceItem] | None = None,
    confidence: float = 0.0,
) -> ModuleResult:
    return make_result("success", data, None, evidence_list, inference_list, confidence)


def unknown(
    data: dict[str, Any],
    error: str | None = None,
    evidence_list: list[EvidenceItem] | None = None,
    inference_list: list[InferenceItem] | None = None,
    confidence: float = 0.0,
) -> ModuleResult:
    return make_result("unknown", data, error, evidence_list, inference_list, confidence)


def timeout_result(
    data: dict[str, Any],
    error: str | None = None,
    evidence_list: list[EvidenceItem] | None = None,
    confidence: float = 0.0,
) -> ModuleResult:
    return make_result("timeout", data, error, evidence_list, None, confidence)


def error_result(
    data: dict[str, Any],
    error: str,
    status: Status = "error",
    evidence_list: list[EvidenceItem] | None = None,
    confidence: float = 0.0,
) -> ModuleResult:
    return make_result(status, data, error, evidence_list, None, confidence)


def normalize_result(result: ModuleResult, default_data: dict[str, Any]) -> ModuleResult:
    status = result.get("status", "unknown")
    if status not in ("success", "error", "timeout", "unknown"):
        status = "unknown"

    data = result.get("data")
    if not isinstance(data, dict):
        data = copy.deepcopy(default_data)
    else:
        merged = copy.deepcopy(default_data)
        merged.update(data)
        data = merged

    error = result.get("error")
    if error is not None and not isinstance(error, str):
        error = str(error)

    ev = result.get("evidence")
    if not isinstance(ev, list):
        ev = []

    inf = result.get("inference")
    if not isinstance(inf, list):
        inf = []

    confidence = result.get("confidence", 0.0)
    try:
        confidence = float(confidence)
    except (TypeError, ValueError):
        confidence = 0.0

    return make_result(status, data, error, ev, inf, confidence)


class ScanContext(TypedDict, total=False):
    domain: str
    results: dict[str, ModuleResult]
    verbose: bool


def _field(value: str = "UNKNOWN", source: str = "none") -> dict[str, str]:
    return {"value": value, "source": source}


DNS_DEFAULT: dict[str, Any] = {"A": [], "AAAA": [], "MX": [], "NS": [], "TXT": []}
WHOIS_DEFAULT: dict[str, Any] = {
    "registrar": _field(),
    "created": _field(),
    "expires": _field(),
    "organization": _field(),
}
PORTSCAN_DEFAULT: dict[str, Any] = {
    "open_ports": [],
    "scan": {"target_host": "UNKNOWN", "probed_ports": [], "summary": {}},
}
FINGERPRINT_DEFAULT: dict[str, Any] = {
    "headers": {},
    "tls": {},
    "http_probe": None,
}

MODULE_DEFAULTS: dict[str, dict[str, Any]] = {
    "dns": DNS_DEFAULT,
    "whois": WHOIS_DEFAULT,
    "portscan": PORTSCAN_DEFAULT,
    "fingerprint": FINGERPRINT_DEFAULT,
}


def default_data_for(module_name: str) -> dict[str, Any]:
    return copy.deepcopy(MODULE_DEFAULTS.get(module_name, {}))
