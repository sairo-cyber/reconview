"""Scan engine — runs all modules in order, collects results."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from core.executor import safe_run_module
from core.logging import finish, start_scan
from core.types import ModuleResult, ScanContext, default_data_for, normalize_result
from modules import dns, fingerprint, portscan, whois
from report.risk import compute_risk

PipelineStep = tuple[str, Callable[[str, ScanContext], ModuleResult], float]

PIPELINE: list[PipelineStep] = [
    ("dns", dns.run, 15.0),
    ("whois", whois.run, 25.0),
    ("portscan", portscan.run, 90.0),
    ("fingerprint", fingerprint.run, 25.0),
]


def _compute_summary(modules: dict[str, ModuleResult]) -> dict[str, Any]:
    confidences = [m.get("confidence", 0.0) for m in modules.values()]
    evidence_total = sum(len(m.get("evidence", [])) for m in modules.values())
    inference_total = sum(len(m.get("inference", [])) for m in modules.values())
    avg_confidence = round(sum(confidences) / len(confidences), 2) if confidences else 0.0

    statuses = [m.get("status", "unknown") for m in modules.values()]
    if all(s == "success" for s in statuses):
        overall = "success"
    elif any(s == "success" for s in statuses):
        overall = "partial"
    elif all(s in ("timeout", "error") for s in statuses):
        overall = "failed"
    else:
        overall = "partial"

    return {
        "overall_status": overall,
        "average_confidence": avg_confidence,
        "evidence_count": evidence_total,
        "inference_count": inference_total,
        "modules_run": len(modules),
        "modules_success": sum(1 for s in statuses if s == "success"),
    }


def run_scan(domain: str, verbose: bool = False) -> dict[str, Any]:
    from core.logging import set_verbose

    set_verbose(verbose)

    domain = domain.strip().lower().rstrip(".")
    start_scan(domain)

    context: ScanContext = {"domain": domain, "results": {}, "verbose": verbose}
    results: dict[str, ModuleResult] = {}

    for name, func, step_timeout in PIPELINE:
        result = safe_run_module(name, func, domain, context, timeout=step_timeout)
        results[name] = result
        context["results"][name] = result

    summary = _compute_summary(results)
    risk = compute_risk({"modules": results})
    finish()

    return {
        "domain": domain,
        "summary": summary,
        "risk": risk,
        "modules": results,
    }


def get_module_result(scan: dict[str, Any], module: str) -> ModuleResult:
    modules = scan.get("modules", {})
    raw = modules.get(module, {})
    return normalize_result(raw, default_data_for(module))
