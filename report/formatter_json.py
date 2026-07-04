"""JSON report formatter."""

from __future__ import annotations

import json
from typing import Any

from engine import get_module_result
from report.risk import compute_risk


def format_report(scan: dict[str, Any], indent: int = 2) -> str:
    modules = {
        name: get_module_result(scan, name)
        for name in ("dns", "whois", "portscan", "fingerprint")
    }
    output = {
        "domain": scan.get("domain", "UNKNOWN"),
        "summary": scan.get("summary", {}),
        "risk": compute_risk({"modules": modules}),
        "modules": modules,
    }
    return json.dumps(output, indent=indent, ensure_ascii=False) + "\n"
