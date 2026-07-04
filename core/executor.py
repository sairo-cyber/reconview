"""Thread execution with timeouts — run modules safely without crashing the whole thing."""

from __future__ import annotations

import concurrent.futures
import socket
from collections.abc import Callable
from typing import Any, TypeVar

from core.errors import ModuleTimeoutError
from core.logging import blank, done, step, warn, module_summary
from core.types import ModuleResult, ScanContext, default_data_for, normalize_result

T = TypeVar("T")

DEFAULT_MODULE_TIMEOUT = 30.0


def run_with_timeout(
    func: Callable[..., T],
    timeout: float,
    *args: Any,
    **kwargs: Any,
) -> T:
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(func, *args, **kwargs)
        try:
            return future.result(timeout=timeout)
        except concurrent.futures.TimeoutError as exc:
            raise ModuleTimeoutError(f"Operation timed out after {timeout}s") from exc


def safe_run_module(
    name: str,
    func: Callable[[str, ScanContext], ModuleResult],
    domain: str,
    context: ScanContext,
    timeout: float = DEFAULT_MODULE_TIMEOUT,
) -> ModuleResult:
    """Run a module — catch errors so one failure doesn't break everything."""
    default = default_data_for(name)
    step(name)
    try:
        result = run_with_timeout(func, timeout, domain, context)
        normalized = normalize_result(result, default)
        if normalized["status"] in ("success", "unknown"):
            done(module_summary(name, normalized))
        else:
            warn(module_summary(name, normalized))
        blank()
        return normalized
    except ModuleTimeoutError as exc:
        warn(f"timed out — {exc}")
        blank()
        return normalize_result(
            {
                "status": "timeout",
                "data": default,
                "error": str(exc),
                "evidence": [],
                "inference": [],
                "confidence": 0.0,
            },
            default,
        )
    except socket.timeout as exc:
        warn(f"timed out — {exc}")
        blank()
        return normalize_result(
            {
                "status": "timeout",
                "data": default,
                "error": str(exc),
                "evidence": [],
                "inference": [],
                "confidence": 0.0,
            },
            default,
        )
    except Exception as exc:
        warn(f"error — {exc}")
        blank()
        return normalize_result(
            {
                "status": "error",
                "data": default,
                "error": str(exc),
                "evidence": [],
                "inference": [],
                "confidence": 0.0,
            },
            default,
        )
