"""Error types for the scan — keeps things organized."""


class ReconviewError(Exception):
    """Base error. we need this to keep errors organized."""


class ModuleError(ReconviewError):
    """Raised when a module fails but we can keep going."""


class ModuleTimeoutError(ModuleError):
    """Raised when a scan takes too long. something's stuck."""


class ValidationError(ReconviewError):
    """Raised when input looks wrong."""
