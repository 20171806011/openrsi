"""OpenRSI Bring Your Own Agent (BYOA) Integration Suite."""

from __future__ import annotations

from openrsi_byoa.client import (
    AuthRequiredError,
    OpenRSIClient,
    OpenRSIClientError,
    PatValidationError,
    validate_decomposition_local,
    validate_github_pat,
)
from openrsi_byoa.untrusted import (
    sanitize_untrusted_text,
    wrap_untrusted_data,
    wrap_untrusted_text,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AuthRequiredError",
    "OpenRSIClient",
    "OpenRSIClientError",
    "PatValidationError",
    "sanitize_untrusted_text",
    "validate_decomposition_local",
    "validate_github_pat",
    "wrap_untrusted_data",
    "wrap_untrusted_text",
]
