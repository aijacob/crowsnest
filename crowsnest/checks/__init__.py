"""Check registry.

Checks are intentionally scoped to defensive hygiene and misconfiguration
detection: things a site owner would run against their own property. Each check
returns Findings backed by observed evidence. There is no payload/exploit
machinery here by design (see SECURITY.md).
"""

from __future__ import annotations

from .base import Check
from .security_headers import SecurityHeadersCheck
from .cookies import CookieSecurityCheck
from .cors import CorsReflectionCheck
from .transport import HttpsRedirectCheck
from .info_disclosure import InfoDisclosureCheck
from .mixed_content import MixedContentCheck
from .sri import SubresourceIntegrityCheck
from .dir_listing import DirectoryListingCheck
from .cache_control import CacheControlCheck
from .open_redirect import OpenRedirectCheck
from .tls_config import TlsConfigCheck
from .active_content import InlineActiveContentCheck
from .url_text import UrlTextReflectionCheck
from .exposed_token import ExposedTokenCheck
from .exposed_files import ExposedFilesCheck
from .exposed_secret import ExposedSecretCheck
from .js_library import JsLibraryCheck
from .security_txt import SecurityTxtCheck
from .exposed_panel import ExposedPanelCheck
from .api_exposure import ApiExposureCheck
from .exposed_mcp import ExposedMcpCheck
from .third_party import ThirdPartyScriptCheck
from .end_of_support import EndOfSupportCheck
from .delivery import DeliveryCheck

ALL_CHECKS: list[type[Check]] = [
    SecurityHeadersCheck,
    CookieSecurityCheck,
    CorsReflectionCheck,
    HttpsRedirectCheck,
    InfoDisclosureCheck,
    MixedContentCheck,
    SubresourceIntegrityCheck,
    DirectoryListingCheck,
    CacheControlCheck,
    OpenRedirectCheck,
    TlsConfigCheck,
    InlineActiveContentCheck,
    UrlTextReflectionCheck,
    ExposedTokenCheck,
    ExposedFilesCheck,
    ExposedSecretCheck,
    JsLibraryCheck,
    SecurityTxtCheck,
    ExposedPanelCheck,
    ApiExposureCheck,
    ExposedMcpCheck,
    ThirdPartyScriptCheck,
    EndOfSupportCheck,
    DeliveryCheck,
]

REGISTRY: dict[str, type[Check]] = {c.id: c for c in ALL_CHECKS}


def select(ids: list[str] | None) -> list[Check]:
    """Instantiate checks by id, or all checks when ids is falsy."""
    if not ids:
        return [c() for c in ALL_CHECKS]
    unknown = [i for i in ids if i not in REGISTRY]
    if unknown:
        raise ValueError(f"unknown check(s): {', '.join(unknown)}")
    return [REGISTRY[i]() for i in ids]


__all__ = ["Check", "ALL_CHECKS", "REGISTRY", "select"]
