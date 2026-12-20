"""Secret and sensitive network-data redaction."""

import re
from collections.abc import Mapping

_SECRET_PATTERN = re.compile(
    r"(?is)"
    r"\b(?:api[ _-]?key|token|password|passwd|secret|authorization|x-goog-api-key)\s*[:=]\s*"
    r"(?:(?:bearer|basic|token)\s+)?\S+"
    r"|\bbearer\s+\S+"
    r"|://[^/\s:@]+:[^/\s@]+@"
    r"|/bot[1-9][0-9]{0,15}:[A-Za-z0-9_-]{20,100}\b"
    r"|-----BEGIN [^\n]*PRIVATE KEY-----.*?-----END [^\n]*PRIVATE KEY-----"
    r"|-----BEGIN [^\n]*PRIVATE KEY-----"
    r"|\b(?:sk-|gsk_|ghp_|AIza|sk-or-)[A-Za-z0-9_-]{12,}"
)
_IPV4_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
_MAC_PATTERN = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
_SENSITIVE_KEY_NAMES = frozenset(
    {"api_key", "token", "password", "passwd", "secret", "authorization", "private_key"}
)


def contains_sensitive_data(text: str) -> bool:
    """Detect credential-like substrings before model dispatch or external logging."""
    return bool(_SECRET_PATTERN.search(text))


def redact_text(text: str, *, redact_network: bool = False) -> str:
    """Mask secrets and optionally non-loopback IPv4/MAC addresses."""
    cleaned = _SECRET_PATTERN.sub("[REDACTED_SECRET]", text)
    if redact_network:

        def _mask_ip(match: re.Match[str]) -> str:
            ip = match.group(0)
            return ip if ip == "127.0.0.1" else "[REDACTED_IP]"

        cleaned = _IPV4_PATTERN.sub(_mask_ip, cleaned)
        cleaned = _MAC_PATTERN.sub("[REDACTED_MAC]", cleaned)
    return cleaned


def sanitize_mapping(
    data: Mapping[str, object], *, redact_network: bool = False
) -> dict[str, object]:
    """Return a copy with sensitive keys and embedded secret patterns redacted."""
    sanitized: dict[str, object] = {}
    for key, value in data.items():
        if key.lower() in _SENSITIVE_KEY_NAMES:
            sanitized[key] = "[REDACTED_SECRET]"
        elif isinstance(value, str):
            sanitized[key] = redact_text(value, redact_network=redact_network)
        elif isinstance(value, Mapping):
            sanitized[key] = sanitize_mapping(
                {str(k): v for k, v in value.items()}, redact_network=redact_network
            )
        else:
            sanitized[key] = value
    return sanitized
