"""HTTP provider protocol codecs. Network transport is disabled."""

import asyncio
import json
import re
from collections.abc import AsyncIterator, Mapping
from typing import Final

import httpx

from netra.audit import Reason
from netra.core.exceptions import ProviderUnavailableError

_ALLOWED_HOSTED_ORIGINS: Final = frozenset(
    {
        "https://api.groq.com",
        "https://generativelanguage.googleapis.com",
        "https://openrouter.ai",
        "https://api.kilo.ai",
        "https://www.freeai.com",
    }
)
_LOOPBACK_ORIGIN: Final = re.compile(r"^http://(?:127\.0\.0\.1|localhost)(?::[1-9][0-9]{0,4})?$")
_MAX_RESPONSE_BYTES: Final = 2 * 1024 * 1024


def validate_origin(url: str, *, local_only: bool) -> str:
    """Validate URL scheme/host against strict loopback or official provider origins."""
    if "@" in url or "?" in url and "key=" in url.lower():
        raise ProviderUnavailableError("Unsafe endpoint URL", reason=Reason.POLICY)
    scheme, sep, rest = url.partition("://")
    if not sep or not rest:
        raise ProviderUnavailableError("Malformed endpoint URL", reason=Reason.POLICY)
    origin = f"{scheme}://{rest.split('/', 1)[0]}"
    if local_only:
        if _LOOPBACK_ORIGIN.fullmatch(origin) is None:
            raise ProviderUnavailableError(
                "Local endpoint must bind to loopback", reason=Reason.POLICY
            )
        return url.rstrip("/")
    if origin not in _ALLOWED_HOSTED_ORIGINS:
        raise ProviderUnavailableError("Unverified provider origin", reason=Reason.UNTRUSTED)
    return url.rstrip("/")


def _map_status(status_code: int) -> Reason:
    if status_code in {401, 403}:
        return Reason.UNTRUSTED
    if status_code == 402:
        return Reason.PAID
    if status_code == 429:
        return Reason.QUOTA
    return Reason.UNAVAILABLE


def _transport() -> httpx.AsyncBaseTransport:
    """No HTTP runtime has independent proof of a non-billable execution boundary.

    Keep the protocol codecs testable with an in-memory transport. Never construct
    a network client for discovery, health, streaming or inference.
    """
    raise ProviderUnavailableError("HTTP inference is unverified", reason=Reason.UNTRUSTED)


async def request_json(
    method: str,
    url: str,
    *,
    local_only: bool,
    headers: Mapping[str, str] | None = None,
    payload: Mapping[str, object] | None = None,
    timeout_seconds: int = 20,
) -> object:
    """Execute one bounded, non-redirecting JSON request without logging secrets."""
    validate_origin(url, local_only=local_only)
    req_headers = {"Accept": "application/json", **(dict(headers) if headers else {})}
    request = httpx.Request(method, url, headers=req_headers, json=payload)
    try:
        async with _transport() as transport:
            async with asyncio.timeout(timeout_seconds):
                response = await transport.handle_async_request(request)
                try:
                    if 300 <= response.status_code < 400:
                        raise ProviderUnavailableError(
                            "Redirects are disabled for model providers", reason=Reason.UNTRUSTED
                        )
                    if response.status_code != 200:
                        raise ProviderUnavailableError(
                            "Provider request rejected", reason=_map_status(response.status_code)
                        )
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(data) + len(chunk) > _MAX_RESPONSE_BYTES:
                            raise ProviderUnavailableError(
                                "Oversized provider response", reason=Reason.INVALID_OUTPUT
                            )
                        data.extend(chunk)
                finally:
                    await response.aclose()
        return json.loads(data)
    except ProviderUnavailableError:
        raise
    except TimeoutError:
        raise ProviderUnavailableError("Provider timed out", reason=Reason.TIMEOUT) from None
    except ValueError:
        raise ProviderUnavailableError(
            "Invalid JSON response", reason=Reason.INVALID_OUTPUT
        ) from None
    except (OSError, httpx.HTTPError):
        raise ProviderUnavailableError(
            "Provider transport failed", reason=Reason.UNAVAILABLE
        ) from None


async def stream_lines(
    url: str,
    *,
    local_only: bool,
    headers: Mapping[str, str] | None = None,
    payload: Mapping[str, object] | None = None,
    timeout_seconds: int = 20,
) -> AsyncIterator[str]:
    """Stream bounded text lines from a local or verified provider endpoint."""
    validate_origin(url, local_only=local_only)
    req_headers = {
        "Accept": "text/event-stream, application/x-ndjson",
        **(dict(headers) if headers else {}),
    }
    request = httpx.Request("POST", url, headers=req_headers, json=payload)
    total_bytes = 0
    try:
        async with _transport() as transport:
            async with asyncio.timeout(timeout_seconds):
                response = await transport.handle_async_request(request)
                try:
                    if 300 <= response.status_code < 400:
                        raise ProviderUnavailableError(
                            "Redirects are disabled", reason=Reason.UNTRUSTED
                        )
                    if response.status_code != 200:
                        raise ProviderUnavailableError(
                            "Provider stream rejected", reason=_map_status(response.status_code)
                        )
                    buffer = ""
                    async for chunk in response.aiter_bytes():
                        total_bytes += len(chunk)
                        if total_bytes > _MAX_RESPONSE_BYTES:
                            raise ProviderUnavailableError(
                                "Oversized provider stream", reason=Reason.INVALID_OUTPUT
                            )
                        buffer += chunk.decode("utf-8", errors="replace")
                        while "\n" in buffer:
                            line, buffer = buffer.split("\n", 1)
                            yield line.strip()
                    if buffer.strip():
                        yield buffer.strip()
                finally:
                    await response.aclose()
    except ProviderUnavailableError:
        raise
    except TimeoutError:
        raise ProviderUnavailableError("Provider stream timed out", reason=Reason.TIMEOUT) from None
    except (OSError, httpx.HTTPError):
        raise ProviderUnavailableError(
            "Provider stream failed", reason=Reason.UNAVAILABLE
        ) from None
