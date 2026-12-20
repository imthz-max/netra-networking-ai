---
name: fastapi
description: >-
  Use when building, reviewing, securing, or testing FastAPI HTTP APIs,
  Pydantic v2 request/response schemas, ASGI server configuration, middleware,
  authentication guards, or in-process ASGI tests.
---

# FastAPI & ASGI Backend Engineering

Follow modern FastAPI conventions paired with defense-in-depth ASGI hardening.

## Modern Route & Dependency Patterns

- Use `typing.Annotated` (PEP 593) for all path, query, header, cookie, body, and `Depends(...)` parameters so metadata stays decoupled from defaults:
  ```python
  async def get_item(
      item_id: Annotated[UUID, Path()],
      svc: Annotated[Service, Depends(get_service)],
  ) -> ItemResponse: ...
  ```
- Group multi-field query/header inputs into strict Pydantic models (`extra="forbid"`, `strict=True`, `hide_input_in_errors=True`).
- Separate internal persistence/domain models from HTTP request and response contracts; enforce explicit return types or `response_model` so internal flags, secrets, or ORM columns never leak. Use `ConfigDict(from_attributes=True)` only on sanitized read DTOs.
- Use `async def` only when handlers perform true non-blocking async I/O (`await`); use plain `def` for synchronous/blocking SQLite or CPU calls so FastAPI dispatches them to Starlette's threadpool automatically without stalling the event loop.
- Manage startup/shutdown resources (engines, pools, background state) via FastAPI's `lifespan` async context manager rather than deprecated `@app.on_event` hooks.

## ASGI Server & Security Hardening

- **Bind scope**: Bind local services to `127.0.0.1` (`uvicorn.Config(..., host="127.0.0.1", access_log=False, proxy_headers=False, server_header=False)`) so host headers, client IPs, and server banners are never trusted or leaked unnecessarily.
- **Host header protection**: Register `TrustedHostMiddleware(allowed_hosts=["127.0.0.1", "localhost"])` (or exact production hostnames) to mitigate Host-header injection and DNS rebinding.
- **Authentication**: Verify Bearer tokens with constant-time `secrets.compare_digest(header.encode(), expected.encode())`. Require high-entropy tokens (e.g., >= 32 visible ASCII characters) and keep every `/api/*` endpoint—including `/api/v1/openapi.json`—behind auth when exposing private diagnostics.
- **Interactive docs**: Set `docs_url=None` and `redoc_url=None` (and disable or gate `openapi_url`) when endpoints should not be publicly browsable.
- **Payload & DoS bounds**: Enforce request size limits in HTTP middleware (parse `Content-Length`, reject negative/oversized payloads with `413`, and reject unvalidated `Transfer-Encoding` when streaming bodies are unsupported).
- **Security headers**: Set `Cache-Control: no-store`, `Content-Security-Policy` (`default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` for local SPA shells or `default-src 'none'` for pure JSON APIs), `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`.
- **CORS**: Never combine `allow_origins=["*"]` with `allow_credentials=True`. Omit CORS entirely for same-origin apps, or enumerate exact origins, methods, and headers.
- **Safe errors**: Override `RequestValidationError` to return generic messages (`{"detail": "Invalid request"}` with `422`) and enable `hide_input_in_errors=True` so rejected secrets/payloads are never echoed.

## Concurrency & State Control

- Guard single-flight operations (e.g., active diagnostics/jobs) with explicit task tracking and `409 Conflict` responses rather than queuing unbounded work.
- Handle `asyncio.CancelledError` cleanly in task runners so cancellation transitions state and cleans up locks reliably.

## Testing

- Test routes in-process without opening network sockets using `httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765")`.
- Verify: `401` on missing/malformed/wrong-scheme auth across every data and OpenAPI route, `400` on untrusted `Host` headers, `413` on oversized bodies, `422` on extra/invalid fields without echoing input values, and absence of tokens in HTML/static assets/error responses.
