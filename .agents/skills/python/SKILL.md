---
name: python
description: >-
  Use when designing, writing, reviewing, or refactoring Python 3.12+ code,
  async concurrency, Pydantic v2 contracts, isolated subprocess workers,
  packaging with uv, or strict typing, linting, and testing workflows.
---

# Python 3.12+ Engineering

Follow these standards for modern, type-safe, fail-closed Python systems.

## Typing & Contracts (Python 3.12+ / Strict Mypy)

- Target Python 3.12+ features natively: `type Alias = ...`, `X | Y` unions, `list[T]`/`dict[K, V]`/`tuple[T, ...]`, `Self`, `Final`, `Literal`, `Protocol`, `Annotated`, and `StrEnum`.
- Enforce strict static checking (`strict = true` in `mypy`, plus `pydantic.mypy` when using Pydantic). Avoid `# type: ignore` and `Any`; define narrow `Protocol` interfaces or `TypedDict`/Pydantic models at boundaries.
- Configure Pydantic v2 models defensively using a shared base `Contract`:
  - `ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True, allow_inf_nan=False)`.
  - Never use `float` for money or exact thresholds; validate `Decimal` explicitly with `@field_validator(..., mode="before")` checking `type(v) is Decimal and v.is_finite()` because JSON `1e-9999` can underflow to `0.0` before type coercion.
  - Re-validate models (`Model.model_validate(obj.model_dump())`) at trust boundaries since `model_copy(update=...)` bypasses validators.
  - Require timezone-aware timestamps (`AwareDatetime`) and verify `dt.utcoffset() is not None` before UTC conversion.

## Structured Async Concurrency

- Use `asyncio.TaskGroup()` for concurrent independent tasks instead of `asyncio.gather()` so exceptions cancel sibling tasks deterministically and no orphaned tasks leak.
- Wrap bounded async operations in `async with asyncio.timeout(seconds):` instead of legacy `asyncio.wait_for()`, which spawns wrapper tasks.
- Never block the event loop with synchronous SQLite, filesystem hashing, `subprocess.run`, or CPU-bound work; offload to `asyncio.to_thread(...)` or isolated child processes.
- Keep async locks non-reentrant and guard contention explicitly when fail-fast behavior is preferred (`if lock.locked(): ...`).
- Note that `loop.getaddrinfo(...)` executes inside asyncio's thread pool; cancelling/timing out the outer coroutine will return control, while the C resolver thread may finish in the background.

## Subprocess & Resource Isolation

- When executing untrusted weights, native bindings, or untrusted parsers, isolate them in a fresh subprocess:
  - Invoke `[sys.executable, "-I", script_path]` with `env={}` so `PYTHONPATH`, user site-packages, and parent environment secrets are stripped.
  - Exchange bounded JSON payloads over `stdin`/`stdout` pipes (`read(limit + 1)`), never via CLI arguments or temp files containing sensitive text.
  - On cancellation or timeout in `finally:`, check `proc.returncode is None`, kill with `suppress(ProcessLookupError)`, and `await proc.communicate()` to drain pipes and reap the child process (preventing zombie processes).
- Never use `shell=True`; pass an explicit tuple of literal executable and arguments with `stdin=subprocess.DEVNULL` and bounded output checks.

## Persistence, Packaging & Tooling

- Manage dependencies deterministically with `uv` (`uv.lock`, `uv sync --locked --python 3.12`) and `pyproject.toml` (`hatchling` or explicit package discovery).
- Always close SQLite connections and dispose SQLAlchemy engines (`contextlib.closing`, explicit `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` for write serialization across processes).
- Configure Ruff for `py312` with `E`, `F`, `I`, `UP`, `B`, `SIM` (and `ASYNC` where applicable).
- Treat warnings as errors in test suites (`pytest -q -W error`), isolate tests with `tmp_path` and `monkeypatch`, and verify error paths do not leak secrets or raw inputs.

## Verification

Run from the repository root using the project environment:

```sh
.venv/bin/python -m pytest -q -W error
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
```
