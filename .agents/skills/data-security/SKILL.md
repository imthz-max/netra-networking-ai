---
name: data-security
description: >-
  Use when designing, auditing, or hardening secret handling, audit logs,
  input validation, file/subprocess isolation, SQLite/FTS5 persistence, or
  OWASP API Security Top 10 controls in Python and web services.
---

# Data & Application Security Engineering

Enforce zero-trust handling across secrets, storage, validation, subprocesses, and API boundaries.

## Secret Hygiene & Non-Disclosure

- **Zero secret logging**: Never log user prompts, raw tool outputs, exception messages, HTTP URLs containing bot/API tokens, environment variables, or file paths containing sensitive names.
- **Structured code-only audit logs**: Restrict audit records to fixed `StrEnum` event and reason codes plus UTC timestamps. Reject arbitrary strings at runtime (`TypeError`).
- **Model/LLM prompt firewall**: Screen inputs before passing them to any local or external model using pattern detection (`Bearer`, `api_key=`, `token=`, `password:`, basic-auth URLs `://user:pass@`, PEM private key headers, common API key prefixes) and route sensitive inputs away from model execution (`Reason.POLICY`).
- **Pydantic redaction**: Set `hide_input_in_errors=True` globally on base `Contract`/`BaseModel` configs and `repr=False` on fields that hold paths, prompts, hostnames, or IPs.
- **Constant-time verification**: Compare tokens/signatures exclusively with `secrets.compare_digest` over UTF-8 bytes; strip URLs/tokens in exception chaining (`raise RuntimeError("...") from None`).

## File Integrity & Subprocess Isolation (TOCTOU Defense)

- Never verify a file path in one call and reopen it by path in another; mitigate symlink swaps and race conditions:
  - Open with `os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)`.
  - Inspect `os.fstat(fd)` to confirm `stat.S_ISREG(info.st_mode)` and exact expected byte size before calling `os.set_blocking(fd, True)`.
  - Verify `hashlib.file_digest(fileobj, "sha256").hexdigest()` against a pinned digest, verify `os.fstat(fd).st_ctime_ns == info.st_ctime_ns`, rewind (`seek(0)`), and pass `/dev/fd/{fd}` while holding the descriptor open.
- Never load cached status digests to authorize security-critical operations; verify immediately before use.
- Run untrusted parsers or native C/C++ bindings inside `python -I` with `env={}`, bounded pipe I/O (`MAX_REPLY + 1`), and guaranteed process reaping.

## SQLite & FTS5 Persistence Security

- Create private data directories and databases with restrictive permissions (`mode=0o700`), and hide bound SQL parameters in SQLAlchemy engines (`hide_parameters=True`).
- Always enforce `PRAGMA foreign_keys = ON` and explicit `BEGIN IMMEDIATE` write transactions so concurrent processes cannot interleave partial state or bypass constraints.
- **FTS5 injection & DoS mitigation (API04)**: Never pass raw user strings into `FTS5 MATCH`. Extract bounded alphanumeric tokens (`re.findall(r"\w+", query[:200])[:10]`), wrap each token in quotes (`f'"{word}"'`), bind as a SQL parameter `?`, and enforce bounded `LIMIT` pagination (`max(1, min(limit, 100))`).
- **Index hygiene**: Never store raw secrets, credentials, or unredacted user objectives in FTS5 tables or observation payloads.
- **Fail-closed migrations**: Track schema versions via `PRAGMA user_version` inside transactions and fail closed on unknown newer versions without modifying existing data.

## OWASP API Security Top 10 (2023) Checklist

- **API01 / API02 (Auth & BOLA)**: Enforce authentication on all data and OpenAPI routes; bind queries to authorized tenant/object IDs when multi-user.
- **API03 (Property Exposure / Mass Assignment)**: Reject extra fields (`extra="forbid"`), use strict schemas (`strict=True`), and never return raw ORM/database rows.
- **API04 (Resource Consumption)**: Bound request body sizes (`413`), block unvalidated `Transfer-Encoding`, enforce async timeouts, rate-limit probes/logins, and cap query results.
- **API07 / API10 (SSRF & Unsafe Consumption)**: Disable proxy env auto-trust (`trust_env=False`), disable automatic HTTP redirects (`follow_redirects=False`) and retries (`retries=0`), reject non-allowlisted destinations, and enforce byte caps when reading upstream responses.
- **Static boundary tripwires**: Add AST-based tests verifying restricted imports (`socket`, `httpx`, `subprocess`, cloud SDKs) cannot appear outside explicitly reviewed modules.
