"""Transport for one offline classifier. No provider URL or key is accepted."""

import asyncio
import hashlib
import importlib.util
import os
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from functools import lru_cache
from pathlib import Path
from typing import Final

from pydantic import Field, field_validator

from netra.config import Contract, Settings
from netra.llm.contracts import Classification

# https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/raw/main/qwen2.5-0.5b-instruct-q4_k_m.gguf
MODEL_BYTES: Final = 491_400_032
MODEL_SHA256: Final = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
CONTEXT: Final = 1024
MAX_TOKENS: Final = 48
MAX_REPLY: Final = 128
WORKER: Final = Path(__file__).resolve().with_name("worker.py")


class Request(Contract):
    path: str = Field(min_length=1, max_length=4096, repr=False)
    prompt: str = Field(min_length=1, max_length=500, repr=False)

    @field_validator("path")
    @classmethod
    def local_path(cls, value: str) -> str:
        Settings.filesystem_only(value)
        return value

    @field_validator("prompt")
    @classmethod
    def within_budget(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 500:
            raise ValueError("Input exceeds local classification budget")
        return value


def available(path: str | None) -> bool:
    """Cheap preflight only. The worker verifies the digest before loading weights."""
    if path is None:
        return False
    try:
        Settings(local_model=path)
        info = Path(path).lstat()
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_size == MODEL_BYTES
            and importlib.util.find_spec("llama_cpp") is not None
        )
    except (OSError, ImportError, ValueError):
        return False


@contextmanager
def verified_file(path: str) -> Iterator[tuple[int, int]]:
    """Keep the checked descriptor open until the loader has finished."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as weights:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != MODEL_BYTES:
            raise ValueError("Unrecognized model")
        os.set_blocking(fd, True)
        if hashlib.file_digest(weights, "sha256").hexdigest() != MODEL_SHA256:
            raise ValueError("Unrecognized model")
        if os.fstat(fd).st_ctime_ns != info.st_ctime_ns:
            raise ValueError("Model changed during verification")
        weights.seek(0)
        yield fd, info.st_ctime_ns


@lru_cache(maxsize=1)
def _status_digest(path: str, identity: tuple[int, ...]) -> bool:
    # Status only. Never use cached metadata to authorize inference.
    with verified_file(path) as (fd, changed):
        info = os.fstat(fd)
        return identity == (info.st_dev, info.st_ino, info.st_size, changed, info.st_mtime_ns)


def verified_for_status(path: str) -> bool:
    try:
        info = Path(path).lstat()
        identity = (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)
        return _status_digest(path, identity)
    except (OSError, ValueError):
        return False


async def generate(path: str, prompt: str) -> str:
    """Execute a cancellable local call. Only a validated intent can leave the worker."""
    request = Request(path=path, prompt=prompt)
    async with asyncio.timeout(120):
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            str(WORKER),
            env={},
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            limit=MAX_REPLY,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(request.model_dump_json().encode())
            proc.stdin.close()
            reply = bytearray()
            while chunk := await proc.stdout.read(MAX_REPLY + 1):
                if len(reply) + len(chunk) > MAX_REPLY:
                    raise ValueError("Oversized local response")
                reply.extend(chunk)
            status = await proc.wait()
            if status == 2:
                raise ValueError("Invalid local model or response")
            if status:
                raise OSError("Local runtime unavailable")
            return Classification.model_validate_json(reply).model_dump_json()
        finally:
            if proc.returncode is None:
                with suppress(ProcessLookupError):
                    proc.kill()
                # Drain a paused stdout pipe after killing the producer, then reap it.
                await proc.communicate()
