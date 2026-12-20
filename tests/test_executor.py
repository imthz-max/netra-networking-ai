from typing import cast
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from netra.config import Targets
from netra.tools import health, passive
from netra.tools.contracts import Evidence, Metrics, Tool
from netra.tools.executor import Executor


@pytest.mark.parametrize(
    "config",
    [
        {"service_ip": "8.8.8.8", "service_port": 443},
        {"service_ip": "192.168.0.0/16", "service_port": 80},
        {"service_port": 1},
        {"service_ip": "127.0.0.1"},
        {"service_ip": "127.0.0.1", "service_port": 0},
        {"dns_name": "*.test"},
        {"dns_name": "user@a.test"},
        {"dns_name": "http://a.test"},
        {"dns_name": "127.0.0.1"},
        {"dns_name": "localhost"},
        {"command": "anything"},
    ],
)
def test_exact_targets_only(config: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Targets.model_validate(config)


async def test_read_only_default(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = AsyncMock(side_effect=AssertionError)
    monkeypatch.setattr(health, "dns", probe)
    monkeypatch.setattr(health, "tcp", probe)
    executor = Executor(Targets())
    for tool in [Tool.TCP, Tool.DNS]:
        assert (await executor.execute(tool)).status == "denied"
    with pytest.raises(ValueError):
        await executor.execute(cast(Tool, "custom_command"))
    probe.assert_not_called()


async def test_schema_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    executor = Executor(Targets())
    monkeypatch.setattr(passive, "route", lambda: Metrics(connected=True))
    assert (await executor.execute(Tool.ROUTE)).status == "invalid"

    def unavailable() -> None:
        raise FileNotFoundError("private")

    monkeypatch.setattr(passive, "route", unavailable)
    output = await executor.execute(Tool.ROUTE)
    assert output.status == "unavailable" and "private" not in output.model_dump_json()
    with pytest.raises(ValidationError):
        Evidence(tool=Tool.TCP, status="timeout", metrics=Metrics(connected=False))


async def test_permission_and_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    targets = Targets(dns_name="my.example.test")
    executor = Executor(targets)
    probe = AsyncMock(return_value=Metrics(resolved=False, dns_ms=2.5))
    monkeypatch.setattr(health, "dns", probe)
    assert (await executor.execute(Tool.DNS)).status == "ok"
    assert (await executor.execute(Tool.DNS)).status == "rate_limited"
    assert (await executor.execute(Tool.TCP)).status == "denied"
    probe.assert_awaited_once_with(targets)
    probe.side_effect = TimeoutError()
    assert (await Executor(targets).execute(Tool.DNS)).status == "timeout"
