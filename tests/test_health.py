import asyncio
import socket
from unittest.mock import patch

import pytest

from netra.config import Targets
from netra.tools import health

DNS = Targets(dns_name="netra.example.test")
TCP = Targets(service_ip="192.168.10.25", service_port=443)


async def test_unconfigured_checks_do_no_io() -> None:
    with (
        patch.object(asyncio.get_running_loop(), "getaddrinfo") as resolve,
        patch.object(socket, "socket") as create,
    ):
        with pytest.raises(PermissionError):
            await health.dns(TCP)
        with pytest.raises(PermissionError):
            await health.tcp(DNS)
        resolve.assert_not_called()
        create.assert_not_called()


@pytest.mark.parametrize("found", [True, False])
async def test_dns_single_absolute_lookup(found: bool) -> None:
    with (
        patch.object(asyncio.get_running_loop(), "getaddrinfo") as resolve,
        patch.object(health, "perf_counter", side_effect=[1.0, 1.125]),
    ):
        if found:
            resolve.return_value = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.10.25", 0))
            ]
        else:
            resolve.side_effect = socket.gaierror(socket.EAI_NONAME, "no such name")
        metrics = await health.dns(DNS)
        resolve.assert_awaited_once_with("netra.example.test.", None, type=socket.SOCK_STREAM)
    assert metrics.resolved is found
    assert metrics.dns_ms == 125.0


@pytest.mark.parametrize(
    "error",
    [socket.gaierror(socket.EAI_AGAIN, "try again"), PermissionError(), OSError(), TimeoutError()],
)
async def test_dns_errors_are_inconclusive(error: OSError) -> None:
    with (
        patch.object(asyncio.get_running_loop(), "getaddrinfo", side_effect=error),
        pytest.raises(type(error)),
    ):
        await health.dns(DNS)


@pytest.mark.parametrize("accepted", [True, False])
async def test_tcp_no_lookup_or_payload(accepted: bool) -> None:
    loop = asyncio.get_running_loop()
    with (
        patch.object(loop, "getaddrinfo") as resolve,
        patch.object(loop, "sock_connect") as connect,
        patch.object(socket, "socket") as create,
        patch.object(health, "perf_counter", side_effect=[0.0, 0.25]),
    ):
        if not accepted:
            connect.side_effect = ConnectionRefusedError()
        metrics = await health.tcp(TCP)
        create.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
        client = create.return_value.__enter__.return_value
        client.setblocking.assert_called_once_with(False)
        connect.assert_awaited_once_with(client, ("192.168.10.25", 443))
        resolve.assert_not_called()
        client.send.assert_not_called()
        client.sendall.assert_not_called()
        create.return_value.__exit__.assert_called_once()
    assert metrics.connected is accepted
    assert metrics.latency_ms == 250.0


@pytest.mark.parametrize(
    "error", [PermissionError(), OSError(), TimeoutError(), asyncio.CancelledError()]
)
async def test_tcp_errors_close_socket_and_propagate(error: BaseException) -> None:
    with (
        patch.object(asyncio.get_running_loop(), "sock_connect", side_effect=error),
        patch.object(socket, "socket") as create,
        pytest.raises(type(error)),
    ):
        await health.tcp(TCP)
    create.return_value.__exit__.assert_called_once()
