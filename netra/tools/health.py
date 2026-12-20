"""Single, explicitly configured checks. The executor owns the deadline."""

import asyncio
import socket
from ipaddress import IPv4Address
from time import perf_counter

from netra.config import Targets
from netra.tools.contracts import Metrics


async def dns(target: Targets) -> Metrics:
    if not target.dns_name:
        raise PermissionError("No authorized DNS name")
    # An absolute name prevents the resolver from trying local search suffixes.
    name = target.dns_name + "."
    loop = asyncio.get_running_loop()
    start = perf_counter()
    try:
        answers = await loop.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        resolved = bool(answers)
    except socket.gaierror as error:
        # A temporary failure or local resolver error is inconclusive.
        if error.errno not in {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}:
            raise
        resolved = False
    return Metrics(resolved=resolved, dns_ms=(perf_counter() - start) * 1000)


async def tcp(target: Targets) -> Metrics:
    if not target.service_ip or target.service_port is None:
        raise PermissionError("No authorized TCP endpoint")
    endpoint = (str(IPv4Address(target.service_ip)), target.service_port)
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.setblocking(False)
        start = perf_counter()
        try:
            await loop.sock_connect(client, endpoint)
            connected = True
        except ConnectionRefusedError:
            connected = False
        return Metrics(connected=connected, latency_ms=(perf_counter() - start) * 1000)
