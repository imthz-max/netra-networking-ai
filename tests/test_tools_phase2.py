import asyncio
import importlib.util
import json
import shutil
import socket
import struct
import subprocess
import sys
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import httpx
import psutil
import pytest

from netra.config import Settings, Targets
from netra.policies import ApprovalManager, PolicyEngine
from netra.schemas import RiskLevel
from netra.tools import TOOL_REGISTRY, Executor, Tool, ToolName, ToolResult
from netra.tools.adapters import LinuxAdapter, MacOSAdapter, get_platform_adapter
from netra.tools.dns import _decode_a_records, _encode_dns_query


def test_tool_registry_metadata_completeness_and_allowlist() -> None:
    metadata = TOOL_REGISTRY.list_metadata()
    assert len(metadata) == len(ToolName)
    for item in metadata:
        assert item.input_schema and item.output_schema
        assert item.required_permissions
        assert set(item.supported_os) == {"darwin", "linux"}
        assert item.timeout_seconds >= 1 and item.max_bytes >= 256
        assert item.error_handling and item.audit_metadata["mode"] == "read_only"
    with pytest.raises(ValueError, match="Unknown tool"):
        TOOL_REGISTRY.get("shell_exec")  # type: ignore[arg-type]


def test_macos_and_linux_platform_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(get_platform_adapter("darwin"), MacOSAdapter)
    assert isinstance(get_platform_adapter("linux"), LinuxAdapter)
    with pytest.raises(OSError, match="Unsupported operating system"):
        get_platform_adapter("win32")

    mac = MacOSAdapter()
    mac_outputs = {
        ("/sbin/route", "-n", "get", "-inet", "default"): (
            "destination: default\nmask: default\ngateway: 192.168.1.1\n"
            "interface: en0\nflags: <UP,GATEWAY,DONE,STATIC>\n"
        ),
        ("/usr/sbin/netstat", "-rn", "-f", "inet"): (
            "Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\n"
            "default 192.168.1.1 UGScg en0\n192.168.1.0/24 link#6 UCS en0\n"
        ),
        ("/usr/sbin/arp", "-an"): (
            "? (192.168.1.1) at aa:bb:cc:dd:ee:01 on en0 ifscope [ethernet]\n"
            "? (192.168.1.2) at (incomplete) on en0 ifscope [ethernet]\n"
        ),
        ("/usr/sbin/scutil", "--dns"): (
            "resolver #1\n  search domain[0] : local.lan\n  nameserver[0] : 1.1.1.1\n"
        ),
    }

    def fake_run(args: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        assert kwargs.get("shell") is False
        return subprocess.CompletedProcess(args, 0, stdout=mac_outputs[args].encode(), stderr=b"")

    monkeypatch.setattr(shutil, "which", lambda exe: exe)
    monkeypatch.setattr(subprocess, "run", fake_run)
    present, gw, iface = mac.default_gateway()
    assert present and gw == "192.168.1.1" and iface == "en0"
    routes = mac.routing_table()
    assert routes[0].is_default and routes[0].gateway == "192.168.1.1"
    arp = mac.arp_table()
    assert len(arp) == 2 and arp[0].complete and not arp[1].complete
    dns_cfg = mac.dns_config()
    assert dns_cfg.nameservers == ("1.1.1.1",) and dns_cfg.search_domains == ("local.lan",)

    mac_ping = mac.parse_ping(
        "192.168.1.1",
        "3 packets transmitted, 3 packets received, 0.0% packet loss\n"
        "round-trip min/avg/max/stddev = 1.1/1.5/2.0/0.3 ms\n",
    )
    assert mac_ping.received == 3 and mac_ping.avg_ms == 1.5 and mac_ping.jitter_ms == 0.3
    hops = mac.parse_traceroute(" 1  192.168.1.1  1.23 ms\n 2  * * *\n")
    assert len(hops) == 2 and hops[0].address == "192.168.1.1" and hops[1].address is None

    linux = LinuxAdapter()
    route_table = (
        b"Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
        b"eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n"
    )
    arp_table = (
        b"IP address HW type Flags HW address Mask Device\n"
        b"192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:01 * eth0\n"
        b"192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0\n"
    )

    def fake_open(path: Path, mode: str = "r", **kwargs: object) -> object:
        if str(path) == "/proc/net/route":
            return BytesIO(route_table)
        if str(path) == "/proc/net/arp":
            return BytesIO(arp_table)
        raise AssertionError(path)

    monkeypatch.setattr(Path, "open", fake_open)
    monkeypatch.setattr(
        Path, "read_text", lambda self, encoding="utf-8": "search corp.test\nnameserver 9.9.9.9\n"
    )
    l_present, l_gw, l_iface = linux.default_gateway()
    assert l_present and l_gw == "192.168.1.1" and l_iface == "eth0"
    l_arp = linux.arp_table()
    assert len(l_arp) == 2 and l_arp[0].complete and not l_arp[1].complete
    assert linux.dns_config().nameservers == ("9.9.9.9",)
    l_ping = linux.parse_ping(
        "192.168.1.1",
        "3 packets transmitted, 2 received, 33.3% packet loss\n"
        "rtt min/avg/max/mdev = 1.0/2.0/3.0/0.5 ms\n",
    )
    assert l_ping.packet_loss_pct == 33.3 and l_ping.jitter_ms == 0.5


async def test_executor_passive_tools_and_interface_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stats = {
        "lo0": SimpleNamespace(isup=True, flags="up,loopback", speed=0, mtu=16384),
        "en0": SimpleNamespace(isup=True, flags="up,running", speed=1000, mtu=1500),
        "en1": SimpleNamespace(isup=False, flags="", speed=0, mtu=1500),
    }
    counters = {
        "en0": SimpleNamespace(
            bytes_sent=500, bytes_recv=1200, errin=1, errout=0, dropin=2, dropout=0
        )
    }
    monkeypatch.setattr(psutil, "net_if_stats", lambda: stats)
    monkeypatch.setattr(psutil, "net_io_counters", lambda pernic=True, nowrap=False: counters)
    monkeypatch.setattr(
        psutil,
        "net_connections",
        lambda kind="inet": [
            SimpleNamespace(type=SimpleNamespace(name="SOCK_STREAM"), status="LISTEN"),
            SimpleNamespace(type=SimpleNamespace(name="SOCK_STREAM"), status="ESTABLISHED"),
            SimpleNamespace(type=SimpleNamespace(name="SOCK_DGRAM"), status="NONE"),
        ],
    )

    executor = Executor(Targets())
    iface_res = await executor.run_tool(ToolName.INTERFACES)
    assert iface_res.status == "ok" and iface_res.data is not None
    assert iface_res.data["interfaces_up"] == 1 and iface_res.data["drops_in"] == 2

    sock_res = await executor.run_tool(ToolName.SOCKETS)
    assert sock_res.status == "ok" and sock_res.data == {
        "total_sockets": 3,
        "listening": 1,
        "established": 1,
        "tcp_count": 2,
        "udp_count": 1,
    }

    monkeypatch.setattr(psutil, "net_connections", Mock(side_effect=psutil.AccessDenied()))
    assert (await executor.run_tool(ToolName.SOCKETS)).status == "denied"


async def test_executor_active_tools_dns_compare_ping_http_and_security(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings.model_validate(
        {
            "targets": {
                "dns_name": "app.example.test",
                "service_ip": "127.0.0.1",
                "service_port": 8080,
            },
            "authorization": {
                "allowed_subnets": ["192.168.1.0/24"],
                "allowed_resolvers": ["1.1.1.1", "9.9.9.9"],
                "allow_active_discovery": True,
                "require_approval_for_restricted": True,
            },
        }
    )
    approvals = ApprovalManager()
    policy = PolicyEngine(settings, approvals)
    executor = Executor(settings.targets, policy=policy)

    # Unauthorized targets and shell injection attempts are blocked before execution.
    assert (await executor.run_tool(ToolName.PING, params={"target": "8.8.8.8"})).status == "denied"
    assert (
        await executor.run_tool(ToolName.PING, params={"target": "192.168.1.1;rm -rf /"})
    ).status == "invalid"
    assert (
        await executor.run_tool(
            ToolName.DNS_COMPARE,
            params={"hostname": "app.example.test", "resolvers": ["1.1.1.1", "8.8.8.8"]},
        )
    ).status == "denied"

    # Mock UDP DNS wire responses with compression pointer to verify multi-resolver comparison.
    class FakeUdpSocket:
        def __init__(self, *args: object) -> None:
            self._ip = ""
            self._txid = 0

        def __enter__(self) -> "FakeUdpSocket":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def settimeout(self, t: float) -> None:
            return None

        def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
            self._txid = struct.unpack("!H", data[:2])[0]
            self._ip = addr[0]
            return len(data)

        def recvfrom(self, n: int) -> tuple[bytes, tuple[str, int]]:
            ip_bytes = socket.inet_aton("192.168.1.50" if self._ip == "1.1.1.1" else "192.168.1.51")
            q = _encode_dns_query("app.example.test", self._txid)[12:]
            header = struct.pack("!HHHHHH", self._txid, 0x8180, 1, 1, 0, 0)
            ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip_bytes
            return header + q + ans, (self._ip, 53)

    monkeypatch.setattr(socket, "socket", FakeUdpSocket)
    cmp_res = await executor.run_tool(
        ToolName.DNS_COMPARE,
        params={"hostname": "app.example.test", "resolvers": ["1.1.1.1", "9.9.9.9"]},
    )
    assert cmp_res.status == "ok" and cmp_res.data is not None
    assert cmp_res.data["consistent"] is False
    assert (
        await executor.run_tool(
            ToolName.DNS_COMPARE,
            params={"hostname": "app.example.test", "resolvers": ["1.1.1.1", "9.9.9.9"]},
        )
    ).status == "rate_limited"

    # Verify raw DNS decoder guards truncated packets.
    with pytest.raises(ValueError):
        _decode_a_records(b"short", 1)

    # HTTP check uses bounded non-redirecting transport and respects authorization.
    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        Mock(
            return_value=httpx.MockTransport(
                lambda req: (
                    httpx.Response(200) if req.url.host == "127.0.0.1" else httpx.Response(404)
                )
            )
        ),
    )
    http_ok = await executor.run_tool(
        ToolName.HTTP_CHECK, params={"url": "http://127.0.0.1:8080/health"}
    )
    assert http_ok.status == "ok" and http_ok.data is not None and http_ok.data["reachable"] is True
    assert (
        await executor.run_tool(ToolName.HTTP_CHECK, params={"url": "https://evil.example/secret"})
    ).status == "denied"

    # Restricted tools require human approval and degrade informatively when missing.
    unapproved = await executor.run_tool(
        ToolName.NMAP_DISCOVERY, params={"subnet": "192.168.1.0/24"}
    )
    assert unapproved.status == "approval_required"
    req = approvals.request(
        action=ToolName.NMAP_DISCOVERY.value,
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.0/24",
    )
    approvals.decide(req.id, approved=True)

    monkeypatch.setattr(shutil, "which", lambda _: None)
    missing_nmap = await executor.run_tool(
        ToolName.NMAP_DISCOVERY, params={"subnet": "192.168.1.0/24"}, approval_id=req.id
    )
    assert missing_nmap.status == "unavailable"
    assert missing_nmap.error and "nmap" in missing_nmap.error

    # Optional package-based adapters report unavailable cleanly when missing.
    scapy_req = approvals.request(
        action=ToolName.SCAPY_CAPTURE.value,
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.1",
    )
    approvals.decide(scapy_req.id, approved=True)
    assert (
        await executor.run_tool(ToolName.SCAPY_CAPTURE, params={"target": "192.168.1.1"})
    ).status == "denied"  # capability allow_packet_capture is False

    monkeypatch.setattr(importlib.util, "find_spec", lambda _: None)
    netmiko_req = approvals.request(
        action=ToolName.NETMIKO_READ.value,
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.1",
    )
    approvals.decide(netmiko_req.id, approved=True)
    netmiko_res = await executor.run_tool(
        ToolName.NETMIKO_READ, params={"target": "192.168.1.1"}, approval_id=netmiko_req.id
    )
    assert netmiko_res.status == "unavailable" and "netmiko" in (netmiko_res.error or "")

    # Unsupported OS returns informative unavailable status, and ToolResult rejects invalid state.
    monkeypatch.setattr(sys, "platform", "plan9")
    assert (await executor.run_tool(ToolName.INTERFACES)).status == "unavailable"
    assert (
        json.loads(ToolResult(tool="ping", status="denied").model_dump_json())["status"] == "denied"
    )
    with pytest.raises(ValueError):
        ToolResult(tool="ping", status="ok", data=None)
    assert uuid4() != uuid4()
    assert asyncio.get_running_loop() is not None


async def test_executor_ping_traceroute_nmap_iperf_and_emergency_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings.model_validate(
        {
            "authorization": {
                "allowed_subnets": ["192.168.1.0/24"],
                "allow_active_discovery": True,
                "require_approval_for_restricted": False,
            }
        }
    )
    policy = PolicyEngine(settings)
    executor = Executor(settings.targets, policy=policy)

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(shutil, "which", lambda exe: exe)

    def fake_run(args: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        exe = args[0]
        if exe == "/sbin/ping":
            out = (
                "3 packets transmitted, 3 packets received, 0.0% packet loss\n"
                "round-trip min/avg/max/stddev = 1.0/1.5/2.0/0.2 ms\n"
            )
            return subprocess.CompletedProcess(args, 0, stdout=out.encode(), stderr=b"")
        if exe == "/usr/sbin/traceroute":
            out = " 1  192.168.1.1  1.1 ms\n"
            return subprocess.CompletedProcess(args, 0, stdout=out.encode(), stderr=b"")
        if exe == "nmap":
            out = "Host: 192.168.1.1 ()\tStatus: Up\nHost: 192.168.1.25 ()\tStatus: Up\n"
            return subprocess.CompletedProcess(args, 0, stdout=out.encode(), stderr=b"")
        if exe == "iperf3":
            out = json.dumps({"end": {"sum_sent": {"bits_per_second": 940_000_000.0}}})
            return subprocess.CompletedProcess(args, 0, stdout=out.encode(), stderr=b"")
        raise AssertionError(args)

    monkeypatch.setattr(subprocess, "run", fake_run)

    ping_res = await executor.run_tool(ToolName.PING, params={"target": "192.168.1.1"})
    assert ping_res.status == "ok" and ping_res.data is not None
    ping_metrics = ping_res.data["metrics"]
    assert isinstance(ping_metrics, dict) and ping_metrics["avg_ms"] == 1.5

    trace_res = await executor.run_tool(ToolName.TRACEROUTE, params={"target": "192.168.1.1"})
    assert trace_res.status == "ok" and trace_res.data is not None
    hops = trace_res.data["hops"]
    assert isinstance(hops, list) and isinstance(hops[0], dict)
    assert hops[0]["address"] == "192.168.1.1"

    nmap_res = await executor.run_tool(ToolName.NMAP_DISCOVERY, params={"subnet": "192.168.1.0/24"})
    assert nmap_res.status == "ok" and nmap_res.data is not None
    assert nmap_res.data["hosts"] == ["192.168.1.1", "192.168.1.25"]

    iperf_res = await executor.run_tool(ToolName.IPERF3_TEST, params={"target": "192.168.1.25"})
    assert iperf_res.status == "ok" and iperf_res.data is not None
    summary = iperf_res.data["summary"]
    assert isinstance(summary, dict) and summary["bits_per_second"] == 940_000_000.0

    monkeypatch.setattr(shutil, "which", lambda _: None)
    monkeypatch.setattr(importlib.util, "find_spec", lambda _: None)
    snmp_res = await executor.run_tool(ToolName.SNMP_READ, params={"target": "192.168.1.1"})
    assert snmp_res.status == "unavailable" and "snmpget" in (snmp_res.error or "")

    policy.trip_emergency_stop()
    assert (await executor.execute(Tool.INTERFACES)).status == "denied"
    assert (await executor.run_tool(ToolName.ROUTE)).status == "denied"
