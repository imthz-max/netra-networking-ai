from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from netra.agents import (
    AgentContext,
    ConnectivityAgent,
    DefensiveSecurityAgent,
    DiscoveryAgent,
    DnsAgent,
    NetworkKnowledgeAgent,
    PerformanceAgent,
    SpecialistFinding,
    TrafficAgent,
    compute_throughput_bps,
    to_networkx_graph,
)
from netra.config import AuthorizationScope, Targets
from netra.llm.contracts import Intent
from netra.schemas import (
    AgentMessage,
    AgentRole,
    BaselineSnapshot,
    DeviceRecord,
    MessageType,
    Severity,
)
from netra.tools.contracts import ToolResult

START = datetime(2026, 12, 19, tzinfo=UTC)


def _ok(tool: str, data: dict[str, object], *, offset_s: int = 0) -> ToolResult:
    return ToolResult(
        tool=tool,
        status="ok",
        data=data,
        timestamp=START + timedelta(seconds=offset_s),
        simulated=True,
    )


def test_discovery_agent_topology_observed_vs_inferred_and_churn() -> None:
    with pytest.raises(ValueError, match="evidence IDs"):
        SpecialistFinding(
            specialist=AgentRole.DISCOVERY,
            code="x",
            severity=Severity.INFO,
            statement="Missing evidence",
            observed=True,
        )

    auth = AuthorizationScope(
        allowed_subnets=("192.168.1.0/24",),
        allowed_hosts=("192.168.1.1",),
        allowed_resolvers=("1.1.1.1",),
    )
    known = {
        "192.168.1.1": DeviceRecord(ip_address="192.168.1.1", role="gateway", authorized=True),
        "192.168.1.99": DeviceRecord(ip_address="192.168.1.99", role="host", authorized=False),
    }
    results = (
        _ok(
            "interfaces",
            {"interfaces_up": 1, "interfaces_total": 2, "bytes_sent": 10, "bytes_received": 20},
        ),
        _ok(
            "route",
            {
                "default_route": True,
                "gateway_ip": "192.168.1.1",
                "routes": [{"destination": "192.168.1.0/24"}],
            },
        ),
        _ok(
            "arp",
            {
                "neighbors": [
                    {
                        "ip_address": "192.168.1.1",
                        "mac_address": "aa:bb:cc:dd:ee:01",
                        "complete": True,
                    },
                    {
                        "ip_address": "192.168.1.50",
                        "mac_address": "aa:bb:cc:dd:ee:50",
                        "complete": True,
                    },
                ]
            },
        ),
        _ok("tcp", {"host": "127.0.0.1", "port": 8080, "connected": True, "latency_ms": 4.0}),
        _ok(
            "dns_compare",
            {"answers": [{"resolver": "1.1.1.1", "resolved": True, "dns_ms": 12.0, "error": None}]},
        ),
        _ok(
            "traceroute",
            {
                "target": "192.168.1.1",
                "hops": [
                    {"hop": 1, "address": "192.168.1.1", "rtt_ms": 1.1},
                    {"hop": 2, "address": "10.0.0.1", "rtt_ms": 8.4},
                ],
            },
        ),
    )
    agent = DiscoveryAgent(authorization=auth, targets=Targets(), known_devices=known)
    report = agent.analyze_results(results)
    assert report.topology is not None
    assert "192.168.1.50" in report.topology.appeared_ips
    assert "192.168.1.99" in report.topology.disappeared_ips
    sources = {link.link_source for link in report.topology.links}
    assert sources == {"observed", "inferred"}
    assert any(f.code == "device_appeared" for f in report.findings)
    assert any(f.code == "device_disappeared" for f in report.findings)
    assert to_networkx_graph(report.topology) is None


def test_connectivity_and_dns_agents_isolation() -> None:
    results = (
        _ok("route", {"default_route": True, "gateway_ip": "192.168.1.1"}),
        _ok(
            "ping",
            {
                "metrics": {
                    "target": "192.168.1.1",
                    "transmitted": 4,
                    "received": 3,
                    "packet_loss_pct": 25.0,
                    "avg_ms": 180.0,
                    "jitter_ms": 45.0,
                }
            },
        ),
        _ok("tcp", {"host": "127.0.0.1", "port": 8080, "connected": False, "latency_ms": 2.0}),
        _ok("http_check", {"url": "http://127.0.0.1:8080", "status_code": 503, "reachable": False}),
        _ok(
            "traceroute",
            {"hops": [{"hop": 1, "address": "192.168.1.1"}, {"hop": 2, "address": None}]},
        ),
        _ok("dns", {"hostname": "app.example.test", "resolved": False, "dns_ms": 20.0}),
        _ok(
            "dns_compare",
            {"consistent": False, "answers": [{"resolver": "1.1.1.1"}, {"resolver": "9.9.9.9"}]},
        ),
        ToolResult(tool="ping", status="denied"),  # earlier failed/denied must not fabricate facts
    )
    conn_report = ConnectivityAgent().analyze_results(results)
    conn_codes = {f.code for f in conn_report.findings}
    assert {
        "icmp_packet_loss",
        "tcp_connection_refused",
        "http_server_error",
        "traceroute_timeout_hops",
    } <= conn_codes
    assert conn_report.missing_evidence

    dns_report = DnsAgent().analyze_results(results)
    dns_codes = {f.code for f in dns_report.findings}
    assert "dns_isolated_failure" in dns_codes
    assert "dns_inconsistent_resolvers" in dns_codes


def test_performance_and_traffic_agents_with_baselines_and_correlation() -> None:
    prev_if = _ok(
        "interfaces",
        {"interfaces_up": 1, "interfaces_total": 1, "bytes_sent": 1000, "bytes_received": 2000},
        offset_s=0,
    )
    curr_if = _ok(
        "interfaces",
        {
            "interfaces_up": 1,
            "interfaces_total": 1,
            "bytes_sent": 501_000,
            "bytes_received": 1_002_000,
            "errors_in": 2,
            "errors_out": 0,
            "drops_in": 3,
            "drops_out": 0,
        },
        offset_s=1,
    )
    assert compute_throughput_bps(prev_if, curr_if) == pytest.approx(12_000_000.0)
    assert compute_throughput_bps(curr_if, prev_if) is None

    baselines = {
        "latency_ms": BaselineSnapshot(
            metric="latency_ms", sample_count=10, median_value=15.0, mad_value=2.0
        ),
        "throughput_bps": BaselineSnapshot(
            metric="throughput_bps", sample_count=10, median_value=100_000.0, mad_value=5_000.0
        ),
    }
    results = (
        curr_if,
        _ok("dns", {"hostname": "app.example.test", "resolved": True, "dns_ms": 950.0}),
        _ok("tcp", {"host": "127.0.0.1", "port": 8080, "connected": True, "latency_ms": 280.0}),
        _ok(
            "ping",
            {
                "metrics": {
                    "target": "192.168.1.1",
                    "transmitted": 4,
                    "received": 3,
                    "packet_loss_pct": 25.0,
                    "avg_ms": 175.0,
                    "jitter_ms": 35.0,
                }
            },
        ),
        _ok("iperf3_test", {"adapter": "iperf3", "summary": {"bits_per_second": 2_500_000.0}}),
        _ok("sockets", {"total_sockets": 140, "established": 110, "listening": 12}),
    )

    perf = PerformanceAgent(baselines=baselines).analyze_results(results)
    perf_codes = {f.code for f in perf.findings}
    assert {
        "bottleneck_dns_latency",
        "high_tcp_latency",
        "high_icmp_latency",
        "high_jitter",
        "performance_packet_loss",
        "throughput_measured",
        "interface_packet_drops",
    } <= perf_codes
    assert perf.metrics_summary["suspected_bottleneck"] == "dns"

    traffic = TrafficAgent(
        previous_interfaces=prev_if,
        traffic_baseline=baselines["throughput_bps"],
    ).analyze_results(results)
    traffic_codes = {f.code for f in traffic.findings}
    assert {
        "interface_traffic_totals",
        "interface_errors_or_drops",
        "traffic_volume_spike",
        "socket_metadata_summary",
        "traffic_incident_correlation",
    } <= traffic_codes


async def test_security_and_knowledge_agents_and_async_message_handles() -> None:
    auth = AuthorizationScope(allowed_hosts=("192.168.1.1",))
    known = {"192.168.1.1": DeviceRecord(ip_address="192.168.1.1", role="gateway", authorized=True)}
    results = (
        _ok(
            "arp",
            {
                "neighbors": [
                    {"ip_address": "192.168.1.1", "complete": True},
                    {"ip_address": "192.168.1.222", "complete": True},
                ]
            },
        ),
        _ok("sockets", {"total_sockets": 180, "established": 155, "listening": 9}),
        _ok("dns_compare", {"consistent": False}),
    )
    sec_agent = DefensiveSecurityAgent(
        authorization=auth,
        known_devices=known,
        expected_listening_count=4,
    )
    sec_report = sec_agent.analyze_results(results)
    sec_codes = {f.code for f in sec_report.findings}
    assert {
        "unexpected_device_observed",
        "service_inventory_change",
        "unusual_connection_volume",
        "dns_response_divergence",
    } <= sec_codes

    knowledge_agent = NetworkKnowledgeAgent(
        intent=Intent.SECURITY,
        finding_codes=tuple(sec_codes),
        prior_incidents=("2026-12-01 DHCP rogue lease resolved on VLAN1",),
    )
    k_report = knowledge_agent.analyze_results(results)
    assert k_report.findings
    assert all(not f.observed and not f.evidence_ids for f in k_report.findings)

    # Verify async AgentProtocol handle() works cleanly across all 7 specialists.
    ctx = AgentContext(investigation_id=uuid4(), correlation_id=uuid4(), evidence=results)
    req = AgentMessage(
        investigation_id=ctx.investigation_id,
        correlation_id=ctx.correlation_id,
        sender=AgentRole.SUPERVISOR,
        recipient=AgentRole.DISCOVERY,
        message_type=MessageType.TASK_REQUEST,
    )
    for agent in (
        DiscoveryAgent(authorization=auth),
        ConnectivityAgent(),
        DnsAgent(),
        PerformanceAgent(),
        TrafficAgent(),
        sec_agent,
        knowledge_agent,
    ):
        (reply,) = await agent.handle(req, ctx)
        assert reply.sender == agent.role and reply.recipient == AgentRole.ROOT_CAUSE
        assert reply.message_type == MessageType.EVIDENCE_UPDATE
