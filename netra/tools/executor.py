"""Centralized, policy-enforced execution engine for allowlisted diagnostic tools."""

import asyncio
import sys
import time
from collections.abc import Mapping
from uuid import UUID

from pydantic import ValidationError

from netra.audit import Event, Reason, audit
from netra.config import Contract, Settings, Targets
from netra.policies import PolicyEngine
from netra.policies.permissions import is_authorized_resolver
from netra.tools import connectivity, dns, health, interfaces, passive, topology, traffic
from netra.tools.adapters import UtilityMissingError
from netra.tools.contracts import REGISTRY, Evidence, Metrics, Tool, ToolResult
from netra.tools.registry import TOOL_REGISTRY, ToolName


class Executor:
    def __init__(self, targets: Targets, *, policy: PolicyEngine | None = None) -> None:
        self.targets = targets
        self.policy = policy or PolicyEngine(Settings(targets=targets))
        self._allowed_after: dict[Tool, float] = {}
        self._tool_cooldown: dict[tuple[ToolName, str], float] = {}

    async def execute(self, tool: Tool) -> Evidence:
        if not isinstance(tool, Tool):
            raise ValueError("Unknown tool")
        if self.policy.emergency_stopped:
            audit(Event.DENIED, reason=Reason.EMERGENCY_STOP)
            return Evidence(tool=tool, status="denied")
        spec = REGISTRY[tool]
        if spec.permission != "passive":
            if getattr(self.targets, spec.permission) is None:
                audit(Event.DENIED, reason=Reason.POLICY)
                return Evidence(tool=tool, status="denied")
            if self._allowed_after.get(tool, 0) > time.monotonic():
                return Evidence(tool=tool, status="rate_limited")
            self._allowed_after[tool] = time.monotonic() + 5.0
        try:
            async with asyncio.timeout(spec.timeout_seconds):
                match tool:
                    case Tool.INTERFACES:
                        data = await asyncio.to_thread(passive.interfaces)
                    case Tool.ROUTE:
                        data = await asyncio.to_thread(passive.route)
                    case Tool.DNS:
                        data = await health.dns(self.targets)
                    case Tool.TCP:
                        data = await health.tcp(self.targets)
                if not isinstance(data, Metrics) or len(data.model_dump_json().encode()) > (
                    spec.max_bytes
                ):
                    return Evidence(tool=tool, status="invalid")
                return Evidence(tool=tool, status="ok", metrics=data)
        except TimeoutError:
            return Evidence(tool=tool, status="timeout")
        except PermissionError:
            return Evidence(tool=tool, status="denied")
        except OSError:
            return Evidence(tool=tool, status="unavailable")
        except ValueError:
            return Evidence(tool=tool, status="invalid")

    async def run_tool(
        self,
        tool_name: ToolName,
        *,
        params: Mapping[str, object] | None = None,
        approval_id: UUID | None = None,
    ) -> ToolResult:
        entry = TOOL_REGISTRY.get(tool_name)
        meta = entry.metadata
        if sys.platform not in meta.supported_os:
            return ToolResult(
                tool=tool_name.value,
                status="unavailable",
                error=f"Tool '{tool_name.value}' is unsupported on {sys.platform}",
                audit_metadata=meta.audit_metadata,
            )
        try:
            validated = entry.input_model.model_validate(dict(params or {}))
        except ValidationError:
            return ToolResult(
                tool=tool_name.value,
                status="invalid",
                error="Invalid tool input parameters",
                audit_metadata=meta.audit_metadata,
            )

        targets = entry.extract_targets(validated)
        if not targets:
            decision = self.policy.check_tool(
                meta.risk_classification,
                action=tool_name.value,
                target=None,
                capability=meta.capability,
                approval_id=approval_id,
            )
            if not decision.allowed:
                return ToolResult(
                    tool=tool_name.value,
                    status="approval_required" if decision.requires_approval else "denied",
                    error="Operation denied by policy",
                    audit_metadata=meta.audit_metadata,
                )
        else:
            for index, target in enumerate(targets):
                decision = self.policy.check_tool(
                    meta.risk_classification,
                    action=tool_name.value,
                    target=target,
                    capability=meta.capability,
                    approval_id=approval_id if index == 0 else None,
                )
                if not decision.allowed:
                    return ToolResult(
                        tool=tool_name.value,
                        status="approval_required" if decision.requires_approval else "denied",
                        error="Approval required"
                        if decision.requires_approval
                        else "Target not authorized by policy",
                        audit_metadata=meta.audit_metadata,
                    )
            if isinstance(validated, dns.DnsCompareInput) and any(
                not is_authorized_resolver(ip, self.policy.settings.authorization)
                for ip in validated.resolvers
            ):
                audit(Event.DENIED, reason=Reason.UNAUTHORIZED_TARGET)
                return ToolResult(
                    tool=tool_name.value,
                    status="denied",
                    error="Resolver IP not authorized in allowed_resolvers",
                    audit_metadata=meta.audit_metadata,
                )

        cooldown_key = (tool_name, ",".join(targets))
        if meta.risk_classification != meta.risk_classification.PASSIVE:
            if self._tool_cooldown.get(cooldown_key, 0.0) > time.monotonic():
                return ToolResult(
                    tool=tool_name.value,
                    status="rate_limited",
                    error="Tool rate limit active",
                    audit_metadata=meta.audit_metadata,
                )
            self._tool_cooldown[cooldown_key] = time.monotonic() + 5.0

        try:
            async with asyncio.timeout(meta.timeout_seconds):
                result = await self._dispatch(tool_name, validated)
            if (
                not isinstance(result, entry.output_model)
                or len(result.model_dump_json().encode()) > meta.max_bytes
            ):
                return ToolResult(
                    tool=tool_name.value,
                    status="invalid",
                    error="Tool output exceeded schema or byte bounds",
                    audit_metadata=meta.audit_metadata,
                )
            return ToolResult(
                tool=tool_name.value,
                status="ok",
                data=result.model_dump(mode="json"),
                audit_metadata=meta.audit_metadata,
            )
        except TimeoutError:
            return ToolResult(
                tool=tool_name.value,
                status="timeout",
                error="Tool execution timed out",
                audit_metadata=meta.audit_metadata,
            )
        except PermissionError:
            return ToolResult(
                tool=tool_name.value,
                status="denied",
                error="Insufficient OS permissions",
                audit_metadata=meta.audit_metadata,
            )
        except UtilityMissingError as exc:
            return ToolResult(
                tool=tool_name.value,
                status="unavailable",
                error=str(exc),
                audit_metadata=meta.audit_metadata,
            )
        except OSError:
            return ToolResult(
                tool=tool_name.value,
                status="unavailable",
                error="Tool execution unavailable",
                audit_metadata=meta.audit_metadata,
            )
        except ValueError:
            return ToolResult(
                tool=tool_name.value,
                status="invalid",
                error="Invalid tool output",
                audit_metadata=meta.audit_metadata,
            )

    async def _dispatch(self, tool_name: ToolName, params: Contract) -> Contract:
        match tool_name:
            case ToolName.INTERFACES:
                return await asyncio.to_thread(interfaces.read_interfaces_detail)
            case ToolName.ROUTE:
                return await asyncio.to_thread(topology.inspect_routes)
            case ToolName.ARP:
                return await asyncio.to_thread(topology.inspect_arp)
            case ToolName.SOCKETS:
                return await asyncio.to_thread(traffic.inspect_sockets)
            case ToolName.DNS:
                assert isinstance(params, dns.DnsLookupInput)
                return await dns.lookup_dns(params)
            case ToolName.DNS_COMPARE:
                assert isinstance(params, dns.DnsCompareInput)
                return await dns.compare_resolvers(params)
            case ToolName.TCP:
                assert isinstance(params, connectivity.TcpTargetInput)
                return await connectivity.tcp_connect(params)
            case ToolName.PING:
                assert isinstance(params, connectivity.PingInput)
                return await asyncio.to_thread(connectivity.ping_host, params)
            case ToolName.TRACEROUTE:
                assert isinstance(params, connectivity.TracerouteInput)
                return await asyncio.to_thread(connectivity.traceroute_host, params)
            case ToolName.HTTP_CHECK:
                assert isinstance(params, connectivity.HttpCheckInput)
                return await connectivity.http_check(params)
            case ToolName.NMAP_DISCOVERY:
                assert isinstance(params, topology.SubnetDiscoveryInput)
                return await asyncio.to_thread(topology.nmap_discover, params)
            case ToolName.SCAPY_CAPTURE:
                assert isinstance(params, traffic.OptionalAdapterInput)
                return await asyncio.to_thread(traffic.check_scapy_summary, params)
            case ToolName.SNMP_READ:
                assert isinstance(params, traffic.OptionalAdapterInput)
                return await asyncio.to_thread(traffic.check_snmp_readonly, params)
            case ToolName.NETMIKO_READ:
                assert isinstance(params, traffic.OptionalAdapterInput)
                return await asyncio.to_thread(traffic.check_netmiko_readonly, params)
            case ToolName.IPERF3_TEST:
                assert isinstance(params, traffic.OptionalAdapterInput)
                return await asyncio.to_thread(traffic.iperf3_bandwidth, params)
