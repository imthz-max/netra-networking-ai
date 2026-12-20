import type { Report, ToolResult } from "./api";

// Each successful tool serializes every metrics field. The unrelated fields
// contain null, so merging entire records would erase earlier observations.
export function snapshotRows(
  evidence: Report["observations"]["evidence"] | ToolResult[],
) {
  const reading = (tool: string) => {
    const match = evidence.find((e) => e.tool === tool && e.status === "ok");
    return match && ("metrics" in match ? match.metrics : match.data);
  };
  const interfaces = reading("interfaces");
  const route = reading("route")?.default_route;
  const dns = reading("dns");
  const tcp = reading("tcp");
  const ms = (value: unknown) =>
    typeof value === "number" && Number.isFinite(value)
      ? value.toFixed(1) + " ms"
      : "—";
  return [
    [
      "Interfaces up",
      typeof interfaces?.interfaces_up === "number" &&
      typeof interfaces.interfaces_total === "number"
        ? interfaces.interfaces_up + " / " + interfaces.interfaces_total
        : "—",
    ],
    [
      "IPv4 default route",
      typeof route !== "boolean" ? "—" : route ? "Present" : "Absent",
    ],
    [
      "DNS lookup",
      dns?.resolved === false
        ? "No answer"
        : dns?.resolved
          ? ms(dns.dns_ms)
          : "—",
    ],
    [
      "TCP connection",
      tcp?.connected === false
        ? "Refused"
        : tcp?.connected
          ? ms(tcp.latency_ms)
          : "—",
    ],
  ];
}
