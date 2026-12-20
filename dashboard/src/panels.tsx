import { useId, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Cpu,
  FlaskConical,
  Network,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  SkipForward,
  Square,
} from "lucide-react";
import type {
  ApprovalItem,
  AuditItem,
  AutonomousReport,
  AutonomousInvestigationSummary,
  BusEventItem,
  IncidentItem,
  ModelsCatalog,
  MonitoringOverview,
  ObservationsBundle,
  ProviderHealthItem,
  Status,
  TopologyPayload,
} from "./api";
import { label, stamp } from "./components";

export function OverviewKpis({
  status,
  topology,
  incidents,
  observations,
  investigations,
}: {
  status: Status | null;
  topology: TopologyPayload | null;
  incidents: IncidentItem[];
  observations: ObservationsBundle | null;
  investigations: AutonomousInvestigationSummary[];
}) {
  const openIncidents = incidents.filter((i) => i.status !== "resolved").length;
  const activeDevices =
    topology?.devices.filter((d) => d.reachable).length ?? null;
  const avgPing = observations?.baselines.find(
    (b) => b.metric === "ping_avg_ms",
  )?.median_value;
  const dnsMed = observations?.baselines.find(
    (b) => b.metric === "dns_ms",
  )?.median_value;
  const pktLoss = observations?.observations.find(
    (o) => typeof o.values.packet_loss_pct === "number",
  )?.values.packet_loss_pct;
  const activeRuns =
    status?.active_autonomous_count ??
    investigations.filter(
      (i) => !["completed", "failed", "cancelled"].includes(i.state),
    ).length;

  const cards: [string, string][] = [
    [
      "Network health",
      status ? (openIncidents > 0 ? `${openIncidents} Open` : "Healthy") : "—",
    ],
    ["Active devices", activeDevices !== null ? String(activeDevices) : "—"],
    ["Open incidents", status ? String(openIncidents) : "—"],
    [
      "Avg latency",
      typeof avgPing === "number" ? `${avgPing.toFixed(1)} ms` : "—",
    ],
    [
      "Packet loss",
      typeof pktLoss === "number" ? `${pktLoss.toFixed(1)}%` : "—",
    ],
    [
      "DNS median",
      typeof dnsMed === "number" ? `${dnsMed.toFixed(1)} ms` : "—",
    ],
    ["Active runs", status ? String(activeRuns) : "—"],
  ];

  return (
    <section className="panel">
      <div className="row">
        <h2>
          <Activity />
          Operations summary
        </h2>
        <span className="tag">
          {status?.scheduler_running ? "Monitor running" : "Monitor idle"}
        </span>
      </div>
      <div className="kpi-grid">
        {cards.map(([title, val]) => (
          <div className="kpi-card" key={title}>
            <span className="kpi-label">{title}</span>
            <strong className="kpi-val">{val}</strong>
          </div>
        ))}
      </div>
    </section>
  );
}

export function TopologyPage({
  topology,
}: {
  topology: TopologyPayload | null;
}) {
  const captionId = useId();
  const devices = topology?.topology.devices ?? [];
  const links = topology?.topology.links ?? [];

  const coords = new Map<string, { x: number; y: number }>();
  const cx = 320;
  const cy = 150;
  devices.forEach((dev, idx) => {
    if (dev.role === "host") {
      coords.set(dev.id, { x: cx, y: cy });
    } else {
      const angle = (2 * Math.PI * idx) / Math.max(1, devices.length);
      coords.set(dev.id, {
        x: Math.round(cx + 185 * Math.cos(angle)),
        y: Math.round(cy + 105 * Math.sin(angle)),
      });
    }
  });

  return (
    <>
      <section className="panel">
        <div className="row">
          <h2>
            <Network />
            Network topology graph
          </h2>
          <div className="cluster">
            <span className="tag">{devices.length} devices</span>
            <span className="tag">{links.length} links</span>
            {topology?.simulated && (
              <span className="sim tag">
                <FlaskConical /> Simulation
              </span>
            )}
          </div>
        </div>
        {!devices.length ? (
          <p>
            Run an autonomous investigation or discovery check to map authorized
            interfaces, gateways, resolvers, and observed links. Solid lines
            represent observed links; dashed lines are inferred hops.
          </p>
        ) : (
          <div className="topo-box">
            <svg
              role="img"
              aria-label="Interactive network topology graph showing observed and inferred links"
              viewBox="0 0 640 300"
              className="topo-svg"
            >
              <title>Authorized Network Topology Map</title>
              {links.map((lnk, idx) => {
                const src = coords.get(lnk.source_id);
                const dst = coords.get(lnk.target_id);
                if (!src || !dst) return null;
                return (
                  <line
                    key={`${lnk.source_id}-${lnk.target_id}-${idx}`}
                    x1={src.x}
                    y1={src.y}
                    x2={dst.x}
                    y2={dst.y}
                    stroke={
                      lnk.link_source === "observed" ? "#60e3be" : "#849197"
                    }
                    strokeWidth={lnk.link_source === "observed" ? 2 : 1.5}
                    strokeDasharray={
                      lnk.link_source === "inferred" ? "5 4" : undefined
                    }
                  />
                );
              })}
              {devices.map((dev) => {
                const pt = coords.get(dev.id) ?? { x: cx, y: cy };
                const fill =
                  dev.role === "gateway"
                    ? "#ffc471"
                    : dev.role === "host"
                      ? "#60e3be"
                      : dev.reachable
                        ? "#8adeff"
                        : "#ff8188";
                return (
                  <g key={dev.id}>
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={dev.role === "host" ? 13 : 10}
                      fill="#101519"
                      stroke={fill}
                      strokeWidth={2.5}
                    />
                    <text
                      x={pt.x}
                      y={pt.y + 24}
                      textAnchor="middle"
                      fill="#f1f5f6"
                      fontSize="11"
                    >
                      {dev.ip_address} ({dev.role})
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        )}
      </section>

      <section className="panel">
        <h2 id={captionId}>Discovered devices</h2>
        {!devices.length ? (
          <p>No network devices persisted yet.</p>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby={captionId}
            className="table-wrapper"
          >
            <table className="data-table topo-table">
              <caption>Authorized and observed local network devices</caption>
              <thead>
                <tr>
                  <th scope="col">IP Address</th>
                  <th scope="col">Role</th>
                  <th scope="col">Hostname</th>
                  <th scope="col">Authorized</th>
                  <th scope="col">Reachable</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => (
                  <tr key={d.id}>
                    <th scope="row">{d.ip_address}</th>
                    <td>{label(d.role)}</td>
                    <td>{d.hostname ?? "—"}</td>
                    <td>{d.authorized ? "Yes" : "No"}</td>
                    <td>{d.reachable ? "Reachable" : "Unreachable"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

export function IncidentCenterPanel({
  incidents,
  onRunAutoSim,
  busy,
}: {
  incidents: IncidentItem[];
  onRunAutoSim: () => void;
  busy: string;
}) {
  const captionId = useId();
  return (
    <>
      <section className="panel">
        <div className="row">
          <h2>
            <AlertTriangle />
            Incident center
          </h2>
          <button type="button" onClick={onRunAutoSim} disabled={!!busy}>
            <FlaskConical />
            Run multi-agent simulation
          </button>
        </div>
        {!incidents.length ? (
          <p>No warning or critical incidents currently recorded.</p>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby={captionId}
            className="table-wrapper"
          >
            <table className="data-table inc-table">
              <caption id={captionId}>Correlated network incidents</caption>
              <thead>
                <tr>
                  <th scope="col">Incident</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Status</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Opened</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.id}>
                    <th scope="row">{inc.title}</th>
                    <td>
                      <span className={`tag ${inc.severity}`}>
                        {label(inc.severity)}
                      </span>
                    </td>
                    <td>{label(inc.status)}</td>
                    <td>{inc.simulated ? "Simulation" : "Measured"}</td>
                    <td>{stamp(inc.opened_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

export function AutonomousDecision({
  report,
  busy,
  onFeedback,
}: {
  report: AutonomousReport;
  busy: string;
  onFeedback: (resolved: boolean) => void;
}) {
  const { decision, state, results, simulated } = report;
  return (
    <div className="detail">
      <div className="cluster">
        <span className={simulated ? "sim tag" : "tag"}>
          {simulated ? "Simulation" : "Live"}
        </span>
        <span className="tag">{label(state)}</span>
        <code>
          {label(report.intent)} · #{report.id.slice(0, 8)}
        </code>
      </div>
      {!decision && (
        <p>
          {state === "waiting_for_approval"
            ? "Approval is required before more checks can run."
            : "This run ended without a decision."}
        </p>
      )}
      {decision && (
        <>
          <h2>{decision.incident_summary}</h2>
          <div className="cluster">
            <span className={`tag ${decision.severity}`}>
              {label(decision.severity)}
            </span>
            <span className="tag">{label(decision.verification_status)}</span>
            <code>
              Confidence {(decision.confidence_estimate * 100).toFixed(0)}%
            </code>
          </div>
          {decision.human_approval_required && (
            <p>Further action requires approval.</p>
          )}
          {decision.confirmed_facts.length > 0 && (
            <section>
              <h3>Confirmed facts</h3>
              {decision.confirmed_facts.map((fact) => (
                <p key={fact}>{fact}</p>
              ))}
            </section>
          )}
          {decision.suspected_root_causes.length > 0 && (
            <h3>Possible causes</h3>
          )}
          {decision.suspected_root_causes.map((h) => (
            <section key={h.explanation}>
              <b>{h.explanation}</b> ({(h.confidence * 100).toFixed(0)}%)
              <p>Alternative · {h.alternative}</p>
              <p>Next step · {h.action}</p>
            </section>
          ))}
          {decision.missing_information.length > 0 && (
            <section>
              <h3>Missing information</h3>
              {decision.missing_information.map((line) => (
                <p key={line}>{line}</p>
              ))}
            </section>
          )}
          {decision.recommended_actions.length > 0 && (
            <section>
              <h3>Recommendations</h3>
              {decision.recommended_actions.map((line) => (
                <p key={line}>{line}</p>
              ))}
            </section>
          )}
        </>
      )}
      <h3>Checks</h3>
      {!results.length && <p>No checks ran.</p>}
      {results.map((r) => (
        <div className="row" key={r.id}>
          <b>{label(r.tool)}</b>
          <span>{label(r.status)}</span>
          <code>#{r.id.slice(0, 8)}</code>
        </div>
      ))}
      {state === "completed" && (
        <div className="cluster">
          <button
            type="button"
            disabled={!!busy || report.resolved === true}
            onClick={() => onFeedback(true)}
          >
            <CheckCircle2 />
            {report.resolved === true ? "Resolved" : "Mark resolved"}
          </button>
          <button
            type="button"
            disabled={!!busy || report.resolved === false}
            onClick={() => onFeedback(false)}
          >
            {report.resolved === false ? "Unresolved" : "Mark unresolved"}
          </button>
        </div>
      )}
    </div>
  );
}

export function AgentActivityPage({
  events,
  autoList,
  onRefreshEvents,
  busy,
}: {
  events: BusEventItem[];
  autoList: AutonomousInvestigationSummary[];
  onRefreshEvents: () => void;
  busy: string;
}) {
  return (
    <section className="panel">
      <div className="row">
        <h2>
          <Bot />
          Agent activity & handoffs
        </h2>
        <button type="button" onClick={onRefreshEvents} disabled={!!busy}>
          Refresh live feed
        </button>
      </div>
      <p>
        Traceable lifecycle updates across Supervisor, Planner, Specialists,
        Root-Cause, Verification, and Reporter agents.
      </p>
      {autoList.length > 0 && (
        <div className="stats">
          <div>
            Total tracked
            <strong>{autoList.length}</strong>
          </div>
          <div>
            Completed
            <strong>
              {autoList.filter((a) => a.state === "completed").length}
            </strong>
          </div>
          <div>
            Escalated
            <strong>
              {autoList.filter((a) => a.escalated_to_user).length}
            </strong>
          </div>
          <div>
            Bus events
            <strong>{events.length}</strong>
          </div>
        </div>
      )}
      {!events.length ? (
        <p>No live agent trace events captured in this session yet.</p>
      ) : (
        <ol>
          {events
            .slice(-20)
            .reverse()
            .map((ev) => (
              <li key={ev.event_id}>
                <b>{ev.agent ? label(ev.agent) : "Orchestrator"}</b> ·{" "}
                {ev.event_type}
                <code>{stamp(ev.timestamp)}</code>
                {ev.summary && <small>{ev.summary}</small>}
              </li>
            ))}
        </ol>
      )}
    </section>
  );
}

export function ModelIntelligencePage({
  catalog,
  health,
  onEvaluate,
  busy,
}: {
  catalog: ModelsCatalog | null;
  health: Record<string, ProviderHealthItem> | null;
  onEvaluate: () => void;
  busy: string;
}) {
  const captionId = useId();
  const healthList = health ? Object.values(health) : [];
  const evals = catalog?.evaluations ?? [];
  const usage = catalog?.usage ?? [];
  const modelRows = catalog ? Object.values(catalog.providers).flat() : [];

  return (
    <>
      <section className="panel">
        <div className="row">
          <h2>
            <Cpu />
            Provider health · $0.00 API cap
          </h2>
          <button type="button" onClick={onEvaluate} disabled={!!busy}>
            Run held-out evaluation
          </button>
        </div>
        {!healthList.length ? (
          <p>Connect to query provider availability and model discovery.</p>
        ) : (
          <div className="kpi-grid">
            {healthList.map((p) => (
              <div className="kpi-card" key={p.provider}>
                <span className="kpi-label">{label(p.provider)}</span>
                <strong className={p.available ? "mint" : ""}>
                  {p.available ? "Available" : label(p.reason ?? "disabled")}
                </strong>
                <small>{p.discovered_models.length} model(s)</small>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="panel">
        <h2 id={captionId}>Verified zero-cost models & evaluations</h2>
        {!modelRows.length && !evals.length ? (
          <p>No cataloged models or evaluation records loaded.</p>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-labelledby={captionId}
            className="table-wrapper"
          >
            <table className="data-table model-table">
              <caption>Zero-cost models and benchmark metrics</caption>
              <thead>
                <tr>
                  <th scope="col">Provider</th>
                  <th scope="col">Model / Dataset</th>
                  <th scope="col">Accuracy / Quality</th>
                  <th scope="col">Latency</th>
                  <th scope="col">Spend</th>
                </tr>
              </thead>
              <tbody>
                {modelRows.map((m) => (
                  <tr key={`${m.provider}-${m.model_id}`}>
                    <th scope="row">{label(m.provider)}</th>
                    <td>{m.model_id}</td>
                    <td>{(m.networking_quality * 100).toFixed(0)}%</td>
                    <td>—</td>
                    <td>$0.00</td>
                  </tr>
                ))}
                {evals.map((ev) => (
                  <tr key={ev.id}>
                    <th scope="row">{label(ev.provider)}</th>
                    <td>
                      {ev.model_id} ({ev.split})
                    </td>
                    <td>{(ev.accuracy * 100).toFixed(1)}%</td>
                    <td>{ev.mean_latency_ms.toFixed(2)} ms</td>
                    <td>$0.00</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {usage.length > 0 && (
          <p>
            Tracked daily quota rows: {usage.length} · Verified cumulative API
            spend: $0.00
          </p>
        )}
      </section>
    </>
  );
}

export function SettingsExtendedPanel({
  monitoring,
  approvals,
  auditLogs,
  onMonitorControl,
  onEmergencyStop,
  onDecideApproval,
  busy,
}: {
  monitoring: MonitoringOverview | null;
  approvals: ApprovalItem[];
  auditLogs: AuditItem[];
  onMonitorControl: (
    action: "start" | "pause" | "resume" | "stop" | "tick",
  ) => void;
  onEmergencyStop: (active: boolean) => void;
  onDecideApproval: (id: string, approved: boolean) => void;
  busy: string;
}) {
  const [confirmEmergency, setConfirmEmergency] = useState(false);

  return (
    <>
      <section className="panel">
        <div className="row">
          <h2>
            <ShieldCheck />
            Autonomous monitoring & safety controls
          </h2>
          {monitoring && (
            <span
              className={`tag ${monitoring.emergency_stopped ? "critical" : "info"}`}
            >
              {monitoring.emergency_stopped
                ? "Emergency stopped"
                : monitoring.scheduler.running
                  ? monitoring.scheduler.paused
                    ? "Paused"
                    : "Active"
                  : "Stopped"}
            </span>
          )}
        </div>
        {monitoring && (
          <>
            <div className="stats">
              <div>
                Allowed hosts
                <strong>{monitoring.allowed_hosts_count}</strong>
              </div>
              <div>
                Allowed subnets
                <strong>{monitoring.allowed_subnets_count}</strong>
              </div>
              <div>
                Interval
                <strong>{monitoring.scheduler.interval_seconds} s</strong>
              </div>
              <div>
                Cycles completed
                <strong>{monitoring.scheduler.cycles_completed}</strong>
              </div>
            </div>
            <div className="examples">
              <button
                type="button"
                disabled={!!busy}
                onClick={() => onMonitorControl("tick")}
              >
                <SkipForward /> Run single tick
              </button>
              <button
                type="button"
                disabled={!!busy}
                onClick={() => onMonitorControl("start")}
              >
                <Play /> Start monitor
              </button>
              <button
                type="button"
                disabled={!!busy}
                onClick={() => onMonitorControl("pause")}
              >
                <Pause /> Pause
              </button>
              <button
                type="button"
                disabled={!!busy}
                onClick={() => onMonitorControl("stop")}
              >
                <Square /> Stop
              </button>
              {monitoring.emergency_stopped ? (
                <button
                  type="button"
                  disabled={!!busy}
                  onClick={() => onEmergencyStop(false)}
                >
                  Clear emergency stop
                </button>
              ) : confirmEmergency ? (
                <button
                  type="button"
                  disabled={!!busy}
                  onClick={() => {
                    setConfirmEmergency(false);
                    onEmergencyStop(true);
                  }}
                >
                  <ShieldAlert /> Confirm emergency stop
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!!busy}
                  onClick={() => setConfirmEmergency(true)}
                >
                  <ShieldAlert /> Emergency stop
                </button>
              )}
            </div>
            <p>
              Alert threshold: {label(monitoring.min_alert_severity)} ·
              Duplicate suppression:{" "}
              {monitoring.suppress_duplicates ? "Enabled" : "Disabled"} · Active
              discovery:{" "}
              {monitoring.allow_active_discovery ? "Enabled" : "Read-only"}{" "}
              (requires approval:{" "}
              {monitoring.allow_packet_capture
                ? "Capture enabled"
                : "No capture"}
              ).
            </p>
          </>
        )}
      </section>

      {approvals.length > 0 && (
        <section className="panel">
          <h2>Pending & recent approvals</h2>
          {approvals.map((ap) => (
            <div className="pair" key={ap.id}>
              <span>
                {ap.action} · {ap.target_scope} ({label(ap.status)})
              </span>
              {ap.status === "pending" ? (
                <span className="cluster">
                  <button
                    type="button"
                    disabled={!!busy}
                    onClick={() => onDecideApproval(ap.id, true)}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    disabled={!!busy}
                    onClick={() => onDecideApproval(ap.id, false)}
                  >
                    Reject
                  </button>
                </span>
              ) : (
                <b>{label(ap.status)}</b>
              )}
            </div>
          ))}
        </section>
      )}

      {auditLogs.length > 0 && (
        <section className="panel">
          <h2>Structured audit trail (code-only)</h2>
          {auditLogs.slice(0, 8).map((ev) => (
            <div className="pair" key={ev.id}>
              <span>
                {label(ev.component)} · {label(ev.event)}
                {ev.reason ? ` (${label(ev.reason)})` : ""}
              </span>
              <b>{stamp(ev.timestamp)}</b>
            </div>
          ))}
        </section>
      )}
    </>
  );
}
