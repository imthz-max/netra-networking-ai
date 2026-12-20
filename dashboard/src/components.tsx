import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  Activity,
  ArrowUpRight,
  ChevronRight,
  Clock3,
  FileSearch,
  FlaskConical,
  Lock,
  ShieldCheck,
  X,
} from "lucide-react";
import type {
  Entry,
  Report,
  Status,
  AutonomousInvestigationSummary,
  ToolResult,
} from "./api";
import { snapshotRows } from "./snapshot";

export function label(value: string) {
  const words = value.replaceAll("_", " ");
  return ["dns", "tcp"].includes(words)
    ? words.toUpperCase()
    : words[0].toUpperCase() + words.slice(1);
}
export const engine = (id: string) => (id === "python" ? "Python" : label(id));
export const stamp = (iso: string) =>
  new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
const sec = (iso: string) => new Date(iso).toLocaleTimeString();
const short = (id: string) => id.slice(0, 8);

export function Mesh() {
  return (
    <svg
      className="mesh"
      aria-hidden="true"
      viewBox="0 0 620 270"
      preserveAspectRatio="xMaxYMid slice"
    >
      <defs>
        <linearGradient id="ink">
          <stop stopColor="#50f8ce" stopOpacity="0" />
          <stop offset=".53" stopColor="#50f8ce" stopOpacity=".55" />
          <stop offset="1" stopColor="#8adeff" stopOpacity=".16" />
        </linearGradient>
      </defs>
      {Array.from({ length: 46 }, (_, i) => (
        <path
          key={i}
          fill="none"
          stroke="url(#ink)"
          strokeWidth=".85"
          d={[
            "M 0",
            210 + i * 1.8,
            "C 160",
            28 - i * 3,
            "254",
            303 - i * 1.9,
            "377",
            111 + i,
            "S 550",
            15 + i * 6,
            "640",
            93 + i * 2.9,
          ].join(" ")}
        />
      ))}
      {[0, 10, 29, 45].map((i) => (
        <circle key={i} cx="377" cy={111 + i} r="2.4" fill="#b7ffea" />
      ))}
    </svg>
  );
}

export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} onCancel={close} aria-label={title}>
      <div className="row top">
        <h2>{title}</h2>
        <button className="icon" aria-label="Close" onClick={close}>
          <X />
        </button>
      </div>
      {children}
    </dialog>
  );
}

function Mode({ simulated }: { simulated: boolean }) {
  return simulated ? (
    <span className="sim tag">
      <FlaskConical /> Simulation
    </span>
  ) : (
    <span className="tag">Measured</span>
  );
}

export function Timings({
  entries,
  open,
}: {
  entries: Entry[];
  open: (r: Report) => void;
}) {
  const [selected, choose] = useState("");
  const series = new Map<
    string,
    { report: Report; ms: number; time: string }[]
  >();
  for (const { report } of entries) {
    if (!report) continue;
    const { simulated, evidence } = report.observations;
    for (const { tool, status, metrics, timestamp } of evidence) {
      if (status !== "ok" || !metrics) continue;
      const ms =
        tool === "dns" && metrics.resolved
          ? metrics.dns_ms
          : tool === "tcp" && metrics.connected
            ? metrics.latency_ms
            : null;
      if (typeof ms !== "number") continue;
      const key = (simulated ? "Simulation" : "Measured") + " · " + label(tool);
      if (!series.has(key)) series.set(key, []);
      series.get(key)?.unshift({ report, ms, time: timestamp });
    }
  }
  const choices = [...series.keys()];
  const key = series.has(selected) ? selected : choices[0];
  const samples = series.get(key)?.slice(-24);
  if (!samples?.length) return null;
  const peak = Math.max(...samples.map((s) => s.ms));
  return (
    <section className="panel">
      <div className="row">
        <h2>
          <Activity />
          Response times
        </h2>
        <select
          aria-label="Response time series"
          value={key}
          onChange={(e) => choose(e.target.value)}
        >
          {choices.map((k) => (
            <option key={k}>{k}</option>
          ))}
        </select>
      </div>
      <p>
        Latest {samples.at(-1)?.ms.toFixed(1)} ms · Peak {peak.toFixed(1)} ms ·{" "}
        {samples.length} successful checks
      </p>
      <div className="plot">
        {samples.map(({ report, ms, time }) => {
          const height = (100 * ms) / (peak || 1);
          const description =
            key + " · " + stamp(time) + " · " + ms.toFixed(1) + " ms";
          return (
            <button
              key={report.observations.investigation_id}
              className={report.observations.simulated ? "sim" : ""}
              onClick={() => open(report)}
              title={description}
              aria-label={description}
            >
              <svg
                aria-hidden="true"
                viewBox="0 0 14 100"
                preserveAspectRatio="none"
              >
                <rect
                  x={0}
                  y={100 - height}
                  width={14}
                  height={height}
                  rx={1}
                  fill="currentColor"
                />
              </svg>
            </button>
          );
        })}
      </div>
      <small className="row">
        {stamp(samples[0].time)}
        {samples.length > 1 && (
          <span>{stamp(samples[samples.length - 1].time)}</span>
        )}
      </small>
    </section>
  );
}

export function Detail({ report }: { report: Report }) {
  const { observations: obs, decision: d, trace } = report;
  return (
    <div className="detail">
      <div className="cluster">
        <Mode simulated={report.observations.simulated} />
        <span className={"tag " + d.severity}>{label(d.severity)}</span>
        <code>#{short(obs.investigation_id)}</code>
      </div>
      <h2>{d.summary}</h2>
      <p>
        {label(d.verification)} · {stamp(trace[0].timestamp)}
      </p>
      {d.hypotheses.map((h) => (
        <section key={h.explanation}>
          <h3>{h.explanation}</h3>
          <p>
            Heuristic score {h.heuristic_confidence} ·{" "}
            {h.supporting_ids.map(short).join(", ")}
          </p>
          <p>
            <b>Alternative</b> · {h.alternative}
          </p>
          <p>
            <b>Next step</b> · {h.action}
          </p>
        </section>
      ))}
      <h3>Evidence</h3>
      {!obs.evidence.length && <p>No checks ran for this objective.</p>}
      {obs.evidence.map((e) => (
        <details key={e.id}>
          <summary>
            <b>{label(e.tool)}</b> · {label(e.status)}{" "}
            <code>#{short(e.id)}</code>
          </summary>
          {d.facts
            .filter((f) => f.evidence_id === e.id)
            .map((f) => (
              <p key={f.observation}>{f.observation}</p>
            ))}
          <p>Checked at {sec(e.timestamp)}</p>
          {Object.entries(e.metrics ?? {})
            .filter(([, v]) => v !== null)
            .map(([k, v]) => (
              <div className="row" key={k}>
                {label(k)} <code>{String(v)}</code>
              </div>
            ))}
        </details>
      ))}
      {d.contradicting_ids.length > 0 && (
        <p>Conflicts · {d.contradicting_ids.map(short).join(", ")}</p>
      )}
      {d.missing.length > 0 && (
        <>
          <h3>Limitations</h3>
          {d.missing.map((line) => (
            <p key={line}>{line}</p>
          ))}
        </>
      )}
      <h3>Agent activity</h3>
      <p>
        {engine(obs.route.engine)} · {obs.route.intent} · {obs.route.elapsed_ms}{" "}
        ms
        {obs.route.cached && " · Cached"}
        {obs.route.reason && " · " + label(obs.route.reason)}
      </p>
      <ol>
        {trace.map((t) => (
          <li key={t.stage}>
            {label(t.stage)} <code>{sec(t.timestamp)}</code>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function HistoryList({
  entries,
  autonomous,
  open,
  openAutonomous,
  more,
  busy,
}: {
  entries: Entry[] | null;
  autonomous: AutonomousInvestigationSummary[];
  open: (r: Report) => void;
  openAutonomous: (id: string) => void;
  more?: () => void;
  busy: boolean;
}) {
  const [filter, setFilter] = useState("all");
  const history = [
    ...(entries ?? []).map(({ id, report, updated, stage, outcome }) => ({
      id,
      updated,
      simulated: report?.observations.simulated,
      summary: report?.decision.summary ?? label(stage),
      severity: report?.decision.severity,
      subtitle: report ? label(report.observations.route.intent) : short(id),
      outcome,
      select: report ? () => open(report) : null,
    })),
    ...autonomous.map((run) => ({
      id: run.id,
      updated: run.updated_at,
      simulated: run.simulated,
      summary: label(run.intent) + " investigation",
      severity: undefined,
      subtitle: "Autonomous · " + label(run.state) + " · #" + short(run.id),
      outcome:
        run.resolved == null ? null : run.resolved ? "resolved" : "unresolved",
      select: () => openAutonomous(run.id),
    })),
  ].sort((a, b) => Date.parse(b.updated) - Date.parse(a.updated));
  const rows = history.filter(
    (row) => filter === "all" || row.simulated === (filter === "simulated"),
  );
  return (
    <section className="panel">
      <div className="row">
        <h2>
          <Clock3 />
          {more ? "Recent investigations" : "Investigation history"}
        </h2>
        {more ? (
          <button className="link" onClick={more}>
            View all <ArrowUpRight />
          </button>
        ) : (
          <select
            aria-label="Filter history"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          >
            <option value="all">All runs</option>
            <option value="measured">Measured</option>
            <option value="simulated">Simulations</option>
          </select>
        )}
      </div>
      {!rows.length && (
        <div className="empty">
          <FileSearch />
          <b>
            {!entries
              ? "Connect to view investigations"
              : history.length
                ? "No matching investigations"
                : "No investigations yet"}
          </b>
          <span>
            {history.length
              ? "Choose a different filter to see more reports."
              : "Completed reports and their evidence appear here."}
          </span>
        </div>
      )}
      {rows
        .slice(0, more ? 5 : undefined)
        .map(
          ({
            id,
            summary,
            severity,
            subtitle,
            simulated,
            select,
            updated,
            outcome,
          }) => (
            <button
              className="entry"
              key={id}
              onClick={select ?? undefined}
              disabled={busy || !select}
            >
              <i className={severity} />
              <span className="grow">
                <b>{summary}</b>
                <small>
                  {stamp(updated)} · {subtitle}
                  {outcome && " · " + label(outcome)}
                </small>
              </span>
              {simulated !== undefined && (
                <>
                  <Mode simulated={simulated} />
                  <ChevronRight />
                </>
              )}
            </button>
          ),
        )}
    </section>
  );
}

export interface AutonomousSnapshot {
  run: AutonomousInvestigationSummary;
  evidence: ToolResult[];
}
export function Snapshot({
  entries,
  latest,
}: {
  entries: Entry[] | null;
  latest: AutonomousSnapshot | null;
}) {
  const row = entries?.find((e) => !!e.report);
  const report = row?.report;
  const metrics = snapshotRows(
    latest?.evidence ?? report?.observations.evidence ?? [],
  );
  const simulated = latest?.run.simulated ?? report?.observations.simulated;
  const updated = latest?.run.created_at ?? row?.updated;
  return (
    <section className="panel">
      <div className="row">
        <h2>
          <Activity />
          Latest snapshot
        </h2>
        {simulated !== undefined && <Mode simulated={simulated} />}
      </div>
      <div className="stats">
        {metrics.map(([key, value]) => (
          <div key={key}>
            {key}
            <strong>{value}</strong>
          </div>
        ))}
      </div>
      <small>
        {!entries
          ? "Connect to view the latest measurements."
          : updated
            ? stamp(updated) + " · Missing readings appear as dashes."
            : "Run an investigation or simulation to see measurements."}
      </small>
    </section>
  );
}

export function Policy({ status }: { status: Status | null }) {
  const flag = (key: boolean | undefined) =>
    key == null ? "—" : key ? "Enabled" : "Disabled";
  const pairs = [
    ["API spending cap", "$" + (status?.max_api_spend_usd ?? "0.00")],
    ["Hosted inference", flag(status ? status.hosted_inference : false)],
    ["Paid fallback", flag(status ? status.paid_fallback : false)],
    ["Card required", status?.card_required ? "Yes" : "No"],
    ["Default engine", status && engine(status.default_engine)],
    [
      "Local model",
      status &&
        (!status.local_configured
          ? "Unconfigured"
          : status.local_disabled_reason
            ? label(status.local_disabled_reason)
            : "Configured"),
    ],
    [
      "Local attempts today",
      status?.local_attempts_today != null
        ? status.local_attempts_today + " / " + status.daily_calls
        : "—",
    ],
  ];
  return (
    <div className="columns">
      <section className="panel">
        <h2>
          <ShieldCheck />
          Inference policy
        </h2>
        {pairs.map(([key, value]) => (
          <div className="pair" key={key}>
            {key}
            <b>{value ?? "—"}</b>
          </div>
        ))}
      </section>
      <section className="panel">
        <h2>
          <Lock />
          Read-only access
        </h2>
        <div className="pair">
          DNS check<b>{flag(status?.dns_authorized)}</b>
        </div>
        <div className="pair">
          TCP check<b>{flag(status?.service_authorized)}</b>
        </div>
        <div className="pair">
          Monitoring interval
          <b>{status ? status.monitor_seconds + " s" : "—"}</b>
        </div>
        <p>
          Configure authorized targets and the monitoring interval in your local
          settings file. Start monitoring from the CLI. Simulations use
          synthetic observations.
        </p>
      </section>
    </div>
  );
}
