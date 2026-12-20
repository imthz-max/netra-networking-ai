import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowRight,
  ChevronRight,
  Cpu,
  FlaskConical,
  KeyRound,
  LockKeyhole,
  LogOut,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  investigate,
  loadInvestigation,
  request,
  RequestError,
  takeToken,
} from "./api";
import type {
  ApprovalItem,
  AuditItem,
  AutonomousReport,
  ToolResult,
  AutonomousInvestigationSummary,
  BusEventItem,
  Entry,
  IncidentItem,
  ModelsCatalog,
  MonitoringOverview,
  ObservationsBundle,
  ProviderHealthItem,
  Report,
  Status,
  TopologyPayload,
} from "./api";
import {
  type AutonomousSnapshot,
  Detail,
  HistoryList,
  Mesh,
  Modal,
  Policy,
  Snapshot,
  Timings,
  engine,
} from "./components";
import {
  AgentActivityPage,
  AutonomousDecision,
  IncidentCenterPanel,
  ModelIntelligencePage,
  OverviewKpis,
  SettingsExtendedPanel,
  TopologyPage,
} from "./panels";
import "./style.css";

const scenarios = {
  dns_failure: "DNS failure",
  service_refused: "Service refused",
  slow_lookup: "Slow lookup",
  offline: "Offline host",
  healthy: "Healthy network",
  high_latency: "High latency",
  multiple: "Multiple faults",
  tool_failure: "Unavailable checks",
  dns_timeout: "DNS timeout",
};
const tabs = [
  "Overview",
  "Topology",
  "Investigations",
  "Agents",
  "Models",
  "Settings",
];
const examples = [
  "Check network health",
  "Why is my internet slow?",
  "Check DNS",
];

function App() {
  const [token, setToken] = useState("");
  const [credential, setCredential] = useState("");
  const [status, setStatus] = useState<Status | null>(null);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [topology, setTopology] = useState<TopologyPayload | null>(null);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [autoList, setAutoList] = useState<AutonomousInvestigationSummary[]>(
    [],
  );
  const [selectedDetail, setSelectedDetail] = useState<AutonomousReport | null>(
    null,
  );
  const [latest, setLatest] = useState<AutonomousSnapshot | null>(null);
  const [events, setEvents] = useState<BusEventItem[]>([]);
  const [catalog, setCatalog] = useState<ModelsCatalog | null>(null);
  const [providerHealth, setProviderHealth] = useState<Record<
    string,
    ProviderHealthItem
  > | null>(null);
  const [observations, setObservations] = useState<ObservationsBundle | null>(
    null,
  );
  const [monitoring, setMonitoring] = useState<MonitoringOverview | null>(null);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditItem[]>([]);
  const [active, setActive] = useState(0);
  const [report, setReport] = useState<Report | null>(null);
  const [simulate, setSimulate] = useState(false);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    document.title = `${tabs[active]} | NETRA · Network intelligence`;
  }, [active]);

  function logout() {
    setToken("");
    setCredential("");
    setInput("");
    setStatus(null);
    setEntries([]);
    setTopology(null);
    setIncidents([]);
    setAutoList([]);
    setSelectedDetail(null);
    setLatest(null);
    setEvents([]);
    setCatalog(null);
    setProviderHealth(null);
    setObservations(null);
    setMonitoring(null);
    setApprovals([]);
    setAuditLogs([]);
    setSimulate(false);
    setReport(null);
    setActive(0);
    setError("");
  }

  async function refreshDashboard(key: string, current?: AutonomousReport) {
    const [s, h] = await Promise.all([
      request<Status>(key, "status"),
      request<Entry[]>(key, "history"),
    ]);
    setToken(key);
    setStatus(s);
    setEntries(h);

    const settled = await Promise.allSettled([
      request<TopologyPayload>(key, "topology"),
      request<IncidentItem[]>(key, "incidents"),
      request<AutonomousInvestigationSummary[]>(key, "investigations"),
      request<BusEventItem[]>(key, "events"),
      request<ModelsCatalog>(key, "models"),
      request<Record<string, ProviderHealthItem>>(key, "providers/health"),
      request<ObservationsBundle>(key, "observations"),
      request<MonitoringOverview>(key, "monitoring"),
      request<ApprovalItem[]>(key, "approvals"),
      request<AuditItem[]>(key, "audit"),
    ]);
    for (const item of settled) {
      if (
        item.status === "rejected" &&
        item.reason instanceof RequestError &&
        [401, 403].includes(item.reason.code)
      )
        throw item.reason;
    }
    const val = <T,>(idx: number): T | null =>
      settled[idx].status === "fulfilled"
        ? (settled[idx] as PromiseFulfilledResult<T>).value
        : null;
    if (val<TopologyPayload>(0)) setTopology(val<TopologyPayload>(0));
    if (val<IncidentItem[]>(1)) setIncidents(val<IncidentItem[]>(1) ?? []);
    const investigations = val<AutonomousInvestigationSummary[]>(2);
    if (investigations) setAutoList(investigations);
    if (val<BusEventItem[]>(3)) setEvents(val<BusEventItem[]>(3) ?? []);
    if (val<ModelsCatalog>(4)) setCatalog(val<ModelsCatalog>(4));
    if (val<Record<string, ProviderHealthItem>>(5))
      setProviderHealth(val<Record<string, ProviderHealthItem>>(5));
    if (val<ObservationsBundle>(6)) setObservations(val<ObservationsBundle>(6));
    if (val<MonitoringOverview>(7)) setMonitoring(val<MonitoringOverview>(7));
    if (val<ApprovalItem[]>(8)) setApprovals(val<ApprovalItem[]>(8) ?? []);
    if (val<AuditItem[]>(9)) setAuditLogs(val<AuditItem[]>(9) ?? []);

    const lastStandard = h.find((entry) => entry.report)?.updated;
    const newest = investigations
      ?.filter((run) => run.state === "completed")
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))[0];
    if (
      !newest ||
      (lastStandard &&
        Date.parse(lastStandard) >= Date.parse(newest.created_at))
    ) {
      setLatest(null);
    } else {
      setLatest({ run: newest, evidence: [] });
      const evidence =
        current?.id === newest.id
          ? current.results
          : await request<ToolResult[]>(
              key,
              `investigations/${newest.id}/evidence`,
            );
      setLatest({
        run: newest,
        evidence: evidence.filter((r) => r.simulated === newest.simulated),
      });
    }
  }

  async function run(action: string, key: string, scenario?: string) {
    if (busy || !key) return;
    if (action === "Connecting") setCredential("");
    setError("");
    setBusy(action);
    setSimulate(false);
    try {
      let current: AutonomousReport | undefined;
      if (scenario) {
        setReport(await request<Report>(key, "simulations", { scenario }));
      } else if (action === "Investigating") {
        if (new TextEncoder().encode(input.trim()).length > 500) {
          setError("Use at most 500 UTF-8 bytes for your question.");
          return;
        }
        current = await investigate(key, input);
        setSelectedDetail(current);
        setInput("");
      }
      await refreshDashboard(key, current);
      if (!status) setInput("");
    } catch (e) {
      if (e instanceof RequestError && [401, 403].includes(e.code)) logout();
      setError(
        e instanceof RequestError
          ? e.message
          : "Request interrupted. Refresh to check the latest history.",
      );
    } finally {
      setBusy("");
    }
  }

  async function performAction(labelText: string, fn: () => Promise<void>) {
    if (busy || !token) return;
    setError("");
    setBusy(labelText);
    try {
      await fn();
      await refreshDashboard(token);
    } catch (e) {
      if (e instanceof RequestError && [401, 403].includes(e.code)) logout();
      setError(
        e instanceof RequestError
          ? e.message
          : "Operation interrupted. Refresh and retry.",
      );
    } finally {
      setBusy("");
    }
  }

  useEffect(() => {
    const initial = takeToken();
    if (initial) void run("Connecting", initial);
  }, []);

  const auth = !!status;
  const historyProps = {
    entries: auth ? entries : null,
    autonomous: autoList,
    open: setReport,
    busy: !!busy,
    openAutonomous: (id: string) =>
      void performAction("Loading investigation", async () => {
        setSelectedDetail(await loadInvestigation(token, id));
      }),
  };
  const pageTitle = active === 0 ? "Network overview" : tabs[active];
  const headingSlug = tabs[active].toLowerCase();

  return (
    <>
      <a href={`#${headingSlug}-content`} className="skip-link visually-hidden">
        Skip to content
      </a>
      <header>
        <div className="wrap row">
          <div className="brand">
            <img src="/static/mark.svg" alt="" width="35" height="35" />
            NETRA
          </div>
          <nav aria-label="Primary">
            {tabs.map((t, i) => (
              <button
                type="button"
                key={t}
                aria-current={active === i ? "page" : undefined}
                onClick={() => setActive(i)}
              >
                {t}
              </button>
            ))}
          </nav>
          <div className="cluster">
            <span className="connection">
              <i className={auth ? "info" : ""} />
              {auth ? "Local session" : "Preview"}
            </span>
            {auth && (
              <button
                type="button"
                className="icon"
                disabled={!!busy}
                aria-label="Disconnect"
                title="Disconnect"
                onClick={logout}
              >
                <LogOut />
              </button>
            )}
          </div>
        </div>
      </header>
      <main id={`${headingSlug}-content`} tabIndex={-1} className="wrap">
        <div className="row headline">
          <h1>{pageTitle}</h1>
          {auth && (
            <div className="cluster">
              <button
                type="button"
                className="icon"
                onClick={() => void run("Refreshing", token)}
                disabled={!!busy}
                aria-label="Refresh"
                title="Refresh"
              >
                <RefreshCw />
              </button>
              <button
                type="button"
                onClick={() => setSimulate(true)}
                disabled={!!busy}
              >
                <FlaskConical />
                Run simulation
              </button>
            </div>
          )}
        </div>
        {error && (
          <p className="error" role="alert">
            {error}
          </p>
        )}
        {(!auth || active === 0) && (
          <section className="hero">
            <Mesh />
            <div className="ask">
              <div className="kicker">
                {auth ? (
                  <>
                    <Sparkles />
                    Autonomous · Read-only diagnostics
                  </>
                ) : (
                  <>
                    <KeyRound />
                    Local access
                  </>
                )}
              </div>
              <h2>
                {auth
                  ? "Investigate your network"
                  : "Connect to your workspace"}
              </h2>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void run(
                    auth ? "Investigating" : "Connecting",
                    auth ? token : credential.trim(),
                  );
                }}
              >
                <input
                  key={String(auth)}
                  type={auth ? "text" : "password"}
                  autoComplete="off"
                  spellCheck="false"
                  value={auth ? input : credential}
                  onChange={(e) =>
                    (auth ? setInput : setCredential)(e.target.value)
                  }
                  disabled={!!busy}
                  aria-label={auth ? "Network question" : "Local API token"}
                  placeholder={
                    auth
                      ? "Ask a networking question…"
                      : "Enter your local API token"
                  }
                />
                <button
                  className="accent"
                  disabled={!!busy || !(auth ? input : credential).trim()}
                >
                  {busy === "Investigating"
                    ? "Investigating…"
                    : auth
                      ? "Investigate"
                      : "Connect"}
                  <ArrowRight />
                </button>
              </form>
              {auth ? (
                <div className="examples">
                  {examples.map((q) => (
                    <button
                      type="button"
                      key={q}
                      disabled={!!busy}
                      onClick={() => setInput(q)}
                    >
                      {q}
                    </button>
                  ))}
                </div>
              ) : (
                <p>
                  Use the token from your local NETRA server. It stays in this
                  tab until you reload.
                </p>
              )}
            </div>
            <div className="cap">
              <span>
                <LockKeyhole />
                API spending cap
              </span>
              <strong>${status?.max_api_spend_usd ?? "0.00"}</strong>
              <span>
                <ShieldCheck />
                Paid fallback disabled
              </span>
            </div>
          </section>
        )}
        {busy && (
          <p className="busy" role="status">
            {busy}…
          </p>
        )}
        {active === 0 && (
          <>
            <OverviewKpis
              status={status}
              topology={topology}
              incidents={incidents}
              observations={observations}
              investigations={autoList}
            />
            <div className="columns">
              <Snapshot entries={auth ? entries : null} latest={latest} />
              <section className="panel">
                <div className="row">
                  <h2>
                    <Cpu />
                    Inference
                  </h2>
                  <button
                    type="button"
                    className="link"
                    onClick={() => setActive(5)}
                  >
                    Policy <ChevronRight />
                  </button>
                </div>
                <div className="pair">
                  Default engine
                  <b>{status ? engine(status.default_engine) : "—"}</b>
                </div>
                <div className="pair">
                  Local attempts today
                  <b>
                    {status?.local_attempts_today != null
                      ? status.local_attempts_today + " / " + status.daily_calls
                      : "—"}
                  </b>
                </div>
                <div className="pair">
                  Hosted models
                  <b className="mint">
                    {status?.hosted_inference ? "Enabled" : "Disabled"}
                  </b>
                </div>
              </section>
            </div>
            <HistoryList {...historyProps} more={() => setActive(2)} />
          </>
        )}
        {active === 1 && <TopologyPage topology={topology} />}
        {active === 2 && (
          <>
            <IncidentCenterPanel
              incidents={incidents}
              onRunAutoSim={() =>
                void performAction("Running simulation", async () => {
                  const res = await request<{ investigation_id: string }>(
                    token,
                    "simulations/autonomous",
                    { scenario: "dns_failure" },
                  );
                  setSelectedDetail(
                    await loadInvestigation(token, res.investigation_id),
                  );
                })
              }
              busy={busy}
            />
            <Timings entries={entries} open={setReport} />
            <HistoryList {...historyProps} />
          </>
        )}
        {active === 3 && (
          <AgentActivityPage
            events={events}
            autoList={autoList}
            onRefreshEvents={() => void run("Refreshing", token)}
            busy={busy}
          />
        )}
        {active === 4 && (
          <ModelIntelligencePage
            catalog={catalog}
            health={providerHealth}
            onEvaluate={() =>
              void performAction("Evaluating models", async () => {
                await request(token, "evaluate", {});
              })
            }
            busy={busy}
          />
        )}
        {active === 5 && (
          <>
            <Policy status={status} />
            <SettingsExtendedPanel
              monitoring={monitoring}
              approvals={approvals}
              auditLogs={auditLogs}
              onMonitorControl={(action) =>
                void performAction("Updating monitor", async () => {
                  await request(token, "monitoring/control", { action });
                })
              }
              onEmergencyStop={(activeFlag) =>
                void performAction("Updating safety stop", async () => {
                  await request(token, "emergency-stop", {
                    active: activeFlag,
                  });
                })
              }
              onDecideApproval={(id, approved) =>
                void performAction("Recording decision", async () => {
                  await request(token, `approvals/${id}`, { approved });
                })
              }
              busy={busy}
            />
          </>
        )}
      </main>
      {simulate && (
        <Modal title="Run simulation" close={() => setSimulate(false)}>
          <p>
            Use synthetic evidence without contacting a network target. The
            report is saved as a simulation.
          </p>
          {Object.entries(scenarios).map(([id, title]) => (
            <button
              type="button"
              key={id}
              className="entry"
              onClick={() => void run("Simulating", token, id)}
            >
              <FlaskConical />
              <b className="grow">{title}</b>
              <ChevronRight />
            </button>
          ))}
        </Modal>
      )}
      {selectedDetail && (
        <Modal
          title="Autonomous investigation report"
          close={() => setSelectedDetail(null)}
        >
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
          <AutonomousDecision
            report={selectedDetail}
            busy={busy}
            onFeedback={(resolved) =>
              void performAction("Recording feedback", async () => {
                await request(token, `feedback/${selectedDetail.id}`, {
                  resolved,
                });
                setSelectedDetail(
                  (previous) => previous && { ...previous, resolved },
                );
              })
            }
          />
        </Modal>
      )}
      {report && (
        <Modal title="Investigation report" close={() => setReport(null)}>
          <Detail report={report} />
        </Modal>
      )}
    </>
  );
}

createRoot(document.getElementById("root")!).render(<App />);
