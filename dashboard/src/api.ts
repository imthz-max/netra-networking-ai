export interface Status {
  default_engine: string;
  max_api_spend_usd: string;
  local_configured: boolean;
  local_disabled_reason: string | null;
  local_attempts_today: number | null;
  daily_calls: number;
  monitor_seconds: number;
  dns_authorized: boolean;
  service_authorized: boolean;
  paid_fallback: boolean;
  hosted_inference: boolean;
  card_required: boolean;
  scheduler_running?: boolean;
  active_autonomous_count?: number;
  emergency_stopped?: boolean;
}

export interface Report {
  observations: {
    investigation_id: string;
    simulated: boolean;
    route: {
      intent: string;
      engine: string;
      reason: string | null;
      elapsed_ms: number;
      cached: boolean;
    };
    evidence: {
      id: string;
      timestamp: string;
      tool: string;
      status: string;
      metrics: Record<string, number | boolean | null> | null;
    }[];
  };
  decision: {
    summary: string;
    severity: string;
    verification: string;
    missing: string[];
    facts: { observation: string; evidence_id: string }[];
    hypotheses: {
      explanation: string;
      alternative: string;
      action: string;
      heuristic_confidence: number;
      supporting_ids: string[];
    }[];
    contradicting_ids: string[];
  };
  trace: { stage: string; timestamp: string }[];
}

export interface Entry {
  id: string;
  updated: string;
  stage: string;
  outcome: string | null;
  report: Report | null;
}

export interface DeviceNode {
  id: string;
  ip_address: string;
  mac_address: string | null;
  hostname: string | null;
  role: "gateway" | "host" | "resolver" | "service" | "unknown";
  authorized: boolean;
  reachable: boolean;
}

export interface TopologyLinkItem {
  source_id: string;
  target_id: string;
  link_type: string;
  link_source: "observed" | "inferred";
  latency_ms: number | null;
  evidence_id: string;
}

export interface TopologyPayload {
  devices: DeviceNode[];
  topology: {
    devices: DeviceNode[];
    links: TopologyLinkItem[];
    subnets: string[];
    appeared_ips: string[];
    disappeared_ips: string[];
  };
  simulated: boolean;
}

export interface IncidentItem {
  id: string;
  title: string;
  severity: "info" | "warning" | "critical";
  status: string;
  root_cause_summary: string | null;
  opened_at: string;
  resolved_at: string | null;
  simulated: boolean;
}

export interface AutonomousInvestigationSummary {
  created_at: string;
  id: string;
  intent: string;
  state: string;
  iteration: number;
  escalated_to_user: boolean;
  simulated: boolean;
  updated_at: string;
  resolved: boolean | null;
}

export interface FullDecisionPayload {
  incident_summary: string;
  observed_symptoms: string[];
  confirmed_facts: string[];
  suspected_root_causes: {
    explanation: string;
    alternative: string;
    supporting_ids: string[];
    contradicting_ids: string[];
    confidence: number;
    confidence_type: string;
    action: string;
  }[];
  alternative_explanations: string[];
  supporting_evidence_ids: string[];
  contradicting_evidence: string[];
  confidence_estimate: number;
  severity: "info" | "warning" | "critical";
  recommended_actions: string[];
  missing_information: string[];
  verification_status: string;
  human_approval_required: boolean;
}

export interface AutonomousDetail {
  id: string;
  state: string;
  intent: string;
  iteration: number;
  escalated_to_user: boolean;
  simulated: boolean;
  created_at: string;
  updated_at: string;
  decision: FullDecisionPayload | null;
  hypotheses: FullDecisionPayload["suspected_root_causes"];
  evidence_count: number;
  resolved: boolean | null;
}

export interface ToolResult {
  id: string;
  timestamp: string;
  tool: string;
  status: string;
  data: Record<string, unknown> | null;
  simulated: boolean;
}

export type AutonomousReport = Pick<
  AutonomousDetail,
  "id" | "state" | "intent" | "simulated" | "decision" | "resolved"
> & {
  results: ToolResult[];
};

type InvestigationResponse = Omit<AutonomousReport, "id" | "resolved"> & {
  investigation_id: string;
};

export async function investigate(
  token: string,
  objective: string,
): Promise<AutonomousReport> {
  const question = objective.trim();
  if (!question || new TextEncoder().encode(question).length > 500) {
    throw new RequestError(422);
  }
  const { investigation_id, state, intent, decision, simulated, results } =
    await request<InvestigationResponse>(token, "investigations/autonomous", {
      objective: question,
    });
  return {
    id: investigation_id,
    state,
    intent,
    decision,
    simulated,
    results,
    resolved: null,
  };
}

export async function loadInvestigation(
  token: string,
  id: string,
): Promise<AutonomousReport> {
  const [detail, results] = await Promise.all([
    request<AutonomousDetail>(token, `investigations/${id}`),
    request<ToolResult[]>(token, `investigations/${id}/evidence`),
  ]);
  return { ...detail, results };
}

export interface BusEventItem {
  event_id: string;
  investigation_id: string;
  event_type: string;
  state: string | null;
  agent: string | null;
  timestamp: string;
  evidence_ids: string[];
  summary: string;
}

export interface ProviderHealthItem {
  provider: string;
  available: boolean;
  reason: string | null;
  latency_ms: number | null;
  discovered_models: string[];
}

export interface ModelsCatalog {
  providers: Record<
    string,
    {
      provider: string;
      engine: string;
      model_id: string;
      delivery: string;
      context_window: number;
      networking_quality: number;
      structured_reliability: number;
    }[]
  >;
  evaluations: {
    id: string;
    provider: string;
    model_id: string;
    dataset: string;
    split: string;
    accuracy: number;
    json_compliance: number;
    mean_latency_ms: number;
    evaluated_at: string;
  }[];
  usage: {
    provider: string;
    model_id: string;
    day_utc: string;
    requests_count: number;
    prompt_tokens: number;
    completion_tokens: number;
    estimated_cost_usd: string;
  }[];
}

export interface ObservationsBundle {
  observations: {
    id: string;
    timestamp: string;
    category: string;
    status: string;
    values: Record<string, number | boolean | string | null>;
    simulated: boolean;
  }[];
  baselines: {
    metric: string;
    scope: string;
    sample_count: number;
    median_value: number | null;
    mad_value: number | null;
    simulated: boolean;
  }[];
}

export interface MonitoringOverview {
  scheduler: {
    running: boolean;
    paused: boolean;
    backend: string;
    interval_seconds: number;
    cycles_completed: number;
    anomalies_detected: number;
    investigations_triggered: number;
    last_run_at: string | null;
    last_error: string | null;
  };
  dns_authorized: boolean;
  service_authorized: boolean;
  allowed_hosts_count: number;
  allowed_subnets_count: number;
  allow_active_discovery: boolean;
  allow_packet_capture: boolean;
  min_alert_severity: string;
  suppress_duplicates: boolean;
  telegram_enabled: boolean;
  emergency_stopped: boolean;
}

export interface ApprovalItem {
  id: string;
  investigation_id: string | null;
  action: string;
  risk_level: string;
  target_scope: string;
  status: string;
  requested_at: string;
  expires_at: string;
  decided_at: string | null;
}

export interface AuditItem {
  id: string;
  timestamp: string;
  event: string;
  reason: string | null;
  component: string;
  investigation_id: string | null;
}

export function takeToken() {
  const token = new URLSearchParams(location.hash.slice(1)).get("token");
  // A query-string token may already have reached the server. Never use it
  // for login and remove it from the address bar and current history entry.
  const query = new URLSearchParams(location.search);
  if (token !== null || query.has("token")) {
    query.delete("token");
    history.replaceState(
      null,
      "",
      location.pathname + (query.size ? "?" + query : ""),
    );
  }
  return token?.trim() ?? "";
}

export class RequestError extends Error {
  readonly code: number;
  constructor(code: number) {
    super(
      (
        {
          401: "Access denied. Check your local API token.",
          403: "This session cannot access NETRA.",
          409: "An investigation is already running.",
          422: "Check the request and try again.",
          429: "Rate limit reached. Wait before trying again.",
        } as Record<number, string>
      )[code] ?? "NETRA is unavailable. Check the local server.",
    );
    this.code = code;
  }
}

export async function request<T>(
  token: string,
  endpoint: string,
  body?: Record<string, unknown>,
): Promise<T> {
  const response = await fetch("/api/v1/" + endpoint, {
    method: body ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + token,
      "Content-Type": "application/json",
    },
    cache: "no-store",
    redirect: "error",
    mode: "same-origin",
    credentials: "omit",
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(body ? 135000 : 12000),
  });
  if (!response.ok) throw new RequestError(response.status);
  return response.json();
}
