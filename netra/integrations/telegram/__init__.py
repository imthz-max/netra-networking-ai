"""Expanded private Telegram bot supporting all 11 commands and severity-filtered alerts."""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from uuid import UUID

from netra.config import AlertPreferences
from netra.monitoring.correlation import CorrelatedIncident
from netra.policies.redaction import contains_sensitive_data, redact_text
from netra.schemas.common import RiskLevel, Severity
from netra.service import Service
from netra.telegram import _command

type SendCallback = Callable[[str], Awaitable[None]]

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.CRITICAL: 2,
}


def format_incident_alert(
    incident: CorrelatedIncident,
    *,
    alerts: AlertPreferences,
    suppressed_keys: set[str],
) -> str | None:
    """Format an incident notification if it meets severity filter and was not already sent."""
    min_rank = _SEVERITY_ORDER[Severity(alerts.min_severity)]
    if _SEVERITY_ORDER[incident.severity] < min_rank:
        return None
    dedupe_key = f"{incident.incident_id}:{incident.severity.value}"
    if alerts.suppress_duplicates and dedupe_key in suppressed_keys:
        return None
    suppressed_keys.add(dedupe_key)
    tag = "[SIMULATED] " if incident.simulated else ""
    metrics = ", ".join(incident.metrics)
    safe_title = redact_text(incident.title, redact_network=False)
    return (
        f"{tag}[NETRA {incident.severity.value.upper()}] {safe_title} "
        f"(metrics: {metrics}; count={incident.occurrence_count})"
    )


class TelegramCommandRouter:
    """Authorized private Telegram handler supporting full read-only operations & /investigate."""

    def __init__(
        self,
        service: Service,
        *,
        authorized_user_id: int,
        allow_remote_investigate: bool = False,
        started_at: int | None = None,
    ) -> None:
        if authorized_user_id <= 0:
            raise ValueError("authorized_user_id must be a positive Telegram integer ID")
        self._service = service
        self._user_id = authorized_user_id
        self._allow_investigate = allow_remote_investigate
        self._started = started_at if started_at is not None else int(datetime.now(UTC).timestamp())
        self.alerts_enabled = False
        self.stopped = False
        self._sent_alerts: set[str] = set()

    async def handle_update(self, event: dict[str, object]) -> str | None:
        """Authorize a raw Telegram update dict and produce a safe, secret-free reply."""
        command_line = _command(event.get("message"), self._user_id, self._started)
        if command_line is None:
            return None
        parts = command_line.strip().split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        match cmd:
            case "/start":
                return (
                    "NETRA /status /health /devices /incidents /investigate "
                    "/report /models /usage /alerts /stop"
                )
            case "/status":
                st = await self._service.gateway.status()
                sched = self._service.scheduler.status()
                return (
                    f"NETRA budget ${st['max_api_spend_usd']}, "
                    f"engine={st['default_engine']}, "
                    f"monitor={'paused' if sched.paused else ('on' if sched.running else 'idle')}, "
                    f"emergency_stop={st['emergency_stopped']}."
                )
            case "/health":
                incidents = self._service.repository.list_incidents(limit=20)
                open_cnt = sum(1 for i in incidents if i.status != "resolved")
                invs = self._service.repository.list_investigations(limit=20)
                return f"Recorded {len(invs)} investigation(s), {open_cnt} open incident(s)."
            case "/devices":
                devices = self._service.repository.list_devices()
                auth_cnt = sum(1 for d in devices if d.authorized)
                return f"Tracked {len(devices)} device(s) ({auth_cnt} explicitly authorized)."
            case "/incidents":
                incidents = self._service.repository.list_incidents(limit=5)
                if not incidents:
                    return "No incidents recorded."
                lines = [
                    (
                        f"[{inc.severity.value.upper()}] "
                        f"{redact_text(inc.title, redact_network=False)} ({inc.status})"
                    )
                    for inc in incidents
                ]
                return " | ".join(lines)
            case "/report":
                if arg:
                    try:
                        key = UUID(arg)
                    except ValueError:
                        return "Invalid investigation ID format."
                    persisted = self._service.repository.get_investigation(key)
                    if persisted is None or persisted.decision is None:
                        return "No report found for that ID."
                    dec = persisted.decision
                    sev = dec.severity.value
                    ver = dec.verification_status.value
                    return (
                        f"Report {str(key)[:8]} [{sev}/{ver}]: "
                        f"{redact_text(dec.incident_summary, redact_network=False)}"
                    )
                recent = self._service.repository.list_investigations(limit=1)
                if not recent:
                    return "No completed investigations available."
                latest = self._service.repository.get_investigation(recent[0].id)
                if latest is None or latest.decision is None:
                    return "Latest investigation has no decision yet."
                dec = latest.decision
                return (
                    f"Latest [{dec.severity.value}/{dec.verification_status.value}]: "
                    f"{redact_text(dec.incident_summary, redact_network=False)}"
                )
            case "/models":
                health = await self._service.gateway.provider_health()
                avail = [name for name, h in health.items() if h.available]
                return f"Free-tier providers ready ($0.00 cap): {', '.join(avail) or 'python'}."
            case "/usage":
                st = await self._service.gateway.status()
                usage = self._service.model_perf.list_usage(limit=5)
                reqs = sum(u.requests_count for u in usage)
                return (
                    f"Spend: $0.00. Provider calls={reqs}, "
                    f"local_today={st.get('local_attempts_today')}."
                )
            case "/investigate":
                if not self._allow_investigate:
                    return (
                        "Remote /investigate trigger disabled; enable allow_remote_investigate "
                        "or run locally."
                    )
                if not arg or len(arg.encode()) > 256 or contains_sensitive_data(arg):
                    return "Rejected invalid or sensitive investigation text."
                res = await self._service.investigate_autonomous(arg)
                summary = res.decision.incident_summary if res.decision else res.state.value
                return (
                    f"Investigation {str(res.investigation_id)[:8]} ({res.state.value}): "
                    f"{redact_text(summary, redact_network=False)}"
                )
            case "/alerts":
                self.alerts_enabled = True
                min_sev = self._service.gateway.settings.alerts.min_severity
                return f"Alerts enabled (min_severity={min_sev}, duplicate suppression on)."
            case "/stop":
                if arg.lower() == "emergency":
                    self._service.emergency_stop(active=True)
                    return "Emergency stop activated. Diagnostics and monitoring halted."
                self.stopped = True
                self.alerts_enabled = False
                return "Telegram polling stopped."
            case _:
                return None

    def next_alert(self, incident: CorrelatedIncident) -> str | None:
        if not self.alerts_enabled:
            return None
        return format_incident_alert(
            incident,
            alerts=self._service.gateway.settings.alerts,
            suppressed_keys=self._sent_alerts,
        )


__all__ = ["RiskLevel", "TelegramCommandRouter", "format_incident_alert"]
