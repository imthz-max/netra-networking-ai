import json
import logging
from datetime import datetime, timedelta
from typing import cast

import pytest

from netra import audit as log


@pytest.fixture(autouse=True)
def isolated_logger(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log, "_logger", logging.Logger("netra.audit"))


def test_json_lines_are_utc_and_configuration_is_idempotent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    log.configure_audit()
    log.configure_audit()
    log.audit(log.Event.STARTUP)
    log.audit(log.Event.DISABLED, reason=log.Reason.EXPIRED)
    log.audit(
        log.Event.EMERGENCY_STOP,
        reason=log.Reason.EMERGENCY_STOP,
        component=log.AuditComponent.POLICY,
    )
    captured = capsys.readouterr()
    assert not captured.out
    startup, disabled, stopped = map(json.loads, captured.err.splitlines())
    for record in (startup, disabled, stopped):
        assert datetime.fromisoformat(record.pop("timestamp")).utcoffset() == timedelta(0)
    assert startup == {"event": "startup"}
    assert disabled == {"event": "disabled", "reason": "expired"}
    assert stopped == {
        "event": "emergency_stop",
        "reason": "emergency_stop",
        "component": "policy",
    }


@pytest.mark.parametrize("value", ["denied", "token=secret\nnew line", "private.example", ""])
def test_free_text_cannot_reach_audit_or_exception(
    capsys: pytest.CaptureFixture[str], value: str
) -> None:
    log.configure_audit()
    with pytest.raises(TypeError, match="^Audit fields must be Event and optional Reason codes$"):
        log.audit(cast(log.Event, value))
    with pytest.raises(TypeError, match="^Audit fields must be Event and optional Reason codes$"):
        log.audit(log.Event.DENIED, reason=cast(log.Reason, value))
    assert capsys.readouterr() == ("", "")
