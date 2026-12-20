from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import cast

import pytest
from pydantic import ValidationError

from netra.audit import Reason
from netra.config import AuthorizationScope, ProviderPreferences, Settings
from netra.policies import (
    ApprovalManager,
    PolicyEngine,
    contains_sensitive_data,
    redact_text,
    sanitize_mapping,
)
from netra.policy import Prices, Terms, cost_status
from netra.schemas import ApprovalStatus, RiskLevel

NOW = datetime(2026, 12, 19, tzinfo=UTC)
ZERO = dict.fromkeys(Prices.model_fields, Decimal(0))


def _hosted_terms(**overrides: object) -> Terms:
    return Terms.model_validate(
        {
            "prices": ZERO,
            "verified": True,
            "delivery": "hosted",
            "free_until": NOW + timedelta(days=1),
            "verified_until": NOW + timedelta(days=1),
            "requires_card": False,
            "paid_fallback": False,
            "hard_stop": True,
            **overrides,
        }
    )


def test_secret_and_network_redaction() -> None:
    sample = (
        "Authorization: Bearer topsecret123 Authorization: Basic dXNlcjpwYXNz api_key=abc123 "
        "https://user:pass@example.test/bot12345:ABCDEFGHIJKLMNOPQRSTUV "
        "from 192.168.1.44 mac aa:bb:cc:dd:ee:ff via 127.0.0.1"
    )
    assert contains_sensitive_data(sample)
    redacted_secrets = redact_text(sample, redact_network=False)
    for secret in (
        "topsecret123",
        "dXNlcjpwYXNz",
        "abc123",
        "user:pass",
        "ABCDEFGHIJKLMNOPQRSTUV",
    ):
        assert secret not in redacted_secrets
    assert "192.168.1.44" in redacted_secrets

    redacted_all = redact_text(sample, redact_network=True)
    assert "192.168.1.44" not in redacted_all
    assert "aa:bb:cc:dd:ee:ff" not in redacted_all
    assert "[REDACTED_IP]" in redacted_all
    assert "[REDACTED_MAC]" in redacted_all
    assert "127.0.0.1" in redacted_all

    cleaned = sanitize_mapping(
        {"api_key": "secret-1", "nested": {"note": "token=xyz987 on 10.0.0.5"}},
        redact_network=True,
    )
    assert cleaned == {
        "api_key": "[REDACTED_SECRET]",
        "nested": {"note": "[REDACTED_SECRET] on [REDACTED_IP]"},
    }


def test_authorization_scope_and_toml_loading(tmp_path: Path) -> None:
    for bad_subnet in ("8.8.8.0/24", "0.0.0.0/0", "10.0.0.0/7", "not-a-cidr"):
        with pytest.raises(ValidationError):
            AuthorizationScope(allowed_subnets=(bad_subnet,))

    for bad_host in ("8.8.8.8", "localhost", "*.example.test", "http://a.test"):
        with pytest.raises(ValidationError):
            AuthorizationScope(allowed_hosts=(bad_host,))

    for bad_url in (
        "https://api.example.com",
        "http://0.0.0.0:11434",
        "http://user@127.0.0.1:11434",
        "http://127.0.0.1:99999",
    ):
        with pytest.raises(ValidationError):
            ProviderPreferences(local_endpoint_url=bad_url)

    prefs = ProviderPreferences(local_endpoint_url="http://127.0.0.1:11434")
    assert prefs.local_endpoint_url == "http://127.0.0.1:11434"

    config_file = tmp_path / "netra.toml"
    config_file.write_text(
        "\n".join(
            [
                "[targets]",
                'dns_name = "app.example.test"',
                'service_ip = "127.0.0.1"',
                "service_port = 8080",
                "[authorization]",
                'allowed_subnets = ["192.168.1.0/24"]',
                'allowed_hosts = ["192.168.1.1"]',
                'allowed_resolvers = ["1.1.1.1"]',
                "allow_active_discovery = true",
                "[providers]",
                "allow_hosted_free_tiers = true",
                'enabled_providers = ["python", "groq"]',
            ]
        ),
        encoding="utf-8",
    )
    loaded = Settings.load(config_file)
    assert loaded.authorization.allowed_subnets == ("192.168.1.0/24",)
    assert loaded.authorization.allowed_hosts == ("192.168.1.1",)
    assert loaded.authorization.allowed_resolvers == ("1.1.1.1",)
    assert loaded.providers.allow_hosted_free_tiers is True
    assert loaded.providers.enabled_providers == ("python", "groq")
    assert Settings.load(Path("netra.example.toml")).daily_calls == 20


def test_policy_engine_tool_gates_approvals_and_emergency_stop() -> None:
    settings = Settings.model_validate(
        {
            "targets": {"dns_name": "service.example.test"},
            "authorization": {
                "allowed_subnets": ["192.168.1.0/24"],
                "allowed_resolvers": ["9.9.9.9"],
                "allow_active_discovery": True,
                "allow_packet_capture": False,
                "require_approval_for_restricted": True,
            },
        }
    )
    approvals = ApprovalManager()
    engine = PolicyEngine(settings, approvals)

    assert engine.check_tool(RiskLevel.PASSIVE).allowed
    assert engine.check_tool(RiskLevel.ACTIVE_READ_ONLY, target="service.example.test").allowed
    assert engine.check_tool(RiskLevel.ACTIVE_READ_ONLY, target="192.168.1.55").allowed
    assert engine.check_tool(RiskLevel.ACTIVE_READ_ONLY, target="9.9.9.9").allowed
    assert not engine.check_tool(RiskLevel.ACTIVE_READ_ONLY, target="8.8.8.8").allowed
    assert not engine.check_tool(RiskLevel.MUTATING_FORBIDDEN, target="192.168.1.1").allowed
    assert not engine.check_tool(
        RiskLevel.RESTRICTED, target="192.168.1.0/24", capability="packet_capture"
    ).allowed

    needed = engine.check_tool(
        RiskLevel.RESTRICTED,
        action="arp_scan",
        target="192.168.1.0/24",
        capability="active_discovery",
        now=NOW,
    )
    assert (
        not needed.allowed
        and needed.requires_approval
        and needed.reason == Reason.APPROVAL_REQUIRED
    )

    req = approvals.request(
        action="arp_scan",
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.0/24",
        now=NOW,
    )
    decided = approvals.decide(req.id, approved=True, now=NOW + timedelta(seconds=1))
    assert decided.status == ApprovalStatus.APPROVED

    assert engine.check_tool(
        RiskLevel.RESTRICTED,
        action="arp_scan",
        target="192.168.1.0/24",
        capability="active_discovery",
        approval_id=req.id,
        now=NOW + timedelta(seconds=2),
    ).allowed
    # Approvals are single-use.
    assert not engine.check_tool(
        RiskLevel.RESTRICTED,
        action="arp_scan",
        target="192.168.1.0/24",
        capability="active_discovery",
        approval_id=req.id,
        now=NOW + timedelta(seconds=3),
    ).allowed

    engine.trip_emergency_stop()
    stopped = engine.check_tool(RiskLevel.PASSIVE)
    assert not stopped.allowed and stopped.reason == Reason.EMERGENCY_STOP
    engine.clear_emergency_stop()
    assert engine.check_tool(RiskLevel.PASSIVE).allowed


def test_approval_manager_expiry_and_boundaries() -> None:
    approvals = ApprovalManager()
    with pytest.raises(ValueError):
        approvals.request(
            action="config_change", risk_level=RiskLevel.MUTATING_FORBIDDEN, target_scope="eth0"
        )
    req = approvals.request(
        action="discovery",
        risk_level=RiskLevel.RESTRICTED,
        target_scope="192.168.1.0/24",
        ttl=timedelta(seconds=30),
        now=NOW,
    )
    expired = approvals.decide(req.id, approved=True, now=NOW + timedelta(seconds=30))
    assert expired.status == ApprovalStatus.EXPIRED
    with pytest.raises(ValueError):
        approvals.decide(req.id, approved=True, now=NOW + timedelta(seconds=31))


def test_option_b_hosted_model_policy_enforcement() -> None:
    default_engine = PolicyEngine(Settings())
    assert default_engine.check_model_terms(_hosted_terms(), provider="groq", now=NOW) in {
        Reason.POLICY,
        Reason.HOSTED_OPT_IN_REQUIRED,
    }

    opted_settings = Settings.model_validate(
        {
            "providers": {
                "allow_hosted_free_tiers": True,
                "enabled_providers": ["python", "groq"],
            }
        }
    )
    opted_engine = PolicyEngine(opted_settings)
    assert opted_engine.check_model_terms(_hosted_terms(), provider="groq", now=NOW) is None
    assert (
        opted_engine.check_model_terms(_hosted_terms(), provider="openrouter", now=NOW)
        == Reason.POLICY
    )
    assert (
        opted_engine.check_model_terms(_hosted_terms(free_until=None), provider="groq", now=NOW)
        == Reason.UNTRUSTED
    )
    assert (
        opted_engine.check_model_terms(
            _hosted_terms(prices={**ZERO, "request": Decimal("0.0001")}), provider="groq", now=NOW
        )
        == Reason.PAID
    )
    opted_engine.trip_emergency_stop()
    assert (
        opted_engine.check_model_terms(_hosted_terms(), provider="groq", now=NOW)
        == Reason.EMERGENCY_STOP
    )
    assert cost_status(hosted_inference=True)["max_api_spend_usd"] == "0.00"
    assert cast(bool, cost_status(hosted_inference=True)["paid_fallback"]) is False
